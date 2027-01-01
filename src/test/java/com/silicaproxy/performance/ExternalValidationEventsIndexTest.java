/*
 * Copyright 2026 SilicaProxy Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.silicaproxy.performance;

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.audit.PartitionMaintenanceDao;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;

import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every query on external_validation_events (V26) is served by an index, including the LATERAL
 * lookup the admin decision listing runs for each audit row.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ExternalValidationEventsIndexTest extends BaseIntegrationTest {

    private static final String SEED_SERVICE = "idxtest-scanner";
    private static final String SEED_PACKAGE_PREFIX = "idxtest-pkg-";

    private final JdbcClient jdbcClient;
    private final JdbcTemplate jdbcTemplate;
    private final PartitionMaintenanceDao partitions;

    @Autowired
    ExternalValidationEventsIndexTest(JdbcClient jdbcClient, JdbcTemplate jdbcTemplate, PartitionMaintenanceDao partitions) {
        this.jdbcClient = jdbcClient;
        this.jdbcTemplate = jdbcTemplate;
        this.partitions = partitions;
    }

    @BeforeAll
    void seed() {
        // ~200k events over 50k package versions and 120 days, a few rejected callbacks, plus 50k audit rows.
        jdbcTemplate.update("""
                INSERT INTO external_validation_events
                    (occurred_at, service_name, package_name, ecosystem, package_version, mode, event, verdict, reason)
                SELECT now() - make_interval(mins => g % 172800), ?, ? || (g % 50000), 'npm', '1.' || (g % 7), 'ASYNC',
                       (ARRAY['TRIGGERED', 'CALLBACK', 'TIMEOUT', 'TRIGGER_ERROR'])[1 + g % 4],
                       CASE WHEN g % 4 = 1 THEN 'ALLOWED' END, repeat('r', 80)
                FROM generate_series(1, 200000) AS g
                """, SEED_SERVICE, SEED_PACKAGE_PREFIX);
        jdbcTemplate.update("""
                INSERT INTO external_validation_events (occurred_at, service_name, mode, event, verdict, reason)
                SELECT now() - make_interval(mins => g), ?, 'UNKNOWN', 'CALLBACK_REJECTED', 'BLOCKED', 'Unknown callback token'
                FROM generate_series(1, 50) AS g
                """, SEED_SERVICE);
        // The audit rows go back 50,000 s : on the first day of a month, they start in the previous one.
        Instant oldest = Instant.now().minus(Duration.ofSeconds(50_000));
        partitions.ensureMonthlyPartitionExists("proxy_audit_logs", YearMonth.from(oldest.atZone(ZoneOffset.UTC)));
        jdbcTemplate.update("""
                INSERT INTO proxy_audit_logs (timestamp, package_name, package_version, ecosystem, decision_source, verdict,
                                              execution_time_ms, full_url)
                SELECT now() - make_interval(secs => g), ? || (g % 50000), '1.' || (g % 7), 'npm',
                       CASE WHEN g % 3 = 0 THEN 'EXTERNAL_VALIDATION_PENDING' ELSE 'API_CACHE' END,
                       CASE WHEN g % 3 = 0 THEN 'BLOCK' ELSE 'ALLOW' END, 3, 'https://x'
                FROM generate_series(1, 50000) AS g
                """, SEED_PACKAGE_PREFIX);
        jdbcTemplate.execute("ANALYZE external_validation_events");
        jdbcTemplate.execute("ANALYZE proxy_audit_logs");
    }

    @AfterAll
    void cleanup() {
        jdbcTemplate.update("DELETE FROM external_validation_events WHERE service_name = ?", SEED_SERVICE);
        jdbcTemplate.update("DELETE FROM proxy_audit_logs WHERE package_name LIKE ? || '%'", SEED_PACKAGE_PREFIX);
    }

    // AdminExternalValidationDao.events() : history of one package version.
    @Test
    void historyOfAPackageVersionUsesThePackageIndex() {
        String plan = explain("""
                SELECT occurred_at, service_name, mode, event, verdict, reason FROM external_validation_events
                WHERE ecosystem = 'npm' AND package_name = 'idxtest-pkg-42' AND package_version = '1.0'
                ORDER BY occurred_at, id LIMIT 200
                """);
        assertThat(plan).contains("idx_ext_validation_events_package").doesNotContain("Seq Scan");
    }

    // AdminAuditDao : the result that followed each 429, looked up per audit row of the page.
    @Test
    void validationResultOfEachDecisionUsesThePackageIndex() {
        String plan = explain("""
                SELECT proxy_audit_logs.id, v_event FROM proxy_audit_logs LEFT JOIN LATERAL (
                  SELECT e.event AS v_event FROM external_validation_events e
                  WHERE proxy_audit_logs.decision_source IN ('EXTERNAL_VALIDATION_PENDING', 'EXTERNAL_VALIDATION_UNAVAILABLE')
                    AND e.package_name = proxy_audit_logs.package_name AND e.ecosystem = proxy_audit_logs.ecosystem
                    AND e.package_version = proxy_audit_logs.package_version
                    AND e.event IN ('CALLBACK', 'ACK_VERDICT', 'SYNC_RESULT', 'TIMEOUT', 'TRIGGER_ERROR')
                    AND e.occurred_at >= proxy_audit_logs.timestamp - INTERVAL '10 seconds'
                  ORDER BY e.occurred_at LIMIT 1) validation ON true
                WHERE timestamp >= now() - INTERVAL '1 day'
                ORDER BY timestamp DESC, id DESC LIMIT 50
                """);
        assertThat(plan).contains("idx_ext_validation_events_package");
        assertThat(seqScanOn(plan, "external_validation_events")).isFalse();
    }

    // AdminExternalValidationDao.rejectedCallbacks().
    @Test
    void rejectedCallbacksUseThePartialIndex() {
        String plan = explain("""
                SELECT occurred_at FROM external_validation_events
                WHERE event = 'CALLBACK_REJECTED' ORDER BY occurred_at DESC LIMIT 100
                """);
        assertThat(plan).contains("idx_ext_validation_events_rejected").doesNotContain("Seq Scan");
    }

    // AdminExternalValidationDao.callCounts() : the last 24 hours.
    @Test
    void callCountsUseTheOccurredAtIndex() {
        String plan = explain("""
                SELECT service_name, mode, count(*) FROM external_validation_events
                WHERE occurred_at >= now() - INTERVAL '1 day' AND occurred_at < now()
                  AND event IN ('TRIGGERED', 'TRIGGER_ERROR', 'ACK_VERDICT', 'CALLBACK', 'SYNC_RESULT')
                GROUP BY 1, 2
                """);
        assertThat(plan).contains("idx_ext_validation_events_occurred_at").doesNotContain("Seq Scan");
    }

    // ExternalValidationEventDao.deleteOlderThanRetention() : the 90-day purge, every minute.
    @Test
    void purgeUsesTheOccurredAtIndex() {
        String plan = explain("""
                DELETE FROM external_validation_events WHERE occurred_at < CURRENT_TIMESTAMP - make_interval(days => 90)
                """);
        assertThat(plan).contains("idx_ext_validation_events_occurred_at").doesNotContain("Seq Scan");
    }

    private static boolean seqScanOn(String plan, String table) {
        int index = plan.indexOf("\"Seq Scan\"");
        while (index >= 0) {
            int relation = plan.indexOf("\"Relation Name\"", index);
            if (relation >= 0 && plan.startsWith("\"Relation Name\": \"" + table + "\"", relation)) {
                return true;
            }
            index = plan.indexOf("\"Seq Scan\"", index + 1);
        }
        return false;
    }

    private String explain(String sql) {
        return jdbcClient.sql("EXPLAIN (FORMAT JSON) " + sql).query(String.class).single();
    }
}
