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

package com.silicaproxy.service.webhook;

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.audit.PartitionMaintenanceDao;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.List;

/** Two APIs : "all" gets every event, "quiet" only DANGER_ALREADY_DOWNLOADED. */
abstract class WebhookIntegrationTestSupport extends BaseIntegrationTest {

    @Autowired
    protected JdbcClient jdbcClient;

    @Autowired
    protected ObjectMapper objectMapper;

    @Autowired
    private PartitionMaintenanceDao partitions;

    // Nothing runs in the background : each test calls the services itself.
    @MockitoBean
    private WebhookScheduler scheduler;

    @DynamicPropertySource
    static void webhooks(DynamicPropertyRegistry registry) {
        for (String name : List.of("all", "quiet")) {
            String prefix = "silicaproxy.webhooks.endpoints." + name + ".";
            registry.add(prefix + "url", () -> "http://localhost:" + wireMock.port() + "/hook/" + name);
            registry.add(prefix + "allow-internal-network", () -> "true");
            for (String event : List.of("danger-blocked", "rule-blocked", "unverified-blocked")) {
                registry.add(prefix + event, () -> String.valueOf("all".equals(name)));
            }
        }
        registry.add("silicaproxy.webhooks.endpoints.all.api-key", () -> "hook-key");
        registry.add("silicaproxy.gitops.enabled", () -> "false");
        // Runs as soon as the application starts : an analysis overtaken by a synchronization is dropped.
        registry.add("silicaproxy.osv-incremental.enabled", () -> "false");
    }

    @BeforeEach
    void cleanTables() {
        for (String table : List.of("webhook_deliveries", "webhook_block_state", "webhook_reported_advisories",
                "webhook_endpoint_state", "webhook_analysis_state", "company_policies", "public_vulnerabilities", "api_cache",
                "package_metadata", "external_validation_cache", "external_validation_verdicts", "proxy_audit_logs",
                "vulnerability_ingestion_anomalies")) {
            jdbcClient.sql("DELETE FROM " + table).update();
        }
        wireMock.resetAll();
    }

    protected void advisory(String id, String name, String versions, String ranges, Double cvss, String related) {
        jdbcClient.sql("""
                INSERT INTO public_vulnerabilities (id, source, package_name, ecosystem, summary, affected_versions,
                                                    affected_ranges, cvss_score, related_ids)
                VALUES (:id, 'OSV', :name, 'npm', 'summary of ' || :id, :versions::jsonb, :ranges::jsonb, :cvss::numeric, :related::jsonb)
                """).param("id", id).param("name", name).param("versions", versions).param("ranges", ranges)
                .param("cvss", cvss).param("related", related).update();
    }

    protected void advisory(String id, String name, Double cvss) {
        advisory(id, name, "[\"1.0.0\"]", "[]", cvss, "[]");
    }

    protected void audited(String name, String verdict, String url, Instant at) {
        // The application only creates the partitions of the current month and the next ones.
        partitions.ensureMonthlyPartitionExists("proxy_audit_logs", YearMonth.from(at.atZone(ZoneOffset.UTC)));
        jdbcClient.sql("""
                INSERT INTO proxy_audit_logs (timestamp, package_name, package_version, ecosystem, decision_source, verdict,
                                              execution_time_ms, full_url)
                VALUES (:at, :name, '1.0.0', 'npm', 'DEFAULT', :verdict, 1, :url)
                """).param("at", Timestamp.from(at)).param("name", name).param("verdict", verdict).param("url", url).update();
    }

    protected void allowed(String name) {
        audited(name, "ALLOW", "https://registry.npmjs.org/" + name + ".tgz", Instant.now());
    }

    protected void policy(String name, String action) {
        jdbcClient.sql("""
                INSERT INTO company_policies (package_name, ecosystem, version_pattern, policy_action, reason, updated_by)
                VALUES (:name, 'npm', '%', :action, 'team rule', 'test')
                """).param("name", name).param("action", action).update();
    }

    /** Events stored for an API, oldest first. */
    protected List<JsonNode> events(String endpoint) {
        return jdbcClient.sql("SELECT payload FROM webhook_deliveries WHERE endpoint = :e ORDER BY id").param("e", endpoint)
                .query(String.class).list().stream().map(objectMapper::readTree).toList();
    }

    protected List<String> packageNames(String endpoint) {
        return events(endpoint).stream().flatMap(e -> e.path("packages").valueStream()).map(p -> p.path("name").asString())
                .sorted().toList();
    }
}
