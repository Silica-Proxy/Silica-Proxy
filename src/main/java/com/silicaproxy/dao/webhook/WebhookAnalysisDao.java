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

package com.silicaproxy.dao.webhook;

import com.silicaproxy.model.dto.BlockingAdvisory;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.service.vulnerability.VulnerabilitySyncScheduler;
import org.jspecify.annotations.NullMarked;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import tools.jackson.databind.ObjectMapper;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** State of the analysis of the downloads already allowed : what was analysed, and what was reported. */
@Repository
@NullMarked
public class WebhookAnalysisDao {

    /** MALWARE runs during an ingestion, FULL (malware and CVEs) only once none is active. */
    public enum Analysis { MALWARE, FULL }

    private final JdbcClient jdbcClient;
    private final ObjectMapper objectMapper;

    public WebhookAnalysisDao(JdbcClient jdbcClient, ObjectMapper objectMapper) {
        this.jdbcClient = jdbcClient;
        this.objectMapper = objectMapper;
    }

    /** End of the last vulnerability synchronization job (GitOps excluded), EPOCH if there was none. */
    public Instant lastSyncEnd() {
        return jdbcClient.sql("""
                SELECT COALESCE(max(last_end_time), to_timestamp(0)) FROM sync_status WHERE lock_name IN (:nightly, :hourly)
                """)
                .param("nightly", VulnerabilitySyncScheduler.SYNC_LOCK_NAME)
                .param("hourly", VulnerabilitySyncScheduler.INCREMENTAL_SYNC_LOCK_NAME)
                .query(Timestamp.class)
                .single()
                .toInstant();
    }

    public Optional<Instant> analysedSyncEnd(Analysis analysis) {
        return jdbcClient.sql("SELECT last_sync_end FROM webhook_analysis_state WHERE analysis = :analysis")
                .param("analysis", analysis.name())
                .query(Timestamp.class)
                .optional()
                .map(Timestamp::toInstant);
    }

    public void saveAnalysed(Analysis analysis, Instant syncEnd) {
        jdbcClient.sql("""
                INSERT INTO webhook_analysis_state (analysis, last_sync_end) VALUES (:analysis, :syncEnd)
                ON CONFLICT (analysis) DO UPDATE SET last_sync_end = EXCLUDED.last_sync_end
                """)
                .param("analysis", analysis.name())
                .param("syncEnd", Timestamp.from(syncEnd))
                .update();
    }

    /** Names of the APIs that already had their first analysis of this kind. */
    public Set<String> endpointsAnalysed(Analysis analysis) {
        return Set.copyOf(jdbcClient.sql("SELECT endpoint FROM webhook_endpoint_state WHERE " + passColumn(analysis)
                + " IS NOT NULL").query(String.class).list());
    }

    /** A FULL analysis covers the malware too. */
    public void saveFirstPass(Analysis analysis, Collection<String> endpoints) {
        for (String endpoint : endpoints) {
            jdbcClient.sql("""
                    INSERT INTO webhook_endpoint_state AS state (endpoint, malware_pass_at, cve_pass_at)
                    VALUES (:endpoint, CURRENT_TIMESTAMP, CASE WHEN :full THEN CURRENT_TIMESTAMP END)
                    ON CONFLICT (endpoint) DO UPDATE
                    SET malware_pass_at = COALESCE(state.malware_pass_at, EXCLUDED.malware_pass_at),
                        cve_pass_at = COALESCE(state.cve_pass_at, EXCLUDED.cve_pass_at)
                    """)
                    .param("endpoint", endpoint)
                    .param("full", analysis == Analysis.FULL)
                    .update();
        }
    }

    private static String passColumn(Analysis analysis) {
        return analysis == Analysis.FULL ? "cve_pass_at" : "malware_pass_at";
    }

    /** An advisory already reported for a version, with the other ids it is known under. */
    public record ReportedAdvisory(String id, boolean malware, List<String> relatedIds) {
        public ReportedAdvisory {
            relatedIds = List.copyOf(relatedIds);
        }
    }

    public List<ReportedAdvisory> findReported(PackageVersion pkg) {
        return jdbcClient.sql("""
                SELECT advisory_id, malware, related_ids::text AS related FROM webhook_reported_advisories
                WHERE package_name = :name AND ecosystem = :ecosystem AND package_version = :version
                """)
                .param("name", pkg.packageName())
                .param("ecosystem", pkg.ecosystem())
                .param("version", pkg.packageVersion())
                .query((rs, rowNum) -> new ReportedAdvisory(rs.getString("advisory_id"), rs.getBoolean("malware"),
                        List.of(objectMapper.readValue(rs.getString("related"), String[].class))))
                .list();
    }

    public void saveReported(PackageVersion pkg, List<BlockingAdvisory> advisories) {
        jdbcClient.sql("""
                INSERT INTO webhook_reported_advisories AS known
                    (ecosystem, package_name, package_version, advisory_id, malware, related_ids)
                SELECT :ecosystem, :name, :version, a.id, bool_or(a.malware::boolean), min(a.related)::jsonb
                FROM unnest(CAST(:ids AS text[]), CAST(:malware AS text[]), CAST(:related AS text[])) AS a(id, malware, related)
                GROUP BY a.id
                ON CONFLICT (package_name, ecosystem, package_version, advisory_id) DO UPDATE
                SET malware = known.malware OR EXCLUDED.malware, related_ids = EXCLUDED.related_ids
                """)
                .param("ecosystem", pkg.ecosystem())
                .param("name", pkg.packageName())
                .param("version", pkg.packageVersion())
                .param("ids", advisories.stream().map(BlockingAdvisory::id).toArray(String[]::new))
                .param("malware", advisories.stream().map(a -> Boolean.toString(a.malware())).toArray(String[]::new))
                .param("related", advisories.stream().map(a -> objectMapper.writeValueAsString(a.relatedIds()))
                        .toArray(String[]::new))
                .update();
    }

    /** A BLOCKED verdict of an external service, not yet compared with the audit log. */
    public record UncheckedVerdict(long id, String serviceName, String ecosystem, String packageName, String packageVersion,
                                   String reason) {
        public PackageVersion pkg() {
            return new PackageVersion(ecosystem, packageName, packageVersion);
        }
    }

    // The audit log is written asynchronously : a verdict is only looked at once a minute old. One older
    // than a day dates from when no API was configured.
    public List<UncheckedVerdict> findUncheckedVerdicts() {
        return jdbcClient.sql("""
                SELECT id, service_name, ecosystem, package_name, package_version, COALESCE(reason, '') AS reason
                FROM external_validation_verdicts
                WHERE webhook_checked_at IS NULL
                  AND created_at BETWEEN CURRENT_TIMESTAMP - INTERVAL '1 day' AND CURRENT_TIMESTAMP - INTERVAL '1 minute'
                ORDER BY created_at
                LIMIT 1000
                """)
                .query(UncheckedVerdict.class)
                .list();
    }

    public void markVerdictChecked(long id) {
        jdbcClient.sql("UPDATE external_validation_verdicts SET webhook_checked_at = CURRENT_TIMESTAMP WHERE id = :id")
                .param("id", id)
                .update();
    }
}
