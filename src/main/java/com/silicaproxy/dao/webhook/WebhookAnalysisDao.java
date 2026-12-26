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
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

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

    /** Last analysis of this kind each API took part in ; an API that never had one is absent. */
    public Map<String, Instant> lastAnalysisByEndpoint(Analysis analysis) {
        record Pass(String endpoint, Instant at) {
        }
        String column = analysis == Analysis.FULL ? "cve_pass_at" : "malware_pass_at";
        return jdbcClient.sql("SELECT endpoint, " + column + " AS at FROM webhook_endpoint_state WHERE " + column + " IS NOT NULL")
                .query((rs, rowNum) -> new Pass(rs.getString("endpoint"), rs.getTimestamp("at").toInstant()))
                // Not JdbcClient's own stream(), which keeps its connection until it is closed.
                .list().stream()
                .collect(Collectors.toUnmodifiableMap(Pass::endpoint, Pass::at));
    }

    /**
     * Records that {@code endpoints} took part in an analysis ; a FULL one covers the malware too. Called in the
     * transaction of {@link #saveReported}, so both carry the same time : what is reported later than the last
     * analysis of an API was reported without it.
     */
    public void saveParticipation(Analysis analysis, Collection<String> endpoints) {
        for (String endpoint : endpoints) {
            jdbcClient.sql("""
                    INSERT INTO webhook_endpoint_state AS state (endpoint, malware_pass_at, cve_pass_at)
                    VALUES (:endpoint, CURRENT_TIMESTAMP, CASE WHEN :full THEN CURRENT_TIMESTAMP END)
                    ON CONFLICT (endpoint) DO UPDATE
                    SET malware_pass_at = EXCLUDED.malware_pass_at,
                        cve_pass_at = COALESCE(EXCLUDED.cve_pass_at, state.cve_pass_at)
                    """)
                    .param("endpoint", endpoint)
                    .param("full", analysis == Analysis.FULL)
                    .update();
        }
    }

    /** An advisory already reported for a version, with the other ids it is known under. */
    public record ReportedAdvisory(String id, boolean malware, List<String> relatedIds, Instant reportedAt) {
        public ReportedAdvisory {
            relatedIds = List.copyOf(relatedIds);
        }
    }

    public List<ReportedAdvisory> findReported(PackageVersion pkg) {
        return jdbcClient.sql("""
                SELECT advisory_id, malware, related_ids::text AS related, reported_at FROM webhook_reported_advisories
                WHERE package_name = :name AND ecosystem = :ecosystem AND package_version = :version
                """)
                .param("name", pkg.packageName())
                .param("ecosystem", pkg.ecosystem())
                .param("version", pkg.packageVersion())
                .query((rs, rowNum) -> new ReportedAdvisory(rs.getString("advisory_id"), rs.getBoolean("malware"),
                        List.of(objectMapper.readValue(rs.getString("related"), String[].class)),
                        rs.getTimestamp("reported_at").toInstant()))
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
                SET malware = known.malware OR EXCLUDED.malware, related_ids = EXCLUDED.related_ids,
                    reported_at = CASE WHEN EXCLUDED.malware AND NOT known.malware THEN EXCLUDED.reported_at
                                       ELSE known.reported_at END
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

    // The audit log is written asynchronously : a verdict is only looked at once a minute old. One older than
    // the window is of no use : no download of the window could precede it.
    public List<UncheckedVerdict> findUncheckedVerdicts(Instant since) {
        return jdbcClient.sql("""
                SELECT id, service_name, ecosystem, package_name, package_version, COALESCE(reason, '') AS reason
                FROM external_validation_verdicts
                WHERE webhook_checked_at IS NULL
                  AND created_at BETWEEN :since AND CURRENT_TIMESTAMP - INTERVAL '1 minute'
                ORDER BY created_at
                LIMIT 1000
                """)
                .param("since", Timestamp.from(since))
                .query(UncheckedVerdict.class)
                .list();
    }

    /** False when another instance already did : the verdict must not be reported twice. */
    public boolean markVerdictChecked(long id) {
        return jdbcClient.sql("UPDATE external_validation_verdicts SET webhook_checked_at = CURRENT_TIMESTAMP"
                + " WHERE id = :id AND webhook_checked_at IS NULL")
                .param("id", id)
                .update() > 0;
    }
}
