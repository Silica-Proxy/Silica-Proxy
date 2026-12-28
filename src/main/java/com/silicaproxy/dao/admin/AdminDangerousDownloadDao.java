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

package com.silicaproxy.dao.admin;

import io.micrometer.core.annotation.Timed;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;

/**
 * Package versions downloaded, then found dangerous : the advisories recorded by the analysis of the packages already
 * downloaded ({@code webhook_reported_advisories}), with the downloads of {@code proxy_audit_logs}.
 */
@Repository
@NullMarked
@Timed(value = "silicaproxy.dao.admin.dangerousdownloads", description = "Duration of the admin read queries on dangerous downloads")
public class AdminDangerousDownloadDao {

    private static final int MAX_CLIENTS = 20;

    private final JdbcClient jdbc;

    public AdminDangerousDownloadDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * {@code reportedAt} : last advisory recorded. The downloads are those of the window. {@code clients} : the most
     * recent ones only, out of {@code clientCount}.
     */
    public record DangerousDownload(String ecosystem, String packageName, String version, boolean malware,
                                    List<String> advisoryIds, Instant reportedAt, Instant firstAllowedAt,
                                    Instant lastAllowedAt, long requestCount, long clientCount, List<String> clients) {
        public DangerousDownload {
            advisoryIds = List.copyOf(advisoryIds);
            clients = List.copyOf(clients);
        }
    }

    /** Last analyses, whatever the API ; null when none ever ran. A full one covers the malware and the CVEs. */
    public record LastAnalyses(@Nullable Instant malware, @Nullable Instant full) {
    }

    /** Versions with at least one download allowed in the window, malware first, then the last reported. */
    public List<DangerousDownload> search(Instant from, Instant to, @Nullable String ecosystem, boolean malwareOnly, int limit) {
        SqlWhere where = new SqlWhere().andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        // The audit log is read version by version, through its package index and only over the window.
        String sql = """
                WITH reported AS (
                    SELECT ecosystem, package_name, package_version, bool_or(malware) AS malware, max(reported_at) AS reported_at,
                           array_agg(advisory_id::text ORDER BY malware DESC, advisory_id) AS advisory_ids
                    FROM webhook_reported_advisories""" + where.sql() + """

                    GROUP BY ecosystem, package_name, package_version
                    HAVING NOT :malwareOnly OR bool_or(malware)
                )
                SELECT r.*, d.*
                FROM reported r CROSS JOIN LATERAL (
                    SELECT min(first_at) AS first_at, max(last_at) AS last_at, sum(requests) AS requests, count(client) AS client_count,
                           (array_agg(client ORDER BY last_at DESC, client) FILTER (WHERE client IS NOT NULL))[1 : :maxClients] AS clients
                    FROM (
                        SELECT COALESCE(NULLIF(client_id, ''), NULLIF(client_ip, ''))::text AS client,
                               min(timestamp) AS first_at, max(timestamp) AS last_at, count(*) AS requests
                        FROM proxy_audit_logs
                        WHERE package_name = r.package_name AND ecosystem = r.ecosystem AND package_version = r.package_version
                          AND timestamp >= :from AND timestamp < :to AND verdict = 'ALLOW'
                        GROUP BY 1
                    ) per_client
                    HAVING count(*) > 0
                ) d
                ORDER BY r.malware DESC, r.reported_at DESC, r.ecosystem, r.package_name, r.package_version
                LIMIT :limit
                """;
        return where.bind(jdbc.sql(sql))
                .param("malwareOnly", malwareOnly)
                .param("maxClients", MAX_CLIENTS)
                .param("from", Timestamp.from(from))
                .param("to", Timestamp.from(to))
                .param("limit", limit)
                .query((rs, rowNum) -> new DangerousDownload(rs.getString("ecosystem"), rs.getString("package_name"),
                        rs.getString("package_version"), rs.getBoolean("malware"), strings(rs, "advisory_ids"),
                        rs.getTimestamp("reported_at").toInstant(), rs.getTimestamp("first_at").toInstant(),
                        rs.getTimestamp("last_at").toInstant(), rs.getLong("requests"), rs.getLong("client_count"),
                        strings(rs, "clients")))
                .list();
    }

    public LastAnalyses lastAnalyses() {
        return jdbc.sql("SELECT max(malware_pass_at) AS malware, max(cve_pass_at) AS complete FROM webhook_endpoint_state")
                .query((rs, rowNum) -> new LastAnalyses(DbTimes.instant(rs, "malware"), DbTimes.instant(rs, "complete")))
                .single();
    }

    private static List<String> strings(ResultSet rs, String column) throws SQLException {
        Array array = rs.getArray(column);
        return array == null ? List.of() : List.of((String[]) array.getArray());
    }
}
