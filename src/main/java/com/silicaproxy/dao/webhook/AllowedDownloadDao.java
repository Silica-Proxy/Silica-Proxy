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

import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.WebhookEvent.Downloads;
import io.micrometer.core.annotation.Timed;
import org.jspecify.annotations.NullMarked;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Downloads allowed by the proxy, read from the audit log ({@code proxy_audit_logs}). */
@Repository
@NullMarked
public class AllowedDownloadDao {

    private final JdbcClient jdbcClient;

    public AllowedDownloadDao(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    /** {@code urls} : one per file, most recent first, each as last requested (query string included). */
    public record AllowedDownloads(Downloads downloads, List<String> urls) {
        public AllowedDownloads {
            urls = List.copyOf(urls);
        }
    }

    public List<String> findEcosystems(Instant since) {
        return jdbcClient.sql("""
                SELECT DISTINCT ecosystem FROM proxy_audit_logs WHERE timestamp >= :since AND verdict = 'ALLOW'
                """)
                .param("since", Timestamp.from(since))
                .query(String.class)
                .list();
    }

    @Timed(value = "silicaproxy.dao.webhook.alloweddownloads",
            description = "Duration of reading the allowed downloads of a package version",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public Optional<AllowedDownloads> find(PackageVersion pkg, Instant since) {
        record UrlRow(String url, Instant first, Instant last, long requests) {
        }
        List<UrlRow> rows = jdbcClient.sql("""
                SELECT (array_agg(full_url ORDER BY timestamp DESC))[1] AS url,
                       min(timestamp) AS first, max(timestamp) AS last, count(*) AS requests
                FROM proxy_audit_logs
                WHERE package_name = :name AND ecosystem = :ecosystem AND package_version = :version
                  AND timestamp >= :since AND verdict = 'ALLOW'
                GROUP BY split_part(full_url, '?', 1)
                ORDER BY last DESC, url
                """)
                .param("name", pkg.packageName())
                .param("ecosystem", pkg.ecosystem())
                .param("version", pkg.packageVersion())
                .param("since", Timestamp.from(since))
                .query((rs, rowNum) -> new UrlRow(rs.getString("url"), rs.getTimestamp("first").toInstant(),
                        rs.getTimestamp("last").toInstant(), rs.getLong("requests")))
                .list();
        if (rows.isEmpty()) {
            return Optional.empty();
        }
        Instant first = rows.stream().map(UrlRow::first).min(Instant::compareTo).orElseThrow();
        long requests = rows.stream().mapToLong(UrlRow::requests).sum();
        return Optional.of(new AllowedDownloads(new Downloads(first, rows.getFirst().last(), requests),
                rows.stream().map(UrlRow::url).filter(url -> !url.isBlank()).toList()));
    }
}
