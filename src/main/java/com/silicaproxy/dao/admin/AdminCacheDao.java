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

import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import io.micrometer.core.annotation.Timed;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Size of the proxy's caches and indexes.
 */
@Repository
@Timed(value = "silicaproxy.dao.admin.cache", description = "Duration of the admin read queries on cache data")
public class AdminCacheDao {

    private final JdbcClient jdbc;

    public AdminCacheDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * Entries of one cache; {@code expired} is null for a table without expiry.
     */
    public record CacheStat(String table, String label, String description, long total, @Nullable Long expired) {
    }

    public List<CacheStat> stats() {
        List<CacheStat> stats = new ArrayList<>();
        stats.add(expiring("api_cache", "Cache des verdicts API",
                "Verdicts des API externes (OSV, deps.dev, validation externe…) mémorisés par version"));
        stats.add(expiring("npm_tarball_index", "Index des tarballs npm",
                "Correspondance URL de tarball → paquet@version, alimentée par les packuments"));
        stats.add(expiring("upstream_head_cache", "Cache HEAD amont",
                "Existence des artefacts vérifiée par HEAD sur les registres"));
        stats.add(permanent("file_digest_index", "Index des empreintes",
                "Empreintes SHA-1 / SHA-256 → paquet@version (identification des artefacts)"));
        stats.add(permanent("package_metadata", "Dates de publication",
                "Date de publication des versions, utilisée par la quarantaine"));
        return stats;
    }

    private CacheStat expiring(String table, String label, String description) {
        return jdbc.sql("SELECT count(*) AS total, count(*) FILTER (WHERE expires_at <= now()) AS expired FROM " + table)
                .query((rs, n) -> new CacheStat(table, label, description, rs.getLong("total"), rs.getLong("expired")))
                .single();
    }

    private CacheStat permanent(String table, String label, String description) {
        return jdbc.sql("SELECT count(*) AS total FROM " + table)
                .query((rs, n) -> new CacheStat(table, label, description, rs.getLong("total"), null))
                .single();
    }

    /**
     * Breakdown of the API cache by source and verdict.
     */
    public record ApiCacheBreakdown(String source, long secure, long insecure, long expired) {
    }

    public List<ApiCacheBreakdown> apiCacheBreakdown() {
        return jdbc.sql("SELECT COALESCE(api_source, '?') AS source, count(*) FILTER (WHERE is_secure) AS secure,"
                        + " count(*) FILTER (WHERE NOT is_secure) AS insecure, count(*) FILTER (WHERE expires_at <= now()) AS expired"
                        + " FROM api_cache GROUP BY 1 ORDER BY 1")
                .query((rs, n) -> new ApiCacheBreakdown(rs.getString("source"), rs.getLong("secure"),
                        rs.getLong("insecure"), rs.getLong("expired")))
                .list();
    }

    /**
     * An API cache entry.
     */
    public record ApiCacheEntry(String ecosystem, String packageName, String version, boolean secure,
                                @Nullable String source, @Nullable Instant expiresAt) {
    }

    public List<ApiCacheEntry> apiCacheEntries(@Nullable String ecosystem, String packageName, int limit) {
        SqlWhere where = new SqlWhere()
                .and("package_name ILIKE :pkg", "pkg", SqlWhere.contains(packageName))
                .andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        return where.bind(jdbc.sql("SELECT ecosystem, package_name, package_version, is_secure, api_source, expires_at"
                        + " FROM api_cache" + where.sql() + " ORDER BY package_name, package_version LIMIT :limit"))
                .param("limit", limit)
                .query((rs, n) -> new ApiCacheEntry(rs.getString("ecosystem"), rs.getString("package_name"),
                        rs.getString("package_version"), rs.getBoolean("is_secure"), rs.getString("api_source"),
                        DbTimes.instant(rs, "expires_at")))
                .list();
    }
}
