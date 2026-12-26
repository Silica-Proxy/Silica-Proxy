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


package com.silicaproxy.dao.policy;

import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.PackageVersion;
import org.jspecify.annotations.NullMarked;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import io.micrometer.core.annotation.Timed;
import tools.jackson.databind.ObjectMapper;

import java.util.Locale;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Persists and cleans the two L2 caches used to avoid re-contact with external registries/APIs :
 * {@code package_metadata} (publication date, immutable, never expires) and {@code api_cache}
 * (security verdict, TTL 24h or infinite if deprecated). Called by {@code SecurityService} at
 * each resolution of a package missing from local tables during decision evaluation,
 * and by {@code ApiCacheCleanupService} for purging expired entries.
 */
@Repository
@NullMarked
public class MetadataCacheDao {

    private final JdbcClient jdbcClient;
    private final ObjectMapper objectMapper;

    public MetadataCacheDao(JdbcClient jdbcClient, ObjectMapper objectMapper) {
        this.jdbcClient = jdbcClient;
        this.objectMapper = objectMapper;
    }

    @Timed(value = "silicaproxy.dao.metadatacache.getpackagepublishedat",
            description = "Duration of retrieving package publication date from cache",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public Optional<Instant> getPackagePublishedAt(String packageName, String ecosystem, String version) {
        String sql = """
            SELECT published_at
            FROM package_metadata
            WHERE package_name = :packageName
              AND ecosystem = :ecosystem
              AND package_version = :version
            """;
        return jdbcClient.sql(sql)
                .param("packageName", packageName)
                .param("ecosystem", ecosystem.toLowerCase(Locale.ROOT))
                .param("version", version)
                .query(Timestamp.class)
                .optional()
                .map(Timestamp::toInstant);
    }

    @Timed(value = "silicaproxy.dao.metadatacache.savepackagepublishedat",
            description = "Duration of saving package publication date to cache",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public void savePackagePublishedAt(String packageName, String ecosystem, String version, Instant publishedAt) {
        String sql = """
            INSERT INTO package_metadata (package_name, ecosystem, package_version, published_at)
            VALUES (:packageName, :ecosystem, :version, :publishedAt)
            ON CONFLICT (package_name, ecosystem, package_version) DO NOTHING
            """;
        jdbcClient.sql(sql)
                .param("packageName", packageName)
                .param("ecosystem", ecosystem.toLowerCase(Locale.ROOT))
                .param("version", version)
                .param("publishedAt", Timestamp.from(publishedAt))
                .update();
    }

    @Timed(value = "silicaproxy.dao.metadatacache.saveapicache",
            description = "Duration of saving API verdict to L2 cache",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public void saveApiCache(
            String packageName, 
            String ecosystem, 
            String version, 
            boolean isSecure, 
            String apiSource,
            Instant expiresAt) {
        saveApiCache(packageName, ecosystem, version, isSecure, apiSource, expiresAt, List.of());
    }

    // vulnerabilityIds (GHSA/CVE ids reported by the API) go into scan_details so that a cached
    // BLOCK can still tell why the package is blocked.
    @Timed(value = "silicaproxy.dao.metadatacache.saveapicache",
            description = "Duration of saving API verdict to L2 cache",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public void saveApiCache(
            String packageName,
            String ecosystem,
            String version,
            boolean isSecure,
            String apiSource,
            Instant expiresAt,
            List<String> vulnerabilityIds) {
        saveApiCache(new PackageVersion(ecosystem, packageName, version), isSecure, apiSource, expiresAt, vulnerabilityIds,
                List.of());
    }

    // findings : the causes of a BLOCK, so that a later block served from the cache can still give them.
    // Every overload is timed : one calling another does not go through the @Timed proxy, so nothing counts twice.
    @Timed(value = "silicaproxy.dao.metadatacache.saveapicache",
            description = "Duration of saving API verdict to L2 cache",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public void saveApiCache(PackageVersion pkg, boolean isSecure, String apiSource, Instant expiresAt,
            List<String> vulnerabilityIds, List<DecisionFinding> findings) {
        String sql = """
            INSERT INTO api_cache (package_name, ecosystem, package_version, is_secure, api_source, scan_details, expires_at)
            VALUES (:packageName, :ecosystem, :version, :isSecure, :apiSource,
                    NULLIF(CASE WHEN cardinality(CAST(:vulnerabilityIds AS text[])) = 0 THEN '{}'::jsonb
                                ELSE jsonb_build_object('vulnerabilityIds', to_jsonb(CAST(:vulnerabilityIds AS text[]))) END
                           || CASE WHEN :findings::jsonb = '[]'::jsonb THEN '{}'::jsonb
                                   ELSE jsonb_build_object('findings', :findings::jsonb) END,
                           '{}'::jsonb),
                    :expiresAt)
            ON CONFLICT (package_name, ecosystem, package_version) DO UPDATE SET
                is_secure = EXCLUDED.is_secure,
                api_source = EXCLUDED.api_source,
                scan_details = EXCLUDED.scan_details,
                expires_at = EXCLUDED.expires_at
            """;
        jdbcClient.sql(sql)
                .param("packageName", pkg.packageName())
                .param("ecosystem", pkg.ecosystem().toLowerCase(Locale.ROOT))
                .param("version", pkg.packageVersion())
                .param("findings", objectMapper.writeValueAsString(findings))
                .param("isSecure", isSecure)
                .param("apiSource", apiSource)
                .param("vulnerabilityIds", vulnerabilityIds.toArray(new String[0]))
                .param("expiresAt", Timestamp.from(expiresAt))
                .update();
    }

    /** The BLOCK cached for a version, with the causes stored next to it. */
    @Timed(value = "silicaproxy.dao.metadatacache.findcachedblock",
            description = "Duration of reading a cached BLOCK with its causes",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public Optional<CachedBlock> findCachedBlock(PackageVersion pkg) {
        return jdbcClient.sql("""
                SELECT api_source, COALESCE(scan_details -> 'vulnerabilityIds', '[]'::jsonb)::text AS ids,
                       COALESCE(scan_details -> 'findings', '[]'::jsonb)::text AS findings
                FROM api_cache
                WHERE package_name = :packageName AND ecosystem = :ecosystem AND package_version = :version
                  AND NOT is_secure AND api_source IS NOT NULL
                """)
                .param("packageName", pkg.packageName())
                .param("ecosystem", pkg.ecosystem().toLowerCase(Locale.ROOT))
                .param("version", pkg.packageVersion())
                .query((rs, rowNum) -> new CachedBlock(rs.getString("api_source"),
                        List.of(objectMapper.readValue(rs.getString("ids"), String[].class)),
                        List.of(objectMapper.readValue(rs.getString("findings"), DecisionFinding[].class))))
                .optional();
    }

    /** {@code findings} is empty for a row written before they were stored : only the ids are known then. */
    public record CachedBlock(String apiSource, List<String> vulnerabilityIds, List<DecisionFinding> findings) {
        public CachedBlock {
            vulnerabilityIds = List.copyOf(vulnerabilityIds);
            findings = List.copyOf(findings);
        }
    }

    // Only an ALLOW is dropped : a cached BLOCK stays correct whatever verdict arrives later.
    public int deleteApiCacheAllow(String packageName, String ecosystem, String version) {
        String sql = """
            DELETE FROM api_cache
            WHERE package_name = :packageName
              AND ecosystem = :ecosystem
              AND package_version = :version
              AND is_secure
            """;
        return jdbcClient.sql(sql)
                .param("packageName", packageName)
                .param("ecosystem", ecosystem.toLowerCase(Locale.ROOT))
                .param("version", version)
                .update();
    }

    @Transactional
    public int deleteExpiredApiCache() {
        return jdbcClient.sql("DELETE FROM api_cache WHERE expires_at <= CURRENT_TIMESTAMP").update();
    }
}
