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
import java.util.List;

/**
 * Registry metadata the proxy keeps about packages (publication dates, npm deprecations).
 */
@Repository
@Timed(value = "silicaproxy.dao.admin.package", description = "Duration of the admin read queries on package data")
public class AdminPackageDao {

    private final JdbcClient jdbc;

    public AdminPackageDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * Publication date of a version, as resolved for the quarantine.
     */
    public record PublishedVersion(String version, Instant publishedAt) {
    }

    public List<PublishedVersion> publishedVersions(String ecosystem, String packageName, int limit) {
        return jdbc.sql("SELECT package_version, published_at FROM package_metadata"
                        + " WHERE ecosystem = :ecosystem AND package_name = :pkg ORDER BY published_at DESC LIMIT :limit")
                .param("ecosystem", ecosystem)
                .param("pkg", packageName)
                .param("limit", limit)
                .query((rs, n) -> new PublishedVersion(rs.getString("package_version"), rs.getTimestamp("published_at").toInstant()))
                .list();
    }

    /**
     * npm deprecation flag of a version, from the packument index.
     */
    public record Deprecation(String version, @Nullable String reason) {
    }

    public List<Deprecation> npmDeprecations(String packageName) {
        return jdbc.sql("SELECT DISTINCT package_version, deprecation_reason FROM npm_tarball_index"
                        + " WHERE package_name = :pkg AND deprecated ORDER BY package_version")
                .param("pkg", packageName)
                .query((rs, n) -> new Deprecation(rs.getString("package_version"), rs.getString("deprecation_reason")))
                .list();
    }
}
