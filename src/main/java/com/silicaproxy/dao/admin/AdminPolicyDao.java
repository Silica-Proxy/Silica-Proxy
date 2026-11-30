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

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * Company policies, as last synchronized from the GitOps repository.
 */
@Repository
@Timed(value = "silicaproxy.dao.admin.policy", description = "Duration of the admin read queries on policy data")
public class AdminPolicyDao {

    private static final Duration EXPIRING_SOON = Duration.ofDays(7);

    private final JdbcClient jdbc;

    public AdminPolicyDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * One rule. {@code versionPattern} is given back in the GitOps notation ({@code *} wildcard).
     */
    public record PolicyRow(String packageName, String ecosystem, String versionPattern, String action, String reason,
                            @Nullable String updatedBy, @Nullable Instant updatedAt, @Nullable Instant expiresAt) {

        public String status(Instant now) {
            if (expiresAt == null) {
                return "PERMANENT";
            }
            if (!expiresAt.isAfter(now)) {
                return "EXPIRED";
            }
            return expiresAt.isBefore(now.plus(EXPIRING_SOON)) ? "EXPIRING" : "ACTIVE";
        }

        public boolean blocking() {
            return !"ALLOW".equalsIgnoreCase(action);
        }
    }

    public List<PolicyRow> list(@Nullable String ecosystem, @Nullable String packageFilter, @Nullable String action) {
        SqlWhere where = new SqlWhere()
                .andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem)
                .andIfPresent("upper(policy_action) = upper(:action)", "action", action);
        if (packageFilter != null && !packageFilter.isBlank()) {
            where.and("package_name ILIKE :pkg", "pkg", SqlWhere.contains(packageFilter));
        }
        String sql = "SELECT package_name, ecosystem, version_pattern, policy_action, reason, updated_by, updated_at, expires_at"
                + " FROM company_policies" + where.sql() + " ORDER BY ecosystem, package_name, version_pattern";
        return where.bind(jdbc.sql(sql)).query((rs, n) -> new PolicyRow(
                rs.getString("package_name"),
                rs.getString("ecosystem"),
                toGitOpsPattern(rs.getString("version_pattern")),
                rs.getString("policy_action"),
                rs.getString("reason"),
                rs.getString("updated_by"),
                DbTimes.instant(rs, "updated_at"),
                DbTimes.instant(rs, "expires_at"))).list();
    }

    /**
     * The proxy stores version patterns as SQL LIKE patterns ({@code %}); the GitOps files use {@code *}.
     */
    static String toGitOpsPattern(String stored) {
        return stored.replace('%', '*');
    }
}
