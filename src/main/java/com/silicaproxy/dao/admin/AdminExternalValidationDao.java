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

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * External validation state : cached results ({@code external_validation_cache}) and permanent
 * BLOCKED verdicts ({@code external_validation_verdicts}).
 */
@Repository
@Timed(value = "silicaproxy.dao.admin.externalvalidation", description = "Duration of the admin read queries on externalvalidation data")
public class AdminExternalValidationDao {

    private final JdbcClient jdbc;

    public AdminExternalValidationDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * Number of cached results for one service, mode and status.
     */
    public record StatusCount(String service, String mode, String status, long count) {
    }

    public List<StatusCount> statusCounts() {
        return jdbc.sql("SELECT service_name, mode, status, count(*) AS n FROM external_validation_cache"
                        + " GROUP BY service_name, mode, status ORDER BY service_name, mode, status")
                .query((rs, n) -> new StatusCount(rs.getString("service_name"), rs.getString("mode"),
                        rs.getString("status"), rs.getLong("n")))
                .list();
    }

    /**
     * Number of permanent BLOCKED verdicts for one service.
     */
    public record ServiceCount(String service, long count) {
    }

    public List<ServiceCount> blockedVerdictCounts() {
        return jdbc.sql("SELECT service_name, count(*) AS n FROM external_validation_verdicts GROUP BY service_name ORDER BY service_name")
                .query((rs, n) -> new ServiceCount(rs.getString("service_name"), rs.getLong("n")))
                .list();
    }

    /**
     * Number of exchanges with one service that ended with {@code result}, named as in the
     * {@code silicaproxy.external.validation.calls} counter : TRIGGERED, TRIGGER_ERROR, ALLOWED, BLOCKED, ERROR
     * or UNKNOWN_VERDICT.
     */
    public record CallCount(String service, String mode, String result, long count) {
    }

    /**
     * Counts the exchanges of the window in the validation history. Left out, as in the counter : the validations that
     * expired without a callback, and the rejected callbacks.
     */
    public List<CallCount> callCounts(Instant from, Instant to) {
        return jdbc.sql("""
                SELECT service_name, mode,
                       CASE WHEN event IN ('TRIGGERED', 'TRIGGER_ERROR') THEN event
                            WHEN verdict IN ('ALLOWED', 'BLOCKED', 'ERROR') THEN verdict
                            ELSE 'UNKNOWN_VERDICT' END AS result,
                       count(*) AS n
                FROM external_validation_events
                WHERE occurred_at >= :from AND occurred_at < :to
                  AND event IN ('TRIGGERED', 'TRIGGER_ERROR', 'ACK_VERDICT', 'CALLBACK', 'SYNC_RESULT')
                GROUP BY 1, 2, 3
                ORDER BY 1, 2, 3
                """)
                .param("from", Timestamp.from(from))
                .param("to", Timestamp.from(to))
                .query((rs, n) -> new CallCount(rs.getString("service_name"), rs.getString("mode"), rs.getString("result"),
                        rs.getLong("n")))
                .list();
    }

    /**
     * A cached validation result.
     */
    public record CacheEntry(String service, String ecosystem, String packageName, String version, String mode, String status,
                             @Nullable String reason, @Nullable Instant createdAt, @Nullable Instant updatedAt,
                             @Nullable Instant expiresAt) {

        public @Nullable Duration age(Instant now) {
            return createdAt == null ? null : Duration.between(createdAt, now);
        }
    }

    public List<CacheEntry> pending(int limit) {
        return entries(new SqlWhere().and("status = 'PENDING'"), "created_at ASC", limit);
    }

    public List<CacheEntry> entriesFor(String ecosystem, String packageName, @Nullable String version) {
        SqlWhere where = new SqlWhere()
                .and("ecosystem = :ecosystem", "ecosystem", ecosystem)
                .and("package_name = :pkg", "pkg", packageName)
                .andIfPresent("package_version = :version", "version", version);
        return entries(where, "updated_at DESC NULLS LAST", 100);
    }

    private List<CacheEntry> entries(SqlWhere where, String order, int limit) {
        return where.bind(jdbc.sql("SELECT service_name, ecosystem, package_name, package_version, mode, status, reason,"
                        + " created_at, updated_at, expires_at FROM external_validation_cache" + where.sql()
                        + " ORDER BY " + order + " LIMIT :limit"))
                .param("limit", limit)
                .query((rs, n) -> new CacheEntry(rs.getString("service_name"), rs.getString("ecosystem"),
                        rs.getString("package_name"), rs.getString("package_version"), rs.getString("mode"),
                        rs.getString("status"), rs.getString("reason"), DbTimes.instant(rs, "created_at"),
                        DbTimes.instant(rs, "updated_at"), DbTimes.instant(rs, "expires_at")))
                .list();
    }

    /**
     * A permanent BLOCKED verdict.
     */
    public record BlockedVerdict(String service, String ecosystem, String packageName, String version,
                                 @Nullable String reason, @Nullable Instant createdAt) {
    }

    public List<BlockedVerdict> blockedVerdicts(@Nullable String ecosystem, @Nullable String packageFilter, int limit) {
        SqlWhere where = new SqlWhere().andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        if (packageFilter != null && !packageFilter.isBlank()) {
            where.and("package_name ILIKE :pkg", "pkg", SqlWhere.contains(packageFilter));
        }
        return where.bind(jdbc.sql("SELECT service_name, ecosystem, package_name, package_version, reason, created_at"
                        + " FROM external_validation_verdicts" + where.sql() + " ORDER BY created_at DESC LIMIT :limit"))
                .param("limit", limit)
                .query((rs, n) -> new BlockedVerdict(rs.getString("service_name"), rs.getString("ecosystem"),
                        rs.getString("package_name"), rs.getString("package_version"), rs.getString("reason"),
                        DbTimes.instant(rs, "created_at")))
                .list();
    }

    public List<BlockedVerdict> blockedVerdictsFor(String ecosystem, String packageName) {
        return jdbc.sql("SELECT service_name, ecosystem, package_name, package_version, reason, created_at"
                        + " FROM external_validation_verdicts WHERE ecosystem = :ecosystem AND package_name = :pkg"
                        + " ORDER BY created_at DESC LIMIT 100")
                .param("ecosystem", ecosystem)
                .param("pkg", packageName)
                .query((rs, n) -> new BlockedVerdict(rs.getString("service_name"), rs.getString("ecosystem"),
                        rs.getString("package_name"), rs.getString("package_version"), rs.getString("reason"),
                        DbTimes.instant(rs, "created_at")))
                .list();
    }

    /**
     * One exchange with an external validation service.
     */
    @SuppressWarnings("checkstyle:ParameterNumber")
    public record ValidationEvent(Instant occurredAt, String service, String mode, String event, @Nullable String verdict,
                                  @Nullable String reason, @Nullable String requestUrl, @Nullable Integer httpStatus,
                                  @Nullable Long durationMs, @Nullable String responseExcerpt, @Nullable String callerIp) {
    }

    /**
     * History of the validations of a package version, oldest first.
     */
    public List<ValidationEvent> events(String ecosystem, String packageName, String version, int limit) {
        return jdbc.sql("SELECT occurred_at, service_name, mode, event, verdict, reason, request_url, http_status, duration_ms,"
                        + " response_excerpt, caller_ip FROM external_validation_events"
                        + " WHERE ecosystem = :ecosystem AND package_name = :pkg AND package_version = :version"
                        + " ORDER BY occurred_at, id LIMIT :limit")
                .param("ecosystem", ecosystem)
                .param("pkg", packageName)
                .param("version", version)
                .param("limit", limit)
                .query((rs, n) -> new ValidationEvent(rs.getTimestamp("occurred_at").toInstant(), rs.getString("service_name"),
                        rs.getString("mode"), rs.getString("event"), rs.getString("verdict"), rs.getString("reason"),
                        rs.getString("request_url"), rs.getObject("http_status", Integer.class), DbTimes.longOrNull(rs, "duration_ms"),
                        rs.getString("response_excerpt"), rs.getString("caller_ip")))
                .list();
    }

    /**
     * Rejected callbacks, newest first : unknown token, invalid key, already resolved, unsupported verdict.
     */
    public List<ValidationEvent> rejectedCallbacks(int limit) {
        return jdbc.sql("SELECT occurred_at, service_name, mode, event, verdict,"
                        + " COALESCE(reason, '') || CASE WHEN package_name IS NULL THEN ''"
                        + " ELSE ' — ' || ecosystem || ':' || package_name || '@' || package_version END AS reason,"
                        + " request_url, http_status, duration_ms, response_excerpt, caller_ip"
                        + " FROM external_validation_events WHERE event = 'CALLBACK_REJECTED' ORDER BY occurred_at DESC LIMIT :limit")
                .param("limit", limit)
                .query((rs, n) -> new ValidationEvent(rs.getTimestamp("occurred_at").toInstant(), rs.getString("service_name"),
                        rs.getString("mode"), rs.getString("event"), rs.getString("verdict"), rs.getString("reason"),
                        rs.getString("request_url"), null, null, rs.getString("response_excerpt"), rs.getString("caller_ip")))
                .list();
    }
}
