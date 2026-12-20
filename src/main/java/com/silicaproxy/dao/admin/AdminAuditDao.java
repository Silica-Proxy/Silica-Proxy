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
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import io.micrometer.core.annotation.Timed;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Read-only queries on {@code proxy_audit_logs}. Every query carries a time bound so PostgreSQL only
 * scans the monthly partitions it needs.
 */
@Repository
@Timed(value = "silicaproxy.dao.admin.audit", description = "Duration of the admin read queries on audit data")
public class AdminAuditDao {

    private static final String COLUMNS = "id, timestamp, package_name, package_version, ecosystem, decision_source, verdict,"
            + " reason, execution_time_ms, full_url, client_ip, user_agent, client_id, v_event, v_verdict, v_service, v_at";

    // For a 429 answered while an external validation was running (or could not run), the first
    // result that followed : callback, verdict in the acknowledgment, sync result, expiry or failed
    // trigger. The trigger of the request itself is written just before its audit row, hence the margin.
    private static final String FROM = " FROM proxy_audit_logs LEFT JOIN LATERAL ("
            + "SELECT e.event AS v_event, e.verdict AS v_verdict, e.service_name AS v_service, e.occurred_at AS v_at"
            + " FROM external_validation_events e"
            + " WHERE proxy_audit_logs.decision_source IN ('EXTERNAL_VALIDATION_PENDING', 'EXTERNAL_VALIDATION_UNAVAILABLE')"
            + " AND e.package_name = proxy_audit_logs.package_name AND e.ecosystem = proxy_audit_logs.ecosystem"
            + " AND e.package_version = proxy_audit_logs.package_version"
            + " AND e.event IN ('CALLBACK', 'ACK_VERDICT', 'SYNC_RESULT', 'TIMEOUT', 'TRIGGER_ERROR')"
            + " AND e.occurred_at >= proxy_audit_logs.timestamp - INTERVAL '10 seconds'"
            + " ORDER BY e.occurred_at LIMIT 1) validation ON true";

    private static final RowMapper<AuditRow> ROW_MAPPER = AdminAuditDao::mapRow;

    private final JdbcClient jdbc;

    public AdminAuditDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * One audited decision.
     */
    public record AuditRow(
            long id,
            Instant timestamp,
            String packageName,
            String packageVersion,
            String ecosystem,
            String decisionSource,
            String verdict,
            @Nullable String reason,
            int executionTimeMs,
            String fullUrl,
            @Nullable String clientIp,
            @Nullable String userAgent,
            @Nullable String clientId,
            @Nullable String validationEvent,
            @Nullable String validationVerdict,
            @Nullable String validationService,
            @Nullable Instant validationAt) {

        public boolean retryLater() {
            return DecisionSources.retryLater(verdict, decisionSource);
        }

        public String client() {
            if (clientId != null && !clientId.isBlank()) {
                return clientId;
            }
            return clientIp == null ? "" : clientIp;
        }
    }

    /**
     * Filters of the decision explorer. Text filters are "contains", case-insensitive.
     */
    public record AuditFilter(
            Instant from,
            Instant to,
            @Nullable String verdict,
            @Nullable String decisionSource,
            @Nullable String ecosystem,
            @Nullable String packageName,
            @Nullable String version,
            @Nullable String client) {

        public static AuditFilter between(Instant from, Instant to) {
            return new AuditFilter(from, to, null, null, null, null, null, null);
        }

        SqlWhere where() {
            SqlWhere where = new SqlWhere()
                    .and("timestamp >= :from", "from", Timestamp.from(from))
                    .and("timestamp < :to", "to", Timestamp.from(to))
                    .andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem)
                    .andIfPresent("decision_source = :source", "source", decisionSource)
                    .andIfPresent("package_version = :version", "version", version);
            if ("RETRY".equals(verdict)) {
                where.and(DecisionSources.SQL_RETRY_LATER);
            } else if ("BLOCK".equals(verdict)) {
                where.and(DecisionSources.SQL_BLOCKED);
            } else if ("WOULD_BLOCK".equals(verdict)) {
                where.and(DecisionSources.SQL_WOULD_BLOCK);
            } else if ("WOULD_RETRY".equals(verdict)) {
                where.and(DecisionSources.SQL_WOULD_RETRY);
            } else {
                where.andIfPresent("verdict = :verdict", "verdict", verdict);
            }
            if (packageName != null && !packageName.isBlank()) {
                // "=name" asks for an exact match (links from the dashboard and the package page).
                if (packageName.startsWith("=")) {
                    where.and("package_name = :pkg", "pkg", packageName.substring(1).strip());
                } else {
                    where.and("package_name ILIKE :pkg", "pkg", SqlWhere.contains(packageName));
                }
            }
            if (client != null && !client.isBlank()) {
                where.and("(client_ip ILIKE :client OR client_id ILIKE :client)", "client", SqlWhere.contains(client));
            }
            return where;
        }
    }

    /**
     * Keyset position : the (timestamp, id) of the last row of the previous page, formatted as
     * {@code <epoch microseconds>_<id>}.
     */
    public record Cursor(Instant timestamp, long id) {

        public static @Nullable Cursor parse(@Nullable String value) {
            if (value == null || value.isBlank()) {
                return null;
            }
            String[] parts = value.split("_", 2);
            if (parts.length != 2) {
                return null;
            }
            try {
                long micros = Long.parseLong(parts[0]);
                return new Cursor(Instant.ofEpochSecond(Math.floorDiv(micros, 1_000_000L), Math.floorMod(micros, 1_000_000L) * 1000L),
                        Long.parseLong(parts[1]));
            } catch (NumberFormatException e) {
                return null;
            }
        }

        public String format() {
            // Microseconds : PostgreSQL's timestamp precision, so a cursor never skips or repeats a row.
            return (timestamp.getEpochSecond() * 1_000_000L + timestamp.getNano() / 1000) + "_" + id;
        }

        public static Cursor of(AuditRow row) {
            return new Cursor(row.timestamp(), row.id());
        }
    }

    public List<AuditRow> search(AuditFilter filter, @Nullable Cursor before, int limit) {
        SqlWhere where = filter.where();
        if (before != null) {
            where.and("(timestamp, id) < (:cursorTs, :cursorId)")
                    .param("cursorTs", Timestamp.from(before.timestamp()))
                    .param("cursorId", before.id());
        }
        String sql = "SELECT " + COLUMNS + FROM + where.sql()
                + " ORDER BY timestamp DESC, id DESC LIMIT :limit";
        return where.bind(jdbc.sql(sql)).param("limit", limit).query(ROW_MAPPER).list();
    }

    /**
     * Rows newer than {@code after}, newest first : feeds the "live" mode of the explorer.
     */
    public List<AuditRow> newerThan(AuditFilter filter, Cursor after, int limit) {
        SqlWhere where = filter.where()
                .and("(timestamp, id) > (:cursorTs, :cursorId)")
                .param("cursorTs", Timestamp.from(after.timestamp()))
                .param("cursorId", after.id());
        String sql = "SELECT " + COLUMNS + FROM + where.sql()
                + " ORDER BY timestamp DESC, id DESC LIMIT :limit";
        return where.bind(jdbc.sql(sql)).param("limit", limit).query(ROW_MAPPER).list();
    }

    public Optional<AuditRow> find(long id, Instant timestamp) {
        // The timestamp is part of the key : it lets PostgreSQL prune to a single partition.
        return jdbc.sql("SELECT " + COLUMNS + FROM + " WHERE id = :id AND timestamp = :ts")
                .param("id", id)
                .param("ts", Timestamp.from(timestamp))
                .query(ROW_MAPPER)
                .optional();
    }

    /**
     * Streams up to {@code max} rows, newest first, without loading them all in memory (CSV export).
     */
    public void stream(AuditFilter filter, int max, Consumer<AuditRow> consumer) {
        SqlWhere where = filter.where();
        String sql = "SELECT " + COLUMNS + FROM + where.sql()
                + " ORDER BY timestamp DESC, id DESC LIMIT :limit";
        try (var rows = where.bind(jdbc.sql(sql)).param("limit", max).withFetchSize(1000).query(ROW_MAPPER).stream()) {
            rows.forEach(consumer);
        }
    }

    // ── Aggregates ──────────────────────────────────────────────────────────────────────────

    /**
     * Number of decisions by kind over a window. {@code wouldBlock} and {@code wouldRetry} were let through
     * by the observation mode, and would have been answered 403 and 429.
     */
    public record Totals(long total, long allowed, long blocked, long retryLater, long wouldBlock, long wouldRetry,
                         double avgMs, double p95Ms) {

        public double blockedPercent() {
            return total == 0 ? 0 : 100.0 * blocked / total;
        }
    }

    public Totals totals(Instant from, Instant to, @Nullable String ecosystem) {
        SqlWhere where = AuditFilter.between(from, to).where().andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        String sql = "SELECT count(*) AS total,"
                + " count(*) FILTER (WHERE verdict = 'ALLOW') AS allowed,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_BLOCKED + ") AS blocked,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_RETRY_LATER + ") AS retry_later,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_WOULD_BLOCK + ") AS would_block,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_WOULD_RETRY + ") AS would_retry,"
                + " COALESCE(avg(execution_time_ms), 0) AS avg_ms,"
                + " COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY execution_time_ms), 0) AS p95_ms"
                + " FROM proxy_audit_logs" + where.sql();
        return where.bind(jdbc.sql(sql)).query((rs, n) -> new Totals(
                rs.getLong("total"), rs.getLong("allowed"), rs.getLong("blocked"), rs.getLong("retry_later"),
                rs.getLong("would_block"), rs.getLong("would_retry"),
                rs.getDouble("avg_ms"), rs.getDouble("p95_ms"))).single();
    }

    /**
     * Decisions of one time bucket.
     */
    public record Bucket(Instant start, long allowed, long blocked, long retryLater, long wouldBlock) {
    }

    public List<Bucket> timeSeries(Instant from, Instant to, @Nullable String ecosystem, String unit) {
        if (!List.of("minute", "hour", "day").contains(unit)) {
            throw new IllegalArgumentException("Unsupported bucket unit " + unit);
        }
        SqlWhere where = AuditFilter.between(from, to).where().andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        String sql = "SELECT date_trunc('" + unit + "', timestamp) AS bucket,"
                + " count(*) FILTER (WHERE verdict = 'ALLOW') AS allowed,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_BLOCKED + ") AS blocked,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_RETRY_LATER + ") AS retry_later,"
                + " count(*) FILTER (WHERE " + DecisionSources.SQL_WOULD_BLOCK + ") AS would_block"
                + " FROM proxy_audit_logs" + where.sql() + " GROUP BY bucket ORDER BY bucket";
        return where.bind(jdbc.sql(sql)).query((rs, n) -> new Bucket(
                rs.getTimestamp("bucket").toInstant(), rs.getLong("allowed"), rs.getLong("blocked"), rs.getLong("retry_later"),
                rs.getLong("would_block")))
                .list();
    }

    /**
     * A label and its number of occurrences.
     */
    public record Count(String key, String detail, long count) {
    }

    public List<Count> blocksBySource(Instant from, Instant to, @Nullable String ecosystem) {
        return countBySource("verdict = 'BLOCK'", from, to, ecosystem);
    }

    /** Decisions let through by the observation mode, by the check that would have blocked them. */
    public List<Count> wouldBlocksBySource(Instant from, Instant to, @Nullable String ecosystem) {
        return countBySource("verdict = 'WOULD_BLOCK'", from, to, ecosystem);
    }

    private List<Count> countBySource(String condition, Instant from, Instant to, @Nullable String ecosystem) {
        SqlWhere where = AuditFilter.between(from, to).where()
                .and(condition)
                .andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        String sql = "SELECT decision_source AS key, '' AS detail, count(*) AS n FROM proxy_audit_logs" + where.sql()
                + " GROUP BY decision_source ORDER BY n DESC";
        return where.bind(jdbc.sql(sql)).query(AdminAuditDao::mapCount).list();
    }

    public List<Count> topBlockedPackages(Instant from, Instant to, @Nullable String ecosystem, int limit) {
        return topPackages(DecisionSources.SQL_BLOCKED, from, to, ecosystem, limit);
    }

    public List<Count> topWouldBlockPackages(Instant from, Instant to, @Nullable String ecosystem, int limit) {
        return topPackages(DecisionSources.SQL_WOULD_BLOCK, from, to, ecosystem, limit);
    }

    private List<Count> topPackages(String condition, Instant from, Instant to, @Nullable String ecosystem, int limit) {
        SqlWhere where = AuditFilter.between(from, to).where()
                .and(condition)
                .andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        String sql = "SELECT package_name AS key, ecosystem AS detail, count(*) AS n FROM proxy_audit_logs" + where.sql()
                + " GROUP BY package_name, ecosystem ORDER BY n DESC LIMIT :limit";
        return where.bind(jdbc.sql(sql)).param("limit", limit).query(AdminAuditDao::mapCount).list();
    }

    public List<Count> topBlockedClients(Instant from, Instant to, @Nullable String ecosystem, int limit) {
        SqlWhere where = AuditFilter.between(from, to).where()
                .and(DecisionSources.SQL_BLOCKED)
                .andIfPresent("ecosystem = :ecosystem", "ecosystem", ecosystem);
        String sql = "SELECT COALESCE(NULLIF(client_id, ''), client_ip, 'inconnu') AS key,"
                + " COALESCE(max(client_ip), '') AS detail, count(*) AS n FROM proxy_audit_logs" + where.sql()
                + " GROUP BY 1 ORDER BY n DESC LIMIT :limit";
        return where.bind(jdbc.sql(sql)).param("limit", limit).query(AdminAuditDao::mapCount).list();
    }

    // ── Per package ─────────────────────────────────────────────────────────────────────────

    /**
     * A version of a package seen by the proxy, with its latest decision.
     */
    public record VersionSeen(String version, long hits, Instant lastSeen, String lastVerdict, String lastSource,
                              @Nullable String lastReason) {

        public boolean retryLater() {
            return DecisionSources.retryLater(lastVerdict, lastSource);
        }
    }

    public List<VersionSeen> versionsSeen(String ecosystem, String packageName, Instant from, int limit) {
        String sql = "SELECT package_version, count(*) AS hits, max(timestamp) AS last_seen,"
                + " (array_agg(verdict ORDER BY timestamp DESC))[1] AS last_verdict,"
                + " (array_agg(decision_source ORDER BY timestamp DESC))[1] AS last_source,"
                + " (array_agg(reason ORDER BY timestamp DESC))[1] AS last_reason"
                + " FROM proxy_audit_logs WHERE ecosystem = :ecosystem AND package_name = :pkg AND timestamp >= :from"
                + " GROUP BY package_version ORDER BY last_seen DESC LIMIT :limit";
        return jdbc.sql(sql)
                .param("ecosystem", ecosystem)
                .param("pkg", packageName)
                .param("from", Timestamp.from(from))
                .param("limit", limit)
                .query((rs, n) -> new VersionSeen(rs.getString("package_version"), rs.getLong("hits"),
                        rs.getTimestamp("last_seen").toInstant(), rs.getString("last_verdict"), rs.getString("last_source"),
                        rs.getString("last_reason")))
                .list();
    }

    /**
     * A distinct package version seen in a window, used to replay simulated policies.
     */
    public record DistinctDecision(String packageName, String version, String lastVerdict, String lastSource, long hits,
                                   List<String> clients) {

        public DistinctDecision {
            clients = List.copyOf(clients);
        }
    }

    /**
     * Distinct package versions of one ecosystem whose name matches one of the SQL LIKE patterns,
     * most requested first.
     */
    public List<DistinctDecision> distinctDecisions(Instant from, Instant to, String ecosystem, List<String> likePatterns,
                                                    int limit) {
        if (likePatterns.isEmpty()) {
            return List.of();
        }
        String sql = "SELECT package_name, package_version, count(*) AS hits,"
                + " (array_agg(verdict ORDER BY timestamp DESC))[1] AS last_verdict,"
                + " (array_agg(decision_source ORDER BY timestamp DESC))[1] AS last_source,"
                + " (array_agg(DISTINCT COALESCE(NULLIF(client_id, ''), client_ip, 'inconnu')))[1 : 5] AS clients"
                + " FROM proxy_audit_logs WHERE timestamp >= :from AND timestamp < :to AND ecosystem = :ecosystem"
                + " AND package_name LIKE ANY (ARRAY[:patterns]::text[])"
                + " GROUP BY package_name, package_version ORDER BY hits DESC LIMIT :limit";
        return jdbc.sql(sql)
                .param("from", Timestamp.from(from))
                .param("to", Timestamp.from(to))
                .param("ecosystem", ecosystem)
                .param("patterns", likePatterns)
                .param("limit", limit)
                .query((rs, n) -> new DistinctDecision(rs.getString("package_name"), rs.getString("package_version"),
                        rs.getString("last_verdict"), rs.getString("last_source"), rs.getLong("hits"),
                        Arrays.asList((String[]) rs.getArray("clients").getArray())))
                .list();
    }

    private static Count mapCount(ResultSet rs, int rowNum) throws SQLException {
        return new Count(rs.getString("key"), rs.getString("detail"), rs.getLong("n"));
    }

    private static AuditRow mapRow(ResultSet rs, int rowNum) throws SQLException {
        return new AuditRow(
                rs.getLong("id"),
                rs.getTimestamp("timestamp").toInstant(),
                rs.getString("package_name"),
                rs.getString("package_version"),
                rs.getString("ecosystem"),
                rs.getString("decision_source"),
                rs.getString("verdict"),
                rs.getString("reason"),
                rs.getInt("execution_time_ms"),
                rs.getString("full_url"),
                rs.getString("client_ip"),
                rs.getString("user_agent"),
                rs.getString("client_id"),
                rs.getString("v_event"),
                rs.getString("v_verdict"),
                rs.getString("v_service"),
                DbTimes.instant(rs, "v_at"));
    }
}
