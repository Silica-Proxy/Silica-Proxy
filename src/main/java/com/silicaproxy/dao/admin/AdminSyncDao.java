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
import java.util.Optional;

/**
 * Synchronization jobs ({@code sync_status}, {@code sync_run_history}) and scheduler locks ({@code shedlock}).
 */
@Repository
@Timed(value = "silicaproxy.dao.admin.sync", description = "Duration of the admin read queries on sync data")
public class AdminSyncDao {

    // Same expression as the proxy's ShedLock provider (usingDbTime), so "held" means the same thing.
    private static final String SHEDLOCK_NOW = "timezone('utc', CURRENT_TIMESTAMP)";

    private final JdbcClient jdbc;

    public AdminSyncDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /**
     * Current state of a job, as written by the proxy.
     */
    public record JobRow(String jobId, String status, @Nullable Instant lastStartTime, @Nullable Instant lastEndTime,
                         @Nullable Long durationMs, @Nullable String errorMessage, long itemsProcessed,
                         @Nullable Long itemsTotal, @Nullable Instant nextRunTime, @Nullable String lockName,
                         boolean lockHeld) {

        /**
         * A RUNNING row only means running while its lock is held; otherwise the proxy died mid-run.
         */
        public String effectiveStatus() {
            return "RUNNING".equals(status) && lockName != null && !lockHeld ? "ORPHANED" : status;
        }
    }

    public List<JobRow> jobs() {
        return jdbc.sql("SELECT s.job_id, s.status, s.last_start_time, s.last_end_time, s.duration_ms, s.error_message,"
                        + " s.items_processed, s.items_total, s.next_run_time, s.lock_name,"
                        + " COALESCE(l.lock_until > " + SHEDLOCK_NOW + ", false) AS lock_held"
                        + " FROM sync_status s LEFT JOIN shedlock l ON l.name = s.lock_name ORDER BY s.job_id")
                .query((rs, n) -> new JobRow(rs.getString("job_id"), rs.getString("status"),
                        DbTimes.instant(rs, "last_start_time"), DbTimes.instant(rs, "last_end_time"),
                        DbTimes.longOrNull(rs, "duration_ms"), rs.getString("error_message"), rs.getLong("items_processed"),
                        DbTimes.longOrNull(rs, "items_total"), DbTimes.instant(rs, "next_run_time"),
                        rs.getString("lock_name"), rs.getBoolean("lock_held")))
                .list();
    }

    public Optional<JobRow> job(String jobId) {
        return jobs().stream().filter(j -> j.jobId().equals(jobId)).findFirst();
    }

    /**
     * One past run of a job.
     */
    public record RunRow(long id, String jobId, String syncType, @Nullable String ecosystem, @Nullable String sourceUrl,
                         Instant startedAt, @Nullable Instant endedAt, @Nullable Long durationMs, String status,
                         long discovered, long created, long updated, long skipped, long failed,
                         @Nullable String watermarkFrom, @Nullable String watermarkTo, @Nullable String errorMessage) {
    }

    public List<RunRow> runs(@Nullable String jobId, int limit) {
        SqlWhere where = new SqlWhere().andIfPresent("job_id = :job", "job", jobId);
        return where.bind(jdbc.sql("SELECT id, job_id, sync_type, ecosystem, source_url, started_at, ended_at, duration_ms,"
                        + " status, items_discovered, items_new, items_updated, items_skipped, items_failed,"
                        + " watermark_from::text AS wm_from, watermark_to::text AS wm_to, error_message"
                        + " FROM sync_run_history" + where.sql() + " ORDER BY started_at DESC LIMIT :limit"))
                .param("limit", limit)
                .query((rs, n) -> new RunRow(rs.getLong("id"), rs.getString("job_id"), rs.getString("sync_type"),
                        rs.getString("ecosystem"), rs.getString("source_url"), rs.getTimestamp("started_at").toInstant(),
                        DbTimes.instant(rs, "ended_at"), DbTimes.longOrNull(rs, "duration_ms"), rs.getString("status"),
                        rs.getLong("items_discovered"), rs.getLong("items_new"), rs.getLong("items_updated"),
                        rs.getLong("items_skipped"), rs.getLong("items_failed"), rs.getString("wm_from"),
                        rs.getString("wm_to"), rs.getString("error_message")))
                .list();
    }

    /**
     * A ShedLock lock.
     */
    public record LockRow(String name, @Nullable Instant lockUntil, @Nullable Instant lockedAt, @Nullable String lockedBy,
                          boolean held) {
    }

    public List<LockRow> locks() {
        return jdbc.sql("SELECT name, lock_until, locked_at, locked_by, lock_until > " + SHEDLOCK_NOW + " AS held"
                        + " FROM shedlock ORDER BY name")
                .query((rs, n) -> new LockRow(rs.getString("name"), DbTimes.instant(rs, "lock_until"),
                        DbTimes.instant(rs, "locked_at"), rs.getString("locked_by"), rs.getBoolean("held")))
                .list();
    }
}
