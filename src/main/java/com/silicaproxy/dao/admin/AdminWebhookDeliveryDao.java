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

import com.silicaproxy.dao.admin.AdminAuditDao.Cursor;
import io.micrometer.core.annotation.Timed;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/** Read-only queries on the journal of the webhook events ({@code webhook_deliveries}). */
@Repository
@NullMarked
@Timed(value = "silicaproxy.dao.admin.webhookdeliveries", description = "Duration of the admin read queries on the webhook events")
public class AdminWebhookDeliveryDao {

    // next_attempt_at keeps its last value once the event is sent or given up : it means nothing then.
    private static final String COLUMNS = "id, event_id, endpoint, event_type, status, attempts,"
            + " CASE WHEN status = 'PENDING' THEN next_attempt_at END AS next_attempt_at, last_error, created_at, updated_at";

    private final JdbcClient jdbc;

    public AdminWebhookDeliveryDao(AdminDatabase database) {
        this.jdbc = database.jdbc();
    }

    /** An event for one API, without its payload ; {@code nextAttemptAt} is null unless the event is PENDING. */
    public record DeliveryRow(long id, String eventId, String endpoint, String eventType, String status, int attempts,
                              @Nullable Instant nextAttemptAt, @Nullable String lastError, Instant createdAt, Instant updatedAt) {
    }

    /** One event with the body sent, as a JSON text of up to 1 MB. */
    public record DeliveryDetail(DeliveryRow delivery, String payload) {
    }

    /** The window applies to the creation of the event. */
    public record DeliveryFilter(Instant from, Instant to, @Nullable String endpoint, @Nullable String status,
                                 @Nullable String eventType) {
    }

    /** Events matching the filter, newest first ; {@code before} is the position of the last row of the previous page. */
    public List<DeliveryRow> search(DeliveryFilter filter, @Nullable Cursor before, int limit) {
        SqlWhere where = new SqlWhere()
                .and("created_at >= :from", "from", Timestamp.from(filter.from()))
                .and("created_at < :to", "to", Timestamp.from(filter.to()))
                .andIfPresent("endpoint = :endpoint", "endpoint", filter.endpoint())
                .andIfPresent("status = :status", "status", filter.status())
                .andIfPresent("event_type = :eventType", "eventType", filter.eventType());
        if (before != null) {
            where.and("(created_at, id) < (:cursorTs, :cursorId)")
                    .param("cursorTs", Timestamp.from(before.timestamp()))
                    .param("cursorId", before.id());
        }
        String sql = "SELECT " + COLUMNS + " FROM webhook_deliveries" + where.sql()
                + " ORDER BY created_at DESC, id DESC LIMIT :limit";
        return where.bind(jdbc.sql(sql)).param("limit", limit).query(AdminWebhookDeliveryDao::mapRow).list();
    }

    /** Events of an API received ({@code sent}) or given up ({@code failed}), pending ones excluded. */
    public record DeliveryCounts(String endpoint, long sent, long failed) {
    }

    /** Counts by API of the events created in the window ; an API without any is absent. */
    public List<DeliveryCounts> countByEndpoint(Instant from, Instant to) {
        return jdbc.sql("""
                SELECT endpoint, count(*) FILTER (WHERE status = 'SENT') AS sent,
                       count(*) FILTER (WHERE status = 'FAILED') AS failed
                FROM webhook_deliveries
                WHERE created_at >= :from AND created_at < :to AND status IN ('SENT', 'FAILED')
                GROUP BY endpoint
                ORDER BY endpoint
                """)
                .param("from", Timestamp.from(from))
                .param("to", Timestamp.from(to))
                .query((rs, rowNum) -> new DeliveryCounts(rs.getString("endpoint"), rs.getLong("sent"), rs.getLong("failed")))
                .list();
    }

    public Optional<DeliveryDetail> find(long id) {
        return jdbc.sql("SELECT " + COLUMNS + ", payload FROM webhook_deliveries WHERE id = :id")
                .param("id", id)
                .query((rs, rowNum) -> new DeliveryDetail(mapRow(rs, rowNum), rs.getString("payload")))
                .optional();
    }

    private static DeliveryRow mapRow(ResultSet rs, int rowNum) throws SQLException {
        return new DeliveryRow(rs.getLong("id"), rs.getString("event_id"), rs.getString("endpoint"), rs.getString("event_type"),
                rs.getString("status"), rs.getInt("attempts"), DbTimes.instant(rs, "next_attempt_at"), rs.getString("last_error"),
                rs.getTimestamp("created_at").toInstant(), rs.getTimestamp("updated_at").toInstant());
    }
}
