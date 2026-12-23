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

import com.silicaproxy.model.dto.WebhookEventType;
import io.micrometer.core.annotation.Timed;
import org.jspecify.annotations.NullMarked;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.time.Duration;
import java.util.List;
import java.util.UUID;

/** Events to send ({@code webhook_deliveries}) and last block sent per package ({@code webhook_block_state}). */
@Repository
@NullMarked
public class WebhookDeliveryDao {

    // Also the retention of webhook_block_state : repeat-blocked-after-minutes cannot exceed it.
    static final int RETENTION_DAYS = 30;

    private final JdbcClient jdbcClient;

    public WebhookDeliveryDao(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    /** An event for one API, already serialized. */
    public record NewDelivery(UUID eventId, String endpoint, WebhookEventType eventType, String payload) {
    }

    /** An event reserved by this instance ; {@code attempts} includes the one about to be made. */
    public record ClaimedDelivery(long id, UUID eventId, String eventType, String payload, int attempts) {
    }

    public void insert(NewDelivery delivery) {
        jdbcClient.sql("""
                INSERT INTO webhook_deliveries (event_id, endpoint, event_type, payload)
                VALUES (:eventId, :endpoint, :eventType, :payload)
                """)
                .param("eventId", delivery.eventId())
                .param("endpoint", delivery.endpoint())
                .param("eventType", delivery.eventType().name())
                .param("payload", delivery.payload())
                .update();
    }

    /**
     * Adds a block event unless the same one was already added less than {@code repeatAfterMinutes} ago. A single
     * statement : checking first, then inserting, lets two instances both send it.
     */
    @Timed(value = "silicaproxy.dao.webhook.insertblock", description = "Duration of adding a block event",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public boolean insertBlock(NewDelivery delivery, String packageKey, int repeatAfterMinutes) {
        return jdbcClient.sql("""
                WITH due AS (
                    INSERT INTO webhook_block_state AS state (endpoint, event_type, package_key, last_event_at)
                    VALUES (:endpoint, :eventType, :packageKey, CURRENT_TIMESTAMP)
                    ON CONFLICT (endpoint, event_type, package_key) DO UPDATE SET last_event_at = EXCLUDED.last_event_at
                    WHERE :repeatAfter = 0
                       OR state.last_event_at <= CURRENT_TIMESTAMP - make_interval(mins => :repeatAfter)
                    RETURNING 1
                )
                INSERT INTO webhook_deliveries (event_id, endpoint, event_type, payload)
                SELECT :eventId, :endpoint, :eventType, :payload FROM due
                """)
                .param("endpoint", delivery.endpoint())
                .param("eventType", delivery.eventType().name())
                .param("packageKey", packageKey)
                .param("repeatAfter", repeatAfterMinutes)
                .param("eventId", delivery.eventId())
                .param("payload", delivery.payload())
                .update() > 0;
    }

    /** Reserves the next events of an API : no other instance takes them before {@code lease} is over. */
    @Timed(value = "silicaproxy.dao.webhook.claim", description = "Duration of reserving events to send",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public List<ClaimedDelivery> claim(String endpoint, int limit, Duration lease) {
        return jdbcClient.sql("""
                UPDATE webhook_deliveries
                SET locked_until = CURRENT_TIMESTAMP + make_interval(secs => :leaseSeconds),
                    attempts = attempts + 1, updated_at = CURRENT_TIMESTAMP
                WHERE id IN (
                    SELECT id FROM webhook_deliveries
                    WHERE endpoint = :endpoint AND status = 'PENDING' AND next_attempt_at <= CURRENT_TIMESTAMP
                      AND (locked_until IS NULL OR locked_until < CURRENT_TIMESTAMP)
                    ORDER BY next_attempt_at, id
                    LIMIT :limit
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING id, event_id, event_type, payload, attempts
                """)
                .param("leaseSeconds", lease.toSeconds())
                .param("endpoint", endpoint)
                .param("limit", limit)
                .query(ClaimedDelivery.class)
                .list();
    }

    public void markSent(ClaimedDelivery delivery) {
        close(delivery, "SENT", "");
    }

    public void markFailed(ClaimedDelivery delivery, String error) {
        close(delivery, "FAILED", error);
    }

    public void markRetry(ClaimedDelivery delivery, String error, Duration delay) {
        jdbcClient.sql("""
                UPDATE webhook_deliveries
                SET next_attempt_at = CURRENT_TIMESTAMP + make_interval(secs => :delaySeconds), locked_until = NULL,
                    last_error = :error, updated_at = CURRENT_TIMESTAMP
                WHERE id = :id AND status = 'PENDING' AND attempts = :attempts
                """)
                .param("delaySeconds", delay.toSeconds())
                .param("error", error)
                .param("id", delivery.id())
                .param("attempts", delivery.attempts())
                .update();
    }

    // attempts : ignored if the reservation expired and another instance took the event meanwhile.
    private void close(ClaimedDelivery delivery, String status, String error) {
        jdbcClient.sql("""
                UPDATE webhook_deliveries
                SET status = :status, locked_until = NULL, last_error = NULLIF(:error, ''), updated_at = CURRENT_TIMESTAMP
                WHERE id = :id AND status = 'PENDING' AND attempts = :attempts
                """)
                .param("status", status)
                .param("error", error)
                .param("id", delivery.id())
                .param("attempts", delivery.attempts())
                .update();
    }

    public int deleteOlderThanRetention() {
        int deleted = 0;
        for (String table : List.of("webhook_deliveries WHERE created_at", "webhook_block_state WHERE last_event_at")) {
            deleted += jdbcClient.sql("DELETE FROM " + table + " < CURRENT_TIMESTAMP - make_interval(days => :days)")
                    .param("days", RETENTION_DAYS)
                    .update();
        }
        return deleted;
    }
}
