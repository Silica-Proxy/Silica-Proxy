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

import com.silicaproxy.dao.client.ExternalValidationClient;
import io.micrometer.core.annotation.Timed;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;

/**
 * Append-only history of the external validation exchanges ({@code external_validation_events}).
 * Written off the request path by {@link com.silicaproxy.service.decision.ExternalValidationHistory};
 * a failed insert is logged and never changes the decision.
 */
@Repository
@NullMarked
public class ExternalValidationEventDao {

    public static final String TRIGGERED = "TRIGGERED";
    public static final String TRIGGER_ERROR = "TRIGGER_ERROR";
    public static final String ACK_VERDICT = "ACK_VERDICT";
    public static final String CALLBACK = "CALLBACK";
    public static final String CALLBACK_REJECTED = "CALLBACK_REJECTED";
    public static final String SYNC_RESULT = "SYNC_RESULT";
    public static final String TIMEOUT = "TIMEOUT";

    static final int RETENTION_DAYS = 90;
    // Free text may come from a service response or a callback body : bounded whatever its origin.
    static final int MAX_TEXT = 1024;
    static final int MAX_URL = 2048;

    private static final Logger LOG = LoggerFactory.getLogger(ExternalValidationEventDao.class);

    private final JdbcClient jdbcClient;

    public ExternalValidationEventDao(JdbcClient jdbcClient) {
        this.jdbcClient = jdbcClient;
    }

    /**
     * Diagnostics of the call (or callback) behind an event; every field is optional.
     */
    public record Details(@Nullable String requestUrl, @Nullable Integer httpStatus, @Nullable Long durationMs,
                          @Nullable String responseExcerpt, @Nullable String callerIp) {

        public static final Details NONE = new Details(null, null, null, null, null);

        public static Details of(ExternalValidationClient.CallDiagnostics call) {
            return new Details(call.requestUrl(), call.httpStatus(), call.durationMs(), call.responseExcerpt(), null);
        }

        public static Details fromCaller(@Nullable String callerIp) {
            return new Details(null, null, null, null, callerIp);
        }
    }

    @Timed(value = "silicaproxy.dao.extvalidation.events.record",
            description = "Duration of recording an external validation event",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    @SuppressWarnings("checkstyle:ParameterNumber")
    public void record(Instant occurredAt, String serviceName, @Nullable String packageName, @Nullable String ecosystem,
                       @Nullable String packageVersion, String mode, String event, @Nullable String verdict,
                       @Nullable String reason, Details details) {
        try {
            jdbcClient.sql("""
                    INSERT INTO external_validation_events
                        (occurred_at, service_name, package_name, ecosystem, package_version, mode, event, verdict, reason,
                         request_url, http_status, duration_ms, response_excerpt, caller_ip)
                    VALUES (:occurredAt, :serviceName, :packageName, :ecosystem, :packageVersion, :mode, :event, :verdict, :reason,
                            :requestUrl, :httpStatus, :durationMs, :responseExcerpt, :callerIp)
                    """)
                    .param("occurredAt", Timestamp.from(occurredAt))
                    .param("serviceName", serviceName)
                    .param("packageName", packageName)
                    .param("ecosystem", ecosystem)
                    .param("packageVersion", packageVersion)
                    .param("mode", mode)
                    .param("event", event)
                    .param("verdict", truncate(verdict, 20))
                    .param("reason", truncate(reason, MAX_TEXT))
                    .param("requestUrl", truncate(details.requestUrl(), MAX_URL))
                    .param("httpStatus", details.httpStatus())
                    .param("durationMs", details.durationMs() == null ? null : (int) Math.min(Integer.MAX_VALUE, details.durationMs()))
                    .param("responseExcerpt", truncate(details.responseExcerpt(), MAX_TEXT + 1))
                    .param("callerIp", truncate(details.callerIp(), 64))
                    .update();
        } catch (DataAccessException e) {
            LOG.warn("Could not record external validation event {} of {} for {}/{}@{}: {}",
                    event, serviceName, ecosystem, packageName, packageVersion, e.getMessage());
        }
    }

    @Timed(value = "silicaproxy.dao.extvalidation.events.purge",
            description = "Duration of purging old external validation events",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public int deleteOlderThanRetention() {
        return jdbcClient.sql("DELETE FROM external_validation_events WHERE occurred_at < CURRENT_TIMESTAMP - make_interval(days => :days)")
                .param("days", RETENTION_DAYS)
                .update();
    }

    // A rejected callback may carry anything : bounded to the column sizes rather than failing the insert.
    private static @Nullable String truncate(@Nullable String value, int max) {
        return value == null || value.length() <= max ? value : value.substring(0, max);
    }
}
