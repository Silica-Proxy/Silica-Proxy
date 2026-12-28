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

package com.silicaproxy.service.webhook;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.client.RestClient;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.Statement;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

/** The webhook retry has the limits of the admin API, and shares its slots. */
@TestPropertySource(properties = {
        "silicaproxy.admin-api.query-timeout-seconds=1",
        "silicaproxy.admin-api.max-concurrent-requests=1",
        "silicaproxy.admin-api.acquire-timeout-millis=200"})
class WebhookRetryLimitsTest extends WebhookIntegrationTestSupport {

    private static final String RETRY = "/api/webhooks/deliveries/retry?endpoint=all";

    @LocalServerPort
    private int port;

    @Autowired
    private DataSource dataSource;

    private final RestClient restClient = RestClient.create();

    @Test
    void aSlowRetryIsCancelledAndOtherRequestsAreRefusedMeanwhile() throws Exception {
        jdbcClient.sql("INSERT INTO webhook_deliveries (event_id, endpoint, event_type, payload, status, attempts)"
                + " VALUES (gen_random_uuid(), 'all', 'RULE_BLOCKED', '{}', 'FAILED', 10)").update();

        // The lock makes the update wait longer than its 1 s timeout (the pool's lock_timeout is 5 s).
        try (Connection locker = dataSource.getConnection()) {
            locker.setAutoCommit(false);
            try (Statement statement = locker.createStatement()) {
                statement.execute("LOCK TABLE webhook_deliveries IN ACCESS EXCLUSIVE MODE");
            }
            CompletableFuture<ResponseEntity<String>> slow = CompletableFuture.supplyAsync(() -> call(HttpMethod.POST, RETRY));
            Thread.sleep(300);

            // The only slot is taken, for a second retry as for an admin read.
            ResponseEntity<String> refused = call(HttpMethod.POST, RETRY);
            assertThat(refused.getStatusCode().value()).isEqualTo(429);
            assertThat(refused.getHeaders().getFirst("Retry-After")).isEqualTo("2");
            assertThat(call(HttpMethod.GET, "/api/admin/sync/locks").getStatusCode().value()).isEqualTo(429);

            ResponseEntity<String> cancelled = slow.get();
            assertThat(cancelled.getStatusCode().value()).isEqualTo(503);
            assertThat(cancelled.getBody()).contains("nothing was changed");
            locker.rollback();
        }
        assertThat(status()).isEqualTo("FAILED");

        // The slot was released : the same retry now goes through.
        assertThat(call(HttpMethod.POST, RETRY).getStatusCode().value()).isEqualTo(200);
        assertThat(status()).isEqualTo("PENDING");
    }

    private String status() {
        return jdbcClient.sql("SELECT status FROM webhook_deliveries").query(String.class).single();
    }

    private ResponseEntity<String> call(HttpMethod method, String path) {
        return restClient.method(method).uri("http://localhost:" + port + path).retrieve()
                .onStatus(status -> true, (request, response) -> { }).toEntity(String.class);
    }
}
