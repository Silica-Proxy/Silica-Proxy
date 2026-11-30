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

package com.silicaproxy.controller.admin;

import com.silicaproxy.BaseIntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.client.RestClient;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.Statement;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The admin API never starves the proxy decisions : its queries are cancelled past their timeout
 * (503) and the requests in progress are capped (429).
 */
@TestPropertySource(properties = {
        "silicaproxy.admin-api.query-timeout-seconds=1",
        "silicaproxy.admin-api.max-concurrent-requests=1",
        "silicaproxy.admin-api.acquire-timeout-millis=200"})
class AdminApiLimitsTest extends BaseIntegrationTest {

    @LocalServerPort
    private int port;

    @Autowired
    private DataSource dataSource;

    private final RestClient restClient = RestClient.create();

    private ResponseEntity<String> get(String path) {
        return restClient.get().uri("http://localhost:" + port + path).retrieve()
                .onStatus(status -> true, (req, res) -> { })
                .toEntity(String.class);
    }

    @Test
    void aSlowQueryIsCancelledAndASecondRequestIsRefusedMeanwhile() throws Exception {
        // A lock held on company_policies makes the policies query wait longer than its 1 s timeout
        // (the pool's lock_timeout is 5 s, so the statement timeout fires first).
        try (Connection locker = dataSource.getConnection()) {
            locker.setAutoCommit(false);
            try (Statement statement = locker.createStatement()) {
                statement.execute("LOCK TABLE company_policies IN ACCESS EXCLUSIVE MODE");
            }
            CompletableFuture<ResponseEntity<String>> slow = CompletableFuture.supplyAsync(() -> get("/api/admin/policies"));
            Thread.sleep(300);

            // The only slot is taken by the slow request : refused after 200 ms, with Retry-After.
            ResponseEntity<String> refused = get("/api/admin/sync/locks");
            assertThat(refused.getStatusCode().value()).isEqualTo(429);
            assertThat(refused.getHeaders().getFirst("Retry-After")).isEqualTo("2");

            ResponseEntity<String> cancelled = slow.get();
            assertThat(cancelled.getStatusCode().value()).isEqualTo(503);
            assertThat(cancelled.getBody()).contains("narrow the time window");
            locker.rollback();
        }

        // The slot was released : the API answers again.
        assertThat(get("/api/admin/policies").getStatusCode().value()).isEqualTo(200);
    }
}
