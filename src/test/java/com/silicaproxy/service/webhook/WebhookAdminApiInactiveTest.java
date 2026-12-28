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
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import static org.assertj.core.api.Assertions.assertThat;

/** One API switched off, the other not subscribed to the downloads found dangerous. */
@TestPropertySource(properties = {"silicaproxy.webhooks.endpoints.quiet.enabled=false",
        "silicaproxy.webhooks.endpoints.all.danger-already-downloaded=false"})
class WebhookAdminApiInactiveTest extends WebhookIntegrationTestSupport {

    @LocalServerPort
    private int port;

    private final RestClient restClient = RestClient.create();

    @Test
    void theEventsOfAnApiSwitchedOffAreNotPutBackInTheQueue() {
        jdbcClient.sql("INSERT INTO webhook_deliveries (event_id, endpoint, event_type, payload, status)"
                + " VALUES (gen_random_uuid(), 'quiet', 'DANGER_ALREADY_DOWNLOADED', '{}', 'FAILED')").update();

        ResponseEntity<String> refused = retry("quiet");

        assertThat(refused.getStatusCode().value()).isEqualTo(409);
        assertThat(refused.getBody()).contains("'quiet' is not active");
        assertThat(jdbcClient.sql("SELECT status FROM webhook_deliveries").query(String.class).single()).isEqualTo("FAILED");
    }

    @Test
    void theAnalysisOfTheDownloadsIsReportedAsInactive() {
        JsonNode analysis = objectMapper.readTree(restClient.get()
                .uri("http://localhost:" + port + "/api/admin/downloads/dangerous").retrieve().body(String.class)).get("analysis");

        assertThat(analysis.get("active").asBoolean()).isFalse();
        assertThat(analysis.get("inactiveReason").asString()).isEqualTo("NO_SUBSCRIBED_API");
    }

    private ResponseEntity<String> retry(String endpoint) {
        return restClient.post().uri("http://localhost:" + port + "/api/webhooks/deliveries/retry?endpoint=" + endpoint)
                .retrieve().onStatus(status -> true, (request, response) -> { }).toEntity(String.class);
    }
}
