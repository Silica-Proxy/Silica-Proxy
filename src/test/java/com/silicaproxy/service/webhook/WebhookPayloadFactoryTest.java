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

import com.silicaproxy.dao.webhook.WebhookDeliveryDao.NewDelivery;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.model.dto.WebhookEventType;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookPayloadFactoryTest {

    private final ObjectMapper mapper = JsonMapper.builder().build();
    private final WebhookPayloadFactory factory = new WebhookPayloadFactory(mapper);

    private static EventPackage pkg(String name, List<String> urls) {
        return new EventPackage("npm", name, "1.0.0", urls, DecisionSource.PUBLIC_VULN, null,
                List.of(new DecisionFinding(FindingType.VULNERABILITY, "OSV", "GHSA-é", null, 9.8, null)), null);
    }

    private List<NewDelivery> build(WebhookPayloadFactory with, boolean params, List<EventPackage> packages) {
        return with.build("purge", params, WebhookEventType.DANGER_ALREADY_DOWNLOADED, packages);
    }

    private static int bytes(NewDelivery delivery) {
        return delivery.payload().getBytes(StandardCharsets.UTF_8).length;
    }

    @Test
    void followsTheContract() {
        NewDelivery delivery = build(factory, false, List.of(pkg("a", List.of("https://r/a.tgz")))).getFirst();
        JsonNode json = mapper.readTree(delivery.payload());

        assertThat(json.path("schemaVersion").asString()).isEqualTo("1");
        assertThat(json.path("eventId").asString()).isEqualTo(delivery.eventId().toString());
        assertThat(json.path("occurredAt").asString()).matches("\\d{4}-\\d\\d-\\d\\dT.*Z");
        JsonNode pkg = json.path("packages").path(0);
        assertThat(pkg.has("comment")).isTrue();
        assertThat(pkg.path("comment").isNull()).isTrue();
        assertThat(pkg.has("downloads")).isFalse();
        JsonNode finding = pkg.path("findings").path(0);
        assertThat(finding.path("reason").asString()).isNotBlank();
        assertThat(finding.has("blockedUntil")).isTrue();
        assertThat(finding.path("blockedUntil").isNull()).isTrue();
    }

    @Test
    void urlParamsAndCredentialsAreRemoved() {
        List<EventPackage> packages = List.of(pkg("a", List.of("https://u:p@r/a.tgz?token=1", "https://r/a.tgz?token=2")));

        assertThat(build(factory, false, packages).getFirst().payload()).contains("[\"https://r/a.tgz\"]");
        assertThat(build(factory, true, packages).getFirst().payload())
                .contains("https://r/a.tgz?token=1", "https://r/a.tgz?token=2").doesNotContain("u:p@");
    }

    @Test
    void atMostOneHundredPackagesPerCall() {
        List<EventPackage> packages = IntStream.range(0, 201).mapToObj(i -> pkg("p" + i, List.of())).toList();

        List<NewDelivery> deliveries = build(factory, false, packages);

        assertThat(deliveries).extracting(d -> mapper.readTree(d.payload()).path("packages").size()).containsExactly(100, 100, 1);
        assertThat(deliveries).extracting(NewDelivery::eventId).doesNotHaveDuplicates();
    }

    @Test
    void neverExceedsTheSizeLimitAndLosesNoPackage() {
        List<EventPackage> packages = IntStream.range(0, 50).mapToObj(i -> pkg("é" + i, List.of("https://r/" + i))).toList();
        // Every limit over a range, to hit the exact boundaries.
        for (int limit = 600; limit < 1200; limit++) {
            List<NewDelivery> deliveries = build(new WebhookPayloadFactory(mapper, limit), false, packages);
            int max = limit;
            assertThat(deliveries).allSatisfy(d -> assertThat(bytes(d)).isLessThanOrEqualTo(max));
            assertThat(deliveries.stream().mapToInt(d -> mapper.readTree(d.payload()).path("packages").size()).sum()).isEqualTo(50);
        }
    }

    @Test
    void anOversizedPackageKeepsItsMostRecentUrls() {
        List<String> urls = IntStream.range(0, 8000).mapToObj(i -> "https://r/" + "x".repeat(150) + i).toList();

        List<NewDelivery> deliveries = build(factory, false, List.of(pkg("big", urls), pkg("small", List.of())));

        JsonNode big = mapper.readTree(deliveries.getFirst().payload()).path("packages").path(0);
        assertThat(bytes(deliveries.getFirst())).isBetween(990_000, WebhookPayloadFactory.MAX_BYTES);
        assertThat(big.path("urls").path(0).asString()).isEqualTo(urls.getFirst());
        assertThat(big.path("urls").size()).isLessThan(8000);
        assertThat(big.path("comment").asString()).isEqualTo(WebhookPayloadFactory.TRUNCATED);
        assertThat(big.path("findings").size()).isEqualTo(1);
        assertThat(deliveries).hasSize(2);
    }
}
