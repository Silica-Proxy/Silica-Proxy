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

package com.silicaproxy.controller;

import com.silicaproxy.model.dto.DecisionSource;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Observation mode with every fail-closed setting : the blocks due to a source that cannot answer are observed too.
 */
@TestPropertySource(properties = {
        "silicaproxy.enforcement.mode=OBSERVE",
        "silicaproxy.quarantine.fail-open=false",
        "silicaproxy.quarantine.unknown-version-action=BLOCK",
        "silicaproxy.api-fallback.osv.enabled=true",
        "silicaproxy.api-fallback.osv.fail-open=false",
        "silicaproxy.api-fallback.deps-dev.enabled=true",
        "silicaproxy.api-fallback.deps-dev.fail-open=false"
})
class ObservationModeFailClosedIntegrationTest extends ObservationModeTestSupport {

    private void assertObserved(String name, DecisionSource source) throws Exception {
        assertThat(download(name)).isEqualTo(200);
        assertThat(audited(name)).isEqualTo("WOULD_BLOCK/" + source);
    }

    private void osvIsDown() {
        wireMock.stubFor(post(urlEqualTo("/v1/query")).willReturn(aResponse().withStatus(500)));
    }

    private void depsDevAnswers(int status, String body) {
        wireMock.stubFor(get(urlPathMatching("/depsdev/v3/.*")).willReturn(aResponse().withStatus(status)
                .withHeader("Content-Type", "application/json").withBody(body)));
    }

    @Test
    void unreachableRegistryIsObserved() throws Exception {
        wireMock.stubFor(get(urlEqualTo("/obs-registry-down")).willReturn(aResponse().withStatus(500)));

        assertObserved("obs-registry-down", DecisionSource.REGISTRY_ERROR);
    }

    @Test
    void versionUnknownToTheRegistryIsObserved() throws Exception {
        wireMock.stubFor(get(urlEqualTo("/obs-unknown")).willReturn(aResponse().withStatus(404)));

        assertObserved("obs-unknown", DecisionSource.REGISTRY_NOT_FOUND);
    }

    @Test
    void unreachableVulnerabilityApisAreObserved() throws Exception {
        published("obs-apis-down", 60, "{}");
        osvIsDown();
        depsDevAnswers(500, "");

        assertObserved("obs-apis-down", DecisionSource.API_FALLBACK_ERROR);
    }

    @Test
    void depsDevAdvisoryIsObserved() throws Exception {
        published("obs-deps-dev", 60, "{}");
        osvIsDown();
        depsDevAnswers(200, "{\"advisoryKeys\": [\"GHSA-xxxx-yyyy\"]}");

        assertObserved("obs-deps-dev", DecisionSource.DEPS_DEV);
    }
}
