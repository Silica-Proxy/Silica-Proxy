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


package com.silicaproxy.service.decision;

import com.jayway.jsonpath.JsonPath;
import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.client.ProxyStreamClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

// Skill scanned by an async, fail-closed service : temporary 429 until its callback.
class SkillAsyncValidationIntegrationTest extends BaseIntegrationTest {

    private static final String SHA = "89abcdef0123456789abcdef0123456789abcdef";
    private static final String SKILL_URL = "http://raw.githubusercontent.com/acme/tools/" + SHA + "/SKILL.md";

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbcClient;

    @MockitoBean
    private ProxyStreamClient proxyStreamClient;

    private RestClient proxy;

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("silicaproxy.skills.enabled", () -> "true");
        registry.add("silicaproxy.external-validation.callback-base-url", () -> "http://localhost:0");
        String service = "silicaproxy.external-validation.services.skill-scanner.";
        registry.add(service + "enabled", () -> "true");
        registry.add(service + "url", () -> "http://localhost:" + wireMock.port() + "/skill-scan");
        registry.add(service + "mode", () -> "async");
        registry.add(service + "fail-open", () -> "false");
        registry.add(service + "ecosystems", () -> "skill");
    }

    @BeforeEach
    void setUp() throws Exception {
        jdbcClient.sql("TRUNCATE company_policies, api_cache, external_validation_cache, external_validation_verdicts").update();
        wireMock.resetAll();
        wireMock.stubFor(post(urlEqualTo("/skill-scan")).willReturn(aResponse().withStatus(202)));
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setProxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
        proxy = RestClient.builder().requestFactory(factory).build();
        when(proxyStreamClient.streamContent(any(), any())).thenAnswer(call -> new ProxyStreamClient.StreamResponse(
                HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream("skill".getBytes())));
    }

    private String get() {
        return proxy.get().uri(SKILL_URL).exchange((request, response) -> {
            int status = response.getStatusCode().value();
            String body = new String(response.getBody().readAllBytes());
            if (status == 429) {
                assertThat(response.getHeaders().getFirst(HttpHeaders.RETRY_AFTER)).isNotBlank();
            }
            return status + " " + (status == 200 ? body : JsonPath.<String>read(body, "$.step"));
        });
    }

    private void callback(String verdict) {
        String token = jdbcClient.sql("SELECT callback_token::text FROM external_validation_cache WHERE ecosystem = 'skill'")
                .query(String.class).single();
        RestClient.create("http://localhost:" + port).post().uri("/external-validation/callback/" + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"" + verdict + "\",\"reason\":\"test\"}").retrieve().toBodilessEntity();
    }

    @Test
    void shouldAllowTheSkillOnceTheScannerCalledBack() {
        assertThat(get()).isEqualTo("429 EXTERNAL_VALIDATION_PENDING");
        assertThat(get()).isEqualTo("429 EXTERNAL_VALIDATION_PENDING");

        callback("ALLOWED");

        assertThat(get()).isEqualTo("200 skill");
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/skill-scan")));
    }

    @Test
    void shouldBlockTheSkillOnceTheScannerRejectedIt() {
        assertThat(get()).isEqualTo("429 EXTERNAL_VALIDATION_PENDING");

        callback("BLOCKED");

        assertThat(get()).isEqualTo("403 EXTERNAL_VALIDATION");
    }
}
