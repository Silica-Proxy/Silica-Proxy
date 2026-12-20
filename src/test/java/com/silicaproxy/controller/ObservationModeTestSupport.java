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

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.service.decision.SecurityService;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Downloads through the running proxy and reads back what was audited, for the observation mode tests.
 */
abstract class ObservationModeTestSupport extends BaseIntegrationTest {

    protected static final String NO_VULN = "{\"vulns\": []}";
    protected static final String MALWARE = "{\"vulns\": [{\"id\": \"MAL-2026-1\"}]}";

    @LocalServerPort
    private int port;

    @Autowired
    protected JdbcClient jdbcClient;

    @Autowired
    protected SecurityService securityService;

    @Autowired
    protected MeterRegistry meterRegistry;

    @MockitoBean
    protected ProxyStreamClient proxyStreamClient;

    private RestClient client;

    @BeforeEach
    void setUp() throws Exception {
        for (String table : new String[] {"company_policies", "public_vulnerabilities", "api_cache", "package_metadata",
                "external_validation_cache", "external_validation_verdicts", "proxy_audit_logs", "vulnerability_ingestion_anomalies"}) {
            jdbcClient.sql("DELETE FROM " + table).update();
        }
        wireMock.resetAll();
        // Verdict given in the acknowledgment : the scanner does not interfere, unless a test says so.
        scannerAnswers("{\"verdict\": \"ALLOWED\"}");
        osvAnswers(NO_VULN);
        when(proxyStreamClient.streamContent(any(), any())).thenAnswer(call -> new ProxyStreamClient.StreamResponse(
                HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream("tarball".getBytes())));
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setProxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
        client = RestClient.builder().requestFactory(factory).defaultStatusHandler(status -> true, (req, res) -> { }).build();
    }

    protected void scannerAnswers(String body) {
        wireMock.stubFor(post(urlEqualTo("/external-validate")).willReturn(aResponse().withStatus(202)
                .withHeader("Content-Type", "application/json").withBody(body)));
    }

    protected void osvAnswers(String body) {
        wireMock.stubFor(post(urlEqualTo("/v1/query")).willReturn(aResponse()
                .withHeader("Content-Type", "application/json").withBody(body)));
    }

    protected void published(String name, int daysAgo, String versionBody) {
        wireMock.stubFor(get(urlEqualTo("/" + name)).willReturn(aResponse().withHeader("Content-Type", "application/json")
                .withBody("{\"time\": {\"1.0.0\": \"" + Instant.now().minus(daysAgo, ChronoUnit.DAYS)
                        + "\"}, \"versions\": {\"1.0.0\": " + versionBody + "}}")));
    }

    protected int download(String name) {
        return client.get().uri("http://registry.npmjs.org/" + name + "/-/" + name + "-1.0.0.tgz")
                .retrieve().toBodilessEntity().getStatusCode().value();
    }

    // "verdict/source" of the audit row, written asynchronously.
    protected String audited(String name) throws InterruptedException {
        for (int i = 0; i < 100; i++) {
            var row = jdbcClient.sql("SELECT verdict || '/' || decision_source FROM proxy_audit_logs WHERE package_name = :n")
                    .param("n", name).query(String.class).optional();
            if (row.isPresent()) {
                return row.get();
            }
            Thread.sleep(50);
        }
        throw new AssertionError("No audit row for " + name);
    }
}
