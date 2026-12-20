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
import com.silicaproxy.config.Metrics;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.service.decision.SecurityService;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Observation mode end to end : a block becomes an audited download, except for known malware, and
 * the caches keep the real verdict.
 */
@TestPropertySource(properties = {
        "silicaproxy.enforcement.mode=OBSERVE",
        "silicaproxy.quarantine.enabled=true",
        "silicaproxy.quarantine.ecosystems.npm.enabled=true",
        "silicaproxy.quarantine.ecosystems.npm.min-age-days=7",
        "silicaproxy.deprecation.enabled=true",
        "silicaproxy.deprecation.ecosystems.npm=true",
        "silicaproxy.api-fallback.osv.enabled=true",
        "silicaproxy.api-fallback.deps-dev.enabled=false"
})
class ObservationModeIntegrationTest extends BaseIntegrationTest {

    private static final String NO_VULN = "{\"vulns\": []}";
    private static final String MALWARE = "{\"vulns\": [{\"id\": \"MAL-2026-1\"}]}";
    private static final String CRITICAL = """
            {"vulns": [{"id": "GHSA-crit", "severity": [{"type": "CVSS_V3",
              "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}""";

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbcClient;

    @Autowired
    private SecurityService securityService;

    @Autowired
    private MeterRegistry meterRegistry;

    @MockitoBean
    private ProxyStreamClient proxyStreamClient;

    private RestClient client;

    @DynamicPropertySource
    static void scanner(DynamicPropertyRegistry registry) {
        String prefix = "silicaproxy.external-validation.services.test-scanner.";
        registry.add("silicaproxy.external-validation.callback-base-url", () -> "http://localhost:0");
        registry.add(prefix + "enabled", () -> "true");
        registry.add(prefix + "url", () -> "http://localhost:" + wireMock.port() + "/external-validate");
        registry.add(prefix + "mode", () -> "async");
        registry.add(prefix + "blocking", () -> "true");
        registry.add(prefix + "fail-open", () -> "false");
        registry.add(prefix + "await-verdict-seconds", () -> "20");
    }

    @BeforeEach
    void setUp() throws Exception {
        for (String table : new String[] {"company_policies", "public_vulnerabilities", "api_cache", "package_metadata",
                "external_validation_cache", "external_validation_verdicts", "proxy_audit_logs"}) {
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

    private void scannerAnswers(String body) {
        wireMock.stubFor(post(urlEqualTo("/external-validate")).willReturn(aResponse().withStatus(202)
                .withHeader("Content-Type", "application/json").withBody(body)));
    }

    private void osvAnswers(String body) {
        wireMock.stubFor(post(urlEqualTo("/v1/query")).willReturn(aResponse()
                .withHeader("Content-Type", "application/json").withBody(body)));
    }

    private void published(String name, int daysAgo, String versionBody) {
        wireMock.stubFor(get(urlEqualTo("/" + name)).willReturn(aResponse().withHeader("Content-Type", "application/json")
                .withBody("{\"time\": {\"1.0.0\": \"" + Instant.now().minus(daysAgo, ChronoUnit.DAYS)
                        + "\"}, \"versions\": {\"1.0.0\": " + versionBody + "}}")));
    }

    private int download(String name) {
        return client.get().uri("http://registry.npmjs.org/" + name + "/-/" + name + "-1.0.0.tgz")
                .retrieve().toBodilessEntity().getStatusCode().value();
    }

    // "verdict/source" of the audit row, written asynchronously.
    private String audited(String name) throws InterruptedException {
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

    @Test
    void quarantinedPackageIsDownloadedAndAudited() throws Exception {
        published("obs-young", 1, "{}");

        assertThat(download("obs-young")).isEqualTo(200);
        assertThat(audited("obs-young")).isEqualTo("WOULD_BLOCK/REGISTRY_QUARANTINE");
        assertThat(meterRegistry.get(Metrics.OBSERVING_METRIC).gauge().value()).isEqualTo(1.0);
    }

    @Test
    void quarantinedMalwareKnownByOsvIsStillBlocked() throws Exception {
        published("obs-young-malware", 1, "{}");
        osvAnswers(MALWARE);

        assertThat(download("obs-young-malware")).isEqualTo(403);
        assertThat(audited("obs-young-malware")).isEqualTo("BLOCK/OSV_LIVE");
    }

    @Test
    void malwareBehindACompanyBlockIsStillBlocked() throws Exception {
        jdbcClient.sql("""
                INSERT INTO company_policies (package_name, ecosystem, version_pattern, policy_action, reason, updated_by)
                VALUES ('obs-policy-malware', 'npm', '%', 'BLOCK', 'no', 'test'), ('obs-policy', 'npm', '%', 'BLOCK', 'no', 'test')
                """).update();
        jdbcClient.sql("""
                INSERT INTO public_vulnerabilities (id, source, package_name, ecosystem, summary, affected_versions)
                VALUES ('MAL-OBS-1', 'OSV', 'obs-policy-malware', 'npm', 'Malware', '["1.0.0"]')
                """).update();

        assertThat(download("obs-policy-malware")).isEqualTo(403);
        assertThat(audited("obs-policy-malware")).isEqualTo("BLOCK/PUBLIC_VULN_MALWARE");
        assertThat(download("obs-policy")).isEqualTo(200);
        assertThat(audited("obs-policy")).isEqualTo("WOULD_BLOCK/COMPANY_POLICY");
    }

    @Test
    void liveMalwareStaysBlockedOnceCached() {
        published("obs-live-malware", 60, "{}");
        osvAnswers(MALWARE);
        assertThat(download("obs-live-malware")).isEqualTo(403);

        // Served from api_cache, OSV being down : the cached verdict alone must identify the malware.
        wireMock.stubFor(post(urlEqualTo("/v1/query")).willReturn(aResponse().withStatus(500)));
        assertThat(download("obs-live-malware")).isEqualTo(403);
    }

    @Test
    void cachesKeepTheRealVerdict() throws Exception {
        published("obs-deprecated", 60, "{\"deprecated\": \"use something else\"}");
        published("obs-vulnerable", 60, "{}");

        assertThat(download("obs-deprecated")).isEqualTo(200);
        assertThat(audited("obs-deprecated")).isEqualTo("WOULD_BLOCK/REGISTRY_DEPRECATION");
        osvAnswers(CRITICAL);
        assertThat(download("obs-vulnerable")).isEqualTo(200);
        assertThat(audited("obs-vulnerable")).isEqualTo("WOULD_BLOCK/OSV_LIVE");

        // What ENFORCE would apply right after : the cached BLOCK, with no new evaluation.
        for (String name : new String[] {"obs-deprecated", "obs-vulnerable"}) {
            DecisionResult decision = securityService.getDecision(name, "1.0.0", "npm", "");
            assertThat(decision.isBlocked()).isTrue();
            assertThat(decision.sourceType()).isEqualTo(DecisionSource.API_CACHE);
        }
    }

    @Test
    void pendingScanDoesNotHoldTheClient() throws Exception {
        published("obs-pending", 60, "{}");
        scannerAnswers("");

        Instant start = Instant.now();
        assertThat(download("obs-pending")).isEqualTo(200);

        assertThat(Duration.between(start, Instant.now())).isLessThan(Duration.ofSeconds(10));
        assertThat(audited("obs-pending")).isEqualTo("WOULD_BLOCK/EXTERNAL_VALIDATION_PENDING");
        wireMock.verify(1, postRequestedFor(urlEqualTo("/external-validate")));
    }
}
