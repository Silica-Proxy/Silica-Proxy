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

import com.silicaproxy.model.dto.Verdict;
import com.silicaproxy.config.Metrics;

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.dao.policy.ExternalValidationCacheDao;
import com.silicaproxy.dao.policy.ExternalValidationVerdictsDao;
import com.silicaproxy.model.entity.ExternalValidationCacheEntry;
import com.silicaproxy.model.entity.ExternalValidationVerdictEntry;
import com.silicaproxy.model.dto.DecisionResult;
import com.jayway.jsonpath.JsonPath;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

// External validation — sync mode, fail-open=true, blocking=true (default secure configuration).
// Quarantine, deprecation, and OSV are disabled so tests isolate external validation behaviour.
class ExternalValidationSyncTest extends BaseIntegrationTest {

    private static final String SERVICE_NAME = "test-scanner";

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbcClient;

    @Autowired
    private ExternalValidationCacheDao cacheDao;

    @Autowired
    private ExternalValidationVerdictsDao verdictsDao;

    @MockitoBean
    private ProxyStreamClient proxyStreamClient;

    @Autowired
    private MeterRegistry meterRegistry;

    @Autowired
    private SecurityService securityService;

    private RestClient proxyRestClient;

    // Delta-based read: the registry is shared across every test in this class, so counters
    // persist between tests -- reading a before/after delta is the only order-independent way
    // to assert "this call incremented it by exactly one".
    private double validationCallCount(String service, String type, String result) {
        io.micrometer.core.instrument.Counter counter = meterRegistry
                .find(Metrics.VALIDATION_CALLS_METRIC)
                .tag(Metrics.TAG_SERVICE, service)
                .tag(Metrics.TAG_TYPE, type)
                .tag(Metrics.TAG_RESULT, result)
                .counter();
        return counter == null ? 0.0 : counter.count();
    }

    @DynamicPropertySource
    static void configureExternalValidation(DynamicPropertyRegistry registry) {
        String extUrl = "http://localhost:" + wireMock.port() + "/external-validate";
        registry.add("silicaproxy.external-validation.callback-base-url", () -> "http://localhost:0");
        registry.add("silicaproxy.external-validation.trigger-async-on-sync-block", () -> "false");
        String servicePrefix = "silicaproxy.external-validation.services." + SERVICE_NAME + ".";
        registry.add(servicePrefix + "enabled", () -> "true");
        registry.add(servicePrefix + "url", () -> extUrl);
        registry.add(servicePrefix + "mode", () -> Metrics.TYPE_SYNC);
        registry.add(servicePrefix + "timeout-seconds", () -> "1");
        registry.add(servicePrefix + "fail-open", () -> "true");
        registry.add(servicePrefix + "blocking", () -> "true");
        registry.add(servicePrefix + "cache-ttl-minutes", () -> "60");
        registry.add("silicaproxy.http-client.external-validation-read-timeout-seconds", () -> "1");
        registry.add("silicaproxy.quarantine.enabled", () -> "false");
        registry.add("silicaproxy.deprecation.enabled", () -> "false");
        registry.add("silicaproxy.api-fallback.osv.enabled", () -> "false");
        registry.add("silicaproxy.api-fallback.deps-dev.enabled", () -> "false");
    }

    @BeforeEach
    void setUp() throws Exception {
        jdbcClient.sql("TRUNCATE company_policies RESTART IDENTITY CASCADE").update();
        jdbcClient.sql("TRUNCATE public_vulnerabilities RESTART IDENTITY CASCADE").update();
        jdbcClient.sql("TRUNCATE api_cache RESTART IDENTITY CASCADE").update();
        jdbcClient.sql("TRUNCATE package_metadata RESTART IDENTITY CASCADE").update();
        jdbcClient.sql("""
                INSERT INTO package_metadata (package_name, ecosystem, package_version, published_at)
                VALUES ('lodash', 'npm', '4.17.21', NOW() - INTERVAL '365 days')
                """).update();
        jdbcClient.sql("TRUNCATE external_validation_cache RESTART IDENTITY CASCADE").update();
        jdbcClient.sql("TRUNCATE external_validation_verdicts RESTART IDENTITY CASCADE").update();
        jdbcClient.sql("TRUNCATE external_validation_events RESTART IDENTITY CASCADE").update();
        wireMock.resetAll();

        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setProxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
        proxyRestClient = RestClient.builder().requestFactory(factory).build();

        when(proxyStreamClient.streamContent(any(), any()))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK, new HttpHeaders(),
                        new ByteArrayInputStream("fake-content".getBytes())));
    }

    // Test 15 — sync_allowed_requestForwarded
    @Test
    void sync_allowed_requestIsForwarded() throws InterruptedException {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\",\"reason\":\"No issues found\"}")));

        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.ALLOWED);
        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve()
                .toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.ALLOWED) - before).isEqualTo(1.0);
        // The history keeps the result and the call's diagnostics : URL sent, status, duration
        awaitEvents("package_name = 'lodash'", 1);
        Map<String, Object> event = jdbcClient.sql("SELECT event, verdict, reason, request_url, http_status, duration_ms,"
                        + " response_excerpt FROM external_validation_events WHERE package_name = 'lodash'")
                .query().singleRow();
        assertThat(event).containsEntry("event", "SYNC_RESULT").containsEntry("verdict", "ALLOWED")
                .containsEntry("reason", "No issues found").containsEntry("http_status", 200)
                .containsEntry("response_excerpt", null);
        assertThat((String) event.get("request_url")).contains("lodash-4.17.21.tgz");
        assertThat((Integer) event.get("duration_ms")).isNotNegative();
    }

    // Test 16 — sync_blocked_returns403WithReason
    @Test
    void sync_blocked_returns403WithReasonInBody() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"BLOCKED\",\"reason\":\"Malicious package\"}")));

        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.BLOCKED);
        double verdictBefore = meterRegistry.find(Metrics.BLOCK_REASON_METRIC)
                .tag(Metrics.TAG_REASON, Metrics.REASON_VERDICT).counter() == null ? 0.0
                : meterRegistry.get(Metrics.BLOCK_REASON_METRIC)
                        .tag(Metrics.TAG_REASON, Metrics.REASON_VERDICT).counter().count();
        try {
            proxyRestClient.get()
                    .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                    .retrieve()
                    .toBodilessEntity();
            fail("Expected 403");
        } catch (HttpClientErrorException e) {
            assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(e.getResponseBodyAsString()).contains("Malicious package");
        }
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.BLOCKED) - before).isEqualTo(1.0);
        // Blocked by a genuine BLOCKED verdict from the service, not a fail-closed timeout.
        assertThat(meterRegistry.get(Metrics.BLOCK_REASON_METRIC)
                .tag(Metrics.TAG_REASON, Metrics.REASON_VERDICT).counter().count() - verdictBefore)
                .isEqualTo(1.0);
    }

    // Test 18 — sync_timeout_failOpen_requestForwarded
    @Test
    void sync_timeout_failOpen_requestIsForwarded() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(aResponse().withFixedDelay(3000).withStatus(200)));

        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.RESULT_ERROR);
        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve()
                .toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.RESULT_ERROR) - before).isEqualTo(1.0);
    }

    // Test 20 — sync_networkFault_failOpen_requestForwarded
    @Test
    void sync_networkFault_failOpen_requestIsForwarded() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(aResponse()
                        .withFault(com.github.tomakehurst.wiremock.http.Fault.CONNECTION_RESET_BY_PEER)));

        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve()
                .toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    // A malformed/unexpected verdict must still honor fail-open (request forwarded here,
    // since this test class is configured fail-open=true) instead of being silently ALLOWED
    // as if the verdict had been "ALLOWED" — see sync_malformedVerdict_failClosed_returns429Unavailable
    // in ExternalValidationSyncFailClosedTest for the fail-closed counterpart.
    @Test
    void sync_malformedVerdict_failOpen_requestIsForwarded() throws InterruptedException {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"UNKNOWN\"}")));

        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.RESULT_UNKNOWN_VERDICT);
        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve()
                .toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_SYNC, Metrics.RESULT_UNKNOWN_VERDICT) - before).isEqualTo(1.0);

        // The body that carried no usable verdict is kept for the diagnosis
        awaitEvents("package_name = 'lodash'", 1);
        assertThat(jdbcClient.sql("SELECT verdict || ' ' || response_excerpt FROM external_validation_events"
                        + " WHERE package_name = 'lodash'").query(String.class).single())
                .isEqualTo("UNKNOWN {\"verdict\":\"UNKNOWN\"}");

        // Recorded as TIMEOUT, not cached as a real ALLOWED verdict
        Optional<ExternalValidationCacheEntry> cached = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(cached).isPresent();
        assertThat(cached.get().status()).isEqualTo("TIMEOUT");
    }

    // Test 39 — sync_http500_failOpen_requestForwarded
    @Test
    void sync_http500_failOpen_requestIsForwarded() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(aResponse().withStatus(500)));

        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve()
                .toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    // Test 21 — sync_secondRequest_usesCache_noExtraCall
    @Test
    void sync_secondRequest_usesCache() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));

        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        // External service called exactly once — second request used the cache
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
    }

    // Test 33 — sync_cacheExpired_callsServiceAgain
    @Test
    void sync_cacheExpired_callsServiceAgainOnNextRequest() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));

        // Pre-populate cache with expired ALLOWED entry
        jdbcClient.sql("""
                INSERT INTO external_validation_cache
                    (service_name, package_name, ecosystem, package_version, mode, status, expires_at)
                VALUES ('%s', 'lodash', 'npm', '4.17.21', 'SYNC', 'ALLOWED', ?)
                """.formatted(SERVICE_NAME)).param(Timestamp.from(Instant.now().minus(1, ChronoUnit.MINUTES))).update();

        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        // Cache was expired, so external service is called again
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
    }

    // Test 22 — sync_blocked_verdictStoredPermanentlyInVerdictsTable
    @Test
    void sync_blocked_verdictStoredPermanentlyInVerdictsTable() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"BLOCKED\",\"reason\":\"Malware found\"}")));

        try {
            proxyRestClient.get()
                    .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                    .retrieve().toBodilessEntity();
        } catch (HttpClientErrorException ignored) {}

        Optional<ExternalValidationVerdictEntry> verdict = verdictsDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(verdict).isPresent();
        assertThat(verdict.get().reason()).isEqualTo("Malware found");
    }

    // Test 22b — sync_allowed_verdictStoredInCacheWithTtl
    @Test
    void sync_allowed_verdictStoredInCacheWithTtl() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\",\"reason\":\"Clean\"}")));

        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Optional<ExternalValidationCacheEntry> cached = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(cached).isPresent();
        assertThat(cached.get().status()).isEqualTo("ALLOWED");
        assertThat(cached.get().mode()).isEqualTo("SYNC");
        assertThat(cached.get().callbackToken()).isNull();
        assertThat(cached.get().expiresAt()).isAfter(Instant.now().plus(59, ChronoUnit.MINUTES));
    }

    // Test 22c — sync_blockedFromCache_usesVerdictsTable
    @Test
    void sync_blockedFromVerdictsCache_returns403WithoutCallingService() {
        // Pre-populate verdicts table (permanent BLOCK)
        verdictsDao.save(SERVICE_NAME, "lodash", "npm", "4.17.21", "Previously blocked");

        try {
            proxyRestClient.get()
                    .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                    .retrieve().toBodilessEntity();
            fail("Expected 403");
        } catch (HttpClientErrorException e) {
            assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        }

        // External service NOT called — verdict came from permanent cache
        wireMock.verify(exactly(0), postRequestedFor(urlEqualTo("/external-validate")));
    }

    // Test 37 — sync_blocked_auditLogContainsExternalValidationSource
    @Test
    void sync_blocked_auditLogContainsExternalValidationSource() throws InterruptedException {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"BLOCKED\",\"reason\":\"Test block\"}")));

        try {
            proxyRestClient.get()
                    .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                    .retrieve().toBodilessEntity();
        } catch (HttpClientErrorException ignored) {}

        Thread.sleep(300);  // Allow async audit flush

        List<Map<String, Object>> auditRows = jdbcClient.sql("""
                SELECT decision_source, verdict FROM proxy_audit_logs
                WHERE package_name = 'lodash' ORDER BY timestamp DESC LIMIT 1
                """).query().listOfRows();
        assertThat(auditRows).isNotEmpty();
        assertThat(auditRows.get(0).get("decision_source")).isEqualTo("EXTERNAL_VALIDATION");
        assertThat(auditRows.get(0).get("verdict")).isEqualTo("BLOCK");
    }

    // Test 64 — sync_withApiKey_sendsAuthorizationHeader
    // (Tested in ExternalValidationSyncApiKeyTest — separate Spring context with api-key configured)

    // Verify POST body contains correct package fields
    @Test
    void sync_postBodyContainsPackageFields() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));

        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        wireMock.verify(postRequestedFor(urlEqualTo("/external-validate"))
                .withRequestBody(matchingJsonPath("$.packageName", equalTo("lodash")))
                .withRequestBody(matchingJsonPath("$.version", equalTo("4.17.21")))
                .withRequestBody(matchingJsonPath("$.ecosystem", equalTo("npm"))));
    }

    // Verify POST body contains the intercepted request URL, upgraded to https like the relay
    @Test
    void sync_postBodyContainsUrlField() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));

        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        wireMock.verify(postRequestedFor(urlEqualTo("/external-validate"))
                .withRequestBody(matchingJsonPath("$.url",
                        equalTo("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))));
    }

    // A client may send an absolute https:// URL over a plain HTTP proxy connection (no CONNECT) :
    // the service must receive that https URL, the one the proxy fetches upstream.
    @Test
    void sync_absoluteHttpsRequest_serviceReceivesHttpsUrl() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));
        String url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz";

        try (java.net.Socket socket = new java.net.Socket("127.0.0.1", port)) {
            socket.getOutputStream().write(("GET " + url + " HTTP/1.1\r\nHost: registry.npmjs.org\r\n"
                    + "Connection: close\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
            socket.getOutputStream().flush();
            String statusLine = new java.io.BufferedReader(new java.io.InputStreamReader(
                    socket.getInputStream(), java.nio.charset.StandardCharsets.UTF_8)).readLine();
            assertThat(statusLine).contains(" 200");
        }

        ArgumentCaptor<String> fetchedUrl = ArgumentCaptor.forClass(String.class);
        Mockito.verify(proxyStreamClient).streamContent(fetchedUrl.capture(), any());
        assertThat(fetchedUrl.getValue()).isEqualTo(url);
        List<com.github.tomakehurst.wiremock.verification.LoggedRequest> requests =
                wireMock.findAll(postRequestedFor(urlEqualTo("/external-validate")));
        assertThat(requests).hasSize(1);
        assertThat(JsonPath.<String>read(requests.get(0).getBodyAsString(), "$.url")).isEqualTo(url);
    }

    // The service downloads the artifact itself : the URL it receives must be the one the proxy
    // actually fetched upstream, not the plain-HTTP one the client asked for.
    @Test
    void sync_postBodyUrlIsTheUrlFetchedUpstream() throws Exception {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));

        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        ArgumentCaptor<String> fetchedUrl = ArgumentCaptor.forClass(String.class);
        Mockito.verify(proxyStreamClient).streamContent(fetchedUrl.capture(), any());
        List<com.github.tomakehurst.wiremock.verification.LoggedRequest> requests =
                wireMock.findAll(postRequestedFor(urlEqualTo("/external-validate")));
        assertThat(requests).hasSize(1);
        assertThat(JsonPath.<String>read(requests.get(0).getBodyAsString(), "$.url"))
                .isEqualTo(fetchedUrl.getValue());
    }

    // Callers using the legacy 3-arg SecurityService.getDecision overload have no full URL to
    // provide — the "url" field must be omitted entirely rather than sent as a literal null.
    @Test
    void sync_legacyGetDecisionOverload_omitsUrlField() {
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(okJson("{\"verdict\":\"ALLOWED\"}")));

        DecisionResult decision = securityService.getDecision("lodash", "4.17.21", "npm", "");

        assertThat(decision.result()).isEqualTo(Verdict.ALLOW);
        List<com.github.tomakehurst.wiremock.verification.LoggedRequest> requests =
                wireMock.findAll(postRequestedFor(urlEqualTo("/external-validate")));
        assertThat(requests).hasSize(1);
        assertThat(requests.get(0).getBodyAsString()).doesNotContain("\"url\"");
    }

    // The validation history is written asynchronously, like the audit log.
    private void awaitEvents(String where, int count) throws InterruptedException {
        for (int i = 0; i < 50; i++) {
            if (jdbcClient.sql("SELECT COUNT(*) FROM external_validation_events WHERE " + where)
                    .query(Integer.class).single() >= count) {
                return;
            }
            Thread.sleep(100);
        }
    }
}
