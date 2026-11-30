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

import com.silicaproxy.config.Metrics;

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.dao.policy.ExternalValidationCacheDao;
import com.silicaproxy.dao.policy.ExternalValidationVerdictsDao;
import com.silicaproxy.model.entity.ExternalValidationCacheEntry;
import com.silicaproxy.model.entity.ExternalValidationVerdictEntry;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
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

// External validation — async mode, fail-open=true, blocking=true.
// The external service POSTs a callback when it has a verdict.
// Pending requests apply fail-open while waiting.
class ExternalValidationAsyncTest extends BaseIntegrationTest {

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

    private RestClient proxyRestClient;
    private RestClient localRestClient;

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
        registry.add("silicaproxy.external-validation.callback-base-url",
                () -> "http://localhost:0");  // overridden per-test when callbackUrl verification needed
        registry.add("silicaproxy.external-validation.trigger-async-on-sync-block", () -> "false");
        String servicePrefix = "silicaproxy.external-validation.services." + SERVICE_NAME + ".";
        registry.add(servicePrefix + "enabled", () -> "true");
        registry.add(servicePrefix + "url", () -> extUrl);
        registry.add(servicePrefix + "mode", () -> Metrics.TYPE_ASYNC);
        registry.add(servicePrefix + "fail-open", () -> "true");
        registry.add(servicePrefix + "blocking", () -> "true");
        registry.add(servicePrefix + "cache-ttl-minutes", () -> "60");
        registry.add(servicePrefix + "pending-ttl-minutes", () -> "30");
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
        localRestClient = RestClient.create("http://localhost:" + port);

        when(proxyStreamClient.streamContent(any(), any()))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK, new HttpHeaders(),
                        new ByteArrayInputStream("fake-content".getBytes())));

        // Default: async service acknowledges with 202
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(aResponse().withStatus(202)));
    }

    // Test 23 — async_firstRequest_storesPendingAndAllows (fail-open)
    @Test
    void async_firstRequest_storesPendingInDbAndAllowsFailOpen() throws InterruptedException {
        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.RESULT_TRIGGERED);
        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);

        Thread.sleep(500); // Fire-and-forget async task writes DB and calls WireMock after the response

        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.RESULT_TRIGGERED) - before)
                .isEqualTo(1.0);

        Optional<ExternalValidationCacheEntry> entry = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(entry).isPresent();
        assertThat(entry.get().status()).isEqualTo("PENDING");
        assertThat(entry.get().mode()).isEqualTo("ASYNC");
        assertThat(entry.get().callbackToken()).isNotNull();
        assertThat(entry.get().expiresAt()).isAfter(Instant.now().plus(29, ChronoUnit.MINUTES));
    }

    // Test 25 — async_afterCallback_blocked_returns403
    @Test
    void async_afterBlockedCallback_subsequentRequestReturns403() throws InterruptedException {
        // First request triggers async check
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task writes token to DB after the response

        // Read token from DB
        UUID token = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21")
                .orElseThrow().callbackToken();

        // Simulate external service callback with BLOCKED verdict
        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.BLOCKED);
        localRestClient.post()
                .uri("/external-validation/callback/" + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"BLOCKED\",\"reason\":\"Malicious supply chain\"}")
                .retrieve().toBodilessEntity();
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.BLOCKED) - before)
                .isEqualTo(1.0);

        // Next request hits the permanent verdict
        try {
            proxyRestClient.get()
                    .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                    .retrieve().toBodilessEntity();
            fail("Expected 403");
        } catch (HttpClientErrorException e) {
            assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(e.getResponseBodyAsString()).contains("Malicious supply chain");
        }

        // External service NOT called again (verdict cached permanently)
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
    }

    // Test 26 — async_afterCallback_allowed_requestForwarded
    @Test
    void async_afterAllowedCallback_subsequentRequestForwarded() throws InterruptedException {
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task writes token to DB after the response

        UUID token = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21")
                .orElseThrow().callbackToken();

        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.ALLOWED);
        localRestClient.post()
                .uri("/external-validation/callback/" + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"ALLOWED\",\"reason\":\"No threats found\"}")
                .retrieve().toBodilessEntity();
        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.ALLOWED) - before)
                .isEqualTo(1.0);

        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        // External service called only once; second request used cached ALLOWED
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
        // The history keeps the trigger and the moment the verdict came back
        awaitEvents("package_name = 'lodash'", 2);
        assertThat(validationEvents("lodash")).containsExactly("TRIGGERED:", "CALLBACK:ALLOWED");
        assertThat(jdbcClient.sql("SELECT http_status FROM external_validation_events WHERE event = 'TRIGGERED'")
                .query(Integer.class).single()).isBetween(200, 299);
        assertThat(jdbcClient.sql("SELECT caller_ip FROM external_validation_events WHERE event = 'CALLBACK'")
                .query(String.class).single()).isNotBlank();

        // A second delivery for a token that was really issued is kept as rejected
        localRestClient.post()
                .uri("/external-validation/callback/" + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"ALLOWED\"}")
                .retrieve().onStatus(status -> true, (req, res) -> { }).toBodilessEntity();
        localRestClient.post()
                .uri("/external-validation/callback/" + UUID.randomUUID())
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"BLOCKED\"}")
                .retrieve().onStatus(status -> true, (req, res) -> { }).toBodilessEntity();
        awaitEvents("event = 'CALLBACK_REJECTED'", 1);
        assertThat(jdbcClient.sql("SELECT COALESCE(package_name, '-') || ' ' || verdict || ' ' || reason FROM external_validation_events"
                        + " WHERE event = 'CALLBACK_REJECTED' ORDER BY id").query(String.class).list())
                .containsExactly("lodash ALLOWED Validation no longer pending (ALLOWED)");
    }

    // The callback endpoint is public : what anyone can send without knowing an issued token
    // (unknown token, invalid verdict) must never be written to the database.
    @Test
    void async_callbacksWithoutAnIssuedToken_areNeverPersisted() throws InterruptedException {
        for (int i = 0; i < 200; i++) {
            localRestClient.post()
                    .uri("/external-validation/callback/" + UUID.randomUUID())
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(i % 2 == 0 ? "{\"verdict\":\"BLOCKED\"}" : "{\"verdict\":\"" + "x".repeat(5000) + "\"}")
                    .retrieve().onStatus(status -> true, (req, res) -> { }).toBodilessEntity();
        }
        Thread.sleep(300);
        assertThat(jdbcClient.sql("SELECT COUNT(*) FROM external_validation_events").query(Integer.class).single()).isZero();
    }

    private List<String> validationEvents(String packageName) {
        return jdbcClient.sql("SELECT event || ':' || COALESCE(verdict, '') FROM external_validation_events"
                        + " WHERE package_name = :pkg ORDER BY occurred_at, id")
                .param("pkg", packageName)
                .query(String.class).list();
    }

    @Test
    void async_pendingScan_allowIsNotCachedInApiCache() throws InterruptedException {
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task writes DB and calls WireMock after the response

        // Fail-open while the scan is pending : that ALLOW vetted nothing
        assertThat(apiCacheRowCount()).isZero();
    }

    @Test
    void async_blockedCallbackAfterCachedAllow_nextRequestIsBlocked() throws InterruptedException {
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task writes token to DB after the response

        UUID token = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21")
                .orElseThrow().callbackToken();
        localRestClient.post()
                .uri("/external-validation/callback/" + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"ALLOWED\",\"reason\":\"No threats found\"}")
                .retrieve().toBodilessEntity();

        // Every service definitively allowed : the final ALLOW is cached
        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toEntity(byte[].class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(jdbcClient.sql("SELECT api_source FROM api_cache WHERE package_name = 'lodash'")
                .query(String.class).single()).isEqualTo("EXTERNAL_VALIDATION_CHAIN");

        // A re-scan of the same package then reports it BLOCKED
        UUID rescanToken = UUID.randomUUID();
        cacheDao.upsertPendingAsync(rescanToken, SERVICE_NAME, "lodash", "npm", "4.17.21",
                Instant.now().plus(30, ChronoUnit.MINUTES));
        localRestClient.post()
                .uri("/external-validation/callback/" + rescanToken)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"BLOCKED\",\"reason\":\"Malicious supply chain\"}")
                .retrieve().toBodilessEntity();

        // The cached ALLOW is gone : the next request reaches the external verdict and is blocked
        assertThat(apiCacheRowCount()).isZero();
        try {
            proxyRestClient.get()
                    .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                    .retrieve().toBodilessEntity();
            fail("Expected 403");
        } catch (HttpClientErrorException e) {
            assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(e.getResponseBodyAsString()).contains("Malicious supply chain");
        }
    }

    private int apiCacheRowCount() {
        return jdbcClient.sql("SELECT COUNT(*) FROM api_cache WHERE package_name = 'lodash'")
                .query(Integer.class).single();
    }

    // Test 42 — async_initialPostFails_failOpen_requestForwarded
    @Test
    void async_initialPostFails_failOpen_requestIsForwarded() throws InterruptedException {
        wireMock.resetAll();
        wireMock.stubFor(post(urlEqualTo("/external-validate"))
                .willReturn(aResponse().withStatus(500)));

        double before = validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.RESULT_TRIGGER_ERROR);
        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toEntity(byte[].class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);

        Thread.sleep(500); // Wait for async task to complete and update DB

        assertThat(validationCallCount(SERVICE_NAME, Metrics.TYPE_ASYNC, Metrics.RESULT_TRIGGER_ERROR) - before)
                .isEqualTo(1.0);

        // Failed POST → no orphan PENDING; entry is TIMEOUT (not left as PENDING)
        Optional<ExternalValidationCacheEntry> entry = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(entry).isPresent();
        assertThat(entry.get().status()).isEqualTo("TIMEOUT");
        awaitEvents("package_name = 'lodash'", 1);
        assertThat(validationEvents("lodash")).containsExactly("TRIGGER_ERROR:");
        // The status answered by the service is kept : the reason of the failure is visible
        assertThat(jdbcClient.sql("SELECT reason || ' / ' || http_status FROM external_validation_events")
                .query(String.class).single()).isEqualTo("HTTP 500 from the service / 500");
    }

    // Test 45 — async_pendingTimeout_failOpen_retriggersAsync
    @Test
    void async_pendingTimeout_failOpen_retriggersAsyncCheck() throws InterruptedException {
        // Pre-populate TIMEOUT entry (pending timed out without callback)
        jdbcClient.sql("""
                INSERT INTO external_validation_cache
                    (service_name, package_name, ecosystem, package_version, mode, status, expires_at)
                VALUES ('%s', 'lodash', 'npm', '4.17.21', 'ASYNC', 'TIMEOUT', ?)
                """.formatted(SERVICE_NAME)).param(Timestamp.from(Instant.now().minus(1, ChronoUnit.MINUTES))).update();

        ResponseEntity<byte[]> response = proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toEntity(byte[].class);

        // Fail-open: request allowed while new async check is triggered
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);

        Thread.sleep(500); // Fire-and-forget async task writes DB and calls WireMock after the response

        // New async call was made
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
        // Cache is now PENDING again
        Optional<ExternalValidationCacheEntry> entry = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(entry.get().status()).isEqualTo("PENDING");
    }

    // Test 65 — async_postBodyContainsCallbackUrlField
    @Test
    void async_postBodyContainsCallbackUrlField() throws InterruptedException {
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task calls WireMock after the response

        // Verify the POST body contains a callbackUrl field
        wireMock.verify(postRequestedFor(urlEqualTo("/external-validate"))
                .withRequestBody(matchingJsonPath("$.callbackUrl")));

        // Verify it points to the callback endpoint path
        List<com.github.tomakehurst.wiremock.verification.LoggedRequest> requests =
                wireMock.findAll(postRequestedFor(urlEqualTo("/external-validate")));
        assertThat(requests).hasSize(1);
        String body = requests.get(0).getBodyAsString();
        assertThat(body).contains("/external-validation/callback/");
    }

    // Verify POST body contains the intercepted request URL, upgraded to https like the relay
    @Test
    void async_postBodyContainsUrlField() throws InterruptedException {
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task calls WireMock after the response

        wireMock.verify(postRequestedFor(urlEqualTo("/external-validate"))
                .withRequestBody(matchingJsonPath("$.url",
                        equalTo("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))));
    }

    // Test 23b — async_secondPendingRequest_doesNotRetrigger
    @Test
    void async_secondRequestWhilePending_doesNotRetriggerAsyncCall() throws InterruptedException {
        // First request → async call triggered, PENDING stored
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task writes PENDING to DB before second request

        // Second request while PENDING → returns fail-open but does NOT trigger another async call
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Wait for any async tasks to complete

        // External service called exactly once
        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/external-validate")));
    }

    // Test 25b — BLOCKED callback writes to permanent verdicts table
    @Test
    void async_blockedCallback_storedInVerdictsTableNotCache() throws InterruptedException {
        proxyRestClient.get()
                .uri("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                .retrieve().toBodilessEntity();

        Thread.sleep(500); // Fire-and-forget async task writes token to DB after the response

        UUID token = cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21")
                .orElseThrow().callbackToken();

        localRestClient.post()
                .uri("/external-validation/callback/" + token)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"verdict\":\"BLOCKED\",\"reason\":\"Permanent block\"}")
                .retrieve().toBodilessEntity();

        // Removed from cache (BLOCKED is permanent)
        assertThat(cacheDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21"))
                .isEmpty();

        // Stored permanently in verdicts
        Optional<ExternalValidationVerdictEntry> verdict = verdictsDao.findByServiceAndPackage(SERVICE_NAME, "lodash", "npm", "4.17.21");
        assertThat(verdict).isPresent();
        assertThat(verdict.get().reason()).isEqualTo("Permanent block");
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
