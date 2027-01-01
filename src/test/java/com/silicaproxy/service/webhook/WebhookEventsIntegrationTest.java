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

import com.silicaproxy.config.Metrics;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.dao.client.WebhookClient;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao.ClaimedDelivery;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao.NewDelivery;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.WebhookProperties;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.net.InetSocketAddress;
import java.net.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathMatching;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Block events from the download to the call, late verdicts, and sending. */
class WebhookEventsIntegrationTest extends WebhookIntegrationTestSupport {

    @LocalServerPort
    private int port;

    @Autowired
    private WebhookDeliveryDao deliveryDao;

    @Autowired
    private WebhookSender sender;

    @Autowired
    private WebhookProperties properties;

    @Autowired
    private WebhookEndpoints endpoints;

    @Autowired
    private WebhookClient client;

    @Autowired
    private LateVerdictService lateVerdicts;

    @Autowired
    private TransactionTemplate transactionTemplate;

    @MockitoBean
    private ProxyStreamClient proxyStreamClient;

    @DynamicPropertySource
    static void scanner(DynamicPropertyRegistry registry) {
        registry.add("silicaproxy.npm-packument-index.unidentified-tarball-action", () -> "BLOCK");
        registry.add("silicaproxy.quarantine.unknown-version-action", () -> "BLOCK");
        registry.add("silicaproxy.api-fallback.deps-dev.enabled", () -> "true");
        registry.add("silicaproxy.external-validation.callback-base-url", () -> "http://localhost:0");
        for (String name : List.of("guardian", "informative", "gatekeeper", "strict")) {
            String prefix = "silicaproxy.external-validation.services." + name + ".";
            registry.add(prefix + "enabled", () -> "true");
            registry.add(prefix + "url", () -> "http://localhost:" + wireMock.port() + "/scan");
            registry.add(prefix + "mode", () -> "gatekeeper".equals(name) ? "sync" : "async");
            registry.add(prefix + "blocking", () -> String.valueOf(!"informative".equals(name)));
            registry.add(prefix + "fail-open", () -> String.valueOf(!"strict".equals(name)));
        }
    }

    private int download(String url) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setProxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
        return RestClient.builder().requestFactory(factory).defaultStatusHandler(status -> true, (req, res) -> { }).build()
                .get().uri(url).header("User-Agent", "npm/10.5.0").retrieve().toBodilessEntity().getStatusCode().value();
    }

    private static String tarball(String name) {
        return "http://registry.npmjs.org/" + name + "/-/" + name + "-1.0.0.tgz";
    }

    // Written in the background.
    private JsonNode awaitEvent(int count) throws InterruptedException {
        for (int i = 0; i < 100 && events("all").size() < count; i++) {
            Thread.sleep(50);
        }
        assertThat(events("all")).hasSize(count);
        return events("all").getLast();
    }

    private void published(String name, Instant at, String version) {
        wireMock.stubFor(get(urlEqualTo("/" + name)).willReturn(aResponse().withHeader("Content-Type", "application/json")
                .withBody("{\"time\": {\"1.0.0\": \"" + at + "\"}, \"versions\": {\"1.0.0\": " + version + "}}")));
    }

    private static JsonNode finding(JsonNode event, int index) {
        return event.path("packages").path(0).path("findings").path(index);
    }

    @Test
    void aDangerousPackageIsReportedWithEveryAdvisory() throws Exception {
        advisory("GHSA-x", "wh-cve", 9.9);
        advisory("MAL-x", "wh-cve", null);

        assertThat(download(tarball("wh-cve") + "?token=abc")).isEqualTo(403);
        JsonNode event = awaitEvent(1);

        assertThat(event.path("eventType").asString()).isEqualTo("DANGER_BLOCKED");
        assertThat(event.path("packages").path(0).path("urls").path(0).asString()).endsWith("wh-cve-1.0.0.tgz");
        assertThat(finding(event, 0).path("type").asString()).isEqualTo("MALWARE");
        assertThat(finding(event, 1).path("id").asString()).isEqualTo("GHSA-x");
        assertThat(finding(event, 1).path("reason").asString()).isEqualTo("summary of GHSA-x");
        assertThat(events("quiet")).isEmpty();
    }

    @Test
    void rulesQuarantineAndDeprecationAreRuleBlocks() throws Exception {
        policy("wh-ruled", "BLOCK");
        assertThat(download(tarball("wh-ruled"))).isEqualTo(403);
        JsonNode rule = awaitEvent(1);
        assertThat(rule.path("eventType").asString()).isEqualTo("RULE_BLOCKED");
        assertThat(finding(rule, 0).path("type").asString()).isEqualTo("POLICY");
        assertThat(finding(rule, 0).path("reason").asString()).isEqualTo("team rule");

        Instant yesterday = Instant.now().minus(1, ChronoUnit.DAYS).truncatedTo(ChronoUnit.SECONDS);
        published("wh-young", yesterday, "{}");
        assertThat(download(tarball("wh-young"))).isEqualTo(403);
        JsonNode quarantine = awaitEvent(2);
        assertThat(finding(quarantine, 0).path("type").asString()).isEqualTo("QUARANTINE");
        assertThat(Instant.parse(finding(quarantine, 0).path("blockedUntil").asString())).isEqualTo(yesterday.plus(7, ChronoUnit.DAYS));

        published("wh-old", yesterday.minus(90, ChronoUnit.DAYS), "{\"deprecated\": \"use another\"}");
        assertThat(download(tarball("wh-old"))).isEqualTo(403);
        awaitEvent(3);
        // Served from api_cache this time : the original source and reason are kept.
        jdbcClient.sql("DELETE FROM webhook_block_state").update();
        assertThat(download(tarball("wh-old"))).isEqualTo(403);
        JsonNode cached = awaitEvent(4);
        assertThat(cached.path("packages").path(0).path("source").asString()).isEqualTo("REGISTRY_DEPRECATION");
        assertThat(finding(cached, 0).path("type").asString()).isEqualTo("DEPRECATED");
        assertThat(finding(cached, 0).path("reason").asString()).isEqualTo("use another");
    }

    @Test
    void aLiveVulnerabilityKeepsItsDetailsOnceCached() throws Exception {
        published("wh-live", Instant.now().minus(90, ChronoUnit.DAYS), "{}");
        wireMock.stubFor(post(urlEqualTo("/scan")).willReturn(aResponse().withStatus(202).withBody("{\"verdict\": \"ALLOWED\"}")));
        wireMock.stubFor(post(urlEqualTo("/v1/query")).willReturn(aResponse().withHeader("Content-Type", "application/json").withBody("""
                {"vulns": [{"id": "GHSA-live", "summary": "Remote code execution", "severity": [{"type": "CVSS_V3",
                  "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}""")));

        assertThat(download(tarball("wh-live"))).isEqualTo(403);
        awaitEvent(1);
        jdbcClient.sql("DELETE FROM webhook_block_state").update();
        assertThat(download(tarball("wh-live"))).isEqualTo(403);
        awaitEvent(2);

        assertThat(events("all")).allSatisfy(event -> {
            assertThat(event.path("eventType").asString()).isEqualTo("DANGER_BLOCKED");
            assertThat(event.path("packages").path(0).path("source").asString()).isEqualTo("OSV_LIVE");
            assertThat(finding(event, 0).path("id").asString()).isEqualTo("GHSA-live");
            assertThat(finding(event, 0).path("reason").asString()).isEqualTo("Remote code execution");
            assertThat(finding(event, 0).path("cvss").asDouble()).isEqualTo(9.8);
        });
    }

    @Test
    void aVersionUnknownToTheRegistryIsUnverified() throws Exception {
        wireMock.stubFor(get(urlEqualTo("/wh-unknown")).willReturn(aResponse().withHeader("Content-Type", "application/json")
                .withBody("{\"time\": {\"2.0.0\": \"2020-01-01T00:00:00Z\"}, \"versions\": {\"2.0.0\": {}}}")));

        assertThat(download(tarball("wh-unknown"))).isEqualTo(403);

        JsonNode event = awaitEvent(1);
        assertThat(event.path("eventType").asString()).isEqualTo("UNVERIFIED_BLOCKED");
        assertThat(event.path("packages").path(0).path("name").asString()).isEqualTo("wh-unknown");
        assertThat(finding(event, 0).path("type").asString()).isEqualTo("UNKNOWN_VERSION");
    }

    @Test
    void aVulnerabilityFoundOnDepsDevIsReported() throws Exception {
        published("wh-depsdev", Instant.now().minus(90, ChronoUnit.DAYS), "{}");
        wireMock.stubFor(post(urlEqualTo("/scan")).willReturn(aResponse().withStatus(202).withBody("{\"verdict\": \"ALLOWED\"}")));
        // deps.dev is only asked when OSV does not answer.
        wireMock.stubFor(post(urlEqualTo("/v1/query")).willReturn(aResponse().withStatus(500)));
        wireMock.stubFor(get(urlPathMatching("/depsdev/v3/systems/.*/packages/wh-depsdev/versions/1.0.0")).willReturn(aResponse()
                .withHeader("Content-Type", "application/json").withBody("{\"advisoryKeys\": [{\"id\": \"GHSA-dd\"}]}")));

        assertThat(download(tarball("wh-depsdev"))).isEqualTo(403);

        JsonNode event = awaitEvent(1);
        assertThat(event.path("eventType").asString()).isEqualTo("DANGER_BLOCKED");
        assertThat(event.path("packages").path(0).path("source").asString()).isEqualTo("DEPS_DEV");
        assertThat(finding(event, 0).path("id").asString()).isEqualTo("GHSA-dd");
        assertThat(finding(event, 0).path("provider").asString()).isEqualTo("deps.dev");
        assertThat(finding(event, 0).path("cvss").isNull()).isTrue();
    }

    @Test
    void aTemporaryBlockRaisesNoEvent() throws Exception {
        wireMock.stubFor(get(urlEqualTo("/wh-throttled")).willReturn(aResponse().withStatus(429)));
        assertThat(download(tarball("wh-throttled"))).isEqualTo(429);

        // Stored after it : the only event proves that the first block raised none.
        policy("wh-after", "BLOCK");
        assertThat(download(tarball("wh-after"))).isEqualTo(403);
        awaitEvent(1);

        assertThat(packageNames("all")).containsExactly("wh-after");
    }

    @Test
    void anUnidentifiedPackageHasNoNameAndIsKeyedByItsUrl() throws Exception {
        assertThat(download("http://files.example.com/opaque/one.tgz?t=1")).isEqualTo(403);
        JsonNode event = awaitEvent(1);
        assertThat(event.path("eventType").asString()).isEqualTo("UNVERIFIED_BLOCKED");
        assertThat(event.path("packages").path(0).path("name").isNull()).isTrue();
        assertThat(event.path("packages").path(0).path("version").isNull()).isTrue();

        download("http://files.example.com/opaque/one.tgz?t=2");
        download("http://files.example.com/opaque/two.tgz");
        assertThat(awaitEvent(2).path("packages").path(0).path("urls").path(0).asString()).endsWith("two.tgz");
    }

    @Test
    void identicalBlocksFromSeveralInstancesAreStoredOnce() throws Exception {
        try (ExecutorService executor = Executors.newFixedThreadPool(16)) {
            List<Future<Boolean>> results = new ArrayList<>();
            for (int i = 0; i < 400; i++) {
                String key = String.format("%064d", i % 20);
                results.add(executor.submit(() -> deliveryDao.insertBlock(delivery("all"), key, 1440)));
            }
            int stored = 0;
            for (Future<Boolean> result : results) {
                stored += result.get() ? 1 : 0;
            }
            assertThat(stored).isEqualTo(20);
        }
        assertThat(deliveryDao.insertBlock(delivery("all"), "0".repeat(64), 0)).isTrue();
        jdbcClient.sql("UPDATE webhook_block_state SET last_event_at = last_event_at - INTERVAL '2 days'").update();
        assertThat(deliveryDao.insertBlock(delivery("all"), "0".repeat(64), 1440)).isTrue();
    }

    private static NewDelivery delivery(String endpoint) {
        return new NewDelivery(UUID.randomUUID(), endpoint, WebhookEventType.DANGER_BLOCKED, "{\"é\":1}");
    }

    private String status() {
        return jdbcClient.sql("SELECT status || '/' || attempts FROM webhook_deliveries").query(String.class).single();
    }

    private void send() {
        sender.sendPending("all", properties.endpoints().get("all"));
    }

    private void answer(int status) {
        wireMock.stubFor(post(urlEqualTo("/hook/all")).willReturn(aResponse().withStatus(status).withHeader("Location", "/elsewhere")));
    }

    @Test
    void aReceivedEventIsSentOnce() {
        answer(204);
        deliveryDao.insert(delivery("all"));

        send();
        send();

        assertThat(status()).isEqualTo("SENT/1");
        wireMock.verify(1, postRequestedFor(urlEqualTo("/hook/all")).withHeader("Authorization", equalTo("Bearer hook-key"))
                .withHeader("Content-Type", equalTo("application/json")).withRequestBody(equalTo("{\"é\":1}")));
    }

    @Test
    void theScheduledRunSendsToEveryApiEvenWhenOneIsDown() throws Exception {
        answer(503);
        wireMock.stubFor(post(urlEqualTo("/hook/quiet")).willReturn(aResponse().withStatus(200)));
        deliveryDao.insert(delivery("all"));
        deliveryDao.insert(delivery("quiet"));

        sender.sendPending();

        String sql = "SELECT endpoint || '/' || status || '/' || attempts FROM webhook_deliveries ORDER BY endpoint";
        List<String> expected = List.of("all/PENDING/1", "quiet/SENT/1");
        // last_error is written once the answer is known.
        String done = "SELECT count(*) FROM webhook_deliveries WHERE status = 'SENT' OR last_error IS NOT NULL";
        for (int i = 0; i < 100 && jdbcClient.sql(done).query(Long.class).single() < 2; i++) {
            Thread.sleep(50);
        }
        assertThat(jdbcClient.sql(sql).query(String.class).list()).isEqualTo(expected);
    }

    @Test
    void aTemporaryFailureIsRetriedUntilTheLastAttempt() {
        answer(503);
        deliveryDao.insert(delivery("all"));

        for (int attempt = 1; attempt <= 9; attempt++) {
            send();
            assertThat(status()).isEqualTo("PENDING/" + attempt);
            send();
            assertThat(status()).as("not before its delay").isEqualTo("PENDING/" + attempt);
            jdbcClient.sql("UPDATE webhook_deliveries SET next_attempt_at = CURRENT_TIMESTAMP").update();
        }
        send();

        assertThat(status()).isEqualTo("FAILED/10");
        assertThat(WebhookSender.RETRY_DELAYS.stream().reduce(Duration.ZERO, Duration::plus))
                .isBetween(Duration.ofHours(23), Duration.ofHours(25));
    }

    @Test
    void refusalsAndRedirectsAreFinal() {
        for (int code : new int[] {413, 302}) {
            jdbcClient.sql("DELETE FROM webhook_deliveries").update();
            answer(code);
            deliveryDao.insert(delivery("all"));
            send();
            assertThat(status()).isEqualTo("FAILED/1");
        }
        wireMock.verify(0, postRequestedFor(urlEqualTo("/elsewhere")));
    }

    @Test
    void anInternalHostIsRefusedEvenWithoutGlobalSsrfProtection() {
        deliveryDao.insert(delivery("all"));
        WebhookProperties.Endpoint strict = new WebhookProperties.Endpoint(
                "http://localhost:" + wireMock.port() + "/hook/all", null, true, true, true, true, true, 0, false, false);

        sender.sendPending("all", strict);

        assertThat(status()).isEqualTo("PENDING/1");
        wireMock.verify(0, postRequestedFor(urlEqualTo("/hook/all")));
    }

    @Test
    void anInvalidApiKeyIsNotLeakedInTheError() {
        deliveryDao.insert(delivery("all"));

        sender.sendPending("all", new WebhookProperties.Endpoint("http://localhost:" + wireMock.port() + "/hook/all",
                "top-secret\n", true, true, true, true, true, 0, true, false));

        assertThat(jdbcClient.sql("SELECT last_error FROM webhook_deliveries").query(String.class).single())
                .contains("api-key").doesNotContain("top-secret");
    }

    @Test
    void reservedEventsAreTakenByOneInstanceAndReleasedWithTheLease() {
        for (int i = 0; i < 30; i++) {
            deliveryDao.insert(delivery("all"));
        }
        List<ClaimedDelivery> first = deliveryDao.claim("all", 20, Duration.ofMinutes(5));
        List<ClaimedDelivery> second = deliveryDao.claim("all", 20, Duration.ofMinutes(5));

        assertThat(first).hasSize(20);
        assertThat(second).hasSize(10).doesNotContainAnyElementsOf(first);
        jdbcClient.sql("UPDATE webhook_deliveries SET locked_until = locked_until - INTERVAL '10 minutes'").update();
        assertThat(deliveryDao.claim("all", 50, Duration.ofMinutes(5))).hasSize(30).allMatch(d -> d.attempts() == 2);
        // Its reservation expired : the first instance no longer decides.
        deliveryDao.markSent(first.getFirst());
        assertThat(jdbcClient.sql("SELECT count(*) FROM webhook_deliveries WHERE status = 'SENT'").query(Long.class).single()).isZero();
    }

    @Test
    void aReservationNeverExceedsTheLimitWhateverThePlan() {
        // Statistics of an almost empty table : PostgreSQL then prefers a nested loop, which runs a subquery once per row.
        deliveryDao.insert(delivery("all"));
        jdbcClient.sql("ANALYZE webhook_deliveries").update();
        for (int i = 0; i < 29; i++) {
            deliveryDao.insert(delivery("all"));
        }

        assertThat(deliveryDao.claim("all", 20, Duration.ofMinutes(5))).hasSize(20);
    }

    @Test
    void eventsBeingReservedByAnotherInstanceAreSkipped() {
        for (int i = 0; i < 30; i++) {
            deliveryDao.insert(delivery("all"));
        }

        transactionTemplate.executeWithoutResult(status -> {
            List<ClaimedDelivery> first = deliveryDao.claim("all", 20, Duration.ofMinutes(5));
            // Another thread, so another connection : the first reservation is not committed yet.
            List<ClaimedDelivery> second = CompletableFuture
                    .supplyAsync(() -> deliveryDao.claim("all", 20, Duration.ofMinutes(5)))
                    .orTimeout(10, TimeUnit.SECONDS).join();

            assertThat(first).hasSize(20);
            assertThat(second).hasSize(10).doesNotContainAnyElementsOf(first);
        });
    }

    private void verdict(String service, String name, int minutesAgo) {
        jdbcClient.sql("""
                INSERT INTO external_validation_verdicts (service_name, package_name, ecosystem, package_version, reason, created_at)
                VALUES (:service, :name, 'npm', '1.0.0', 'Malicious dependency', CURRENT_TIMESTAMP - make_interval(mins => :ago))
                """).param("service", service).param("name", name).param("ago", minutesAgo).update();
    }

    @Test
    void aVerdictGivenAfterTheDownloadIsReportedOnce() {
        allowed("wh-late");
        verdict("guardian", "wh-late", 2);
        allowed("wh-too-recent");
        verdict("guardian", "wh-too-recent", 0);
        allowed("wh-informative");
        verdict("informative", "wh-informative", 2);
        verdict("guardian", "wh-never-allowed", 2);
        allowed("wh-exempt");
        policy("wh-exempt", "ALLOW");
        verdict("guardian", "wh-exempt", 2);

        lateVerdicts.reportLateVerdicts();
        lateVerdicts.reportLateVerdicts();

        assertThat(packageNames("all")).containsExactly("wh-late");
        assertThat(packageNames("quiet")).containsExactly("wh-late");
        JsonNode pkg = events("all").getFirst().path("packages").path(0);
        assertThat(pkg.path("comment").asString()).isEqualTo(LateVerdictService.COMMENT);
        assertThat(pkg.path("source").asString()).isEqualTo("EXTERNAL_VALIDATION");
        assertThat(pkg.path("findings").path(0).path("provider").asString()).isEqualTo("guardian");
        assertThat(pkg.path("findings").path(0).path("reason").asString()).isEqualTo("Malicious dependency");
    }

    @Test
    void anExternalBlockNamesOnlyTheBlockingServices() throws Exception {
        published("wh-ext", Instant.now().minus(90, ChronoUnit.DAYS), "{}");
        verdict("guardian", "wh-ext", 2);
        verdict("informative", "wh-ext", 2);

        assertThat(download(tarball("wh-ext"))).isEqualTo(403);

        JsonNode event = awaitEvent(1);
        assertThat(event.path("eventType").asString()).isEqualTo("DANGER_BLOCKED");
        assertThat(event.path("packages").path(0).path("findings").valueStream().map(f -> f.path("provider").asString()))
                .containsExactly("guardian");
    }

    @Test
    void oldRowsArePurged() {
        deliveryDao.insert(delivery("all"));
        deliveryDao.insert(delivery("all"));
        age("id = (SELECT min(id) FROM webhook_deliveries)");

        jdbcClient.sql("INSERT INTO webhook_block_state VALUES ('all', 'RULE_BLOCKED', 'old', CURRENT_TIMESTAMP - INTERVAL '31 days'),"
                + " ('all', 'RULE_BLOCKED', 'recent', CURRENT_TIMESTAMP)").update();

        assertThat(deliveryDao.deleteOlderThanRetention().deleted()).isEqualTo(2);
        assertThat(jdbcClient.sql("SELECT trim(package_key) FROM webhook_block_state").query(String.class).list())
                .containsExactly("recent");
    }

    // The query of docs/webhooks.md, on the last day of the retention.
    @Test
    void anOldEventSentAgainByHandIsNotPurged() {
        answer(204);
        deliveryDao.insert(delivery("all"));
        age("status = 'PENDING'");
        jdbcClient.sql("UPDATE webhook_deliveries SET status = 'FAILED', attempts = 10").update();
        jdbcClient.sql("UPDATE webhook_deliveries SET status = 'PENDING', attempts = 0, next_attempt_at = now()"
                + " WHERE status = 'FAILED' AND endpoint = 'all'").update();

        assertThat(deliveryDao.deleteOlderThanRetention().deleted()).isZero();
        send();
        assertThat(status()).isEqualTo("SENT/1");
    }

    private void age(String where) {
        jdbcClient.sql("UPDATE webhook_deliveries SET created_at = created_at - INTERVAL '31 days',"
                + " updated_at = updated_at - INTERVAL '31 days', next_attempt_at = next_attempt_at - INTERVAL '31 days'"
                + " WHERE " + where).update();
    }

    private WebhookBacklog backlog(MeterRegistry registry) {
        return new WebhookBacklog(endpoints, deliveryDao, registry);
    }

    @Test
    void theBacklogIsMeasuredByApiRemovedOnesIncluded() {
        deliveryDao.insert(delivery("all"));
        deliveryDao.insert(delivery("all"));
        deliveryDao.insert(delivery("renamed"));
        jdbcClient.sql("UPDATE webhook_deliveries SET created_at = created_at - INTERVAL '1 hour' WHERE endpoint = 'all'").update();
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        WebhookBacklog backlog = backlog(registry);

        assertThat(backlog).isNotNull();
        assertThat(pending(registry, "all")).isEqualTo(2);
        assertThat(pending(registry, "quiet")).isZero();
        assertThat(pending(registry, Metrics.SERVICE_REMOVED)).isEqualTo(1);
        assertThat(registry.get(Metrics.WEBHOOK_PENDING_AGE_METRIC).tag(Metrics.TAG_SERVICE, "all").gauge().value())
                .isBetween(3600.0, 3700.0);
    }

    private static double pending(MeterRegistry registry, String service) {
        return registry.get(Metrics.WEBHOOK_PENDING_METRIC).tag(Metrics.TAG_SERVICE, service).gauge().value();
    }

    @Test
    void anEventPurgedBeforeBeingReceivedIsCounted() {
        deliveryDao.insert(delivery("renamed"));
        age("endpoint = 'renamed'");
        SimpleMeterRegistry registry = new SimpleMeterRegistry();

        backlog(registry).purge();

        assertThat(jdbcClient.sql("SELECT count(*) FROM webhook_deliveries").query(Long.class).single()).isZero();
        assertThat(registry.get(Metrics.WEBHOOK_DELIVERIES_METRIC).tag(Metrics.TAG_SERVICE, Metrics.SERVICE_REMOVED)
                .tag(Metrics.TAG_RESULT, Metrics.RESULT_EXPIRED).counter().count()).isEqualTo(1);
    }

    @Test
    void stoppingWaitsForTheCurrentCallAndGivesTheRestBack() throws Exception {
        CountDownLatch called = new CountDownLatch(1);
        CountDownLatch answered = new CountDownLatch(1);
        WebhookClient slow = mock(WebhookClient.class);
        when(slow.post(any(), anyString())).thenAnswer(call -> {
            called.countDown();
            answered.await();
            return new WebhookClient.Result(WebhookClient.Outcome.SENT, null);
        });
        for (int i = 0; i < WebhookSender.BATCH_SIZE + 5; i++) {
            deliveryDao.insert(delivery("all"));
        }
        WebhookSender stopped = new WebhookSender(endpoints, deliveryDao, slow, new SimpleMeterRegistry());
        stopped.sendPending();
        assertThat(called.await(5, TimeUnit.SECONDS)).isTrue();

        CompletableFuture<Void> stop = CompletableFuture.runAsync(() -> {
            try {
                stopped.stop();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Thread.sleep(300);
        assertThat(stop).isNotDone();
        answered.countDown();
        stop.get(5, TimeUnit.SECONDS);
        stopped.sendPending();

        assertThat(jdbcClient.sql("SELECT status || '/' || attempts || '/' || (locked_until IS NULL) || '/' || count(*)"
                + " FROM webhook_deliveries GROUP BY status, attempts, locked_until IS NULL ORDER BY 1").query(String.class).list())
                .containsExactly("PENDING/0/true/24", "SENT/1/true/1");
        verify(slow, times(1)).post(any(), anyString());
    }

    @Test
    void everyResultIsCountedAndEveryCallTimed() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        WebhookSender counted = new WebhookSender(endpoints, deliveryDao, client, registry);
        for (int code : new int[] {204, 503, 400}) {
            jdbcClient.sql("DELETE FROM webhook_deliveries").update();
            answer(code);
            deliveryDao.insert(delivery("all"));
            counted.sendPending("all", properties.endpoints().get("all"));
        }

        for (String result : List.of(Metrics.RESULT_SENT, Metrics.RESULT_RETRY, Metrics.RESULT_FAILED)) {
            assertThat(registry.get(Metrics.WEBHOOK_DELIVERIES_METRIC).tag(Metrics.TAG_SERVICE, "all")
                    .tag(Metrics.TAG_RESULT, result).counter().count()).as(result).isEqualTo(1);
        }
        assertThat(registry.get(Metrics.WEBHOOK_CALL_METRIC).tag(Metrics.TAG_SERVICE, "all").timer().count()).isEqualTo(3);
    }

    @Test
    void aBlockingServiceIsReportedWhateverItsModeAndAfterALongStop() {
        for (String service : List.of("gatekeeper", "strict")) {
            allowed("wh-" + service);
            verdict(service, "wh-" + service, 2);
        }
        audited("wh-stopped", "ALLOW", "https://r/a.tgz", Instant.now().minus(4, ChronoUnit.DAYS));
        verdict("guardian", "wh-stopped", 3 * 24 * 60);

        lateVerdicts.reportLateVerdicts();

        assertThat(packageNames("all")).containsExactly("wh-gatekeeper", "wh-stopped", "wh-strict");
    }
}
