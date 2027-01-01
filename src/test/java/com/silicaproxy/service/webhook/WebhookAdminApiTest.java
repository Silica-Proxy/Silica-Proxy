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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Journal of the events, their retry, and the dangerous downloads, with the API keys on. */
@ContextConfiguration(initializers = WebhookAdminApiTest.ApiKeysOn.class)
class WebhookAdminApiTest extends WebhookIntegrationTestSupport {

    private static final String AUDIT = "test-audit-key";
    private static final String ACTION = "test-action-key";
    private static final String DELIVERIES = "/api/admin/webhooks/deliveries";
    private static final String SUMMARY = "/api/admin/webhooks/summary";
    private static final String DANGEROUS = "/api/admin/downloads/dangerous";
    private static final String RETRY = "/api/webhooks/deliveries/retry";

    @LocalServerPort
    private int port;

    private final RestClient restClient = RestClient.create();

    // The base class switches the keys off with a dynamic property, which only a source placed before it overrides.
    static class ApiKeysOn implements ApplicationContextInitializer<ConfigurableApplicationContext> {
        @Override
        public void initialize(ConfigurableApplicationContext context) {
            context.getEnvironment().getPropertySources().addFirst(
                    new MapPropertySource("api-keys-on", Map.of("silicaproxy.security.api-auth.enabled", "true")));
        }
    }

    private ResponseEntity<String> call(HttpMethod method, String path, String key) {
        return restClient.method(method).uri("http://localhost:" + port + path).header("Authorization", "Bearer " + key)
                .retrieve().onStatus(status -> true, (request, response) -> { }).toEntity(String.class);
    }

    private JsonNode get(String path) {
        ResponseEntity<String> response = call(HttpMethod.GET, path, AUDIT);
        assertThat(response.getStatusCode().value()).as(response.getBody()).isEqualTo(200);
        return objectMapper.readTree(response.getBody());
    }

    private int status(HttpMethod method, String path, String key) {
        return call(method, path, key).getStatusCode().value();
    }

    private int requeued(String query) {
        ResponseEntity<String> response = call(HttpMethod.POST, RETRY + query, ACTION);
        assertThat(response.getStatusCode().value()).as(response.getBody()).isEqualTo(200);
        return objectMapper.readTree(response.getBody()).get("requeued").asInt();
    }

    private long delivery(String endpoint, String eventType, String status, int minutesAgo) {
        return jdbcClient.sql("""
                INSERT INTO webhook_deliveries (event_id, endpoint, event_type, payload, status, attempts, next_attempt_at,
                                                last_error, created_at, updated_at)
                VALUES (gen_random_uuid(), :endpoint, :type, '{"schemaVersion":"1"}', :status, 3, now() + interval '1 hour',
                        'HTTP 500', now() - make_interval(mins => :ago), now() - make_interval(mins => :ago))
                RETURNING id
                """).param("endpoint", endpoint).param("type", eventType).param("status", status).param("ago", minutesAgo)
                .query(Long.class).single();
    }

    private List<Long> ids(JsonNode page) {
        return page.get("rows").valueStream().map(row -> row.get("id").asLong()).toList();
    }

    private List<String> names(JsonNode answer) {
        return answer.get("rows").valueStream().map(row -> row.get("packageName").asString()).toList();
    }

    private String statusOf(long id) {
        return jdbcClient.sql("SELECT status || ' ' || attempts || ' ' || (next_attempt_at <= now()) FROM webhook_deliveries WHERE id = :id")
                .param("id", id).query(String.class).single();
    }

    private void reported(String name, String advisory, boolean malware, int daysAgo) {
        jdbcClient.sql("""
                INSERT INTO webhook_reported_advisories (ecosystem, package_name, package_version, advisory_id, malware, reported_at)
                VALUES ('npm', :name, '1.0.0', :advisory, :malware, now() - make_interval(days => :ago))
                """).param("name", name).param("advisory", advisory).param("malware", malware).param("ago", daysAgo).update();
    }

    private void allowedFor(String name, String client, int minutesAgo) {
        jdbcClient.sql("""
                INSERT INTO proxy_audit_logs (timestamp, package_name, package_version, ecosystem, decision_source, verdict,
                                              execution_time_ms, full_url, client_ip, client_id)
                VALUES (now() - make_interval(mins => :ago), :name, '1.0.0', 'npm', 'DEFAULT', 'ALLOW', 1, 'https://x', '10.0.0.1', :client)
                """).param("ago", minutesAgo).param("name", name).param("client", client).update();
    }

    @ParameterizedTest
    @ValueSource(strings = {DELIVERIES, DELIVERIES + "/1", SUMMARY, DANGEROUS})
    void theReadsNeedTheAuditKey(String path) {
        assertThat(status(HttpMethod.GET, path, "test-read-key")).isEqualTo(401);
        assertThat(status(HttpMethod.GET, path, ACTION)).isEqualTo(401);
    }

    @Test
    void theRetryNeedsTheActionKey() {
        long failed = delivery("all", "DANGER_BLOCKED", "FAILED", 1);

        assertThat(status(HttpMethod.POST, RETRY + "?endpoint=all", "test-read-key")).isEqualTo(401);
        assertThat(status(HttpMethod.POST, RETRY + "?endpoint=all", AUDIT)).isEqualTo(401);
        assertThat(statusOf(failed)).startsWith("FAILED");
    }

    @Test
    void theJournalIsFilteredNewestFirst() {
        long old = delivery("all", "DANGER_BLOCKED", "SENT", 3000);
        long sent = delivery("all", "DANGER_BLOCKED", "SENT", 30);
        long failed = delivery("quiet", "DANGER_ALREADY_DOWNLOADED", "FAILED", 20);
        long pending = delivery("all", "RULE_BLOCKED", "PENDING", 10);

        assertThat(ids(get(DELIVERIES))).containsExactly(pending, failed, sent);
        assertThat(ids(get(DELIVERIES + "?endpoint=quiet"))).containsExactly(failed);
        assertThat(ids(get(DELIVERIES + "?status=PENDING"))).containsExactly(pending);
        assertThat(ids(get(DELIVERIES + "?eventType=DANGER_BLOCKED"))).containsExactly(sent);
        assertThat(ids(get(DELIVERIES + "?status=SENT&from=" + Instant.now().minus(5, ChronoUnit.DAYS)))).containsExactly(sent, old);
    }

    @Test
    void aRowHasNoPayloadAndANextAttemptOnlyWhilePending() {
        delivery("all", "DANGER_BLOCKED", "FAILED", 20);
        delivery("all", "DANGER_BLOCKED", "PENDING", 10);

        JsonNode rows = get(DELIVERIES).get("rows");

        assertThat(rows.get(0).get("nextAttemptAt").isNull()).isFalse();
        assertThat(rows.get(1).get("nextAttemptAt").isNull()).isTrue();
        assertThat(rows.get(1).get("lastError").asString()).isEqualTo("HTTP 500");
        assertThat(rows.get(1).propertyNames()).containsExactlyInAnyOrder("id", "eventId", "endpoint", "eventType", "status",
                "attempts", "nextAttemptAt", "lastError", "createdAt", "updatedAt");
    }

    @Test
    void theJournalIsPaginatedEvenWhenEventsShareTheirDate() {
        jdbcClient.sql("""
                INSERT INTO webhook_deliveries (event_id, endpoint, event_type, payload, created_at)
                SELECT gen_random_uuid(), 'all', 'DANGER_BLOCKED', '{}', now() - interval '1 minute' FROM generate_series(1, 5)
                """).update();

        JsonNode first = get(DELIVERIES + "?limit=3");
        JsonNode second = get(DELIVERIES + "?limit=3&before=" + first.get("nextCursor").asString());

        assertThat(ids(first)).hasSize(3);
        assertThat(ids(second)).hasSize(2).doesNotContainAnyElementsOf(ids(first));
        assertThat(second.get("nextCursor").isNull()).isTrue();
    }

    @Test
    void theSummaryCountsTheReceivedAndGivenUpEventsOfTheWindow() {
        delivery("all", "DANGER_BLOCKED", "SENT", 3000);
        delivery("all", "DANGER_BLOCKED", "SENT", 30);
        delivery("all", "RULE_BLOCKED", "SENT", 20);
        delivery("all", "RULE_BLOCKED", "FAILED", 10);
        delivery("removed", "DANGER_BLOCKED", "FAILED", 5);
        delivery("quiet", "DANGER_ALREADY_DOWNLOADED", "PENDING", 5);

        assertThat(counts(get(SUMMARY))).as("last 24 hours").containsExactly("all 2 1", "removed 0 1");
        assertThat(counts(get(SUMMARY + "?from=" + Instant.now().minus(5, ChronoUnit.DAYS)))).containsExactly("all 3 1", "removed 0 1");
        assertThat(counts(get(SUMMARY + "?to=" + Instant.now().minus(1, ChronoUnit.HOURS)))).isEmpty();
    }

    private List<String> counts(JsonNode summary) {
        return summary.get("rows").valueStream()
                .map(row -> row.get("endpoint").asString() + " " + row.get("sent").asLong() + " " + row.get("failed").asLong()).toList();
    }

    @Test
    void theDetailGivesThePayloadAsSent() {
        long id = delivery("all", "DANGER_BLOCKED", "SENT", 1);

        JsonNode detail = get(DELIVERIES + "/" + id);

        assertThat(detail.get("payload").asString()).isEqualTo("{\"schemaVersion\":\"1\"}");
        assertThat(detail.get("delivery").get("id").asLong()).isEqualTo(id);
        ResponseEntity<String> unknown = call(HttpMethod.GET, DELIVERIES + "/999999999", AUDIT);
        assertThat(unknown.getStatusCode().value()).isEqualTo(404);
        assertThat(unknown.getBody()).contains("Webhook delivery not found");
    }

    @ParameterizedTest
    @ValueSource(strings = {DELIVERIES + "?status=LOST", DELIVERIES + "?eventType=OTHER", DELIVERIES + "?before=abc",
            DELIVERIES + "?limit=5000", DELIVERIES + "?from=2020-01-01T00:00:00Z", SUMMARY + "?from=2020-01-01T00:00:00Z",
            SUMMARY + "?to=yesterday", DANGEROUS + "?ecosystem=cargo",
            DANGEROUS + "?limit=0", DANGEROUS + "?from=2020-01-01T00:00:00Z"})
    void invalidParametersAreRejected(String path) {
        assertThat(status(HttpMethod.GET, path, AUDIT)).isEqualTo(400);
    }

    @Test
    void onlyTheFailedEventsOfTheApiAreSentAgain() {
        long failed = delivery("all", "DANGER_BLOCKED", "FAILED", 5);
        long otherFailed = delivery("all", "RULE_BLOCKED", "FAILED", 4);
        long sent = delivery("all", "DANGER_BLOCKED", "SENT", 3);
        long pending = delivery("all", "DANGER_BLOCKED", "PENDING", 2);
        long elsewhere = delivery("quiet", "DANGER_ALREADY_DOWNLOADED", "FAILED", 1);

        assertThat(requeued("?endpoint=all")).isEqualTo(2);
        assertThat(requeued("?endpoint=all")).as("idempotent").isZero();

        assertThat(statusOf(failed)).isEqualTo("PENDING 0 true");
        assertThat(statusOf(otherFailed)).isEqualTo("PENDING 0 true");
        assertThat(statusOf(sent)).isEqualTo("SENT 3 false");
        assertThat(statusOf(pending)).isEqualTo("PENDING 3 false");
        assertThat(statusOf(elsewhere)).isEqualTo("FAILED 3 false");
    }

    @Test
    void oneEventIsSentAgainOnlyForItsApi() {
        long wanted = delivery("all", "DANGER_BLOCKED", "FAILED", 5);
        long other = delivery("all", "DANGER_BLOCKED", "FAILED", 4);

        assertThat(requeued("?endpoint=quiet&id=" + wanted)).isZero();
        assertThat(requeued("?endpoint=all&id=" + wanted)).isEqualTo(1);

        assertThat(statusOf(wanted)).startsWith("PENDING");
        assertThat(statusOf(other)).startsWith("FAILED");
    }

    @Test
    void anUnknownOrMissingApiIsRefused() {
        long orphan = delivery("removed", "DANGER_BLOCKED", "FAILED", 5);

        ResponseEntity<String> refused = call(HttpMethod.POST, RETRY + "?endpoint=removed", ACTION);

        assertThat(refused.getStatusCode().value()).isEqualTo(409);
        assertThat(String.valueOf(refused.getHeaders().getContentType())).isEqualTo("application/problem+json");
        assertThat(objectMapper.readTree(refused.getBody()).get("detail").asString()).contains("'removed' is not active");
        assertThat(statusOf(orphan)).startsWith("FAILED");
        assertThat(status(HttpMethod.POST, RETRY, ACTION)).isEqualTo(400);
        assertThat(status(HttpMethod.POST, RETRY + "?endpoint= ", ACTION)).isEqualTo(400);
    }

    @Test
    void dangerousDownloadsShowTheMalwareFirstWithTheirClients() {
        reported("dl-cve", "GHSA-1", false, 0);
        reported("dl-evil", "GHSA-2", false, 9);
        reported("dl-evil", "MAL-1", true, 8);
        reported("dl-never-downloaded", "MAL-2", true, 0);
        allowedFor("dl-cve", null, 10);
        allowedFor("dl-evil", "ci", 60);
        allowedFor("dl-evil", "ci", 50);
        allowedFor("dl-evil", "dev", 40);
        audited("dl-evil", "BLOCK", "https://x", Instant.now());

        JsonNode answer = get(DANGEROUS);

        assertThat(names(answer)).containsExactly("dl-evil", "dl-cve");
        JsonNode evil = answer.get("rows").get(0);
        assertThat(evil.get("malware").asBoolean()).isTrue();
        assertThat(evil.get("version").asString()).isEqualTo("1.0.0");
        assertThat(evil.get("advisoryIds").valueStream().map(JsonNode::asString)).containsExactly("MAL-1", "GHSA-2");
        assertThat(evil.get("requestCount").asLong()).isEqualTo(3);
        assertThat(evil.get("clientCount").asLong()).isEqualTo(2);
        assertThat(evil.get("clients").valueStream().map(JsonNode::asString)).containsExactly("dev", "ci");
        assertThat(Instant.parse(evil.get("firstAllowedAt").asString())).isBefore(Instant.parse(evil.get("lastAllowedAt").asString()));
        assertThat(answer.get("rows").get(1).get("clients").get(0).asString()).as("no client id : its address").isEqualTo("10.0.0.1");
    }

    @Test
    void dangerousDownloadsAreFilteredAndBounded() {
        reported("dl-cve", "GHSA-1", false, 0);
        reported("dl-evil", "MAL-1", true, 1);
        allowedFor("dl-cve", "ci", 10);
        allowedFor("dl-evil", "ci", 120);
        for (int i = 0; i < 25; i++) {
            allowedFor("dl-cve", "client-" + i, 20);
        }

        assertThat(names(get(DANGEROUS + "?malwareOnly=true"))).containsExactly("dl-evil");
        assertThat(names(get(DANGEROUS + "?ecosystem=pypi"))).isEmpty();
        assertThat(names(get(DANGEROUS + "?from=" + Instant.now().minus(1, ChronoUnit.HOURS)))).containsExactly("dl-cve");
        JsonNode first = get(DANGEROUS + "?limit=1&ecosystem=npm");
        assertThat(names(first)).containsExactly("dl-evil");
        assertThat(first.get("truncated").asBoolean()).isTrue();
        JsonNode cve = get(DANGEROUS).get("rows").get(1);
        assertThat(cve.get("clientCount").asLong()).isEqualTo(26);
        assertThat(cve.get("clients").size()).isEqualTo(20);
    }

    @Test
    void theAnalysisIsActiveOnceAnApiIsSubscribed() {
        JsonNode before = get(DANGEROUS).get("analysis");
        assertThat(before.get("active").asBoolean()).isTrue();
        assertThat(before.get("inactiveReason").isNull()).isTrue();
        assertThat(before.get("lookbackDays").asInt()).isEqualTo(90);
        assertThat(before.get("lastMalwareAnalysisAt").isNull()).as("never ran").isTrue();

        jdbcClient.sql("INSERT INTO webhook_endpoint_state (endpoint, malware_pass_at) VALUES ('all', now())").update();

        JsonNode after = get(DANGEROUS).get("analysis");
        assertThat(after.get("lastMalwareAnalysisAt").isNull()).isFalse();
        assertThat(after.get("lastFullAnalysisAt").isNull()).isTrue();
    }
}
