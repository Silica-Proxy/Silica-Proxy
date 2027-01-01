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

package com.silicaproxy.controller.admin;

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.policy.ExternalValidationCacheDao;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AdminApiControllerTest extends BaseIntegrationTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @LocalServerPort
    private int port;

    private final RestClient restClient = RestClient.create();
    private final JdbcClient jdbcClient;
    private final ExternalValidationCacheDao cacheDao;

    @Autowired
    AdminApiControllerTest(JdbcClient jdbcClient, ExternalValidationCacheDao cacheDao) {
        this.jdbcClient = jdbcClient;
        this.cacheDao = cacheDao;
    }

    @BeforeEach
    void cleanDb() {
        jdbcClient.sql("TRUNCATE proxy_audit_logs, company_policies, external_validation_cache, external_validation_verdicts,"
                        + " external_validation_events")
                .update();
        jdbcClient.sql("DELETE FROM public_vulnerabilities WHERE id LIKE 'TEST-%' OR id LIKE 'MAL-TEST-%'").update();
    }

    private void audit(String pkg, String version, String verdict, String source, String client, int secondsAgo) {
        jdbcClient.sql("""
                INSERT INTO proxy_audit_logs (timestamp, package_name, package_version, ecosystem, decision_source, verdict,
                                              reason, execution_time_ms, full_url, client_ip, client_id)
                VALUES (now() - make_interval(secs => :ago), :pkg, :version, 'npm', :source, :verdict, 'r', 5, 'https://x', '10.0.0.1', :client)
                """)
                .param("ago", secondsAgo).param("pkg", pkg).param("version", version)
                .param("source", source).param("verdict", verdict).param("client", client)
                .update();
    }

    private JsonNode get(String path) {
        return JSON.readTree(restClient.get().uri("http://localhost:" + port + path).retrieve().body(String.class));
    }

    private static List<String> packages(JsonNode rows) {
        List<String> names = new ArrayList<>();
        rows.forEach(r -> names.add(r.get("packageName").asString()));
        return names;
    }

    @Test
    void decisionsAreFilteredByVerdictKindAndPackage() {
        audit("lodash", "4.17.21", "ALLOW", "API_CACHE", "ci", 30);
        audit("left-pad", "1.3.0", "BLOCK", "REGISTRY_QUARANTINE", "ci", 20);
        audit("pending-pkg", "1.0.0", "BLOCK", "EXTERNAL_VALIDATION_PENDING", "dev", 10);

        assertThat(packages(get("/api/admin/audit/decisions").get("rows")))
                .containsExactly("pending-pkg", "left-pad", "lodash");
        assertThat(packages(get("/api/admin/audit/decisions?verdict=BLOCK").get("rows"))).containsExactly("left-pad");
        assertThat(packages(get("/api/admin/audit/decisions?verdict=RETRY").get("rows"))).containsExactly("pending-pkg");
        assertThat(packages(get("/api/admin/audit/decisions?package=pad").get("rows"))).containsExactly("left-pad");
        assertThat(packages(get("/api/admin/audit/decisions?package==lodash").get("rows"))).containsExactly("lodash");
        assertThat(packages(get("/api/admin/audit/decisions?client=dev").get("rows"))).containsExactly("pending-pkg");
    }

    @Test
    void decisionsArePaginatedWithAKeysetCursor() {
        audit("a", "1", "ALLOW", "API_CACHE", "ci", 30);
        audit("b", "1", "ALLOW", "API_CACHE", "ci", 20);
        audit("c", "1", "ALLOW", "API_CACHE", "ci", 10);

        JsonNode first = get("/api/admin/audit/decisions?limit=2");
        assertThat(packages(first.get("rows"))).containsExactly("c", "b");
        String cursor = first.get("nextCursor").asString();

        JsonNode second = get("/api/admin/audit/decisions?limit=2&before=" + cursor);
        assertThat(packages(second.get("rows"))).containsExactly("a");
        assertThat(second.get("nextCursor").isNull()).isTrue();

        // Live tail : only what is newer than a cursor ("b" here).
        assertThat(packages(get("/api/admin/audit/decisions?after=" + cursor).get("rows"))).containsExactly("c");
    }

    @Test
    void oneDecisionIsReadByIdAndTimestamp() {
        audit("lodash", "4.17.21", "ALLOW", "API_CACHE", "ci", 5);
        JsonNode row = get("/api/admin/audit/decisions").get("rows").get(0);

        JsonNode detail = get("/api/admin/audit/decisions/" + row.get("id").asLong() + "?timestamp=" + row.get("timestamp").asString());

        assertThat(detail.get("packageName").asString()).isEqualTo("lodash");
        assertThat(detail.get("fullUrl").asString()).isEqualTo("https://x");
    }

    @Test
    void summaryCountsDefinitiveBlocksApartFromRetryLater() {
        audit("lodash", "1", "ALLOW", "API_CACHE", "ci", 30);
        audit("left-pad", "1", "BLOCK", "REGISTRY_QUARANTINE", "ci", 20);
        audit("left-pad", "2", "BLOCK", "REGISTRY_QUARANTINE", "dev", 15);
        audit("pending", "1", "BLOCK", "EXTERNAL_VALIDATION_PENDING", "ci", 10);

        JsonNode summary = get("/api/admin/audit/summary?bucket=hour");

        assertThat(summary.get("totals").get("total").asLong()).isEqualTo(4);
        assertThat(summary.get("totals").get("allowed").asLong()).isEqualTo(1);
        assertThat(summary.get("totals").get("blocked").asLong()).isEqualTo(2);
        assertThat(summary.get("totals").get("retryLater").asLong()).isEqualTo(1);
        assertThat(summary.get("topPackages").get(0).get("key").asString()).isEqualTo("left-pad");
        assertThat(summary.get("topPackages").get(0).get("count").asLong()).isEqualTo(2);
        assertThat(summary.get("series").size()).isPositive();
    }

    @Test
    void observedBlocksAreCountedApartFromAppliedOnes() {
        audit("left-pad", "1", "BLOCK", "PUBLIC_VULN_MALWARE", "ci", 40);
        audit("vite", "8", "WOULD_BLOCK", "REGISTRY_QUARANTINE", "ci", 30);
        audit("vite", "9", "WOULD_BLOCK", "REGISTRY_QUARANTINE", "ci", 20);
        audit("pending", "1", "WOULD_BLOCK", "EXTERNAL_VALIDATION_PENDING", "ci", 10);

        JsonNode summary = get("/api/admin/audit/summary?bucket=hour");
        JsonNode totals = summary.get("totals");
        assertThat(totals.get("blocked").asLong()).isEqualTo(1);
        assertThat(totals.get("retryLater").asLong()).isZero();
        assertThat(totals.get("wouldBlock").asLong()).isEqualTo(2);
        assertThat(totals.get("wouldRetry").asLong()).isEqualTo(1);
        long seriesWouldBlock = 0;
        for (JsonNode bucket : summary.get("series")) {
            seriesWouldBlock += bucket.get("wouldBlock").asLong();
        }
        assertThat(seriesWouldBlock).isEqualTo(2);
        assertThat(summary.get("blocksBySource").size()).isEqualTo(1);
        assertThat(summary.get("wouldBlocksBySource").get(0).get("key").asString()).isEqualTo("REGISTRY_QUARANTINE");
        assertThat(summary.get("topWouldBlockPackages").size()).isEqualTo(1);
        assertThat(summary.get("topWouldBlockPackages").get(0).get("count").asLong()).isEqualTo(2);

        assertThat(packages(get("/api/admin/audit/decisions?verdict=WOULD_BLOCK").get("rows"))).containsExactly("vite", "vite");
        assertThat(packages(get("/api/admin/audit/decisions?verdict=WOULD_RETRY").get("rows"))).containsExactly("pending");
        assertThat(packages(get("/api/admin/audit/decisions?verdict=RETRY").get("rows"))).isEmpty();
    }

    @Test
    void versionsAndDistinctDecisionsOfAPackage() {
        audit("left-pad", "1.3.0", "ALLOW", "API_CACHE", "ci", 30);
        audit("left-pad", "1.3.0", "BLOCK", "REGISTRY_QUARANTINE", "dev", 10);
        audit("right-pad", "2.0.0", "ALLOW", "API_CACHE", "ci", 10);

        JsonNode versions = get("/api/admin/audit/versions?ecosystem=npm&packageName=left-pad");
        assertThat(versions.size()).isEqualTo(1);
        assertThat(versions.get(0).get("hits").asLong()).isEqualTo(2);
        assertThat(versions.get(0).get("lastVerdict").asString()).isEqualTo("BLOCK");

        JsonNode distinct = get("/api/admin/audit/distinct?ecosystem=npm&pattern=left-*&pattern=nothing");
        assertThat(packages(distinct)).containsExactly("left-pad");
        assertThat(distinct.get(0).get("clients").size()).isEqualTo(2);
    }

    @Test
    void invalidParametersAreRejected() {
        assertThatThrownBy(() -> get("/api/admin/audit/decisions?verdict=MAYBE"))
                .isInstanceOf(HttpClientErrorException.BadRequest.class);
        assertThatThrownBy(() -> get("/api/admin/audit/decisions?from=2020-01-01T00:00:00Z&to=2026-01-01T00:00:00Z"))
                .isInstanceOf(HttpClientErrorException.BadRequest.class);
        assertThatThrownBy(() -> get("/api/admin/audit/decisions?ecosystem=cargo"))
                .isInstanceOf(HttpClientErrorException.BadRequest.class);
        assertThatThrownBy(() -> get("/api/admin/audit/decisions?limit=5000"))
                .isInstanceOf(HttpClientErrorException.BadRequest.class);
    }

    @Test
    void policiesUseTheGitOpsWildcardNotation() {
        jdbcClient.sql("""
                INSERT INTO company_policies (package_name, ecosystem, version_pattern, policy_action, reason, updated_by)
                VALUES ('@acme/%', 'npm', '%', 'BLOCK', 'Dependency confusion', 'gitops_sync')
                """).update();

        JsonNode policies = get("/api/admin/policies?ecosystem=npm");

        assertThat(policies.size()).isEqualTo(1);
        assertThat(policies.get(0).get("versionPattern").asString()).isEqualTo("*");
        assertThat(policies.get(0).get("action").asString()).isEqualTo("BLOCK");
    }

    @Test
    void vulnerabilitiesAreSearchedByIdAndAlias() {
        jdbcClient.sql("""
                INSERT INTO public_vulnerabilities (id, source, package_name, ecosystem, summary, affected_versions, cvss_score, related_ids)
                VALUES ('TEST-1', 'OSV', 'lodash', 'npm', 'Prototype pollution', '["4.17.20"]', 7.4, '["CVE-2099-0001"]'),
                       ('MAL-TEST-2', 'OPENSSF', 'evil', 'npm', 'Malware', '[]', NULL, '[]')
                """).update();

        assertThat(get("/api/admin/vulnerabilities/search?q=test-1").get(0).get("id").asString()).isEqualTo("TEST-1");
        assertThat(get("/api/admin/vulnerabilities/search?q=CVE-2099-0001").get(0).get("id").asString()).isEqualTo("TEST-1");
        assertThat(get("/api/admin/vulnerabilities/advisories/TEST-1").get(0).get("affectedVersions").asString())
                .contains("4.17.20");
        // Other test classes of the same fork may have imported malware too : only ours matters here.
        List<String> malware = new ArrayList<>();
        get("/api/admin/vulnerabilities/malware?ecosystem=npm&limit=1000").forEach(v -> malware.add(v.get("id").asString()));
        assertThat(malware).contains("MAL-TEST-2").doesNotContain("TEST-1");
        assertThat(get("/api/admin/vulnerabilities/advisories/UNKNOWN").size()).isZero();
    }

    private void serviceCall(String service, String mode, String event, String verdict, int minutesAgo) {
        jdbcClient.sql("""
                INSERT INTO external_validation_events (occurred_at, service_name, package_name, ecosystem, package_version, mode, event, verdict)
                VALUES (now() - make_interval(mins => :ago), :service, 'pkg', 'npm', '1.0.0', :mode, :event, :verdict)
                """)
                .param("ago", minutesAgo).param("service", service).param("mode", mode).param("event", event).param("verdict", verdict)
                .update();
    }

    private List<String> callCounts(String query) {
        List<String> counts = new ArrayList<>();
        get("/api/admin/external-validation/summary" + query).get("rows").forEach(r -> counts.add(r.get("service").asString()
                + " " + r.get("mode").asString() + " " + r.get("result").asString() + " " + r.get("count").asLong()));
        return counts;
    }

    @Test
    void theExternalValidationSummaryCountsTheCallsOfTheWindowByResult() {
        serviceCall("deep", "ASYNC", "TRIGGERED", null, 10);
        serviceCall("deep", "ASYNC", "TRIGGERED", null, 9);
        serviceCall("deep", "ASYNC", "TRIGGER_ERROR", null, 8);
        serviceCall("deep", "ASYNC", "ACK_VERDICT", "BLOCKED", 7);
        serviceCall("deep", "ASYNC", "CALLBACK", "ALLOWED", 6);
        serviceCall("fast", "SYNC", "SYNC_RESULT", "ERROR", 5);
        serviceCall("fast", "SYNC", "SYNC_RESULT", "ERROR", 3000);
        serviceCall("fast", "SYNC", "SYNC_RESULT", "UNKNOWN", 5);
        // Neither is a call nor an answer that was used.
        serviceCall("deep", "ASYNC", "TIMEOUT", null, 4);
        serviceCall("deep", "ASYNC", "CALLBACK_REJECTED", "BLOCKED", 3);

        assertThat(callCounts("")).as("last 24 hours").containsExactly("deep ASYNC ALLOWED 1", "deep ASYNC BLOCKED 1",
                "deep ASYNC TRIGGERED 2", "deep ASYNC TRIGGER_ERROR 1", "fast SYNC ERROR 1", "fast SYNC UNKNOWN_VERDICT 1");
        assertThat(callCounts("?from=" + Instant.now().minus(5, ChronoUnit.DAYS))).contains("fast SYNC ERROR 2");
        assertThat(callCounts("?to=" + Instant.now().minus(1, ChronoUnit.HOURS))).isEmpty();
    }

    @Test
    void externalValidationPendingQueueAndVerdicts() {
        jdbcClient.sql("""
                INSERT INTO external_validation_cache (service_name, package_name, ecosystem, package_version, mode, status, expires_at)
                VALUES ('scanner', 'lodash', 'npm', '1.0.0', 'ASYNC', 'PENDING', now() + interval '1 hour')
                """).update();
        jdbcClient.sql("""
                INSERT INTO external_validation_verdicts (service_name, package_name, ecosystem, package_version, reason)
                VALUES ('scanner', 'evil', 'npm', '6.6.6', 'malicious install script')
                """).update();

        assertThat(get("/api/admin/external-validation/pending").get(0).get("status").asString()).isEqualTo("PENDING");
        assertThat(get("/api/admin/external-validation/status-counts").get(0).get("count").asLong()).isEqualTo(1);
        assertThat(get("/api/admin/external-validation/verdicts?ecosystem=npm&exactPackage=evil").get(0).get("version").asString())
                .isEqualTo("6.6.6");
        assertThat(get("/api/admin/external-validation/entries?ecosystem=npm&packageName=lodash").size()).isEqualTo(1);
    }

    @Test
    void cachesJobsAndLocksAreListed() {
        assertThat(get("/api/admin/caches").size()).isEqualTo(5);
        List<String> jobs = new ArrayList<>();
        get("/api/admin/sync/jobs").forEach(j -> jobs.add(j.get("jobId").asString()));
        assertThat(jobs).contains("gitops-sync", "osv-npm");
        assertThat(get("/api/admin/sync/runs?limit=5").isArray()).isTrue();
        assertThat(get("/api/admin/sync/locks").isArray()).isTrue();
        assertThat(get("/api/admin/packages/metadata?ecosystem=npm&packageName=lodash").has("published")).isTrue();
    }

    @Test
    void effectiveConfigurationMasksSecrets() {
        JsonNode properties = get("/api/admin/config").get("properties");

        assertThat(properties.get("security.api-auth.key-read").asString()).isEqualTo("****");
        assertThat(properties.get("quarantine.enabled").asString()).isIn("true", "false");
        assertThat(properties.has("upstream-throttle.enabled")).isTrue();
        assertThat(properties.get("enforcement.mode").asString()).isEqualTo("ENFORCE");
    }

    private void validationEvent(String pkg, String version, String event, String verdict, int secondsAgo) {
        jdbcClient.sql("""
                INSERT INTO external_validation_events (occurred_at, service_name, package_name, ecosystem, package_version, mode, event, verdict)
                VALUES (now() - make_interval(secs => :ago), 'scanner', :pkg, 'npm', :version, 'ASYNC', :event, :verdict)
                """)
                .param("ago", secondsAgo).param("pkg", pkg).param("version", version)
                .param("event", event).param("verdict", verdict)
                .update();
    }

    @Test
    void aRetryLaterDecisionCarriesTheValidationResultThatFollowedIt() {
        audit("pending-pkg", "1.0.0", "BLOCK", "EXTERNAL_VALIDATION_PENDING", "ci", 60);
        audit("lodash", "4.17.21", "ALLOW", "API_CACHE", "ci", 50);
        validationEvent("pending-pkg", "1.0.0", "TRIGGERED", null, 61);
        validationEvent("pending-pkg", "1.0.0", "CALLBACK", "ALLOWED", 30);
        validationEvent("pending-pkg", "1.0.0", "TIMEOUT", null, 5);
        validationEvent("pending-pkg", "1.0.0", "CALLBACK", "BLOCKED", 300);

        JsonNode rows = get("/api/admin/audit/decisions").get("rows");
        JsonNode pending = rows.get(1);
        assertThat(pending.get("packageName").asString()).isEqualTo("pending-pkg");
        assertThat(pending.get("validationEvent").asString()).isEqualTo("CALLBACK");
        assertThat(pending.get("validationVerdict").asString()).isEqualTo("ALLOWED");
        assertThat(pending.get("validationService").asString()).isEqualTo("scanner");
        assertThat(pending.get("validationAt").isNull()).isFalse();
        assertThat(rows.get(0).get("validationEvent").isNull()).isTrue();

        JsonNode events = get("/api/admin/external-validation/events?ecosystem=npm&packageName=pending-pkg&version=1.0.0");
        List<String> kinds = new ArrayList<>();
        events.forEach(e -> kinds.add(e.get("event").asString()));
        assertThat(kinds).containsExactly("CALLBACK", "TRIGGERED", "CALLBACK", "TIMEOUT");
    }

    @Test
    void anExpiredPendingIsRecordedAsATimeoutEvent() {
        jdbcClient.sql("""
                INSERT INTO external_validation_cache (service_name, package_name, ecosystem, package_version, mode, status, expires_at)
                VALUES ('scanner', 'late', 'npm', '1.0.0', 'ASYNC', 'PENDING', now() - interval '1 minute')
                """).update();

        cacheDao.expireTimedOutPending();

        JsonNode events = get("/api/admin/external-validation/events?ecosystem=npm&packageName=late&version=1.0.0");
        assertThat(events.size()).isEqualTo(1);
        assertThat(events.get(0).get("event").asString()).isEqualTo("TIMEOUT");
        assertThat(events.get(0).get("mode").asString()).isEqualTo("ASYNC");
    }

    @Test
    void anUnknownDecisionIs404() {
        assertThatThrownBy(() -> get("/api/admin/audit/decisions/999999?timestamp=2026-11-30T10:00:00Z"))
                .isInstanceOf(HttpClientErrorException.NotFound.class);
    }
}
