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

import com.silicaproxy.config.Metrics;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import java.time.Duration;
import java.time.Instant;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Observation mode end to end : every block becomes an audited download, and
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
class ObservationModeIntegrationTest extends ObservationModeTestSupport {

    private static final String CRITICAL = """
            {"vulns": [{"id": "GHSA-crit", "severity": [{"type": "CVSS_V3",
              "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}]}""";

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

    @Test
    void quarantinedPackageIsDownloadedAndAudited() throws Exception {
        published("obs-young", 1, "{}");

        assertThat(download("obs-young")).isEqualTo(200);
        assertThat(audited("obs-young")).isEqualTo("WOULD_BLOCK/REGISTRY_QUARANTINE");
        assertThat(meterRegistry.get(Metrics.OBSERVING_METRIC).gauge().value()).isEqualTo(1.0);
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

    private void assertObserved(String name, DecisionSource source) throws Exception {
        assertThat(download(name)).isEqualTo(200);
        assertThat(audited(name)).isEqualTo("WOULD_BLOCK/" + source);
    }

    private void localAdvisory(String id, String name, String versions, String ranges) {
        jdbcClient.sql("""
                INSERT INTO public_vulnerabilities (id, source, package_name, ecosystem, summary, affected_versions,
                                                    affected_ranges, cvss_score)
                VALUES (:id, 'OSV', :name, 'npm', 'advisory', :versions::jsonb, :ranges::jsonb, 9.8)
                """).param("id", id).param("name", name).param("versions", versions).param("ranges", ranges).update();
    }

    @Test
    void localVulnerabilityIsObservedWithoutAnyNetworkCall() throws Exception {
        localAdvisory("GHSA-obs-local", "obs-local-cve", "[\"1.0.0\"]", "[]");

        assertObserved("obs-local-cve", DecisionSource.PUBLIC_VULN);
        wireMock.verify(0, postRequestedFor(urlEqualTo("/v1/query")));
    }

    @Test
    void localMalwareIsObserved() throws Exception {
        localAdvisory("MAL-obs-1", "obs-local-malware", "[\"1.0.0\"]", "[]");

        assertObserved("obs-local-malware", DecisionSource.PUBLIC_VULN_MALWARE);
    }

    @Test
    void liveMalwareIsObserved() throws Exception {
        published("obs-live-malware", 60, "{}");
        osvAnswers(MALWARE);

        assertObserved("obs-live-malware", DecisionSource.OSV_LIVE);
    }

    @Test
    void companyBlockIsObserved() throws Exception {
        jdbcClient.sql("""
                INSERT INTO company_policies (package_name, ecosystem, version_pattern, policy_action, reason, updated_by)
                VALUES ('obs-policy', 'npm', '%', 'BLOCK', 'no', 'test')
                """).update();

        assertObserved("obs-policy", DecisionSource.COMPANY_POLICY);
    }

    @Test
    void ingestionAnomalyIsObserved() throws Exception {
        jdbcClient.sql("""
                INSERT INTO vulnerability_ingestion_anomalies
                    (vulnerability_id, source, package_name, ecosystem, suspicious_version, cvss_score)
                VALUES ('PYSEC-obs', 'OSV', 'other', 'pypi', 'obs-anomaly@1.0.0', 9.8)
                """).update();

        assertObserved("obs-anomaly", DecisionSource.PUBLIC_VULN_ANOMALY);
    }

    @Test
    void cachedBlockIsObserved() throws Exception {
        jdbcClient.sql("""
                INSERT INTO api_cache (package_name, ecosystem, package_version, is_secure, api_source, expires_at)
                VALUES ('obs-cached', 'npm', '1.0.0', false, 'OSV_LIVE', now() + interval '1 day')
                """).update();

        assertObserved("obs-cached", DecisionSource.API_CACHE);
    }

    @Test
    void scannerBlockIsObserved() throws Exception {
        published("obs-scanner-block", 60, "{}");
        scannerAnswers("{\"verdict\": \"BLOCKED\", \"reason\": \"suspicious\"}");

        assertObserved("obs-scanner-block", DecisionSource.EXTERNAL_VALIDATION);
    }

    @Test
    void unavailableScannerIsObserved() throws Exception {
        published("obs-scanner-down", 60, "{}");
        wireMock.stubFor(post(urlEqualTo("/external-validate")).willReturn(aResponse().withStatus(500)));
        // The first request records the failed trigger, the next one reports the service as unavailable.
        assertObserved("obs-scanner-down", DecisionSource.EXTERNAL_VALIDATION_PENDING);
        jdbcClient.sql("DELETE FROM proxy_audit_logs").update();

        assertObserved("obs-scanner-down", DecisionSource.EXTERNAL_VALIDATION_UNAVAILABLE);
    }

    @Test
    void rateLimitedRegistryIsObserved() throws Exception {
        wireMock.stubFor(get(urlEqualTo("/obs-throttled")).willReturn(aResponse().withStatus(429).withHeader("Retry-After", "60")));

        assertObserved("obs-throttled", DecisionSource.UPSTREAM_THROTTLED);
    }

    @Test
    void allowedPackageStaysAnAllow() throws Exception {
        published("obs-clean", 60, "{}");

        assertThat(download("obs-clean")).isEqualTo(200);
        assertThat(audited("obs-clean")).startsWith("ALLOW/");
    }
}
