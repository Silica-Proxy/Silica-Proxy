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

import static org.mockito.Mockito.mock;
import com.silicaproxy.service.interception.ResponseIdentificationService;
import com.silicaproxy.service.interception.HttpsUpgradePolicy;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.Verdict;
import com.silicaproxy.config.Metrics;

import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.model.dto.ClientIdentity;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.service.audit.AuditLogService;
import com.silicaproxy.service.decision.SecurityService;
import com.silicaproxy.dao.npm.NpmTarballIndexDao;
import com.silicaproxy.properties.NpmPackumentIndexProperties;
import com.silicaproxy.properties.NpmPackumentIndexProperties.UnidentifiedTarballAction;
import com.silicaproxy.service.interception.NpmPackumentIndex;
import com.silicaproxy.service.interception.PackageIdentificationService;
import com.silicaproxy.service.interception.PackageIdentificationService.Identification;
import com.silicaproxy.service.interception.PackageIdentificationService.Outcome;
import com.silicaproxy.service.interception.ParsedPackage;
import com.silicaproxy.service.interception.UrlParserService;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Instant;
import java.util.List;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class ProxyControllerTest {

    // Identification mocked : exercises the controller's orchestration only (decision, audit,
    // metrics, relay). Detection itself is covered by PackageIdentificationServiceTest.
    private MockMvc mockMvc;

    // Real PackageIdentificationService + real NpmPackumentIndex over a mocked URL parser : for the
    // scenarios that span a packument relay and the tarball request it makes identifiable.
    private MockMvc endToEndMockMvc;

    @Mock
    private SecurityService securityService;

    @Mock
    private AuditLogService auditLogService;

    @Mock
    private ProxyStreamClient proxyStreamClient;

    @Mock
    private PackageIdentificationService packageIdentification;

    @Mock
    private UrlParserService urlParserService;

    @Mock
    private NpmTarballIndexDao npmTarballIndexDao;

    private final MeterRegistry meterRegistry = new SimpleMeterRegistry();

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        NpmPackumentIndexProperties indexProperties =
                new NpmPackumentIndexProperties(true, 10_000, 60, 8L * 1024 * 1024, UnidentifiedTarballAction.ALLOW, 128L * 1024 * 1024, 16);
        NpmPackumentIndex index = new NpmPackumentIndex(new JsonMapper(), indexProperties, npmTarballIndexDao);
        mockMvc = MockMvcBuilders.standaloneSetup(new ProxyController(securityService, auditLogService,
                proxyStreamClient, packageIdentification, index, HttpsUpgradePolicy.upgradeAll(),
                mock(ResponseIdentificationService.class), new ProxyControllerMetrics(meterRegistry), new JsonMapper())).build();
        PackageIdentificationService realIdentification =
                new PackageIdentificationService(urlParserService, index, indexProperties);
        endToEndMockMvc = MockMvcBuilders.standaloneSetup(new ProxyController(securityService, auditLogService,
                proxyStreamClient, realIdentification, index, HttpsUpgradePolicy.upgradeAll(),
                mock(ResponseIdentificationService.class), new ProxyControllerMetrics(meterRegistry), new JsonMapper())).build();
    }

    private void evaluate(String packageName, String version, String ecosystem) {
        when(packageIdentification.identify(anyString(), anyString(), any(HttpHeaders.class)))
                .thenReturn(new Identification(new ParsedPackage(packageName, version, ecosystem), Outcome.EVALUATE, false));
    }

    private void bypass(String ecosystem) {
        when(packageIdentification.identify(anyString(), anyString(), any(HttpHeaders.class)))
                .thenReturn(new Identification(ParsedPackage.unknown(ecosystem), Outcome.BYPASS, false));
    }

    @Test
    void shouldStreamValidPackageWithHeaders() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");
        
        byte[] fakeTarball = "fake-tarball-content".getBytes();
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(fakeTarball)
                ));

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                        .header("Authorization", "Bearer secret-token"))
                .andExpect(status().isOk())
                .andExpect(content().bytes(fakeTarball));

        verify(securityService).getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString());
        verify(proxyStreamClient).streamContent(eq("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"), any(HttpHeaders.class));
        verify(auditLogService).logAudit(eq("lodash"), eq("4.17.21"), eq("npm"), eq("COMPANY_POLICY"), eq("ALLOW"), anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @Test
    void shouldCloseUpstreamResponseAfterForwarding() throws Exception {
        // Regression test: forwardRequest() used to never release the ClientHttpResponse behind
        // streamContent() (StreamUtils.copy() only reads the body, it never closes anything),
        // leaking a connection on every proxied request. The underlying response wrapped in
        // StreamResponse must be closed once forwarding completes.
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");

        byte[] fakeTarball = "fake-tarball-content".getBytes();
        java.io.Closeable underlyingResponse = mock(java.io.Closeable.class);
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(fakeTarball),
                        underlyingResponse
                ));

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isOk())
                .andExpect(content().bytes(fakeTarball));

        verify(underlyingResponse).close();
    }

    @Test
    void shouldBlockPackageAndReturnRfc7807() throws Exception {
        DecisionResult blocked = new DecisionResult(DecisionSource.PUBLIC_VULN, Verdict.BLOCK, "Known vulnerability CVE-1234");
        when(securityService.getDecision(eq("lodash"), eq("4.17.20"), eq("npm"), anyString())).thenReturn(blocked);
        evaluate("lodash", "4.17.20", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"))
                .andExpect(status().isForbidden())
                .andExpect(header().string("Content-Type", "application/problem+json;charset=UTF-8"))
                .andExpect(jsonPath("$.title").value("Forbidden"))
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.detail").value("Known vulnerability CVE-1234"))
                .andExpect(jsonPath("$.step").value("PUBLIC_VULN"))
                .andExpect(jsonPath("$.package").value("lodash"))
                .andExpect(jsonPath("$.version").value("4.17.20"))
                .andExpect(jsonPath("$.ecosystem").value("npm"));

        verify(securityService).getDecision(eq("lodash"), eq("4.17.20"), eq("npm"), anyString());
        verifyNoInteractions(proxyStreamClient);
        verify(auditLogService).logAudit(eq("lodash"), eq("4.17.20"), eq("npm"), eq("PUBLIC_VULN"), eq("BLOCK"), anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @Test
    void shouldStripPortWhenUpgradingToHttps() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");
        
        byte[] fakeTarball = "fake-tarball-content".getBytes();
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(fakeTarball)
                ));

        // We simulate a request where Tomcat's own connector accepted the connection on port 8080
        // (request.getLocalPort()), and that same port leaked into the reconstructed absolute URL
        // -- a connector artifact, not a genuine target port, so it must be stripped.
        mockMvc.perform(get("http://registry.npmjs.org:8080/lodash/-/lodash-4.17.21.tgz")
                        .with(req -> {
                            req.setLocalPort(8080);
                            return req;
                        }))
                .andExpect(status().isOk())
                .andExpect(content().bytes(fakeTarball));

        verify(proxyStreamClient).streamContent(eq("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"), any(HttpHeaders.class));
    }

    @Test
    void shouldPreserveGenuinePortDistinctFromConnectorPort() throws Exception {
        // Unlike shouldStripPortWhenUpgradingToHttps above, here the absolute URI's port (8081)
        // genuinely differs from the connector's own local port (8080, request.getLocalPort()):
        // it is part of the original request (e.g. a private mirror on a non-standard port) and
        // must be preserved rather than silently dropped (spec bug: previously always stripped).
        bypass("unknown");

        byte[] fakeContent = "mirror-content".getBytes();
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(fakeContent)
                ));

        mockMvc.perform(get("http://mirror.interne:8081/artifact.jar")
                        .with(req -> {
                            req.setLocalPort(8080);
                            return req;
                        }))
                .andExpect(status().isOk())
                .andExpect(content().bytes(fakeContent));

        verify(proxyStreamClient).streamContent(eq("https://mirror.interne:8081/artifact.jar"), any(HttpHeaders.class));
    }

    @Test
    void shouldNotUpgradeOrStripPortForLocalhost() throws Exception {
        bypass("unknown");
        
        byte[] fakeContent = "local-content".getBytes();
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(fakeContent)
                ));

        mockMvc.perform(get("http://localhost:8080/npm/lodash"))
                .andExpect(status().isOk())
                .andExpect(content().bytes(fakeContent));

        verify(proxyStreamClient).streamContent(eq("http://localhost:8080/npm/lodash"), any(HttpHeaders.class));
    }

    @Test
    void shouldBypassSecurityCheckForUnknownPackages() throws Exception {
        bypass("maven");

        byte[] fakeContent = "system-version-info".getBytes();
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(fakeContent)
                ));

        mockMvc.perform(get("http://repo1.maven.org/api/system/version"))
                .andExpect(status().isOk())
                .andExpect(content().bytes(fakeContent));

        verifyNoInteractions(securityService);
        assertThat(meterRegistry.get(Metrics.BYPASS_METRIC)
                .tag(Metrics.TAG_ECOSYSTEM, "maven")
                .counter().count()).isEqualTo(1.0);
        verify(proxyStreamClient).streamContent(eq("https://repo1.maven.org/api/system/version"), any(HttpHeaders.class));
    }

    @Test
    void shouldIncrementBypassMetricForFullyUnrecognizedUrl() throws Exception {
        bypass("unknown");
        stubStreaming("some-content".getBytes());

        double before = meterRegistry.find(Metrics.BYPASS_METRIC)
                .tag(Metrics.TAG_ECOSYSTEM, "unknown").counter() == null ? 0.0
                : meterRegistry.get(Metrics.BYPASS_METRIC).tag(Metrics.TAG_ECOSYSTEM, "unknown").counter().count();

        mockMvc.perform(get("http://unknown-host.example/some/random/path"))
                .andExpect(status().isOk());

        verifyNoInteractions(securityService);
        assertThat(meterRegistry.get(Metrics.BYPASS_METRIC)
                .tag(Metrics.TAG_ECOSYSTEM, "unknown").counter().count() - before).isEqualTo(1.0);
    }

    private void stubStreaming(byte[] content) throws Exception {
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(
                        HttpStatus.OK,
                        new HttpHeaders(),
                        new ByteArrayInputStream(content)
                ));
    }

    @Test
    void shouldStreamWhenDecisionIsWhitelist() throws Exception {
        DecisionResult whitelisted = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Approved by security team");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(whitelisted);
        evaluate("lodash", "4.17.21", "npm");
        stubStreaming("whitelisted-content".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isOk());

        verify(auditLogService).logAudit(eq("lodash"), eq("4.17.21"), eq("npm"), eq("COMPANY_POLICY"), eq("ALLOW"), anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @Test
    void shouldBlockAndReturnRfc7807WhenDecisionIsBlacklist() throws Exception {
        DecisionResult blacklisted = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.BLOCK, "Banned by security team");
        when(securityService.getDecision(eq("shelljs"), eq("0.8.5"), eq("npm"), anyString())).thenReturn(blacklisted);
        evaluate("shelljs", "0.8.5", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/shelljs/-/shelljs-0.8.5.tgz"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("SecurityBlocked: Banned by security team"))
                .andExpect(jsonPath("$.step").value("COMPANY_POLICY"))
                .andExpect(jsonPath("$.detail").value("Banned by security team"));

        verifyNoInteractions(proxyStreamClient);
        verify(auditLogService).logAudit(eq("shelljs"), eq("0.8.5"), eq("npm"), eq("COMPANY_POLICY"), eq("BLOCK"), anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @Test
    void shouldUseQuarantineBlockedErrorCodeForQuarantineStep() throws Exception {
        DecisionResult quarantined = new DecisionResult(DecisionSource.REGISTRY_QUARANTINE, Verdict.BLOCK, "Published less than 7 days ago");
        when(securityService.getDecision(eq("new-pkg"), eq("0.0.1"), eq("npm"), anyString())).thenReturn(quarantined);
        evaluate("new-pkg", "0.0.1", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/new-pkg/-/new-pkg-0.0.1.tgz"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("QuarantineBlocked: Published less than 7 days ago"))
                .andExpect(jsonPath("$.step").value("REGISTRY_QUARANTINE"))
                .andExpect(jsonPath("$.type").value("about:blank"))
                .andExpect(jsonPath("$.title").value("Forbidden"));
    }

    @Test
    void shouldGiveTheEndOfTheQuarantineInTheNpmError() throws Exception {
        String reason = "Published 2 days ago (required threshold: 7 days).";
        DecisionResult quarantined = DecisionResult.block(DecisionSource.REGISTRY_QUARANTINE, reason,
                List.of(new DecisionFinding(FindingType.QUARANTINE, "registry", null, reason, null,
                        Instant.parse("2027-01-06T10:15:30.123Z"))));
        when(securityService.getDecision(eq("new-pkg"), eq("0.0.1"), eq("npm"), anyString())).thenReturn(quarantined);
        evaluate("new-pkg", "0.0.1", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/new-pkg/-/new-pkg-0.0.1.tgz"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(
                        "QuarantineBlocked: " + reason + " Quarantine ends on 2027-01-06T10:15:30Z."))
                .andExpect(jsonPath("$.detail").value(reason));
    }

    @Test
    void shouldKeepControlCharactersOutOfTheNpmError() throws Exception {
        DecisionResult deprecated = DecisionResult.block(DecisionSource.REGISTRY_DEPRECATION, "Deprecated:\n\u001B[31muse other\n");
        when(securityService.getDecision(eq("old-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(deprecated);
        evaluate("old-pkg", "1.0.0", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/old-pkg/-/old-pkg-1.0.0.tgz"))
                .andExpect(jsonPath("$.error").value("SecurityBlocked: Deprecated: [31muse other"));
    }

    @Test
    void shouldAnswer429WithRetryAfterForAnUpstreamThrottledBlock() throws Exception {
        DecisionResult throttled = DecisionResult.block(DecisionSource.UPSTREAM_THROTTLED, "Registry is rate-limiting the proxy");
        when(securityService.getDecision(eq("busy-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(throttled);
        evaluate("busy-pkg", "1.0.0", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/busy-pkg/-/busy-pkg-1.0.0.tgz"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "30"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.error").value("UpstreamThrottled: Registry is rate-limiting the proxy"))
                .andExpect(jsonPath("$.step").value("UPSTREAM_THROTTLED"))
                .andExpect(jsonPath("$.status").value(429))
                .andExpect(jsonPath("$.title").value("Too Many Requests"));

        verifyNoInteractions(proxyStreamClient);
        verify(auditLogService).logAudit(eq("busy-pkg"), eq("1.0.0"), eq("npm"), eq("UPSTREAM_THROTTLED"), eq("BLOCK"),
                anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    // A fail-closed external validation service without a verdict yet : temporary, so 429 rather
    // than a 403 an artifacts repository would remember.
    @ParameterizedTest
    @CsvSource({
            "EXTERNAL_VALIDATION_PENDING, ExternalValidationPending",
            "EXTERNAL_VALIDATION_UNAVAILABLE, ExternalValidationUnavailable"
    })
    void shouldAnswer429WithRetryAfterWhileAnExternalValidationVerdictIsMissing(
            DecisionSource sourceType, String errorCode) throws Exception {
        DecisionResult temporary = DecisionResult.block(sourceType, "External validation in progress (scanner); retry later.");
        when(securityService.getDecision(eq("new-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(temporary);
        evaluate("new-pkg", "1.0.0", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/new-pkg/-/new-pkg-1.0.0.tgz"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string(HttpHeaders.RETRY_AFTER, "30"))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.error").value(errorCode + ": External validation in progress (scanner); retry later."))
                .andExpect(jsonPath("$.step").value(sourceType.name()))
                .andExpect(jsonPath("$.status").value(429))
                .andExpect(jsonPath("$.detail").value("External validation in progress (scanner); retry later."));

        verifyNoInteractions(proxyStreamClient);
        verify(auditLogService).logAudit(eq("new-pkg"), eq("1.0.0"), eq("npm"), eq(sourceType.name()), eq("BLOCK"),
                anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @ParameterizedTest
    @EnumSource(value = DecisionSource.class, names = {"REGISTRY_QUARANTINE", "UPSTREAM_THROTTLED",
            "EXTERNAL_VALIDATION_PENDING", "EXTERNAL_VALIDATION_UNAVAILABLE"},
            mode = EnumSource.Mode.EXCLUDE)
    void shouldUseSecurityBlockedErrorCodeForEveryNonQuarantineBlockingStep(DecisionSource sourceType) throws Exception {
        DecisionResult blocked = DecisionResult.block(sourceType, "Blocked for test reasons");
        when(securityService.getDecision(eq("some-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(blocked);
        evaluate("some-pkg", "1.0.0", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/some-pkg/-/some-pkg-1.0.0.tgz"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("SecurityBlocked: Blocked for test reasons"))
                .andExpect(jsonPath("$.step").value(sourceType.name()));

        verifyNoInteractions(proxyStreamClient);
    }

    @Test
    void shouldAllowWhenApiCacheDecisionIsAllow() throws Exception {
        DecisionResult cached = new DecisionResult(DecisionSource.API_CACHE, Verdict.ALLOW, "Validated via API cache");
        when(securityService.getDecision(eq("safe-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(cached);
        evaluate("safe-pkg", "1.0.0", "npm");
        stubStreaming("ok".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/safe-pkg/-/safe-pkg-1.0.0.tgz"))
                .andExpect(status().isOk());
    }

    @Test
    void shouldAllowWhenDecisionIsDefault() throws Exception {
        DecisionResult defaultAllow = new DecisionResult(DecisionSource.DEFAULT, Verdict.ALLOW, "Allowed by default (no blocking rule).");
        when(securityService.getDecision(eq("unrated-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(defaultAllow);
        evaluate("unrated-pkg", "1.0.0", "npm");
        stubStreaming("ok".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/unrated-pkg/-/unrated-pkg-1.0.0.tgz"))
                .andExpect(status().isOk());
    }

    @Test
    void shouldReturnBadGatewayWhenUpstreamRegistryFailsAfterAllow() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenThrow(new IOException("Connection refused"));

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isBadGateway());

        // The decision was made and audited even if the upstream relay failed afterwards.
        verify(auditLogService).logAudit(eq("lodash"), eq("4.17.21"), eq("npm"), eq("COMPANY_POLICY"), eq("ALLOW"), anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @Test
    void shouldLogAuditWithExactReasonAndNonNegativeExecutionTime() throws Exception {
        DecisionResult blocked = new DecisionResult(DecisionSource.PUBLIC_VULN, Verdict.BLOCK, "Known vulnerability CVE-9999");
        when(securityService.getDecision(eq("vuln-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(blocked);
        evaluate("vuln-pkg", "1.0.0", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/vuln-pkg/-/vuln-pkg-1.0.0.tgz"))
                .andExpect(status().isForbidden());

        ArgumentCaptor<String> reasonCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Integer> executionTimeCaptor = ArgumentCaptor.forClass(Integer.class);
        verify(auditLogService).logAudit(
                eq("vuln-pkg"), eq("1.0.0"), eq("npm"), eq("PUBLIC_VULN"), eq("BLOCK"),
                reasonCaptor.capture(), executionTimeCaptor.capture(), anyString(), any(ClientIdentity.class));

        assertThat(reasonCaptor.getValue()).isEqualTo("Known vulnerability CVE-9999");
        assertThat(executionTimeCaptor.getValue()).isGreaterThanOrEqualTo(0);
    }

    @Test
    void shouldLogClientIdentity() throws Exception {
        DecisionResult blocked = new DecisionResult(DecisionSource.PUBLIC_VULN, Verdict.BLOCK, "Known vulnerability CVE-9999");
        when(securityService.getDecision(eq("vuln-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(blocked);
        evaluate("vuln-pkg", "1.0.0", "npm");

        // MockMvc's remote address is 127.0.0.1, on a connection LoomProxyServer did not register.
        mockMvc.perform(get("http://registry.npmjs.org/vuln-pkg/-/vuln-pkg-1.0.0.tgz")
                        .header("Proxy-Authorization", "Basic " + Base64.getEncoder().encodeToString("ci-runner:s3cret".getBytes(StandardCharsets.UTF_8)))
                        .header("X-Forwarded-For", "6.6.6.6")
                        .header("User-Agent", "npm/10.8.2 node/v22.11.0"))
                .andExpect(status().isForbidden());

        ArgumentCaptor<ClientIdentity> clientCaptor = ArgumentCaptor.forClass(ClientIdentity.class);
        verify(auditLogService).logAudit(eq("vuln-pkg"), eq("1.0.0"), eq("npm"), eq("PUBLIC_VULN"), eq("BLOCK"),
                anyString(), anyInt(), anyString(), clientCaptor.capture());
        assertThat(clientCaptor.getValue())
                .isEqualTo(new ClientIdentity("127.0.0.1", "npm/10.8.2 node/v22.11.0", "ci-runner"));
    }

    @Test
    void shouldPropagateMultipleRequestHeadersToUpstreamOnAllow() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");
        stubStreaming("ok".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz")
                        .header("Authorization", "Bearer secret-token")
                        .header("X-NPM-Auth", "npm-token-value"))
                .andExpect(status().isOk());

        ArgumentCaptor<HttpHeaders> headersCaptor = ArgumentCaptor.forClass(HttpHeaders.class);
        verify(proxyStreamClient).streamContent(anyString(), headersCaptor.capture());

        HttpHeaders forwarded = headersCaptor.getValue();
        assertThat(forwarded.getFirst("Authorization")).isEqualTo("Bearer secret-token");
        assertThat(forwarded.getFirst("X-NPM-Auth")).isEqualTo("npm-token-value");
    }

    @Test
    void shouldIncrementDecisionCounterTaggedByVerdictSourceAndEcosystemOnAllow() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");
        stubStreaming("ok".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isOk());

        assertThat(meterRegistry.get(Metrics.DECISIONS_METRIC)
                .tag(Metrics.TAG_VERDICT, "ALLOW")
                .tag(Metrics.TAG_SOURCE, "COMPANY_POLICY")
                .tag(Metrics.TAG_ECOSYSTEM, "npm")
                .counter().count()).isEqualTo(1.0);
    }

    @Test
    void shouldIncrementDecisionCounterTaggedByVerdictSourceAndEcosystemOnBlock() throws Exception {
        DecisionResult blocked = new DecisionResult(DecisionSource.PUBLIC_VULN, Verdict.BLOCK, "Known vulnerability CVE-1234");
        when(securityService.getDecision(eq("lodash"), eq("4.17.20"), eq("npm"), anyString())).thenReturn(blocked);
        evaluate("lodash", "4.17.20", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"))
                .andExpect(status().isForbidden());

        assertThat(meterRegistry.get(Metrics.DECISIONS_METRIC)
                .tag(Metrics.TAG_VERDICT, "BLOCK")
                .tag(Metrics.TAG_SOURCE, "PUBLIC_VULN")
                .tag(Metrics.TAG_ECOSYSTEM, "npm")
                .counter().count()).isEqualTo(1.0);
    }

    @Test
    void shouldIncrementDecisionCounterForWhitelistAndBlacklistVerdicts() throws Exception {
        DecisionResult whitelisted = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Approved by security team");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(whitelisted);
        evaluate("lodash", "4.17.21", "npm");
        stubStreaming("whitelisted-content".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isOk());

        DecisionResult blacklisted = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.BLOCK, "Banned by security team");
        when(securityService.getDecision(eq("shelljs"), eq("0.8.5"), eq("npm"), anyString())).thenReturn(blacklisted);
        evaluate("shelljs", "0.8.5", "npm");

        mockMvc.perform(get("http://registry.npmjs.org/shelljs/-/shelljs-0.8.5.tgz"))
                .andExpect(status().isForbidden());

        assertThat(meterRegistry.get(Metrics.DECISIONS_METRIC)
                .tag(Metrics.TAG_VERDICT, "ALLOW").tag(Metrics.TAG_SOURCE, "COMPANY_POLICY").tag(Metrics.TAG_ECOSYSTEM, "npm")
                .counter().count()).isEqualTo(1.0);
        assertThat(meterRegistry.get(Metrics.DECISIONS_METRIC)
                .tag(Metrics.TAG_VERDICT, "BLOCK").tag(Metrics.TAG_SOURCE, "COMPANY_POLICY").tag(Metrics.TAG_ECOSYSTEM, "npm")
                .counter().count()).isEqualTo(1.0);
    }

    @Test
    void shouldAccumulateDecisionCounterAcrossRepeatedRequestsForSameTags() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.DEFAULT, Verdict.ALLOW, "Allowed by default (no blocking rule).");
        when(securityService.getDecision(eq("unrated-pkg"), eq("1.0.0"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("unrated-pkg", "1.0.0", "npm");
        stubStreaming("ok".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/unrated-pkg/-/unrated-pkg-1.0.0.tgz")).andExpect(status().isOk());
        mockMvc.perform(get("http://registry.npmjs.org/unrated-pkg/-/unrated-pkg-1.0.0.tgz")).andExpect(status().isOk());
        mockMvc.perform(get("http://registry.npmjs.org/unrated-pkg/-/unrated-pkg-1.0.0.tgz")).andExpect(status().isOk());

        assertThat(meterRegistry.get(Metrics.DECISIONS_METRIC)
                .tag(Metrics.TAG_VERDICT, "ALLOW")
                .tag(Metrics.TAG_SOURCE, "DEFAULT")
                .tag(Metrics.TAG_ECOSYSTEM, "npm")
                .counter().count()).isEqualTo(3.0);
    }

    @Test
    void shouldForwardQueryStringToUpstreamUrl() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");
        stubStreaming("ok".getBytes());

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz?cache=false"))
                .andExpect(status().isOk());

        verify(proxyStreamClient).streamContent(eq("https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz?cache=false"), any(HttpHeaders.class));
    }

    // JdkClientHttpRequestFactory (Java HttpClient) exposes HTTP/2 pseudo-headers (ex: ":status: 200")
    // in the response map. The ProxyController must filter them before transmitting to the downstream
    // HTTP/1.1 client, for which Apache HttpClient rejects any header starting with ":" with
    // "Invalid header: :status: 200" and marks the remote repository as offline.

    @Test
    void shouldNotForwardHttp2PseudoHeadersToDownstreamClient() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");

        HttpHeaders upstreamHeaders = new HttpHeaders();
        upstreamHeaders.add(":status", "200");
        upstreamHeaders.add(":path", "/lodash/-/lodash-4.17.21.tgz");
        upstreamHeaders.add(":scheme", "https");
        upstreamHeaders.add("Content-Type", "application/octet-stream");
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, upstreamHeaders,
                        new ByteArrayInputStream("data".getBytes())));

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist(":status"))
                .andExpect(header().doesNotExist(":path"))
                .andExpect(header().doesNotExist(":scheme"))
                .andExpect(header().string("Content-Type", "application/octet-stream"));
    }

    @Test
    void shouldForwardNormalHeadersWhenUpstreamAlsoSendsPseudoHeaders() throws Exception {
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed");
        when(securityService.getDecision(eq("lodash"), eq("4.17.21"), eq("npm"), anyString())).thenReturn(allowed);
        evaluate("lodash", "4.17.21", "npm");

        HttpHeaders upstreamHeaders = new HttpHeaders();
        upstreamHeaders.add(":status", "200");
        upstreamHeaders.add("Cache-Control", "max-age=3600");
        upstreamHeaders.add("ETag", "\"abc123\"");
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, upstreamHeaders,
                        new ByteArrayInputStream(new byte[0])));

        mockMvc.perform(get("http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "max-age=3600"))
                .andExpect(header().string("ETag", "\"abc123\""))
                .andExpect(header().doesNotExist(":status"));
    }

    @Test
    void shouldTagBypassWithNpmWhenMetadataDetectorRecognisesUnknownHost() throws Exception {
        when(packageIdentification.identify(anyString(), anyString(), any(HttpHeaders.class)))
                .thenReturn(new Identification(new ParsedPackage("@jsr/zerun__group-deps", ParsedPackage.UNKNOWN, "npm"),
                        Outcome.BYPASS, true));
        when(proxyStreamClient.streamContent(anyString(), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream("{}".getBytes())));

        mockMvc.perform(get("http://npm.jsr.io/@jsr/zerun__group-deps")
                        .header("Accept", "application/vnd.npm.install-v1+json"))
                .andExpect(status().isOk());

        // Intercepted URL for the parser/detector, https-upgraded one for the packument index.
        verify(packageIdentification).identify(eq("http://npm.jsr.io/@jsr/zerun__group-deps"),
                eq("https://npm.jsr.io/@jsr/zerun__group-deps"), any(HttpHeaders.class));
        verify(securityService, never()).getDecision(anyString(), anyString(), anyString(), anyString());
        verify(proxyStreamClient).streamContent(eq("https://npm.jsr.io/@jsr/zerun__group-deps"), any(HttpHeaders.class));
        assertThat(meterRegistry.get(Metrics.BYPASS_METRIC)
                .tag(Metrics.TAG_ECOSYSTEM, "npm").counter().count()).isEqualTo(1.0);
    }

    @Test
    void shouldIdentifyTarballFromRelayedPackumentWhateverTheUrlLayout() throws Exception {
        // 1. Packument on an unknown host : bypassed, but its dist.tarball URLs get indexed.
        when(urlParserService.parseUrl(anyString())).thenReturn(new ParsedPackage("unknown", "unknown", "unknown"));
        when(urlParserService.detectNpmMetadata(anyString(), any(HttpHeaders.class)))
                .thenReturn(Optional.of(new ParsedPackage("@jsr/zerun__group-deps", "unknown", "npm")));
        String packument = """
                {"name":"@jsr/zerun__group-deps","versions":{"0.1.5":{"version":"0.1.5",
                 "dist":{"tarball":"https://npm.jsr.io/~/11/@jsr/zerun__group-deps/0.1.5.tgz"}}}}
                """;
        HttpHeaders jsonHeaders = new HttpHeaders();
        jsonHeaders.add("Content-Type", "application/vnd.npm.install-v1+json");
        when(proxyStreamClient.streamContent(eq("https://npm.jsr.io/@jsr/zerun__group-deps"), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, jsonHeaders,
                        new ByteArrayInputStream(packument.getBytes())));

        endToEndMockMvc.perform(get("http://npm.jsr.io/@jsr/zerun__group-deps"))
                .andExpect(status().isOk())
                .andExpect(content().string(packument));
        verify(securityService, never()).getDecision(anyString(), anyString(), anyString(), anyString());

        // 2. Tarball with the JSR layout : the parser still cannot name a version, the index can.
        DecisionResult allowed = new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.ALLOW, "Allowed by test");
        when(securityService.getDecision(eq("@jsr/zerun__group-deps"), eq("0.1.5"), eq("npm"), anyString())).thenReturn(allowed);
        byte[] tarball = "fake-tarball".getBytes();
        when(proxyStreamClient.streamContent(eq("https://npm.jsr.io/~/11/@jsr/zerun__group-deps/0.1.5.tgz"), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream(tarball)));

        endToEndMockMvc.perform(get("http://npm.jsr.io/~/11/@jsr/zerun__group-deps/0.1.5.tgz"))
                .andExpect(status().isOk())
                .andExpect(content().bytes(tarball));

        verify(securityService).getDecision(eq("@jsr/zerun__group-deps"), eq("0.1.5"), eq("npm"), anyString());
        verify(auditLogService).logAudit(eq("@jsr/zerun__group-deps"), eq("0.1.5"), eq("npm"), eq("COMPANY_POLICY"), eq("ALLOW"),
                anyString(), anyInt(), anyString(), any(ClientIdentity.class));
    }

    @Test
    void shouldBlockTarballIdentifiedThroughPackumentIndex() throws Exception {
        when(urlParserService.parseUrl(anyString())).thenReturn(new ParsedPackage("unknown", "unknown", "unknown"));
        when(urlParserService.detectNpmMetadata(anyString(), any(HttpHeaders.class)))
                .thenReturn(Optional.of(new ParsedPackage("unknown", "unknown", "npm")));
        HttpHeaders jsonHeaders = new HttpHeaders();
        jsonHeaders.add("Content-Type", "application/json; charset=utf-8");
        String packument = "{\"name\":\"evil\",\"versions\":{\"1.0.0\":{\"dist\":{\"tarball\":\"https://mirror.internal/blobs/abc.tgz\"}}}}";
        when(proxyStreamClient.streamContent(eq("https://mirror.internal/evil"), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, jsonHeaders, new ByteArrayInputStream(packument.getBytes())));
        endToEndMockMvc.perform(get("http://mirror.internal/evil")).andExpect(status().isOk());

        when(securityService.getDecision(eq("evil"), eq("1.0.0"), eq("npm"), anyString()))
                .thenReturn(new DecisionResult(DecisionSource.COMPANY_POLICY, Verdict.BLOCK, "Known malware"));

        endToEndMockMvc.perform(get("http://mirror.internal/blobs/abc.tgz"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.package").value("evil"))
                .andExpect(jsonPath("$.version").value("1.0.0"));
        verify(proxyStreamClient, never()).streamContent(eq("https://mirror.internal/blobs/abc.tgz"), any(HttpHeaders.class));
    }

    @Test
    void shouldNotIndexNonJsonOrNonOkMetadataResponses() throws Exception {
        when(urlParserService.parseUrl(anyString())).thenReturn(new ParsedPackage("unknown", "unknown", "npm"));
        HttpHeaders html = new HttpHeaders();
        html.add("Content-Type", "text/html");
        String body = "{\"name\":\"x\",\"versions\":{\"1.0.0\":{\"dist\":{\"tarball\":\"https://r.internal/x.tgz\"}}}}";
        when(proxyStreamClient.streamContent(eq("https://r.internal/x"), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, html, new ByteArrayInputStream(body.getBytes())));
        HttpHeaders json = new HttpHeaders();
        json.add("Content-Type", "application/json");
        when(proxyStreamClient.streamContent(eq("https://r.internal/y"), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.NOT_FOUND, json, new ByteArrayInputStream(body.getBytes())));
        when(proxyStreamClient.streamContent(eq("https://r.internal/x.tgz"), any(HttpHeaders.class)))
                .thenReturn(new ProxyStreamClient.StreamResponse(HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream(new byte[0])));

        endToEndMockMvc.perform(get("http://r.internal/x")).andExpect(status().isOk()).andExpect(content().string(body));
        endToEndMockMvc.perform(get("http://r.internal/y")).andExpect(status().isNotFound());
        endToEndMockMvc.perform(get("http://r.internal/x.tgz")).andExpect(status().isOk());

        verify(securityService, never()).getDecision(anyString(), anyString(), anyString(), anyString());
    }
}
