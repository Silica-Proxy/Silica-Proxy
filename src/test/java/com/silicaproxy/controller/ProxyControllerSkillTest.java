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
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.dao.client.UpstreamThrottle;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.service.audit.AuditLogService;
import com.silicaproxy.service.decision.SecurityService;
import com.silicaproxy.properties.SkillsProperties;
import com.silicaproxy.service.interception.ArchiveInspector;
import com.silicaproxy.service.interception.ClientIdentityResolver;
import com.silicaproxy.service.interception.HttpsUpgradePolicy;
import com.silicaproxy.service.interception.NpmPackumentIndex;
import com.silicaproxy.service.interception.PackageIdentificationService;
import com.silicaproxy.service.interception.PackageIdentificationService.Identification;
import com.silicaproxy.service.interception.PackageIdentificationService.Outcome;
import com.silicaproxy.service.interception.ParsedPackage;
import com.silicaproxy.service.interception.ResponseIdentificationService;
import com.silicaproxy.service.interception.TestArchives;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/** Relay of the skill downloads by the controller : archive inspection, report of the agent files. */
class ProxyControllerSkillTest {

    private static final String URL = "http://codeload.github.com/acme/tools/zip/main";
    private static final ParsedPackage REPOSITORY = new ParsedPackage("acme/tools", "main", "skill");

    private final SecurityService securityService = mock(SecurityService.class);
    private final ProxyStreamClient upstream = mock(ProxyStreamClient.class);
    private final PackageIdentificationService identification = mock(PackageIdentificationService.class);
    private final SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();

    @BeforeEach
    void identifiedAs() {
        identifiedAs(Outcome.INSPECT_ARCHIVE);
    }

    private void identifiedAs(Outcome outcome) {
        when(identification.identify(anyString(), anyString(), any())).thenReturn(new Identification(REPOSITORY, outcome, false));
    }

    private void upstreamAnswers(HttpStatus status, InputStream body) throws IOException {
        HttpHeaders headers = new HttpHeaders();
        headers.set("X-Upstream", "yes");
        when(upstream.streamContent(anyString(), any())).thenReturn(new ProxyStreamClient.StreamResponse(status, headers, body));
    }

    private MockHttpServletResponse call(ArchiveInspector inspector) throws Exception {
        ProxyController controller = new ProxyController(securityService, mock(AuditLogService.class), upstream, identification,
                mock(NpmPackumentIndex.class), HttpsUpgradePolicy.upgradeAll(), mock(ResponseIdentificationService.class),
                new ProxyControllerMetrics(meterRegistry), new JsonMapper(), ClientIdentityResolver.untrusting(),
                UpstreamThrottle.standalone(), 30, inspector);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        return mvc.perform(get(URL).header("Range", "bytes=0-1").header("If-None-Match", "x")
                .header("Accept-Encoding", "gzip").header("Authorization", "token")).andReturn().getResponse();
    }

    private MockHttpServletResponse call() throws Exception {
        return call(new ArchiveInspector(SkillsProperties.disabled()));
    }

    @Test
    void shouldRelayAnArchiveWithoutAgentFileAndCountTheBypass() throws Exception {
        byte[] archive = TestArchives.zip("tools/README.md");
        upstreamAnswers(HttpStatus.OK, new ByteArrayInputStream(archive));

        MockHttpServletResponse response = call();

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.getContentAsByteArray()).isEqualTo(archive);
        assertThat(response.getHeader("X-Upstream")).isEqualTo("yes");
        assertThat(meterRegistry.get(Metrics.BYPASS_METRIC).counter().count()).isEqualTo(1.0);
        verifyNoInteractions(securityService);

        ArgumentCaptor<HttpHeaders> sent = ArgumentCaptor.forClass(HttpHeaders.class);
        verify(upstream).streamContent(anyString(), sent.capture());
        assertThat(sent.getValue().getFirst("Authorization")).isEqualTo("token");
        for (String header : new String[] {"Range", "If-None-Match", "Accept-Encoding"}) {
            assertThat(sent.getValue().getFirst(header)).as(header).isNull();
        }
    }

    @Test
    void shouldRelayNothingOfABlockedArchive() throws Exception {
        upstreamAnswers(HttpStatus.OK, new ByteArrayInputStream(TestArchives.zip("tools/SKILL.md")));
        when(securityService.getDecision(eq("acme/tools"), eq("main"), eq("skill"), anyString()))
                .thenReturn(DecisionResult.block(DecisionSource.SKILL_UNPINNED, "unpinned"));

        MockHttpServletResponse response = call();

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(response.getContentAsString()).startsWith("{").contains("SKILL_UNPINNED");
        assertThat(response.getHeader("X-Upstream")).isNull();
    }

    @Test
    void shouldRelayAnApprovedSkillArchive() throws Exception {
        byte[] archive = TestArchives.tarGz("tools/SKILL.md");
        upstreamAnswers(HttpStatus.OK, new ByteArrayInputStream(archive));
        when(securityService.getDecision(anyString(), anyString(), anyString(), anyString()))
                .thenReturn(DecisionResult.allow(DecisionSource.COMPANY_POLICY, "reviewed"));

        assertThat(call().getContentAsByteArray()).isEqualTo(archive);
    }

    @Test
    void shouldReportTheAgentFilesOfAnArchive() throws Exception {
        upstreamAnswers(HttpStatus.OK, new ByteArrayInputStream(TestArchives.zip("tools/CLAUDE.md")));
        when(securityService.getAgentFilesDecision(REPOSITORY, "CLAUDE.md"))
                .thenReturn(DecisionResult.allow(DecisionSource.AGENT_FILES_DETECTED, "CLAUDE.md"));

        assertThat(call().getStatus()).isEqualTo(200);
        verify(securityService).getAgentFilesDecision(REPOSITORY, "CLAUDE.md");
    }

    @Test
    void shouldReportAnAgentFileRequestedDirectly() throws Exception {
        identifiedAs(Outcome.REPORT_AGENT_FILES);
        upstreamAnswers(HttpStatus.OK, new ByteArrayInputStream("instructions".getBytes()));
        when(securityService.getAgentFilesDecision(REPOSITORY, URL))
                .thenReturn(DecisionResult.allow(DecisionSource.AGENT_FILES_DETECTED, URL));

        assertThat(call().getContentAsString()).isEqualTo("instructions");
    }

    @Test
    void shouldRelayAnUpstreamErrorWithoutInspectingIt() throws Exception {
        upstreamAnswers(HttpStatus.NOT_FOUND, new ByteArrayInputStream("absent".getBytes()));

        MockHttpServletResponse response = call();

        assertThat(response.getStatus()).isEqualTo(404);
        assertThat(response.getContentAsString()).isEqualTo("absent");
        verifyNoInteractions(securityService);
    }

    @Test
    void shouldAskToRetryWhenTooManyArchivesAreInspected() throws Exception {
        ArchiveInspector saturated = mock(ArchiveInspector.class);
        when(saturated.inspect(any())).thenReturn(Optional.empty());
        upstreamAnswers(HttpStatus.OK, new ByteArrayInputStream(TestArchives.zip("tools/README.md")));

        MockHttpServletResponse response = call(saturated);

        assertThat(response.getStatus()).isEqualTo(429);
        assertThat(response.getHeader("Retry-After")).isEqualTo("30");
        assertThat(response.getContentAsString()).contains("EXTERNAL_VALIDATION_UNAVAILABLE");
    }

    @Test
    void shouldAnswerBadGatewayWhenTheUpstreamFailsDuringTheInspection() throws Exception {
        upstreamAnswers(HttpStatus.OK, new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("connection reset");
            }
        });

        assertThat(call().getStatus()).isEqualTo(502);
    }
}
