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

import com.jayway.jsonpath.JsonPath;
import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.service.interception.TestArchives;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.exactly;
import static com.github.tomakehurst.wiremock.client.WireMock.matchingJsonPath;
import static com.github.tomakehurst.wiremock.client.WireMock.okJson;
import static com.github.tomakehurst.wiremock.client.WireMock.post;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.serverError;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

// Skills end to end : one scanner validates skills, another (the default ecosystems) only packages.
// The skill scanner keeps fail-open=true, the default, which must not let an unvalidated skill through.
class SkillEcosystemIntegrationTest extends BaseIntegrationTest {

    private static final String SHA = "0123456789abcdef0123456789abcdef01234567";
    private static final String SKILL_URL = "http://raw.githubusercontent.com/Acme/Tools/" + SHA + "/pdf/SKILL.md";
    private static final String ARCHIVE_URL = "http://codeload.github.com/acme/tools/zip/" + SHA;

    @LocalServerPort
    private int port;

    @Autowired
    private JdbcClient jdbcClient;

    @MockitoBean
    private ProxyStreamClient proxyStreamClient;

    private RestClient proxy;

    private record Answer(int status, byte[] body) {
        String step() {
            return JsonPath.read(new String(body), "$.step");
        }
    }

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("silicaproxy.skills.enabled", () -> "true");
        String services = "silicaproxy.external-validation.services.";
        registry.add(services + "skill-scanner.enabled", () -> "true");
        registry.add(services + "skill-scanner.url", () -> "http://localhost:" + wireMock.port() + "/skill-check");
        registry.add(services + "skill-scanner.mode", () -> "sync");
        registry.add(services + "skill-scanner.ecosystems", () -> "skill");
        registry.add(services + "package-scanner.enabled", () -> "true");
        registry.add(services + "package-scanner.url", () -> "http://localhost:" + wireMock.port() + "/package-check");
        registry.add(services + "package-scanner.mode", () -> "sync");
    }

    @BeforeEach
    void setUp() throws Exception {
        for (String table : List.of("company_policies", "api_cache", "external_validation_cache",
                "external_validation_verdicts", "proxy_audit_logs")) {
            jdbcClient.sql("TRUNCATE " + table + " RESTART IDENTITY CASCADE").update();
        }
        wireMock.resetAll();
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setProxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));
        proxy = RestClient.builder().requestFactory(factory).build();
        upstreamServes("skill".getBytes());
    }

    private void upstreamServes(byte[] body) throws Exception {
        when(proxyStreamClient.streamContent(any(), any())).thenAnswer(call -> new ProxyStreamClient.StreamResponse(
                HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream(body)));
    }

    private void scannerAnswers(String verdict) {
        wireMock.stubFor(post(urlEqualTo("/skill-check"))
                .willReturn(okJson("{\"verdict\":\"" + verdict + "\",\"reason\":\"test\"}")));
    }

    private Answer get(String url) {
        return proxy.get().uri(url).header(HttpHeaders.RANGE, "bytes=0-10").exchange((request, response) ->
                new Answer(response.getStatusCode().value(), response.getBody().readAllBytes()));
    }

    private void policy(String version, String action) {
        jdbcClient.sql("""
                INSERT INTO company_policies (package_name, ecosystem, version_pattern, policy_action, reason, updated_by)
                VALUES ('acme/tools', 'skill', ?, ?, 'test', 'test')
                """).params(version, action).update();
    }

    @Test
    void shouldRelayAValidatedSkillAndCacheTheVerdict() {
        scannerAnswers("ALLOWED");

        assertThat(get(SKILL_URL)).satisfies(a -> {
            assertThat(a.status()).isEqualTo(200);
            assertThat(a.body()).isEqualTo("skill".getBytes());
        });
        assertThat(get(SKILL_URL).status()).isEqualTo(200);

        wireMock.verify(exactly(1), postRequestedFor(urlEqualTo("/skill-check"))
                .withRequestBody(matchingJsonPath("$.ecosystem", equalTo("skill")))
                .withRequestBody(matchingJsonPath("$.packageName", equalTo("acme/tools")))
                .withRequestBody(matchingJsonPath("$.version", equalTo(SHA))));
        wireMock.verify(exactly(0), postRequestedFor(urlEqualTo("/package-check")));
    }

    @Test
    void shouldBlockARejectedSkill() throws Exception {
        scannerAnswers("BLOCKED");

        Answer answer = get(SKILL_URL);

        assertThat(answer.status()).isEqualTo(403);
        assertThat(answer.step()).isEqualTo("EXTERNAL_VALIDATION");
        verify(proxyStreamClient, never()).streamContent(anyString(), any());
        assertThat(awaitAudit()).isEqualTo("acme/tools BLOCK EXTERNAL_VALIDATION");
    }

    @Test
    void shouldAnswer429WhenTheFailOpenScannerFails() {
        wireMock.stubFor(post(urlEqualTo("/skill-check")).willReturn(serverError()));

        Answer answer = get(SKILL_URL);

        assertThat(answer.status()).isEqualTo(429);
        assertThat(answer.step()).isEqualTo("EXTERNAL_VALIDATION_UNAVAILABLE");
    }

    @Test
    void shouldBlockABranchUnlessAPolicyAllowsIt() {
        scannerAnswers("ALLOWED");
        String url = "http://raw.githubusercontent.com/acme/tools/main/SKILL.md";

        Answer answer = get(url);
        assertThat(answer.status()).isEqualTo(403);
        assertThat(answer.step()).isEqualTo("SKILL_UNPINNED");
        wireMock.verify(exactly(0), postRequestedFor(urlEqualTo("/skill-check")));

        policy("main", "ALLOW");
        assertThat(get(url).status()).isEqualTo(200);
    }

    @Test
    void shouldInspectTheWholeArchive() throws Exception {
        scannerAnswers("BLOCKED");
        upstreamServes(TestArchives.zip("tools/README.md", "tools/pdf/SKILL.md"));

        assertThat(get(ARCHIVE_URL).step()).isEqualTo("EXTERNAL_VALIDATION");

        ArgumentCaptor<HttpHeaders> headers = ArgumentCaptor.forClass(HttpHeaders.class);
        verify(proxyStreamClient).streamContent(anyString(), headers.capture());
        assertThat(headers.getValue().getFirst(HttpHeaders.RANGE)).isNull();
    }

    @Test
    void shouldRelayAnArchiveWithoutSkillUntouched() throws Exception {
        byte[] archive = TestArchives.tarGz("tools/README.md");
        upstreamServes(archive);

        Answer answer = get(ARCHIVE_URL);

        assertThat(answer.status()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo(archive);
        wireMock.verify(exactly(0), postRequestedFor(urlEqualTo("/skill-check")));
    }

    @Test
    void shouldReportAgentInstructionsUnlessAPolicyBlocksTheRepository() throws Exception {
        upstreamServes(TestArchives.zip("tools/CLAUDE.md"));

        assertThat(get(ARCHIVE_URL).status()).isEqualTo(200);
        assertThat(awaitAudit()).isEqualTo("acme/tools ALLOW AGENT_FILES_DETECTED");

        policy("%", "BLOCK");
        assertThat(get(ARCHIVE_URL).step()).isEqualTo("COMPANY_POLICY");
    }

    // git clone over HTTPS needs this POST : the proxy only relays GET requests.
    @Test
    void shouldRefuseGitClone() {
        int status = proxy.post().uri("http://github.com/acme/tools.git/git-upload-pack").body("x")
                .exchange((request, response) -> response.getStatusCode().value());
        assertThat(status).isEqualTo(405);
    }

    // The audit log is written asynchronously.
    private String awaitAudit() throws InterruptedException {
        Instant deadline = Instant.now().plus(Duration.ofSeconds(15));
        while (Instant.now().isBefore(deadline)) {
            List<String> rows = jdbcClient.sql("SELECT package_name || ' ' || verdict || ' ' || decision_source"
                    + " FROM proxy_audit_logs WHERE ecosystem = 'skill'").query(String.class).list();
            if (!rows.isEmpty()) {
                return rows.getFirst();
            }
            Thread.sleep(100);
        }
        return "no audit row";
    }
}
