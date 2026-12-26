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

import com.silicaproxy.dao.client.ProxyStreamClient;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.client.RestClient;

import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.Proxy;

import static com.github.tomakehurst.wiremock.client.WireMock.anyUrl;
import static com.github.tomakehurst.wiremock.client.WireMock.postRequestedFor;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/** Observation mode : a dangerous package is downloaded, and no API hears about it. */
@TestPropertySource(properties = "silicaproxy.enforcement.mode=OBSERVE")
class WebhookObservationModeTest extends WebhookIntegrationTestSupport {

    @LocalServerPort
    private int port;

    @Autowired
    private RetroactiveAnalysisService analysis;

    @Autowired
    private LateVerdictService lateVerdicts;

    @Autowired
    private WebhookSender sender;

    @Autowired
    private BlockEventService blockEvents;

    @MockitoBean
    private ProxyStreamClient proxyStreamClient;

    @Test
    void neitherTheBlockNorTheDownloadIsReported() throws Exception {
        when(proxyStreamClient.streamContent(any(), any())).thenAnswer(call -> new ProxyStreamClient.StreamResponse(
                HttpStatus.OK, new HttpHeaders(), new ByteArrayInputStream("tarball".getBytes())));
        advisory("MAL-obs", "wh-observed", null);
        allowed("wh-observed");
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setProxy(new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", port)));

        int status = RestClient.builder().requestFactory(factory).build().get()
                .uri("http://registry.npmjs.org/wh-observed/-/wh-observed-1.0.0.tgz").retrieve().toBodilessEntity()
                .getStatusCode().value();
        awaitWouldBlock();
        jdbcClient.sql("INSERT INTO external_validation_verdicts (service_name, package_name, ecosystem, package_version, created_at)"
                + " VALUES ('guardian', 'wh-observed', 'npm', '1.0.0', CURRENT_TIMESTAMP - INTERVAL '2 minutes')").update();
        analysis.analyseIfDue();
        lateVerdicts.reportLateVerdicts();
        sender.sendPending();
        // Nothing may still be waiting to be stored.
        blockEvents.drain();

        assertThat(status).isEqualTo(200);
        assertThat(jdbcClient.sql("SELECT count(*) FROM webhook_deliveries").query(Long.class).single()).isZero();
        wireMock.verify(0, postRequestedFor(anyUrl()));
    }

    private void awaitWouldBlock() throws InterruptedException {
        String sql = "SELECT count(*) FROM proxy_audit_logs WHERE package_name = 'wh-observed' AND verdict = 'WOULD_BLOCK'";
        for (int i = 0; i < 100 && jdbcClient.sql(sql).query(Long.class).single() == 0; i++) {
            Thread.sleep(50);
        }
        assertThat(jdbcClient.sql(sql).query(Long.class).single()).isEqualTo(1);
    }
}
