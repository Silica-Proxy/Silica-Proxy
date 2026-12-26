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

package com.silicaproxy.dao.client;

import com.silicaproxy.config.NonProxyAwareProxySelector;
import com.silicaproxy.dao.client.WebhookClient.Outcome;
import com.silicaproxy.dao.client.WebhookClient.Result;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;

/** An API that is down, silent or endless : tried again later, within a bounded time. */
class WebhookClientTest {

    private final WebhookClient client = new WebhookClient(HttpClient.newHttpClient());

    private Result post(int port) {
        return client.post(new Endpoint("http://127.0.0.1:" + port + "/e", null, true, true, true, true, true, 0, true, false), "{}");
    }

    // Reads the request, answers with raw bytes, then keeps the connection open until the server is closed.
    private static ServerSocket server(String answer) throws IOException {
        ServerSocket server = new ServerSocket(0, 10, InetAddress.getLoopbackAddress());
        Thread.ofVirtual().start(() -> {
            try (Socket socket = server.accept()) {
                socket.getInputStream().read(new byte[8192]);
                socket.getOutputStream().write(answer.getBytes(StandardCharsets.US_ASCII));
                socket.getOutputStream().flush();
                while (socket.getInputStream().read() >= 0) {
                    // Until the client gives up.
                }
            } catch (IOException e) {
                // The test is over.
            }
        });
        return server;
    }

    @Test
    void aSilentOrEndlessApiIsGivenUpAfterTheTimeout() throws Exception {
        try (ServerSocket silent = server("");
                ServerSocket endless = server("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nstart")) {
            Instant start = Instant.now();
            CompletableFuture<Result> first = CompletableFuture.supplyAsync(() -> post(silent.getLocalPort()));
            CompletableFuture<Result> second = CompletableFuture.supplyAsync(() -> post(endless.getLocalPort()));

            assertThat(first.get()).isEqualTo(new Result(Outcome.RETRY, "No response within 10 s"));
            assertThat(second.get()).isEqualTo(new Result(Outcome.RETRY, "No response within 10 s"));
            assertThat(Duration.between(start, Instant.now())).isBetween(WebhookClient.TIMEOUT.minusMillis(100),
                    WebhookClient.TIMEOUT.plusSeconds(10));
        }
    }

    @Test
    void anUnreachableApiIsTriedAgain() throws Exception {
        int closedPort;
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            closedPort = server.getLocalPort();
        }

        Result result = post(closedPort);

        assertThat(result.outcome()).isEqualTo(Outcome.RETRY);
        assertThat(result.error()).contains("ConnectException");
    }

    private static Result postPublic(WebhookClient client, String url) {
        return client.post(new Endpoint(url, null, true, true, true, true, true, 0, false, false), "{}");
    }

    @Test
    void behindTheCorporateProxyAHostOnlyItKnowsIsAccepted() throws Exception {
        String unknown = "http://only-the-proxy-knows.invalid/e";
        try (ServerSocket proxy = server("HTTP/1.1 204 X\r\n\r\n")) {
            WebhookClient proxied = new WebhookClient(HttpClient.newBuilder().proxy(new NonProxyAwareProxySelector(
                    new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", proxy.getLocalPort())), "direct.invalid")).build());

            assertThat(postPublic(proxied, "http://10.0.0.1/e").error()).contains("SSRF Blocked");
            assertThat(postPublic(proxied, "http://localhost/e").error()).contains("SSRF Blocked");
            assertThat(postPublic(proxied, "http://direct.invalid/e").error()).contains("Unable to resolve");
            assertThat(postPublic(client, unknown).error()).contains("Unable to resolve");
            assertThat(postPublic(proxied, unknown).outcome()).isEqualTo(Outcome.SENT);
        }
    }

    @ParameterizedTest
    @CsvSource({"200, SENT", "202, SENT", "204, SENT", "301, REJECTED", "400, REJECTED", "401, REJECTED", "404, REJECTED",
            "408, RETRY", "413, REJECTED", "429, RETRY", "500, RETRY", "503, RETRY"})
    void theStatusDecides(int status, Outcome outcome) throws Exception {
        String length = status == 204 ? "" : "Content-Length: 0\r\n";
        try (ServerSocket server = server("HTTP/1.1 " + status + " X\r\n" + length + "\r\n")) {
            assertThat(post(server.getLocalPort()).outcome()).isEqualTo(outcome);
        }
    }
}
