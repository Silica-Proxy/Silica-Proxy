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

package com.silicaproxy.config;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Timeout(20)
class StreamingRequestFactoryTest {

    private static final int CHUNK_SIZE = 20_000;

    private final CountDownLatch testDone = new CountDownLatch(1);
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private HttpServer registry;

    @BeforeEach
    void startRegistry() throws IOException {
        registry = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        registry.setExecutor(executor);
        registry.start();
    }

    @AfterEach
    void stopRegistry() {
        testDone.countDown();
        registry.stop(0);
        executor.shutdownNow();
    }

    private ClientHttpRequest request() throws IOException {
        URI uri = URI.create("http://127.0.0.1:" + registry.getAddress().getPort() + "/file");
        return OutboundHttpClientConfig.streamingRequestFactory(HttpClient.newHttpClient(), Duration.ofSeconds(1))
                .createRequest(uri, HttpMethod.GET);
    }

    @Test
    void shouldReceiveABodyLongerThanTheTimeoutWhileDataKeepsArriving() throws Exception {
        registry.createContext("/file", exchange -> {
            exchange.sendResponseHeaders(200, 12 * CHUNK_SIZE);
            try (exchange) {
                for (int i = 0; i < 12; i++) {
                    pause(200);
                    exchange.getResponseBody().write(new byte[CHUNK_SIZE]);
                    exchange.getResponseBody().flush();
                }
            }
        });

        try (ClientHttpResponse response = request().execute()) {
            assertThat(response.getBody().readAllBytes()).hasSize(12 * CHUNK_SIZE);
        }
    }

    @Test
    void shouldCutABodyThatStopsArriving() throws Exception {
        registry.createContext("/file", exchange -> {
            exchange.sendResponseHeaders(200, 2 * CHUNK_SIZE);
            exchange.getResponseBody().write(new byte[CHUNK_SIZE]);
            exchange.getResponseBody().flush();
            awaitTestEnd();
        });

        try (ClientHttpResponse response = request().execute()) {
            assertThat(response.getBody().readNBytes(CHUNK_SIZE)).hasSize(CHUNK_SIZE);
            long start = System.nanoTime();
            assertThatThrownBy(() -> response.getBody().read()).isInstanceOf(HttpTimeoutException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isBetween(Duration.ofMillis(900), Duration.ofSeconds(5));
        }
    }

    @Test
    void shouldNotCountTheTimeTheCallerTakesBetweenTwoReads() throws Exception {
        registry.createContext("/file", exchange -> {
            exchange.sendResponseHeaders(200, CHUNK_SIZE);
            try (exchange) {
                exchange.getResponseBody().write(new byte[CHUNK_SIZE]);
            }
        });

        try (ClientHttpResponse response = request().execute()) {
            assertThat(response.getBody().read()).isZero();
            Thread.sleep(1_500);
            assertThat(response.getBody().readAllBytes()).hasSize(CHUNK_SIZE - 1);
        }
    }

    @Test
    void shouldTimeOutWhenTheResponseNeverStarts() {
        registry.createContext("/file", exchange -> awaitTestEnd());

        assertThatThrownBy(() -> request().execute()).isInstanceOf(HttpTimeoutException.class);
    }

    private void awaitTestEnd() {
        try {
            testDone.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void pause(long millis) throws IOException {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            throw new IOException(e);
        }
    }
}
