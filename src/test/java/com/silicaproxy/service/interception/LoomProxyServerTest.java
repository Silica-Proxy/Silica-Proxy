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


package com.silicaproxy.service.interception;

import com.silicaproxy.BaseIntegrationTest;
import com.silicaproxy.dao.client.ProxyStreamClient;
import com.silicaproxy.model.dto.ClientIdentity;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;

// Reduced from the 30s/60s production defaults so the idle-timeout test below runs in ~1s
// instead of 30s. A distinct property set gives this class its own (not shared) Spring context,
// so it doesn't affect the timeouts other test classes see.
@TestPropertySource(properties = {
        "silicaproxy.proxy.header-read-timeout-seconds=1",
        "silicaproxy.proxy.relay-idle-timeout-seconds=1"
})
class LoomProxyServerTest extends BaseIntegrationTest {

    private final LoomProxyServer loomProxyServer;

    @Autowired
    private ProxyConnectionRegistry connectionRegistry;

    @MockitoSpyBean
    private ClientIdentityResolver clientIdentityResolver;

    // Real relay for the plain HTTP requests ; a tunnelled request is fetched in https, which the
    // plain HTTP WireMock cannot serve, so its upstream answer is stubbed.
    @MockitoSpyBean
    private ProxyStreamClient proxyStreamClient;

    private void upstreamServes(String url, String body) throws IOException {
        doAnswer(invocation -> {
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.TEXT_PLAIN);
            return new ProxyStreamClient.StreamResponse(HttpStatus.OK, headers,
                    new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
        }).when(proxyStreamClient).streamContent(eq(url), any(HttpHeaders.class));
    }

    @Autowired
    LoomProxyServerTest(LoomProxyServer loomProxyServer) {
        this.loomProxyServer = loomProxyServer;
    }

    @Test
    void shouldEstablishConnectTunnelSuccessfully() throws Exception {
        // 1. Stub the upstream : the client asked for https, the proxy must fetch it in https
        int wiremockPort = wireMock.port();
        String upstreamUrl = "https://127.0.0.1:" + wiremockPort + "/hello-connect";
        upstreamServes(upstreamUrl, "Hello from WireMock Tunnel!");

        // 2. Open a MITM tunnel through the LoomProxyServer
        try (Socket socket = new Socket("127.0.0.1", loomProxyServer.getProxyPort())) {
            SSLSocket sslSocket = openMitmTunnel(socket, "");

            OutputStream sslOut = sslSocket.getOutputStream();
            BufferedReader sslIn = new BufferedReader(new InputStreamReader(sslSocket.getInputStream(), StandardCharsets.UTF_8));

            // 3. Send a proxied GET with an absolute URL through the decrypted channel
            String getRequest = "GET http://127.0.0.1:" + wiremockPort + "/hello-connect HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + wiremockPort + "\r\n"
                    + "Connection: close\r\n\r\n";
            sslOut.write(getRequest.getBytes(StandardCharsets.UTF_8));
            sslOut.flush();

            // 4. Assert target response
            StringBuilder targetResponse = new StringBuilder();
            String line;
            while ((line = sslIn.readLine()) != null) {
                targetResponse.append(line).append("\n");
            }

            assertThat(targetResponse.toString()).contains("200");
            assertThat(targetResponse.toString()).contains("Hello from WireMock Tunnel!");
        }
        // Tomcat, fed in clear text, rebuilds an http:// URL : the scheme of the tunnel is restored.
        org.mockito.Mockito.verify(proxyStreamClient).streamContent(eq(upstreamUrl), any(HttpHeaders.class));
    }

    @Test
    void shouldResolveTheClientOfTheConnectForEveryRequestOfTheTunnel() throws Exception {
        List<ClientIdentity> resolved = new CopyOnWriteArrayList<>();
        doAnswer(invocation -> {
            ClientIdentity identity = (ClientIdentity) invocation.callRealMethod();
            resolved.add(identity);
            return identity;
        }).when(clientIdentityResolver).resolve(anyString(), anyInt(), any(HttpHeaders.class));
        int wiremockPort = wireMock.port();
        String upstreamUrl = "https://127.0.0.1:" + wiremockPort + "/hello-identity";
        upstreamServes(upstreamUrl, "identity-response-end");
        String credentials = Base64.getEncoder().encodeToString("ci-runner:s3cret".getBytes(StandardCharsets.UTF_8));
        String request = "GET http://127.0.0.1:" + wiremockPort + "/hello-identity HTTP/1.1\r\n"
                + "Host: 127.0.0.1:" + wiremockPort + "\r\n"
                + "User-Agent: pip/24.2\r\n";

        try (Socket socket = new Socket("127.0.0.1", loomProxyServer.getProxyPort())) {
            SSLSocket sslSocket = openMitmTunnel(socket, "Proxy-Authorization: Basic " + credentials + "\r\n");
            OutputStream sslOut = sslSocket.getOutputStream();
            InputStream sslIn = sslSocket.getInputStream();
            // Two requests on the same keep-alive tunnel : only the first one went through the
            // request-line parsing of LoomProxyServer, the second one is relayed as raw bytes.
            sslOut.write((request + "\r\n").getBytes(StandardCharsets.UTF_8));
            sslOut.flush();
            assertThat(readUntil(sslIn, "identity-response-end")).contains("200");
            sslOut.write((request + "Connection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            sslOut.flush();
            assertThat(readUntil(sslIn, "identity-response-end")).contains("200");
        }

        ClientIdentity expected = new ClientIdentity("127.0.0.1", "pip/24.2", "ci-runner");
        assertThat(resolved).containsExactly(expected, expected);
        org.mockito.Mockito.verify(proxyStreamClient, org.mockito.Mockito.times(2)).streamContent(eq(upstreamUrl),
                argThat((HttpHeaders headers) -> !headers.containsHeader(HttpHeaders.PROXY_AUTHORIZATION)));
        // The relay is forgotten once the tunnel is closed : a later connection reusing the same
        // loopback port never inherits this client.
        long deadline = System.currentTimeMillis() + 5_000;
        while (connectionRegistry.size() > 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertThat(connectionRegistry.size()).isZero();
    }

    @Test
    void shouldResolveTheClientOfAPlainHttpProxyRequest() throws Exception {
        wireMock.stubFor(get(urlEqualTo("/hello-plain")).willReturn(aResponse().withStatus(200).withBody("plain-response-end")));
        List<ClientIdentity> resolved = new CopyOnWriteArrayList<>();
        doAnswer(invocation -> {
            ClientIdentity identity = (ClientIdentity) invocation.callRealMethod();
            resolved.add(identity);
            return identity;
        }).when(clientIdentityResolver).resolve(anyString(), anyInt(), any(HttpHeaders.class));
        int wiremockPort = wireMock.port();
        String credentials = Base64.getEncoder().encodeToString("alice:s3cret".getBytes(StandardCharsets.UTF_8));

        try (Socket socket = new Socket("127.0.0.1", loomProxyServer.getProxyPort())) {
            socket.setSoTimeout(10_000);
            OutputStream out = socket.getOutputStream();
            out.write(("GET http://127.0.0.1:" + wiremockPort + "/hello-plain HTTP/1.1\r\n"
                    + "Host: 127.0.0.1:" + wiremockPort + "\r\n"
                    + "User-Agent: Apache-Maven/3.9.9\r\n"
                    + "Proxy-Authorization: Basic " + credentials + "\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            out.flush();
            assertThat(readUntil(socket.getInputStream(), "plain-response-end")).contains("200");
        }

        assertThat(resolved).containsExactly(new ClientIdentity("127.0.0.1", "Apache-Maven/3.9.9", "alice"));
        // The proxy credential is never relayed to the registry.
        wireMock.verify(getRequestedFor(urlEqualTo("/hello-plain")).withoutHeader("Proxy-Authorization"));
        long deadline = System.currentTimeMillis() + 5_000;
        while (connectionRegistry.size() > 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertThat(connectionRegistry.size()).isZero();
    }

    @Test
    void shouldExtractOnlyTheUsernameOfABasicProxyAuthorizationLine() {
        String credentials = Base64.getEncoder().encodeToString("alice:p@ss:word".getBytes(StandardCharsets.UTF_8));
        assertThat(LoomProxyServer.proxyAuthorizationUser("proxy-authorization: Basic " + credentials)).isEqualTo("alice");
        assertThat(LoomProxyServer.proxyAuthorizationUser("Proxy-Authorization: Bearer abc")).isNull();
        assertThat(LoomProxyServer.proxyAuthorizationUser("Authorization: Basic " + credentials)).isNull();
        assertThat(LoomProxyServer.proxyAuthorizationUser("Host: example.com")).isNull();
        assertThat(LoomProxyServer.proxyAuthorizationUser("Proxy-Authorization: Basic !!not-base64!!")).isNull();
        assertThat(LoomProxyServer.proxyAuthorizationUser("Proxy-Authorization: Basic "
                + Base64.getEncoder().encodeToString(":secret".getBytes(StandardCharsets.UTF_8)))).isNull();
    }

    @Test
    void shouldCloseConnectionWhenRequestLineExceedsMaxLength() throws Exception {
        int proxyPort = loomProxyServer.getProxyPort();

        try (Socket socket = new Socket("127.0.0.1", proxyPort)) {
            socket.setSoTimeout(5000);
            OutputStream out = socket.getOutputStream();

            // No '\n' anywhere in this line, and it's larger than the 8192-byte cap : readLine()
            // must give up instead of growing its buffer forever (SOUCIS.md #3).
            byte[] junk = new byte[9000];
            Arrays.fill(junk, (byte) 'A');
            out.write(junk);
            out.flush();

            assertConnectionWasClosedByServer(socket);
        }
    }

    @Test
    void shouldCloseConnectionWhenTooManyHeaderLinesAreSent() throws Exception {
        int proxyPort = loomProxyServer.getProxyPort();

        try (Socket socket = new Socket("127.0.0.1", proxyPort)) {
            socket.setSoTimeout(5000);
            OutputStream out = socket.getOutputStream();

            try {
                out.write("CONNECT 127.0.0.1:9999 HTTP/1.1\r\n".getBytes(StandardCharsets.UTF_8));
                // More than MAX_HEADER_LINES (100), and the terminating blank line is never sent :
                // readConnectUser() must give up instead of consuming header lines forever.
                for (int i = 0; i < 150; i++) {
                    out.write(("X-Filler-" + i + ": value\r\n").getBytes(StandardCharsets.UTF_8));
                }
                out.flush();
            } catch (SocketException expected) {
                // The server now buffers its header reads, so on a loaded CI box it can count past
                // MAX_HEADER_LINES and reset the connection before this loop finishes writing --
                // a broken pipe here is the same "server closed the connection" signal as the
                // read() == -1 / reset checked below, just observed from the write side.
                return;
            }

            // The 100+ header lines make readConnectUser() throw before the "200 Connection
            // Established" response is ever written, so the client sees the connection close.
            assertConnectionWasClosedByServer(socket);
        }
    }

    @Test
    void shouldParseConnectHostForIpv6Literal() {
        assertThat(LoomProxyServer.parseConnectHost("[::1]:443")).isEqualTo("::1");
        assertThat(LoomProxyServer.parseConnectHost("[2001:db8::1]:8443")).isEqualTo("2001:db8::1");
    }

    @Test
    void shouldParseConnectHostForRegularHostAndPort() {
        assertThat(LoomProxyServer.parseConnectHost("example.com:443")).isEqualTo("example.com");
        assertThat(LoomProxyServer.parseConnectHost("127.0.0.1:443")).isEqualTo("127.0.0.1");
    }

    // The client sends nothing while it downloads : a body received slowly but continuously must not be cut.
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void shouldNotCutADownloadLongerThanTheIdleTimeout(boolean tunnel) throws Exception {
        int wiremockPort = wireMock.port();
        String path = "127.0.0.1:" + wiremockPort + "/slow-download-" + tunnel;
        int chunks = 15;
        int chunkSize = 20_000;
        doAnswer(invocation -> new ProxyStreamClient.StreamResponse(HttpStatus.OK, new HttpHeaders(), new InputStream() {
            private int sent;

            @Override
            public int read() {
                throw new UnsupportedOperationException();
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                if (sent == chunks * chunkSize) {
                    return -1;
                }
                if (sent % chunkSize == 0) {
                    try {
                        Thread.sleep(200);
                    } catch (InterruptedException e) {
                        throw new IOException(e);
                    }
                }
                int size = Math.min(length, chunkSize - sent % chunkSize);
                Arrays.fill(buffer, offset, offset + size, (byte) 'x');
                sent += size;
                return size;
            }
        })).when(proxyStreamClient).streamContent(eq((tunnel ? "https://" : "http://") + path), any(HttpHeaders.class));

        try (Socket socket = new Socket("127.0.0.1", loomProxyServer.getProxyPort())) {
            Socket client = tunnel ? openMitmTunnel(socket, "") : socket;
            client.setSoTimeout(10_000);
            client.getOutputStream().write(("GET http://" + path + " HTTP/1.1\r\nHost: 127.0.0.1:" + wiremockPort
                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            client.getOutputStream().flush();
            String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            long received = response.substring(response.indexOf("\r\n\r\n")).chars().filter(c -> c == 'x').count();
            assertThat(received).isEqualTo((long) chunks * chunkSize);
        }
    }

    // Same with the real upstream client : the download also outlasts the registry read timeout (2 s).
    @Test
    void shouldNotCutADownloadLongerThanTheRegistryReadTimeout() throws Exception {
        byte[] chunk = "x".repeat(20_000).getBytes(StandardCharsets.UTF_8);
        int chunks = 15;
        HttpServer registry = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        registry.createContext("/slow-registry-download", exchange -> {
            exchange.sendResponseHeaders(200, (long) chunks * chunk.length);
            try (exchange) {
                for (int i = 0; i < chunks; i++) {
                    exchange.getResponseBody().write(chunk);
                    exchange.getResponseBody().flush();
                    Thread.sleep(250);
                }
            } catch (InterruptedException e) {
                throw new IOException(e);
            }
        });
        registry.start();

        try (Socket socket = new Socket("127.0.0.1", loomProxyServer.getProxyPort())) {
            socket.setSoTimeout(10_000);
            String host = "127.0.0.1:" + registry.getAddress().getPort();
            socket.getOutputStream().write(("GET http://" + host + "/slow-registry-download HTTP/1.1\r\nHost: " + host
                    + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.UTF_8));
            socket.getOutputStream().flush();
            String response = new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
            assertThat(response).startsWith("HTTP/1.1 200");
            assertThat(response.substring(response.indexOf("\r\n\r\n")).chars().filter(c -> c == 'x').count())
                    .isEqualTo((long) chunks * chunk.length);
        } finally {
            registry.stop(0);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void shouldCloseARelaySilentInBothDirections(boolean tunnel) throws Exception {
        String host = "127.0.0.1:" + wireMock.port();
        String path = host + "/idle-relay-" + tunnel;
        upstreamServes((tunnel ? "https://" : "http://") + path, "END-OF-BODY");

        try (Socket socket = new Socket("127.0.0.1", loomProxyServer.getProxyPort())) {
            Socket client = tunnel ? openMitmTunnel(socket, "") : socket;
            client.setSoTimeout(10_000);
            // Keep-alive : neither side closes the connection after the response.
            client.getOutputStream().write(("GET http://" + path + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            client.getOutputStream().flush();
            assertThat(readUntil(client.getInputStream(), "END-OF-BODY")).endsWith("END-OF-BODY");

            long start = System.nanoTime();
            byte[] buffer = new byte[64];
            while (client.getInputStream().read(buffer) != -1) {
                // End of the chunked encoding, then silence until the proxy closes.
            }
            // Idle timeout of 1 s, closed at most twice this delay after the last byte (+ margin).
            assertThat((System.nanoTime() - start) / 1_000_000).isBetween(800L, 2_500L);
        }
    }

    @Test
    void shouldCloseIdleConnectionAfterHeaderReadTimeout() throws Exception {
        int proxyPort = loomProxyServer.getProxyPort();

        try (Socket socket = new Socket("127.0.0.1", proxyPort)) {
            // Connects but never sends anything. With header-read-timeout-seconds=1 (overridden
            // for this test class), the server must give up and close the connection instead of
            // holding the virtual thread and socket open indefinitely (SOUCIS.md #4).
            socket.setSoTimeout(5000);
            assertConnectionWasClosedByServer(socket);
        }
    }

    // Sends a CONNECT (with extra, CRLF-terminated, headers) and layers a TLS client over the
    // tunnel, trusting the self-signed SilicaProxy CA.
    private static SSLSocket openMitmTunnel(Socket socket, String connectHeaders) throws Exception {
        // Fails the test instead of hanging the build if the proxy never answers.
        socket.setSoTimeout(10_000);
        int wiremockPort = wireMock.port();
        SSLContext trustAllCtx = SSLContext.getInstance("TLS");
        trustAllCtx.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }

            @Override
            public void checkClientTrusted(X509Certificate[] c, String a) {}

            @Override
            public void checkServerTrusted(X509Certificate[] c, String a) {}
        }}, new SecureRandom());

        OutputStream out = socket.getOutputStream();
        out.write(("CONNECT 127.0.0.1:" + wiremockPort + " HTTP/1.1\r\nHost: 127.0.0.1:" + wiremockPort + "\r\n"
                + connectHeaders + "\r\n").getBytes(StandardCharsets.UTF_8));
        out.flush();

        // "200 Connection Established" then a blank line, read byte by byte so that no TLS byte
        // is consumed by a reader buffer.
        InputStream in = socket.getInputStream();
        StringBuilder head = new StringBuilder();
        while (!head.toString().endsWith("\r\n\r\n")) {
            int b = in.read();
            if (b == -1) {
                break;
            }
            head.append((char) b);
        }
        assertThat(head.toString()).contains("200 Connection Established");

        SSLSocket sslSocket = (SSLSocket) trustAllCtx.getSocketFactory()
                .createSocket(socket, "127.0.0.1", wiremockPort, false);
        sslSocket.setUseClientMode(true);
        sslSocket.startHandshake();
        return sslSocket;
    }

    private static String readUntil(InputStream in, String suffix) throws IOException {
        StringBuilder read = new StringBuilder();
        int b;
        while (!read.toString().endsWith(suffix) && (b = in.read()) != -1) {
            read.append((char) b);
        }
        return read.toString();
    }

    // The server closing a socket that still has unread bytes buffered on the wire (the "junk"
    // sent past the cap, or headers past the count limit) triggers a TCP reset rather than a
    // graceful FIN on some platforms -- surfacing here as SocketException rather than a clean
    // read() == -1. Both outcomes equally confirm the server closed the connection instead of
    // hanging, which is the only thing these tests care about.
    private void assertConnectionWasClosedByServer(Socket socket) throws IOException {
        try {
            assertThat(socket.getInputStream().read()).isEqualTo(-1);
        } catch (SocketException expected) {
            // Connection reset: also an acceptable sign the server closed the connection.
        }
    }
}
