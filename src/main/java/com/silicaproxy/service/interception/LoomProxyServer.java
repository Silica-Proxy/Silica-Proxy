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

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.web.server.PortInUseException;
import org.springframework.boot.web.server.WebServerException;
import org.springframework.boot.web.server.context.WebServerInitializedEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

import com.silicaproxy.properties.SilicaProxyProperties;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import java.util.concurrent.TimeUnit;
import jakarta.annotation.PreDestroy;

import javax.net.ssl.SSLSocket;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Raw TCP server based on Loom virtual threads, listening on the external public port
 *  to overcome the lack of native support for HTTP {@code CONNECT}
 * method by Tomcat. Started once at application startup (on {@link WebServerInitializedEvent}) ;
 * then relays each incoming connection either directly to Tomcat (standard HTTP requests),
 * or by intercepting TLS via MITM (CONNECT/HTTPS) to go through ProxyController.
 */
@Component
@NullMarked
public class LoomProxyServer implements ApplicationListener<WebServerInitializedEvent> {

    private static final Logger LOG = LoggerFactory.getLogger(LoomProxyServer.class);

    // Caps a single request-line/header line (readLine has no other bound on how far it reads
    // looking for '\n') and the number of header lines readConnectUser will consume before giving up
    // -- both generous relative to real HTTP traffic (Tomcat/Apache default per-field limits are
    // in the same ~8 KB range, and real requests rarely carry more than a few dozen headers).
    private static final int MAX_LINE_LENGTH = 8192;
    private static final int MAX_HEADER_LINES = 100;

    // Maximum queue of pending connections : the ServerSocket default, required by the constructor taking an address.
    private static final int ACCEPT_BACKLOG = 50;

    private int proxyPort;
    private final String bindAddress;
    private int tomcatPort;
    private @Nullable ServerSocket serverSocket;
    private final ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
    private final AtomicBoolean started = new AtomicBoolean(false);
    private final SslMitmService sslMitmService;
    private final Timer sslHandshakeTimer;
    // Applies while reading the request line and headers, before any relay starts : a genuine
    // client sends these essentially immediately, so this can stay short.
    private final int headerReadTimeoutMs;
    // Applies during the binary relay (copyStream). This is an IDLE timeout (Socket.setSoTimeout
    // only fires when read() gets zero bytes for this long) -- not a cap on total transfer time.
    // A large file downloaded slowly but continuously never trips it : a direction that stays
    // silent is kept as long as the other one is active, only a connection silent in both
    // directions for the full duration (a truly stuck/abandoned tunnel) gets closed.
    private final int relayIdleTimeoutMs;
    // Client address / CONNECT username of each relay, for the audit log (ClientIdentityResolver).
    private final ProxyConnectionRegistry connectionRegistry;

    public LoomProxyServer(SilicaProxyProperties properties, SslMitmService sslMitmService, MeterRegistry meterRegistry,
            ProxyConnectionRegistry connectionRegistry) {
        this.proxyPort = properties.proxy().port();
        this.bindAddress = properties.proxy().bindAddress();
        this.connectionRegistry = connectionRegistry;
        this.sslMitmService = sslMitmService;
        this.headerReadTimeoutMs = properties.proxy().headerReadTimeoutSeconds() * 1000;
        this.relayIdleTimeoutMs = properties.proxy().relayIdleTimeoutSeconds() * 1000;
        this.sslHandshakeTimer = Timer.builder("silicaproxy.loom.ssl.handshake")
                .description("Duration of TLS MITM handshake in LoomProxyServer")
                .publishPercentiles(0.5, 0.9, 0.95, 0.99)
                .register(meterRegistry);
    }

    @Override
    public void onApplicationEvent(WebServerInitializedEvent event) {
        if (started.compareAndSet(false, true)) {
            this.tomcatPort = event.getWebServer().getPort();
            // Bound on the startup thread : a failure must stop the application, not leave it running without listening.
            ServerSocket listener = bind();
            this.serverSocket = listener;
            this.proxyPort = listener.getLocalPort();
            LOG.info("Loom TCP Proxy Server listening on {}:{}, forwarding to Tomcat on port {}", displayAddress(), proxyPort,
                    tomcatPort);
            executor.submit(() -> acceptConnections(listener));
        }
    }

    private ServerSocket bind() {
        try {
            // A null address means every interface, whereas InetAddress.getByName("") is the loopback.
            InetAddress address = bindAddress.isBlank() ? null : InetAddress.getByName(bindAddress.strip());
            return new ServerSocket(proxyPort, ACCEPT_BACKLOG, address);
        } catch (IOException e) {
            PortInUseException.throwIfPortBindingException(e, () -> proxyPort);
            throw new WebServerException("Unable to listen on " + displayAddress() + ":" + proxyPort
                    + " (silicaproxy.proxy.bind-address, silicaproxy.proxy.port)", e);
        }
    }

    private String displayAddress() {
        return bindAddress.isBlank() ? "*" : bindAddress.strip();
    }

    private void acceptConnections(ServerSocket listener) {
        try {
            while (!listener.isClosed()) {
                Socket clientSocket = listener.accept();
                executor.submit(() -> handleClient(clientSocket));
            }
        } catch (IOException e) {
            if (!listener.isClosed()) {
                LOG.error("Error in TCP Proxy listener", e);
            }
        }
    }

    private void handleClient(Socket clientSocket) {
        try (clientSocket) {
            clientSocket.setSoTimeout(headerReadTimeoutMs);
            // Buffered so the request line/headers aren't parsed one syscall-backed read() per
            // byte. Threaded through as-is into handleConnect/forwardToTomcat afterwards so any
            // bytes it read ahead into its internal buffer (beyond what readLine/readConnectUser
            // consumed) aren't lost -- see the createSocket(clientSocket, clientIn, false) call
            // in handleConnect, which relies on this same instance to recover them.
            InputStream clientIn = new BufferedInputStream(clientSocket.getInputStream());
            OutputStream clientOut = clientSocket.getOutputStream();

            String firstLine = readLine(clientIn);
            if (firstLine.isEmpty()) {
                return;
            }

            String peerAddress = clientSocket.getInetAddress().getHostAddress();
            if (firstLine.startsWith("CONNECT")) {
                handleConnect(firstLine, peerAddress, clientSocket, clientIn, clientOut);
            } else {
                forwardToTomcat(firstLine, new ProxyConnectionRegistry.Peer(peerAddress, null, false), clientSocket, clientIn, clientOut);
            }
        } catch (IOException e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Connection error with client: {}", e.getMessage());
            }
        }
    }

    private void handleConnect(String firstLine, String peerAddress, Socket clientSocket, InputStream clientIn,
            OutputStream clientOut) throws IOException {
        String[] parts = firstLine.split(" ");
        if (parts.length < 2) {
            clientOut.write("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.UTF_8));
            clientOut.flush();
            return;
        }

        String target = parts[1];
        String host = parseConnectHost(target);

        // The tunnelled requests never carry the Proxy-Authorization sent on the CONNECT : only its
        // username is kept, for the audit log of each of them.
        String connectUser = readConnectUser(clientIn);

        clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.UTF_8));
        clientOut.flush();

        if (LOG.isDebugEnabled()) {
            LOG.debug("CONNECT MITM for {}", host);
        }

        // autoClose=false: closing sslSocket must not close the underlying clientSocket, which
        // is already owned and closed by the try-with-resources in handleClient(). Passing
        // clientIn (rather than a fresh clientSocket.getInputStream()) matters now that it's
        // buffered: any TLS ClientHello bytes it already read ahead into its internal buffer
        // while readConnectUser was consuming the CONNECT headers must still reach the handshake.
        try (SSLSocket sslSocket = (SSLSocket) sslMitmService.getContextForHost(host)
                .getSocketFactory()
                .createSocket(clientSocket, clientIn, false)) {
            // Explicit rather than relying on inheriting clientSocket's timeout: a layered
            // SSLSocket's own SoTimeout is what actually governs its startHandshake()/read()
            // calls, and a slow/stalled TLS handshake is exactly the kind of stuck connection
            // this timeout is meant to catch.
            sslSocket.setSoTimeout(headerReadTimeoutMs);
            sslSocket.setUseClientMode(false);
            long t0 = System.nanoTime();
            sslSocket.startHandshake();
            sslHandshakeTimer.record(System.nanoTime() - t0, TimeUnit.NANOSECONDS);
            LOG.info("MITM TLS established for {}", host);

            InputStream sslIn = new BufferedInputStream(sslSocket.getInputStream());
            String httpFirstLine = readLine(sslIn);
            if (!httpFirstLine.isEmpty()) {
                forwardToTomcat(httpFirstLine, new ProxyConnectionRegistry.Peer(peerAddress, connectUser, true), sslSocket, sslIn,
                        sslSocket.getOutputStream());
            }
        } catch (Exception e) {
            LOG.warn("SSL MITM failed for {} : {} — is the CA imported in the artifacts repository ?", host, e.getMessage());
        }
    }

    // A bracketed IPv6 literal target (RFC 7230, e.g. "[::1]:443") must be unbracketed rather
    // than split on the first ':' -- target.split(":")[0] on "[::1]:443" would otherwise yield
    // "[" instead of "::1". A bare "host:port" target never starts with '[', so checking for
    // the bracket first is unambiguous ; splitting on the LAST ':' (not the first) is what
    // correctly separates a plain "host:port" target.
    static String parseConnectHost(String target) {
        if (target.startsWith("[")) {
            int closeBracket = target.indexOf(']');
            return closeBracket > 0 ? target.substring(1, closeBracket) : target;
        }
        int lastColon = target.lastIndexOf(':');
        return lastColon > 0 ? target.substring(0, lastColon) : target;
    }

    // Tomcat only sees a connection from 127.0.0.1 : the client is registered under the local port
    // of this connection for as long as it is relayed (every request of a keep-alive connection),
    // before the first byte reaches Tomcat.
    private void forwardToTomcat(String firstLine, ProxyConnectionRegistry.Peer peer, Socket clientSideSocket,
            InputStream clientIn, OutputStream clientOut) {
        if (LOG.isDebugEnabled()) {
            LOG.debug("HTTP request forwarded to Tomcat: {}", firstLine);
        }

        int tomcatSidePort = -1;
        try (Socket tomcatSocket = new Socket("127.0.0.1", tomcatPort)) {
            tomcatSidePort = tomcatSocket.getLocalPort();
            connectionRegistry.register(tomcatSidePort, peer);
            // Switch both ends from the short header-read timeout to the longer relay idle
            // timeout now that the binary transfer (headers already parsed) is about to start.
            tomcatSocket.setSoTimeout(relayIdleTimeoutMs);
            clientSideSocket.setSoTimeout(relayIdleTimeoutMs);

            OutputStream tomcatOut = tomcatSocket.getOutputStream();
            InputStream tomcatIn = tomcatSocket.getInputStream();

            tomcatOut.write((firstLine + "\r\n").getBytes(StandardCharsets.UTF_8));
            relayBidirectionally(clientIn, tomcatOut, tomcatIn, clientOut);
        } catch (Exception e) {
            LOG.error("Failed to forward to Tomcat on port {}", tomcatPort, e);
            try {
                clientOut.write("HTTP/1.1 502 Bad Gateway\r\n\r\n".getBytes(StandardCharsets.UTF_8));
                clientOut.flush();
            } catch (IOException ignored) {
            }
        } finally {
            if (tomcatSidePort != -1) {
                connectionRegistry.unregister(tomcatSidePort);
            }
        }
    }

    private String readLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\n') {
                break;
            }
            if (b != '\r') {
                sb.append((char) b);
                if (sb.length() > MAX_LINE_LENGTH) {
                    throw new IOException("Request line or header exceeds maximum allowed length of "
                            + MAX_LINE_LENGTH + " bytes");
                }
            }
        }
        return sb.toString().trim();
    }

    // Consumes the CONNECT headers, returning the Proxy-Authorization username, if any.
    private @Nullable String readConnectUser(InputStream in) throws IOException {
        int lineCount = 0;
        String user = null;
        String line;
        while (!(line = readLine(in)).isEmpty()) {
            if (++lineCount > MAX_HEADER_LINES) {
                throw new IOException("Too many header lines (> " + MAX_HEADER_LINES + ")");
            }
            if (user == null) {
                user = proxyAuthorizationUser(line);
            }
        }
        return user;
    }

    static @Nullable String proxyAuthorizationUser(String headerLine) {
        int colon = headerLine.indexOf(':');
        if (colon < 0 || !headerLine.substring(0, colon).strip().equalsIgnoreCase(HttpHeaders.PROXY_AUTHORIZATION)) {
            return null;
        }
        return ClientHeaders.basicAuthUser(headerLine.substring(colon + 1));
    }

    // Relays both directions of a TCP tunnel in parallel (virtual threads), then closes both 
    // connections as soon as ONE of the directions ends. Without this explicit closure propagation, 
    // the other direction would remain blocked indefinitely in reading if its peer never actively 
    // closes its connection after finishing sending its data - real and frequent case : 
    // an HTTP client keeps its socket open after sending its request, waiting for the 
    // response, while the target (remote registry) closes its own right after responding 
    // (ex: `Connection: close` header).
    private void relayBidirectionally(InputStream in1, OutputStream out1, InputStream in2, OutputStream out2) {
        // Shared by both directions : during a download the client sends nothing, which is not an idle relay.
        AtomicLong lastActivity = new AtomicLong(System.nanoTime());
        CompletableFuture<Void> direction1 = CompletableFuture.runAsync(() -> copyStream(in1, out1, lastActivity), executor);
        CompletableFuture<Void> direction2 = CompletableFuture.runAsync(() -> copyStream(in2, out2, lastActivity), executor);

        CompletableFuture.anyOf(direction1, direction2).join();

        closeQuietly(out1);
        closeQuietly(out2);

        CompletableFuture.allOf(direction1, direction2).join();
    }

    private void closeQuietly(OutputStream out) {
        try {
            out.close();
        } catch (IOException e) {
            // Already closed
        }
    }

    private void copyStream(InputStream in, OutputStream out, AtomicLong lastActivity) {
        byte[] buffer = new byte[16384];
        try {
            while (true) {
                int read;
                try {
                    read = in.read(buffer);
                } catch (SocketTimeoutException e) {
                    if (System.nanoTime() - lastActivity.get() < TimeUnit.MILLISECONDS.toNanos(relayIdleTimeoutMs)) {
                        continue;
                    }
                    return;
                }
                if (read == -1) {
                    return;
                }
                lastActivity.set(System.nanoTime());
                out.write(buffer, 0, read);
                out.flush();
                lastActivity.set(System.nanoTime());
            }
        } catch (IOException e) {
            // Stream closed
        }
    }

    public int getProxyPort() {
        return proxyPort;
    }

    @PreDestroy
    public void stop() {
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (IOException e) {
            // Ignore
        }
        executor.shutdown();
    }
}
