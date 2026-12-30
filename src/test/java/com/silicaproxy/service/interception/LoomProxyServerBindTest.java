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

import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.properties.SilicaProxyProperties.ProxyProperties;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.PortInUseException;
import org.springframework.boot.web.server.WebServerException;
import org.springframework.boot.web.server.servlet.context.AnnotationConfigServletWebServerApplicationContext;

import java.io.IOException;
import java.net.BindException;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.UnknownHostException;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

// A real embedded Tomcat and only the proxy listener : no database, so the startup itself can fail.
class LoomProxyServerBindTest {

    private static AnnotationConfigServletWebServerApplicationContext context(int port, String bindAddress) {
        SilicaProxyProperties properties = mock(SilicaProxyProperties.class);
        when(properties.proxy()).thenReturn(new ProxyProperties(port, 1, 1, "", "", bindAddress));
        AnnotationConfigServletWebServerApplicationContext context = new AnnotationConfigServletWebServerApplicationContext();
        context.registerBean(TomcatServletWebServerFactory.class, () -> new TomcatServletWebServerFactory(0));
        context.registerBean(LoomProxyServer.class, () -> new LoomProxyServer(properties, mock(SslMitmService.class),
                new SimpleMeterRegistry(), new ProxyConnectionRegistry()));
        return context;
    }

    private static void connect(InetAddress address, int port) throws IOException {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(address, port), 2_000);
        }
    }

    private static InetAddress nonLoopbackAddress() throws IOException {
        Optional<InetAddress> address = NetworkInterface.networkInterfaces()
                .flatMap(NetworkInterface::inetAddresses)
                .filter(candidate -> candidate instanceof Inet4Address && !candidate.isLoopbackAddress())
                .findFirst();
        assumeTrue(address.isPresent(), "needs a non-loopback IPv4 address");
        return address.get();
    }

    @Test
    void aPortAlreadyInUsePreventsTheStartup() throws Exception {
        try (ServerSocket occupied = new ServerSocket(0);
                AnnotationConfigServletWebServerApplicationContext context = context(occupied.getLocalPort(), "")) {
            assertThatThrownBy(context::refresh).hasRootCauseInstanceOf(BindException.class)
                    .satisfies(e -> assertThat(e).hasStackTraceContaining(PortInUseException.class.getName()));
            assertThat(context.isActive()).isFalse();
        }
    }

    @Test
    void anUnknownBindAddressPreventsTheStartup() {
        try (AnnotationConfigServletWebServerApplicationContext context = context(0, "unknown.invalid")) {
            assertThatThrownBy(context::refresh).hasRootCauseInstanceOf(UnknownHostException.class)
                    .satisfies(e -> assertThat(e).hasStackTraceContaining(WebServerException.class.getName())
                            .hasStackTraceContaining("Unable to listen on unknown.invalid:0"));
            assertThat(context.isActive()).isFalse();
        }
    }

    @Test
    void aLoopbackBindAddressIsNotReachableFromTheNetwork() throws Exception {
        InetAddress networkAddress = nonLoopbackAddress();
        try (AnnotationConfigServletWebServerApplicationContext context = context(0, "127.0.0.1")) {
            context.refresh();
            int port = context.getBean(LoomProxyServer.class).getProxyPort();

            assertThatCode(() -> connect(InetAddress.getByName("127.0.0.1"), port)).doesNotThrowAnyException();
            assertThatThrownBy(() -> connect(networkAddress, port)).isInstanceOf(ConnectException.class);
        }
    }

    @Test
    void everyInterfaceIsListenedOnByDefault() throws Exception {
        InetAddress networkAddress = nonLoopbackAddress();
        String defaultAddress = new Binder(new MapConfigurationPropertySource(Map.of("silicaproxy.proxy.port", "0")))
                .bind("silicaproxy.proxy", ProxyProperties.class).get().bindAddress();
        assertThat(defaultAddress).isEmpty();
        try (AnnotationConfigServletWebServerApplicationContext context = context(0, defaultAddress)) {
            context.refresh();
            int port = context.getBean(LoomProxyServer.class).getProxyPort();

            assertThatCode(() -> connect(InetAddress.getByName("127.0.0.1"), port)).doesNotThrowAnyException();
            assertThatCode(() -> connect(networkAddress, port)).doesNotThrowAnyException();
        }
    }
}
