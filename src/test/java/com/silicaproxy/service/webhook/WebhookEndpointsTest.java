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

import com.silicaproxy.config.ConfigTreePrinter;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.properties.WebhookProperties;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(OutputCaptureExtension.class)
class WebhookEndpointsTest {

    private static Endpoint endpoint(String url, boolean enabled, boolean allowInternal) {
        return new Endpoint(url, "s3cret", enabled, true, false, true, true, 1440, allowInternal, false);
    }

    private static WebhookEndpoints endpoints(Endpoint endpoint, EnforcementProperties.Mode mode) {
        return new WebhookEndpoints(new WebhookProperties(90, Map.of("purge", endpoint)), new EnforcementProperties(mode));
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1/e", "http://10.0.0.1/e", "http://192.168.1.4:8080/e", "http://100.64.0.1/e",
            "http://169.254.169.254/e", "http://[::1]/e", "http://[fd00::1]/e"})
    void anInternalAddressMustBeAllowedExplicitly(String url) {
        assertThatThrownBy(() -> endpoints(endpoint(url, true, false), EnforcementProperties.Mode.ENFORCE).validateAndLog())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("endpoints.purge.url");
        assertThatCode(() -> endpoints(endpoint(url, true, true), EnforcementProperties.Mode.ENFORCE).validateAndLog())
                .doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = {"purge.example.com/events", "ftp://purge.example.com", "http://bad host/", "/events"})
    void anInvalidUrlPreventsTheStartup(String url) {
        assertThatThrownBy(() -> endpoints(endpoint(url, true, false), EnforcementProperties.Mode.ENFORCE).validateAndLog())
                .isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"s3cret\n", "s3\r\ncret", "s3cr\u00e9t"})
    void anApiKeyThatCannotBeSentPreventsTheStartup(String key) {
        Endpoint endpoint = new Endpoint("https://a.example", key, true, true, true, true, true, 1440, false, false);

        assertThatThrownBy(() -> endpoints(endpoint, EnforcementProperties.Mode.ENFORCE).validateAndLog())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("endpoints.purge.api-key")
                .hasMessageNotContaining("s3");
    }

    @Test
    void anApiKeySentInClearTextIsWarnedAbout(CapturedOutput output) {
        endpoints(endpoint("https://a.example", true, false), EnforcementProperties.Mode.ENFORCE).validateAndLog();
        assertThat(output).doesNotContain("clear text");

        endpoints(endpoint("http://a.example", true, false), EnforcementProperties.Mode.ENFORCE).validateAndLog();
        assertThat(output).contains("clear text").doesNotContain("s3cret");
    }

    @Test
    void hostNamesAreNotResolvedAtStartup() {
        assertThatCode(() -> endpoints(endpoint("https://does-not-exist.invalid/e", true, false),
                EnforcementProperties.Mode.ENFORCE).validateAndLog()).doesNotThrowAnyException();
    }

    @Test
    void subscriptionsFollowTheOptions() {
        WebhookEndpoints active = endpoints(endpoint("https://a.example", true, false), EnforcementProperties.Mode.ENFORCE);

        assertThat(active.subscribedTo(WebhookEventType.RULE_BLOCKED)).containsKey("purge");
        assertThat(active.subscribedTo(WebhookEventType.DANGER_BLOCKED)).isEmpty();
        assertThat(endpoints(endpoint("https://a.example", false, false), EnforcementProperties.Mode.ENFORCE).active()).isEmpty();
        assertThat(endpoints(endpoint("https://a.example", true, false), EnforcementProperties.Mode.OBSERVE).active()).isEmpty();
    }

    @Test
    void theApiKeyIsMaskedInTheEffectiveConfiguration() {
        assertThat(ConfigTreePrinter.flatten(new WebhookProperties(90, Map.of("purge", endpoint("https://a.example", true, false)))))
                .containsEntry("endpoints.purge.api-key", "****").containsEntry("lookback-days", "90");
    }
}
