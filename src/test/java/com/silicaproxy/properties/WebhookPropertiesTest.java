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

package com.silicaproxy.properties;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class WebhookPropertiesTest {

    @EnableConfigurationProperties(WebhookProperties.class)
    static class Config {
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Config.class);

    @Test
    void nothingIsConfiguredByDefault() {
        runner.run(context -> {
            assertThat(context.getBean(WebhookProperties.class).endpoints()).isEmpty();
            assertThat(context.getBean(WebhookProperties.class).lookbackDays()).isEqualTo(90);
        });
    }

    @Test
    void everyEventIsSentByDefault() {
        runner.withPropertyValues("silicaproxy.webhooks.endpoints.purge.url=https://a.example").run(context ->
                assertThat(context.getBean(WebhookProperties.class).endpoints().get("purge")).isEqualTo(
                        new WebhookProperties.Endpoint("https://a.example", null, true, true, true, true, true, 1440, false, false)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"lookback-days=0", "lookback-days=366", "endpoints.purge.api-key=k", "endpoints.purge.url=",
            "endpoints.ok.repeat-blocked-after-minutes=43201", "endpoints.ok.repeat-blocked-after-minutes=-1"})
    void anInvalidValuePreventsTheStartup(String property) {
        runner.withPropertyValues("silicaproxy.webhooks.endpoints.ok.url=https://a.example", "silicaproxy.webhooks." + property)
                .run(context -> assertThat(context).hasFailed());
    }
}
