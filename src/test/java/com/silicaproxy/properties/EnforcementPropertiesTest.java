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

import com.silicaproxy.properties.EnforcementProperties.Mode;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class EnforcementPropertiesTest {

    @EnableConfigurationProperties(EnforcementProperties.class)
    static class Config {
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner().withUserConfiguration(Config.class);

    @Test
    void blocksAreEnforcedWhenNothingIsConfigured() {
        runner.run(context -> {
            EnforcementProperties properties = context.getBean(EnforcementProperties.class);
            assertThat(properties).isEqualTo(new EnforcementProperties(Mode.ENFORCE));
            assertThat(properties.observing()).isFalse();
        });
    }

    @Test
    void observationModeIsEnabledExplicitly() {
        runner.withPropertyValues("silicaproxy.enforcement.mode=OBSERVE")
                .run(context -> assertThat(context.getBean(EnforcementProperties.class))
                        .isEqualTo(new EnforcementProperties(Mode.OBSERVE)));
    }

    @Test
    void anInvalidModePreventsTheStartup() {
        runner.withPropertyValues("silicaproxy.enforcement.mode=OBSERV").run(context -> assertThat(context).hasFailed());
    }
}
