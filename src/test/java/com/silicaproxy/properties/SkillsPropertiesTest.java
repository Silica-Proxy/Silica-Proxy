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

import com.silicaproxy.properties.SilicaProxyProperties.ExternalValidationProperties;
import com.silicaproxy.properties.SkillsProperties.AgentFilesAction;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.BindException;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SkillsPropertiesTest {

    private static SkillsProperties bind(Map<String, String> values) {
        return new Binder(new MapConfigurationPropertySource(values)).bindOrCreate("silicaproxy.skills", SkillsProperties.class);
    }

    @Test
    void shouldBeOffByDefaultWithTheSameValuesAsTheUnboundInstance() {
        assertThat(bind(Map.of())).isEqualTo(SkillsProperties.disabled());
        assertThat(bind(Map.of()).enabled()).isFalse();
    }

    @Test
    void shouldBindEveryProperty() {
        SkillsProperties properties = bind(Map.of(
                "silicaproxy.skills.enabled", "true",
                "silicaproxy.skills.agent-files-action", "block",
                "silicaproxy.skills.archive-inspection.enabled", "false",
                "silicaproxy.skills.archive-inspection.max-bytes", "2048",
                "silicaproxy.skills.archive-inspection.max-decoded-bytes", "4096",
                "silicaproxy.skills.archive-inspection.max-concurrent", "2"));

        assertThat(properties).isEqualTo(new SkillsProperties(true, AgentFilesAction.BLOCK,
                new SkillsProperties.ArchiveInspectionProperties(false, 2048, 4096, 2)));
    }

    private static List<String> ecosystems(String... value) {
        Map<String, String> values = new HashMap<>(Map.of(
                "ev.trigger-async-on-sync-block", "false",
                "ev.services.scanner.enabled", "true",
                "ev.services.scanner.url", "http://scanner",
                "ev.services.scanner.mode", "sync"));
        if (value.length > 0) {
            values.put("ev.services.scanner.ecosystems", value[0]);
        }
        return new Binder(new MapConfigurationPropertySource(values)).bind("ev", ExternalValidationProperties.class).get()
                .services().get("scanner").ecosystems();
    }

    @Test
    void shouldLeaveSkillsOutOfTheDefaultEcosystemsOfAService() {
        assertThat(ecosystems()).containsExactly("npm", "pypi", "maven");
        assertThat(ecosystems("Skill, npm,npm")).containsExactly("skill", "npm");
        assertThatThrownBy(() -> ecosystems("skills")).isInstanceOf(BindException.class);
    }
}
