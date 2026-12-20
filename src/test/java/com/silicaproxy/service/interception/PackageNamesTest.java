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

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PackageNamesTest {

    @Test
    void shouldNormalizeByEcosystem() {
        assertThat(PackageNames.normalize("pypi", "Py_YAML")).isEqualTo("py-yaml");
        assertThat(PackageNames.normalize("skill", "Acme/My_Tools")).isEqualTo("acme/my_tools");
        assertThat(PackageNames.normalize("skill", "Acme/*")).isEqualTo("acme/*");
        assertThat(PackageNames.normalize("npm", "JSONStream")).isEqualTo("JSONStream");
        assertThat(PackageNames.normalize("maven", "org.X:Y")).isEqualTo("org.X:Y");
        assertThat(PackageNames.normalize(null, "Name")).isEqualTo("Name");
    }
}
