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

import java.util.Locale;

/**
 * Canonical spelling of a package name, the one the proxy stores and compares whatever the source
 * (URL, GitOps rule, API parameter) : PEP 503 for PyPI, lower case for a skill, whose
 * {@code owner/repo} GitHub matches case-insensitively. {@code *} wildcards are left untouched.
 */
@NullMarked
public final class PackageNames {

    private PackageNames() {
    }

    public static String normalize(@Nullable String ecosystem, String name) {
        if (ParsedPackage.PYPI.equals(ecosystem)) {
            return PypiNames.normalize(name);
        }
        return ParsedPackage.SKILL.equals(ecosystem) ? name.toLowerCase(Locale.ROOT) : name;
    }
}
