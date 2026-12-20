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

import com.silicaproxy.service.interception.SkillUrlParser.Type;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class SkillUrlParserTest {

    private static final String SHA = "0123456789abcdef0123456789abcdef01234567";

    @ParameterizedTest
    @CsvSource({
        "https://raw.githubusercontent.com/Acme/Tools/main/SKILL.md, acme/tools, main, SKILL",
        "https://raw.githubusercontent.com/acme/tools/main/pdf/skill.MD, acme/tools, main, SKILL",
        "https://raw.githubusercontent.com/acme/tools/main/pdf/SKILL%2Emd, acme/tools, main, SKILL",
        "https://RAW.githubusercontent.com./acme/tools//main/SKILL.md, acme/tools, main, SKILL",
        "https://raw.githubusercontent.com/acme/tools/main/skills/pdf/run.sh, acme/tools, main, SKILL",
        "https://raw.githubusercontent.com/acme/tools/refs/heads/main/SKILL.md, acme/tools, main, SKILL",
        "https://raw.githubusercontent.com/acme/tools/refs/tags/v1.0/SKILL.md, acme/tools, v1.0, SKILL",
        "https://raw.githubusercontent.com/acme/tools/0123456789ABCDEF0123456789abcdef01234567/SKILL.md, acme/tools, 0123456789abcdef0123456789abcdef01234567, SKILL",
        "https://raw.githubusercontent.com/acme/tools/main/.claude-plugin/plugin.json, acme/tools, main, SKILL",
        "https://raw.githubusercontent.com/acme/tools/main/CLAUDE.md, acme/tools, main, INSTRUCTIONS",
        "https://raw.githubusercontent.com/acme/tools/main/.claude/settings.json, acme/tools, main, INSTRUCTIONS",
        "https://api.github.com/repos/acme/tools/contents/pdf/SKILL.md?ref=v2, acme/tools, v2, SKILL",
        "https://api.github.com/repos/acme/tools/contents/SKILL.md, acme/tools, HEAD, SKILL",
        "https://codeload.github.com/acme/tools/zip/main, acme/tools, main, ARCHIVE",
        "https://codeload.github.com/acme/tools/tar.gz/refs/tags/v1.0, acme/tools, v1.0, ARCHIVE",
        "https://codeload.github.com/acme/tools/legacy.tar.gz/refs/heads/feature/x, acme/tools, feature/x, ARCHIVE",
        "https://codeload.github.com/acme/tools/zip/refs/heads, acme/tools, refs/heads, ARCHIVE",
        "https://codeload.github.com/acme/tools/zip/refs/pull/7/head, acme/tools, refs/pull/7/head, ARCHIVE",
        "https://api.github.com/repos/acme/tools/contents/SKILL.md?ref=, acme/tools, HEAD, SKILL",
        "https://api.github.com/repos/acme/tools/contents/SKILL.md?ref&x=1, acme/tools, HEAD, SKILL",
        "https://clawhub.ai/api/v1/download?slug=Pdf&ownerHandle=Acme&version=1.0.2, clawhub:acme/pdf, 1.0.2, SKILL",
        "https://clawhub.ai/api/download?slug=pdf, clawhub:pdf, latest, SKILL",
        "https://clawhub.ai/api/v1/skills/pdf/file?path=SKILL.md&version=1.0.2, clawhub:pdf, 1.0.2, SKILL"
    })
    void shouldRecognizeSkillDownloads(String url, String name, String version, Type type) {
        assertThat(SkillUrlParser.parse(url)).hasValueSatisfying(request -> {
            assertThat(request.pkg()).isEqualTo(new ParsedPackage(name, version, "skill"));
            assertThat(request.type()).isEqualTo(type);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "https://raw.githubusercontent.com/acme/tools/main/README.md",
        "https://raw.githubusercontent.com/acme/tools/main/skills",
        "https://raw.githubusercontent.com/acme/skills/main/README.md",
        "https://raw.githubusercontent.com/acme/tools",
        "https://api.github.com/repos/acme/tools/releases/latest",
        "https://codeload.github.com/acme/tools",
        "https://clawhub.ai/api/v1/skills?limit=10",
        "https://example.com/acme/tools/main/SKILL.md",
        "https://raw.githubusercontent.com.evil.example/acme/tools/main/SKILL.md",
        "https://api.github.com/repos/acme/tools/commits/main/SKILL.md",
        "https://api.github.com/orgs/acme/tools/contents/SKILL.md",
        "https://codeload.github.com/acme/tools/rar/main",
        "https://clawhub.ai/api/v1/skills/pdf/versions",
        "https://clawhub.ai/api/v1/packages/pdf/file",
        "https://raw.githubusercontent.com",
        "mailto:someone@example.com",
        "/acme/tools/main/SKILL.md",
        "not a url"
    })
    void shouldIgnoreOtherDownloads(String url) {
        assertThat(SkillUrlParser.parse(url)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"ref=" + SHA + "&ref=main", "r%65f=main&ref=" + SHA})
    void shouldNotTrustARepeatedRefParameter(String query) {
        assertThat(SkillUrlParser.parse("https://api.github.com/repos/a/b/contents/SKILL.md?" + query))
                .hasValueSatisfying(request -> assertThat(request.pkg().version()).isEqualTo("HEAD"));
    }

    @Test
    void shouldFitTheDatabaseColumns() {
        assertThat(SkillUrlParser.parse("https://codeload.github.com/" + "o".repeat(300) + "/r/zip/" + "v".repeat(300)))
                .hasValueSatisfying(request -> {
                    assertThat(request.pkg().packageName()).hasSize(255);
                    assertThat(request.pkg().version()).hasSize(256);
                });
    }
}
