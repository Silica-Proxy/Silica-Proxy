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

import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Recognises, by name only, the files an AI agent loads : skills, plugins, instructions, configuration. */
@NullMarked
final class AgentFiles {

    private static final String SKILL_FILE = "skill.md";
    private static final String PLUGIN_DIRECTORY = ".claude-plugin";
    private static final String CLAUDE_DIRECTORY = ".claude";
    private static final Set<String> INSTRUCTION_FILES =
            Set.of("claude.md", "claude.local.md", "agents.md", "gemini.md", ".cursorrules", ".mcp.json");

    /** Ordered from the least to the most sensitive. */
    enum Kind { NONE, INSTRUCTIONS, SKILL }

    private AgentFiles() {
    }

    /** @param segments path of a file, directories first, without empty segments */
    static Kind classify(List<String> segments) {
        if (segments.isEmpty()) {
            return Kind.NONE;
        }
        String file = segments.getLast().toLowerCase(Locale.ROOT);
        if (SKILL_FILE.equals(file) || hasDirectory(segments, PLUGIN_DIRECTORY)) {
            return Kind.SKILL;
        }
        return INSTRUCTION_FILES.contains(file) || hasDirectory(segments, CLAUDE_DIRECTORY)
                ? Kind.INSTRUCTIONS : Kind.NONE;
    }

    /** Whether one of the parent directories of the file is {@code name}. */
    static boolean hasDirectory(List<String> segments, String name) {
        return segments.subList(0, segments.size() - 1).stream().anyMatch(name::equalsIgnoreCase);
    }
}
