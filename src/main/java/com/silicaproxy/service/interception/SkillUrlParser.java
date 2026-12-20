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

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Recognises the GitHub and ClawHub downloads that carry, or may carry, an agent skill. On GitHub the
 * package is {@code owner/repo}, its version the Git ref ; on ClawHub it is {@code clawhub:owner/slug}
 * ({@code clawhub:slug} when the request names no owner), its version the published one. {@code github.com/.../archive} and {@code /raw} URLs
 * are not listed : they redirect to the hosts below, where the content is actually served.
 */
@NullMarked
final class SkillUrlParser {

    private static final String RAW_HOST = "raw.githubusercontent.com";
    private static final String ARCHIVE_HOST = "codeload.github.com";
    private static final String API_HOST = "api.github.com";
    private static final String CLAWHUB_HOST = "clawhub.ai";
    // ':' cannot appear in a GitHub owner : no confusion between the two sources
    private static final String CLAWHUB_PREFIX = "clawhub:";
    private static final Set<String> ARCHIVE_FORMATS = Set.of("zip", "tar.gz", "legacy.zip", "legacy.tar.gz");
    private static final String SKILLS_DIRECTORY = "skills";
    // Ref of a contents API request without ?ref= : the default branch
    private static final String DEFAULT_REF = "HEAD";
    // Version of a ClawHub request without ?version=
    private static final String LATEST_VERSION = "latest";
    private static final Pattern COMMIT_SHA = Pattern.compile("[0-9a-fA-F]{40}");
    // Width of the package_name / package_version columns : a longer value would be refused by the database
    private static final int MAX_NAME_LENGTH = 255;
    private static final int MAX_REF_LENGTH = 256;

    enum Type {
        /** A skill file. */
        SKILL,
        /** Agent instructions or configuration, not a skill. */
        INSTRUCTIONS,
        /** A whole repository : only its content tells. */
        ARCHIVE
    }

    record SkillRequest(ParsedPackage pkg, Type type) {}

    private SkillUrlParser() {
    }

    static Optional<SkillRequest> parse(String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        String host = uri.getHost();
        String path = uri.getPath();
        if (host == null || path == null) {
            return Optional.empty();
        }
        List<String> segments = Arrays.stream(path.split("/")).filter(s -> !s.isEmpty()).toList();
        String name = host.toLowerCase(Locale.ROOT);
        return switch (name.endsWith(".") ? name.substring(0, name.length() - 1) : name) {
            case RAW_HOST -> parseRaw(segments);
            case ARCHIVE_HOST -> parseArchive(segments);
            case API_HOST -> parseContents(segments, uri.getRawQuery());
            case CLAWHUB_HOST -> parseClawHub(segments, uri.getRawQuery());
            default -> Optional.empty();
        };
    }

    // /api/v1/download?slug=&ownerHandle=&version= (or the older /api/download), and
    // /api/v1/skills/{slug}/file?path=&version=
    private static Optional<SkillRequest> parseClawHub(List<String> segments, @Nullable String rawQuery) {
        String slug;
        if (List.of("api", "v1", "download").equals(segments) || List.of("api", "download").equals(segments)) {
            slug = parameter(rawQuery, "slug", ParsedPackage.UNKNOWN);
        } else if (segments.size() == 5 && List.of("api", "v1", "skills").equals(segments.subList(0, 3))
                && "file".equals(segments.get(4))) {
            slug = segments.get(3);
        } else {
            return Optional.empty();
        }
        String owner = parameter(rawQuery, "ownerHandle", "");
        String name = CLAWHUB_PREFIX + (owner.isEmpty() ? slug : owner + "/" + slug);
        return Optional.of(new SkillRequest(
                pkg(name, parameter(rawQuery, "version", LATEST_VERSION)), Type.SKILL));
    }

    // /{owner}/{repo}/{ref}/{path} or /{owner}/{repo}/refs/{heads|tags}/{ref}/{path}. A branch name
    // holding slashes cannot be told from the path : its first segment is kept, never a commit SHA.
    private static Optional<SkillRequest> parseRaw(List<String> segments) {
        int ref = isQualifiedRef(segments, 2) ? 4 : 2;
        if (segments.size() < ref + 2) {
            return Optional.empty();
        }
        return file(segments.get(0), segments.get(1), segments.get(ref), segments.subList(ref + 1, segments.size()));
    }

    // /repos/{owner}/{repo}/contents/{path}?ref={ref}
    private static Optional<SkillRequest> parseContents(List<String> segments, @Nullable String rawQuery) {
        if (segments.size() < 5 || !"repos".equals(segments.get(0)) || !"contents".equals(segments.get(3))) {
            return Optional.empty();
        }
        return file(segments.get(1), segments.get(2), parameter(rawQuery, "ref", DEFAULT_REF), segments.subList(4, segments.size()));
    }

    // /{owner}/{repo}/{format}/{ref}, the ref being possibly qualified and holding slashes
    private static Optional<SkillRequest> parseArchive(List<String> segments) {
        if (segments.size() < 4 || !ARCHIVE_FORMATS.contains(segments.get(2).toLowerCase(Locale.ROOT))) {
            return Optional.empty();
        }
        int ref = isQualifiedRef(segments, 3) && segments.size() > 5 ? 5 : 3;
        return Optional.of(new SkillRequest(pkg(segments.get(0) + "/" + segments.get(1),
                String.join("/", segments.subList(ref, segments.size()))), Type.ARCHIVE));
    }

    private static Optional<SkillRequest> file(String owner, String repo, String ref, List<String> filePath) {
        AgentFiles.Kind kind = AgentFiles.classify(filePath);
        if (kind == AgentFiles.Kind.SKILL || AgentFiles.hasDirectory(filePath, SKILLS_DIRECTORY)) {
            return Optional.of(new SkillRequest(pkg(owner + "/" + repo, ref), Type.SKILL));
        }
        return kind == AgentFiles.Kind.INSTRUCTIONS
                ? Optional.of(new SkillRequest(pkg(owner + "/" + repo, ref), Type.INSTRUCTIONS))
                : Optional.empty();
    }

    private static boolean isQualifiedRef(List<String> segments, int index) {
        return segments.size() > index + 1 && "refs".equals(segments.get(index))
                && ("heads".equals(segments.get(index + 1)) || "tags".equals(segments.get(index + 1)));
    }

    // Names are decoded too, as the server does. A repeated parameter falls back to the default : which
    // value the server reads is unknown, so none is trusted.
    private static String parameter(@Nullable String rawQuery, String name, String defaultValue) {
        if (rawQuery == null) {
            return defaultValue;
        }
        List<String> values = Arrays.stream(rawQuery.split("&"))
                .map(parameter -> parameter.split("=", 2))
                .filter(parameter -> parameter.length == 2 && name.equals(decode(parameter[0])))
                .map(parameter -> decode(parameter[1]))
                .toList();
        return values.size() == 1 && !values.getFirst().isBlank() ? values.getFirst() : defaultValue;
    }

    private static String decode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    private static ParsedPackage pkg(String name, String ref) {
        String version = COMMIT_SHA.matcher(ref).matches() ? ref.toLowerCase(Locale.ROOT) : ref;
        return new ParsedPackage(truncate(name, MAX_NAME_LENGTH), truncate(version, MAX_REF_LENGTH), ParsedPackage.SKILL);
    }

    private static String truncate(String value, int max) {
        return value.length() > max ? value.substring(0, max) : value;
    }
}
