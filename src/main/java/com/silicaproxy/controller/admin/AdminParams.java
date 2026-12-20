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


package com.silicaproxy.controller.admin;

import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Locale;

/**
 * Validation of the admin API query parameters. Every audit query is bounded in time and size.
 */
final class AdminParams {

    static final Duration DEFAULT_WINDOW = Duration.ofHours(24);
    static final Duration MAX_WINDOW = Duration.ofDays(92);
    static final int MAX_LIMIT = 1000;
    private static final List<String> ECOSYSTEMS = List.of("npm", "pypi", "maven", "skill");

    private AdminParams() {
    }

    /**
     * A time window : {@code to} defaults to now, {@code from} to 24 hours before {@code to}.
     */
    record Window(Instant from, Instant to) {
    }

    static Window window(@Nullable String from, @Nullable String to) {
        Instant end = to == null || to.isBlank() ? Instant.now() : instant("to", to);
        Instant start = from == null || from.isBlank() ? end.minus(DEFAULT_WINDOW) : instant("from", from);
        if (!start.isBefore(end)) {
            throw new IllegalArgumentException("'from' must be before 'to'");
        }
        if (Duration.between(start, end).compareTo(MAX_WINDOW) > 0) {
            throw new IllegalArgumentException("The time window cannot exceed " + MAX_WINDOW.toDays() + " days");
        }
        return new Window(start, end);
    }

    static Instant instant(String name, String value) {
        try {
            return Instant.parse(value);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("'" + name + "' must be an ISO-8601 instant (e.g. 2026-11-30T10:00:00Z)", e);
        }
    }

    static int limit(@Nullable Integer limit, int defaultValue) {
        if (limit == null) {
            return defaultValue;
        }
        if (limit < 1 || limit > MAX_LIMIT) {
            throw new IllegalArgumentException("'limit' must be between 1 and " + MAX_LIMIT);
        }
        return limit;
    }

    /**
     * A supported ecosystem, or null when absent / blank.
     */
    static @Nullable String ecosystem(@Nullable String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String lower = value.strip().toLowerCase(Locale.ROOT);
        if (!ECOSYSTEMS.contains(lower)) {
            throw new IllegalArgumentException("Unsupported ecosystem '" + value + "' (npm, pypi, maven, skill)");
        }
        return lower;
    }

    static String requiredEcosystem(@Nullable String value) {
        String ecosystem = ecosystem(value);
        if (ecosystem == null) {
            throw new IllegalArgumentException("'ecosystem' is required");
        }
        return ecosystem;
    }

    static @Nullable String blankToNull(@Nullable String value) {
        return value == null || value.isBlank() ? null : value.strip();
    }
}
