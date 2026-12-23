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

package com.silicaproxy.model.dto;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.time.Instant;

/**
 * One cause of a block, as sent in the webhook events and kept in {@code api_cache.scan_details}.
 *
 * @param provider     who reported it (advisory database, API, external service...)
 * @param blockedUntil end of the quarantine, {@code null} for any other type
 */
@NullMarked
public record DecisionFinding(
        FindingType type,
        String provider,
        @Nullable String id,
        @Nullable String reason,
        @Nullable Double cvss,
        @Nullable Instant blockedUntil) {

    public DecisionFinding {
        if (reason == null || reason.isBlank()) {
            reason = type.defaultReason();
        }
    }

    public static DecisionFinding of(FindingType type, String provider, @Nullable String reason) {
        return new DecisionFinding(type, provider, null, reason, null, null);
    }
}
