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

import com.fasterxml.jackson.annotation.JsonInclude;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** JSON body sent to the configured APIs : a public contract, see docs/webhooks.md. */
@NullMarked
public record WebhookEvent(String schemaVersion, UUID eventId, WebhookEventType eventType, Instant occurredAt,
                           List<EventPackage> packages) {

    public static final String SCHEMA_VERSION = "1";

    public WebhookEvent {
        packages = List.copyOf(packages);
    }

    /** {@code name} and {@code version} are null when the package could not be identified. */
    public record EventPackage(
            String ecosystem,
            @Nullable String name,
            @Nullable String version,
            List<String> urls,
            DecisionSource source,
            @Nullable String comment,
            List<DecisionFinding> findings,
            @JsonInclude(JsonInclude.Include.NON_NULL) @Nullable Downloads downloads) {

        public EventPackage {
            urls = List.copyOf(urls);
            findings = List.copyOf(findings);
        }

        public EventPackage withUrls(List<String> newUrls, @Nullable String newComment) {
            return new EventPackage(ecosystem, name, version, newUrls, source, newComment, findings, downloads);
        }
    }

    /** Allowed requests over the lookback window : files requested, not installations. */
    public record Downloads(Instant firstAllowedAt, Instant lastAllowedAt, long requestCount) {
    }
}
