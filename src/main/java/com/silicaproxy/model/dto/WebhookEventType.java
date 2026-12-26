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

import java.util.Optional;

/** Events sent to the configured APIs. */
@NullMarked
public enum WebhookEventType {
    DANGER_ALREADY_DOWNLOADED,
    DANGER_BLOCKED,
    RULE_BLOCKED,
    UNVERIFIED_BLOCKED;

    /**
     * Event of a block decided by {@code source}. Empty for a technical problem (no verdict was given) and for
     * {@code API_CACHE}, which only stands for the source it cached.
     */
    public static Optional<WebhookEventType> ofBlock(DecisionSource source) {
        return switch (source) {
            case PUBLIC_VULN, PUBLIC_VULN_MALWARE, PUBLIC_VULN_ANOMALY, OSV_LIVE, DEPS_DEV, EXTERNAL_VALIDATION ->
                    Optional.of(DANGER_BLOCKED);
            case COMPANY_POLICY, REGISTRY_QUARANTINE, REGISTRY_DEPRECATION -> Optional.of(RULE_BLOCKED);
            case REGISTRY_NOT_FOUND, UNIDENTIFIED_ARTIFACT -> Optional.of(UNVERIFIED_BLOCKED);
            default -> Optional.empty();
        };
    }
}
