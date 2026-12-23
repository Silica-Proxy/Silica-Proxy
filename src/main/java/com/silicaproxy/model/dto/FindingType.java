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

/** Nature of a {@link DecisionFinding}, with the text used when its origin gives no reason. */
public enum FindingType {
    MALWARE("Known malicious package."),
    VULNERABILITY("Known vulnerability."),
    // Advisory whose data look attached to the wrong package : unreliable signal.
    ADVISORY_ANOMALY("Listed as affected inside an advisory of another package."),
    EXTERNAL_VALIDATION("Package blocked by external validation service."),
    POLICY("Blocked by company policy."),
    QUARANTINE("Published too recently."),
    DEPRECATED("The package is deprecated or removed (yanked)."),
    UNKNOWN_VERSION("Package version is unknown to the registry."),
    UNIDENTIFIED("Package could not be identified.");

    private final String defaultReason;

    FindingType(String defaultReason) {
        this.defaultReason = defaultReason;
    }

    public String defaultReason() {
        return defaultReason;
    }
}
