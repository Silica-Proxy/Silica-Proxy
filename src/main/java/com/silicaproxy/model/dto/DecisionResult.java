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

// Final verdict returned by SecurityService.getDecision() to ProxyController, whatever 
// the source that ruled (company policy, public vulnerability, cache, or fallback API).
@NullMarked
public record DecisionResult(
    DecisionSource sourceType,
    Verdict result,
    @Nullable String reason,
    // The block comes from a known malware advisory : still applied in observation mode.
    boolean malware
) {

    /** Prefix of the OSV / OpenSSF ids of malicious packages. */
    public static final String MALWARE_ID_PREFIX = "MAL-";

    public DecisionResult(DecisionSource sourceType, Verdict result, @Nullable String reason) {
        this(sourceType, result, reason, false);
    }

    public static DecisionResult allow(DecisionSource source, String reason) {
        return new DecisionResult(source, Verdict.ALLOW, reason);
    }

    public static DecisionResult block(DecisionSource source, @Nullable String reason) {
        return new DecisionResult(source, Verdict.BLOCK, reason);
    }

    public static DecisionResult blockMalware(DecisionSource source, @Nullable String reason) {
        return new DecisionResult(source, Verdict.BLOCK, reason, true);
    }

    /** The same decision, recorded without being applied. */
    public DecisionResult observed() {
        return new DecisionResult(sourceType, Verdict.WOULD_BLOCK, reason, malware);
    }

    public boolean isBlocked() {
        return result.isBlocking();
    }
}
