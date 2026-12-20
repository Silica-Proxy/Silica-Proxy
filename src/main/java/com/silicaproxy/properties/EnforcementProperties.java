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

package com.silicaproxy.properties;

import org.jspecify.annotations.NullMarked;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Whether the blocking decisions are applied or only recorded. Kept as its own
 * {@code @ConfigurationProperties} record, like {@link UpstreamThrottleProperties}.
 */
@ConfigurationProperties(prefix = "silicaproxy.enforcement")
@Validated
@NullMarked
public record EnforcementProperties(
    // ENFORCE : a blocking decision is answered 403/429. OBSERVE : the download goes through and the
    // decision is audited as WOULD_BLOCK.
    @DefaultValue("ENFORCE") Mode mode,
    // OBSERVE only : known malware (MAL- advisory or OpenSSF source) is still blocked.
    @DefaultValue("true") boolean blockMalware
) {

    public static EnforcementProperties defaults() {
        return new EnforcementProperties(Mode.ENFORCE, true);
    }

    public boolean observing() {
        return mode == Mode.OBSERVE;
    }

    public enum Mode { ENFORCE, OBSERVE }
}
