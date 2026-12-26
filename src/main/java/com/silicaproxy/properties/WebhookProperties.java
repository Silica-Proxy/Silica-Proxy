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

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/** Outgoing events : the APIs called when a download is blocked, or found dangerous afterwards. */
@ConfigurationProperties(prefix = "silicaproxy.webhooks")
@Validated
@NullMarked
public record WebhookProperties(
    // Days of allowed downloads checked again after each vulnerability synchronization.
    @DefaultValue("90") @Min(1) @Max(365) int lookbackDays,
    @Nullable Map<String, @Valid Endpoint> endpoints
) {

    public WebhookProperties {
        endpoints = endpoints == null ? Map.of() : Collections.unmodifiableMap(new TreeMap<>(endpoints));
    }

    /** Never null : normalized by the constructor. */
    public Map<String, Endpoint> endpoints() {
        return Collections.unmodifiableMap(endpoints);
    }

    /** One API to call. Every event is sent unless switched off. */
    public record Endpoint(
        @NotBlank String url,
        @Nullable String apiKey,
        @DefaultValue("true") boolean enabled,
        @DefaultValue("true") boolean dangerAlreadyDownloaded,
        @DefaultValue("true") boolean dangerBlocked,
        @DefaultValue("true") boolean ruleBlocked,
        @DefaultValue("true") boolean unverifiedBlocked,
        // At most the retention of the sent events (30 days) ; 0 sends every block.
        @DefaultValue("1440") @Min(0) @Max(43_200) int repeatBlockedAfterMinutes,
        @DefaultValue("false") boolean allowInternalNetwork,
        @DefaultValue("false") boolean includeUrlParams
    ) {}
}
