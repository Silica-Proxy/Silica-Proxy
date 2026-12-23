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

import com.silicaproxy.config.ApiKeyScope;
import com.silicaproxy.config.ConfigTreePrinter;
import com.silicaproxy.config.RequiresApiKey;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.properties.NpmPackumentIndexProperties;
import com.silicaproxy.properties.ResponseIdentificationProperties;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.properties.UpstreamThrottleProperties;
import com.silicaproxy.properties.WebhookProperties;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Effective {@code silicaproxy.*} configuration, flattened to property names, secrets masked
 * (same masking as the startup configuration log).
 */
@RestController
@RequestMapping("/api/admin/config")
public class AdminConfigController {

    private final Map<String, String> properties;

    public AdminConfigController(SilicaProxyProperties silicaProxy, NpmPackumentIndexProperties npmPackumentIndex,
                                 ResponseIdentificationProperties responseIdentification,
                                 UpstreamThrottleProperties upstreamThrottle,
                                 EnforcementProperties enforcement, WebhookProperties webhooks) {
        // Bound once at startup and immutable : flattened once.
        Map<String, String> flat = new LinkedHashMap<>(ConfigTreePrinter.flatten(silicaProxy));
        ConfigTreePrinter.flatten(npmPackumentIndex).forEach((k, v) -> flat.put("npm-packument-index." + k, v));
        ConfigTreePrinter.flatten(responseIdentification).forEach((k, v) -> flat.put("response-identification." + k, v));
        ConfigTreePrinter.flatten(upstreamThrottle).forEach((k, v) -> flat.put("upstream-throttle." + k, v));
        ConfigTreePrinter.flatten(enforcement).forEach((k, v) -> flat.put("enforcement." + k, v));
        ConfigTreePrinter.flatten(webhooks).forEach((k, v) -> flat.put("webhooks." + k, v));
        this.properties = Map.copyOf(flat);
    }

    /**
     * Property name (relative to {@code silicaproxy.}) → effective value.
     */
    public record EffectiveConfig(Map<String, String> properties) {
        public EffectiveConfig {
            properties = Map.copyOf(properties);
        }
    }

    @RequiresApiKey(ApiKeyScope.AUDIT)
    @GetMapping
    public EffectiveConfig config() {
        return new EffectiveConfig(properties);
    }
}
