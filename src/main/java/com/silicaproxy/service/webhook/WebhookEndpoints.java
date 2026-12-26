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

package com.silicaproxy.service.webhook;

import com.silicaproxy.config.ConfigTreePrinter;
import com.silicaproxy.config.SsrfValidator;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.properties.WebhookProperties;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import jakarta.annotation.PostConstruct;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.URI;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** The APIs to call : none in observation mode, where no event is created nor sent. */
@Component
@NullMarked
public class WebhookEndpoints {

    private static final Logger LOG = LoggerFactory.getLogger(WebhookEndpoints.class);

    private final Map<String, Endpoint> configured;
    private final Map<String, Endpoint> active;
    private final boolean observing;

    public WebhookEndpoints(WebhookProperties properties, EnforcementProperties enforcement) {
        this.configured = properties.endpoints();
        this.observing = enforcement.observing();
        Map<String, Endpoint> enabled = new TreeMap<>(configured);
        enabled.values().removeIf(endpoint -> observing || !endpoint.enabled());
        this.active = Collections.unmodifiableMap(enabled);
    }

    @PostConstruct
    void validateAndLog() {
        configured.forEach((name, endpoint) -> {
            validate(name, endpoint);
            LOG.info("Webhook '{}' loaded: enabled={}, url={}, dangerAlreadyDownloaded={}, dangerBlocked={}, ruleBlocked={}, "
                            + "unverifiedBlocked={}, repeatBlockedAfterMinutes={}, allowInternalNetwork={}, includeUrlParams={}",
                    name, endpoint.enabled(), ConfigTreePrinter.flatten(endpoint).get("url"), endpoint.dangerAlreadyDownloaded(),
                    endpoint.dangerBlocked(), endpoint.ruleBlocked(), endpoint.unverifiedBlocked(),
                    endpoint.repeatBlockedAfterMinutes(), endpoint.allowInternalNetwork(), endpoint.includeUrlParams());
            boolean anyEvent = false;
            for (WebhookEventType type : WebhookEventType.values()) {
                anyEvent |= accepts(endpoint, type);
            }
            if (endpoint.enabled() && !anyEvent) {
                LOG.warn("Webhook '{}' : every event is switched off, it will never be called.", name);
            }
        });
        if (observing && !configured.isEmpty()) {
            LOG.warn("Observation mode is on : no webhook event will be sent.");
        }
    }

    // Host names are not resolved here : a DNS failure must not prevent the startup. They are checked at each call.
    private static void validate(String name, Endpoint endpoint) {
        String property = "silicaproxy.webhooks.endpoints." + name + ".url";
        URI uri;
        try {
            uri = URI.create(endpoint.url());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException(property + " is not a valid URL.", e);
        }
        String host = uri.getHost();
        if (host == null || !("http".equalsIgnoreCase(uri.getScheme()) || "https".equalsIgnoreCase(uri.getScheme()))) {
            throw new IllegalStateException(property + " must be an absolute http or https URL.");
        }
        validateApiKey(name, endpoint.apiKey(), uri);
        if (!endpoint.allowInternalNetwork() && isInternalLiteral(host)) {
            throw new IllegalStateException(property + " is an internal address : set allow-internal-network to true to allow it.");
        }
    }

    private static void validateApiKey(String name, @Nullable String apiKey, URI uri) {
        if (apiKey == null || apiKey.isBlank()) {
            return;
        }
        // The value is never shown. A key read from a file often ends with a line break.
        if (!apiKey.chars().allMatch(c -> c >= ' ' && c <= '~')) {
            throw new IllegalStateException("silicaproxy.webhooks.endpoints." + name
                    + ".api-key contains a line break or a character not allowed in an HTTP header.");
        }
        if ("http".equalsIgnoreCase(uri.getScheme())) {
            LOG.warn("Webhook '{}' : the api-key is sent in clear text, use an https URL.", name);
        }
    }

    private static boolean isInternalLiteral(String host) {
        try {
            return SsrfValidator.isInternal(InetAddress.ofLiteral(host));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Every configured API, those that are switched off included. */
    public Set<String> configuredNames() {
        return Set.copyOf(configured.keySet());
    }

    public Map<String, Endpoint> active() {
        return Collections.unmodifiableMap(active);
    }

    /** The active APIs that want {@code type}. */
    public Map<String, Endpoint> subscribedTo(WebhookEventType type) {
        Map<String, Endpoint> subscribed = new TreeMap<>(active);
        subscribed.values().removeIf(endpoint -> !accepts(endpoint, type));
        return subscribed;
    }

    private static boolean accepts(Endpoint endpoint, WebhookEventType type) {
        return switch (type) {
            case DANGER_ALREADY_DOWNLOADED -> endpoint.dangerAlreadyDownloaded();
            case DANGER_BLOCKED -> endpoint.dangerBlocked();
            case RULE_BLOCKED -> endpoint.ruleBlocked();
            case UNVERIFIED_BLOCKED -> endpoint.unverifiedBlocked();
        };
    }
}
