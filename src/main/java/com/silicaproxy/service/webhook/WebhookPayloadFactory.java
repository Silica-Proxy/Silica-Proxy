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

import com.silicaproxy.dao.webhook.WebhookDeliveryDao.NewDelivery;
import com.silicaproxy.model.dto.WebhookEvent;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.model.dto.WebhookEventType;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/** Serializes the packages of an event for one API, in as many calls as the size limits require. */
@Component
@NullMarked
public class WebhookPayloadFactory {

    static final int MAX_PACKAGES = 100;
    /** UTF-8 bytes of the whole body. */
    static final int MAX_BYTES = 1_000_000;
    static final String TRUNCATED = "URL list truncated to the most recent ones: the package exceeded the size limit of a call.";

    private static final Logger LOG = LoggerFactory.getLogger(WebhookPayloadFactory.class);
    private static final Pattern URL_CREDENTIALS = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@?#]+@");

    private final ObjectMapper objectMapper;
    private final int maxBytes;

    @Autowired
    public WebhookPayloadFactory(ObjectMapper objectMapper) {
        this(objectMapper, MAX_BYTES);
    }

    WebhookPayloadFactory(ObjectMapper objectMapper, int maxBytes) {
        this.objectMapper = objectMapper;
        this.maxBytes = maxBytes;
    }

    public List<NewDelivery> build(String endpoint, boolean includeUrlParams, WebhookEventType type, List<EventPackage> packages) {
        Instant occurredAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        int envelope = size(event(type, occurredAt, List.of()));
        List<NewDelivery> deliveries = new ArrayList<>();
        List<EventPackage> batch = new ArrayList<>();
        int batchSize = envelope;
        for (EventPackage original : packages) {
            EventPackage pkg = fit(original.withUrls(cleanUrls(original.urls(), includeUrlParams), original.comment()),
                    maxBytes - envelope);
            // + 1 : the comma between two packages.
            int pkgSize = size(pkg) + 1;
            if (!batch.isEmpty() && (batch.size() == MAX_PACKAGES || batchSize + pkgSize > maxBytes)) {
                deliveries.add(delivery(endpoint, event(type, occurredAt, batch)));
                batch.clear();
                batchSize = envelope;
            }
            batch.add(pkg);
            batchSize += pkgSize;
        }
        if (!batch.isEmpty()) {
            deliveries.add(delivery(endpoint, event(type, occurredAt, batch)));
        }
        return deliveries;
    }

    private static WebhookEvent event(WebhookEventType type, Instant occurredAt, List<EventPackage> packages) {
        return new WebhookEvent(WebhookEvent.SCHEMA_VERSION, UUID.randomUUID(), type, occurredAt, packages);
    }

    private NewDelivery delivery(String endpoint, WebhookEvent event) {
        return new NewDelivery(event.eventId(), endpoint, event.eventType(), objectMapper.writeValueAsString(event));
    }

    private int size(Object value) {
        return objectMapper.writeValueAsBytes(value).length;
    }

    // Drops the oldest URLs (the last ones) of a package that does not fit alone in a call.
    private EventPackage fit(EventPackage pkg, int available) {
        if (size(pkg) + 1 <= available) {
            return pkg;
        }
        String comment = pkg.comment() == null ? TRUNCATED : pkg.comment() + " " + TRUNCATED;
        int used = size(pkg.withUrls(List.of(), comment)) + 1;
        List<String> kept = new ArrayList<>();
        for (String url : pkg.urls()) {
            used += size(url) + 1;
            if (used > available) {
                break;
            }
            kept.add(url);
        }
        LOG.warn("Webhook event : URL list of {}/{}@{} truncated from {} to {} entries",
                pkg.ecosystem(), pkg.name(), pkg.version(), pkg.urls().size(), kept.size());
        return pkg.withUrls(kept, comment);
    }

    private static List<String> cleanUrls(List<String> urls, boolean includeUrlParams) {
        return urls.stream()
                .map(url -> URL_CREDENTIALS.matcher(includeUrlParams ? url : withoutParams(url)).replaceFirst("$1"))
                .distinct()
                .toList();
    }

    static String withoutParams(String url) {
        int query = url.indexOf('?');
        return query < 0 ? url : url.substring(0, query);
    }
}
