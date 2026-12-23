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

import com.silicaproxy.dao.webhook.AllowedDownloadDao;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.WebhookProperties;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Builds and stores the {@code DANGER_ALREADY_DOWNLOADED} events, over the downloads of the lookback window. */
@Component
@NullMarked
public class AlreadyDownloadedReporter {

    private final WebhookEndpoints endpoints;
    private final WebhookProperties properties;
    private final AllowedDownloadDao downloadDao;
    private final WebhookPayloadFactory payloads;
    private final WebhookDeliveryDao deliveryDao;

    public AlreadyDownloadedReporter(WebhookEndpoints endpoints, WebhookProperties properties, AllowedDownloadDao downloadDao,
            WebhookPayloadFactory payloads, WebhookDeliveryDao deliveryDao) {
        this.endpoints = endpoints;
        this.properties = properties;
        this.downloadDao = downloadDao;
        this.payloads = payloads;
        this.deliveryDao = deliveryDao;
    }

    /** Names of the APIs that want these events. */
    public Set<String> subscribers() {
        return subscribed().keySet();
    }

    private Map<String, Endpoint> subscribed() {
        return endpoints.subscribedTo(WebhookEventType.DANGER_ALREADY_DOWNLOADED);
    }

    public Instant windowStart() {
        return Instant.now().minus(properties.lookbackDays(), ChronoUnit.DAYS);
    }

    public List<String> ecosystems(Instant since) {
        return downloadDao.findEcosystems(since);
    }

    /** Empty when the version was not allowed since {@code since}. */
    public Optional<EventPackage> describe(PackageVersion pkg, Instant since, DecisionSource source, @Nullable String comment,
            List<DecisionFinding> findings) {
        return downloadDao.find(pkg, since).map(allowed -> new EventPackage(pkg.ecosystem(), pkg.packageName(),
                pkg.packageVersion(), allowed.urls(), source, comment, findings, allowed.downloads()));
    }

    public void report(String subscriber, List<EventPackage> packages) {
        Endpoint endpoint = subscribed().get(subscriber);
        payloads.build(subscriber, endpoint.includeUrlParams(), WebhookEventType.DANGER_ALREADY_DOWNLOADED, packages)
                .forEach(deliveryDao::insert);
    }
}
