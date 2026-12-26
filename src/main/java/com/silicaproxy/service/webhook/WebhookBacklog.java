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

import com.silicaproxy.config.Metrics;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao.Backlog;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao.Purge;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.function.ToDoubleFunction;
import java.util.stream.Stream;

/** Events still to send : their gauges, and the purge, which never drops one silently. */
@Service
@NullMarked
public class WebhookBacklog {

    private static final Logger LOG = LoggerFactory.getLogger(WebhookBacklog.class);

    // One query for all the gauges of a scrape.
    private static final Duration SNAPSHOT_TTL = Duration.ofSeconds(10);

    private final WebhookEndpoints endpoints;
    private final WebhookDeliveryDao deliveryDao;
    private final MeterRegistry meterRegistry;

    /** {@code backlogs} is null when the database did not answer. */
    private record Snapshot(@Nullable List<Backlog> backlogs, long takenAt) {
    }

    private @Nullable Snapshot snapshot;

    public WebhookBacklog(WebhookEndpoints endpoints, WebhookDeliveryDao deliveryDao, MeterRegistry meterRegistry) {
        this.endpoints = endpoints;
        this.deliveryDao = deliveryDao;
        this.meterRegistry = meterRegistry;
        Set<String> names = endpoints.configuredNames();
        if (!names.isEmpty()) {
            Stream.concat(names.stream(), Stream.of(Metrics.SERVICE_REMOVED)).forEach(this::registerGauges);
        }
    }

    private void registerGauges(String service) {
        Gauge.builder(Metrics.WEBHOOK_PENDING_METRIC, this,
                        self -> self.read(service, found -> found.stream().mapToLong(Backlog::pending).sum()))
                .description("Events stored and not received yet, by API")
                .tag(Metrics.TAG_SERVICE, service)
                .register(meterRegistry);
        Gauge.builder(Metrics.WEBHOOK_PENDING_AGE_METRIC, this,
                        self -> self.read(service, found -> found.stream().mapToDouble(Backlog::oldestAgeSeconds).max().orElse(0)))
                .description("Age of the oldest event not received yet, by API (0 when there is none)")
                .baseUnit("seconds")
                .tag(Metrics.TAG_SERVICE, service)
                .register(meterRegistry);
    }

    private double read(String service, ToDoubleFunction<List<Backlog>> value) {
        List<Backlog> backlogs = currentBacklogs();
        if (backlogs == null) {
            return Double.NaN;
        }
        Set<String> names = endpoints.configuredNames();
        return value.applyAsDouble(backlogs.stream()
                .filter(backlog -> service.equals(Metrics.SERVICE_REMOVED)
                        ? !names.contains(backlog.endpoint()) : service.equals(backlog.endpoint()))
                .toList());
    }

    // A failure is kept as long as a result : otherwise every gauge would wait for a database that is down.
    private synchronized @Nullable List<Backlog> currentBacklogs() {
        Snapshot current = snapshot;
        if (current == null || System.nanoTime() - current.takenAt() >= SNAPSHOT_TTL.toNanos()) {
            current = new Snapshot(queryBacklogs(), System.nanoTime());
            snapshot = current;
        }
        return current.backlogs();
    }

    private @Nullable List<Backlog> queryBacklogs() {
        try {
            return deliveryDao.findBacklog();
        } catch (RuntimeException e) {
            LOG.warn("Unable to count the webhook events to send : {}", e.toString());
            return null;
        }
    }

    /** Deletes the old rows, and tells which events were, or will be, lost. */
    public void purge() {
        Purge purge = deliveryDao.deleteOlderThanRetention();
        purge.expired().forEach((name, count) -> {
            LOG.error("Webhook '{}' : {} event(s) LOST, purged before being received", name, count);
            String service = endpoints.configuredNames().contains(name) ? name : Metrics.SERVICE_REMOVED;
            meterRegistry.counter(Metrics.WEBHOOK_DELIVERIES_METRIC, Metrics.TAG_SERVICE, service,
                    Metrics.TAG_RESULT, Metrics.RESULT_EXPIRED).increment(count);
        });
        if (purge.deleted() > 0) {
            LOG.info("Webhook cleanup: {} rows deleted", purge.deleted());
        }
        for (Backlog backlog : deliveryDao.findBacklog()) {
            if (!endpoints.active().containsKey(backlog.endpoint())) {
                LOG.warn("Webhook '{}' is removed or switched off : {} event(s) wait for it, and are purged after {} days",
                        backlog.endpoint(), backlog.pending(), WebhookDeliveryDao.RETENTION_DAYS);
            }
        }
    }
}
