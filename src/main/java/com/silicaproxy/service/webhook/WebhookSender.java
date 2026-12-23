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
import com.silicaproxy.dao.client.WebhookClient;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao;
import com.silicaproxy.dao.webhook.WebhookDeliveryDao.ClaimedDelivery;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** Sends the pending events, each API on its own thread : a slow one does not hold the others up. */
@Service
@NullMarked
public class WebhookSender {

    private static final Logger LOG = LoggerFactory.getLogger(WebhookSender.class);

    static final int BATCH_SIZE = 20;
    // Longer than a whole batch of calls that all time out (20 x 10 s).
    static final Duration LEASE = Duration.ofMinutes(5);
    // 10 attempts over about 24 hours.
    static final List<Duration> RETRY_DELAYS = List.of(
            Duration.ofMinutes(1), Duration.ofMinutes(5), Duration.ofMinutes(15), Duration.ofMinutes(30),
            Duration.ofHours(1), Duration.ofHours(2), Duration.ofHours(4), Duration.ofHours(6), Duration.ofHours(10));

    private final WebhookEndpoints endpoints;
    private final WebhookDeliveryDao deliveryDao;
    private final WebhookClient client;
    private final MeterRegistry meterRegistry;
    private final Set<String> sending = ConcurrentHashMap.newKeySet();
    private volatile boolean stopping;

    public WebhookSender(WebhookEndpoints endpoints, WebhookDeliveryDao deliveryDao, WebhookClient client,
            MeterRegistry meterRegistry) {
        this.endpoints = endpoints;
        this.deliveryDao = deliveryDao;
        this.client = client;
        this.meterRegistry = meterRegistry;
    }

    @PreDestroy
    void stop() {
        stopping = true;
    }

    /** Starts sending to every API this instance is not already sending to. */
    public void sendPending() {
        endpoints.active().forEach((name, endpoint) -> {
            if (!stopping && sending.add(name)) {
                Thread.ofVirtual().name("SilicaProxy-Webhook-" + name).start(() -> {
                    try {
                        sendPending(name, endpoint);
                    } catch (RuntimeException e) {
                        LOG.error("Webhook '{}' : sending failed, tried again at the next run", name, e);
                    } finally {
                        sending.remove(name);
                    }
                });
            }
        });
    }

    void sendPending(String name, Endpoint endpoint) {
        List<ClaimedDelivery> batch;
        do {
            batch = deliveryDao.claim(name, BATCH_SIZE, LEASE);
            for (ClaimedDelivery delivery : batch) {
                // The rest of the batch is taken again by any instance once the reservation is over.
                if (stopping) {
                    return;
                }
                send(name, endpoint, delivery);
            }
        } while (!batch.isEmpty());
    }

    private void send(String name, Endpoint endpoint, ClaimedDelivery delivery) {
        WebhookClient.Result result = client.post(endpoint, delivery.payload());
        String error = String.valueOf(result.error());
        if (result.outcome() == WebhookClient.Outcome.SENT) {
            deliveryDao.markSent(delivery);
            count(name, Metrics.RESULT_SENT);
        } else if (result.outcome() == WebhookClient.Outcome.RETRY && delivery.attempts() <= RETRY_DELAYS.size()) {
            Duration delay = RETRY_DELAYS.get(delivery.attempts() - 1);
            LOG.warn("Webhook '{}' : event {} not received ({}), attempt {} failed, next one in {} min",
                    name, delivery.eventId(), error, delivery.attempts(), delay.toMinutes());
            deliveryDao.markRetry(delivery, error, delay);
            count(name, Metrics.RESULT_RETRY);
        } else {
            LOG.error("Webhook '{}' : event {} ({}) LOST for this API after {} attempt(s) : {}",
                    name, delivery.eventId(), delivery.eventType(), delivery.attempts(), error);
            deliveryDao.markFailed(delivery, error);
            count(name, Metrics.RESULT_FAILED);
        }
    }

    private void count(String endpoint, String result) {
        Counter.builder(Metrics.WEBHOOK_DELIVERIES_METRIC)
                .description("Webhook calls, by result (SENT, RETRY : tried again later, FAILED : given up)")
                .tag(Metrics.TAG_SERVICE, endpoint)
                .tag(Metrics.TAG_RESULT, result)
                .register(meterRegistry)
                .increment();
    }
}
