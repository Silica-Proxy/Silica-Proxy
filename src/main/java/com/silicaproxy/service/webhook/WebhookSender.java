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
import io.micrometer.core.instrument.Timer;
import jakarta.annotation.PreDestroy;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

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

    // Longer than a call : the answers already on their way are recorded before the connection pool closes.
    private static final Duration SHUTDOWN_TIMEOUT = WebhookClient.TIMEOUT.plusSeconds(5);

    private final WebhookEndpoints endpoints;
    private final WebhookDeliveryDao deliveryDao;
    private final WebhookClient client;
    private final MeterRegistry meterRegistry;
    private final ExecutorService executor =
            Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("SilicaProxy-Webhook-", 0).factory());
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
    void stop() throws InterruptedException {
        stopping = true;
        executor.shutdown();
        if (!executor.awaitTermination(SHUTDOWN_TIMEOUT.toSeconds(), TimeUnit.SECONDS)) {
            LOG.warn("Application stopped while webhook events were being sent : they will be sent again");
            executor.shutdownNow();
        }
    }

    /** Starts sending to every API this instance is not already sending to. */
    public void sendPending() {
        endpoints.active().forEach((name, endpoint) -> {
            if (!stopping && sending.add(name)) {
                try {
                    executor.execute(() -> run(name, endpoint));
                } catch (RejectedExecutionException e) {
                    // The application is stopping.
                    sending.remove(name);
                }
            }
        });
    }

    private void run(String name, Endpoint endpoint) {
        try {
            sendPending(name, endpoint);
        } catch (RuntimeException e) {
            LOG.error("Webhook '{}' : sending failed, tried again at the next run", name, e);
        } finally {
            sending.remove(name);
        }
    }

    void sendPending(String name, Endpoint endpoint) {
        while (!stopping) {
            List<ClaimedDelivery> batch = deliveryDao.claim(name, BATCH_SIZE, LEASE);
            if (batch.isEmpty()) {
                return;
            }
            for (ClaimedDelivery delivery : batch) {
                // The rest of the batch is given back, for another instance to send it at once.
                if (stopping) {
                    deliveryDao.release(delivery);
                } else {
                    send(name, endpoint, delivery);
                }
            }
        }
    }

    private void send(String name, Endpoint endpoint, ClaimedDelivery delivery) {
        long start = System.nanoTime();
        WebhookClient.Result result = client.post(endpoint, delivery.payload());
        Timer.builder(Metrics.WEBHOOK_CALL_METRIC)
                .description("Duration of a call to an API, whatever its result")
                .tag(Metrics.TAG_SERVICE, name)
                .publishPercentiles(0.5, 0.9, 0.95, 0.99)
                .register(meterRegistry)
                .record(System.nanoTime() - start, TimeUnit.NANOSECONDS);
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
                .description("Webhook calls, by result (SENT, RETRY : tried again later, FAILED : given up, EXPIRED : purged before being received)")
                .tag(Metrics.TAG_SERVICE, endpoint)
                .tag(Metrics.TAG_RESULT, result)
                .register(meterRegistry)
                .increment();
    }
}
