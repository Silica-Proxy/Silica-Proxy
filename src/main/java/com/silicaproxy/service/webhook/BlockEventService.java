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
import com.silicaproxy.dao.webhook.WebhookDeliveryDao.NewDelivery;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.WebhookProperties.Endpoint;
import com.silicaproxy.service.interception.ParsedPackage;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Creates the {@code *_BLOCKED} events in the background : the 403 neither waits for the database nor fails
 * because of it.
 */
@Service
@NullMarked
public class BlockEventService {

    private static final Logger LOG = LoggerFactory.getLogger(BlockEventService.class);

    private static final int WRITERS = 2;
    private static final int QUEUE_CAPACITY = 5000;
    private static final int MAX_RECENT = 10_000;
    private static final int SHUTDOWN_TIMEOUT_SECONDS = 15;
    // Only spares the queue the repetitions of a looping build : the database decides whether to send.
    private static final Duration RECENT_TTL = Duration.ofMinutes(1);

    private final WebhookEndpoints endpoints;
    private final BlockDescriber describer;
    private final WebhookPayloadFactory payloads;
    private final WebhookDeliveryDao deliveryDao;
    private final Counter lost;
    private final Map<String, Long> recent = new ConcurrentHashMap<>();
    private final boolean everyBlockSent;
    // Owned here rather than a bean : it must be drained before the connection pool closes.
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(WRITERS, WRITERS, 0, TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(QUEUE_CAPACITY), Thread.ofVirtual().name("SilicaProxy-BlockEvent-", 0).factory());

    public BlockEventService(WebhookEndpoints endpoints, BlockDescriber describer, WebhookPayloadFactory payloads,
            WebhookDeliveryDao deliveryDao, MeterRegistry meterRegistry) {
        this.endpoints = endpoints;
        this.describer = describer;
        this.payloads = payloads;
        this.deliveryDao = deliveryDao;
        this.everyBlockSent = endpoints.active().values().stream().anyMatch(e -> e.repeatBlockedAfterMinutes() == 0);
        this.lost = Counter.builder(Metrics.WEBHOOK_BLOCKS_LOST_METRIC)
                .description("Block events lost before being stored (queue full or database error)")
                .register(meterRegistry);
        meterRegistry.gauge(Metrics.WEBHOOK_BLOCKS_QUEUED_METRIC, executor, e -> e.getQueue().size());
    }

    /** Called for every block answered to a client. Never throws, never waits. */
    public void blocked(DecisionResult decision, ParsedPackage pkg, String url) {
        DecisionSource source = decision.sourceType();
        if (endpoints.active().isEmpty() || !mayBeSent(source)) {
            return;
        }
        String key = source + "|" + packageKey(pkg, url);
        if (!everyBlockSent && isRecent(key)) {
            return;
        }
        try {
            executor.execute(() -> store(decision, pkg, url, key));
        } catch (RejectedExecutionException e) {
            lose(key, pkg, "queue full or application stopping");
        }
    }

    private boolean mayBeSent(DecisionSource source) {
        return source == DecisionSource.API_CACHE
                || WebhookEventType.ofBlock(source).filter(type -> !endpoints.subscribedTo(type).isEmpty()).isPresent();
    }

    private boolean isRecent(String key) {
        long now = System.nanoTime();
        if (recent.size() >= MAX_RECENT) {
            recent.values().removeIf(at -> now - at >= RECENT_TTL.toNanos());
            if (recent.size() >= MAX_RECENT) {
                recent.clear();
            }
        }
        Long kept = recent.compute(key, (k, at) -> at == null || now - at >= RECENT_TTL.toNanos() ? Long.valueOf(now) : at);
        return kept != now;
    }

    private void lose(String key, ParsedPackage pkg, String why) {
        // Forgotten, so that the next identical block is stored.
        recent.remove(key);
        lost.increment();
        LOG.warn("Webhook event of the block of {}/{}@{} lost : {}", pkg.ecosystem(), pkg.packageName(), pkg.version(), why);
    }

    private void store(DecisionResult decision, ParsedPackage pkg, String url, String key) {
        try {
            Optional<EventPackage> described = describer.describe(decision, pkg, url);
            if (described.isEmpty()) {
                recent.remove(key);
                return;
            }
            EventPackage eventPackage = described.get();
            Optional<WebhookEventType> type = WebhookEventType.ofBlock(eventPackage.source());
            if (type.isEmpty()) {
                return;
            }
            String packageKey = packageKey(pkg, url);
            for (Map.Entry<String, Endpoint> endpoint : endpoints.subscribedTo(type.get()).entrySet()) {
                Endpoint settings = endpoint.getValue();
                List<NewDelivery> deliveries = payloads.build(endpoint.getKey(), settings.includeUrlParams(), type.get(),
                        List.of(eventPackage));
                deliveryDao.insertBlock(deliveries.getFirst(), packageKey, settings.repeatBlockedAfterMinutes());
            }
        } catch (RuntimeException e) {
            lose(key, pkg, e.toString());
        }
    }

    // An unidentified package has neither name nor version : its URL stands for them.
    private static String packageKey(ParsedPackage pkg, String url) {
        String identity = pkg.isIdentified()
                ? pkg.ecosystem() + "|" + pkg.packageName() + "|" + pkg.version()
                : WebhookPayloadFactory.withoutParams(url);
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(identity.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @PreDestroy
    void drain() throws InterruptedException {
        executor.shutdown();
        if (!executor.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
            int remaining = executor.shutdownNow().size();
            lost.increment(remaining);
            LOG.warn("Application stopped with {} webhook block event(s) not stored", remaining);
        }
    }
}
