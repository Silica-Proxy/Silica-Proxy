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
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.properties.WebhookProperties;
import com.silicaproxy.service.interception.ParsedPackage;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Failures while a block is stored : the event is counted as lost, and the client never waits. */
class BlockEventServiceTest {

    private static final int WAIT_MS = 5000;
    private static final int WRITERS = 2;
    private static final int QUEUE_CAPACITY = 5000;
    private static final DecisionResult BLOCK = DecisionResult.block(DecisionSource.COMPANY_POLICY, "team rule");

    private final BlockDescriber describer = mock(BlockDescriber.class);
    private final WebhookDeliveryDao deliveryDao = mock(WebhookDeliveryDao.class);
    private final SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();
    private final CountDownLatch databaseBack = new CountDownLatch(1);
    private final BlockEventService service = service(EnforcementProperties.Mode.ENFORCE);

    private BlockEventService service(EnforcementProperties.Mode mode) {
        return service(mode, 1440, meterRegistry);
    }

    private BlockEventService service(EnforcementProperties.Mode mode, int repeatAfterMinutes, MeterRegistry registry) {
        WebhookProperties properties = new WebhookProperties(90, Map.of("purge",
                new WebhookProperties.Endpoint("https://a.example", null, true, true, true, true, true, repeatAfterMinutes, false, false)));
        return new BlockEventService(new WebhookEndpoints(properties, new EnforcementProperties(mode)), describer,
                new WebhookPayloadFactory(JsonMapper.builder().build()), deliveryDao, registry);
    }

    @BeforeEach
    void describeEveryBlock() {
        when(describer.describe(any(), any(), anyString())).thenAnswer(call -> Optional.of(described(call.getArgument(1))));
    }

    @AfterEach
    void stop() throws InterruptedException {
        databaseBack.countDown();
        service.drain();
    }

    private static EventPackage described(ParsedPackage pkg) {
        return new EventPackage("npm", pkg.packageName(), pkg.version(), List.of("https://r/a.tgz"), DecisionSource.COMPANY_POLICY,
                null, List.of(DecisionFinding.of(FindingType.POLICY, "company-policy", "team rule")), null);
    }

    private void block(String name) {
        service.blocked(BLOCK, new ParsedPackage(name, "1.0.0", "npm"), "https://r/" + name + ".tgz");
    }

    private double lost() {
        return meterRegistry.get(Metrics.WEBHOOK_BLOCKS_LOST_METRIC).counter().count();
    }

    private void awaitLost(int count) throws InterruptedException {
        for (int i = 0; i < 100 && lost() < count; i++) {
            Thread.sleep(50);
        }
        assertThat(lost()).isEqualTo(count);
    }

    private void databaseHangs() {
        when(deliveryDao.insertBlock(any(), anyString(), anyInt())).thenAnswer(call -> {
            databaseBack.await();
            return true;
        });
    }

    @Test
    void aDatabaseErrorIsCountedAndTheNextIdenticalBlockIsStored() throws Exception {
        when(deliveryDao.insertBlock(any(), anyString(), anyInt())).thenThrow(new IllegalStateException("database down"))
                .thenReturn(true);

        block("a");
        awaitLost(1);
        block("a");

        verify(deliveryDao, timeout(WAIT_MS).times(2)).insertBlock(any(), anyString(), anyInt());
        assertThat(lost()).isEqualTo(1);
    }

    @Test
    void aFullQueueLosesTheEventWithoutMakingTheClientWait() throws Exception {
        databaseHangs();
        for (int i = 0; i < WRITERS; i++) {
            block("writer" + i);
        }
        verify(deliveryDao, timeout(WAIT_MS).times(WRITERS)).insertBlock(any(), anyString(), anyInt());

        assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
            for (int i = 0; i < QUEUE_CAPACITY; i++) {
                block("queued" + i);
            }
            assertThat(lost()).isZero();
            assertThat(meterRegistry.get(Metrics.WEBHOOK_BLOCKS_QUEUED_METRIC).gauge().value()).isEqualTo(QUEUE_CAPACITY);
            block("too-many");
        });
        assertThat(lost()).isEqualTo(1);

        databaseBack.countDown();
        verify(deliveryDao, timeout(WAIT_MS).times(WRITERS + QUEUE_CAPACITY)).insertBlock(any(), anyString(), anyInt());
        block("too-many");
        verify(deliveryDao, timeout(WAIT_MS).times(WRITERS + QUEUE_CAPACITY + 1)).insertBlock(any(), anyString(), anyInt());
    }

    @Test
    void aLoopingBuildIsStoredOnceUnlessEveryBlockIsWanted() throws Exception {
        BlockEventService everyBlock = service(EnforcementProperties.Mode.ENFORCE, 0, new SimpleMeterRegistry());
        for (int i = 0; i < 3; i++) {
            block("looping");
            everyBlock.blocked(BLOCK, new ParsedPackage("looping", "1.0.0", "npm"), "https://r/looping.tgz");
        }
        service.drain();
        everyBlock.drain();

        verify(deliveryDao, times(1)).insertBlock(any(), anyString(), eq(1440));
        verify(deliveryDao, times(3)).insertBlock(any(), anyString(), eq(0));
    }

    @Test
    void theQueueIsStoredBeforeTheApplicationStops() throws Exception {
        databaseHangs();
        for (int i = 0; i < 50; i++) {
            block("p" + i);
        }
        Thread.ofVirtual().start(() -> {
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            databaseBack.countDown();
        });

        service.drain();

        verify(deliveryDao, times(50)).insertBlock(any(), anyString(), anyInt());
        assertThat(lost()).isZero();
        block("after-the-stop");
        assertThat(lost()).isEqualTo(1);
    }

    @Test
    void aCachedBlockEvictedMeanwhileIsDescribedAgainAtTheNextRequest() throws Exception {
        doReturn(Optional.empty()).when(describer).describe(any(), any(), anyString());
        block("evicted");
        verify(describer, timeout(WAIT_MS)).describe(any(), any(), anyString());

        // The first block is forgotten just after its description.
        for (int i = 0; i < 100 && mockingDetails(describer).getInvocations().size() < 2; i++) {
            block("evicted");
            Thread.sleep(20);
        }

        verify(describer, timeout(WAIT_MS).atLeast(2)).describe(any(), any(), anyString());
        verifyNoInteractions(deliveryDao);
        assertThat(lost()).isZero();
    }

    @Test
    void nothingIsDescribedInObservationMode() throws Exception {
        BlockEventService observing = service(EnforcementProperties.Mode.OBSERVE);

        observing.blocked(BLOCK, new ParsedPackage("a", "1.0.0", "npm"), "https://r/a.tgz");
        observing.drain();

        verifyNoInteractions(describer, deliveryDao);
    }
}
