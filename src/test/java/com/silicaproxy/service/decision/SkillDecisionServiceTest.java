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


package com.silicaproxy.service.decision;

import com.silicaproxy.dao.policy.MetadataCacheDao;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.ExternalValidationOutcome;
import com.silicaproxy.properties.SilicaProxyProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class SkillDecisionServiceTest {

    private static final String SHA = "0123456789abcdef0123456789abcdef01234567";
    private static final String REPOSITORY = "acme/tools";
    private static final String URL = "https://raw.githubusercontent.com/acme/tools/" + SHA + "/SKILL.md";
    private static final DecisionResult ALLOWED = DecisionResult.allow(DecisionSource.EXTERNAL_VALIDATION, "ok");

    private final ExternalValidationService validation = mock(ExternalValidationService.class);
    private final MetadataCacheDao cache = mock(MetadataCacheDao.class);
    private final SilicaProxyProperties properties = mock(SilicaProxyProperties.class);
    private final SecurityServiceCaches caches = mock(SecurityServiceCaches.class);
    private final SkillDecisionService service = new SkillDecisionService(validation, caches, properties);

    @BeforeEach
    void setUp() {
        when(caches.metadataCacheDao()).thenReturn(cache);
        cacheConfigured(true, 60);
    }

    private void cacheConfigured(boolean enabled, int ttlMinutes) {
        when(properties.apiCache()).thenReturn(new SilicaProxyProperties.ApiCacheProperties(enabled, 60, ttlMinutes));
    }

    private DecisionResult decide(ExternalValidationOutcome outcome) {
        when(validation.checkExternalServices(REPOSITORY, SHA, "skill", URL)).thenReturn(Optional.of(outcome));
        return service.decide(REPOSITORY, SHA, URL);
    }

    private Instant cachedUntil() {
        ArgumentCaptor<Instant> expiry = ArgumentCaptor.forClass(Instant.class);
        verify(cache).saveApiCache(eq(REPOSITORY), eq("skill"), eq(SHA), eq(true),
                eq("EXTERNAL_VALIDATION_CHAIN"), expiry.capture());
        return expiry.getValue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"main", "v1.0", "HEAD", "latest", "0123456", SHA + "0", "unknown"})
    void shouldBlockAnythingButAFullCommitWithoutCallingTheServices(String ref) {
        DecisionResult decision = service.decide(REPOSITORY, ref, URL);

        assertThat(decision.isBlocked()).isTrue();
        assertThat(decision.sourceType()).isEqualTo(DecisionSource.SKILL_UNPINNED);
        assertThat(decision.reason()).contains(REPOSITORY, ref);
        verifyNoInteractions(validation, cache);
    }

    @Test
    void shouldBlockWhenNoServiceValidatesSkills() {
        when(validation.checkExternalServices(anyString(), anyString(), anyString(), anyString())).thenReturn(Optional.empty());

        DecisionResult decision = service.decide(REPOSITORY, SHA, URL);

        assertThat(decision.isBlocked()).isTrue();
        assertThat(decision.sourceType()).isEqualTo(DecisionSource.SKILL_NOT_VETTED);
        verifyNoInteractions(cache);
    }

    @Test
    void shouldReturnTheBlockOfAServiceUncached() {
        DecisionResult blocked = DecisionResult.block(DecisionSource.EXTERNAL_VALIDATION, "malicious");

        assertThat(decide(ExternalValidationOutcome.uncacheable(blocked))).isSameAs(blocked);
        verifyNoInteractions(cache);
    }

    // What a fail-open service answers while it has no verdict
    @Test
    void shouldNotTrustAnAllowThatNoServiceGave() {
        DecisionResult decision = decide(ExternalValidationOutcome.uncacheable(ALLOWED));

        assertThat(decision.isBlocked()).isTrue();
        assertThat(decision.sourceType()).isEqualTo(DecisionSource.EXTERNAL_VALIDATION_UNAVAILABLE);
        verifyNoInteractions(cache);
    }

    @Test
    void shouldCacheAnAllowNoLongerThanTheVerdictOfTheServices() {
        Instant verdictEnd = Instant.now().plus(5, ChronoUnit.MINUTES);

        assertThat(decide(new ExternalValidationOutcome(ALLOWED, verdictEnd))).isSameAs(ALLOWED);
        assertThat(cachedUntil()).isEqualTo(verdictEnd);
    }

    @Test
    void shouldCacheAnAllowNoLongerThanTheConfiguredLifetime() {
        decide(new ExternalValidationOutcome(ALLOWED, Instant.now().plus(5, ChronoUnit.DAYS)));

        assertThat(cachedUntil()).isCloseTo(Instant.now().plus(1, ChronoUnit.HOURS), within(Duration.ofSeconds(30)));
    }

    @Test
    void shouldAllowWithoutCachingWhenTheCacheIsOffOrTheVerdictAlreadyExpired() {
        cacheConfigured(false, 60);
        assertThat(decide(new ExternalValidationOutcome(ALLOWED, Instant.now().plusSeconds(60))).isBlocked()).isFalse();
        cacheConfigured(true, 60);
        assertThat(decide(new ExternalValidationOutcome(ALLOWED, Instant.now().minusSeconds(1))).isBlocked()).isFalse();
        verifyNoInteractions(cache);
    }
}
