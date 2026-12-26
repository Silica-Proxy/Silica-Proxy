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

import com.silicaproxy.dao.policy.ExternalValidationVerdictsDao;
import com.silicaproxy.dao.policy.MetadataCacheDao;
import com.silicaproxy.dao.policy.MetadataCacheDao.CachedBlock;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.model.dto.WebhookEventType;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.service.decision.LocalDecisionEvaluator;
import com.silicaproxy.service.decision.SeverityPolicy;
import com.silicaproxy.service.interception.ParsedPackage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class BlockDescriberTest {

    private static final ParsedPackage PKG = new ParsedPackage("a", "1.0.0", "npm");

    private final MetadataCacheDao cache = mock(MetadataCacheDao.class);
    // The advisories and verdicts are no longer in the database : only the reason of the decision is left.
    private final BlockDescriber describer = new BlockDescriber(mock(LocalDecisionEvaluator.class), mock(SeverityPolicy.class),
            cache, mock(ExternalValidationVerdictsDao.class), mock(SilicaProxyProperties.class, RETURNS_DEEP_STUBS));

    private Optional<EventPackage> describe(DecisionSource source) {
        return describer.describe(DecisionResult.block(source, "why"), PKG, "https://r/a.tgz");
    }

    @ParameterizedTest
    @CsvSource({
            "COMPANY_POLICY, POLICY, company-policy, RULE_BLOCKED",
            "REGISTRY_QUARANTINE, QUARANTINE, registry, RULE_BLOCKED",
            "REGISTRY_DEPRECATION, DEPRECATED, registry, RULE_BLOCKED",
            "REGISTRY_NOT_FOUND, UNKNOWN_VERSION, registry, UNVERIFIED_BLOCKED",
            "UNIDENTIFIED_ARTIFACT, UNIDENTIFIED, silica-proxy, UNVERIFIED_BLOCKED",
            "PUBLIC_VULN, VULNERABILITY, silica-proxy, DANGER_BLOCKED",
            "PUBLIC_VULN_MALWARE, MALWARE, silica-proxy, DANGER_BLOCKED",
            "PUBLIC_VULN_ANOMALY, ADVISORY_ANOMALY, silica-proxy, DANGER_BLOCKED",
            "OSV_LIVE, VULNERABILITY, OSV, DANGER_BLOCKED",
            "DEPS_DEV, VULNERABILITY, deps.dev, DANGER_BLOCKED",
            "EXTERNAL_VALIDATION, EXTERNAL_VALIDATION, silica-proxy, DANGER_BLOCKED"
    })
    void everyBlockHasAtLeastOneCause(DecisionSource source, FindingType type, String provider, WebhookEventType event) {
        assertThat(describe(source).orElseThrow().findings()).containsExactly(DecisionFinding.of(type, provider, "why"));
        assertThat(WebhookEventType.ofBlock(source)).contains(event);
    }

    @ParameterizedTest
    @EnumSource(value = DecisionSource.class, names = {"UPSTREAM_THROTTLED", "REGISTRY_ERROR", "API_FALLBACK_ERROR",
            "EXTERNAL_VALIDATION_PENDING", "EXTERNAL_VALIDATION_UNAVAILABLE", "DEFAULT"})
    void technicalAndTemporaryBlocksHaveNoEvent(DecisionSource source) {
        assertThat(WebhookEventType.ofBlock(source)).isEmpty();
    }

    @Test
    void aBlockCachedBeforeTheUpgradeKeepsItsAdvisories() {
        when(cache.findCachedBlock(any())).thenReturn(Optional.of(new CachedBlock("DEPS_DEV", List.of("GHSA-1", "MAL-2"), List.of())));

        EventPackage event = describe(DecisionSource.API_CACHE).orElseThrow();

        assertThat(event.source()).isEqualTo(DecisionSource.DEPS_DEV);
        assertThat(event.findings()).containsExactly(
                new DecisionFinding(FindingType.VULNERABILITY, "deps.dev", "GHSA-1", "why", null, null),
                new DecisionFinding(FindingType.MALWARE, "deps.dev", "MAL-2", "why", null, null));
    }

    @Test
    void aCachedBlockWithoutDetailsKeepsItsReason() {
        when(cache.findCachedBlock(any())).thenReturn(Optional.of(new CachedBlock("OSV_LIVE", List.of(), List.of())));

        assertThat(describe(DecisionSource.API_CACHE).orElseThrow().findings())
                .containsExactly(DecisionFinding.of(FindingType.VULNERABILITY, "OSV", "why"));
    }

    @Test
    void anEvictedCachedBlockHasNoEvent() {
        when(cache.findCachedBlock(any())).thenReturn(Optional.empty());

        assertThat(describe(DecisionSource.API_CACHE)).isEmpty();
    }
}
