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

import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.Verdict;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.properties.EnforcementProperties.Mode;
import com.silicaproxy.service.interception.ParsedPackage;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class EnforcementServiceTest {

    private static final ParsedPackage PKG = new ParsedPackage("left-pad", "1.0.0", "npm");
    private static final DecisionResult MALWARE =
            DecisionResult.blockMalware(DecisionSource.PUBLIC_VULN_MALWARE, "malware");

    private final MalwareLookup lookup = mock(MalwareLookup.class);

    private EnforcementService service(Mode mode, boolean blockMalware) {
        return new EnforcementService(new EnforcementProperties(mode, blockMalware), lookup);
    }

    @Test
    void enforceKeepsTheBlockWithoutAnyLookup() {
        DecisionResult block = DecisionResult.block(DecisionSource.REGISTRY_QUARANTINE, "too young");

        assertThat(service(Mode.ENFORCE, true).apply(block, PKG)).isSameAs(block);
        verifyNoInteractions(lookup);
    }

    @ParameterizedTest
    @EnumSource(value = DecisionSource.class, names = "PUBLIC_VULN_MALWARE", mode = EnumSource.Mode.EXCLUDE)
    void observeLetsEveryOtherBlockThrough(DecisionSource source) {
        when(lookup.find(any(), any())).thenReturn(Optional.empty());

        DecisionResult result = service(Mode.OBSERVE, true).apply(DecisionResult.block(source, "why"), PKG);

        assertThat(result.isBlocked()).isFalse();
        assertThat(result).isEqualTo(new DecisionResult(source, Verdict.WOULD_BLOCK, "why"));
    }

    @Test
    void observeStillBlocksAKnownMalware() {
        assertThat(service(Mode.OBSERVE, true).apply(MALWARE, PKG)).isSameAs(MALWARE);
    }

    @Test
    void observeBlocksAMalwareHiddenBehindAnotherBlock() {
        when(lookup.find(PKG, DecisionSource.REGISTRY_QUARANTINE)).thenReturn(Optional.of(MALWARE));

        assertThat(service(Mode.OBSERVE, true)
                .apply(DecisionResult.block(DecisionSource.REGISTRY_QUARANTINE, "too young"), PKG)).isSameAs(MALWARE);
    }

    @Test
    void observeLetsMalwareThroughWhenAskedTo() {
        assertThat(service(Mode.OBSERVE, false).apply(MALWARE, PKG).result()).isEqualTo(Verdict.WOULD_BLOCK);
        verifyNoInteractions(lookup);
    }

    @Test
    void observeLeavesAnAllowAlone() {
        DecisionResult allow = DecisionResult.allow(DecisionSource.DEFAULT, "ok");

        assertThat(service(Mode.OBSERVE, true).apply(allow, PKG)).isSameAs(allow);
        verifyNoInteractions(lookup);
    }

    @Test
    void anUnidentifiedArtifactIsNotLookedUp() {
        DecisionResult result = service(Mode.OBSERVE, true).apply(
                DecisionResult.block(DecisionSource.UNIDENTIFIED_ARTIFACT, "?"), ParsedPackage.unknown("npm"));

        assertThat(result.result()).isEqualTo(Verdict.WOULD_BLOCK);
        verifyNoInteractions(lookup);
    }
}
