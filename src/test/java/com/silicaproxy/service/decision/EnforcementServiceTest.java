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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.assertThat;

class EnforcementServiceTest {

    private static EnforcementService service(Mode mode) {
        return new EnforcementService(new EnforcementProperties(mode));
    }

    @ParameterizedTest
    @EnumSource(DecisionSource.class)
    void enforceKeepsEveryBlock(DecisionSource source) {
        DecisionResult block = DecisionResult.block(source, "why");

        assertThat(service(Mode.ENFORCE).apply(block)).isSameAs(block);
    }

    @ParameterizedTest
    @EnumSource(DecisionSource.class)
    void observeLetsEveryBlockThrough(DecisionSource source) {
        DecisionResult result = service(Mode.OBSERVE).apply(DecisionResult.block(source, "why"));

        assertThat(result.isBlocked()).isFalse();
        assertThat(result).isEqualTo(new DecisionResult(source, Verdict.WOULD_BLOCK, "why"));
    }

    @ParameterizedTest
    @EnumSource(Mode.class)
    void anAllowIsLeftAlone(Mode mode) {
        DecisionResult allow = DecisionResult.allow(DecisionSource.DEFAULT, "ok");

        assertThat(service(mode).apply(allow)).isSameAs(allow);
    }
}
