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

import com.silicaproxy.config.Metrics;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.properties.EnforcementProperties;
import com.silicaproxy.service.interception.ParsedPackage;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

import java.util.Optional;

/**
 * Last step of a decision, after every check and every cache write : applies it as is
 * ({@code ENFORCE}), or turns a block into a {@code WOULD_BLOCK} that lets the download through
 * ({@code OBSERVE}). The caches therefore always hold the real verdict, and going back to
 * {@code ENFORCE} needs no cache eviction.
 */
@Service
@NullMarked
public class EnforcementService {

    private static final Logger LOG = LoggerFactory.getLogger(EnforcementService.class);

    private final EnforcementProperties properties;
    private final MalwareLookup malwareLookup;

    @Autowired
    public EnforcementService(EnforcementProperties properties, MalwareLookup malwareLookup, MeterRegistry meterRegistry) {
        this(properties, malwareLookup);
        Gauge.builder(Metrics.OBSERVING_METRIC, properties, p -> p.observing() ? 1 : 0)
                .description("1 when the observation mode is on (blocks are recorded but not applied), 0 otherwise")
                .register(meterRegistry);
    }

    EnforcementService(EnforcementProperties properties, MalwareLookup malwareLookup) {
        this.properties = properties;
        this.malwareLookup = malwareLookup;
    }

    /** Applies every decision as is. */
    public static EnforcementService enforcing() {
        return new EnforcementService(EnforcementProperties.defaults(), (pkg, ruling) -> Optional.empty());
    }

    @EventListener(ApplicationReadyEvent.class)
    public void warnWhenObserving() {
        if (properties.observing()) {
            LOG.warn("OBSERVATION MODE IS ON (silicaproxy.enforcement.mode=OBSERVE) : packages that would be blocked are "
                    + "downloaded and only audited as WOULD_BLOCK. Known malware : {}.",
                    properties.blockMalware() ? "still blocked" : "NOT BLOCKED");
        }
    }

    public DecisionResult apply(DecisionResult decision, ParsedPackage pkg) {
        if (!properties.observing() || !decision.isBlocked()) {
            return decision;
        }
        if (properties.blockMalware()) {
            if (decision.malware()) {
                return decision;
            }
            // The evaluation stops at the first block (quarantine, company policy, pending scan...), before
            // the checks that would have recognised a malware : it must not go through for that reason.
            // An unidentified artifact has no name to look up.
            if (pkg.isIdentified()) {
                Optional<DecisionResult> malware = malwareLookup.find(pkg, decision.sourceType());
                if (malware.isPresent()) {
                    return malware.get();
                }
            }
        }
        return decision.observed();
    }
}
