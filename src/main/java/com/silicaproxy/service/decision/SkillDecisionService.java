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
import com.silicaproxy.model.dto.ExternalValidationOutcome;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.service.interception.ParsedPackage;
import org.jspecify.annotations.NullMarked;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Decision on an agent skill that no company policy or cached verdict settled, called by
 * {@link SecurityService}. Unlike a package, a skill is blocked by default : no registry dates it
 * (a commit date can be forged) and no vulnerability database knows it, so only a definitive ALLOW of
 * every external validation service lets it through, and only for a commit, whose content cannot change.
 */
@Service
@NullMarked
public class SkillDecisionService {

    private static final Pattern COMMIT_SHA = Pattern.compile("[0-9a-f]{40}");

    private final ExternalValidationService externalValidationService;
    private final SecurityServiceCaches caches;
    private final SilicaProxyProperties properties;

    public SkillDecisionService(ExternalValidationService externalValidationService, SecurityServiceCaches caches,
            SilicaProxyProperties properties) {
        this.externalValidationService = externalValidationService;
        this.caches = caches;
        this.properties = properties;
    }

    public DecisionResult decide(String repository, String ref, String fullUrl) {
        if (!COMMIT_SHA.matcher(ref).matches()) {
            return DecisionResult.block(DecisionSource.SKILL_UNPINNED, "Skill " + repository + " is requested at '" + ref
                    + "' : only a full commit SHA can be validated, the content of any other version may change.");
        }
        Optional<ExternalValidationOutcome> result =
                externalValidationService.checkExternalServices(repository, ref, ParsedPackage.SKILL, fullUrl);
        if (result.isEmpty()) {
            return DecisionResult.block(DecisionSource.SKILL_NOT_VETTED, "Skill " + repository
                    + " is not approved : no company policy allows it and no external validation service checked it.");
        }
        ExternalValidationOutcome outcome = result.get();
        if (outcome.decision().isBlocked()) {
            return outcome.decision();
        }
        Instant allowedUntil = outcome.allowCacheableUntil();
        if (allowedUntil == null) {
            // Fail-open ALLOW (pending scan, timeout, error) : nothing vetted the skill yet.
            return DecisionResult.block(DecisionSource.EXTERNAL_VALIDATION_UNAVAILABLE,
                    "Skill " + repository + " has no validation verdict yet; retry later.");
        }
        cacheAllow(repository, ref, allowedUntil);
        return outcome.decision();
    }

    // Same lifetime as the ALLOW of a package : never beyond the earliest verdict of the services. A
    // later BLOCKED callback deletes it.
    private void cacheAllow(String repository, String ref, Instant allowedUntil) {
        if (!properties.apiCache().cacheAllowVerdict()) {
            return;
        }
        Instant now = Instant.now();
        Instant ttlEnd = now.plus(properties.apiCache().allowVerdictTtlMinutes(), ChronoUnit.MINUTES);
        Instant expiresAt = allowedUntil.isBefore(ttlEnd) ? allowedUntil : ttlEnd;
        if (expiresAt.isAfter(now)) {
            caches.metadataCacheDao().saveApiCache(repository, ParsedPackage.SKILL, ref, true,
                    DecisionSource.EXTERNAL_VALIDATION_CHAIN.name(), expiresAt);
        }
    }
}
