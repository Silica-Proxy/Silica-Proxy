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

import com.silicaproxy.dao.policy.DecisionDao;
import com.silicaproxy.model.dto.BlockingAdvisory;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.RangeCandidate;
import com.silicaproxy.model.dto.SeverityThreshold;
import com.silicaproxy.service.vulnerability.version.OsvRangeEvaluator;
import org.jspecify.annotations.NullMarked;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

/**
 * Local (database only, no network) step of {@code SecurityService.getDecision()} : the single
 * {@code UNION ALL} query of {@link DecisionDao#evaluateDecision}, then the OSV ranges of
 * {@code public_vulnerabilities} (npm advisories list no affected version, only SEMVER ranges)
 * that this query cannot match, evaluated at the public vulnerability priority.
 */
@Service
@NullMarked
public class LocalDecisionEvaluator {

    private static final Logger LOGGER = LoggerFactory.getLogger(LocalDecisionEvaluator.class);

    private final DecisionDao decisionDao;
    private final ObjectMapper objectMapper;

    public LocalDecisionEvaluator(DecisionDao decisionDao, ObjectMapper objectMapper) {
        this.decisionDao = decisionDao;
        this.objectMapper = objectMapper;
    }

    public Optional<DecisionResult> evaluate(String packageName, String version, String ecosystem,
            SeverityThreshold threshold) {
        Optional<DecisionResult> sqlDecision = decisionDao.evaluateDecision(packageName, version, ecosystem, threshold);
        // P1 (company policy) and P2 (enumerated public vulnerability) are final ; an api_cache
        // (P3) verdict is not yet : OSV ranges (P2 rank) must outrank it.
        if (sqlDecision.isPresent() && sqlDecision.get().sourceType() != DecisionSource.API_CACHE) {
            return sqlDecision;
        }
        Optional<DecisionResult> rangeDecision = matchRanges(packageName, version, ecosystem, threshold);
        return rangeDecision.isPresent() ? rangeDecision : sqlDecision;
    }

    // Builds the same DecisionResult the PRIORITY 2 SQL branch of DecisionDao.evaluateDecision()
    // would have produced for an enumerated version.
    private Optional<DecisionResult> matchRanges(String packageName, String version, String ecosystem,
            SeverityThreshold threshold) {
        for (RangeCandidate candidate : decisionDao.findRangeCandidates(packageName, ecosystem, threshold)) {
            if (rangesMatch(candidate.id(), candidate.rangesJson(), packageName, version, ecosystem)) {
                DecisionSource source = candidate.id().startsWith("MAL-") || "OPENSSF".equals(candidate.source())
                        ? DecisionSource.PUBLIC_VULN_MALWARE : DecisionSource.PUBLIC_VULN;
                return Optional.of(DecisionResult.block(source, candidate.summary()));
            }
        }
        return Optional.empty();
    }

    private boolean rangesMatch(String advisoryId, String rangesJson, String packageName, String version, String ecosystem) {
        JsonNode ranges;
        try {
            ranges = objectMapper.readTree(rangesJson);
        } catch (RuntimeException e) {
            LOGGER.warn("Unreadable affected_ranges for advisory {} ({}), row ignored", advisoryId, packageName, e);
            return false;
        }
        return OsvRangeEvaluator.isAffected(ecosystem, version, ranges);
    }

    /**
     * Every local advisory blocking the version, malware first, under the same rules as {@link #evaluate}, which
     * stops at the first one. Company policies are not looked at.
     */
    public List<BlockingAdvisory> findBlockingAdvisories(String packageName, String version, String ecosystem,
            SeverityThreshold threshold) {
        return decisionDao.findAdvisoryCandidates(packageName, version, ecosystem, threshold).stream()
                .filter(c -> c.matched() || rangesMatch(c.id(), c.rangesJson(), packageName, version, ecosystem))
                .map(c -> new BlockingAdvisory(c.id(), c.source(), c.summary(), c.cvss(), c.malware(), c.anomaly(),
                        List.of(objectMapper.readValue(c.relatedIdsJson(), String[].class))))
                .sorted(Comparator.comparing(BlockingAdvisory::malware).reversed()
                        .thenComparing(BlockingAdvisory::anomaly)
                        .thenComparing(BlockingAdvisory::id))
                .toList();
    }

    /** Whether a company rule in force allows the version. */
    public boolean isAllowedByPolicy(String packageName, String version, String ecosystem, SeverityThreshold threshold) {
        return decisionDao.evaluateDecision(packageName, version, ecosystem, threshold)
                .filter(d -> d.sourceType() == DecisionSource.COMPANY_POLICY && !d.isBlocked())
                .isPresent();
    }

    /** Versions allowed since {@code since} that {@link #findBlockingAdvisories} may find dangerous. */
    public List<PackageVersion> findAllowedVersionsToCheck(String ecosystem, Instant since, SeverityThreshold threshold,
            boolean malwareOnly) {
        return decisionDao.findAllowedVersionsToCheck(ecosystem, since, threshold, malwareOnly);
    }
}
