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
import com.silicaproxy.model.dto.BlockingAdvisory;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.WebhookEvent.EventPackage;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.properties.SilicaProxyProperties.ExternalValidationServiceProperties;
import com.silicaproxy.service.decision.LocalDecisionEvaluator;
import com.silicaproxy.service.decision.SeverityPolicy;
import com.silicaproxy.service.interception.ParsedPackage;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;

/**
 * Turns a blocked download into the package of an event, with every cause of the block. Queries the database,
 * so never called on the thread of the request, which only needs the first cause.
 */
@Component
@NullMarked
public class BlockDescriber {

    private final LocalDecisionEvaluator localEvaluator;
    private final SeverityPolicy severityPolicy;
    private final MetadataCacheDao metadataCacheDao;
    private final ExternalValidationVerdictsDao verdictsDao;
    private final SilicaProxyProperties properties;

    public BlockDescriber(LocalDecisionEvaluator localEvaluator, SeverityPolicy severityPolicy,
            MetadataCacheDao metadataCacheDao, ExternalValidationVerdictsDao verdictsDao, SilicaProxyProperties properties) {
        this.localEvaluator = localEvaluator;
        this.severityPolicy = severityPolicy;
        this.metadataCacheDao = metadataCacheDao;
        this.verdictsDao = verdictsDao;
        this.properties = properties;
    }

    /** Empty when a cached block was evicted meanwhile : the next request is evaluated, and reported, again. */
    public Optional<EventPackage> describe(DecisionResult decision, ParsedPackage pkg, String url) {
        PackageVersion version = new PackageVersion(pkg.ecosystem(), pkg.packageName(), pkg.version());
        DecisionSource source = decision.sourceType();
        List<DecisionFinding> findings;
        if (source == DecisionSource.API_CACHE) {
            Optional<CachedBlock> cached = metadataCacheDao.findCachedBlock(version);
            if (cached.isEmpty()) {
                return Optional.empty();
            }
            source = DecisionSource.valueOf(cached.get().apiSource());
            findings = cachedFindings(cached.get(), source, decision.reason());
        } else if (!decision.findings().isEmpty()) {
            findings = decision.findings();
        } else {
            findings = findings(source, version);
        }
        if (findings.isEmpty()) {
            findings = List.of(DecisionFinding.of(findingType(source), provider(source), decision.reason()));
        }
        // A name without its version is only a guess from the URL.
        boolean identified = pkg.isIdentified();
        return Optional.of(new EventPackage(pkg.ecosystem(), identified ? pkg.packageName() : null,
                identified ? pkg.version() : null, List.of(url), source, null, findings, null));
    }

    private List<DecisionFinding> findings(DecisionSource source, PackageVersion pkg) {
        return switch (source) {
            case PUBLIC_VULN, PUBLIC_VULN_MALWARE, PUBLIC_VULN_ANOMALY -> localEvaluator.findBlockingAdvisories(
                            pkg.packageName(), pkg.packageVersion(), pkg.ecosystem(), severityPolicy.thresholdFor(pkg.ecosystem()))
                    .stream().map(BlockingAdvisory::toFinding).toList();
            case EXTERNAL_VALIDATION -> verdictsDao.findAllByPackage(pkg.packageName(), pkg.ecosystem(), pkg.packageVersion())
                    .stream()
                    .filter(verdict -> isBlockingService(verdict.serviceName()))
                    .map(verdict -> DecisionFinding.of(FindingType.EXTERNAL_VALIDATION, verdict.serviceName(), verdict.reason()))
                    .toList();
            default -> List.of();
        };
    }

    private boolean isBlockingService(String serviceName) {
        ExternalValidationServiceProperties service = properties.externalValidation().services().get(serviceName);
        return service != null && service.enabled() && service.blocking();
    }

    private static List<DecisionFinding> cachedFindings(CachedBlock cached, DecisionSource source, @Nullable String reason) {
        if (!cached.findings().isEmpty()) {
            return cached.findings();
        }
        return cached.vulnerabilityIds().stream()
                .map(id -> new DecisionFinding(id.startsWith("MAL-") ? FindingType.MALWARE : findingType(source),
                        provider(source), id, reason, null, null))
                .toList();
    }

    private static FindingType findingType(DecisionSource source) {
        return switch (source) {
            case PUBLIC_VULN_MALWARE -> FindingType.MALWARE;
            case PUBLIC_VULN_ANOMALY -> FindingType.ADVISORY_ANOMALY;
            case EXTERNAL_VALIDATION -> FindingType.EXTERNAL_VALIDATION;
            case COMPANY_POLICY -> FindingType.POLICY;
            case REGISTRY_QUARANTINE -> FindingType.QUARANTINE;
            case REGISTRY_DEPRECATION -> FindingType.DEPRECATED;
            case REGISTRY_NOT_FOUND -> FindingType.UNKNOWN_VERSION;
            case UNIDENTIFIED_ARTIFACT -> FindingType.UNIDENTIFIED;
            default -> FindingType.VULNERABILITY;
        };
    }

    private static String provider(DecisionSource source) {
        return switch (source) {
            case COMPANY_POLICY -> "company-policy";
            case REGISTRY_QUARANTINE, REGISTRY_DEPRECATION, REGISTRY_NOT_FOUND -> "registry";
            case DEPS_DEV -> "deps.dev";
            case OSV_LIVE -> "OSV";
            default -> "silica-proxy";
        };
    }
}
