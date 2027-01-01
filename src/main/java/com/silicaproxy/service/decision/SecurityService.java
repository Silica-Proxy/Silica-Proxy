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
import com.silicaproxy.dao.client.RegistryClient;
import com.silicaproxy.model.dto.ApiCheckResult;
import com.silicaproxy.model.dto.DecisionFinding;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.ExternalValidationOutcome;
import com.silicaproxy.model.dto.FindingType;
import com.silicaproxy.model.dto.PackageMetadataResult;
import com.silicaproxy.model.dto.PackageVersion;
import com.silicaproxy.model.dto.RegistryLookup;
import com.silicaproxy.model.dto.SeverityThreshold;
import com.silicaproxy.model.dto.Verdict;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.properties.UpstreamThrottleProperties;
import com.silicaproxy.service.interception.NpmPackumentIndex;
import com.silicaproxy.service.vulnerability.VulnerabilityApiClients;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import io.micrometer.core.annotation.Timed;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Central security decision orchestrator  : first evaluates the unique SQL 
 * query from {@code DecisionDao} (policies/vulnerabilities/cache), then, in absence of 
 * result, resolves the package age and deprecation and goes through the fallback chain 
 * (OSV/deps.dev). Called by {@code ProxyController} at each incoming request, 
 * once per resolved package/version/ecosystem.
 */
@Service
@NullMarked
public class SecurityService {

    private static final Logger LOG = LoggerFactory.getLogger(SecurityService.class);

    // Provider of the findings that come from the package registry (quarantine, deprecation).
    private static final String REGISTRY_PROVIDER = "registry";

    private final LocalDecisionEvaluator localDecisionEvaluator;
    private final RegistryClient registryClient;
    private final VulnerabilityApiClients apiClients;
    private final SecurityServiceCaches caches;
    private final SilicaProxyProperties properties;
    private final ExternalValidationService externalValidationService;
    private final SecurityServiceMetrics metrics;
    private final NpmPackumentIndex npmPackumentIndex;
    private final UpstreamThrottleProperties upstreamThrottle;

    public SecurityService(
            LocalDecisionEvaluator localDecisionEvaluator,
            RegistryClient registryClient,
            VulnerabilityApiClients apiClients,
            SecurityServiceCaches caches,
            SilicaProxyProperties properties,
            ExternalValidationService externalValidationService,
            SecurityServiceMetrics metrics,
            NpmPackumentIndex npmPackumentIndex,
            UpstreamThrottleProperties upstreamThrottle) {
        this.localDecisionEvaluator = localDecisionEvaluator;
        this.registryClient = registryClient;
        this.apiClients = apiClients;
        this.caches = caches;
        this.properties = properties;
        this.externalValidationService = externalValidationService;
        this.metrics = metrics;
        this.npmPackumentIndex = npmPackumentIndex;
        this.upstreamThrottle = upstreamThrottle;
    }

    @Timed(value = "silicaproxy.service.security.getdecision",
            description = "Duration of security decision evaluation by SecurityService",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public DecisionResult getDecision(
            String packageName, String version, String ecosystem, String fullUrl) {
        // 1. Severity threshold of the ecosystem
        SeverityThreshold threshold = caches.severityPolicy().thresholdFor(ecosystem);

        // 2. Priority local evaluation (UNION ALL query, then OSV ranges at the P2 rank)
        Optional<DecisionResult> decisionOpt =
                localDecisionEvaluator.evaluate(packageName, version, ecosystem, threshold);
        metrics.recordLocalEvaluationMetric(decisionOpt.isPresent() ? Metrics.OUTCOME_HIT : Metrics.OUTCOME_MISS);
        if (decisionOpt.isPresent()) {
            return decisionOpt.get();
        }

        // 3. New Package / Missing from local database. One "now" for every quarantine check
        // below : a cached publish date only stands in for the registry while still quarantined,
        // which must agree with the quarantine verdict itself.
        Instant now = Instant.now();
        RegistryLookup resolution = resolvePackageMetadata(packageName, version, ecosystem, fullUrl, now);
        Optional<PackageMetadataResult> metadataOpt = resolution.metadata();
        if (metadataOpt.isEmpty()) {
            return unresolvedPublishDateVerdict(packageName, version, ecosystem, fullUrl, resolution.status());
        }
        PackageMetadataResult metadata = metadataOpt.get();

        Optional<DecisionResult> gatedVerdict =
                checkDeprecationAndQuarantine(packageName, version, ecosystem, metadata, now);
        if (gatedVerdict.isPresent()) {
            return gatedVerdict.get();
        }

        // api_cache holds one verdict per version, but a PyPI release may hold a file younger
        // than the requested one : while that file is quarantined, no ALLOW is cached, otherwise
        // it would serve that file without the quarantine check.
        boolean youngerFileQuarantined = isQuarantined(ecosystem, metadata.latestPublishedAt(), now);

        // External validation services (before OSV/deps.dev). Only a BLOCK short-circuits the
        // chain : an ALLOW may be a fail-open timeout, a pending async scan or a non-blocking
        // service, none of which vetted the package, so the live vulnerability APIs still run.
        Optional<ExternalValidationOutcome> extResult =
                externalValidationService.checkExternalServices(packageName, version, ecosystem, fullUrl);
        if (extResult.isEmpty()) {
            return runFallbackChain(packageName, version, ecosystem,
                    youngerFileQuarantined ? AllowCaching.NONE : AllowCaching.FALLBACK_SOURCE);
        }
        ExternalValidationOutcome outcome = extResult.get();
        if (outcome.decision().isBlocked()) {
            return outcome.decision();
        }

        // The local evaluation reads api_cache first, so a cached ALLOW bypasses the external
        // services until it expires : it is only written when every service definitively
        // allowed the package (never on a pending scan or a fail-open error), and never outlives
        // the earliest of their ALLOWs. A later async BLOCKED callback deletes it.
        Instant cacheableUntil = outcome.allowCacheableUntil();
        AllowCaching allowCaching = cacheableUntil != null && !youngerFileQuarantined
                ? AllowCaching.externalValidationChain(cacheableUntil)
                : AllowCaching.NONE;
        return runFallbackChain(packageName, version, ecosystem, allowCaching);
    }

    // How an ALLOW reached by the fallback chain is written to api_cache (a BLOCK is always
    // cached under its own source). cap bounds the expiry ; source, when set, replaces the
    // fallback source that ruled.
    private record AllowCaching(boolean enabled, @Nullable DecisionSource source, Instant cap) {

        static final AllowCaching NONE = new AllowCaching(false, null, Instant.MIN);
        static final AllowCaching FALLBACK_SOURCE = new AllowCaching(true, null, Instant.MAX);

        static AllowCaching externalValidationChain(Instant cap) {
            return new AllowCaching(true, DecisionSource.EXTERNAL_VALIDATION_CHAIN, cap);
        }

        DecisionSource sourceOr(DecisionSource ruling) {
            return source != null ? source : ruling;
        }
    }

    // Deprecation/yanked status is never persisted (unlike published_at): it must stay fresh, so
    // the registry is consulted here even when the publish date is already cached, unless that
    // status can't change the verdict (see resolveFromCachedPublishDate). Reaching this code
    // already means the SQL evaluation above found no cached verdict in api_cache, so in
    // practice this only happens once per api_cache TTL window (24h for an ALLOW, effectively
    // never again once a BLOCK is cached) -- not on every request for the package. Carries no metadata only when no source could date the version AND no local
    // publish date is cached ; its status then tells "unknown version" (NOT_FOUND) from "registry
    // could not answer" (UNAVAILABLE) and "registry is rate-limiting the proxy" (THROTTLED) for the
    // caller's fail-open/fail-closed decision.
    private RegistryLookup resolvePackageMetadata(
            String packageName, String version, String ecosystem, String fullUrl, Instant now) {
        Optional<RegistryLookup> cachedLookup = resolveFromCachedPublishDate(packageName, version, ecosystem, now);
        if (cachedLookup.isPresent()) {
            metrics.recordPublishDateLookup(ecosystem, Metrics.DATE_SOURCE_LOCAL_CACHE_NO_LOOKUP);
            return cachedLookup.get();
        }
        RegistryLookup lookup;
        String dateSource = Metrics.DATE_SOURCE_PUBLIC_REGISTRY;
        if ("npm".equals(ecosystem)) {
            lookup = registryClient.lookupNpmPublic(packageName, version);
            // The public registry always wins when it knows the version ; the less trusted
            // relayed packument / origin registry is only consulted when it does NOT (JSR,
            // private scope) -- never when it merely failed to answer, otherwise a registry
            // outage would hand the quarantine date over to whatever packument was relayed.
            if (lookup.status() == RegistryLookup.Status.NOT_FOUND) {
                lookup = resolveNpmMetadataFromOrigin(packageName, version)
                        .map(RegistryLookup::found)
                        .orElseGet(RegistryLookup::notFound);
                dateSource = Metrics.DATE_SOURCE_ORIGIN_REGISTRY;
            }
        } else {
            lookup = registryClient.lookup(packageName, version, ecosystem, fullUrl);
        }
        Optional<PackageMetadataResult> registryMetaOpt = lookup.metadata();
        if (registryMetaOpt.isPresent()) {
            PackageMetadataResult registryMeta = registryMetaOpt.get();
            // Permanent registration in package_metadata (idempotent: no-op if already cached)
            caches.metadataCacheDao().savePackagePublishedAt(packageName, ecosystem, version, registryMeta.publishedAt());
            metrics.recordPublishDateLookup(ecosystem, dateSource);
            return lookup;
        }

        // Registry temporarily unreachable but this package/version's publish date is already
        // known: keep quarantine working off the cached date rather than failing the whole
        // request over a transient registry hiccup for an already-vetted package. Deprecation
        // status is unknown this round and left at its default (not deprecated). Not for PyPI : a
        // still-quarantined cached date never gets here (blocked by resolveFromCachedPublishDate
        // without a lookup), and any other one proves nothing for the requested file, so the
        // fail-open/fail-closed policy decides.
        Optional<PackageMetadataResult> cachedMetaOpt = hasPerFilePublishDates(ecosystem)
                ? Optional.empty()
                : caches.metadataCacheDao().getPackagePublishedAt(packageName, ecosystem, version)
                        .map(publishedAt -> new PackageMetadataResult(publishedAt, false, null));
        metrics.recordPublishDateLookup(ecosystem,
                cachedMetaOpt.isPresent() ? Metrics.DATE_SOURCE_LOCAL_CACHE : Metrics.DATE_SOURCE_UNRESOLVED);
        return cachedMetaOpt.map(RegistryLookup::found).orElse(lookup);
    }

    // Once the publish date is cached, the registry is only needed for the deprecation status,
    // so it is skipped when that status can't change the verdict : deprecation filtering is off
    // for the ecosystem (Maven), or the version is still quarantined -- blocked either way, the
    // registry is consulted again once the quarantine is over. PyPI dates the requested file,
    // and the cached date may be another file's : a quarantined one still means the release
    // holds a fresh file, so it blocks (an older file of that release may then be blocked until
    // the fresh one leaves quarantine) ; any other cached date proves nothing for this file.
    private Optional<RegistryLookup> resolveFromCachedPublishDate(
            String packageName, String version, String ecosystem, Instant now) {
        return caches.metadataCacheDao().getPackagePublishedAt(packageName, ecosystem, version)
                .filter(publishedAt -> isQuarantined(ecosystem, publishedAt, now)
                        || (!hasPerFilePublishDates(ecosystem) && !isDeprecationFilteringEnabled(ecosystem)))
                .map(publishedAt -> RegistryLookup.found(new PackageMetadataResult(publishedAt, false, null)));
    }

    // The packument the client just resolved from is authoritative for that registry, and for a
    // package absent from the configured public registry (JSR, private scope) it is the ONLY
    // source : without it, the public lookup 404s and the request fails closed as "unreachable".
    // Only called once the public registry answered NOT_FOUND for this package/version.
    // (1) the relayed packument itself, when it carried "time" (JSR does, even abbreviated) ;
    // (2) otherwise the FULL packument re-fetched from that same origin registry -- npm's
    // abbreviated format omits "time" but Verdaccio/Artifactory/Nexus include it in the full one.
    // The configured public registry is skipped here : the caller falls back to it anyway.
    private Optional<PackageMetadataResult> resolveNpmMetadataFromOrigin(String packageName, String version) {
        Optional<PackageMetadataResult> fromIndex = npmPackumentIndex.metadata(packageName, version);
        if (fromIndex.isPresent()) {
            return fromIndex;
        }
        return npmPackumentIndex.originPackumentUrl(packageName, version)
                .filter(origin -> !origin.startsWith(properties.registries().npmUrl()))
                .flatMap(origin -> registryClient.fetchNpmMetadataFrom(origin, version));
    }

    // Never cached : the version may appear on the registry (or the registry recover) any time.
    private DecisionResult unresolvedPublishDateVerdict(
            String packageName, String version, String ecosystem, String fullUrl, RegistryLookup.Status status) {
        // Unlike an outage, a 429 can be provoked by whoever sends enough requests through the
        // proxy : following fail-open here would let a freshly published version skip quarantine
        // -- and the artifacts repository in front keeps it for good. Blocked until the registry
        // answers again (the client is told when to retry), never cached.
        if (status == RegistryLookup.Status.THROTTLED && upstreamThrottle.failClosed()) {
            LOG.warn("{}/{} ({}) : the public registry is rate-limiting the proxy, blocked until it answers again",
                    ecosystem, packageName, version);
            metrics.recordPublishDateUnresolved(ecosystem, Verdict.BLOCK.name());
            return DecisionResult.block(DecisionSource.UPSTREAM_THROTTLED,
                    "The public registry is rate-limiting the proxy, the publication date cannot be verified yet. Retry later.");
        }
        if (status == RegistryLookup.Status.NOT_FOUND
                && properties.quarantine().unknownVersionAction() == SilicaProxyProperties.UnknownVersionAction.BLOCK) {
            LOG.warn("{}/{} ({}) is unknown to every registry consulted : blocked (unknown-version-action=BLOCK)",
                    ecosystem, packageName, version);
            metrics.recordPublishDateUnresolved(ecosystem, Verdict.BLOCK.name());
            return DecisionResult.block(DecisionSource.REGISTRY_NOT_FOUND,
                    "Package version is unknown to the registry, its publication date cannot be verified.");
        }
        boolean failOpen = properties.quarantine().failOpen();
        LOG.warn("Unable to retrieve registry metadata for {}/{} ({}). failOpen={}",
                ecosystem, packageName, version, failOpen);
        DecisionResult verdict = failOpen
                ? failOpenVerdict(packageName, version, ecosystem, fullUrl)
                : DecisionResult.block(DecisionSource.REGISTRY_ERROR, "Public registry is unreachable and proxy is configured in fail-closed.");
        metrics.recordPublishDateUnresolved(ecosystem, verdict.result().name());
        return verdict;
    }

    // Fail-open only skips the checks that need the publish date (deprecation, quarantine) : the
    // external validation services, then the live vulnerability APIs, still run and a BLOCK from
    // either wins. Nothing is written to api_cache on ALLOW (allowCacheableUntil ignored,
    // AllowCaching.NONE) : a cached ALLOW would short-circuit the quarantine check for the whole
    // TTL once the registry recovers.
    private DecisionResult failOpenVerdict(String packageName, String version, String ecosystem, String fullUrl) {
        Optional<ExternalValidationOutcome> extResult =
                externalValidationService.checkExternalServices(packageName, version, ecosystem, fullUrl);
        if (extResult.isPresent() && extResult.get().decision().isBlocked()) {
            return extResult.get().decision();
        }
        if (properties.quarantine().checkVulnerabilitiesOnRegistryError()) {
            DecisionResult vulnVerdict = runFallbackChain(packageName, version, ecosystem, AllowCaching.NONE);
            if (vulnVerdict.isBlocked()) {
                return vulnVerdict;
            }
        }
        return DecisionResult.allow(DecisionSource.REGISTRY_ERROR, "Fail open due to public registry unavailability.");
    }

    private Optional<DecisionResult> checkDeprecationAndQuarantine(
            String packageName, String version, String ecosystem, PackageMetadataResult metadata, Instant now) {
        if (isDeprecationFilteringEnabled(ecosystem) && metadata.isDeprecated()) {
            String reason = metadata.deprecationReason() != null
                    ? metadata.deprecationReason() : "The package is deprecated or removed (yanked).";
            // Verdict in persistent cache with infinite TTL (ex: 9999-12-31)
            Instant infiniteExpiry = Instant.parse("9999-12-31T23:59:59Z");
            List<DecisionFinding> findings = List.of(DecisionFinding.of(FindingType.DEPRECATED, REGISTRY_PROVIDER, reason));
            caches.metadataCacheDao().saveApiCache(new PackageVersion(ecosystem, packageName, version), false,
                    DecisionSource.REGISTRY_DEPRECATION.name(), infiniteExpiry, List.of(), findings);
            return Optional.of(DecisionResult.block(DecisionSource.REGISTRY_DEPRECATION, reason, findings));
        }

        if (isQuarantined(ecosystem, metadata.publishedAt(), now)) {
            int minAgeDays = quarantineMinAgeDays(ecosystem).orElseThrow();
            long ageInDays = ChronoUnit.DAYS.between(metadata.publishedAt(), now);
            String reason = String.format(
                    "Package %s version %s was published %d days ago"
                    + " (required threshold: %d days). Temporarily blocked by anti-typosquatting quarantine.",
                    packageName, version, ageInDays, minAgeDays);
            return Optional.of(DecisionResult.block(DecisionSource.REGISTRY_QUARANTINE, reason,
                    List.of(new DecisionFinding(FindingType.QUARANTINE, REGISTRY_PROVIDER, null, reason, null,
                            metadata.publishedAt().plus(minAgeDays, ChronoUnit.DAYS)))));
        }

        return Optional.empty();
    }

    @FunctionalInterface
    private interface VulnerabilityCheck {
        ApiCheckResult check(String packageName, String version, String ecosystem);
    }

    private record FallbackSource(String configKey, DecisionSource source, String providerLabel, VulnerabilityCheck check) {}

    private List<FallbackSource> fallbackSources() {
        return List.of(
                new FallbackSource("osv", DecisionSource.OSV_LIVE, "OSV", apiClients.osv()::checkVulnerability),
                new FallbackSource("deps-dev", DecisionSource.DEPS_DEV, "deps.dev", apiClients.depsDev()::checkVulnerability));
    }

    // External API scan (Fallback Chain) : OSV then deps.dev. The first enabled source that
    // answers successfully concludes the chain ; a source that errors (HTTP failure, network,
    // timeout) hands over to the next enabled one instead of concluding. If every enabled
    // source errored, the per-source fail-open/fail-closed policy decides -- and that error
    // verdict is deliberately NEVER written to api_cache : caching it would keep allowing (or
    // blocking) for the whole TTL after the API recovers, turning a transient outage into a
    // 24h security hole. A source that is rate-limiting the proxy (429) blocks whatever its
    // fail-open setting when upstream-throttle.on-throttle is FAIL_CLOSED : unlike an outage, a
    // 429 can be provoked to skip the check.
    // AllowCaching.NONE never writes an ALLOW verdict to api_cache (a BLOCK is still cached).
    private DecisionResult runFallbackChain(String packageName, String version, String ecosystem,
            AllowCaching allowCaching) {
        boolean anyAttempted = false;
        boolean anyFailClosed = false;
        boolean anyThrottled = false;
        // The live APIs report every advisory : the same threshold as the local tables decides
        // which of them block.
        SeverityThreshold threshold = caches.severityPolicy().thresholdFor(ecosystem);

        for (FallbackSource source : fallbackSources()) {
            SilicaProxyProperties.ApiFallbackProperties sourceProps = properties.apiFallback().get(source.configKey());
            if (sourceProps == null || !sourceProps.enabled()) {
                continue;
            }
            ApiCheckResult result = caches.severityPolicy().apply(
                    source.check().check(packageName, version, ecosystem), threshold, packageName, ecosystem);
            logApiCall(source.source().name(), packageName, ecosystem, version, result);
            if (!result.isError()) {
                return resolveFallbackVerdict(packageName, version, ecosystem, source.source(),
                        source.providerLabel(), result, allowCaching);
            }
            anyAttempted = true;
            anyFailClosed |= !sourceProps.failOpen();
            anyThrottled |= result.isThrottled();
            LOG.warn("Fallback API {} failed for {}/{} ({}) : {} — trying next enabled source",
                    source.providerLabel(), ecosystem, packageName, version, result.errorMessage());
        }

        if (anyAttempted) {
            if (anyThrottled && upstreamThrottle.failClosed()) {
                return DecisionResult.block(DecisionSource.UPSTREAM_THROTTLED,
                        "External vulnerability APIs are rate-limiting the proxy, the package cannot be checked yet. Retry later.");
            }
            // Most restrictive wins across the attempted sources (same aggregation philosophy
            // as ExternalValidationService) : one fail-closed source is enough to block.
            if (anyFailClosed) {
                return DecisionResult.block(DecisionSource.API_FALLBACK_ERROR,
                        "External vulnerability APIs are unreachable and fail-closed is configured.");
            }
            return DecisionResult.allow(DecisionSource.API_FALLBACK_ERROR,
                    "External vulnerability APIs are unreachable; allowed by fail-open policy (verdict not cached).");
        }

        // If no fallback enabled, authorize by default
        cacheAllowVerdict(packageName, version, ecosystem, DecisionSource.DEFAULT, List.of(), allowCaching);
        return DecisionResult.allow(DecisionSource.DEFAULT, "Allowed by default (no blocking rule).");
    }

    // ALLOW TTL = min(api-cache.allow-verdict-ttl-minutes, allowCaching.cap) ; nothing is written
    // when ALLOW caching is disabled or that TTL is already over.
    private void cacheAllowVerdict(String packageName, String version, String ecosystem, DecisionSource ruling,
            List<String> vulnerabilityIds, AllowCaching allowCaching) {
        if (!allowCaching.enabled() || !properties.apiCache().cacheAllowVerdict()) {
            return;
        }
        Instant now = Instant.now();
        Instant expiresAt = now.plus(properties.apiCache().allowVerdictTtlMinutes(), ChronoUnit.MINUTES);
        if (allowCaching.cap().isBefore(expiresAt)) {
            expiresAt = allowCaching.cap();
        }
        if (expiresAt.isAfter(now)) {
            caches.metadataCacheDao().saveApiCache(packageName, ecosystem, version, true,
                    allowCaching.sourceOr(ruling).name(), expiresAt, vulnerabilityIds);
        }
    }

    private void logApiCall(String apiSource, String packageName, String ecosystem, String version,
            ApiCheckResult result) {
        String verdict = result.isError()
                ? "ERROR"
                : (result.vulnerable() ? Verdict.BLOCK : Verdict.ALLOW).name();
        metrics.recordExternalApiCallMetric(apiSource, verdict);
        apiClients.apiCallLogDao().logCall(apiSource, packageName, ecosystem, version, verdict, result);
    }

    private DecisionResult resolveFallbackVerdict(
            String packageName, String version, String ecosystem, DecisionSource source, String providerLabel,
            ApiCheckResult result, AllowCaching allowCaching) {
        boolean isSecure = !result.vulnerable();
        List<DecisionFinding> findings = blockingFindings(result, providerLabel);

        // Configurable different TTL for BLOCK and ALLOW (0 = do not cache) : BLOCK always,
        // ALLOW only if configured
        if (isSecure) {
            cacheAllowVerdict(packageName, version, ecosystem, source, result.vulnerabilityIds(), allowCaching);
        } else if (properties.apiCache().blockVerdictTtlMinutes() > 0) {
            Instant expiresAt = Instant.now().plus(properties.apiCache().blockVerdictTtlMinutes(), ChronoUnit.MINUTES);
            caches.metadataCacheDao().saveApiCache(new PackageVersion(ecosystem, packageName, version), false,
                    source.name(), expiresAt, result.vulnerabilityIds(), findings);
        }

        if (isSecure) {
            return DecisionResult.allow(source, "Validated via external fallback API " + providerLabel + ".");
        }
        String ids = result.vulnerabilityIds().isEmpty() ? "" : " (" + String.join(", ", result.vulnerabilityIds()) + ")";
        return DecisionResult.block(source,
                "The package contains a vulnerability reported by external API " + providerLabel + ids + ".",
                findings);
    }

    // SeverityPolicy leaves only the ids of the blocking advisories in vulnerabilityIds.
    private static List<DecisionFinding> blockingFindings(ApiCheckResult result, String providerLabel) {
        return result.findings().stream()
                .filter(finding -> result.vulnerable() && result.vulnerabilityIds().contains(finding.id()))
                .map(finding -> new DecisionFinding(
                        finding.isMalware() ? FindingType.MALWARE : FindingType.VULNERABILITY,
                        providerLabel, finding.id(), finding.summary(), finding.cvssScore(), null))
                .toList();
    }

    private boolean isDeprecationFilteringEnabled(String ecosystem) {
        return properties.deprecation().enabled()
                && Boolean.TRUE.equals(properties.deprecation().ecosystems().get(lower(ecosystem)));
    }

    // Empty when quarantine does not apply. An unknown ecosystem is quarantined with
    // defaultMinAgeDays ; a known ecosystem with enabled=false explicitly opts out.
    private OptionalInt quarantineMinAgeDays(String ecosystem) {
        SilicaProxyProperties.QuarantineProperties quarantine = properties.quarantine();
        if (!quarantine.enabled()) {
            return OptionalInt.empty();
        }
        SilicaProxyProperties.EcosystemQuarantineProperties ecoProps = quarantine.ecosystems().get(lower(ecosystem));
        if (ecoProps == null) {
            return OptionalInt.of(quarantine.defaultMinAgeDays());
        }
        return ecoProps.enabled() ? OptionalInt.of(ecoProps.minAgeDays()) : OptionalInt.empty();
    }

    private boolean isQuarantined(String ecosystem, Instant publishedAt, Instant now) {
        OptionalInt quarantineDays = quarantineMinAgeDays(ecosystem);
        return quarantineDays.isPresent()
                && now.isBefore(publishedAt.plus(quarantineDays.getAsInt(), ChronoUnit.DAYS));
    }

    // PyPI dates each file of a release : package_metadata's single per-version date is that of
    // whichever file was resolved first, not necessarily the requested one.
    private static boolean hasPerFilePublishDates(String ecosystem) {
        return "pypi".equals(lower(ecosystem));
    }

    private static String lower(String ecosystem) {
        return ecosystem.toLowerCase(Locale.ROOT);
    }
}
