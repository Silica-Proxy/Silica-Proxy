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
import com.silicaproxy.dao.client.ExternalValidationClient;
import com.silicaproxy.dao.client.UpstreamExistenceChecker;
import com.silicaproxy.dao.policy.ExternalValidationCacheDao;
import com.silicaproxy.dao.policy.ExternalValidationEventDao;
import com.silicaproxy.dao.policy.ExternalValidationVerdictsDao;
import com.silicaproxy.model.dto.DecisionResult;
import com.silicaproxy.model.dto.DecisionSource;
import com.silicaproxy.model.dto.ExternalValidationOutcome;
import com.silicaproxy.model.entity.ExternalValidationCacheEntry;
import com.silicaproxy.model.entity.ExternalValidationVerdictEntry;
import com.silicaproxy.properties.SilicaProxyProperties;
import com.silicaproxy.properties.SilicaProxyProperties.ExternalValidationMode;
import com.silicaproxy.properties.SilicaProxyProperties.ExternalValidationServiceProperties;
import com.silicaproxy.service.interception.ParsedPackage;
import io.micrometer.core.annotation.Timed;
import jakarta.annotation.PostConstruct;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.stream.Collectors;

@Service
@NullMarked
public class ExternalValidationService {

    private static final Logger LOG = LoggerFactory.getLogger(ExternalValidationService.class);
    // Mode values stored with the validation history, as in external_validation_cache.mode.
    private static final String MODE_SYNC = "SYNC";
    private static final String MODE_ASYNC = "ASYNC";
    private static final String TIMEOUT = "TIMEOUT";

    private final SilicaProxyProperties properties;
    private final ExternalValidationCacheDao cacheDao;
    private final ExternalValidationVerdictsDao verdictsDao;
    private final ExternalValidationClient client;
    private final Executor asyncExecutor;
    private final ExternalValidationMetrics metrics;
    private final UpstreamExistenceChecker headChecker;
    private final AsyncVerdictWaiter verdictWaiter;
    private final ExternalValidationHistory history;

    public ExternalValidationService(
            SilicaProxyProperties properties,
            ExternalValidationCacheDao cacheDao,
            ExternalValidationVerdictsDao verdictsDao,
            ExternalValidationClient client,
            @Qualifier("externalValidationExecutor") Executor asyncExecutor,
            ExternalValidationMetrics metrics,
            UpstreamExistenceChecker headChecker,
            AsyncVerdictWaiter verdictWaiter,
            ExternalValidationHistory history) {
        this.properties = properties;
        this.history = history;
        this.verdictWaiter = verdictWaiter;
        this.cacheDao = cacheDao;
        this.verdictsDao = verdictsDao;
        this.client = client;
        this.asyncExecutor = asyncExecutor;
        this.metrics = metrics;
        this.headChecker = headChecker;
    }

    @PostConstruct
    void logConfiguredServices() {
        Map<String, ExternalValidationServiceProperties> services = properties.externalValidation().services();
        if (services.isEmpty()) {
            LOG.info("External validation: no service configured.");
            return;
        }

        // A blank callback-base-url only matters for ASYNC services (buildCallbackUrl is never
        // called for SYNC ones) : fail fast at startup rather than silently sending an
        // unreachable relative URL to the external service the first time an ASYNC callback
        // would be built.
        boolean anyAsync = services.values().stream()
                .anyMatch(p -> p.mode() == ExternalValidationMode.ASYNC);
        String callbackBaseUrl = properties.externalValidation().callbackBaseUrl();
        if (anyAsync && (callbackBaseUrl == null || callbackBaseUrl.isBlank())) {
            throw new IllegalStateException(
                    "At least one external validation service is configured with mode=ASYNC but "
                    + "silicaproxy.external-validation.callback-base-url is blank; the callback URL "
                    + "sent to the external service would be relative and unreachable.");
        }

        services.forEach((name, props) -> {
            LOG.info("External validation service '{}' loaded: enabled={}, mode={}, url={}, blocking={}, "
                            + "failOpen={}, timeoutSeconds={}, cacheTtlMinutes={}, headCheck={}, "
                            + "awaitVerdictSeconds={}, ecosystems={}",
                    name, props.enabled(), props.mode(), props.url(), props.blocking(),
                    props.failOpen(), props.timeoutSeconds(), props.cacheTtlMinutes(), props.headCheck(),
                    props.awaitVerdictSeconds(), props.ecosystems());
            checkSkillService(name, props);
            // Only a request that would be blocked temporarily is ever held : say so rather than let
            // the setting silently do nothing.
            boolean awaitApplies = props.mode() == ExternalValidationMode.ASYNC && props.blocking() && !props.failOpen();
            if (props.awaitVerdictSeconds() > 0 && !awaitApplies) {
                LOG.warn("External validation service '{}': await-verdict-seconds={} is ignored, it only applies "
                                + "to a mode=async, blocking=true, fail-open=false service",
                        name, props.awaitVerdictSeconds());
            }
        });
    }

    // A skill is only relayed once validated. The BLOCKED verdict of a non-blocking service counts as
    // an ALLOW, so such a service would let through the very skills it rejects : refused at startup.
    private static void checkSkillService(String name, ExternalValidationServiceProperties props) {
        if (!props.enabled() || !props.validates(ParsedPackage.SKILL)) {
            return;
        }
        if (!props.blocking()) {
            throw new IllegalStateException("External validation service '" + name
                    + "' validates the skill ecosystem : it must be configured with blocking=true.");
        }
        if (props.failOpen()) {
            LOG.warn("External validation service '{}': fail-open=true does not apply to skills, a skill without "
                    + "a verdict is always answered 429", name);
        }
    }

    @Timed(value = "silicaproxy.service.extvalidation.check",
            description = "Duration of external validation check across all configured services",
            percentiles = {0.5, 0.9, 0.95, 0.99})
    public Optional<ExternalValidationOutcome> checkExternalServices(
            String packageName, String version, String ecosystem, String fullUrl) {
        Map<String, ExternalValidationServiceProperties> allServices =
                properties.externalValidation().services();

        List<Map.Entry<String, ExternalValidationServiceProperties>> enabled = allServices.entrySet()
                .stream()
                .filter(e -> e.getValue().enabled() && e.getValue().validates(ecosystem))
                .toList();

        if (enabled.isEmpty()) {
            return Optional.empty();
        }

        List<Map.Entry<String, ExternalValidationServiceProperties>> asyncServices = enabled.stream()
                .filter(e -> e.getValue().mode() == ExternalValidationMode.ASYNC)
                .toList();

        // Short-circuit: a permanent BLOCK verdict from any blocking service already
        // seals the aggregate result (most restrictive wins), so skip every SYNC network
        // call entirely instead of re-validating with the other configured services.
        // ASYNC services are still fire-and-forget triggered when trigger-async-on-sync-block
        // is enabled, so that flag's documented purpose (collecting every scanner's opinion
        // for the audit trail, even on an already-blocked package) keeps being honored.
        Optional<DecisionResult> permanentBlock =
                checkPermanentBlock(enabled, packageName, version, ecosystem);
        if (permanentBlock.isPresent()) {
            metrics.recordBlockReasonMetric(Metrics.REASON_VERDICT);
            if (properties.externalValidation().triggerAsyncOnSyncBlock()) {
                asyncServices.forEach(e -> asyncExecutor.execute(() ->
                        triggerAsyncService(e.getKey(), e.getValue(), packageName, version, ecosystem, fullUrl)));
            }
            return permanentBlock.map(ExternalValidationOutcome::uncacheable);
        }

        // Upstream HEAD (services.<name>.head-check) : a service whose upstream does not hold the
        // artifact is skipped for this request. Run after the permanent-block short-circuit so a
        // known BLOCK costs no HEAD. If every service is skipped, nothing vetted the package :
        // no outcome, and the caller goes on with its fallback chain.
        Set<String> skipped = headCheckSkipped(enabled, fullUrl);
        if (!skipped.isEmpty()) {
            enabled = enabled.stream().filter(e -> !skipped.contains(e.getKey())).toList();
            asyncServices = asyncServices.stream().filter(e -> !skipped.contains(e.getKey())).toList();
            if (enabled.isEmpty()) {
                return Optional.empty();
            }
        }

        List<Map.Entry<String, ExternalValidationServiceProperties>> syncServices = enabled.stream()
                .filter(e -> e.getValue().mode() == ExternalValidationMode.SYNC)
                .toList();

        // 1. Run all SYNC services in parallel, wait for all results
        List<ServiceResult> syncOutcomes = runSyncServicesInParallel(
                syncServices, packageName, version, ecosystem, fullUrl);

        // Only a real BLOCK verdict counts here : a sync service without a verdict (fail-closed
        // timeout/error) only blocks temporarily, so the async scans still start and the client's
        // retry can be answered sooner.
        boolean syncBlocked = syncOutcomes.stream().anyMatch(o -> o.outcome() == ServiceOutcome.BLOCK);

        // 2. Trigger ASYNC services — always unless a sync service returned BLOCKED, then only
        // when trigger-async-on-sync-block is enabled
        boolean triggerAsync = !syncBlocked
                || properties.externalValidation().triggerAsyncOnSyncBlock();

        // 3. Collect async state from cache (already-pending or already-resolved) BEFORE triggering :
        // a trigger first upserts PENDING, which would otherwise race with this read and hide the
        // outcome of the previous trigger (TIMEOUT) from this request.
        List<ServiceResult> asyncOutcomes = asyncServices.stream()
                .map(e -> checkAsyncCacheState(e.getKey(), e.getValue(), packageName, version, ecosystem))
                .toList();

        if (!syncBlocked) {
            // The triggers are awaited (each bounded by the acknowledgment read timeout) : a service
            // that already knows the package answers its verdict in the acknowledgment, which then
            // replaces the cache state read above for this very request.
            // A fail-closed service still without a verdict would then block this request temporarily
            // (429) : with await-verdict-seconds, the request is held for the callback instead.
            asyncOutcomes = triggerAsyncServicesAndWait(
                    asyncServices, asyncOutcomes, packageName, version, ecosystem, fullUrl);
        } else if (triggerAsync) {
            // The package is already blocked : these scans only feed the audit trail, nobody waits.
            asyncServices.forEach(e -> asyncExecutor.execute(() ->
                    triggerAsyncService(e.getKey(), e.getValue(), packageName, version, ecosystem, fullUrl)));
        }

        // 4. Aggregate outcomes
        List<ServiceResult> allOutcomes = new ArrayList<>(syncOutcomes);
        allOutcomes.addAll(asyncOutcomes);
        return Optional.of(aggregate(allOutcomes, enabled, packageName, version, ecosystem));
    }

    // A real BLOCK verdict wins (permanent, 403) ; otherwise a fail-closed blocking service without
    // a verdict blocks temporarily (429), UNAVAILABLE (needs an operator) being reported before
    // PENDING (resolves on its own).
    private ExternalValidationOutcome aggregate(
            List<ServiceResult> allOutcomes,
            List<Map.Entry<String, ExternalValidationServiceProperties>> enabled,
            String packageName, String version, String ecosystem) {
        if (allOutcomes.stream().anyMatch(o -> o.outcome() == ServiceOutcome.BLOCK)) {
            metrics.recordBlockReasonMetric(Metrics.REASON_VERDICT);
            String reason = buildBlockReason(enabled, packageName, version, ecosystem);
            return ExternalValidationOutcome.uncacheable(
                    DecisionResult.block(DecisionSource.EXTERNAL_VALIDATION, reason));
        }

        List<String> unavailable = servicesWith(allOutcomes, ServiceOutcome.UNAVAILABLE);
        if (!unavailable.isEmpty()) {
            metrics.recordBlockReasonMetric(Metrics.REASON_UNAVAILABLE);
            return ExternalValidationOutcome.uncacheable(DecisionResult.block(
                    DecisionSource.EXTERNAL_VALIDATION_UNAVAILABLE,
                    "External validation service unavailable (" + String.join(", ", unavailable)
                            + "); retry later."));
        }

        List<String> pending = servicesWith(allOutcomes, ServiceOutcome.PENDING);
        if (!pending.isEmpty()) {
            metrics.recordBlockReasonMetric(Metrics.REASON_PENDING);
            return ExternalValidationOutcome.uncacheable(DecisionResult.block(
                    DecisionSource.EXTERNAL_VALIDATION_PENDING,
                    "External validation in progress (" + String.join(", ", pending) + "); retry later."));
        }

        return new ExternalValidationOutcome(
                DecisionResult.allow(DecisionSource.EXTERNAL_VALIDATION,
                        "All external validation services allowed this package."),
                allowCacheableUntil(allOutcomes));
    }

    private static List<String> servicesWith(List<ServiceResult> outcomes, ServiceOutcome outcome) {
        return outcomes.stream()
                .filter(o -> o.outcome() == outcome)
                .map(ServiceResult::serviceName)
                .sorted()
                .toList();
    }

    // The final ALLOW may only be cached while every service's ALLOW still holds : a single
    // UNVETTED_OPEN (pending async scan, fail-open error/timeout) vetted nothing, so nothing is
    // cached ; otherwise the earliest ALLOW expiry bounds the cache entry.
    private static @Nullable Instant allowCacheableUntil(List<ServiceResult> outcomes) {
        Instant until = null;
        for (ServiceResult outcome : outcomes) {
            Instant allowedUntil = outcome.allowedUntil();
            if (outcome.outcome() != ServiceOutcome.ALLOW || allowedUntil == null) {
                return null;
            }
            if (until == null || allowedUntil.isBefore(until)) {
                until = allowedUntil;
            }
        }
        return until;
    }

    // Process callback from an async external service. The api-key check is only enforced
    // when the service has one configured (services.<name>.api-key) — it stays optional so
    // existing integrations without a configured key keep working unchanged.
    public CallbackResult processCallback(
            UUID callbackToken, String verdict, @Nullable String reason, @Nullable String providedApiKey) {
        return processCallback(callbackToken, verdict, reason, providedApiKey, null);
    }

    // callerIp : address the callback came from, kept in the validation history.
    public CallbackResult processCallback(UUID callbackToken, String verdict, @Nullable String reason,
            @Nullable String providedApiKey, @Nullable String callerIp) {
        Optional<ExternalValidationCacheEntry> entry = cacheDao.findByCallbackToken(callbackToken);
        // A token that doesn't exist at all has no knowable serviceName.
        String serviceName = entry.map(ExternalValidationCacheEntry::serviceName).orElse(Metrics.SERVICE_UNKNOWN);
        CallbackResult result = entry
                .map(e -> applyCallback(e, callbackToken, verdict, reason, providedApiKey, callerIp))
                .orElse(CallbackResult.NOT_FOUND);
        // An unknown token is not written to the history : the callback endpoint is public, so anyone
        // could otherwise fill the table. It stays visible as callback{result="NOT_FOUND"}.
        if (entry.isEmpty() && LOG.isDebugEnabled()) {
            LOG.debug("External validation callback with an unknown token from {}", callerIp);
        }
        metrics.recordCallbackMetric(serviceName, result.name());
        return result;
    }

    private void recordRejectedCallback(ExternalValidationCacheEntry e, String verdict, String why, @Nullable String callerIp) {
        history.record(e.serviceName(), e.packageName(), e.ecosystem(), e.packageVersion(), MODE_ASYNC,
                ExternalValidationEventDao.CALLBACK_REJECTED, upperOrNull(verdict), why,
                ExternalValidationEventDao.Details.fromCaller(callerIp));
    }

    private static @Nullable String upperOrNull(@Nullable String value) {
        return value == null ? null : value.toUpperCase(java.util.Locale.ROOT);
    }

    // Reason of a failed call : the HTTP status the service answered, or why no response came.
    private static String callFailure(ExternalValidationEventDao.Details details) {
        if (details.httpStatus() != null) {
            return "HTTP " + details.httpStatus() + " from the service";
        }
        return details.responseExcerpt() == null ? "No response from the service" : "No response : " + details.responseExcerpt();
    }

    private CallbackResult applyCallback(ExternalValidationCacheEntry e, UUID callbackToken, String verdict,
            @Nullable String reason, @Nullable String providedApiKey, @Nullable String callerIp) {
        if (!"PENDING".equals(e.status())) {
            recordRejectedCallback(e, verdict, "Validation no longer pending (" + e.status() + ")", callerIp);
            return CallbackResult.NOT_FOUND;
        }

        ExternalValidationServiceProperties props =
                properties.externalValidation().services().get(e.serviceName());
        String expectedApiKey = props != null ? props.apiKey() : null;
        if (expectedApiKey != null && !expectedApiKey.isBlank()
                && !constantTimeEquals(expectedApiKey, providedApiKey)) {
            LOG.warn("External validation callback for service {} rejected: missing or invalid API key",
                    e.serviceName());
            recordRejectedCallback(e, verdict, "Missing or invalid API key", callerIp);
            return CallbackResult.UNAUTHORIZED;
        }

        LOG.info("External validation callback received from {} for {}/{}@{}: verdict={}, reason={}",
                e.serviceName(), e.ecosystem(), e.packageName(), e.packageVersion(), verdict, reason);

        boolean resolved = resolvePending(callbackToken, e.serviceName(), props, e.packageName(), e.ecosystem(),
                e.packageVersion(), verdict, reason);
        if (resolved) {
            history.record(e.serviceName(), e.packageName(), e.ecosystem(), e.packageVersion(), MODE_ASYNC,
                    ExternalValidationEventDao.CALLBACK, upperOrNull(verdict), reason,
                    ExternalValidationEventDao.Details.fromCaller(callerIp));
        } else {
            boolean known = Metrics.ALLOWED.equalsIgnoreCase(verdict) || Metrics.BLOCKED.equalsIgnoreCase(verdict);
            recordRejectedCallback(e, verdict, known ? "Already resolved by another delivery" : "Unsupported verdict '" + verdict + "'",
                    callerIp);
        }
        return resolved ? CallbackResult.PROCESSED : CallbackResult.NOT_FOUND;
    }

    // Resolves the PENDING async entry of token with an ALLOWED/BLOCKED verdict -- from its callback,
    // or from the trigger's acknowledgment. Every write is guarded by status='PENDING' : false when
    // the token was already resolved (duplicate or racing delivery), nothing written then.
    private boolean resolvePending(UUID token, String serviceName,
            @Nullable ExternalValidationServiceProperties props,
            String packageName, String ecosystem, String version, String verdict, @Nullable String reason) {
        if (Metrics.BLOCKED.equalsIgnoreCase(verdict)) {
            // Permanent verdict — remove from cache, write to verdicts table and drop the cached chain
            // ALLOW, atomically : a request held by await-verdict-seconds wakes up as soon as the
            // PENDING row is gone and must find the verdict then.
            if (!cacheDao.resolvePendingAsBlocked(token, serviceName, packageName, ecosystem, version, reason)) {
                return false;
            }
            metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_ASYNC, Metrics.BLOCKED);
            return true;
        }
        if (Metrics.ALLOWED.equalsIgnoreCase(verdict)) {
            int cacheTtlMinutes = props != null ? props.cacheTtlMinutes() : 60;
            Instant cacheExpiry = Instant.now().plus(cacheTtlMinutes, ChronoUnit.MINUTES);
            if (!cacheDao.updateToAllowedByToken(token, reason, cacheExpiry)) {
                return false;
            }
            metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_ASYNC, Metrics.ALLOWED);
            return true;
        }
        return false;
    }

    private static boolean constantTimeEquals(String expected, @Nullable String actual) {
        if (actual == null) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8));
    }

    public enum CallbackResult {
        PROCESSED,
        NOT_FOUND,
        UNAUTHORIZED
    }

    // --- Private helpers ---

    private Optional<DecisionResult> checkPermanentBlock(
            List<Map.Entry<String, ExternalValidationServiceProperties>> enabledServices,
            String packageName, String version, String ecosystem) {
        List<ExternalValidationVerdictEntry> verdicts =
                verdictsDao.findAllByPackage(packageName, ecosystem, version);
        if (verdicts.isEmpty()) {
            return Optional.empty();
        }
        Map<String, ExternalValidationServiceProperties> enabledByName = enabledServices.stream()
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
        for (ExternalValidationVerdictEntry verdict : verdicts) {
            ExternalValidationServiceProperties props = enabledByName.get(verdict.serviceName());
            if (props != null && props.blocking()) {
                String reason = verdict.reason() != null
                        ? verdict.reason() : "Package blocked by external validation service.";
                return Optional.of(DecisionResult.block(DecisionSource.EXTERNAL_VALIDATION, reason));
            }
        }
        return Optional.empty();
    }

    private List<ServiceResult> runSyncServicesInParallel(
            List<Map.Entry<String, ExternalValidationServiceProperties>> services,
            String packageName, String version, String ecosystem, String fullUrl) {
        List<CompletableFuture<ServiceResult>> futures = services.stream()
                .map(e -> CompletableFuture.supplyAsync(
                        () -> checkSyncService(e.getKey(), e.getValue(), packageName, version, ecosystem, fullUrl),
                        asyncExecutor))
                .toList();
        return futures.stream()
                .map(CompletableFuture::join)
                .toList();
    }

    private ServiceResult checkSyncService(
            String serviceName, ExternalValidationServiceProperties props,
            String packageName, String version, String ecosystem, String fullUrl) {
        // Permanent block check first
        if (verdictsDao.findByServiceAndPackage(serviceName, packageName, ecosystem, version).isPresent()) {
            return permanentVerdictResult(serviceName, props);
        }

        // Cache check
        Optional<ExternalValidationCacheEntry> cached =
                cacheDao.findByServiceAndPackage(serviceName, packageName, ecosystem, version);
        if (cached.isPresent()) {
            ExternalValidationCacheEntry entry = cached.get();
            if (Metrics.ALLOWED.equals(entry.status()) && entry.expiresAt().isAfter(Instant.now())) {
                return ServiceResult.allowedUntil(serviceName, entry.expiresAt());
            }
            if ("PENDING".equals(entry.status()) && entry.expiresAt().isAfter(Instant.now())) {
                // Another concurrent check in progress — apply fail-open/closed without re-scanning
                return ServiceResult.noVerdict(serviceName, props, ServiceOutcome.PENDING);
            }
            // TIMEOUT or expired → fall through to re-scan
        }

        // Make sync call
        Instant pendingExpiry = Instant.now().plus(Math.max(props.timeoutSeconds() * 2L, 30), ChronoUnit.SECONDS);
        cacheDao.upsertPendingSync(serviceName, packageName, ecosystem, version, pendingExpiry);

        ExternalValidationClient.SyncCallResult call = client.callSync(
                props.url(), props.apiKey(), props.timeoutSeconds(), packageName, version, ecosystem, fullUrl);

        return resolveSyncResult(serviceName, props, packageName, version, ecosystem, call.result(),
                ExternalValidationEventDao.Details.of(call.diagnostics()));
    }

    private ServiceResult resolveSyncResult(
            String serviceName, ExternalValidationServiceProperties props,
            String packageName, String version, String ecosystem,
            ExternalValidationClient.@Nullable ExternalValidationResult result, ExternalValidationEventDao.Details details) {
        if (result == null) {
            // Error or timeout
            metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_SYNC, Metrics.RESULT_ERROR);
            cacheDao.updateToTimeout(serviceName, packageName, ecosystem, version);
            history.record(serviceName, packageName, ecosystem, version, MODE_SYNC,
                    ExternalValidationEventDao.SYNC_RESULT, "ERROR", callFailure(details), details);
            LOG.debug("External validation sync call to {} failed for {}/{} ({})",
                    serviceName, ecosystem, packageName, version);
            return ServiceResult.noVerdict(serviceName, props, ServiceOutcome.UNAVAILABLE);
        }

        if (Metrics.BLOCKED.equalsIgnoreCase(result.verdict())) {
            metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_SYNC, Metrics.BLOCKED);
            cacheDao.updateToTimeout(serviceName, packageName, ecosystem, version);
            // Recorded either way — blocking=false only changes whether it's enforced
            verdictsDao.save(serviceName, packageName, ecosystem, version, result.reason());
            history.record(serviceName, packageName, ecosystem, version, MODE_SYNC,
                    ExternalValidationEventDao.SYNC_RESULT, Metrics.BLOCKED, result.reason(), details);
            return permanentVerdictResult(serviceName, props);
        }

        if (!Metrics.ALLOWED.equalsIgnoreCase(result.verdict())) {
            // Malformed/unexpected verdict (missing field, typo, unknown value) — treat
            // like a transport error rather than silently allowing, so fail-open/fail-closed
            // is honored instead of being bypassed by a non-conformant response body.
            metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_SYNC, Metrics.RESULT_UNKNOWN_VERDICT);
            cacheDao.updateToTimeout(serviceName, packageName, ecosystem, version);
            history.record(serviceName, packageName, ecosystem, version, MODE_SYNC,
                    ExternalValidationEventDao.SYNC_RESULT, "UNKNOWN", "Unexpected verdict '" + result.verdict() + "'", details);
            LOG.warn("External validation service {} returned unexpected verdict '{}' for {}/{} ({}) "
                            + "— applying failOpen={} policy",
                    serviceName, result.verdict(), ecosystem, packageName, version, props.failOpen());
            return ServiceResult.noVerdict(serviceName, props, ServiceOutcome.UNAVAILABLE);
        }

        // ALLOWED
        metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_SYNC, Metrics.ALLOWED);
        Instant cacheExpiry = Instant.now().plus(props.cacheTtlMinutes(), ChronoUnit.MINUTES);
        cacheDao.updateToAllowed(serviceName, packageName, ecosystem, version, result.reason(), cacheExpiry);
        history.record(serviceName, packageName, ecosystem, version, MODE_SYNC,
                ExternalValidationEventDao.SYNC_RESULT, Metrics.ALLOWED, result.reason(), details);
        return ServiceResult.allowedUntil(serviceName, cacheExpiry);
    }

    // Triggers every async service in parallel and waits for the acknowledgments. Each service keeps
    // its pre-trigger cache state, unless its acknowledgment carried an immediate verdict.
    //
    // Then a service still PENDING (blocking, fail-closed, no verdict yet) with await-verdict-seconds
    // holds the request until its callback resolves the PENDING entry, and its verdict is read again.
    // Every deadline counts from the same start, so waiting for several services lasts the longest
    // of their delays, not their sum.
    private List<ServiceResult> triggerAsyncServicesAndWait(
            List<Map.Entry<String, ExternalValidationServiceProperties>> services,
            List<ServiceResult> cacheStates,
            String packageName, String version, String ecosystem, String fullUrl) {
        List<CompletableFuture<Optional<ServiceResult>>> futures = services.stream()
                .map(e -> CompletableFuture.supplyAsync(
                        () -> triggerAsyncService(e.getKey(), e.getValue(), packageName, version, ecosystem, fullUrl),
                        asyncExecutor))
                .toList();
        List<ServiceResult> outcomes = new ArrayList<>(cacheStates.size());
        for (int i = 0; i < futures.size(); i++) {
            outcomes.add(futures.get(i).join().orElse(cacheStates.get(i)));
        }

        Instant start = Instant.now();
        for (int i = 0; i < services.size(); i++) {
            String serviceName = services.get(i).getKey();
            ExternalValidationServiceProperties props = services.get(i).getValue();
            if (outcomes.get(i).outcome() == ServiceOutcome.PENDING && props.awaitVerdictSeconds() > 0
                    && verdictWaiter.awaitVerdict(serviceName, packageName, ecosystem, version,
                            start.plusSeconds(props.awaitVerdictSeconds()))) {
                outcomes.set(i, checkAsyncCacheState(serviceName, props, packageName, version, ecosystem));
            }
        }
        return outcomes;
    }

    // Returns the service's outcome when its acknowledgment carried a verdict, empty otherwise
    // (not re-triggered, plain acknowledgment, failed trigger) : the verdict is then to come by callback.
    private Optional<ServiceResult> triggerAsyncService(
            String serviceName, ExternalValidationServiceProperties props,
            String packageName, String version, String ecosystem, String fullUrl) {
        // Already in process (valid PENDING or ALLOWED) — no need to re-trigger
        if (verdictsDao.findByServiceAndPackage(serviceName, packageName, ecosystem, version).isPresent()) {
            return Optional.empty();
        }
        Optional<ExternalValidationCacheEntry> cached =
                cacheDao.findByServiceAndPackage(serviceName, packageName, ecosystem, version);
        if (cached.isPresent()) {
            ExternalValidationCacheEntry entry = cached.get();
            boolean validPending = "PENDING".equals(entry.status()) && entry.expiresAt().isAfter(Instant.now());
            boolean validAllowed = Metrics.ALLOWED.equals(entry.status()) && entry.expiresAt().isAfter(Instant.now());
            if (validPending || validAllowed) {
                return Optional.empty();
            }
        }

        UUID token = UUID.randomUUID();
        Instant pendingExpiry = Instant.now().plus(props.pendingTtlMinutes(), ChronoUnit.MINUTES);
        cacheDao.upsertPendingAsync(token, serviceName, packageName, ecosystem, version, pendingExpiry);

        String callbackUrl = buildCallbackUrl(token);
        ExternalValidationClient.AsyncTriggerResult trigger = client.callAsync(
                props.url(), props.apiKey(), packageName, version, ecosystem, callbackUrl, fullUrl);
        metrics.recordExternalValidationCallMetric(serviceName, Metrics.TYPE_ASYNC,
                trigger.sent() ? Metrics.RESULT_TRIGGERED : Metrics.RESULT_TRIGGER_ERROR);
        if (!trigger.sent()) {
            cacheDao.updateToTimeout(serviceName, packageName, ecosystem, version);
            ExternalValidationEventDao.Details details = ExternalValidationEventDao.Details.of(trigger.diagnostics());
            history.record(serviceName, packageName, ecosystem, version, MODE_ASYNC,
                    ExternalValidationEventDao.TRIGGER_ERROR, null, callFailure(details), details);
            return Optional.empty();
        }
        history.record(serviceName, packageName, ecosystem, version, MODE_ASYNC,
                ExternalValidationEventDao.TRIGGERED, null, null, ExternalValidationEventDao.Details.of(trigger.diagnostics()));
        ExternalValidationClient.ExternalValidationResult immediate = trigger.immediateVerdict();
        if (immediate == null || immediate.verdict() == null) {
            return Optional.empty();
        }
        LOG.info("External validation service {} answered {}/{}@{} in its acknowledgment: verdict={}, reason={}",
                serviceName, ecosystem, packageName, version, immediate.verdict(), immediate.reason());
        boolean resolvedByAck = resolvePending(token, serviceName, props, packageName, ecosystem, version,
                immediate.verdict(), immediate.reason());
        if (resolvedByAck) {
            history.record(serviceName, packageName, ecosystem, version, MODE_ASYNC,
                    ExternalValidationEventDao.ACK_VERDICT, immediate.verdict().toUpperCase(java.util.Locale.ROOT),
                    immediate.reason(), ExternalValidationEventDao.Details.of(trigger.diagnostics()));
        }
        if (!resolvedByAck) {
            // The callback for this token won the race and already resolved it : read what it wrote.
            return Optional.of(checkAsyncCacheState(serviceName, props, packageName, version, ecosystem));
        }
        if (Metrics.BLOCKED.equalsIgnoreCase(immediate.verdict())) {
            return Optional.of(permanentVerdictResult(serviceName, props));
        }
        return Optional.of(ServiceResult.allowedUntil(serviceName,
                Instant.now().plus(props.cacheTtlMinutes(), ChronoUnit.MINUTES)));
    }

    // Check cache/verdicts state for an async service without triggering a new call.
    // Used when async services run AFTER sync (fire-and-forget already done).
    private ServiceResult checkAsyncCacheState(
            String serviceName, ExternalValidationServiceProperties props,
            String packageName, String version, String ecosystem) {
        if (verdictsDao.findByServiceAndPackage(serviceName, packageName, ecosystem, version).isPresent()) {
            return permanentVerdictResult(serviceName, props);
        }
        Optional<ExternalValidationCacheEntry> cached =
                cacheDao.findByServiceAndPackage(serviceName, packageName, ecosystem, version);
        if (cached.isPresent()) {
            ExternalValidationCacheEntry entry = cached.get();
            if (Metrics.ALLOWED.equals(entry.status()) && entry.expiresAt().isAfter(Instant.now())) {
                return ServiceResult.allowedUntil(serviceName, entry.expiresAt());
            }
            boolean pending = "PENDING".equals(entry.status());
            if (pending && entry.expiresAt().isAfter(Instant.now())) {
                return ServiceResult.noVerdict(serviceName, props, ServiceOutcome.PENDING);
            }
            if (pending || TIMEOUT.equals(entry.status())) {
                // The previous scan failed : trigger not acknowledged (TIMEOUT), or no callback within
                // pending-ttl-minutes (PENDING expired, turned TIMEOUT by the cleanup sweep). This
                // request re-triggers it ; the next one sees the new PENDING.
                return ServiceResult.noVerdict(serviceName, props, ServiceOutcome.UNAVAILABLE);
            }
        }
        // No entry or expired ALLOW — a new async scan is being triggered; apply fail-open/fail-closed
        return ServiceResult.noVerdict(serviceName, props, ServiceOutcome.PENDING);
    }

    // A recorded BLOCKED verdict is permanent : enforced by a blocking service, informational
    // (ALLOW) otherwise -- that ALLOW never changes, so it is cacheable for cacheTtlMinutes.
    private static ServiceResult permanentVerdictResult(
            String serviceName, ExternalValidationServiceProperties props) {
        if (props.blocking()) {
            return new ServiceResult(serviceName, ServiceOutcome.BLOCK, null);
        }
        return ServiceResult.allowedUntil(
                serviceName, Instant.now().plus(props.cacheTtlMinutes(), ChronoUnit.MINUTES));
    }

    // Names of the enabled services with head-check whose upstream answered 404 for fullUrl.
    // UNKNOWN (error, timeout, 429) is not skipped : the service is called as if no check ran.
    private Set<String> headCheckSkipped(
            List<Map.Entry<String, ExternalValidationServiceProperties>> enabled, String fullUrl) {
        if (fullUrl.isBlank()) {
            return Set.of();
        }
        Set<String> skipped = new HashSet<>();
        for (Map.Entry<String, ExternalValidationServiceProperties> entry : enabled) {
            ExternalValidationServiceProperties props = entry.getValue();
            if (!props.headCheck()) {
                continue;
            }
            UpstreamExistenceChecker.Status status = headChecker.check(
                    fullUrl, props.headCheckTimeoutSeconds(), props.headCheckCacheTtlMinutes());
            if (status == UpstreamExistenceChecker.Status.NOT_FOUND) {
                LOG.debug("External validation service {} skipped for {} : upstream answered 404",
                        entry.getKey(), fullUrl);
                skipped.add(entry.getKey());
            }
        }
        return skipped;
    }

    private String buildCallbackUrl(UUID token) {
        String base = properties.externalValidation().callbackBaseUrl();
        if (base == null || base.isBlank()) {
            base = "";
        }
        return base + "/external-validation/callback/" + token;
    }

    private String buildBlockReason(
            List<Map.Entry<String, ExternalValidationServiceProperties>> services,
            String packageName, String version, String ecosystem) {
        // Only a service configured as blocking=true can be the actual cause of the BLOCK —
        // a non-blocking (informational) service's stored verdict must not be misattributed
        // as the reason, even if it happens to have one recorded for this package.
        for (Map.Entry<String, ExternalValidationServiceProperties> entry : services) {
            if (!entry.getValue().blocking()) {
                continue;
            }
            Optional<ExternalValidationVerdictEntry> verdict = verdictsDao.findByServiceAndPackage(
                    entry.getKey(), packageName, ecosystem, version);
            if (verdict.isPresent() && verdict.get().reason() != null) {
                return verdict.get().reason();
            }
        }
        return "Package blocked by external validation service.";
    }

    private enum ServiceOutcome {
        // Real BLOCKED verdict of a blocking service : permanent.
        BLOCK,
        ALLOW,
        // No verdict, but the service lets the package through (fail-open, or not blocking).
        UNVETTED_OPEN,
        // No verdict yet from a blocking fail-closed service : its scan is running (async callback
        // awaited, or a concurrent sync call for the same package in progress).
        PENDING,
        // No verdict from a blocking fail-closed service : timeout, error, unexpected verdict,
        // failed async trigger.
        UNAVAILABLE
    }

    // allowedUntil : for an ALLOW, the instant this service's verdict stops being valid.
    private record ServiceResult(String serviceName, ServiceOutcome outcome, @Nullable Instant allowedUntil) {

        static ServiceResult allowedUntil(String serviceName, Instant expiresAt) {
            return new ServiceResult(serviceName, ServiceOutcome.ALLOW, expiresAt);
        }

        // closedOutcome (PENDING or UNAVAILABLE) only applies to a blocking fail-closed service :
        // a non-blocking service can never block, whatever its fail-open setting.
        static ServiceResult noVerdict(
                String serviceName, ExternalValidationServiceProperties props, ServiceOutcome closedOutcome) {
            boolean closed = props.blocking() && !props.failOpen();
            return new ServiceResult(serviceName, closed ? closedOutcome : ServiceOutcome.UNVETTED_OPEN, null);
        }
    }
}
