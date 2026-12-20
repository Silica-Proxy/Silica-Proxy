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


package com.silicaproxy.properties;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@ConfigurationProperties(prefix = "silicaproxy")
@Validated
@NullMarked
public record SilicaProxyProperties(
    @NotNull QuarantineProperties quarantine,
    @NotNull DeprecationProperties deprecation,
    @NotNull SeverityThresholdProperties severityThreshold,
    @NotNull Map<String, ApiFallbackProperties> apiFallback,
    @NotNull GitOpsProperties gitops,
    @NotNull CorporateProxyProperties corporateProxy,
    @NotNull RegistriesProperties registries,
    @NotNull ProxyProperties proxy,
    @NotNull SecurityProperties security,
    @NotNull HttpClientProperties httpClient,
    @NotNull SslMitmProperties sslMitm,
    @NotNull ApiCacheProperties apiCache,
    @NotNull @Valid OsvIncrementalProperties osvIncremental,
    @NotNull ApiCallLogProperties apiCallLog,
    @NotNull @DefaultValue HealthProperties health,
    @NotNull @Valid ExternalValidationProperties externalValidation
) {
    public SilicaProxyProperties {
        apiFallback = Collections.unmodifiableMap(new HashMap<>(apiFallback));
    }

    public record ProxyProperties(
        int port,
        // Idle timeout while LoomProxyServer reads the request line/headers, before any relay
        // starts. Short: a genuine client sends these essentially immediately.
        @DefaultValue("30") int headerReadTimeoutSeconds,
        // Idle timeout during the binary relay (LoomProxyServer.copyStream). Socket.setSoTimeout
        // only fires when read() gets zero bytes for this long -- it does not cap total transfer
        // time, so a large file downloaded slowly but continuously never trips it.
        @DefaultValue("60") int relayIdleTimeoutSeconds,
        // Comma-separated list of hosts that should stay in HTTP (not converted to HTTPS)
        @DefaultValue("") String httpOnlyHosts,
        // Comma-separated IPs or CIDR ranges of the reverse proxies / load balancers allowed to
        // report the client address in X-Forwarded-For (see ClientIdentityResolver). Empty:
        // X-Forwarded-For is never trusted and the audit log records the socket peer address.
        @DefaultValue("") String trustedProxies
    ) {
        @ConstructorBinding
        public ProxyProperties {
        }

        public ProxyProperties(int port, int headerReadTimeoutSeconds, int relayIdleTimeoutSeconds) {
            this(port, headerReadTimeoutSeconds, relayIdleTimeoutSeconds, "", "");
        }
    }

    // Timeouts for outgoing HTTP clients (registries, security APIs, external validation).
    // Without timeout, a silent remote server (not in error, just frozen) would block
    // indefinitely the virtual thread caller, preventing fail-open/fail-closed from triggering.
    public record HttpClientProperties(
        int connectTimeoutSeconds,
        int registriesReadTimeoutSeconds,
        int securityApisReadTimeoutSeconds,
        int externalValidationReadTimeoutSeconds
    ) {}

    public record SecurityProperties(
        @NotNull SsrfProtectionProperties ssrfProtection,
        @NotNull ApiAuthProperties apiAuth
    ) {}

    public record SsrfProtectionProperties(
        boolean enabled
    ) {}

    // Shared API keys protecting internal admin/API endpoints (see @RequiresApiKey). Two keys,
    // one per ApiKeyScope, so a leaked READ key cannot be used to trigger ACTION side effects.
    public record ApiAuthProperties(
        boolean enabled,
        @Nullable String keyRead,
        @Nullable String keyAction,
        // Bearer key for AUDIT-scoped endpoints (audit log, validation history, effective config).
        // Unset : those endpoints stay closed.
        @Nullable String keyAudit
    ) {
        @ConstructorBinding
        public ApiAuthProperties {
            // canonical constructor, the one bound by Spring
        }

        public ApiAuthProperties(boolean enabled, @Nullable String keyRead, @Nullable String keyAction) {
            this(enabled, keyRead, keyAction, null);
        }
    }

    public record RegistriesProperties(
        @NotBlank String npmUrl,
        @NotBlank String pypiUrl,
        @NotBlank String mavenUrl
    ) {}

    public record QuarantineProperties(
        boolean enabled,
        int defaultMinAgeDays,
        boolean failOpen,
        @NotNull Map<String, EcosystemQuarantineProperties> ecosystems,
        // What to do when every source answered that the package/version does not exist (as
        // opposed to a registry that could not answer). FOLLOW_FAIL_OPEN keeps treating it like
        // an outage, so failOpen decides.
        @DefaultValue("FOLLOW_FAIL_OPEN") UnknownVersionAction unknownVersionAction,
        // When failOpen lets a package through without a publish date, still run the live
        // vulnerability APIs (OSV/deps.dev) : a BLOCK from them wins, an ALLOW is never cached.
        // The external validation services run regardless of this flag.
        @DefaultValue("true") boolean checkVulnerabilitiesOnRegistryError
    ) {
        @ConstructorBinding
        public QuarantineProperties {
            ecosystems = Collections.unmodifiableMap(new HashMap<>(ecosystems));
        }

        public QuarantineProperties(boolean enabled, int defaultMinAgeDays, boolean failOpen,
                Map<String, EcosystemQuarantineProperties> ecosystems) {
            this(enabled, defaultMinAgeDays, failOpen, ecosystems, UnknownVersionAction.FOLLOW_FAIL_OPEN, true);
        }
    }

    public enum UnknownVersionAction { FOLLOW_FAIL_OPEN, BLOCK }

    public record EcosystemQuarantineProperties(
        boolean enabled,
        int minAgeDays
    ) {}

    public record DeprecationProperties(
        boolean enabled,
        @NotNull Map<String, Boolean> ecosystems
    ) {
        public DeprecationProperties {
            ecosystems = Collections.unmodifiableMap(new HashMap<>(ecosystems));
        }
    }

    public record SeverityThresholdProperties(
        boolean enabled,
        @NotBlank String defaultMaxAllowedSeverity,
        double defaultMaxAllowedCvss,
        @NotNull Map<String, EcosystemSeverityProperties> ecosystems,
        // What to do with an advisory that carries no score at all (no CVSS vector, no
        // qualitative severity), neither itself nor through any of its aliases.
        @DefaultValue("BLOCK") UnknownSeverityAction unknownSeverityAction
    ) {
        @ConstructorBinding
        public SeverityThresholdProperties {
            ecosystems = Collections.unmodifiableMap(new HashMap<>(ecosystems));
        }

        public SeverityThresholdProperties(boolean enabled, String defaultMaxAllowedSeverity,
                double defaultMaxAllowedCvss, Map<String, EcosystemSeverityProperties> ecosystems) {
            this(enabled, defaultMaxAllowedSeverity, defaultMaxAllowedCvss, ecosystems, UnknownSeverityAction.BLOCK);
        }
    }

    public enum UnknownSeverityAction { BLOCK, ALLOW }

    public record EcosystemSeverityProperties(
        @NotBlank String maxAllowedSeverity,
        double maxAllowedCvss
    ) {}

    // failOpen governs what happens when this source's call fails (HTTP non-2xx or transport
    // error) AND no later source in the fallback chain could conclude either: true lets the
    // package through, false blocks it. An error verdict is never written to api_cache either
    // way. Default true mirrors quarantine.fail-open.
    public record ApiFallbackProperties(
        boolean enabled,
        @Nullable String apiKey,
        @NotBlank String url,
        @DefaultValue("true") boolean failOpen
    ) {}

    public record GitOpsProperties(
        boolean enabled,
        @NotBlank String repositoryUrl,
        @NotBlank String directoryPath,
        @Nullable String cloneToken,
        int syncIntervalMinutes
    ) {}

    public record CorporateProxyProperties(
        boolean enabled,
        @NotBlank String host,
        int port,
        @NotBlank String nonProxyHosts,
        @NotNull CorporateProxyScopeProperties scope
    ) {}

    // Enable or disable relay through corporate proxy independently by outgoing traffic category,
    // once `corporate-proxy.enabled` is true. The internal Git repository (GitOps) is
    // distinguished from external Git repositories (GHSA/OpenSSF/GitLab) because it is typically
    // intra-network traffic that dont necessarily need to go through the outgoing proxy to Internet.
    public record CorporateProxyScopeProperties(
        boolean registries,
        boolean securityApis,
        boolean externalGitRepositories,
        boolean internalGitRepository,
        boolean externalValidation
    ) {}

    // Persistence of MITM CA between restarts. If caKeystorePath is not empty, the CA is 
    // loaded from existing PKCS12 keystore (or created and saved at first startup). 
    // Without this configuration, a new CA is generated at each startup. 
    // caCertExportPath : path where to export the public PEM certificate (ex. shared Docker volume). 
    // If empty, the cert is written in the same folder as the keystore, or in the current directory.
    public record SslMitmProperties(
        @Nullable String caKeystorePath,
        @Nullable String caKeystorePassword,
        @Nullable String caCertExportPath,
        // Hard cap on HostSslContextCache size, on top of its inactivity TTL : without it, a
        // client sending CONNECT to many distinct hostnames within the TTL window can force
        // unbounded RSA-2048 generations/cache entries (CPU/memory DoS).
        @DefaultValue("2000") int contextCacheMaxEntries
    ) {}

    public record OsvIncrementalProperties(
        boolean enabled,
        @NotBlank String gcsBaseUrl,
        int initialLookbackHours,
        // Each run reads back this far before the start of the last successful one : OSV may list
        // an advisory in modified_id.csv after a run read it, with a modified time before that run.
        @DefaultValue("15") @PositiveOrZero int overlapMinutes,
        // A failed advisory is retried at each hourly run, then given up on (the nightly zip covers it).
        @DefaultValue("24") @Positive int maxRetryAttempts
    ) {}

    // Audit of calls to external security APIs in api_call_log.
    // Disabled by default : can generate one line per unknown proxy request, high volume.
    public record ApiCallLogProperties(
        boolean enabled,
        int flushIntervalSeconds,
        int bufferCapacity
    ) {}

    // Health of the synchronizations (MonitoringService, "sync" health group). The sync health is
    // DOWN only when no OSV source (nightly zip or hourly incremental) has succeeded for this long ;
    // a single failed or late job is DEGRADED. Never part of the liveness/readiness probes.
    public record HealthProperties(
        @DefaultValue("48") @Positive int osvMaxStalenessHours
    ) {}

    // Cache of results from external APIs (OSV Live, deps.dev).
    // Allows to configure differently TTL for ALLOW and BLOCK verdicts,
    // and optionally not cache ALLOW at all.
    public record ApiCacheProperties(
        boolean cacheAllowVerdict,
        int blockVerdictTtlMinutes,
        int allowVerdictTtlMinutes
    ) {}

    public record ExternalValidationProperties(
        @Nullable String callbackBaseUrl,
        boolean triggerAsyncOnSyncBlock,
        @Nullable Map<String, ExternalValidationServiceProperties> services,
        // Retry-After (seconds) of the 429 answered while a fail-closed service has no verdict yet
        // (EXTERNAL_VALIDATION_PENDING / EXTERNAL_VALIDATION_UNAVAILABLE).
        @DefaultValue("30") @Positive int retryAfterSeconds,
        // How often the requests held by services.<name>.await-verdict-seconds are checked against
        // the database : one query per instance per interval, whatever the number of held requests.
        @DefaultValue("500") @Positive int awaitPollIntervalMillis
    ) {
        // Mirror the @DefaultValue of retryAfterSeconds / awaitPollIntervalMillis, for the code paths
        // built without binding.
        public static final int DEFAULT_RETRY_AFTER_SECONDS = 30;
        public static final int DEFAULT_AWAIT_POLL_INTERVAL_MILLIS = 500;

        @ConstructorBinding
        public ExternalValidationProperties {
            if (services == null) {
                services = Map.of();
            } else {
                services = Collections.unmodifiableMap(new HashMap<>(services));
            }
        }

        public ExternalValidationProperties(@Nullable String callbackBaseUrl, boolean triggerAsyncOnSyncBlock,
                @Nullable Map<String, ExternalValidationServiceProperties> services) {
            this(callbackBaseUrl, triggerAsyncOnSyncBlock, services, DEFAULT_RETRY_AFTER_SECONDS,
                    DEFAULT_AWAIT_POLL_INTERVAL_MILLIS);
        }

        // Explicit, never-null accessor: the compact constructor above always
        // normalizes `services` to a non-null, already-unmodifiable map. Re-declaring it
        // here (instead of relying on the implicit record accessor) drops the @Nullable
        // inherited from the constructor parameter and re-wraps defensively, so callers
        // don't need a null-check and can't mutate the backing map.
        public Map<String, ExternalValidationServiceProperties> services() {
            return Collections.unmodifiableMap(services);
        }
    }

    public record ExternalValidationServiceProperties(
        boolean enabled,
        @NotBlank String url,
        @Nullable String apiKey,
        @NotNull ExternalValidationMode mode,
        @DefaultValue("1") @Positive int timeoutSeconds,
        @DefaultValue("true") boolean failOpen,
        @DefaultValue("true") boolean blocking,
        @DefaultValue("60") int cacheTtlMinutes,
        @DefaultValue("30") int pendingTtlMinutes,
        // HEAD on the requested URL before calling this service. 404 : the service is skipped for
        // the request (no call, no verdict). Outcome cached in upstream_head_cache.
        @DefaultValue("false") boolean headCheck,
        @DefaultValue("5") @Positive int headCheckTimeoutSeconds,
        @DefaultValue("10") @Positive int headCheckCacheTtlMinutes,
        // Async, blocking, fail-closed only : how long the client's request is held waiting for the
        // callback before the temporary 429 is answered. 0 = no wait (429 at once). Must stay below
        // the repository manager's read timeout (Nexus, Artifactory).
        @DefaultValue("0") @PositiveOrZero int awaitVerdictSeconds,
        // Ecosystems this service validates. Skills are opt-in : a package scanner cannot vet them.
        @DefaultValue({"npm", "pypi", "maven"}) List<String> ecosystems
    ) {
        private static final Set<String> SUPPORTED_ECOSYSTEMS = Set.of("npm", "pypi", "maven", "skill");

        // A misspelled ecosystem would silently disable the service for it : refused at startup.
        public ExternalValidationServiceProperties {
            ecosystems = ecosystems.stream().map(e -> e.strip().toLowerCase(Locale.ROOT)).distinct().toList();
            if (ecosystems.isEmpty() || !SUPPORTED_ECOSYSTEMS.containsAll(ecosystems)) {
                throw new IllegalArgumentException("ecosystems must list at least one of npm, pypi, maven, skill : " + ecosystems);
            }
        }

        public boolean validates(String ecosystem) {
            return ecosystems.contains(ecosystem.toLowerCase(Locale.ROOT));
        }
    }

    // Bound case-insensitively ("sync" or "SYNC") ; any other value fails at startup.
    public enum ExternalValidationMode {
        SYNC,
        ASYNC
    }
}
