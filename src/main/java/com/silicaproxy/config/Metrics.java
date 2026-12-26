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


package com.silicaproxy.config;

import org.jspecify.annotations.NullMarked;

/**
 * Single source of truth for every custom Micrometer metric name, tag key, and tag value used
 * across the proxy (ProxyController, SecurityService, ExternalValidationService,
 * OsvIncrementalSyncService, GitOpsSyncService, and their tests), so a metric's spelling is
 * never duplicated at each call/assertion site.
 */
@NullMarked
public final class Metrics {

    private Metrics() {
    }

    // ---- Shared tag keys, reused across most of the metrics below ----
    public static final String TAG_VERDICT = "verdict";
    public static final String TAG_SOURCE = "source";
    public static final String TAG_ECOSYSTEM = "ecosystem";
    public static final String TAG_RESULT = "result";
    public static final String TAG_SERVICE = "service";
    public static final String TAG_TYPE = "type";
    public static final String TAG_REASON = "reason";
    public static final String TAG_OUTCOME = "outcome";
    public static final String TAG_SYNC_TYPE = "sync_type";

    // ---- ProxyController ----
    public static final String DECISIONS_METRIC = "silicaproxy.controller.decisions";
    public static final String OBSERVING_METRIC = "silicaproxy.enforcement.observing";
    public static final String BYPASS_METRIC = "silicaproxy.controller.security.bypass";

    // ---- ResponseIdentificationService / ProxyController (identification from the response) ----
    public static final String RESPONSE_IDENTIFICATION_METRIC = "silicaproxy.identification.response";
    public static final String CHECKSUM_MISMATCH_METRIC = "silicaproxy.identification.checksum.mismatch";

    // ---- SecurityService ----
    public static final String EXTERNAL_API_CALLS_METRIC = "silicaproxy.external.api.calls";
    public static final String LOCAL_EVALUATION_METRIC = "silicaproxy.decision.local_evaluation";
    public static final String OUTCOME_HIT = "HIT";
    public static final String OUTCOME_MISS = "MISS";
    // Where the quarantine publish date came from, and how often it could not be found at all.
    public static final String PUBLISH_DATE_LOOKUPS_METRIC = "silicaproxy.quarantine.publish_date.lookups";
    public static final String PUBLISH_DATE_UNRESOLVED_METRIC = "silicaproxy.quarantine.publish_date.unresolved";
    public static final String DATE_SOURCE_PUBLIC_REGISTRY = "PUBLIC_REGISTRY";
    public static final String DATE_SOURCE_ORIGIN_REGISTRY = "ORIGIN_REGISTRY";
    public static final String DATE_SOURCE_LOCAL_CACHE = "LOCAL_CACHE";
    public static final String DATE_SOURCE_LOCAL_CACHE_NO_LOOKUP = "LOCAL_CACHE_NO_LOOKUP";
    public static final String DATE_SOURCE_UNRESOLVED = "UNRESOLVED";

    // ---- ExternalValidationService ----
    public static final String BLOCKED = "BLOCKED";
    public static final String ALLOWED = "ALLOWED";
    public static final String TYPE_SYNC = "sync";
    public static final String TYPE_ASYNC = "async";
    public static final String RESULT_ERROR = "ERROR";
    public static final String RESULT_UNKNOWN_VERDICT = "UNKNOWN_VERDICT";
    public static final String RESULT_TRIGGERED = "TRIGGERED";
    public static final String RESULT_TRIGGER_ERROR = "TRIGGER_ERROR";
    public static final String VALIDATION_CALLS_METRIC = "silicaproxy.external.validation.calls";
    public static final String BLOCK_REASON_METRIC = "silicaproxy.external.validation.block_reason";
    public static final String REASON_VERDICT = "VERDICT";
    public static final String REASON_PENDING = "PENDING";
    public static final String REASON_UNAVAILABLE = "UNAVAILABLE";
    public static final String CALLBACK_METRIC = "silicaproxy.external.validation.callback";
    public static final String SERVICE_UNKNOWN = "unknown";
    // Requests held by services.<name>.await-verdict-seconds : how each wait ended, how long it
    // lasted, and how many are held right now.
    public static final String AWAIT_METRIC = "silicaproxy.external.validation.await";
    public static final String AWAIT_DURATION_METRIC = "silicaproxy.external.validation.await.duration";
    public static final String AWAIT_IN_PROGRESS_METRIC = "silicaproxy.external.validation.await.in_progress";
    // The verdict arrived during the wait / the wait ran out (the client gets its 429).
    public static final String OUTCOME_RESOLVED = "RESOLVED";
    public static final String OUTCOME_EXPIRED = "EXPIRED";

    // ---- OsvIncrementalSyncService ----
    public static final String OSV_SYNC_ADVISORIES_METRIC = "silicaproxy.vulnerability.sync.advisories";
    public static final String OSV_SYNC_RECORDS_METRIC = "silicaproxy.vulnerability.sync.records";
    public static final String OSV_SYNC_FRESHNESS_METRIC = "silicaproxy.vulnerability.sync.seconds_since_last_success";
    public static final String SYNC_TYPE_INCREMENTAL = "incremental";
    public static final String SYNC_TYPE_FULL = "full";
    public static final String OUTCOME_PROCESSED = "PROCESSED";
    public static final String OUTCOME_FAILED = "FAILED";
    public static final String OUTCOME_INSERTED = "INSERTED";
    public static final String OUTCOME_UPDATED = "UPDATED";
    public static final String OUTCOME_ABANDONED = "ABANDONED";

    // ---- GitOpsSyncService ----
    public static final String GITOPS_POLICIES_METRIC = "silicaproxy.gitops.sync.policies";
    public static final String GITOPS_RUNS_METRIC = "silicaproxy.gitops.sync.runs";
    public static final String GITOPS_FRESHNESS_METRIC = "silicaproxy.gitops.sync.seconds_since_last_success";
    public static final String OUTCOME_SUCCESS = "SUCCESS";
    public static final String OUTCOME_FAILURE = "FAILURE";

    // ---- AuditLogService (outcome reuses OUTCOME_SUCCESS/OUTCOME_FAILURE above, plus DROPPED
    // when the audit executor queue is full and the write is never attempted) ----
    public static final String VALIDATION_HISTORY_WRITES_METRIC = "silicaproxy.external.validation.history.writes";
    public static final String AUDIT_LOG_WRITES_METRIC = "silicaproxy.service.auditlog.writes";
    public static final String OUTCOME_DROPPED = "DROPPED";

    // ---- UpstreamThrottle (429 answers from registries / security APIs, and the suspensions they
    // trigger). host is one of the configured upstreams, or "other" to bound the cardinality. ----
    public static final String UPSTREAM_THROTTLED_METRIC = "silicaproxy.upstream.throttled";
    public static final String UPSTREAM_SUSPENDED_HOSTS_METRIC = "silicaproxy.upstream.suspended_hosts";
    public static final String TAG_HOST = "host";
    public static final String TAG_ORIGIN = "origin";
    public static final String HOST_OTHER = "other";
    // RESPONSE : the host answered 429 ; SUSPENDED : the call was not even sent.
    public static final String OUTCOME_RESPONSE = "RESPONSE";
    public static final String OUTCOME_SUSPENDED = "SUSPENDED";

    // ---- Webhooks (service = name of the API in silicaproxy.webhooks.endpoints) ----
    public static final String WEBHOOK_DELIVERIES_METRIC = "silicaproxy.webhook.deliveries";
    public static final String WEBHOOK_BLOCKS_LOST_METRIC = "silicaproxy.webhook.blocks.lost";
    public static final String WEBHOOK_BASELINE_METRIC = "silicaproxy.webhook.analysis.existing_cves";
    public static final String WEBHOOK_ANALYSIS_METRIC = "silicaproxy.webhook.analysis";
    public static final String WEBHOOK_ANALYSIS_RUNS_METRIC = "silicaproxy.webhook.analysis.runs";
    public static final String WEBHOOK_CALL_METRIC = "silicaproxy.webhook.call";
    public static final String WEBHOOK_BLOCKS_QUEUED_METRIC = "silicaproxy.webhook.blocks.queued";
    public static final String WEBHOOK_PENDING_METRIC = "silicaproxy.webhook.pending";
    public static final String WEBHOOK_PENDING_AGE_METRIC = "silicaproxy.webhook.pending.oldest_age";
    public static final String WEBHOOK_LATE_VERDICTS_METRIC = "silicaproxy.webhook.late_verdicts";
    // Pending events of APIs that are no longer configured, whatever their name.
    public static final String SERVICE_REMOVED = "(removed)";
    // EXPIRED : purged without ever having been received.
    public static final String RESULT_EXPIRED = "EXPIRED";
    public static final String RESULT_SENT = "SENT";
    public static final String RESULT_RETRY = "RETRY";
    public static final String RESULT_FAILED = "FAILED";

    // ---- SslMitmService ----
    public static final String CA_CERT_EXPIRY_METRIC = "silicaproxy.ssl.mitm.ca.seconds_until_expiry";
}
