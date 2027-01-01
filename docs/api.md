# API Endpoints

Endpoints marked `READ`, `ACTION` or `AUDIT` in the **Auth** column require `Authorization: Bearer {key}`,
using `silicaproxy.security.api-auth.key-read`, `-key-action` or `-key-audit` respectively (see
[Configuration Reference](configuration.md#full-variable-table)); a missing or wrong key returns `401`. `ACTION`
is a superset of `READ`: the action key also unlocks `READ` endpoints, but the read key never
unlocks `ACTION` ones. `AUDIT` guards who-did-what data (client IPs, user agents, full URLs, callback
origins) and the effective configuration: only the audit key opens it — neither the read key (monitoring)
nor the action key (automation) — and the audit key also unlocks `READ` endpoints, never `ACTION` ones. Set `silicaproxy.security.api-auth.enabled=false` to disable this check
entirely (local dev/tests only). The main proxy endpoint (`GET /**`), the external validation
callback (which has its own independent, per-service key — see [External validation](external-validation.md#missing-verdict-fail-closed--429)), and `/actuator/*` are
intentionally out of scope.

| Method | Auth | Description |
|---|---|---|
| `GET /**` | — | Proxy endpoint: streams the package or returns `403` |
| `GET /api/monitoring/health` | READ | Global health check (`UP` / `DEGRADED` / `DOWN`) |
| `GET /api/monitoring/ca-cert` | READ | CA certificate in PEM format — import into your artifact repository's trust store |
| `GET /api/vulnerabilities/sync/status` | READ | Sync job status + data inventory |
| `POST /api/vulnerabilities/sync/force` | ACTION | Trigger a manual vulnerability sync |
| `POST /api/gitops/sync/force` | ACTION | Trigger a manual GitOps policy sync |
| `GET /api/packages/search?packageName=&ecosystem=&version=` | READ | Diagnostic: look up a package in all local sources |
| `GET /api/policies/evaluate?ecosystem=&packageName=&version=` | READ | Evaluate which company policy rule applies to a given package |
| `POST /api/policies/simulate` | READ | Simulate a policy set against a package without persisting rules |
| `DELETE /api/external-validation/cache?ecosystem=&packageName=&version=` | ACTION | Evict every external validation result of a package version (sync/async state, permanent BLOCKED verdicts, cached ALLOW) to force a re-validation — see [External validation](external-validation.md#manual-eviction) |
| `POST /api/webhooks/deliveries/retry?endpoint=&id=` | ACTION | Put the `FAILED` webhook events of an API (`endpoint`, required) back in the queue, all of them or only `id`: `PENDING`, no attempt made, sent within seconds. Answers `{endpoint, requeued}`; events already sent or pending are left alone, so calling it twice is harmless. **409** (ProblemDetail) when the API is not active: unknown, switched off, or [observation mode](observation-mode.md) — its events would never be sent. Bounded like the [admin API](#admin-read-api-apiadmin), whose slots it shares: **503** past the query timeout (nothing is changed), **429** when too many requests are in progress. See [Lost events](webhooks.md#lost-events) |
| `POST /external-validation/callback/{token}` | — | Async validation callback — called by external services to deliver a verdict |
| `GET /actuator/prometheus` | — | Prometheus metrics |
| `GET /actuator/health/liveness` | — | Liveness probe (JVM only) — see [Health probes](operations.md#health-probes) |
| `GET /actuator/health/readiness` | — | Readiness probe (database) — see [Health probes](operations.md#health-probes) |
| `GET /actuator/health/sync` | — | Synchronizations and MITM CA health, for monitoring only |
| `GET /actuator/health` | — | Every health component (probes + syncs + CA) |

## Admin read API (`/api/admin/**`)

Read-only endpoints used by the SilicaProxy Console and by any tooling that
needs the proxy's data without access to its database. All parameters are optional unless noted.
Time windows take ISO-8601 instants (`from`, `to`); `to` defaults to now and `from` to 24 h before `to`.
A window may not exceed 92 days and `limit` is capped at 1000: wider requests answer `400` (ProblemDetail).
`ecosystem` is `npm`, `pypi` or `maven`.
The admin API shares the database and its connection pool with the proxy decisions, so it is bounded:
a query running longer than `silicaproxy.admin-api.query-timeout-seconds` (30) is cancelled and answered **503**,
and beyond `max-concurrent-requests` (4) admin requests in progress a new one waits `acquire-timeout-millis` (2 s)
then gets **429** with `Retry-After`. Endpoints exposing client IPs, user agents, URLs, callback origins or the
effective configuration require the AUDIT key.

| Method | Auth | Description |
|---|---|---|
| `GET /api/admin/audit/decisions?from=&to=&verdict=&source=&ecosystem=&package=&version=&client=&before=&after=&limit=` | AUDIT | Audited decisions, newest first, as `{rows, nextCursor}`. `verdict` is `ALLOW`, `BLOCK` (definitive blocks), `RETRY` (429 answers), or `WOULD_BLOCK` / `WOULD_RETRY` (same, let through by the [observation mode](observation-mode.md)). In the rows, both are `WOULD_BLOCK`. `package` is a case-insensitive "contains", or exact when prefixed with `=`. `client` matches the client IP or client id. A decision answered 429 because of an external validation (`EXTERNAL_VALIDATION_PENDING` / `_UNAVAILABLE`) carries the result that followed it: `validationEvent`, `validationVerdict`, `validationService`, `validationAt` (null while nothing came back). `before` pages backwards with the previous `nextCursor`; `after` returns only what is newer than a cursor (live tail) |
| `GET /api/admin/audit/decisions/{id}?timestamp=` | AUDIT | One decision (`timestamp` is part of the key of the partitioned table) |
| `GET /api/admin/audit/summary?from=&to=&ecosystem=&bucket=hour&top=10` | AUDIT | Totals (allowed / blocked / retry-later, avg and p95 latency), time series (`minute`, `hour` or `day` buckets), blocks by decision step, top blocked packages and clients. What the [observation mode](observation-mode.md) let through is counted apart: `totals.wouldBlock`, `totals.wouldRetry`, `wouldBlock` in the series, `wouldBlocksBySource`, `topWouldBlockPackages` |
| `GET /api/admin/audit/versions?ecosystem=&packageName=&from=&limit=` | READ | Versions of a package requested through the proxy, with their latest decision (`ecosystem` and `packageName` required) |
| `GET /api/admin/audit/distinct?ecosystem=&pattern=&pattern=…&from=&to=&limit=` | AUDIT | Distinct package versions whose name matches a GitOps package pattern (`*` wildcard), most requested first — the candidates a policy simulation is replayed on |
| `GET /api/admin/policies?ecosystem=&package=&action=` | READ | Company policies as synchronized from GitOps (`versionPattern` in GitOps notation) |
| `GET /api/admin/vulnerabilities/inventory` | READ | Number of records (and malware) per source and ecosystem |
| `GET /api/admin/vulnerabilities/search?q=&ecosystem=&limit=` | READ | Search by advisory id, alias (related id) or exact package name |
| `GET /api/admin/vulnerabilities/advisories/{id}` | READ | Every record of one advisory (one per affected package); empty when unknown |
| `GET /api/admin/vulnerabilities/malware?ecosystem=&limit=` | READ | Latest imported malicious packages |
| `GET /api/admin/vulnerabilities/anomalies?ecosystem=&limit=` | READ | Ingestion anomalies (suspicious version strings) |
| `GET /api/admin/vulnerabilities/failed-advisories?limit=` | READ | OSV advisories the incremental sync could not ingest |
| `GET /api/admin/vulnerabilities/severity-mappings` | READ | CVSS range of each severity level |
| `GET /api/admin/external-validation/status-counts` | READ | Cached external validation results per service, mode and status |
| `GET /api/admin/external-validation/blocked-counts` | READ | Permanent BLOCKED verdicts per service |
| `GET /api/admin/external-validation/summary?from=&to=` | READ | Exchanges with each external service, as `{from, to, rows}` with rows `{service, mode, result, count}`. `result` is `TRIGGERED`, `TRIGGER_ERROR`, `ALLOWED`, `BLOCKED`, `ERROR` or `UNKNOWN_VERDICT`. Counted in the validation history (kept 90 days): the same on every instance, unlike the `silicaproxy.external.validation.calls` counter. Under overload the history may lose entries, so the counts can be slightly lower |
| `GET /api/admin/external-validation/pending?limit=` | READ | Validations still `PENDING`, oldest first |
| `GET /api/admin/external-validation/entries?ecosystem=&packageName=&version=` | READ | Cached results of one package |
| `GET /api/admin/external-validation/verdicts?ecosystem=&package=&exactPackage=&limit=` | READ | Permanent BLOCKED verdicts |
| `GET /api/admin/external-validation/events?ecosystem=&packageName=&version=&limit=` | AUDIT | History of the external validations of a package version, oldest first: `TRIGGERED`, `TRIGGER_ERROR` (service refused or did not acknowledge), `ACK_VERDICT`, `CALLBACK` (with `verdict`), `SYNC_RESULT`, `TIMEOUT` (no verdict before `pending-ttl-minutes`), `CALLBACK_REJECTED` (issued token only). Calls carry `requestUrl`, `httpStatus`, `durationMs` and, when they failed or carried no usable verdict, `responseExcerpt` (first KiB); callbacks carry `callerIp`. Written asynchronously on a dedicated executor (never the audit one; drops counted in `silicaproxy_external_validation_history_writes_total`), kept 90 days |
| `GET /api/admin/external-validation/rejected-callbacks?limit=` | AUDIT | Rejected callbacks carrying a token that was really issued (invalid key, validation already resolved or expired), newest first. Callbacks with an unknown token or an unsupported verdict are never stored — the endpoint is public — and only counted in `silicaproxy_external_validation_callback_total` |
| `GET /api/admin/caches` | READ | Size (and expired entries) of every cache and index |
| `GET /api/admin/caches/api-cache/breakdown` | READ | API cache by source and verdict |
| `GET /api/admin/caches/api-cache/entries?package=&ecosystem=&limit=` | READ | API cache entries of a package (`package` required) |
| `GET /api/admin/sync/jobs` | READ | Current state of every synchronization job, with `lockHeld` (ShedLock) |
| `GET /api/admin/sync/runs?job=&limit=` | READ | Past runs, newest first |
| `GET /api/admin/sync/locks` | READ | ShedLock locks |
| `GET /api/admin/packages/metadata?ecosystem=&packageName=` | READ | Publication dates (quarantine) and npm deprecations of a package |
| `GET /api/admin/webhooks/summary?from=&to=` | AUDIT | Events received (`sent`) and given up (`failed`) by each API, as `{from, to, rows}` with rows `{endpoint, sent, failed}`, among the events created in the window. Read from the database: the same on every instance, unlike the `silicaproxy.webhook.deliveries` counter. An API without any such event is absent; a removed one is listed while its events are kept (about 30 days) |
| `GET /api/admin/webhooks/deliveries?from=&to=&endpoint=&status=&eventType=&before=&limit=` | AUDIT | Journal of the [webhook](webhooks.md) events, newest first, as `{rows, nextCursor}`. The window applies to the creation of the event; events are kept about 30 days. `endpoint` is the exact name of an API, `status` is `PENDING`, `SENT` or `FAILED`, `eventType` one of the [event types](webhooks.md#events). `nextAttemptAt` is null unless the event is `PENDING`. `before` takes the previous `nextCursor`. Rows: `id`, `eventId`, `endpoint`, `eventType`, `status`, `attempts`, `nextAttemptAt`, `lastError`, `createdAt`, `updatedAt` |
| `GET /api/admin/webhooks/deliveries/{id}` | AUDIT | One event as `{delivery, payload}`: the row above and the exact body sent, as a string (up to 1 MB, hence not in the list) |
| `GET /api/admin/downloads/dangerous?from=&to=&ecosystem=&malwareOnly=&limit=` | AUDIT | Package versions already downloaded, then found dangerous: malware first, then the last reported, as `{analysis, from, to, rows, truncated}`. The window applies to the downloads; `from` defaults to `webhooks.lookback-days` before `to`, 92 days at most. Rows: `ecosystem`, `packageName`, `version`, `malware`, `advisoryIds`, `reportedAt` (last advisory recorded), `firstAllowedAt`, `lastAllowedAt`, `requestCount`, `clientCount`, `clients` (the 20 most recent). **Check `analysis.active`**: while it is false (`inactiveReason`: `OBSERVATION_MODE` or `NO_SUBSCRIBED_API`) nothing new is found, and an empty list does not mean that all is well. `lastMalwareAnalysisAt` and `lastFullAnalysisAt` (malware and CVEs) are null when it never ran. See the [limits](webhooks.md#listing-the-dangerous-downloads) |
| `GET /api/admin/config` | AUDIT | Effective `silicaproxy.*` configuration flattened to property names, secrets masked as in the startup log (credentials embedded in URLs included) |

**Blocked package response (RFC 7807):**

```json
{
  "type": "about:blank",
  "title": "Forbidden",
  "status": 403,
  "detail": "Forbidden — use child_process directly",
  "instance": "",
  "step": "COMPANY_POLICY",
  "package": "shelljs",
  "version": "0.8.5",
  "ecosystem": "npm",
  "error": "SecurityBlocked: Forbidden — use child_process directly"
}
```

`error` starts with a code: `SecurityBlocked`, `QuarantineBlocked`, `UpstreamThrottled`, `ExternalValidationPending` or `ExternalValidationUnavailable`. For npm, whose client shows only this field, the code is followed by `: `, the reason and, for a quarantine, its end date (UTC). For the other ecosystems it is the code alone. Programs should read `step` rather than compare `error`.

The `step` field indicates which pipeline stage made the blocking decision:

| `step` value | Source |
|---|---|
| `COMPANY_POLICY` | GitOps YAML rule (`allow` or `block`) — checked first |
| `PUBLIC_VULN` | Local vulnerability database (OSV, GHSA, …) — CVSS-threshold block |
| `PUBLIC_VULN_MALWARE` | Local vulnerability database, `MAL-*` id or `source = OPENSSF` — always blocked regardless of CVSS |
| `PUBLIC_VULN_ANOMALY` | Ingestion anomaly: an OSV advisory listed this exact `name@version` (often a package of another ecosystem, flattened into a multi-ecosystem advisory). Same CVSS threshold as `PUBLIC_VULN`; a malware advisory is reported as `PUBLIC_VULN_MALWARE` instead |
| `API_CACHE` | Cached result from a previous live API call |
| `REGISTRY_ERROR` | Publication date could not be resolved (registry unreachable, or version unknown with `unknown-version-action: FOLLOW_FAIL_OPEN`) — BLOCK when fail-closed, ALLOW when [`fail-open`](how-it-works.md#what-fail-open--fail-closed-means); never cached |
| `REGISTRY_DEPRECATION` | Package deprecated or yanked from its registry — checked before quarantine |
| `REGISTRY_QUARANTINE` | Package too recently published (anti-typosquatting) |
| `REGISTRY_NOT_FOUND` | Version unknown to every registry consulted, with `quarantine.unknown-version-action: BLOCK` — never cached |
| `UNIDENTIFIED_ARTIFACT` | npm tarball identified neither by its URL nor by a relayed packument, with `npm-packument-index.unidentified-tarball-action: BLOCK` ([details](package-identification.md#npm-tarball-identification)) |
| `EXTERNAL_VALIDATION` | External validation service (sync or async) — a real `BLOCKED` verdict, answered **403** |
| `EXTERNAL_VALIDATION_PENDING` | A blocking `fail-open: false` service is still scanning (async callback awaited, or concurrent sync call) — answered **429** with `Retry-After`, never cached ([details](external-validation.md#missing-verdict-fail-closed--429)) |
| `EXTERNAL_VALIDATION_UNAVAILABLE` | A blocking `fail-open: false` service could not give a verdict (timeout, error, unexpected verdict, unacknowledged async trigger, no callback within `pending-ttl-minutes`) — answered **429** with `Retry-After`, never cached ([details](external-validation.md#missing-verdict-fail-closed--429)) |
| `OSV_LIVE` | Google OSV live API — first fallback |
| `DEPS_DEV` | Google deps.dev live API — tried if OSV is disabled, or after OSV errors |
| `API_FALLBACK_ERROR` | Every enabled live API fallback source failed — verdict decided by [`fail-open`](how-it-works.md#what-fail-open--fail-closed-means), never cached |
| `UPSTREAM_THROTTLED` | A registry, OSV or deps.dev needed for the decision is rate-limiting the proxy (429), with `upstream-throttle.on-throttle: FAIL_CLOSED` — answered **429** with `Retry-After` (not 403), never cached ([details](how-it-works.md#upstream-rate-limiting-http-429)) |
