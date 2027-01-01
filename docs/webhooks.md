# Webhooks

SilicaProxy can call your APIs when it blocks a download, and when a package **already downloaded** turns
out to be dangerous: allowed on Tuesday, reported as malware on Thursday. Your API decides what to do with
the event: notify, open a ticket, purge the artifact repository.

SilicaProxy defines the format and sends the events. It provides no receiving API.

```yaml
silicaproxy:
  webhooks:
    lookback-days: 90
    endpoints:
      purge:
        url: https://purge.example.com/events
        api-key: ${PURGE_API_KEY}
        danger-blocked: false        # every event is sent unless switched off
        rule-blocked: false
        unverified-blocked: false
```

Every setting is listed in the [configuration reference](configuration.md). Nothing is sent in
[observation mode](observation-mode.md).

## Events

| `eventType` | When |
|---|---|
| `DANGER_ALREADY_DOWNLOADED` | A package already downloaded turns out to be dangerous |
| `DANGER_BLOCKED` | A dangerous package was blocked (malware, vulnerability, external scanner) |
| `RULE_BLOCKED` | A package was refused by a rule (company policy, quarantine, deprecation) |
| `UNVERIFIED_BLOCKED` | A package could not be verified (unknown version, unidentified file) |

Only `DANGER_ALREADY_DOWNLOADED` means that a dangerous package came in. A `*_BLOCKED` event reports a refused
download: it does not tell whether the package is stored in a repository.

Temporary blocks (`429`) and technical failures (registry or API unreachable) raise no event. Neither does a
BLOCKED verdict of an external service with `blocking: false`.

## Request

`POST`, JSON, with `Authorization: Bearer <api-key>` when a key is set. Redirects are not followed.

```json
{
  "schemaVersion": "1",
  "eventId": "7d2f4a90-3c1e-4b7a-9a55-0f6f2f0f7c11",
  "eventType": "DANGER_ALREADY_DOWNLOADED",
  "occurredAt": "2026-12-23T14:05:12Z",
  "packages": [{
    "ecosystem": "maven",
    "name": "org.apache.logging.log4j:log4j-core",
    "version": "2.14.1",
    "urls": ["https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.jar"],
    "source": "PUBLIC_VULN",
    "comment": null,
    "findings": [{
      "type": "VULNERABILITY",
      "provider": "OSV",
      "id": "GHSA-jfh8-c2jp-5v3q",
      "reason": "Remote code injection in Log4j",
      "cvss": 10.0,
      "blockedUntil": null
    }],
    "downloads": {
      "firstAllowedAt": "2026-12-15T09:12:00Z",
      "lastAllowedAt": "2026-12-21T16:40:00Z",
      "requestCount": 28
    }
  }]
}
```

| Field | Meaning |
|---|---|
| `eventId` | Same value when the event is sent again: use it to ignore duplicates |
| `packages` | One package for a block, up to 100 for `DANGER_ALREADY_DOWNLOADED` |
| `name`, `version` | `null` when the package could not be identified: only `urls` is usable then |
| `urls` | URLs requested from the proxy, without their query string unless `include-url-params` is on. Credentials in a URL are always removed |
| `source` | Check that ruled, as in the [audit log](api.md) |
| `comment` | Context given by the proxy (late verdict, truncated URL list), usually `null` |
| `findings` | Every known cause, at least one. `id` and `cvss` may be `null` |
| `findings.blockedUntil` | End of the quarantine. Not a promise: another check may still block the package |
| `downloads` | `DANGER_ALREADY_DOWNLOADED` only. `requestCount` counts requested files, not installations |

`findings.type` is one of `MALWARE`, `VULNERABILITY`, `ADVISORY_ANOMALY`, `EXTERNAL_VALIDATION`, `POLICY`, `QUARANTINE`,
`DEPRECATED`, `UNKNOWN_VERSION`, `UNIDENTIFIED`.

> Do not purge automatically on `ADVISORY_ANOMALY`: the advisory looks attached to the wrong package.

New fields and new `eventType` values may appear without a new `schemaVersion`: ignore those you do not know.
`schemaVersion` changes when a field is removed or changes meaning.

## What your API must do

- **Accept bodies up to 1 MB** (1,000,000 bytes). Some servers have a lower default limit (100 KB for JSON with
  Express): raise it, otherwise a `413` loses the event for this API.
- **Answer within 10 seconds**:

| Answer | Effect |
|---|---|
| `2xx` | Received, never sent again |
| `408`, `429`, `5xx`, timeout, connection error | Sent again, 10 attempts over about 24 hours |
| Anything else, redirects included | Given up at once |

- **Accept duplicates and any order.** An event may arrive twice, with the same `eventId`.

## Packages already downloaded

After each vulnerability synchronization, the versions allowed during the last `lookback-days` days are checked
again, with the same rules as a download: severity threshold, version ranges, company `allow` rules.

- **Each advisory is reported once** per version. Another advisory of the same flaw (alias) raises no new event,
  unless a CVE turns out to be malware.
- **Malware** is checked even while another synchronization runs. **CVEs** wait until none is running.
- **First analysis of an API**: it receives the malware of the whole window. CVEs that were already there are
  only recorded, with a `WARN` and the `silicaproxy.webhook.analysis.existing_cves` metric. Renaming an API
  makes it a new one.
- **API switched off, then on again** (`enabled: false`): it receives what was found meanwhile, malware and CVEs.
  Late verdicts (below) sent to other APIs meanwhile are not sent again.
- **Late verdict**: when a `blocking` [external service](external-validation.md) rules against a package already
  downloaded, the event carries a `comment` saying so. This covers a package let through during an async scan or
  after a sync timeout, or downloaded before the service was added.

A company rule added afterwards raises no event, and neither does a withdrawn advisory.

The check reads `proxy_audit_logs`: if you delete old partitions, the window is shorter than `lookback-days`.

### Listing the dangerous downloads

`GET /api/admin/downloads/dangerous` ([API](api.md)) lists the versions found by this check, with their downloads and
clients. Before relying on it:

- **The check only runs for the webhooks**: at least one active API must want `DANGER_ALREADY_DOWNLOADED`, and never in
  [observation mode](observation-mode.md). `analysis.active` tells whether it runs.
- **Listed does not mean notified**: the CVEs recorded by the first analysis were never sent.
- **Late verdicts of external services are not listed**, only the advisories. Look for `DANGER_ALREADY_DOWNLOADED` in the
  [journal](#lost-events) instead.
- It is a history: a withdrawn advisory, or a version allowed since by a company rule, stays listed.
- Only the versions downloaded in the requested window (92 days at most) are listed, even with a longer `lookback-days`.

## Repeated blocks

A build that fails retries often. The same block (API, event, package, version) is sent again only after
`repeat-blocked-after-minutes`, 24 hours by default.

## Lost events

An event given up is logged as `ERROR` and counted in `silicaproxy.webhook.deliveries{result="FAILED"}`: put an
alert on it. An advisory is reported only once, so a lost `DANGER_ALREADY_DOWNLOADED` does not come back by
itself. `GET /api/admin/webhooks/deliveries?status=FAILED` ([API](api.md)) lists the events given up, with their last
error, and `GET /api/admin/webhooks/summary` counts them by API, over all the instances (both: the last 24 hours
unless `from` is set). Once the API is fixed, send them again (they are kept 30 days):

```bash
# Every event given up for the API "purge" ; add &id=... for a single one (ACTION key)
curl -X POST -H "Authorization: Bearer $KEY" \
  "http://localhost:8080/api/webhooks/deliveries/retry?endpoint=purge"
```

Refused with a `409` when the API is not active. The same thing in SQL:

```sql
UPDATE webhook_deliveries
SET status = 'PENDING', attempts = 0, next_attempt_at = now()
WHERE status = 'FAILED' AND endpoint = 'purge';
```

An event still waiting after 30 days is purged, logged as `ERROR` and counted with `result="EXPIRED"`. This is what
happens to the events of an API that was removed or renamed: they are never sent. They show up in
`silicaproxy.webhook.pending{service="(removed)"}` and in a daily `WARN`. After a rename, hand them over:

```sql
UPDATE webhook_deliveries SET endpoint = 'new-name' WHERE status = 'PENDING' AND endpoint = 'old-name';
```

## Limits

- Behind an artifact repository, the client seen by the proxy is that repository. A package served from its cache
  does not go through SilicaProxy, and is no longer checked once its last download is older than `lookback-days`.
- `urls` are those requested from the proxy, not locations in your repository. To purge, use the ecosystem, name
  and version.
- An advisory known only to the live OSV or deps.dev APIs is not seen by the check of the packages already
  downloaded.
- A private address is refused unless `allow-internal-network` is on, whatever
  `security.ssrf-protection.enabled`. Behind a corporate proxy (`corporate-proxy.scope.webhooks`), a host name that
  SilicaProxy cannot resolve is accepted: the proxy resolves it.
- An `api-key` holding a line break or a non-ASCII character prevents the startup. With an `http` URL it is sent in
  clear text, with a `WARN` at startup.
