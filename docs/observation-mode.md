# Observation mode

In observation mode, SilicaProxy evaluates every package as usual but lets the download through: a
package that would be blocked is only recorded as `WOULD_BLOCK`. Use it to put SilicaProxy in front
of existing builds without breaking them, and to know the effect of the blocks before applying them.

> **The proxy does not protect while this mode is on**, known malware excepted. It is off by default.

```yaml
silicaproxy:
  enforcement:
    mode: OBSERVE          # default: ENFORCE
    block-malware: true    # default
```

Or `SILICAPROXY_ENFORCEMENT_MODE=OBSERVE` (in `docker/.env` with Docker Compose). The setting is read
at startup, where a warning is logged, and applies to the whole instance: give every instance the
same value.

## What changes

| | `ENFORCE` | `OBSERVE` |
|---|---|---|
| Quarantine, CVE, deprecated, company `block` rule, external scanner | `403` | downloaded, `WOULD_BLOCK` |
| Temporary block (scan pending, upstream rate limiting) | `429` | downloaded, `WOULD_BLOCK` |
| Known malware (`MAL-*` advisory or OpenSSF source) | `403` | `403`, unless `block-malware: false` |
| Body that does not match its announced checksum | download cut | download cut |

- **Malware behind another block.** The evaluation stops at the first block, so a quarantined version
  is normally never looked up in OSV. In observation mode, the local database then the OSV live API
  (when enabled) are asked whether the version is a known malware before letting it through. If OSV
  does not answer, a malware missing from the local database goes through.
- **External scanners** are still called and their verdicts recorded. `await-verdict-seconds` is
  ignored: nobody waits for an async verdict. A sync service can still slow a request down, up to its
  `timeout-seconds`. A `BLOCKED` verdict from a scanner is observed, not applied.
- **Caches keep the real verdict**, so there is nothing to evict when going back to `ENFORCE`.

## Reading the results

Each decision is a row of `proxy_audit_logs`, with the check (`decision_source`) and the reason.

```bash
# Totals, checks and packages concerned (AUDIT key)
curl -H "Authorization: Bearer $KEY" \
  "http://localhost:8080/api/admin/audit/summary?from=2026-12-01T00:00:00Z&bucket=day"

# The downloads themselves
curl -H "Authorization: Bearer $KEY" \
  "http://localhost:8080/api/admin/audit/decisions?from=2026-12-01T00:00:00Z&verdict=WOULD_BLOCK"
```

`wouldBlock` counts what would have been a `403`, `wouldRetry` what would have been a `429`: the latter
are mostly first downloads waiting for a scan, not refused packages. In Grafana, see the panels
*Enforcement Mode* and *Would-Block Evolution by Type*.

A package already stored by the artifact repository never reaches SilicaProxy, so it does not appear
in the results. For a complete picture, observe through a new remote repository with an empty cache.

## From observation to enforcement

1. **Observe** for long enough to cover your usual builds, for example two weeks.
2. **Adjust**: upgrade the vulnerable packages, tune the quarantine, add `allow` rules with `expires`
   ([company policies](policies.md)).
3. **Purge the artifact repository.** What Nexus or Artifactory stored during the observation is served
   without going through SilicaProxy again, even once blocked. List the versions to delete:

   ```sql
   SELECT ecosystem, package_name, package_version, min(reason) AS reason, count(*) AS downloads
   FROM proxy_audit_logs
   WHERE verdict = 'WOULD_BLOCK'
   GROUP BY ecosystem, package_name, package_version
   ORDER BY downloads DESC;
   ```

4. **Enforce**: set `mode: ENFORCE` and restart.
