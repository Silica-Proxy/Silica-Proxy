-- History of the external validation exchanges of every package version : trigger (and its failure),
-- immediate verdict in the acknowledgment, callback verdict, rejected callback, sync result, PENDING
-- expired without callback. Calls keep their diagnostics (artifact URL sent, HTTP status, duration,
-- start of the response or the error when it failed) and callbacks the address they came from. external_validation_cache only keeps the latest state of a (service, package version),
-- so the moment a verdict came back was lost as soon as the row changed again.
-- Append-only, purged after 90 days by the external validation cleanup job.
CREATE TABLE external_validation_events (
    id              BIGSERIAL PRIMARY KEY,
    occurred_at     TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    service_name    VARCHAR(100) NOT NULL,
    -- Nullable for history rows whose package could not be known; every row written today has one
    ecosystem       VARCHAR(50)  NULL,
    package_name    VARCHAR(255) NULL,
    package_version VARCHAR(256) NULL,
    mode            VARCHAR(10)  NOT NULL,  -- SYNC | ASYNC | UNKNOWN
    event           VARCHAR(20)  NOT NULL,  -- TRIGGERED | TRIGGER_ERROR | ACK_VERDICT | CALLBACK | CALLBACK_REJECTED | SYNC_RESULT | TIMEOUT
    verdict         VARCHAR(20)  NULL,      -- ALLOWED | BLOCKED | ERROR | UNKNOWN, or the verdict a rejected callback carried
    reason          TEXT         NULL,
    request_url     TEXT         NULL,      -- artifact URL sent to the service
    http_status     INT          NULL,      -- status answered by the service, NULL when no response came
    duration_ms     INT          NULL,
    response_excerpt TEXT        NULL,      -- first KiB of the response (or the error) when the call failed or carried no usable verdict
    caller_ip       VARCHAR(64)  NULL       -- address a callback came from
);

-- Not partitioned, unlike proxy_audit_logs : a row per validation exchange (2 or 3 per new package
-- version and service), not per request, so tens of thousands of rows a month where the audit log has
-- millions. The 90-day purge is an indexed range delete.
--
-- History of a package version, and the result that followed a 429 in the decision listing
-- (LATERAL lookup per audit row) : equality on the package, range and order on occurred_at.
CREATE INDEX idx_ext_validation_events_package
    ON external_validation_events (package_name, ecosystem, package_version, occurred_at);
-- 90-day purge.
CREATE INDEX idx_ext_validation_events_occurred_at ON external_validation_events (occurred_at);
-- Rejected callbacks listing (only callbacks carrying a token that was really issued are recorded).
CREATE INDEX idx_ext_validation_events_rejected
    ON external_validation_events (occurred_at DESC) WHERE event = 'CALLBACK_REJECTED';

-- Seed the history with what is already known : the latest state of every validation, at the time
-- it was reached. Earlier transitions were never stored and cannot be recovered.
INSERT INTO external_validation_events
    (occurred_at, service_name, package_name, ecosystem, package_version, mode, event, verdict, reason)
SELECT updated_at, service_name, package_name, ecosystem, package_version, mode,
       CASE
           WHEN status = 'TIMEOUT' THEN 'TIMEOUT'
           WHEN mode = 'SYNC' THEN 'SYNC_RESULT'
           ELSE 'CALLBACK'
       END,
       CASE WHEN status = 'ALLOWED' THEN 'ALLOWED' END,
       'Recovered from the validation cache when the history was introduced'
FROM external_validation_cache
WHERE status IN ('ALLOWED', 'TIMEOUT') AND updated_at IS NOT NULL;

INSERT INTO external_validation_events
    (occurred_at, service_name, package_name, ecosystem, package_version, mode, event, verdict, reason)
SELECT created_at, service_name, package_name, ecosystem, package_version, 'UNKNOWN', 'CALLBACK', 'BLOCKED', reason
FROM external_validation_verdicts
WHERE created_at IS NOT NULL;
