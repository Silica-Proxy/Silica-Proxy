-- Outgoing events (silicaproxy.webhooks), see docs/webhooks.md.

-- One row per event and per API : an API that is down does not hold the others up.
-- payload is TEXT, not JSONB (which rewrites it) : every attempt sends exactly the same bytes.
CREATE TABLE webhook_deliveries (
    id               BIGSERIAL PRIMARY KEY,
    event_id         UUID         NOT NULL,
    endpoint         TEXT         NOT NULL,
    event_type       VARCHAR(40)  NOT NULL,
    payload          TEXT         NOT NULL,
    status           VARCHAR(10)  NOT NULL DEFAULT 'PENDING',  -- PENDING | SENT | FAILED
    attempts         INT          NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    locked_until     TIMESTAMP WITH TIME ZONE,                 -- reserved by an instance until then
    last_error       TEXT,
    created_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_webhook_deliveries_pending ON webhook_deliveries (endpoint, next_attempt_at) WHERE status = 'PENDING';
CREATE INDEX idx_webhook_deliveries_created_at ON webhook_deliveries (created_at);

-- Last block event sent per API, event and package version. package_key is a SHA-256 : an unidentified
-- package is keyed by its URL, which may exceed the size limit of an index entry.
CREATE TABLE webhook_block_state (
    endpoint       TEXT        NOT NULL,
    event_type     VARCHAR(40) NOT NULL,
    package_key    CHAR(64)    NOT NULL,
    last_event_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (endpoint, event_type, package_key)
);
CREATE INDEX idx_webhook_block_state_last_event_at ON webhook_block_state (last_event_at);

-- Advisories already reported for a downloaded version, so that only new ones raise an event.
CREATE TABLE webhook_reported_advisories (
    ecosystem        VARCHAR(50)  NOT NULL,
    package_name     VARCHAR(255) NOT NULL,
    package_version  VARCHAR(256) NOT NULL,
    advisory_id      VARCHAR(100) NOT NULL,
    malware          BOOLEAN      NOT NULL,
    related_ids      JSONB        NOT NULL DEFAULT '[]'::jsonb,
    reported_at      TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (package_name, ecosystem, package_version, advisory_id)
);

-- First analysis done for each API : malware may be analysed before the CVEs, during an ingestion.
CREATE TABLE webhook_endpoint_state (
    endpoint         TEXT PRIMARY KEY,
    malware_pass_at  TIMESTAMP WITH TIME ZONE,
    cve_pass_at      TIMESTAMP WITH TIME ZONE
);

-- End of the last synchronization covered by each analysis (MALWARE | FULL).
CREATE TABLE webhook_analysis_state (
    analysis       VARCHAR(10) PRIMARY KEY,
    last_sync_end  TIMESTAMP WITH TIME ZONE NOT NULL
);

-- Verdicts not yet compared with the downloads allowed while the scan was running. The existing
-- ones are not to be reported.
ALTER TABLE external_validation_verdicts ADD COLUMN webhook_checked_at TIMESTAMP WITH TIME ZONE;
UPDATE external_validation_verdicts SET webhook_checked_at = CURRENT_TIMESTAMP;
CREATE INDEX idx_ext_verdicts_webhook_unchecked ON external_validation_verdicts (created_at) WHERE webhook_checked_at IS NULL;
