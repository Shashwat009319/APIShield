
-- Stores security observations generated from OpenAPI analysis.
-- These findings belong to an imported specification, not an HTTP scan.

CREATE TABLE IF NOT EXISTS api_security_findings (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,

    spec_id TEXT NOT NULL
        REFERENCES api_specs(id)
        ON DELETE CASCADE,

    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,

    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    operation_id TEXT NOT NULL DEFAULT '',

    status TEXT NOT NULL DEFAULT 'open',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_api_security_finding
        UNIQUE (spec_id, rule_id, method, path)
);

CREATE INDEX IF NOT EXISTS idx_api_security_findings_spec_id
    ON api_security_findings(spec_id);

CREATE INDEX IF NOT EXISTS idx_api_security_findings_severity
    ON api_security_findings(severity);

CREATE INDEX IF NOT EXISTS idx_api_security_findings_status
    ON api_security_findings(status);
