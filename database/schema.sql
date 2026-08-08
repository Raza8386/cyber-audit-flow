-- CyberAuditFlow — PostgreSQL Schema
-- All timestamps are UTC. evidence_records is INSERT-ONLY.
-- Run: psql -U cyberaudit -d cyberauditflow -f database/schema.sql

-- ============================================================
-- CONTROL RUNS
-- One row per workflow execution of a control.
-- ============================================================
CREATE TABLE IF NOT EXISTS control_runs (
    run_id              VARCHAR(64) PRIMARY KEY,           -- YYYY-MM-DD-<CONTROL_ID>-<seq>
    control_id          VARCHAR(32) NOT NULL,              -- IAM-001, VULN-001, etc.
    control_name        TEXT NOT NULL,
    run_timestamp       TIMESTAMPTZ NOT NULL,
    status              VARCHAR(16) NOT NULL               -- PASSED | FAILED | ERROR
                            CHECK (status IN ('PASSED', 'FAILED', 'ERROR')),
    population_count    INTEGER NOT NULL CHECK (population_count >= 0),
    exception_count     INTEGER NOT NULL CHECK (exception_count >= 0),
    exception_rate      NUMERIC(5,2) NOT NULL,             -- percentage, e.g. 0.32
    risk_rating         VARCHAR(16)                        -- PASSED | LOW | MEDIUM | HIGH | CRITICAL
                            CHECK (risk_rating IN ('PASSED', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    evidence_source     TEXT NOT NULL,
    evidence_hash       VARCHAR(80) NOT NULL,              -- sha256:<64-char hex>
    rule_version        VARCHAR(16) NOT NULL,
    review_status       VARCHAR(32) NOT NULL DEFAULT 'PENDING_AUDITOR_REVIEW'
                            CHECK (review_status IN (
                                'PENDING_AUDITOR_REVIEW',
                                'AUDITOR_REVIEWED',
                                'REMEDIATED',
                                'RISK_ACCEPTED'
                            )),
    error_message       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_control_runs_control_id ON control_runs (control_id);
CREATE INDEX IF NOT EXISTS idx_control_runs_run_timestamp ON control_runs (run_timestamp);
CREATE INDEX IF NOT EXISTS idx_control_runs_status ON control_runs (status);

-- ============================================================
-- CONTROL EXCEPTIONS
-- One row per exception detected within a control run.
-- ============================================================
CREATE TABLE IF NOT EXISTS control_exceptions (
    exception_id            VARCHAR(32) PRIMARY KEY,       -- EX-IAM-001-001
    run_id                  VARCHAR(64) NOT NULL REFERENCES control_runs (run_id),
    control_id              VARCHAR(32) NOT NULL,

    -- Subject identifiers (population-dependent)
    user_id                 VARCHAR(32),
    username                VARCHAR(128),
    employee_id             VARCHAR(32),
    employee_name           VARCHAR(256),
    asset_id                VARCHAR(32),
    cve_id                  VARCHAR(32),

    -- Exception detail
    termination_date        DATE,
    days_since_termination  INTEGER,
    last_login              DATE,
    days_since_login        INTEGER,
    account_enabled         BOOLEAN,
    is_privileged           BOOLEAN,
    has_remote_access       BOOLEAN,
    has_sensitive_access    BOOLEAN,
    mfa_enabled             BOOLEAN,
    severity                VARCHAR(16),
    cvss_score              NUMERIC(4,1),
    detected_date           DATE,
    days_overdue            INTEGER,

    -- Risk
    risk_score              INTEGER,
    risk_rating             VARCHAR(16)
                                CHECK (risk_rating IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    risk_factors            TEXT[],

    -- Context
    department              VARCHAR(128),
    manager                 VARCHAR(32),

    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_exceptions_run_id ON control_exceptions (run_id);
CREATE INDEX IF NOT EXISTS idx_exceptions_control_id ON control_exceptions (control_id);
CREATE INDEX IF NOT EXISTS idx_exceptions_risk_rating ON control_exceptions (risk_rating);

-- ============================================================
-- EVIDENCE RECORDS — INSERT ONLY
-- Immutable audit trail. Never UPDATE, never DELETE.
-- ============================================================
CREATE TABLE IF NOT EXISTS evidence_records (
    id                  SERIAL PRIMARY KEY,
    run_id              VARCHAR(64) NOT NULL REFERENCES control_runs (run_id),
    control_id          VARCHAR(32) NOT NULL,
    run_timestamp       TIMESTAMPTZ NOT NULL,
    evidence_source     TEXT NOT NULL,
    evidence_hash       VARCHAR(80) NOT NULL,
    rule_version        VARCHAR(16) NOT NULL,
    collected_by        VARCHAR(128) NOT NULL,             -- workflow@version
    population_count    INTEGER NOT NULL,
    exception_count     INTEGER NOT NULL,
    status              VARCHAR(16) NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Prevent updates to evidence records (PostgreSQL rule)
CREATE OR REPLACE RULE no_update_evidence AS
    ON UPDATE TO evidence_records DO INSTEAD NOTHING;

CREATE OR REPLACE RULE no_delete_evidence AS
    ON DELETE TO evidence_records DO INSTEAD NOTHING;

-- ============================================================
-- REMEDIATION LOG
-- Tracks remediation actions taken by the operations team.
-- AI may suggest remediation steps; humans must execute and log.
-- ============================================================
CREATE TABLE IF NOT EXISTS remediation_log (
    id                  SERIAL PRIMARY KEY,
    exception_id        VARCHAR(32) NOT NULL REFERENCES control_exceptions (exception_id),
    run_id              VARCHAR(64) NOT NULL,
    actioned_by         VARCHAR(128) NOT NULL,
    action_taken        TEXT NOT NULL,
    action_timestamp    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    evidence_note       TEXT,
    new_review_status   VARCHAR(32) NOT NULL
                            CHECK (new_review_status IN (
                                'AUDITOR_REVIEWED',
                                'REMEDIATED',
                                'RISK_ACCEPTED'
                            ))
);

-- Update control_runs.review_status when a remediation is logged
CREATE OR REPLACE FUNCTION update_run_review_status()
RETURNS TRIGGER AS $$
BEGIN
    UPDATE control_runs
    SET review_status = NEW.new_review_status
    WHERE run_id = NEW.run_id;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER trg_update_run_status
    AFTER INSERT ON remediation_log
    FOR EACH ROW EXECUTE FUNCTION update_run_review_status();
