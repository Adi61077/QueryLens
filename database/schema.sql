-- QueryLens Database Schema
-- Run against the 'querylens' PostgreSQL database

-- ============================================================
-- EXTENSIONS
-- ============================================================
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================
-- USERS
-- ============================================================
CREATE TABLE IF NOT EXISTS users (
    id            SERIAL PRIMARY KEY,
    email         VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name     VARCHAR(255),
    role          VARCHAR(50)  NOT NULL DEFAULT 'analyst',  -- analyst | admin
    org           VARCHAR(255),
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_login    TIMESTAMPTZ
);

-- ============================================================
-- INVESTIGATIONS  (one per "case" / session)
-- ============================================================
CREATE TABLE IF NOT EXISTS investigations (
    id            SERIAL PRIMARY KEY,
    user_id       INTEGER      REFERENCES users(id) ON DELETE SET NULL,
    title         VARCHAR(500) NOT NULL,
    status        VARCHAR(50)  NOT NULL DEFAULT 'open',  -- open | closed | escalated
    risk_level    VARCHAR(20)  DEFAULT 'unknown',        -- low | medium | high | critical
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- INVESTIGATION STEPS  (each NLP→SPL→result iteration)
-- ============================================================
CREATE TABLE IF NOT EXISTS investigation_steps (
    id                  SERIAL PRIMARY KEY,
    investigation_id    INTEGER      NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    step_number         INTEGER      NOT NULL DEFAULT 1,

    -- Input
    natural_language    TEXT         NOT NULL,

    -- NLP→SPL
    generated_spl       TEXT,
    spl_model           VARCHAR(100) DEFAULT 'gemini',

    -- Validation
    validation_passed   BOOLEAN,
    validation_errors   JSONB        DEFAULT '[]',
    validation_warnings JSONB        DEFAULT '[]',

    -- Splunk execution
    splunk_job_id       VARCHAR(255),
    splunk_mode         VARCHAR(20)  DEFAULT 'simulator',  -- simulator | live
    result_count        INTEGER,
    result_events       JSONB        DEFAULT '[]',
    splunk_duration_ms  INTEGER,

    -- AI analysis
    risk_score          INTEGER,     -- 0-100
    risk_level          VARCHAR(20),
    findings            JSONB        DEFAULT '[]',
    summary             TEXT,

    -- Next step recommendation
    next_question       TEXT,
    next_spl            TEXT,
    next_reasoning      TEXT,

    -- Meta
    total_duration_ms   INTEGER,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- ALERTS
-- ============================================================
CREATE TABLE IF NOT EXISTS alerts (
    id               SERIAL PRIMARY KEY,
    investigation_id INTEGER      REFERENCES investigations(id) ON DELETE SET NULL,
    step_id          INTEGER      REFERENCES investigation_steps(id) ON DELETE SET NULL,
    title            VARCHAR(500) NOT NULL,
    description      TEXT,
    severity         VARCHAR(20)  NOT NULL DEFAULT 'medium',  -- low|medium|high|critical
    status           VARCHAR(20)  NOT NULL DEFAULT 'open',    -- open|acknowledged|resolved
    source           VARCHAR(100) DEFAULT 'querylens',
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    acknowledged_at  TIMESTAMPTZ,
    resolved_at      TIMESTAMPTZ
);

-- ============================================================
-- QUERY HISTORY  (lightweight log of every query submitted)
-- ============================================================
CREATE TABLE IF NOT EXISTS query_history (
    id               SERIAL PRIMARY KEY,
    user_id          INTEGER      REFERENCES users(id) ON DELETE SET NULL,
    investigation_id INTEGER      REFERENCES investigations(id) ON DELETE SET NULL,
    natural_language TEXT,
    spl_query        TEXT         NOT NULL,
    risk_level       VARCHAR(20)  DEFAULT 'low',
    status           VARCHAR(20)  DEFAULT 'safe',   -- safe|warning|blocked
    result_count     INTEGER      DEFAULT 0,
    duration_ms      INTEGER,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- SPL TEMPLATES  (reusable query patterns)
-- ============================================================
CREATE TABLE IF NOT EXISTS spl_templates (
    id           SERIAL PRIMARY KEY,
    category     VARCHAR(100) NOT NULL,
    name         VARCHAR(255) NOT NULL,
    description  TEXT,
    spl          TEXT         NOT NULL,
    tags         JSONB        DEFAULT '[]',
    use_count    INTEGER      DEFAULT 0,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- AUDIT LOGS
-- ============================================================
CREATE TABLE IF NOT EXISTS audit_logs (
    id          SERIAL PRIMARY KEY,
    user_id     INTEGER     REFERENCES users(id) ON DELETE SET NULL,
    action      VARCHAR(100) NOT NULL,
    resource    VARCHAR(100),
    resource_id VARCHAR(100),
    detail      JSONB        DEFAULT '{}',
    ip_address  VARCHAR(45),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ============================================================
-- INDEXES
-- ============================================================
CREATE INDEX IF NOT EXISTS idx_inv_steps_inv_id   ON investigation_steps(investigation_id);
CREATE INDEX IF NOT EXISTS idx_alerts_status       ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_qhist_user          ON query_history(user_id);
CREATE INDEX IF NOT EXISTS idx_qhist_created       ON query_history(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user          ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_created       ON audit_logs(created_at DESC);

-- ============================================================
-- SEED: DEFAULT ADMIN USER  (password: Admin@2026)
-- ============================================================
INSERT INTO users (email, password_hash, full_name, role, org)
VALUES (
    'admin@querylens.ai',
    crypt('Admin@2026', gen_salt('bf', 12)),
    'SOC Administrator',
    'admin',
    'QueryLens SOC'
)
ON CONFLICT (email) DO NOTHING;

-- ============================================================
-- SEED: SPL TEMPLATES
-- ============================================================
INSERT INTO spl_templates (category, name, description, spl, tags) VALUES
('Authentication', 'Failed Login Events',
 'Show all failed authentication attempts',
 'index=security sourcetype=auth action=failure | stats count by user, src_ip | sort -count',
 '["auth","login","failed"]'),

('Authentication', 'Failed Logins by User',
 'Failed login attempts for a specific user',
 'index=security sourcetype=auth action=failure user="$USER$" | stats count by src_ip, _time | sort -_time',
 '["auth","login","user"]'),

('Authentication', 'Brute Force Detection',
 'Detect brute force: >10 failures in 5 min',
 'index=security sourcetype=auth action=failure | bucket _time span=5m | stats count by user, src_ip, _time | where count>10',
 '["brute-force","auth","detection"]'),

('Authentication', 'Successful Logins After Failures',
 'Accounts that succeeded after multiple failures (possible credential stuffing)',
 'index=security sourcetype=auth | stats count(eval(action="failure")) as fails, count(eval(action="success")) as successes by user | where fails>5 AND successes>0',
 '["credential-stuffing","auth"]'),

('Network', 'Suspicious Outbound Connections',
 'Unusual outbound network connections to rare destinations',
 'index=network sourcetype=firewall direction=outbound | stats count by dest_ip, dest_port | where count<3 | sort -count',
 '["network","exfil","firewall"]'),

('Network', 'Port Scan Detection',
 'Hosts scanning many ports',
 'index=network sourcetype=firewall | stats dc(dest_port) as unique_ports by src_ip | where unique_ports>50 | sort -unique_ports',
 '["portscan","network","recon"]'),

('Network', 'DNS Exfiltration Indicators',
 'Anomalously long DNS query names (possible tunneling)',
 'index=network sourcetype=dns | eval qlen=len(query) | where qlen>50 | stats count, avg(qlen) by src_ip | sort -count',
 '["dns","exfil","tunneling"]'),

('Privilege', 'Privilege Escalation Events',
 'Users granted elevated privileges',
 'index=security sourcetype=syslog (sudo OR "privilege escalation" OR "su -") | stats count by user, host | sort -count',
 '["privesc","sudo","admin"]'),

('Privilege', 'Admin Account Usage',
 'All actions performed by admin accounts',
 'index=security user IN ("admin","root","Administrator") | stats count by user, action, host | sort -_time',
 '["admin","privileged-access"]'),

('Malware', 'Suspicious Process Execution',
 'Unusual or suspicious process names',
 'index=endpoint sourcetype=sysmon EventCode=1 | stats count by Image, ParentImage, User | where count<5 | sort -count',
 '["malware","process","endpoint"]'),

('Malware', 'PowerShell Encoded Commands',
 'PowerShell with encoded/obfuscated commands',
 'index=endpoint sourcetype=sysmon EventCode=1 Image="*powershell*" CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*" | table _time, User, CommandLine, host',
 '["powershell","obfuscation","malware"]'),

('Data', 'Large Data Transfers',
 'Unusually large outbound data transfers',
 'index=network sourcetype=firewall direction=outbound | stats sum(bytes_out) as total_bytes by src_ip, dest_ip | where total_bytes>1073741824 | sort -total_bytes',
 '["data-loss","exfil","dlp"]'),

('Lateral Movement', 'Lateral Movement via SMB',
 'SMB connections between internal hosts',
 'index=network sourcetype=firewall dest_port=445 | stats dc(dest_ip) as targets by src_ip | where targets>3 | sort -targets',
 '["lateral-movement","smb","worm"]'),

('Compliance', 'After-Hours Access',
 'System access outside business hours (before 7am or after 8pm)',
 'index=security sourcetype=auth action=success | eval hour=strftime(_time,"%H") | where hour<7 OR hour>20 | stats count by user, src_ip | sort -count',
 '["compliance","after-hours","insider"]'),

('Vulnerability', 'Log4j Exploitation Attempts',
 'JNDI strings in HTTP requests (Log4Shell)',
 'index=web sourcetype=access_combined | search uri_query="*jndi*" OR uri_query="*ldap*" OR request="*${jndi*" | stats count by src_ip, uri_query | sort -count',
 '["log4j","log4shell","cve","web"]')

ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user_id
ON password_reset_tokens(user_id);

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_token_hash
ON password_reset_tokens(token_hash);

-- ============================================================
-- MIGRATION: add account-lockout columns to users
-- (safe to run multiple times — IF NOT EXISTS guard)
-- ============================================================
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS locked_until    TIMESTAMPTZ NULL;
