-- ============================================================
-- Silk Route Batch 7 migration: sign-in protection + Global Admin
--   psql -U postgres -d campus_marketplace -v ON_ERROR_STOP=1 -f db/batch7_migration.sql
--
-- Only adds things. Safe to run more than once. No student data is changed
-- or deleted. One CHECK rule (listing status history) is not touched.
--
--   1. auth_attempts      counters for failed logins, sign-ups, reset requests
--                         and code resends (keyed hashes only, never an IP
--                         address or email in clear)
--   2. platform_admins    the Global Admin account(s), separate from students
--                         (no university email rule). The database refuses to
--                         switch off or delete the last active admin.
--   3. admin_audit_log    every admin action; the database refuses UPDATE,
--                         DELETE and TRUNCATE on it
--   4. user_suspensions   suspension history (who, why, when, when lifted)
--   5. listings           remember who removed a listing and its old status
--   6. reports            decision note + reviewing admin on all report tables;
--                         listing_reports gets a status like the others
-- Rollback: db/batch7_rollback.sql
-- ============================================================
BEGIN;

-- 0. Preconditions
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'is_demo') THEN
        RAISE EXCEPTION 'Batch 6.1A migration not applied (users.is_demo missing). Nothing was changed.';
    END IF;
    IF to_regclass('listing_reports') IS NULL THEN
        RAISE EXCEPTION 'listing_reports table not found. Send the precheck output. Nothing was changed.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = current_schema() AND table_name = 'listing_reports' AND column_name = 'report_id') THEN
        RAISE EXCEPTION 'listing_reports has no report_id column. Send the precheck output. Nothing was changed.';
    END IF;
END $$;

-- 1. auth_attempts --------------------------------------------------------
CREATE TABLE IF NOT EXISTS auth_attempts (
    attempt_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind VARCHAR(20) NOT NULL,
    ip_hash CHAR(64) NOT NULL,
    subject_hash CHAR(64),
    created_at TIMESTAMP NOT NULL DEFAULT LOCALTIMESTAMP
);
ALTER TABLE auth_attempts DROP CONSTRAINT IF EXISTS chk_auth_attempt_kind;
ALTER TABLE auth_attempts ADD CONSTRAINT chk_auth_attempt_kind
    CHECK (kind IN ('LOGIN_FAIL', 'REGISTER', 'RESET_REQUEST', 'RESEND', 'ADMIN_LOGIN_FAIL'));
CREATE INDEX IF NOT EXISTS idx_auth_attempts_ip ON auth_attempts (kind, ip_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_auth_attempts_subject ON auth_attempts (kind, subject_hash, created_at)
    WHERE subject_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_auth_attempts_created ON auth_attempts (created_at);

-- 2. platform_admins ------------------------------------------------------
CREATE TABLE IF NOT EXISTS platform_admins (
    admin_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    display_name VARCHAR(100) NOT NULL DEFAULT 'Global Admin',
    password_hash VARCHAR(255) NOT NULL,
    -- GLOBAL only in this release; kept as a column so other scopes can be added later
    scope VARCHAR(20) NOT NULL DEFAULT 'GLOBAL' CONSTRAINT chk_platform_admin_scope CHECK (scope = 'GLOBAL'),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    session_version INT NOT NULL DEFAULT 0,
    created_at TIMESTAMP NOT NULL DEFAULT LOCALTIMESTAMP,
    last_login_at TIMESTAMP,
    password_changed_at TIMESTAMP,
    CONSTRAINT chk_platform_admin_email CHECK (email = LOWER(email) AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$')
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_platform_admin_email ON platform_admins (email);

CREATE OR REPLACE FUNCTION fn_keep_one_platform_admin() RETURNS trigger AS $$
BEGIN
    IF OLD.is_active AND (TG_OP = 'DELETE' OR NOT NEW.is_active) THEN
        IF NOT EXISTS (SELECT 1 FROM platform_admins WHERE is_active AND admin_id <> OLD.admin_id) THEN
            RAISE EXCEPTION 'Silk Route must keep at least one active Global Admin.';
        END IF;
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_keep_one_platform_admin ON platform_admins;
CREATE TRIGGER trg_keep_one_platform_admin
    BEFORE UPDATE OR DELETE ON platform_admins
    FOR EACH ROW EXECUTE FUNCTION fn_keep_one_platform_admin();

-- 3. admin_audit_log ------------------------------------------------------
CREATE TABLE IF NOT EXISTS admin_audit_log (
    log_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    admin_id INT REFERENCES platform_admins(admin_id) ON DELETE RESTRICT,
    action VARCHAR(40) NOT NULL,
    target_type VARCHAR(20),
    target_id INT,
    target_label VARCHAR(200),
    reason VARCHAR(500),
    details JSONB,
    created_at TIMESTAMP NOT NULL DEFAULT LOCALTIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_admin_audit_target ON admin_audit_log (target_type, target_id);

CREATE OR REPLACE FUNCTION fn_admin_audit_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'The admin activity log can''t be changed or deleted.';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS trg_admin_audit_no_change ON admin_audit_log;
CREATE TRIGGER trg_admin_audit_no_change
    BEFORE UPDATE OR DELETE ON admin_audit_log
    FOR EACH ROW EXECUTE FUNCTION fn_admin_audit_append_only();
DROP TRIGGER IF EXISTS trg_admin_audit_no_truncate ON admin_audit_log;
CREATE TRIGGER trg_admin_audit_no_truncate
    BEFORE TRUNCATE ON admin_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION fn_admin_audit_append_only();

-- 4. user_suspensions -----------------------------------------------------
CREATE TABLE IF NOT EXISTS user_suspensions (
    suspension_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    reason VARCHAR(500) NOT NULL,
    suspended_by INT REFERENCES platform_admins(admin_id) ON DELETE SET NULL,
    suspended_at TIMESTAMP NOT NULL DEFAULT LOCALTIMESTAMP,
    lifted_at TIMESTAMP,
    lifted_by INT REFERENCES platform_admins(admin_id) ON DELETE SET NULL,
    lift_reason VARCHAR(500)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_suspension_open ON user_suspensions (user_id) WHERE lifted_at IS NULL;

-- 5. listings: admin removal ---------------------------------------------
ALTER TABLE listings ADD COLUMN IF NOT EXISTS removed_by_admin_at TIMESTAMP;
ALTER TABLE listings ADD COLUMN IF NOT EXISTS removed_by_admin INT REFERENCES platform_admins(admin_id) ON DELETE SET NULL;
ALTER TABLE listings ADD COLUMN IF NOT EXISTS removed_prev_status VARCHAR(20);

-- 6. reports: status for listing_reports, decision note everywhere --------
ALTER TABLE listing_reports ADD COLUMN IF NOT EXISTS status VARCHAR(10) NOT NULL DEFAULT 'OPEN';
ALTER TABLE listing_reports ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMP;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_listing_report_status') THEN
        IF EXISTS (SELECT 1 FROM listing_reports WHERE status NOT IN ('OPEN', 'REVIEWED', 'ACTIONED', 'DISMISSED')) THEN
            RAISE EXCEPTION 'listing_reports.status has values other than OPEN/REVIEWED/ACTIONED/DISMISSED. Send the precheck output. Nothing was changed.';
        END IF;
        ALTER TABLE listing_reports ADD CONSTRAINT chk_listing_report_status
            CHECK (status IN ('OPEN', 'REVIEWED', 'ACTIONED', 'DISMISSED'));
    END IF;
END $$;
ALTER TABLE listing_reports ADD COLUMN IF NOT EXISTS reviewed_by_admin INT REFERENCES platform_admins(admin_id) ON DELETE SET NULL;
ALTER TABLE listing_reports ADD COLUMN IF NOT EXISTS decision_note VARCHAR(500);
ALTER TABLE community_reports ADD COLUMN IF NOT EXISTS reviewed_by_admin INT REFERENCES platform_admins(admin_id) ON DELETE SET NULL;
ALTER TABLE community_reports ADD COLUMN IF NOT EXISTS decision_note VARCHAR(500);
ALTER TABLE user_reports ADD COLUMN IF NOT EXISTS reviewed_by_admin INT REFERENCES platform_admins(admin_id) ON DELETE SET NULL;
ALTER TABLE user_reports ADD COLUMN IF NOT EXISTS decision_note VARCHAR(500);
CREATE INDEX IF NOT EXISTS idx_listing_reports_status ON listing_reports (status, created_at DESC);

COMMIT;
