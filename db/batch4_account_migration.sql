-- ============================================================
-- Silk Route Batch 4: account, student profiles and settings
--
-- Additive and repeatable: safe to run more than once.
-- It never drops, truncates or recreates a table, and it does not
-- change any existing row. Run AFTER db/batch3_auth_migration.sql.
--
--   psql -U postgres -d campus_marketplace -f db/batch4_account_migration.sql
-- ============================================================

BEGIN;

-- ------------------------------------------------------------
-- 1. Profile fields and account state on users
--    (all nullable or with a constant default, so existing rows are untouched)
-- ------------------------------------------------------------
ALTER TABLE users ADD COLUMN IF NOT EXISTS bio VARCHAR(280);
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url VARCHAR(500);
ALTER TABLE users ADD COLUMN IF NOT EXISTS cover_url VARCHAR(500);

-- Bumped on password change / reset / "log out other devices".
-- A browser whose session holds an older number is logged out.
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INT NOT NULL DEFAULT 0;

-- Set ONLY by self-service deactivation. An account switched off by an
-- administrator (is_active = FALSE with no deactivated_at) cannot
-- reactivate itself by logging in.
ALTER TABLE users ADD COLUMN IF NOT EXISTS deactivated_at TIMESTAMP;

-- ------------------------------------------------------------
-- 2. Per-user settings. A missing row means "all defaults";
--    rows are created the first time a user saves a setting.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_settings (
    user_id INT PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    -- NULL = not chosen yet (the browser's own saved choice is used)
    theme VARCHAR(10)
        CONSTRAINT chk_user_settings_theme CHECK (theme IN ('light', 'dark', 'system')),
    profile_visibility VARCHAR(10) NOT NULL DEFAULT 'public'
        CONSTRAINT chk_user_settings_visibility CHECK (profile_visibility IN ('public', 'students')),
    email_offer_received BOOLEAN NOT NULL DEFAULT TRUE,
    email_offer_decided BOOLEAN NOT NULL DEFAULT TRUE,
    email_new_message BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ------------------------------------------------------------
-- 3. Notification email log, one row per notification event.
--    event_key is UNIQUE, so the same event can never be emailed twice.
--    No email body or message text is stored.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notification_events (
    event_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    kind VARCHAR(20) NOT NULL
        CONSTRAINT chk_notification_kind CHECK (kind IN ('OFFER_RECEIVED', 'OFFER_DECIDED', 'NEW_MESSAGE')),
    event_key VARCHAR(120) NOT NULL,
    status VARCHAR(10) NOT NULL DEFAULT 'PENDING'
        CONSTRAINT chk_notification_status CHECK (status IN ('PENDING', 'SENT', 'FAILED')),
    error VARCHAR(255),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent_at TIMESTAMP,
    CONSTRAINT uq_notification_event_key UNIQUE (event_key)
);

CREATE INDEX IF NOT EXISTS idx_notification_events_user_created
    ON notification_events (user_id, created_at DESC);

COMMIT;

-- ------------------------------------------------------------
-- Read-only check (run after the migration):
--
--   SELECT column_name, data_type, is_nullable, column_default
--   FROM information_schema.columns
--   WHERE table_name = 'users'
--     AND column_name IN ('bio', 'avatar_url', 'cover_url', 'session_version', 'deactivated_at');
--
--   SELECT COUNT(*) FROM user_settings;        -- 0 right after the migration
--   SELECT COUNT(*) FROM notification_events;  -- 0 right after the migration
-- ------------------------------------------------------------
