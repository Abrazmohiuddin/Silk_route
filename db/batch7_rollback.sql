-- ============================================================
-- Silk Route Batch 7 rollback. Only if you go back to the 6.1 code.
--   psql -U postgres -d campus_marketplace -v ON_ERROR_STOP=1 -f db/batch7_rollback.sql
--
-- Removes what batch7_migration.sql added: the admin account, the admin
-- activity log, suspension history, sign-in counters and the admin
-- columns on listings and reports. Student accounts, listings, posts,
-- comments, Clips, messages, transactions, reviews and reports stay.
--
-- Kept on purpose:
--   * listing_reports.status and reviewed_at (old code ignores them).
--   * Students who are suspended stay switched off, and listings an admin
--     removed stay removed. The NOTICE lines below count them.
-- The activity log is deleted with its table. Take a backup first
-- (TESTING.md, step 1) if you want to keep it.
-- ============================================================
BEGIN;

DO $$
DECLARE s INT := 0; l INT := 0;
BEGIN
    IF to_regclass('user_suspensions') IS NOT NULL THEN
        SELECT COUNT(*) INTO s FROM user_suspensions WHERE lifted_at IS NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'listings' AND column_name = 'removed_by_admin_at') THEN
        EXECUTE 'SELECT COUNT(*) FROM listings WHERE status = ''REMOVED'' AND removed_by_admin_at IS NOT NULL' INTO l;
    END IF;
    RAISE NOTICE 'Students still suspended (stay switched off): %', s;
    RAISE NOTICE 'Listings removed by the admin (stay removed): %', l;
END $$;

ALTER TABLE listings DROP COLUMN IF EXISTS removed_by_admin;
ALTER TABLE listings DROP COLUMN IF EXISTS removed_by_admin_at;
ALTER TABLE listings DROP COLUMN IF EXISTS removed_prev_status;
ALTER TABLE listing_reports DROP COLUMN IF EXISTS reviewed_by_admin;
ALTER TABLE listing_reports DROP COLUMN IF EXISTS decision_note;
ALTER TABLE community_reports DROP COLUMN IF EXISTS reviewed_by_admin;
ALTER TABLE community_reports DROP COLUMN IF EXISTS decision_note;
ALTER TABLE user_reports DROP COLUMN IF EXISTS reviewed_by_admin;
ALTER TABLE user_reports DROP COLUMN IF EXISTS decision_note;
DROP INDEX IF EXISTS idx_listing_reports_status;

DROP TABLE IF EXISTS user_suspensions;
DROP TABLE IF EXISTS admin_audit_log;      -- DROP works; the table only refuses UPDATE/DELETE/TRUNCATE
DROP TABLE IF EXISTS platform_admins;
DROP FUNCTION IF EXISTS fn_admin_audit_append_only();
DROP FUNCTION IF EXISTS fn_keep_one_platform_admin();
DROP TABLE IF EXISTS auth_attempts;

COMMIT;
