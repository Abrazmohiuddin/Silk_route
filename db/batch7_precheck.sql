-- ============================================================
-- Silk Route Batch 7 precheck. READ ONLY: changes nothing.
--   psql -U postgres -d campus_marketplace -f db/batch7_precheck.sql
-- Run it before the migration. If any line says STOP, don't migrate:
-- send the output instead.
-- ============================================================
BEGIN TRANSACTION READ ONLY;

SELECT version() AS postgres_version;

WITH checks(check_name, ok) AS (VALUES
  ('6.1A installed (users.is_demo exists)',
     EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
             AND table_name = 'users' AND column_name = 'is_demo')),
  ('listing_reports table exists', to_regclass('listing_reports') IS NOT NULL),
  ('listing_reports has report_id',
     EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
             AND table_name = 'listing_reports' AND column_name = 'report_id')),
  ('listing_reports has listing_id, reporter_id, reason',
     (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema()
      AND table_name = 'listing_reports' AND column_name IN ('listing_id', 'reporter_id', 'reason')) = 3),
  ('user_reports and community_reports exist (Batch 6)',
     to_regclass('user_reports') IS NOT NULL AND to_regclass('community_reports') IS NOT NULL),
  ('listing_reports.status (if any) only has known values',
     NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()
                 AND table_name = 'listing_reports' AND column_name = 'status')
     OR (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema()
         AND table_name = 'listing_reports' AND column_name = 'status' AND data_type LIKE 'character%') = 1)
)
SELECT CASE WHEN ok THEN 'OK' ELSE 'STOP' END AS result, check_name FROM checks;

-- The real listing_reports table (it was added by hand, so we look instead of assuming)
SELECT column_name, data_type, character_maximum_length AS max_len, is_nullable, column_default
FROM information_schema.columns
WHERE table_schema = current_schema() AND table_name = 'listing_reports'
ORDER BY ordinal_position;

SELECT conname AS constraint_name, pg_get_constraintdef(oid) AS definition
FROM pg_constraint WHERE conrelid = to_regclass('listing_reports') ORDER BY conname;

SELECT tgname AS trigger_on_listing_reports FROM pg_trigger
WHERE tgrelid = to_regclass('listing_reports') AND NOT tgisinternal;

-- Batch 7 pieces already present? (all "no" on a first install)
SELECT t AS batch7_table, CASE WHEN to_regclass(t) IS NULL THEN 'no' ELSE 'already there' END AS present
FROM unnest(ARRAY['auth_attempts', 'platform_admins', 'admin_audit_log', 'user_suspensions']) AS t;

-- Old-style admin accounts in the student table. They do NOT become Global Admins.
SELECT user_id, user_name, role FROM users WHERE role = 'ADMIN' ORDER BY user_id;

-- Counts to compare after install (nothing should go down)
SELECT (SELECT COUNT(*) FROM users) AS users, (SELECT COUNT(*) FROM listings) AS listings,
       (SELECT COUNT(*) FROM community_posts) AS community_posts,
       (SELECT COUNT(*) FROM community_comments) AS comments,
       (SELECT COUNT(*) FROM orders) AS transactions,
       (SELECT COUNT(*) FROM listing_reports) AS listing_reports,
       (SELECT COUNT(*) FROM user_reports) AS user_reports,
       (SELECT COUNT(*) FROM community_reports) AS community_reports;
ROLLBACK;
