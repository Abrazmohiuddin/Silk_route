-- ============================================================
-- Silk Route Batch 7 verification. READ ONLY: changes nothing.
--   psql -U postgres -d campus_marketplace -f db/batch7_verify.sql
-- Every line should say PASS.
-- ============================================================
BEGIN TRANSACTION READ ONLY;
WITH checks(check_name, ok) AS (VALUES
  ('auth_attempts table present', to_regclass('auth_attempts') IS NOT NULL),
  ('auth_attempts allows ADMIN_LOGIN_FAIL',
     (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'chk_auth_attempt_kind') LIKE '%ADMIN_LOGIN_FAIL%'),
  ('platform_admins table present', to_regclass('platform_admins') IS NOT NULL),
  ('admin email unique', to_regclass('uq_platform_admin_email') IS NOT NULL),
  ('last-admin protection trigger present',
     EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_keep_one_platform_admin')),
  ('admin activity log present', to_regclass('admin_audit_log') IS NOT NULL),
  ('activity log refuses edits and deletes',
     EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_admin_audit_no_change')),
  ('activity log refuses TRUNCATE',
     EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_admin_audit_no_truncate')),
  ('user_suspensions table present', to_regclass('user_suspensions') IS NOT NULL),
  ('one open suspension per student', to_regclass('uq_user_suspension_open') IS NOT NULL),
  ('listings remember admin removal',
     (SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'listings'
      AND column_name IN ('removed_by_admin_at', 'removed_by_admin', 'removed_prev_status')) = 3),
  ('listing_reports has status + decision columns',
     (SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'listing_reports'
      AND column_name IN ('status', 'reviewed_at', 'reviewed_by_admin', 'decision_note')) = 4),
  ('user and community reports have decision columns',
     (SELECT COUNT(*) FROM information_schema.columns WHERE table_name IN ('user_reports', 'community_reports')
      AND column_name IN ('reviewed_by_admin', 'decision_note')) = 4),
  ('existing listing reports start as OPEN or a known status',
     NOT EXISTS (SELECT 1 FROM listing_reports WHERE status NOT IN ('OPEN', 'REVIEWED', 'ACTIONED', 'DISMISSED'))),
  ('no student account was turned into a Global Admin',
     NOT EXISTS (SELECT 1 FROM platform_admins a JOIN users u ON lower(u.email) = a.email))
)
SELECT CASE WHEN ok THEN 'PASS' ELSE 'FAIL' END AS result, check_name FROM checks;

SELECT COUNT(*) AS global_admins, COUNT(*) FILTER (WHERE is_active) AS active_admins FROM platform_admins;
SELECT (SELECT COUNT(*) FROM users) AS users, (SELECT COUNT(*) FROM listings) AS listings,
       (SELECT COUNT(*) FROM community_posts) AS community_posts,
       (SELECT COUNT(*) FROM community_comments) AS comments,
       (SELECT COUNT(*) FROM orders) AS transactions,
       (SELECT COUNT(*) FROM listing_reports) AS listing_reports;
ROLLBACK;
