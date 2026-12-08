-- ============================================================
-- Silk Route 6.1a precheck. READ ONLY: changes nothing.
--   psql -U postgres -d campus_marketplace -f db/batch6_1a_precheck.sql
-- Send me a screenshot if any line says MISSING or CHECK.
-- ============================================================
BEGIN TRANSACTION READ ONLY;

SELECT version() AS postgres_version;

SELECT check_name, CASE WHEN ok THEN 'OK' ELSE 'MISSING' END AS result FROM (VALUES
  ('Batch 6: media_files table',      to_regclass('media_files') IS NOT NULL),
  ('Batch 6: order_events table',     to_regclass('order_events') IS NOT NULL),
  ('Batch 5: one direct chat per pair (uq_direct_conversation_pair)', to_regclass('uq_direct_conversation_pair') IS NOT NULL),
  ('reviews: one per person per order (uq_order_reviewer)',
     EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'uq_order_reviewer'))
) AS t(check_name, ok);

-- Already applied? ("no" before the first run)
SELECT 'users.is_demo' AS item,
       CASE WHEN EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'is_demo')
            THEN 'yes (already there)' ELSE 'no' END AS exists_now;

-- Direct chats per pair: must be 0 rows (the unique index guarantees it)
SELECT LEAST(buyer_id, recipient_id) AS user_a, GREATEST(buyer_id, recipient_id) AS user_b, COUNT(*) AS chats
FROM conversations WHERE listing_id IS NULL
GROUP BY 1, 2 HAVING COUNT(*) > 1;

-- People who share the same full name (CHECK: this is what makes two chats look alike)
SELECT LOWER(full_name) AS same_name, COUNT(*) AS accounts, string_agg(user_name, ', ' ORDER BY user_id) AS usernames
FROM users GROUP BY LOWER(full_name) HAVING COUNT(*) > 1;

-- Existing reviews without written feedback (kept as they are; new ones need text)
SELECT COUNT(*) AS reviews_without_text FROM reviews WHERE comment IS NULL OR char_length(btrim(comment)) < 10;

-- Demo accounts that will be flagged
SELECT user_id, user_name, full_name FROM users
WHERE user_name IN ('admin_iust', 'aamir_cse', 'zoya_ece', 'bilal_me', 'sana_unverified', 'tariq_inactive')
ORDER BY user_id;

ROLLBACK;
