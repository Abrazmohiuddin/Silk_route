-- ============================================================
-- Silk Route 6.1a verification. READ ONLY: changes nothing.
--   psql -U postgres -d campus_marketplace -f db/batch6_1a_verify.sql
-- Every line should say PASS.
-- ============================================================
BEGIN TRANSACTION READ ONLY;
WITH checks(check_name, ok) AS (VALUES
  ('users.is_demo exists',
     EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'is_demo')),
  ('only seed usernames are flagged as demo',
     NOT EXISTS (SELECT 1 FROM users WHERE is_demo AND user_name NOT IN
        ('admin_iust', 'aamir_cse', 'zoya_ece', 'bilal_me', 'sana_unverified', 'tariq_inactive'))),
  ('notification kind REVIEW_RECEIVED allowed',
     (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'chk_notifications_kind') LIKE '%REVIEW_RECEIVED%'),
  ('older notification kinds still allowed',
     (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'chk_notifications_kind') LIKE '%MESSAGE_REACTION%'),
  ('review feedback rule present (new reviews)',
     EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_review_feedback')),
  ('community category GENERAL allowed',
     (SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'chk_community_post_category') LIKE '%GENERAL%'),
  ('Clips index present', to_regclass('idx_community_posts_clips') IS NOT NULL),
  ('one direct chat per pair still enforced', to_regclass('uq_direct_conversation_pair') IS NOT NULL),
  ('no duplicate direct chats',
     NOT EXISTS (SELECT 1 FROM conversations WHERE listing_id IS NULL
                 GROUP BY LEAST(buyer_id, recipient_id), GREATEST(buyer_id, recipient_id) HAVING COUNT(*) > 1))
)
SELECT CASE WHEN ok THEN 'PASS' ELSE 'FAIL' END AS result, check_name FROM checks;

SELECT (SELECT COUNT(*) FROM users) AS users, (SELECT COUNT(*) FROM listings) AS listings,
       (SELECT COUNT(*) FROM conversations) AS conversations, (SELECT COUNT(*) FROM messages) AS messages,
       (SELECT COUNT(*) FROM reviews) AS reviews, (SELECT COUNT(*) FROM community_posts) AS community_posts;
ROLLBACK;
