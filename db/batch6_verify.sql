-- ============================================================
-- Silk Route Batch 6 verification. READ ONLY: changes nothing.
-- Run AFTER the migration:
--   psql -U postgres -d campus_marketplace -f db/batch6_verify.sql
-- Every line should say PASS. Send me the output if any says FAIL.
-- ============================================================
BEGIN TRANSACTION READ ONLY;

SELECT version() AS postgres_version;

WITH checks(check_name, ok) AS (VALUES
  -- new tables
  ('table user_follows',          to_regclass('user_follows') IS NOT NULL),
  ('table user_blocks',           to_regclass('user_blocks') IS NOT NULL),
  ('table user_reports',          to_regclass('user_reports') IS NOT NULL),
  ('table order_events',          to_regclass('order_events') IS NOT NULL),
  ('table media_files',           to_regclass('media_files') IS NOT NULL),
  ('table community_post_videos', to_regclass('community_post_videos') IS NOT NULL),
  ('table message_reactions',     to_regclass('message_reactions') IS NOT NULL),
  ('table message_attachments',   to_regclass('message_attachments') IS NOT NULL),
  -- new columns
  ('listings.expires_at',          EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'listings' AND column_name = 'expires_at')),
  ('orders.seller_confirmed_at',   EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'orders' AND column_name = 'seller_confirmed_at')),
  ('orders.buyer_confirmed_at',    EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'orders' AND column_name = 'buyer_confirmed_at')),
  ('community_posts.post_kind',    EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'community_posts' AND column_name = 'post_kind')),
  ('community_post_images.media_id', EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'community_post_images' AND column_name = 'media_id')),
  ('messages: kind, reply, share, edit, delete, delivered, read',
     (SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'messages'
       AND column_name IN ('kind', 'auto_text', 'reply_to_message_id', 'shared_post_id', 'edited_at', 'deleted_at', 'delivered_at', 'read_at', 'updated_at')) = 9),
  -- widened CHECK rules
  ('listings.status allows RENTED and EXPIRED',
     EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'listings'::regclass AND contype = 'c'
             AND pg_get_constraintdef(oid) LIKE '%RENTED%' AND pg_get_constraintdef(oid) LIKE '%EXPIRED%')),
  ('offers.status allows COMPLETED',
     EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'offers'::regclass AND contype = 'c'
             AND pg_get_constraintdef(oid) LIKE '%COMPLETED%')),
  ('notifications.kind allows FOLLOW and ORDER_COMPLETED',
     EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'notifications'::regclass AND contype = 'c'
             AND pg_get_constraintdef(oid) LIKE '%FOLLOW%' AND pg_get_constraintdef(oid) LIKE '%ORDER_COMPLETED%')),
  ('old listings.status values still allowed (AVAILABLE, RESERVED, SOLD, REMOVED)',
     EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'listings'::regclass AND contype = 'c'
             AND pg_get_constraintdef(oid) LIKE '%AVAILABLE%' AND pg_get_constraintdef(oid) LIKE '%RESERVED%'
             AND pg_get_constraintdef(oid) LIKE '%''SOLD''%' AND pg_get_constraintdef(oid) LIKE '%REMOVED%')),
  -- trigger functions carry the Batch 6 rules
  ('fn_validate_message_sender checks blocks', EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'fn_validate_message_sender' AND prosrc LIKE '%user_blocks%')),
  ('fn_prevent_self_conversation checks blocks', EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'fn_prevent_self_conversation' AND prosrc LIKE '%user_blocks%')),
  ('fn_validate_follow exists',                EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'fn_validate_follow')),
  ('trigger trg_validate_follow on user_follows', EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_validate_follow' AND tgrelid = 'user_follows'::regclass)),
  ('fn_validate_review requires COMPLETED',    EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'fn_validate_review' AND prosrc LIKE '%COMPLETED%')),
  -- indexes
  ('one accepted offer per listing (existing rule kept)',
     EXISTS (SELECT 1 FROM pg_indexes WHERE tablename = 'offers' AND indexdef ILIKE '%UNIQUE%' AND indexdef ILIKE '%ACCEPTED%')),
  ('one pending offer per buyer per listing (skipped only if duplicates existed)',
     to_regclass('uq_offers_one_pending_per_buyer') IS NOT NULL),
  ('chat file can belong to one message only', to_regclass('uq_message_attachments_media') IS NOT NULL),
  -- data
  ('no AVAILABLE listing without an expiry date', NOT EXISTS (SELECT 1 FROM listings WHERE status = 'AVAILABLE' AND expires_at IS NULL)),
  ('every order has a history entry',           NOT EXISTS (SELECT 1 FROM orders o WHERE NOT EXISTS (SELECT 1 FROM order_events e WHERE e.order_id = o.order_id))),
  ('no ACCEPTED offer left on a COMPLETED order',
     NOT EXISTS (SELECT 1 FROM offers ofr JOIN orders o ON o.offer_id = ofr.offer_id WHERE o.status = 'COMPLETED' AND ofr.status = 'ACCEPTED')),
  -- nothing older disappeared
  ('Batch 1-5 tables still there',
     to_regclass('users') IS NOT NULL AND to_regclass('listings') IS NOT NULL AND to_regclass('offers') IS NOT NULL
     AND to_regclass('orders') IS NOT NULL AND to_regclass('reviews') IS NOT NULL AND to_regclass('conversations') IS NOT NULL
     AND to_regclass('messages') IS NOT NULL AND to_regclass('saved_listings') IS NOT NULL AND to_regclass('user_settings') IS NOT NULL
     AND to_regclass('community_posts') IS NOT NULL AND to_regclass('notifications') IS NOT NULL)
)
SELECT CASE WHEN ok THEN 'PASS' ELSE 'FAIL' END AS result, check_name FROM checks;

-- Row counts, for your own before/after comparison (the migration deletes no rows)
SELECT (SELECT COUNT(*) FROM users) AS users, (SELECT COUNT(*) FROM listings) AS listings,
       (SELECT COUNT(*) FROM offers) AS offers, (SELECT COUNT(*) FROM orders) AS orders,
       (SELECT COUNT(*) FROM messages) AS messages, (SELECT COUNT(*) FROM community_posts) AS community_posts;

ROLLBACK;
