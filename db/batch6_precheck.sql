-- ============================================================
-- Silk Route Batch 6 precheck. READ ONLY: changes nothing.
--   psql -U postgres -d campus_marketplace -f db/batch6_precheck.sql
-- Send me the whole output if any line says MISSING or WARN.
-- ============================================================
BEGIN TRANSACTION READ ONLY;

SELECT version() AS postgres_version;

SELECT check_name, CASE WHEN ok THEN 'OK' ELSE 'MISSING' END AS result FROM (VALUES
  ('Batch 3: email_otps.purpose',
     EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'email_otps' AND column_name = 'purpose')),
  ('Batch 4: user_settings table',          to_regclass('user_settings') IS NOT NULL),
  ('Batch 4: notification_events table',    to_regclass('notification_events') IS NOT NULL),
  ('Batch 5: community_posts table',        to_regclass('community_posts') IS NOT NULL),
  ('Batch 5: notifications table',          to_regclass('notifications') IS NOT NULL),
  ('Batch 5: conversations.recipient_id',
     EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'conversations' AND column_name = 'recipient_id')),
  ('saved_listings table',                  to_regclass('saved_listings') IS NOT NULL),
  ('listing_reports table',                 to_regclass('listing_reports') IS NOT NULL)
) AS t(check_name, ok);

-- Already applied? (all "no" before the first run)
SELECT object_name, CASE WHEN to_regclass(object_name) IS NULL THEN 'no' ELSE 'yes (already there)' END AS exists_now
FROM (VALUES ('user_follows'), ('user_blocks'), ('user_reports'), ('order_events'),
             ('media_files'), ('community_post_videos'), ('message_reactions'), ('message_attachments')) v(object_name);

-- Buyer/listing pairs that already have several PENDING offers.
-- 0 = the one-pending-offer index will be created. More than 0 = it is skipped
-- with a NOTICE (nothing fails; the app still blocks new duplicates).
SELECT COUNT(*) AS duplicate_pending_offer_pairs,
       CASE WHEN COUNT(*) = 0 THEN 'OK' ELSE 'WARN: index will be skipped' END AS result
FROM (SELECT listing_id, buyer_id FROM offers WHERE status = 'PENDING'
      GROUP BY listing_id, buyer_id HAVING COUNT(*) > 1) d;

-- Rows the migration will touch (it only adds history rows and moves
-- ACCEPTED offers of COMPLETED orders to COMPLETED).
SELECT (SELECT COUNT(*) FROM orders) AS orders_total,
       (SELECT COUNT(*) FROM orders WHERE status = 'COMPLETED') AS orders_completed,
       (SELECT COUNT(*) FROM offers ofr JOIN orders o ON o.offer_id = ofr.offer_id
         WHERE o.status = 'COMPLETED' AND ofr.status = 'ACCEPTED') AS offers_to_mark_completed;

-- Reviews on orders that are not COMPLETED. The stricter review rule only
-- checks NEW reviews; these existing rows stay as they are.
SELECT COUNT(*) AS reviews_on_non_completed_orders
FROM reviews r JOIN orders o ON o.order_id = r.order_id
WHERE o.status <> 'COMPLETED';

-- The CHECK rules the migration widens (shown so you can compare later)
SELECT conrelid::regclass AS table_name, conname, pg_get_constraintdef(oid) AS definition
FROM pg_constraint
WHERE contype = 'c' AND conrelid IN (to_regclass('listings'), to_regclass('offers'), to_regclass('notifications'))
ORDER BY 1, 2;

-- Trigger functions the migration replaces (CREATE OR REPLACE)
SELECT proname AS function_name FROM pg_proc
WHERE proname IN ('fn_sync_order_status', 'fn_validate_review', 'fn_prevent_self_conversation', 'fn_validate_message_sender')
ORDER BY 1;

ROLLBACK;
