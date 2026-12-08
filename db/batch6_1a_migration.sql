-- ============================================================
-- Silk Route 6.1a migration (Stage 1: stabilization)
--   psql -U postgres -d campus_marketplace -f db/batch6_1a_migration.sql
--
-- Additive and safe to run more than once. Nothing is dropped
-- except three CHECK constraints that are re-created wider in the
-- same transaction (every existing row already satisfies them).
-- No row is deleted. Conversations and messages are not touched.
--
--   1. users.is_demo           flag for the demo accounts from seed.sql
--   2. notifications.kind      + REVIEW_RECEIVED
--   3. reviews                 written feedback required for NEW reviews
--                              (NOT VALID: existing reviews are kept as they are)
--   4. community_posts.category + GENERAL
--   5. index for the Clips feed
-- Rollback: db/batch6_1a_rollback.sql
-- ============================================================
BEGIN;

-- 0. Preconditions: Batch 6 must already be applied
DO $$
BEGIN
    IF to_regclass('media_files') IS NULL OR to_regclass('order_events') IS NULL
       OR to_regclass('community_posts') IS NULL OR to_regclass('notifications') IS NULL THEN
        RAISE EXCEPTION 'Batch 6 migration not applied. Run db/batch6_social_media_migration.sql first. Nothing was changed.';
    END IF;
END $$;

-- 1. Demo accounts: marked by exact username only (the accounts created by
--    db/seed.sql). Nothing else changes for them in 6.1.
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE users SET is_demo = TRUE
WHERE user_name IN ('admin_iust', 'aamir_cse', 'zoya_ece', 'bilal_me', 'sana_unverified', 'tariq_inactive')
  AND is_demo = FALSE;

-- 2. Notification kinds: + REVIEW_RECEIVED
ALTER TABLE notifications DROP CONSTRAINT IF EXISTS chk_notifications_kind;
ALTER TABLE notifications ADD CONSTRAINT chk_notifications_kind CHECK (kind IN (
    'OFFER_RECEIVED', 'OFFER_ACCEPTED', 'OFFER_REJECTED', 'NEW_MESSAGE',
    'POST_COMMENT', 'COMMENT_REPLY', 'POST_LIKE', 'COMMENT_LIKE',
    'FOLLOW', 'OFFER_WITHDRAWN', 'ORDER_CONFIRMED', 'ORDER_COMPLETED', 'ORDER_CANCELLED',
    'MESSAGE_REACTION', 'REVIEW_RECEIVED'));

-- 3. Reviews: a star rating AND written feedback (10-1000 characters).
--    NOT VALID = checked for new and changed rows only; existing reviews stay.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_review_feedback'
                   AND conrelid = 'reviews'::regclass) THEN
        ALTER TABLE reviews ADD CONSTRAINT chk_review_feedback
            CHECK (comment IS NOT NULL AND char_length(btrim(comment)) BETWEEN 10 AND 1000) NOT VALID;
    END IF;
END $$;

-- 4. Community categories: + GENERAL (existing codes unchanged)
ALTER TABLE community_posts DROP CONSTRAINT IF EXISTS chk_community_post_category;
ALTER TABLE community_posts ADD CONSTRAINT chk_community_post_category CHECK (category IN (
    'GENERAL', 'DISCUSSION', 'QUESTION', 'ANNOUNCEMENT', 'ACADEMICS', 'RECOMMENDATION',
    'EVENTS', 'LOST_FOUND'));

-- 5. Clips feed (post_kind stays 'SHORT' in the database)
CREATE INDEX IF NOT EXISTS idx_community_posts_clips
    ON community_posts (created_at DESC, post_id DESC)
    WHERE post_kind = 'SHORT' AND deleted_at IS NULL;

COMMIT;
