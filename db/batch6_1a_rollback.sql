-- ============================================================
-- Silk Route 6.1a ROLLBACK. Undoes db/batch6_1a_migration.sql.
-- Run only together with restoring the Batch 6 code (app.py etc.),
-- because 6.1 code writes REVIEW_RECEIVED and GENERAL.
--   psql -U postgres -d campus_marketplace -f db/batch6_1a_rollback.sql
-- REVIEW_RECEIVED notifications are deleted (they are only reminders;
-- the reviews themselves stay). It stops, changing nothing, if any
-- community post already uses the GENERAL category.
-- ============================================================
BEGIN;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM community_posts WHERE category = 'GENERAL') THEN
        RAISE EXCEPTION 'Some posts use the GENERAL category. Change them first (UPDATE community_posts SET category = ''DISCUSSION'' WHERE category = ''GENERAL''). Nothing was changed.';
    END IF;
END $$;
DROP INDEX IF EXISTS idx_community_posts_clips;
ALTER TABLE community_posts DROP CONSTRAINT IF EXISTS chk_community_post_category;
ALTER TABLE community_posts ADD CONSTRAINT chk_community_post_category CHECK (category IN (
    'DISCUSSION', 'QUESTION', 'ANNOUNCEMENT', 'ACADEMICS', 'RECOMMENDATION', 'EVENTS', 'LOST_FOUND'));
ALTER TABLE reviews DROP CONSTRAINT IF EXISTS chk_review_feedback;
DELETE FROM notifications WHERE kind = 'REVIEW_RECEIVED';
ALTER TABLE notifications DROP CONSTRAINT IF EXISTS chk_notifications_kind;
ALTER TABLE notifications ADD CONSTRAINT chk_notifications_kind CHECK (kind IN (
    'OFFER_RECEIVED', 'OFFER_ACCEPTED', 'OFFER_REJECTED', 'NEW_MESSAGE',
    'POST_COMMENT', 'COMMENT_REPLY', 'POST_LIKE', 'COMMENT_LIKE',
    'FOLLOW', 'OFFER_WITHDRAWN', 'ORDER_CONFIRMED', 'ORDER_COMPLETED', 'ORDER_CANCELLED',
    'MESSAGE_REACTION'));
ALTER TABLE users DROP COLUMN IF EXISTS is_demo;
COMMIT;
