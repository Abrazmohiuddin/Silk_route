-- ============================================================
-- Silk Route Batch 5: community, direct messages, in-app notifications
--
-- Additive and repeatable: safe to run more than once.
-- It never drops, truncates or recreates a table and never deletes a row.
-- Run AFTER db/batch3_auth_migration.sql and db/batch4_account_migration.sql.
--
--   psql -U postgres -d campus_marketplace -v ON_ERROR_STOP=1 -f db/batch5_community_migration.sql
--
-- What it does (full list at the bottom of TESTING.md):
--   * 8 new tables: community_posts, community_post_images,
--     community_comments, community_post_likes, community_comment_likes,
--     community_saved_posts, community_reports, notifications
--   * conversations: listing_id becomes nullable, new nullable column
--     recipient_id, CHECK chk_conversation_kind, unique index
--     uq_direct_conversation_pair (one direct conversation per pair)
--   * replaces 2 trigger FUNCTIONS (the triggers themselves are unchanged):
--     fn_prevent_self_conversation, fn_validate_message_sender
--   * indexes on messages and conversations for unread counts
--
-- Existing rows are not modified. Existing listing conversations keep
-- listing_id set and recipient_id NULL, which the new CHECK allows.
-- ============================================================

BEGIN;

-- ------------------------------------------------------------
-- 0. Pre-flight checks. Stops (and rolls back) with a clear message
--    instead of half-applying.
-- ------------------------------------------------------------
DO $$
DECLARE
    t TEXT;
    required_cols TEXT[];
    missing INT;
BEGIN
    -- Batch 3 and Batch 4 must already be applied
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = current_schema() AND table_name = 'email_otps' AND column_name = 'purpose') THEN
        RAISE EXCEPTION 'Batch 3 migration not applied (email_otps.purpose missing). Run db/batch3_auth_migration.sql first.';
    END IF;
    IF to_regclass('user_settings') IS NULL OR to_regclass('notification_events') IS NULL
       OR NOT EXISTS (SELECT 1 FROM information_schema.columns
                      WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'deactivated_at') THEN
        RAISE EXCEPTION 'Batch 4 migration not applied (user_settings / notification_events / users.deactivated_at missing). Run db/batch4_account_migration.sql first.';
    END IF;

    -- A table with one of our names that is NOT ours would be silently skipped
    -- by CREATE TABLE IF NOT EXISTS. Refuse instead.
    FOREACH t IN ARRAY ARRAY['community_posts', 'community_post_images', 'community_comments',
                             'community_post_likes', 'community_comment_likes', 'community_saved_posts',
                             'community_reports', 'notifications'] LOOP
        IF to_regclass(t) IS NOT NULL THEN
            required_cols := CASE t
                WHEN 'community_posts' THEN ARRAY['post_id', 'author_id', 'category', 'title', 'body', 'deleted_at', 'hidden_at']
                WHEN 'community_post_images' THEN ARRAY['image_id', 'post_id', 'image_url', 'position']
                WHEN 'community_comments' THEN ARRAY['comment_id', 'post_id', 'author_id', 'parent_comment_id', 'body', 'deleted_at', 'hidden_at']
                WHEN 'community_post_likes' THEN ARRAY['post_id', 'user_id', 'created_at']
                WHEN 'community_comment_likes' THEN ARRAY['comment_id', 'user_id', 'created_at']
                WHEN 'community_saved_posts' THEN ARRAY['post_id', 'user_id', 'created_at']
                WHEN 'community_reports' THEN ARRAY['report_id', 'reporter_id', 'post_id', 'comment_id', 'reason', 'status']
                WHEN 'notifications' THEN ARRAY['notification_id', 'user_id', 'actor_id', 'kind', 'dedupe_key', 'is_read']
            END;
            SELECT COUNT(*) INTO missing
            FROM unnest(required_cols) c
            WHERE NOT EXISTS (SELECT 1 FROM information_schema.columns
                              WHERE table_schema = current_schema() AND table_name = t AND column_name = c);
            IF missing > 0 THEN
                RAISE EXCEPTION 'A table named % already exists but is not the Batch 5 table (% expected columns missing). Nothing was changed.', t, missing;
            END IF;
        END IF;
    END LOOP;
END $$;

-- ------------------------------------------------------------
-- 1. Community posts
--    Soft delete (deleted_at) and moderator hide (hidden_at) keep
--    threads, likes and reports intact. Counts are never stored.
--    No university column: a post belongs to its author's university,
--    which (like everywhere else in Silk Route) follows from the
--    author's verified email domain.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS community_posts (
    post_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    author_id INT NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    category VARCHAR(20) NOT NULL
        CONSTRAINT chk_community_post_category CHECK (category IN (
            'DISCUSSION', 'QUESTION', 'ANNOUNCEMENT', 'ACADEMICS',
            'RECOMMENDATION', 'EVENTS', 'LOST_FOUND')),
    title VARCHAR(150) NOT NULL
        CONSTRAINT chk_community_post_title CHECK (char_length(btrim(title)) >= 3),
    body TEXT NOT NULL DEFAULT ''
        CONSTRAINT chk_community_post_body CHECK (char_length(body) <= 5000),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP,
    deleted_at TIMESTAMP,
    hidden_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_community_posts_feed
    ON community_posts (created_at DESC, post_id DESC)
    WHERE deleted_at IS NULL AND hidden_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_community_posts_category
    ON community_posts (category, created_at DESC)
    WHERE deleted_at IS NULL AND hidden_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_community_posts_author
    ON community_posts (author_id, created_at DESC);

-- ------------------------------------------------------------
-- 2. Post images (up to 4 per post, enforced by the app)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS community_post_images (
    image_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    post_id INT NOT NULL REFERENCES community_posts(post_id) ON DELETE CASCADE,
    image_url VARCHAR(500) NOT NULL,
    position SMALLINT NOT NULL DEFAULT 0
        CONSTRAINT chk_community_image_position CHECK (position BETWEEN 0 AND 9),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_community_post_images_post
    ON community_post_images (post_id, position);

-- ------------------------------------------------------------
-- 3. Comments, with replies one level deep
--    (a reply's parent must be a top-level comment on the same post;
--    enforced by the app).
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS community_comments (
    comment_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    post_id INT NOT NULL REFERENCES community_posts(post_id) ON DELETE CASCADE,
    author_id INT NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    parent_comment_id INT REFERENCES community_comments(comment_id) ON DELETE CASCADE,
    body VARCHAR(2000) NOT NULL
        CONSTRAINT chk_community_comment_body CHECK (char_length(btrim(body)) >= 1),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP,
    deleted_at TIMESTAMP,
    hidden_at TIMESTAMP,
    CONSTRAINT chk_community_comment_not_own_parent CHECK (parent_comment_id IS NULL OR parent_comment_id <> comment_id)
);

CREATE INDEX IF NOT EXISTS idx_community_comments_post
    ON community_comments (post_id, created_at, comment_id);
CREATE INDEX IF NOT EXISTS idx_community_comments_parent
    ON community_comments (parent_comment_id)
    WHERE parent_comment_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_community_comments_author
    ON community_comments (author_id, created_at DESC);

-- ------------------------------------------------------------
-- 4. Likes and saves: the primary key makes a duplicate impossible
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS community_post_likes (
    post_id INT NOT NULL REFERENCES community_posts(post_id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_community_post_likes PRIMARY KEY (post_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_community_post_likes_user
    ON community_post_likes (user_id);

CREATE TABLE IF NOT EXISTS community_comment_likes (
    comment_id INT NOT NULL REFERENCES community_comments(comment_id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_community_comment_likes PRIMARY KEY (comment_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_community_comment_likes_user
    ON community_comment_likes (user_id);

CREATE TABLE IF NOT EXISTS community_saved_posts (
    post_id INT NOT NULL REFERENCES community_posts(post_id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_community_saved_posts PRIMARY KEY (post_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_community_saved_posts_user
    ON community_saved_posts (user_id, created_at DESC);

-- ------------------------------------------------------------
-- 5. Reports on posts or comments (exactly one target per report;
--    one report per person per target)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS community_reports (
    report_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reporter_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    post_id INT REFERENCES community_posts(post_id) ON DELETE CASCADE,
    comment_id INT REFERENCES community_comments(comment_id) ON DELETE CASCADE,
    reason VARCHAR(30) NOT NULL
        CONSTRAINT chk_community_report_reason CHECK (reason IN (
            'SPAM', 'HARASSMENT', 'INAPPROPRIATE', 'SCAM', 'OTHER')),
    details VARCHAR(500),
    status VARCHAR(10) NOT NULL DEFAULT 'OPEN'
        CONSTRAINT chk_community_report_status CHECK (status IN ('OPEN', 'REVIEWED', 'ACTIONED', 'DISMISSED')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reviewed_by INT REFERENCES users(user_id) ON DELETE SET NULL,
    reviewed_at TIMESTAMP,
    CONSTRAINT chk_community_report_one_target CHECK (num_nonnulls(post_id, comment_id) = 1)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_community_report_post
    ON community_reports (post_id, reporter_id) WHERE post_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_community_report_comment
    ON community_reports (comment_id, reporter_id) WHERE comment_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_community_reports_status
    ON community_reports (status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_community_reports_reporter
    ON community_reports (reporter_id, created_at DESC);

-- ------------------------------------------------------------
-- 6. In-app notifications (separate from the Batch 4 email log
--    notification_events, which is not changed).
--    No message, comment or email text is stored: the page builds the
--    wording from the linked rows. dedupe_key is UNIQUE, so the same
--    event can never create two notifications.
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
    notification_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    actor_id INT REFERENCES users(user_id) ON DELETE SET NULL,
    kind VARCHAR(20) NOT NULL
        CONSTRAINT chk_notifications_kind CHECK (kind IN (
            'OFFER_RECEIVED', 'OFFER_ACCEPTED', 'OFFER_REJECTED', 'NEW_MESSAGE',
            'POST_COMMENT', 'COMMENT_REPLY', 'POST_LIKE', 'COMMENT_LIKE')),
    post_id INT REFERENCES community_posts(post_id) ON DELETE CASCADE,
    comment_id INT REFERENCES community_comments(comment_id) ON DELETE CASCADE,
    conversation_id INT REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    offer_id INT REFERENCES offers(offer_id) ON DELETE CASCADE,
    dedupe_key VARCHAR(120) NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    read_at TIMESTAMP,
    CONSTRAINT uq_notifications_dedupe_key UNIQUE (dedupe_key),
    CONSTRAINT chk_notifications_not_self CHECK (actor_id IS NULL OR actor_id <> user_id)
);

CREATE INDEX IF NOT EXISTS idx_notifications_user_created
    ON notifications (user_id, created_at DESC, notification_id DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_user_unread
    ON notifications (user_id) WHERE is_read = FALSE;
CREATE INDEX IF NOT EXISTS idx_notifications_conversation
    ON notifications (conversation_id) WHERE conversation_id IS NOT NULL;

-- ------------------------------------------------------------
-- 7. Direct conversations in the EXISTING conversations table
--
--    Listing conversation (every existing row):
--        listing_id set, recipient_id NULL; participants = buyer_id + the listing's seller
--    Direct conversation (new):
--        listing_id NULL, recipient_id set; participants = buyer_id (who started it) + recipient_id
--
--    The CHECK guarantees exactly two distinct participants for a direct
--    conversation; the unique index allows only one per pair, whoever
--    started it. UNIQUE (listing_id, buyer_id) still covers listing chats.
-- ------------------------------------------------------------
ALTER TABLE conversations ALTER COLUMN listing_id DROP NOT NULL;
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS recipient_id INT REFERENCES users(user_id) ON DELETE RESTRICT;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'chk_conversation_kind' AND conrelid = 'conversations'::regclass) THEN
        ALTER TABLE conversations
            ADD CONSTRAINT chk_conversation_kind CHECK (
                (listing_id IS NOT NULL AND recipient_id IS NULL)
                OR (listing_id IS NULL AND recipient_id IS NOT NULL AND recipient_id <> buyer_id)
            );
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_direct_conversation_pair
    ON conversations (LEAST(buyer_id, recipient_id), GREATEST(buyer_id, recipient_id))
    WHERE listing_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_conversations_buyer
    ON conversations (buyer_id);
CREATE INDEX IF NOT EXISTS idx_conversations_recipient
    ON conversations (recipient_id) WHERE recipient_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_conversation_sent
    ON messages (conversation_id, sent_at, message_id);
CREATE INDEX IF NOT EXISTS idx_messages_unread
    ON messages (conversation_id, sender_id) WHERE is_read = FALSE;

-- ------------------------------------------------------------
-- 8. Trigger functions, extended for direct conversations.
--    For listing conversations the checks and error messages are
--    exactly the same as in db/triggers_views.sql.
-- ------------------------------------------------------------
CREATE OR REPLACE FUNCTION fn_prevent_self_conversation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_seller_id INT;
    v_is_verified BOOLEAN;
    v_is_active BOOLEAN;
BEGIN
    IF NEW.listing_id IS NULL THEN
        -- Direct conversation
        IF NEW.recipient_id IS NULL THEN
            RAISE EXCEPTION 'A conversation needs a listing or a recipient.';
        END IF;
        IF NEW.recipient_id = NEW.buyer_id THEN
            RAISE EXCEPTION 'You cannot start a conversation with yourself.';
        END IF;
        SELECT is_verified, is_active INTO v_is_verified, v_is_active
        FROM users WHERE user_id = NEW.recipient_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'User (user_id: %) does not exist.', NEW.recipient_id;
        END IF;
        IF NOT v_is_verified OR NOT v_is_active THEN
            RAISE EXCEPTION 'This student can''t receive messages right now.';
        END IF;
        RETURN NEW;
    END IF;

    SELECT seller_id INTO v_seller_id
    FROM listings
    WHERE listing_id = NEW.listing_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Listing (listing_id: %) does not exist.', NEW.listing_id;
    END IF;

    IF v_seller_id = NEW.buyer_id THEN
        RAISE EXCEPTION 'Sellers cannot start a conversation on their own listing (listing_id: %).', NEW.listing_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION fn_validate_message_sender()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_buyer_id INT;
    v_seller_id INT;
    v_is_active BOOLEAN;
BEGIN
    NEW.content := TRIM(NEW.content);
    IF NEW.content = '' THEN
        RAISE EXCEPTION 'Message content cannot be empty.';
    END IF;

    -- v_seller_id = the other participant: the listing's seller for a
    -- listing conversation, recipient_id for a direct conversation.
    SELECT c.buyer_id, COALESCE(l.seller_id, c.recipient_id)
    INTO v_buyer_id, v_seller_id
    FROM conversations c
    LEFT JOIN listings l ON c.listing_id = l.listing_id
    WHERE c.conversation_id = NEW.conversation_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Conversation (conversation_id: %) does not exist.', NEW.conversation_id;
    END IF;

    IF NEW.sender_id NOT IN (v_buyer_id, v_seller_id) THEN
        RAISE EXCEPTION 'User (user_id: %) is not a participant in conversation %.', NEW.sender_id, NEW.conversation_id;
    END IF;

    SELECT is_active INTO v_is_active
    FROM users
    WHERE user_id = NEW.sender_id;

    IF NOT v_is_active THEN
        RAISE EXCEPTION 'Deactivated user (user_id: %) cannot send messages.', NEW.sender_id;
    END IF;

    RETURN NEW;
END;
$$;

COMMIT;

-- ------------------------------------------------------------
-- Read-only checks (run after the migration):
--
--   SELECT table_name FROM information_schema.tables
--   WHERE table_name IN ('community_posts', 'community_post_images', 'community_comments',
--                        'community_post_likes', 'community_comment_likes', 'community_saved_posts',
--                        'community_reports', 'notifications')
--   ORDER BY table_name;                                   -- 8 rows
--
--   SELECT COUNT(*) AS listing_conversations,
--          COUNT(*) FILTER (WHERE listing_id IS NULL) AS direct_conversations
--   FROM conversations;                                     -- direct = 0 right after the migration
--
--   SELECT COUNT(*) FROM messages;                          -- same number as before
-- ------------------------------------------------------------
