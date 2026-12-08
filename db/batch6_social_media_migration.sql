-- ============================================================
-- Silk Route Batch 6: marketplace lifecycle, social graph, safety,
-- media (video, Shorts, chat attachments, voice notes), richer chat.
--
-- Run AFTER batch3, batch4 and batch5 migrations, on a backed-up database:
--   psql -U postgres -d campus_marketplace -v ON_ERROR_STOP=1 -f db/batch6_social_media_migration.sql
--
-- Safe to run twice. Everything runs in ONE transaction: if any step
-- fails, nothing is changed.
--
-- What it changes in existing objects (everything else is new):
--   * Widens three CHECK rules. Every value allowed today stays allowed:
--       listings.status      + RENTED, EXPIRED
--       offers.status        + COMPLETED
--       notifications.kind   + FOLLOW, OFFER_WITHDRAWN, ORDER_CONFIRMED,
--                              ORDER_COMPLETED, ORDER_CANCELLED, MESSAGE_REACTION
--   * Adds nullable / defaulted columns to listings, orders, messages,
--     community_posts, community_post_images. Existing rows keep their data.
--   * Replaces 4 trigger functions (CREATE OR REPLACE; triggers unchanged):
--       fn_sync_order_status        completion also marks the offer COMPLETED;
--                                   RENTAL -> RENTED, SERVICE -> AVAILABLE
--       fn_validate_review          stricter: COMPLETED orders only
--       fn_prevent_self_conversation  + refuses a new chat between blocked students
--       fn_validate_message_sender    + refuses messages between blocked students
-- Nothing is dropped. No row is deleted.
-- ============================================================
BEGIN;

-- ------------------------------------------------------------
-- 0. Preconditions: Batches 3-5 must already be applied
-- ------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = current_schema() AND table_name = 'email_otps' AND column_name = 'purpose') THEN
        RAISE EXCEPTION 'Batch 3 migration not applied. Run db/batch3_auth_migration.sql first. Nothing was changed.';
    END IF;
    IF to_regclass('user_settings') IS NULL OR to_regclass('notification_events') IS NULL THEN
        RAISE EXCEPTION 'Batch 4 migration not applied. Run db/batch4_account_migration.sql first. Nothing was changed.';
    END IF;
    IF to_regclass('community_posts') IS NULL OR to_regclass('notifications') IS NULL
       OR NOT EXISTS (SELECT 1 FROM information_schema.columns
                      WHERE table_schema = current_schema() AND table_name = 'conversations' AND column_name = 'recipient_id') THEN
        RAISE EXCEPTION 'Batch 5 migration not applied (community_posts / notifications / conversations.recipient_id missing). Run db/batch5_community_migration.sql first. Nothing was changed.';
    END IF;
    IF to_regclass('saved_listings') IS NULL THEN
        RAISE EXCEPTION 'Table saved_listings is missing. Run db/saved_listings.sql first. Nothing was changed.';
    END IF;
END $$;

-- ------------------------------------------------------------
-- 1. Widen CHECK rules (found by what they check, not by name,
--    because the original constraints were created unnamed)
-- ------------------------------------------------------------
DO $$
DECLARE
    r RECORD;
BEGIN
    -- listings.status
    FOR r IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'listings'::regclass AND contype = 'c'
          AND conname <> 'chk_listings_status'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
          AND pg_get_constraintdef(oid) ILIKE '%AVAILABLE%'
    LOOP
        EXECUTE format('ALTER TABLE listings DROP CONSTRAINT %I', r.conname);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'listings'::regclass AND conname = 'chk_listings_status') THEN
        ALTER TABLE listings ADD CONSTRAINT chk_listings_status
            CHECK (status IN ('AVAILABLE', 'RESERVED', 'SOLD', 'RENTED', 'EXPIRED', 'REMOVED'));
    END IF;

    -- offers.status
    FOR r IN
        SELECT conname FROM pg_constraint
        WHERE conrelid = 'offers'::regclass AND contype = 'c'
          AND conname <> 'chk_offers_status'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
          AND pg_get_constraintdef(oid) ILIKE '%WITHDRAWN%'
    LOOP
        EXECUTE format('ALTER TABLE offers DROP CONSTRAINT %I', r.conname);
    END LOOP;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'offers'::regclass AND conname = 'chk_offers_status') THEN
        ALTER TABLE offers ADD CONSTRAINT chk_offers_status
            CHECK (status IN ('PENDING', 'ACCEPTED', 'REJECTED', 'WITHDRAWN', 'CANCELLED', 'COMPLETED'));
    END IF;

    -- notifications.kind (Batch 5 named it chk_notifications_kind)
    ALTER TABLE notifications DROP CONSTRAINT IF EXISTS chk_notifications_kind;
    ALTER TABLE notifications ADD CONSTRAINT chk_notifications_kind CHECK (kind IN (
        'OFFER_RECEIVED', 'OFFER_ACCEPTED', 'OFFER_REJECTED', 'NEW_MESSAGE',
        'POST_COMMENT', 'COMMENT_REPLY', 'POST_LIKE', 'COMMENT_LIKE',
        'FOLLOW', 'OFFER_WITHDRAWN', 'ORDER_CONFIRMED', 'ORDER_COMPLETED', 'ORDER_CANCELLED',
        'MESSAGE_REACTION',
        'REVIEW_RECEIVED'));  -- 6.1: kept here too so re-running this file after 6.1a never narrows the list
END $$;

-- ------------------------------------------------------------
-- 2. Marketplace: listing expiry, order confirmations, history
-- ------------------------------------------------------------
ALTER TABLE listings ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP;
-- New listings expire 60 days after they are posted (the app also sets it explicitly).
ALTER TABLE listings ALTER COLUMN expires_at SET DEFAULT (LOCALTIMESTAMP + INTERVAL '60 days');
-- Existing open listings (and reserved ones, which may become available
-- again) get a full 60 days from today, so nothing expires on migration day.
UPDATE listings
SET expires_at = GREATEST(created_at, LOCALTIMESTAMP) + INTERVAL '60 days'
WHERE expires_at IS NULL AND status IN ('AVAILABLE', 'RESERVED');

ALTER TABLE orders ADD COLUMN IF NOT EXISTS seller_confirmed_at TIMESTAMP;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS buyer_confirmed_at TIMESTAMP;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS cancelled_by INT REFERENCES users(user_id) ON DELETE RESTRICT;
ALTER TABLE orders ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMP;

CREATE TABLE IF NOT EXISTS order_events (
    event_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    order_id INT NOT NULL REFERENCES orders(order_id) ON DELETE CASCADE,
    actor_id INT REFERENCES users(user_id) ON DELETE RESTRICT,
    event VARCHAR(20) NOT NULL
        CONSTRAINT chk_order_event CHECK (event IN (
            'CREATED', 'SELLER_CONFIRMED', 'BUYER_CONFIRMED', 'COMPLETED', 'CANCELLED', 'RETURNED')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_order_events_order ON order_events (order_id, created_at, event_id);

-- Orders that existed before Batch 6 get a CREATED event (and COMPLETED /
-- CANCELLED where they already ended), so their history isn't empty.
INSERT INTO order_events (order_id, actor_id, event, created_at)
SELECT o.order_id, NULL, 'CREATED', o.created_at
FROM orders o
WHERE NOT EXISTS (SELECT 1 FROM order_events e WHERE e.order_id = o.order_id);
INSERT INTO order_events (order_id, actor_id, event, created_at)
SELECT o.order_id, NULL, o.status, COALESCE(o.completed_at, o.created_at)
FROM orders o
WHERE o.status IN ('COMPLETED', 'CANCELLED')
  AND NOT EXISTS (SELECT 1 FROM order_events e WHERE e.order_id = o.order_id AND e.event = o.status);

-- Orders completed before Batch 6 left their offer ACCEPTED. Mark those
-- offers COMPLETED so the listing can take a new offer later (rentals,
-- services). Only offers whose order is COMPLETED are touched.
UPDATE offers ofr SET status = 'COMPLETED'
FROM orders o
WHERE o.offer_id = ofr.offer_id AND o.status = 'COMPLETED' AND ofr.status = 'ACCEPTED';

CREATE INDEX IF NOT EXISTS idx_offers_buyer ON offers (buyer_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_offers_listing_status ON offers (listing_id, status);
CREATE INDEX IF NOT EXISTS idx_listings_seller ON listings (seller_id, created_at DESC);

-- One PENDING offer per buyer per listing. Created only if today's data
-- has no duplicates; otherwise skipped with a notice (the app still
-- refuses new duplicates).
DO $$
DECLARE
    dup_count INT;
BEGIN
    IF to_regclass('uq_offers_one_pending_per_buyer') IS NOT NULL THEN
        RETURN;
    END IF;
    SELECT COUNT(*) INTO dup_count FROM (
        SELECT listing_id, buyer_id FROM offers WHERE status = 'PENDING'
        GROUP BY listing_id, buyer_id HAVING COUNT(*) > 1) d;
    IF dup_count > 0 THEN
        RAISE NOTICE 'Skipped uq_offers_one_pending_per_buyer: % buyer/listing pairs already have several PENDING offers. The app still blocks new duplicates.', dup_count;
    ELSE
        CREATE UNIQUE INDEX uq_offers_one_pending_per_buyer ON offers (listing_id, buyer_id) WHERE status = 'PENDING';
    END IF;
END $$;

-- Completion marks the offer COMPLETED (frees uq_one_accepted_offer) and
-- sets the listing by type. Cancellation unchanged.
CREATE OR REPLACE FUNCTION fn_sync_order_status()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_listing_id INT;
    v_listing_type VARCHAR(20);
BEGIN
    IF OLD.status IN ('COMPLETED', 'CANCELLED') AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'Order % is already % and its status cannot be changed.', OLD.order_id, OLD.status;
    END IF;

    SELECT ofr.listing_id, l.listing_type INTO v_listing_id, v_listing_type
    FROM offers ofr JOIN listings l ON l.listing_id = ofr.listing_id
    WHERE ofr.offer_id = NEW.offer_id;

    IF NEW.status = 'COMPLETED' AND OLD.status <> 'COMPLETED' THEN
        UPDATE offers SET status = 'COMPLETED' WHERE offer_id = NEW.offer_id AND status = 'ACCEPTED';
        UPDATE listings
        SET status = CASE v_listing_type
                         WHEN 'RENTAL' THEN 'RENTED'
                         WHEN 'SERVICE' THEN 'AVAILABLE'
                         ELSE 'SOLD'
                     END
        WHERE listing_id = v_listing_id;
    ELSIF NEW.status = 'CANCELLED' AND OLD.status <> 'CANCELLED' THEN
        UPDATE offers SET status = 'CANCELLED' WHERE offer_id = NEW.offer_id;
        UPDATE listings SET status = 'AVAILABLE' WHERE listing_id = v_listing_id AND status = 'RESERVED';
    END IF;

    RETURN NEW;
END;
$$;

-- Reviews only for COMPLETED orders, only from the buyer or seller.
-- (Stricter than before; existing reviews are not touched.)
CREATE OR REPLACE FUNCTION fn_validate_review()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_order_status VARCHAR(20);
    v_buyer_id INT;
    v_seller_id INT;
BEGIN
    SELECT o.status, ofr.buyer_id, l.seller_id
    INTO v_order_status, v_buyer_id, v_seller_id
    FROM orders o
    JOIN offers ofr ON o.offer_id = ofr.offer_id
    JOIN listings l ON ofr.listing_id = l.listing_id
    WHERE o.order_id = NEW.order_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Order (order_id: %) does not exist.', NEW.order_id;
    END IF;

    IF v_order_status <> 'COMPLETED' THEN
        RAISE EXCEPTION 'Reviews are only allowed once both sides have confirmed the transaction (current status: %).', v_order_status;
    END IF;

    IF NEW.reviewer_id NOT IN (v_buyer_id, v_seller_id) THEN
        RAISE EXCEPTION 'User (user_id: %) is not a participant in order % and cannot review it.', NEW.reviewer_id, NEW.order_id;
    END IF;

    RETURN NEW;
END;
$$;

-- ------------------------------------------------------------
-- 3. Social graph and safety
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_blocks (
    blocker_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    blocked_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_user_blocks PRIMARY KEY (blocker_id, blocked_id),
    CONSTRAINT chk_user_blocks_not_self CHECK (blocker_id <> blocked_id)
);
CREATE INDEX IF NOT EXISTS idx_user_blocks_blocked ON user_blocks (blocked_id);

CREATE TABLE IF NOT EXISTS user_follows (
    follower_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    followee_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_user_follows PRIMARY KEY (follower_id, followee_id),
    CONSTRAINT chk_user_follows_not_self CHECK (follower_id <> followee_id)
);
CREATE INDEX IF NOT EXISTS idx_user_follows_followee ON user_follows (followee_id, created_at DESC);

CREATE TABLE IF NOT EXISTS user_reports (
    report_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    reporter_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    reported_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    reason VARCHAR(30) NOT NULL
        CONSTRAINT chk_user_report_reason CHECK (reason IN (
            'SPAM', 'HARASSMENT', 'IMPERSONATION', 'SCAM', 'INAPPROPRIATE', 'OTHER')),
    details VARCHAR(500),
    status VARCHAR(10) NOT NULL DEFAULT 'OPEN'
        CONSTRAINT chk_user_report_status CHECK (status IN ('OPEN', 'REVIEWED', 'ACTIONED', 'DISMISSED')),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reviewed_by INT REFERENCES users(user_id) ON DELETE SET NULL,
    reviewed_at TIMESTAMP,
    CONSTRAINT chk_user_report_not_self CHECK (reporter_id <> reported_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_report_open
    ON user_reports (reporter_id, reported_id) WHERE status = 'OPEN';
CREATE INDEX IF NOT EXISTS idx_user_reports_status ON user_reports (status, created_at DESC);

-- Following needs two active, verified students who haven't blocked each other.
CREATE OR REPLACE FUNCTION fn_validate_follow()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM users WHERE user_id = NEW.follower_id AND is_active AND is_verified)
       OR NOT EXISTS (SELECT 1 FROM users WHERE user_id = NEW.followee_id AND is_active AND is_verified) THEN
        RAISE EXCEPTION 'This account can''t be followed right now.';
    END IF;
    IF EXISTS (SELECT 1 FROM user_blocks
               WHERE (blocker_id = NEW.follower_id AND blocked_id = NEW.followee_id)
                  OR (blocker_id = NEW.followee_id AND blocked_id = NEW.follower_id)) THEN
        RAISE EXCEPTION 'This account can''t be followed.';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_follow ON user_follows;
CREATE TRIGGER trg_validate_follow
BEFORE INSERT ON user_follows
FOR EACH ROW
EXECUTE FUNCTION fn_validate_follow();

-- Batch 5 version + block check (direct and listing chats)
CREATE OR REPLACE FUNCTION fn_prevent_self_conversation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_seller_id INT;
    v_is_verified BOOLEAN;
    v_is_active BOOLEAN;
    v_other INT;
BEGIN
    IF NEW.listing_id IS NULL THEN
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
        v_other := NEW.recipient_id;
    ELSE
        SELECT seller_id INTO v_seller_id
        FROM listings
        WHERE listing_id = NEW.listing_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'Listing (listing_id: %) does not exist.', NEW.listing_id;
        END IF;
        IF v_seller_id = NEW.buyer_id THEN
            RAISE EXCEPTION 'Sellers cannot start a conversation on their own listing (listing_id: %).', NEW.listing_id;
        END IF;
        v_other := v_seller_id;
    END IF;

    IF EXISTS (SELECT 1 FROM user_blocks
               WHERE (blocker_id = NEW.buyer_id AND blocked_id = v_other)
                  OR (blocker_id = v_other AND blocked_id = NEW.buyer_id)) THEN
        RAISE EXCEPTION 'You can''t message this account.';
    END IF;
    RETURN NEW;
END;
$$;

-- Batch 5 version + block check
CREATE OR REPLACE FUNCTION fn_validate_message_sender()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_buyer_id INT;
    v_seller_id INT;
    v_is_active BOOLEAN;
    v_other INT;
BEGIN
    NEW.content := TRIM(NEW.content);
    IF NEW.content = '' THEN
        RAISE EXCEPTION 'Message content cannot be empty.';
    END IF;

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

    v_other := CASE WHEN NEW.sender_id = v_buyer_id THEN v_seller_id ELSE v_buyer_id END;
    IF EXISTS (SELECT 1 FROM user_blocks
               WHERE (blocker_id = NEW.sender_id AND blocked_id = v_other)
                  OR (blocker_id = v_other AND blocked_id = NEW.sender_id)) THEN
        RAISE EXCEPTION 'You can''t message this account.';
    END IF;

    RETURN NEW;
END;
$$;

-- ------------------------------------------------------------
-- 4. Media (stored outside static/, served through the app)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS media_files (
    media_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    public_key VARCHAR(40) NOT NULL,
    owner_id INT NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    kind VARCHAR(10) NOT NULL
        CONSTRAINT chk_media_kind CHECK (kind IN ('IMAGE', 'VIDEO', 'AUDIO', 'DOCUMENT')),
    storage_key VARCHAR(200) NOT NULL,
    poster_key VARCHAR(200),
    mime_type VARCHAR(100) NOT NULL,
    byte_size BIGINT NOT NULL CONSTRAINT chk_media_size CHECK (byte_size > 0),
    duration_ms INT CONSTRAINT chk_media_duration CHECK (duration_ms IS NULL OR duration_ms >= 0),
    width INT,
    height INT,
    original_name VARCHAR(200),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP,
    CONSTRAINT uq_media_public_key UNIQUE (public_key)
);
CREATE INDEX IF NOT EXISTS idx_media_owner_created ON media_files (owner_id, kind, created_at DESC);

ALTER TABLE community_posts ADD COLUMN IF NOT EXISTS post_kind VARCHAR(10) NOT NULL DEFAULT 'POST';
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'chk_community_post_kind' AND conrelid = 'community_posts'::regclass) THEN
        ALTER TABLE community_posts ADD CONSTRAINT chk_community_post_kind CHECK (post_kind IN ('POST', 'SHORT'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_community_posts_kind_created
    ON community_posts (post_kind, created_at DESC, post_id DESC)
    WHERE deleted_at IS NULL AND hidden_at IS NULL;

-- New post images are stored privately; existing ones keep their /static URL (media_id NULL).
ALTER TABLE community_post_images ADD COLUMN IF NOT EXISTS media_id INT REFERENCES media_files(media_id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_community_post_images_media ON community_post_images (media_id) WHERE media_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS community_post_videos (
    post_id INT PRIMARY KEY REFERENCES community_posts(post_id) ON DELETE CASCADE,
    media_id INT NOT NULL REFERENCES media_files(media_id) ON DELETE RESTRICT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_community_post_videos_media ON community_post_videos (media_id);

-- ------------------------------------------------------------
-- 5. Messages: kinds, replies, shares, edits, deletes, states
-- ------------------------------------------------------------
ALTER TABLE messages ADD COLUMN IF NOT EXISTS kind VARCHAR(10) NOT NULL DEFAULT 'TEXT';
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conname = 'chk_message_kind' AND conrelid = 'messages'::regclass) THEN
        ALTER TABLE messages ADD CONSTRAINT chk_message_kind CHECK (kind IN ('TEXT', 'MEDIA', 'FILE', 'VOICE', 'SHARE'));
    END IF;
END $$;
-- auto_text = content is a generated label ("Photo", "Voice message"), not typed by the sender
ALTER TABLE messages ADD COLUMN IF NOT EXISTS auto_text BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS reply_to_message_id INT REFERENCES messages(message_id) ON DELETE SET NULL;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS shared_post_id INT REFERENCES community_posts(post_id) ON DELETE SET NULL;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS edited_at TIMESTAMP;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMP;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS read_at TIMESTAMP;
-- touched on every change after sending, so the open chat can refresh changed bubbles
ALTER TABLE messages ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP;
CREATE INDEX IF NOT EXISTS idx_messages_conversation_updated
    ON messages (conversation_id, updated_at) WHERE updated_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_shared_post ON messages (shared_post_id) WHERE shared_post_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_messages_undelivered
    ON messages (conversation_id, sender_id) WHERE delivered_at IS NULL;

CREATE TABLE IF NOT EXISTS message_reactions (
    message_id INT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    user_id INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    emoji VARCHAR(16) NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT pk_message_reactions PRIMARY KEY (message_id, user_id)
);

CREATE TABLE IF NOT EXISTS message_attachments (
    attachment_id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    message_id INT NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
    media_id INT NOT NULL REFERENCES media_files(media_id) ON DELETE RESTRICT,
    position SMALLINT NOT NULL DEFAULT 0
        CONSTRAINT chk_message_attachment_position CHECK (position BETWEEN 0 AND 9)
);
CREATE INDEX IF NOT EXISTS idx_message_attachments_message ON message_attachments (message_id, position);
CREATE UNIQUE INDEX IF NOT EXISTS uq_message_attachments_media ON message_attachments (media_id);

COMMIT;
