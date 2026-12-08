-- USERS -> Trim full_name, user_name, email and Lower(user_name, email)
CREATE OR REPLACE FUNCTION fn_trim_lower_user_credentials()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.full_name := TRIM(NEW.full_name);
    NEW.user_name := LOWER(TRIM(NEW.user_name));
    NEW.email := LOWER(TRIM(NEW.email));
    IF NEW.full_name IS NULL OR NEW.full_name = '' THEN
        RAISE EXCEPTION 'full_name cannot be blank';
    END IF;

    IF NEW.user_name IS NULL OR NEW.user_name = '' THEN
        RAISE EXCEPTION 'user_name cannot be blank';
    END IF;

    IF NEW.email IS NULL OR NEW.email = '' THEN
        RAISE EXCEPTION 'email cannot be blank';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_trim_lower_user_credentials
BEFORE INSERT OR UPDATE OF full_name, user_name, email ON users
FOR EACH ROW
EXECUTE FUNCTION fn_trim_lower_user_credentials();


-- Block unverified or deactivated users from creating listings, offers, or conversations
CREATE OR REPLACE FUNCTION fn_check_verified_active_user()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_user_id INT;
    v_is_verified BOOLEAN;
    v_is_active BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'listings' THEN
        v_user_id := NEW.seller_id;
    ELSIF TG_TABLE_NAME IN ('offers', 'conversations') THEN
        v_user_id := NEW.buyer_id;
    ELSE
        RAISE EXCEPTION 'check_verified_active_user() is not configured for table: %', TG_TABLE_NAME;
    END IF;

    SELECT is_verified, is_active
    INTO v_is_verified, v_is_active
    FROM users
    WHERE user_id = v_user_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'User (user_id: %) does not exist.', v_user_id;
    END IF;

    IF NOT v_is_verified THEN
        RAISE EXCEPTION 'User (user_id: %) must verify their university email before inserting into %.', v_user_id, TG_TABLE_NAME;
    END IF;

    IF NOT v_is_active THEN
        RAISE EXCEPTION 'User (user_id: %) account is deactivated.', v_user_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_listings_check_user
BEFORE INSERT ON listings
FOR EACH ROW
EXECUTE FUNCTION fn_check_verified_active_user();

CREATE OR REPLACE TRIGGER trg_offers_check_user
BEFORE INSERT ON offers
FOR EACH ROW
EXECUTE FUNCTION fn_check_verified_active_user();

CREATE OR REPLACE TRIGGER trg_conversations_check_user
BEFORE INSERT ON conversations
FOR EACH ROW
EXECUTE FUNCTION fn_check_verified_active_user();


-- Prevent Self Offer
CREATE OR REPLACE FUNCTION fn_prevent_self_offer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_seller_id INT;
BEGIN
    SELECT seller_id INTO v_seller_id
    FROM listings
    WHERE listing_id = NEW.listing_id;

    IF v_seller_id = NEW.buyer_id THEN
        RAISE EXCEPTION 'Sellers cannot make offers on their own listings (listing_id: %)', NEW.listing_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_no_self_offer
    BEFORE INSERT ON offers
    FOR EACH ROW
    EXECUTE FUNCTION fn_prevent_self_offer();

-- Allow reviews only for COMPLETED or CANCELLED orders, and only from the buyer or seller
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

    IF v_order_status NOT IN ('COMPLETED', 'CANCELLED') THEN
        RAISE EXCEPTION 'Reviews are only allowed for COMPLETED or CANCELLED orders (current status: %).', v_order_status;
    END IF;

    IF NEW.reviewer_id NOT IN (v_buyer_id, v_seller_id) THEN
        RAISE EXCEPTION 'User (user_id: %) is not a participant in order % and cannot review it.', NEW.reviewer_id, NEW.order_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_validate_review
BEFORE INSERT OR UPDATE OF order_id, reviewer_id ON reviews
FOR EACH ROW
EXECUTE FUNCTION fn_validate_review();


-- Block Offers on Unavailable Listings
CREATE OR REPLACE FUNCTION fn_check_listing_available_for_offer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_status VARCHAR(20);
BEGIN
    SELECT status INTO v_status
    FROM listings
    WHERE listing_id = NEW.listing_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Listing (listing_id: %) does not exist.', NEW.listing_id;
    END IF;

    IF v_status <> 'AVAILABLE' THEN
        RAISE EXCEPTION 'Cannot make an offer on listing % because its status is %.', NEW.listing_id, v_status;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_offers_require_available_listing
BEFORE INSERT ON offers
FOR EACH ROW
EXECUTE FUNCTION fn_check_listing_available_for_offer();


-- Lock Offer Terms After Leaving PENDING (offers)
CREATE OR REPLACE FUNCTION fn_lock_non_pending_offer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.status <> 'PENDING' THEN
        IF NEW.offered_price IS DISTINCT FROM OLD.offered_price
           OR NEW.listing_id IS DISTINCT FROM OLD.listing_id
           OR NEW.buyer_id IS DISTINCT FROM OLD.buyer_id THEN
            RAISE EXCEPTION 'Cannot modify price, listing, or buyer on offer % once status is %.', OLD.offer_id, OLD.status;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_lock_non_pending_offer
BEFORE UPDATE ON offers
FOR EACH ROW
EXECUTE FUNCTION fn_lock_non_pending_offer();


-- Require an ACCEPTED Offer Before Creating an Order (orders)
CREATE OR REPLACE FUNCTION fn_validate_order_creation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_offer_status VARCHAR(20);
BEGIN
    SELECT status INTO v_offer_status
    FROM offers
    WHERE offer_id = NEW.offer_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Offer (offer_id: %) does not exist.', NEW.offer_id;
    END IF;

    IF v_offer_status <> 'ACCEPTED' THEN
        RAISE EXCEPTION 'Cannot create an order for offer % because its status is % (must be ACCEPTED).', NEW.offer_id, v_offer_status;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_validate_order_creation
BEFORE INSERT ON orders
FOR EACH ROW
EXECUTE FUNCTION fn_validate_order_creation();


-- Freeze Finalized Orders & Auto-Sync listings and offers (orders)
CREATE OR REPLACE FUNCTION fn_sync_order_status()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_listing_id INT;
BEGIN
    -- Block changing an order that is already finalized
    IF OLD.status IN ('COMPLETED', 'CANCELLED') AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'Order % is already % and its status cannot be changed.', OLD.order_id, OLD.status;
    END IF;

    SELECT listing_id INTO v_listing_id
    FROM offers
    WHERE offer_id = NEW.offer_id;

    IF NEW.status = 'COMPLETED' THEN
        UPDATE listings
        SET status = 'SOLD'
        WHERE listing_id = v_listing_id;

    ELSIF NEW.status = 'CANCELLED' THEN
        UPDATE offers
        SET status = 'CANCELLED'
        WHERE offer_id = NEW.offer_id;

        UPDATE listings
        SET status = 'AVAILABLE'
        WHERE listing_id = v_listing_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE OR REPLACE TRIGGER trg_sync_order_status
AFTER UPDATE OF status ON orders
FOR EACH ROW
EXECUTE FUNCTION fn_sync_order_status();


-- Prevent Self Conversations

CREATE OR REPLACE FUNCTION fn_prevent_self_conversation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_seller_id INT;
BEGIN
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

CREATE OR REPLACE TRIGGER trg_no_self_conversation
BEFORE INSERT ON conversations
FOR EACH ROW
EXECUTE FUNCTION fn_prevent_self_conversation();

-- Validate Message Sender & Reject Blank Messages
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

    SELECT c.buyer_id, l.seller_id
    INTO v_buyer_id, v_seller_id
    FROM conversations c
    JOIN listings l ON c.listing_id = l.listing_id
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

CREATE OR REPLACE TRIGGER trg_validate_message_sender
BEFORE INSERT ON messages
FOR EACH ROW
EXECUTE FUNCTION fn_validate_message_sender();



-- View 1: Ready-to-render listing cards for homepage & search
CREATE OR REPLACE VIEW v_listing_cards AS
SELECT
    l.listing_id,
    l.title,
    l.description,
    l.price,
    l.item_condition,
    l.status,
    l.listing_type,
    l.created_at,
    l.category_id,
    c.category_name,
    l.seller_id,
    u.user_name AS seller_username,
    u.full_name AS seller_name,
    img.image_url AS primary_image_url
FROM listings l
JOIN categories c ON l.category_id = c.category_id
JOIN users u ON l.seller_id = u.user_id
LEFT JOIN images img
    ON img.listing_id = l.listing_id
    AND img.is_primary = TRUE;


-- View 2: User ratings & review counts (derives reviewee from order + reviewer)
CREATE OR REPLACE VIEW v_user_ratings AS
WITH review_targets AS (
    SELECT
        CASE
            WHEN r.reviewer_id = ofr.buyer_id THEN l.seller_id
            ELSE ofr.buyer_id
        END AS reviewee_id,
        r.rating
    FROM reviews r
    JOIN orders o ON r.order_id = o.order_id
    JOIN offers ofr ON o.offer_id = ofr.offer_id
    JOIN listings l ON ofr.listing_id = l.listing_id
)
SELECT
    u.user_id,
    u.user_name,
    u.full_name,
    COUNT(rt.rating) AS total_reviews,
    COALESCE(ROUND(AVG(rt.rating)::NUMERIC, 2), 0.00) AS avg_rating
FROM users u
LEFT JOIN review_targets rt ON u.user_id = rt.reviewee_id
GROUP BY u.user_id, u.user_name, u.full_name;
