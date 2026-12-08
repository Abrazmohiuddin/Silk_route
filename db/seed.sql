-- db/seed.sql
-- Reset all tables and restart IDENTITY counters cleanly
BEGIN;

TRUNCATE TABLE
    reviews,
    messages,
    conversations,
    orders,
    offers,
    images,
    listings,
    categories,
    email_otps,
    users
RESTART IDENTITY CASCADE;

-- ============================================================
-- 1. USERS (IDs 1-6)
-- Note: User #2 intentionally has uppercase/spaces to verify trg_trim_lower_user_credentials
-- Password hashes are placeholders; replace via Flask /register or a quick Python hash script
-- ============================================================
INSERT INTO users (user_name, full_name, email, is_verified, phone, password_hash, role, is_active) VALUES
    ('admin_iust',       'Campus Admin',   'admin@iust.ac.in',                   TRUE,  '9906000001', 'scrypt:32768:8:1$se3no9sCrMQ7y0B1$633b370df6b82c65ad878ba1626ed08865ba3ff19d71eaded20d0a1b6ee102a05818deb100a6d6111e1c842f27402f63954a146ff6b03e7608b7dad53529f58f',   'ADMIN',   TRUE),
    ('  Aamir_CSE  ',    '  Aamir Mir  ',  '  Aamir.Mir@IUST.AC.IN  ',           TRUE,  '9906000002', 'scrypt:32768:8:1$se3no9sCrMQ7y0B1$633b370df6b82c65ad878ba1626ed08865ba3ff19d71eaded20d0a1b6ee102a05818deb100a6d6111e1c842f27402f63954a146ff6b03e7608b7dad53529f58f',   'STUDENT', TRUE),
    ('zoya_ece',         'Zoya Khan',      'zoya.khan@iust.ac.in',               TRUE,  '9906000003', 'scrypt:32768:8:1$se3no9sCrMQ7y0B1$633b370df6b82c65ad878ba1626ed08865ba3ff19d71eaded20d0a1b6ee102a05818deb100a6d6111e1c842f27402f63954a146ff6b03e7608b7dad53529f58f',    'STUDENT', TRUE),
    ('bilal_me',         'Bilal Dar',      'bilal.dar@islamicuniversity.edu.in', TRUE,  '9906000004', 'scrypt:32768:8:1$se3no9sCrMQ7y0B1$633b370df6b82c65ad878ba1626ed08865ba3ff19d71eaded20d0a1b6ee102a05818deb100a6d6111e1c842f27402f63954a146ff6b03e7608b7dad53529f58f',   'STUDENT', TRUE),
    ('sana_unverified',  'Sana Bhat',      'sana.bhat@iust.ac.in',               FALSE, '9906000005', 'scrypt:32768:8:1$se3no9sCrMQ7y0B1$633b370df6b82c65ad878ba1626ed08865ba3ff19d71eaded20d0a1b6ee102a05818deb100a6d6111e1c842f27402f63954a146ff6b03e7608b7dad53529f58f',    'STUDENT', TRUE),
    ('tariq_inactive',   'Tariq Lone',     'tariq.lone@iust.ac.in',              TRUE,  '9906000006', 'scrypt:32768:8:1$se3no9sCrMQ7y0B1$633b370df6b82c65ad878ba1626ed08865ba3ff19d71eaded20d0a1b6ee102a05818deb100a6d6111e1c842f27402f63954a146ff6b03e7608b7dad53529f58f',   'STUDENT', FALSE);

-- ============================================================
-- 2. EMAIL OTPS (one pending OTP for unverified user #5, one used OTP for user #2)
-- ============================================================
INSERT INTO email_otps (user_id, otp_hash, expires_at, is_used) VALUES
    (5, 'demo_sha256_hash_pending_otp', CURRENT_TIMESTAMP + INTERVAL '10 minutes', FALSE),
    (2, 'demo_sha256_hash_used_otp',    CURRENT_TIMESTAMP + INTERVAL '10 minutes', TRUE);

-- ============================================================
-- 3. CATEGORIES (IDs 1-5 root, IDs 6-9 subcategories)
-- ============================================================
INSERT INTO categories (category_name, parent_category_id) VALUES
    ('Electronics',      NULL),  -- 1
    ('Books & Notes',    NULL),  -- 2
    ('Hostel & Room',    NULL),  -- 3
    ('Bicycles & Gear',  NULL),  -- 4
    ('Campus Services',  NULL);  -- 5

INSERT INTO categories (category_name, parent_category_id) VALUES
    ('Calculators',           1),  -- 6
    ('Engineering Textbooks', 2),  -- 7
    ('Lab Equipment',         1),  -- 8
    ('Tutoring',              5);  -- 9

-- ============================================================
-- 4. LISTINGS (IDs 1-8 — all start AVAILABLE so offers pass trg_offers_require_available_listing)
-- ============================================================
INSERT INTO listings (seller_id, category_id, title, description, price, item_condition, status, listing_type) VALUES
    (2, 6, 'Casio fx-991ES Plus Calculator',
           'Used for two semesters, clean display, original slide cover included.',
           850.00, 'GOOD', 'AVAILABLE', 'SALE'),       -- 1 -> will become SOLD

    (3, 7, 'Digital Design by M. Morris Mano (5th Ed)',
           'No torn pages, light pencil highlights on K-map chapters.',
           450.00, 'GOOD', 'AVAILABLE', 'SALE'),       -- 2 -> will become RESERVED

    (4, 3, 'Prestige 1.5L Electric Kettle',
           'Works fast for hostel tea and maggi. Minor scratches on lid.',
           600.00, 'FAIR', 'AVAILABLE', 'SALE'),       -- 3 -> order cancelled -> back to AVAILABLE

    (2, 8, 'Arduino Uno R3 + Breadboard Starter Kit',
           'Includes Uno R3 board, USB cable, 830-point breadboard, and jumper wires.',
           950.00, 'NEW', 'AVAILABLE', 'SALE'),        -- 4 -> AVAILABLE with 2 pending offers

    (3, 4, 'Hero Sprint 26T Geared Cycle',
           'Recently serviced brakes and chain. Great for Awantipora campus commute.',
           5500.00, 'GOOD', 'AVAILABLE', 'SALE'),      -- 5 -> AVAILABLE

    (4, 7, 'Discrete Mathematics Handwritten Notes (Sem 3)',
           'Complete semester notes covering graphs, trees, and combinatorics. Free for juniors.',
           0.00, 'GOOD', 'AVAILABLE', 'SALE'),         -- 6 -> Free giveaway (price = 0)

    (2, 9, 'C & Data Structures Exam Prep Sessions',
           'One-on-one help with pointers, linked lists, stacks, and sorting algorithms.',
           200.00, NULL, 'AVAILABLE', 'SERVICE'),      -- 7 -> SERVICE with NULL item_condition

    (3, 8, 'Engineering Drawing Mini-Drafter & Sheet Tube',
           'Available to rent for the semester. Deposit not required for IUST students.',
           150.00, 'FAIR', 'AVAILABLE', 'RENTAL');     -- 8 -> RENTAL

-- ============================================================
-- 5. IMAGES (local demo assets served by Flask from static/seed_images/)
-- ============================================================
INSERT INTO images (listing_id, image_url, is_primary) VALUES
    (1, '/static/seed_images/calculator_1.jpg', TRUE),
    (1, '/static/seed_images/calculator_2.jpg', FALSE),
    (2, '/static/seed_images/morris_mano.jpg',  TRUE),
    (3, '/static/seed_images/kettle.jpg',       TRUE),
    (4, '/static/seed_images/arduino_1.jpg',    TRUE),
    (4, '/static/seed_images/arduino_2.jpg',    FALSE),
    (5, '/static/seed_images/cycle.jpg',        TRUE),
    (6, '/static/seed_images/notes.jpg',        TRUE),
    (7, '/static/seed_images/tutoring.jpg',     TRUE),
    (8, '/static/seed_images/drafter.jpg',      TRUE);

-- ============================================================
-- 6. OFFERS (IDs 1-6 — inserted while all listings are AVAILABLE)
-- ============================================================
INSERT INTO offers (listing_id, buyer_id, offered_price) VALUES
    (1, 3, 750.00),   -- 1: Zoya offers on Aamir's calculator (will be ACCEPTED -> COMPLETED)
    (1, 4, 650.00),   -- 2: Bilal offers on Aamir's calculator (will be REJECTED)
    (2, 4, 400.00),   -- 3: Bilal offers on Zoya's book (will be ACCEPTED -> IN PROGRESS)
    (3, 2, 550.00),   -- 4: Aamir offers on Bilal's kettle (will be ACCEPTED -> CANCELLED)
    (4, 3, 850.00),   -- 5: Zoya offers on Aamir's Arduino kit (stays PENDING)
    (4, 4, 900.00);   -- 6: Bilal offers on Aamir's Arduino kit (stays PENDING)

-- Seller decisions (must happen BEFORE inserting into orders due to trg_validate_order_creation)
UPDATE offers SET status = 'ACCEPTED' WHERE offer_id IN (1, 3, 4);
UPDATE offers SET status = 'REJECTED' WHERE offer_id = 2;

-- Mark listings with accepted offers as RESERVED
UPDATE listings SET status = 'RESERVED' WHERE listing_id IN (1, 2, 3);

-- ============================================================
-- 7. ORDERS (IDs 1-3 — omits status to use your table's DEFAULT)
-- ============================================================
INSERT INTO orders (offer_id, payment_method, meetup_location) VALUES
    (1, 'UPI',  'IUST Central Library Gate'),     -- 1 -> will become COMPLETED
    (3, 'CASH', 'Academic Block 3 Canteen'),      -- 2 -> stays active / in-progress
    (4, 'CASH', 'Main Campus Bus Bay');           -- 3 -> will become CANCELLED

-- Trigger trg_sync_order_status automatically:
--   * sets listing #1 to 'SOLD'
--   * sets offer #4 to 'CANCELLED' and listing #3 back to 'AVAILABLE'
UPDATE orders SET status = 'COMPLETED' WHERE order_id = 1;
UPDATE orders SET status = 'CANCELLED' WHERE order_id = 3;

-- ============================================================
-- 8. CONVERSATIONS & MESSAGES
-- ============================================================
INSERT INTO conversations (listing_id, buyer_id) VALUES
    (1, 3),  -- 1: Zoya & Aamir about Casio calculator
    (2, 4),  -- 2: Bilal & Zoya about Morris Mano textbook
    (4, 4);  -- 3: Bilal & Aamir about Arduino kit

INSERT INTO messages (conversation_id, sender_id, content, is_read) VALUES
    (1, 3, 'Assalamualaikum, is the calculator still available? Can you do 750?', TRUE),
    (1, 2, 'Walaikum Assalam, yes 750 works. Meet outside Central Library at 2 PM?', TRUE),
    (1, 3, 'Done, see you there.', TRUE),

    (2, 4, 'Hi, does the Morris Mano book have any missing pages?', TRUE),
    (2, 3, 'No missing pages at all, just light pencil notes on K-maps.', TRUE),

    (3, 4, 'Does the Arduino kit include a 9V battery connector too?', FALSE);

-- ============================================================
-- 9. REVIEWS (two-way on COMPLETED order #1; no-show review on CANCELLED order #3)
-- ============================================================
INSERT INTO reviews (reviewer_id, order_id, rating, comment) VALUES
    (3, 1, 5, 'Calculator works perfectly and Aamir was right on time.'),
    (2, 1, 5, 'Smooth UPI handover, very polite buyer.'),
    (2, 3, 2, 'Waited 20 minutes at the bus bay before the seller cancelled.');

COMMIT;
