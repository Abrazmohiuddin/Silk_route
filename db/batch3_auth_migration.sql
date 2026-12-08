-- ============================================================
-- Silk Route - Batch 3 migration: email OTP purpose, attempt
-- tracking and delivery status.
--
-- * Additive only: adds columns, CHECK constraints and one index
--   to email_otps. Nothing is dropped, truncated or recreated.
-- * Does not touch the users table, its constraints or triggers.
-- * Existing OTP rows keep their otp_hash, expires_at, is_used and
--   created_at. They read as purpose = 'VERIFY', failed_attempts = 0
--   and delivery_status = NULL ("legacy, delivered before Batch 3").
-- * Safe to run more than once (IF NOT EXISTS / existence checks).
--
-- Review first, then run it yourself, for example:
--   psql -U postgres -d campus_marketplace -f db/batch3_auth_migration.sql
-- ============================================================

BEGIN;

-- Which flow a code belongs to. Existing rows become VERIFY.
ALTER TABLE email_otps
    ADD COLUMN IF NOT EXISTS purpose VARCHAR(20) NOT NULL DEFAULT 'VERIFY';

-- Wrong guesses against this code (the app retires the code at 5).
ALTER TABLE email_otps
    ADD COLUMN IF NOT EXISTS failed_attempts SMALLINT NOT NULL DEFAULT 0;

-- Email delivery record for this code.
--   NULL    = created before Batch 3 (no delivery tracking)
--   PENDING = row committed, email not yet confirmed
--   SENT    = mail server accepted the email (or dev console printed it)
--   FAILED  = sending failed; the code is retired and never usable
ALTER TABLE email_otps
    ADD COLUMN IF NOT EXISTS delivery_status VARCHAR(10);

ALTER TABLE email_otps
    ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMP;

-- Short technical reason for a failed send (never contains the code).
ALTER TABLE email_otps
    ADD COLUMN IF NOT EXISTS delivery_error VARCHAR(255);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_otp_purpose'
          AND conrelid = 'email_otps'::regclass
    ) THEN
        ALTER TABLE email_otps
            ADD CONSTRAINT chk_otp_purpose
            CHECK (purpose IN ('VERIFY', 'RESET_PASSWORD'));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_otp_failed_attempts'
          AND conrelid = 'email_otps'::regclass
    ) THEN
        ALTER TABLE email_otps
            ADD CONSTRAINT chk_otp_failed_attempts
            CHECK (failed_attempts >= 0);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'chk_otp_delivery_status'
          AND conrelid = 'email_otps'::regclass
    ) THEN
        ALTER TABLE email_otps
            ADD CONSTRAINT chk_otp_delivery_status
            CHECK (delivery_status IS NULL
                   OR delivery_status IN ('PENDING', 'SENT', 'FAILED'));
    END IF;
END $$;

-- Speeds up "latest code for this user and purpose" and the
-- cooldown / hourly-limit counts.
CREATE INDEX IF NOT EXISTS idx_email_otps_user_purpose_created
    ON email_otps (user_id, purpose, created_at DESC);

COMMIT;

-- Optional read-only check after running:
--   SELECT purpose, delivery_status, COUNT(*) FROM email_otps GROUP BY 1, 2;
