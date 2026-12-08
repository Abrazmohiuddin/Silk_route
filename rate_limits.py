"""Database-backed rate limits for abuse-prone actions (no extra dependency).

Each rule counts the user's own rows created in a recent window. Because
the rows are already stored, the limit holds across restarts and across
several app processes. Table and column names below are constants, never
user input.
"""

# name -> (SQL counting the user's recent actions, limit, human window)
_RULES = {
    "post": (
        "SELECT COUNT(*) AS n FROM community_posts "
        "WHERE author_id = %s AND created_at > LOCALTIMESTAMP - INTERVAL '1 hour'",
        5, "an hour",
    ),
    "comment": (
        "SELECT COUNT(*) AS n FROM community_comments "
        "WHERE author_id = %s AND created_at > LOCALTIMESTAMP - INTERVAL '10 minutes'",
        30, "10 minutes",
    ),
    "report": (
        "SELECT COUNT(*) AS n FROM community_reports "
        "WHERE reporter_id = %s AND created_at > LOCALTIMESTAMP - INTERVAL '1 day'",
        10, "a day",
    ),
    "message": (
        "SELECT COUNT(*) AS n FROM messages "
        "WHERE sender_id = %s AND sent_at > LOCALTIMESTAMP - INTERVAL '5 minutes'",
        30, "5 minutes",
    ),
    "direct_conversation": (
        "SELECT COUNT(*) AS n FROM conversations "
        "WHERE buyer_id = %s AND listing_id IS NULL AND created_at > LOCALTIMESTAMP - INTERVAL '1 hour'",
        15, "an hour",
    ),
    # Batch 6
    "offer": (
        "SELECT COUNT(*) AS n FROM offers "
        "WHERE buyer_id = %s AND created_at > LOCALTIMESTAMP - INTERVAL '1 hour'",
        10, "an hour",
    ),
    "follow": (
        "SELECT COUNT(*) AS n FROM user_follows "
        "WHERE follower_id = %s AND created_at > LOCALTIMESTAMP - INTERVAL '1 hour'",
        60, "an hour",
    ),
    "user_report": (
        "SELECT COUNT(*) AS n FROM user_reports "
        "WHERE reporter_id = %s AND created_at > LOCALTIMESTAMP - INTERVAL '1 day'",
        10, "a day",
    ),
    "share": (
        "SELECT COUNT(*) AS n FROM messages "
        "WHERE sender_id = %s AND kind = 'SHARE' AND sent_at > LOCALTIMESTAMP - INTERVAL '1 hour'",
        40, "an hour",
    ),
    "video_upload": (
        "SELECT COUNT(*) AS n FROM media_files "
        "WHERE owner_id = %s AND kind = 'VIDEO' AND created_at > LOCALTIMESTAMP - INTERVAL '1 day'",
        20, "a day",
    ),
    "attachment": (
        "SELECT COUNT(*) AS n FROM media_files "
        "WHERE owner_id = %s AND kind IN ('IMAGE', 'DOCUMENT', 'AUDIO') "
        "AND created_at > LOCALTIMESTAMP - INTERVAL '1 hour'",
        60, "an hour",
    ),
}


def limit_message(cur, rule: str, user_id: int):
    """Return an error message if the user is over the limit, else None."""
    sql, limit, window = _RULES[rule]
    cur.execute(sql, (user_id,))
    if cur.fetchone()["n"] >= limit:
        return f"You've reached the limit of {limit} in {window}. Please wait a little and try again."
    return None


# ============================================================
# Batch 7A: signed-out actions (login, sign-up, password reset, resend)
# ============================================================
# These are counted in the auth_attempts table (db/batch7a_auth_migration.sql).
# IP addresses and emails are never stored: only a keyed hash (HMAC with the
# server secret), so the table can't be read back into addresses.
#
# Limits are generous per IP on purpose: many students share one campus
# network address. Per-account rules are the tight ones.
import hashlib as _hashlib
import hmac as _hmac
import random as _random

AUTH_KINDS = ("LOGIN_FAIL", "REGISTER", "RESET_REQUEST", "RESEND")

# kind -> [(scope, limit, window in minutes)]; scope "ip" or "subject"
AUTH_RULES = {
    "REGISTER": [("ip", 30, 60)],
    "RESET_REQUEST": [("ip", 20, 60), ("subject", 3, 60)],
    "RESEND": [("ip", 30, 60)],
    "LOGIN_FAIL": [("ip", 100, 15)],  # hard stop for one network; accounts get CAPTCHA instead
}
LOGIN_CAPTCHA_WINDOW_MINUTES = 15
LOGIN_CAPTCHA_AFTER_ACCOUNT = 3   # failed logins for one account
LOGIN_CAPTCHA_AFTER_IP = 10       # failed logins from one network address
AUTH_ATTEMPTS_KEEP_DAYS = 7


def auth_key(secret: bytes, value: str) -> str:
    """Keyed hash of an IP address or email/account marker (64 hex characters)."""
    return _hmac.new(secret, (value or "").encode("utf-8"), _hashlib.sha256).hexdigest()


def auth_limit_wait(cur, kind: str, ip_hash: str, subject_hash: str = None) -> int:
    """Seconds until this action is allowed again (0 = allowed now)."""
    wait = 0
    for scope, limit, minutes in AUTH_RULES.get(kind, ()):
        column, value = ("ip_hash", ip_hash) if scope == "ip" else ("subject_hash", subject_hash)
        if not value:
            continue
        cur.execute(
            f"""
            SELECT COUNT(*) AS n,
                   EXTRACT(EPOCH FROM (LOCALTIMESTAMP - MIN(created_at))) AS oldest_age
            FROM auth_attempts
            WHERE kind = %s AND {column} = %s
              AND created_at > LOCALTIMESTAMP - make_interval(mins => %s);
            """,
            (kind, value, minutes),
        )
        row = cur.fetchone()
        if row["n"] >= limit and row["oldest_age"] is not None:
            wait = max(wait, int(minutes * 60 - float(row["oldest_age"]) + 0.999))
    return max(0, wait)


def record_auth_attempt(cur, kind: str, ip_hash: str, subject_hash: str = None) -> None:
    cur.execute(
        "INSERT INTO auth_attempts (kind, ip_hash, subject_hash) VALUES (%s, %s, %s);",
        (kind, ip_hash, subject_hash),
    )
    if _random.random() < 0.02:  # occasional clean-up of old rows
        cur.execute(
            "DELETE FROM auth_attempts WHERE created_at < LOCALTIMESTAMP - make_interval(days => %s);",
            (AUTH_ATTEMPTS_KEEP_DAYS,),
        )


def login_captcha_required(cur, ip_hash: str, subject_hash: str = None) -> bool:
    """True after 3 failed logins for this account, or 10 from this address, in 15 minutes."""
    cur.execute(
        """
        SELECT
            COUNT(*) FILTER (WHERE subject_hash = %(s)s) AS account_fails,
            COUNT(*) FILTER (WHERE ip_hash = %(ip)s) AS ip_fails
        FROM auth_attempts
        WHERE kind = 'LOGIN_FAIL'
          AND (ip_hash = %(ip)s OR subject_hash = %(s)s)
          AND created_at > LOCALTIMESTAMP - make_interval(mins => %(m)s);
        """,
        {"s": subject_hash or "", "ip": ip_hash, "m": LOGIN_CAPTCHA_WINDOW_MINUTES},
    )
    row = cur.fetchone()
    return row["account_fails"] >= LOGIN_CAPTCHA_AFTER_ACCOUNT or row["ip_fails"] >= LOGIN_CAPTCHA_AFTER_IP


def clear_login_failures(cur, subject_hash: str) -> None:
    """After a successful login the account starts clean (the network count stays)."""
    cur.execute("DELETE FROM auth_attempts WHERE kind = 'LOGIN_FAIL' AND subject_hash = %s;", (subject_hash,))


def wait_text(seconds: int) -> str:
    if seconds < 90:
        return f"{seconds} seconds"
    return f"{(seconds + 59) // 60} minutes"
