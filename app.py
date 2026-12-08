import hashlib
import hmac
import os
import re
import secrets
import sys
import time
import uuid
from datetime import datetime
from decimal import Decimal, InvalidOperation
from functools import wraps

import psycopg2
import psycopg2.errors
import psycopg2.extras
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from db import close_db, get_db
import community
import media_store
import messaging
import notifications
import social
import admin as admin_area
from mailer import MailConfig, MailError, send_email
from profile_media import (
    AVATAR_MAX_BYTES,
    COVER_MAX_BYTES,
    ImageUploadError,
    delete_profile_image,
    read_checked_image,
    save_profile_image,
)
import rate_limits
from rate_limits import limit_message
from turnstile import TurnstileConfig, TurnstileResult, verify as turnstile_verify
from universities import DEFAULT_UNIVERSITY_CODE, active_universities, get_university, university_for_email

load_dotenv()

# ------------------------------------------------------------
# Environment: APP_ENV must be exactly "development" to relax any
# safety check. Missing or unknown values run in strict production mode.
# ------------------------------------------------------------
APP_ENV_RAW = (os.getenv("APP_ENV") or "").strip().lower()
APP_ENV = "development" if APP_ENV_RAW == "development" else "production"

_WEAK_SECRET_KEYS = {"", "dev-secret", "dev-secret-change-later", "change-me", "changeme", "secret"}
_secret_key = os.getenv("FLASK_SECRET_KEY", "")
if APP_ENV != "development" and (_secret_key in _WEAK_SECRET_KEYS or len(_secret_key) < 32):
    raise RuntimeError(
        "FLASK_SECRET_KEY is missing or is a development value, which is refused because APP_ENV is "
        f"'{APP_ENV_RAW or 'not set'}' (treated as production). Set APP_ENV=development for local "
        "work, or set FLASK_SECRET_KEY to a long random value, e.g. the output of: "
        "python -c \"import secrets; print(secrets.token_hex(32))\""
    )

app = Flask(__name__)
app.secret_key = _secret_key or "dev-secret"
app.teardown_appcontext(close_db)

# Session cookie is not sent on cross-site POSTs (extra CSRF defence).
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# CSRF (Batch 6): every POST, PUT, PATCH and DELETE request is checked.
# Forms carry a csrf_token field; JavaScript requests send the X-CSRFToken
# header (base.html adds both automatically as a safety net). Batch 3-5
# views also keep their @csrf_required decorator, which is now redundant.
app.config["WTF_CSRF_CHECK_DEFAULT"] = True
app.config["WTF_CSRF_TIME_LIMIT"] = None  # token lives as long as the session
csrf = CSRFProtect(app)

MAIL = MailConfig(APP_ENV)
CAPTCHA = TurnstileConfig(APP_ENV)

# Batch 7A: server secret for keyed hashes (email codes, and the IP/email
# markers in auth_attempts). OTP_PEPPER is optional; without it the Flask
# secret key is used. Changing it makes codes already sent stop working.
AUTH_SECRET = ((os.getenv("OTP_PEPPER") or "").strip() or app.secret_key).encode("utf-8")

UPLOAD_FOLDER = os.path.join(app.root_path, "static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

# Uploads (Batch 6): the ordinary limit stays 5 MB for every form, as before.
# Only the media pages below get a larger limit, per request, and it is checked
# before the body is read (see enforce_upload_limits).
DEFAULT_UPLOAD_LIMIT = 5 * 1024 * 1024
UPLOAD_LIMITS = {
    "community_new_post": 110 * 1024 * 1024,   # up to 4 images + one 100 MB video
    "community_edit_post": 110 * 1024 * 1024,
    "shorts_new": 55 * 1024 * 1024,
    "legacy_shorts": 55 * 1024 * 1024,         # old /shorts/new form, redirected to /clips/new
    "chat": 55 * 1024 * 1024,                  # attachments (largest: 50 MB video)
}
app.config["MAX_CONTENT_LENGTH"] = DEFAULT_UPLOAD_LIMIT

# Private media (videos, Shorts, chat files, voice notes): outside static/,
# served only through /media/<key> after an access check.
MEDIA_ROOT = os.getenv("MEDIA_ROOT") or os.path.join(app.root_path, "media")
media_store.init(MEDIA_ROOT)

# Must match listings.title VARCHAR(100) and listings.price DECIMAL(10,2) in db/schema.sql
LISTING_TITLE_MAX_LENGTH = 100
LISTING_PRICE_MAX = Decimal("99999999.99")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# Pages that show save state must not be served from the browser cache,
# otherwise pressing Back can show hearts that no longer match the database.
NO_STORE_ENDPOINTS = {
    "index", "listing_detail", "saved_listings", "user_profile", "profile_edit", "settings",
    # Batch 5: pages showing likes, saves, read state or unread counts
    "inbox", "chat", "community_feed", "community_post", "community_saved", "notifications_center",
    # Batch 6: follow state, offers, orders, block state, shorts
    "dashboard", "people", "follow_list", "following_list", "transactions", "transaction_detail", "shorts", "short_link",
}


@app.after_request
def disable_cache_for_save_state(response):
    if request.endpoint in NO_STORE_ENDPOINTS and g.get("user"):
        response.headers["Cache-Control"] = "no-store"
    return response


def wants_json() -> bool:
    return "application/json" in (request.headers.get("Accept") or "")


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


# ============================================================
# HELPERS: Session Loading, Route Protection & OTP Generation
# ============================================================
# Settings used when a user has no user_settings row yet
DEFAULT_USER_SETTINGS = {
    "theme": None,
    "profile_visibility": "public",
    "email_offer_received": True,
    "email_offer_decided": True,
    "email_new_message": True,
}
THEME_CHOICES = ("light", "dark", "system")
PROFILE_VISIBILITY_CHOICES = ("public", "students")


def load_user_settings(cur, user_id: int) -> dict:
    cur.execute(
        """
        SELECT theme, profile_visibility, email_offer_received, email_offer_decided, email_new_message
        FROM user_settings
        WHERE user_id = %s;
        """,
        (user_id,),
    )
    row = cur.fetchone()
    return dict(row) if row else dict(DEFAULT_USER_SETTINGS)


def save_user_settings(cur, user_id: int, **values) -> None:
    """Insert or update the caller's own settings row. Column names are whitelisted."""
    columns = [c for c in values if c in DEFAULT_USER_SETTINGS]
    if not columns:
        return
    cur.execute(
        f"""
        INSERT INTO user_settings (user_id, {", ".join(columns)})
        VALUES (%s, {", ".join(["%s"] * len(columns))})
        ON CONFLICT (user_id) DO UPDATE SET
            {", ".join(f"{c} = EXCLUDED.{c}" for c in columns)},
            updated_at = CURRENT_TIMESTAMP;
        """,
        (user_id, *[values[c] for c in columns]),
    )


def start_user_session(user_id: int) -> None:
    """Log a user in on this browser, remembering their current session_version.

    Bumping users.session_version later logs out every browser holding an
    older number (password change, reset, "log out of other devices")."""
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT session_version FROM users WHERE user_id = %s;", (user_id,))
        row = cur.fetchone()
    session.clear()
    session["user_id"] = user_id
    session["sv"] = row["session_version"] if row else 0


def count_unread_messages(cur, user_id: int) -> int:
    """Unread messages from the other participant, in listing and direct conversations."""
    cur.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM messages m
        JOIN conversations c ON m.conversation_id = c.conversation_id
        LEFT JOIN listings l ON c.listing_id = l.listing_id
        WHERE (c.buyer_id = %(uid)s OR l.seller_id = %(uid)s OR c.recipient_id = %(uid)s)
          AND m.sender_id <> %(uid)s
          AND m.is_read = FALSE;
        """,
        {"uid": user_id},
    )
    return cur.fetchone()["cnt"]


def mark_delivered(cur, user_id: int) -> None:
    """Stamp delivered_at on messages sent to this user that their app has now loaded."""
    cur.execute(
        """
        UPDATE messages m SET delivered_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
        FROM conversations c
        LEFT JOIN listings l ON c.listing_id = l.listing_id
        WHERE m.conversation_id = c.conversation_id
          AND m.delivered_at IS NULL
          AND m.sender_id <> %(uid)s
          AND (c.buyer_id = %(uid)s OR l.seller_id = %(uid)s OR c.recipient_id = %(uid)s);
        """,
        {"uid": user_id},
    )


def count_unread_notifications(cur, user_id: int) -> int:
    """Unread in-app notifications from active students (same rule as the list)."""
    cur.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM notifications n
        JOIN users actor ON actor.user_id = n.actor_id
        WHERE n.user_id = %(uid)s AND n.is_read = FALSE AND actor.is_active = TRUE
          AND NOT EXISTS (SELECT 1 FROM user_blocks ub
                          WHERE (ub.blocker_id = %(uid)s AND ub.blocked_id = n.actor_id)
                             OR (ub.blocker_id = n.actor_id AND ub.blocked_id = %(uid)s))
          AND (n.kind <> 'POST_LIKE' OR EXISTS (SELECT 1 FROM community_post_likes x
                                                WHERE x.post_id = n.post_id AND x.user_id = n.actor_id))
          AND (n.kind <> 'COMMENT_LIKE' OR EXISTS (SELECT 1 FROM community_comment_likes x
                                                   WHERE x.comment_id = n.comment_id AND x.user_id = n.actor_id));
        """,
        {"uid": user_id},
    )
    return cur.fetchone()["cnt"]


@app.before_request
def load_logged_in_user():
    """Load current user, their settings and unread message count into g for every request."""
    user_id = session.get("user_id")
    g.unread_count = 0
    g.unread_notifications = 0
    g.user_settings = dict(DEFAULT_USER_SETTINGS)
    if request.endpoint == "static":
        g.user = None
        return
    expire_old_listings(get_db())
    if user_id is None:
        g.user = None
        return

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT user_id, user_name, full_name, email, role, is_verified, is_active,
                   bio, avatar_url, cover_url, session_version, created_at
            FROM users
            WHERE user_id = %s;
            """,
            (user_id,),
        )
        user = cur.fetchone()

        # Sessions from before Batch 4 carry no "sv"; they count as version 0.
        if (
            user is None
            or not user["is_active"]
            or session.get("sv", 0) != user["session_version"]
        ):
            session.clear()
            g.user = None
            return

        user["university"] = university_for_email(user["email"])
        g.user = user
        g.user_settings = load_user_settings(cur, user_id)

        # Messages that reached this student's Silk Route count as delivered
        mark_delivered(cur, user_id)

        # Unread messages and in-app notifications for the sidebar badges
        g.unread_count = count_unread_messages(cur, user_id)
        g.unread_notifications = count_unread_notifications(cur, user_id)


# Batch 6: shared template values (report dialogs and limits appear on many pages)
app.jinja_env.globals.update(content_report_reasons=community.REPORT_REASONS, community_limits=community)


@app.template_filter("initials")
def initials_filter(name) -> str:
    """'Aamir Mir' -> 'AM'; a single word -> its first letter."""
    parts = [p for p in str(name or "").split() if p]
    if not parts:
        return "?"
    letters = parts[0][0] + (parts[-1][0] if len(parts) > 1 else "")
    return letters.upper()


@app.template_filter("compact_time")
def compact_time_filter(value) -> str:
    """Short timestamps: '3:05 PM' today, 'Yesterday', '7 Dec' this year, '7 Dec 2025' before."""
    if not value:
        return ""
    from datetime import datetime, timedelta
    now = datetime.now()
    if value.date() == now.date():
        return value.strftime("%I:%M %p").lstrip("0")
    if value.date() == (now - timedelta(days=1)).date():
        return "Yesterday"
    if value.year == now.year:
        return f"{value.day} {value.strftime('%b')}"
    return f"{value.day} {value.strftime('%b %Y')}"


@app.template_filter("relative_time")
def relative_time_filter(value) -> str:
    """'just now', '5 min ago', '3 h ago', else the compact date."""
    if not value:
        return ""
    from datetime import datetime
    seconds = (datetime.now() - value).total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} h ago"
    return compact_time_filter(value)


def enforce_upload_limits():
    """Per-page upload limit, applied before anything reads the body
    (it runs ahead of the CSRF check, which parses the form)."""
    if request.method != "POST":
        return None
    limit = UPLOAD_LIMITS.get(request.endpoint, DEFAULT_UPLOAD_LIMIT)
    try:
        request.max_content_length = limit  # Flask 3.1+: also covers uploads without Content-Length
    except AttributeError:
        pass  # older Flask: the global 5 MB limit applies to streamed bodies
    if request.content_length is not None and request.content_length > limit:
        raise RequestEntityTooLarge()
    return None


# Registered first, so it runs before CSRFProtect reads the form.
app.before_request_funcs.setdefault(None, []).insert(0, enforce_upload_limits)


@app.errorhandler(RequestEntityTooLarge)
def handle_upload_too_large(error):
    if wants_json():
        return jsonify(error="That upload is too large."), 413
    if request.endpoint == "chat" and request.view_args:
        flash("That attachment is too large. Videos can be up to 50 MB, files up to 10 MB.", "error")
        return redirect(url_for("chat", **request.view_args))
    if request.endpoint == "shorts_new":
        flash("That video is too large. Clips can be up to 50 MB.", "error")
        return redirect(url_for("shorts_new"))
    if request.endpoint == "profile_edit":
        flash("Those images are too large together. Upload at most 5 MB in one save.", "error")
        return redirect(url_for("profile_edit"))
    if request.endpoint in ("community_new_post", "community_edit_post"):
        flash("That upload is too large. Images can be up to 2 MB each and a video up to 100 MB.", "error")
        return redirect(request.path)
    flash("That upload is too large (5 MB at most).", "error")
    return redirect(_safe_back(url_for("index")))


def _safe_back(default):
    """Same-site page the request came from, else the default."""
    ref = request.referrer or ""
    root = request.host_url
    if ref.startswith(root):
        return "/" + ref[len(root):]
    return default


def login_required(view):
    """Decorator to block unauthenticated or unverified users from protected routes."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if g.user is None:
            # 6.1: come back here after signing in (same-site paths only)
            if request.method == "GET" and request.endpoint not in ("media_file", "media_poster"):
                nxt = request.full_path.rstrip("?")
                if nxt.startswith("/") and not nxt.startswith("//"):
                    session["next_after_login"] = nxt[:500]
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        if not g.user["is_verified"]:
            session["pending_verify_user_id"] = g.user["user_id"]
            flash("Please verify your university email first.", "error")
            return redirect(url_for("verify_otp"))
        return view(**kwargs)
    return wrapped_view


# ============================================================
# AUTH HELPERS: CSRF, validation, OTP issue / check, email
# ============================================================
OTP_TTL_MINUTES = 5  # Batch 7A (was 10)
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN_SECONDS = 60
OTP_MAX_PER_HOUR = 5
OTP_PURPOSE_VERIFY = "VERIFY"
OTP_PURPOSE_RESET = "RESET_PASSWORD"

AUTH_ENDPOINTS = {"register", "login", "verify_otp", "resend_otp", "forgot_password", "reset_password"}
REACTIVATE_WINDOW_SECONDS = 10 * 60
# Compared against when a login names no account, so both cases take as long.
_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_hex(16))


def _startup_report():
    """Print configuration problems once at startup. Never prints secrets or codes."""
    lines = []
    if APP_ENV_RAW not in ("development", "production"):
        lines.append(f"APP_ENV is '{APP_ENV_RAW or 'not set'}': running in STRICT PRODUCTION mode. "
                     "Set APP_ENV=development for local work.")
    lines += MAIL.problems() + MAIL.warnings() + CAPTCHA.problems()
    if MAIL.is_console:
        lines.append("MAIL_BACKEND=console: verification codes are printed to this terminal, NOT emailed.")
    if not media_store.av_available():
        lines.append("FFmpeg (ffmpeg + ffprobe) not found: video, Clip and voice uploads are switched off. "
                     "Install it (winget install Gyan.FFmpeg) or set FFMPEG_PATH / FFPROBE_PATH.")
    if lines:
        print("\n[Silk Route config] APP_ENV=" + APP_ENV, file=sys.stderr)
        for line in lines:
            print("  - " + line, file=sys.stderr)
        print("", file=sys.stderr, flush=True)


# Database objects each batch's migration creates. Checked once at startup so a
# missing migration stops the app with instructions instead of crashing pages.
REQUIRED_MIGRATIONS = (
    ("db/batch3_auth_migration.sql", "SELECT 1 FROM information_schema.columns "
     "WHERE table_schema = current_schema() AND table_name = 'email_otps' AND column_name = 'purpose'"),
    ("db/batch4_account_migration.sql", "SELECT 1 WHERE to_regclass('user_settings') IS NOT NULL "
     "AND to_regclass('notification_events') IS NOT NULL"),
    ("db/batch5_community_migration.sql", "SELECT 1 FROM information_schema.columns "
     "WHERE table_schema = current_schema() AND table_name = 'conversations' AND column_name = 'recipient_id' "
     "AND to_regclass('notifications') IS NOT NULL AND to_regclass('community_posts') IS NOT NULL"),
    ("db/batch6_social_media_migration.sql", "SELECT 1 FROM information_schema.columns "
     "WHERE table_schema = current_schema() AND table_name = 'messages' AND column_name = 'updated_at' "
     "AND to_regclass('user_blocks') IS NOT NULL AND to_regclass('media_files') IS NOT NULL "
     "AND to_regclass('order_events') IS NOT NULL"),
    ("db/batch6_1a_migration.sql", "SELECT 1 FROM information_schema.columns "
     "WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'is_demo' "
     "AND EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_notifications_kind' "
     "AND pg_get_constraintdef(oid) LIKE '%REVIEW_RECEIVED%')"),
    ("db/batch7_migration.sql", "SELECT 1 WHERE to_regclass('auth_attempts') IS NOT NULL "
     "AND to_regclass('platform_admins') IS NOT NULL AND to_regclass('admin_audit_log') IS NOT NULL"),
)


def _check_database_schema():
    try:
        conn = psycopg2.connect(
            host=os.getenv("DB_HOST", "localhost"), port=os.getenv("DB_PORT", "5432"),
            dbname=os.getenv("DB_NAME", "campus_marketplace"), user=os.getenv("DB_USER", "postgres"),
            password=os.getenv("DB_PASSWORD"), connect_timeout=5,
        )
    except psycopg2.Error as exc:
        print(f"\n[Silk Route database] Could not connect to check the schema: {type(exc).__name__}. "
              "Pages will fail until the database is reachable.\n", file=sys.stderr, flush=True)
        return
    try:
        missing = []
        with conn.cursor() as cur:
            for filename, sql in REQUIRED_MIGRATIONS:
                cur.execute(sql)
                if cur.fetchone() is None:
                    missing.append(filename)
    finally:
        conn.close()
    if missing:
        raise SystemExit(
            "\n[Silk Route database] This database is missing migrations: " + ", ".join(missing) + ".\n"
            "Back up the database, then run each missing file in this order with psql, e.g.\n"
            "  psql -U postgres -d " + os.getenv("DB_NAME", "campus_marketplace") + " -v ON_ERROR_STOP=1 -f " + missing[0] + "\n"
            "See TESTING.md for the full Windows steps. The app was not started.\n"
        )


_startup_report()
if os.getenv("SILK_SKIP_SCHEMA_CHECK") != "1":
    _check_database_schema()


def csrf_required(view):
    """Check the CSRF token on POST requests to this view."""
    @wraps(view)
    def wrapped_view(**kwargs):
        if request.method == "POST":
            csrf.protect()
        return view(**kwargs)
    return wrapped_view


@app.errorhandler(CSRFError)
def handle_csrf_error(error):
    if wants_json():
        return jsonify(error="Your session expired. Reload the page and try again."), 400
    if (not session.get("user_id") and request.endpoint not in AUTH_ENDPOINTS
            and request.endpoint not in ("resend_otp", "reactivate_account", "verify_otp")):
        # Logged out (or session ended): the login page is the useful next step
        flash("Please log in to continue.", "error")
        return redirect(url_for("login"))
    flash("Your form expired or could not be verified. Please try again.", "error")
    if request.endpoint == "resend_otp":
        return redirect(url_for("verify_otp"))
    if request.endpoint in AUTH_ENDPOINTS:
        return redirect(url_for(request.endpoint))
    if request.endpoint == "profile_edit":
        return redirect(url_for("profile_edit"))
    if request.endpoint == "reactivate_account":
        return redirect(url_for("login"))
    if (request.endpoint or "").startswith("settings"):
        return redirect(url_for("settings"))
    if request.endpoint == "chat" and request.view_args:
        return redirect(url_for("chat", **request.view_args))
    if request.endpoint == "community_new_post":
        return redirect(url_for("community_new_post"))
    if request.endpoint in ("community_edit_post", "community_like_post", "community_save_post",
                            "community_add_comment", "community_delete_post") and request.view_args:
        return redirect(url_for("community_post", post_id=request.view_args["post_id"]))
    if (request.endpoint or "").startswith("community"):
        return redirect(url_for("community_feed"))
    if (request.endpoint or "").startswith("notification"):
        return redirect(url_for("notifications_center"))
    if (request.endpoint or "").startswith("admin."):
        return redirect(url_for("admin.login") if not session.get("admin_id") else url_for("admin.overview"))
    if request.endpoint == "start_direct_conversation" and request.view_args:
        return redirect(url_for("user_profile", username=request.view_args["username"]))
    if request.endpoint == "logout":
        return redirect(url_for("index"))
    return redirect(_safe_back(url_for("index")))


def auth_page_context():
    """Values every auth template needs."""
    return {
        "mail_is_console": MAIL.is_console,
        "mail_available": MAIL.available,
        "captcha_state": CAPTCHA.state,
        "turnstile_site_key": CAPTCHA.site_key if CAPTCHA.state == "enforced" else "",
        "app_env": APP_ENV,
    }


def captcha_check(action: str) -> TurnstileResult:
    """Turnstile result for this request and form. Skipped only in development without keys."""
    if CAPTCHA.state == "dev_disabled":
        return TurnstileResult(True, "skipped")
    return turnstile_verify(CAPTCHA, request.form.get("cf-turnstile-response", ""), request.remote_addr, action)


def client_ip_hash() -> str:
    """Keyed hash of the visitor's address (never stored in clear)."""
    return rate_limits.auth_key(AUTH_SECRET, "ip:" + (request.remote_addr or ""))


def auth_subject_hash(kind: str, value) -> str:
    return rate_limits.auth_key(AUTH_SECRET, f"{kind}:{value}")


def auth_limit_hit(kind: str, subject_hash: str = None) -> int:
    """Seconds to wait if this signed-out action is over its limit, else 0."""
    with get_db().cursor() as cur:
        return rate_limits.auth_limit_wait(cur, kind, client_ip_hash(), subject_hash)


def record_auth(kind: str, subject_hash: str = None) -> None:
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            rate_limits.record_auth_attempt(cur, kind, client_ip_hash(), subject_hash)


USERNAME_RE = re.compile(r"^[a-z0-9_.]{3,30}$")
EMAIL_LOCAL_RE = re.compile(r"^[a-z0-9._%+-]+$")
PHONE_STRIP_RE = re.compile(r"[\s\-().]")
INDIAN_MOBILE_RE = re.compile(r"^[6-9]\d{9}$")


def normalize_email(raw: str) -> str:
    return (raw or "").strip().lower()


def validate_university_email(email: str, university) -> str:
    """Return an error message, or '' if the email is valid for this university."""
    domains = " or ".join("@" + d for d in university.email_domains)
    if not email:
        return "Enter your university email."
    if len(email) > 255:
        return "That email address is too long."
    local, sep, domain = email.rpartition("@")
    if not sep or not local or not EMAIL_LOCAL_RE.match(local):
        return "Enter a valid email address."
    if domain not in university.email_domains:
        return f"Use your {university.short_name} email address (ending in {domains})."
    return ""


def normalize_phone(raw: str):
    """Return (10-digit Indian mobile or None, error message)."""
    value = PHONE_STRIP_RE.sub("", raw or "")
    if not value:
        return None, "Enter your mobile number."
    if value.startswith("+91"):
        value = value[3:]
    elif value.startswith("+"):
        return None, "Enter an Indian mobile number (+91)."
    elif len(value) == 12 and value.startswith("91"):
        value = value[2:]
    elif len(value) == 11 and value.startswith("0"):
        value = value[1:]
    if not INDIAN_MOBILE_RE.match(value):
        return None, "Enter a valid 10-digit Indian mobile number."
    return value, ""


def validate_new_password(password: str, confirm: str) -> str:
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if len(password) > 128:
        return "Password must be at most 128 characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must contain at least one letter and one number."
    if password != confirm:
        return "Passwords do not match."
    return ""


def validate_registration(form, university):
    """Return (errors dict, cleaned values). Nothing touches the database."""
    errors, clean = {}, {}

    full_name = " ".join((form.get("full_name") or "").split())
    if len(full_name) < 2:
        errors["full_name"] = "Enter your full name."
    elif len(full_name) > 100:
        errors["full_name"] = "Full name must be at most 100 characters."
    clean["full_name"] = full_name

    user_name = (form.get("user_name") or "").strip().lower()
    if not USERNAME_RE.match(user_name):
        errors["user_name"] = "Username must be 3-30 characters: lowercase letters, numbers, _ or ."
    clean["user_name"] = user_name

    if university is None:
        errors["university"] = "Choose your university."
    else:
        email = normalize_email(form.get("email"))
        message = validate_university_email(email, university)
        if message:
            errors["email"] = message
        clean["email"] = email

    phone, message = normalize_phone(form.get("phone"))
    if message:
        errors["phone"] = message
    clean["phone"] = phone

    message = validate_new_password(form.get("password") or "", form.get("confirm_password") or "")
    if message:
        errors["password"] = message
    return errors, clean


def hash_otp(code: str) -> str:
    """Keyed hash (Batch 7A): without the server secret a stored hash can't be
    turned back into the 6-digit code by trying all million values."""
    return hmac.new(AUTH_SECRET, ("otp:" + code).encode("utf-8"), hashlib.sha256).hexdigest()


def legacy_hash_otp(code: str) -> str:
    """Batch 3 format (unkeyed). Still accepted so codes emailed just before the
    upgrade keep working; they expire within minutes."""
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


class OtpSendResult:
    """status: sent | failed | cooldown | limit"""

    def __init__(self, status: str, wait_seconds: int = 0):
        self.status = status
        self.wait_seconds = max(0, int(wait_seconds))


def _otp_send_waits(cur, user_id: int):
    """Seconds until the cooldown and the hourly limit allow another code (0 = allowed).

    Counts codes of every purpose that were emailed (or are being emailed) since
    Batch 3. Failed sends and pre-Batch 3 codes (never emailed) are not counted."""
    cur.execute(
        """
        SELECT
            EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - MAX(created_at))) AS since_last,
            COUNT(*) FILTER (WHERE created_at > CURRENT_TIMESTAMP - INTERVAL '1 hour') AS last_hour,
            EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - MIN(created_at) FILTER (
                WHERE created_at > CURRENT_TIMESTAMP - INTERVAL '1 hour'))) AS since_oldest_in_hour
        FROM email_otps
        WHERE user_id = %s
          AND delivery_status IN ('PENDING', 'SENT');
        """,
        (user_id,),
    )
    row = cur.fetchone()
    cooldown_wait = 0
    if row["since_last"] is not None:
        cooldown_wait = OTP_RESEND_COOLDOWN_SECONDS - float(row["since_last"])
    hourly_wait = 0
    if row["last_hour"] >= OTP_MAX_PER_HOUR and row["since_oldest_in_hour"] is not None:
        hourly_wait = 3600 - float(row["since_oldest_in_hour"])
    return max(0, int(cooldown_wait + 0.999)), max(0, int(hourly_wait + 0.999))


def _otp_email(purpose: str, code: str):
    if purpose == OTP_PURPOSE_RESET:
        subject = "Your Silk Route password reset code"
        body = (
            f"Your Silk Route password reset code is: {code}\n\n"
            f"It expires in {OTP_TTL_MINUTES} minutes and can be used once. "
            "Silk Route will never ask you for this code by message or phone.\n\n"
            "If your account has not been verified yet, completing the reset also verifies "
            "your email address.\n\n"
            "If you did not ask to reset your password, ignore this email. Your password will not change.\n"
        )
    else:
        subject = "Your Silk Route verification code"
        body = (
            f"Your Silk Route email verification code is: {code}\n\n"
            f"It expires in {OTP_TTL_MINUTES} minutes and can be used once. "
            "Silk Route will never ask you for this code by message or phone.\n\n"
            "If you did not create a Silk Route account, you can ignore this email.\n"
        )
    return subject, body


def issue_otp(user_id: int, email: str, purpose: str) -> OtpSendResult:
    """Create a code and email it.

    Step 1 (transaction): lock the user row, enforce cooldown / hourly limit,
            store the hashed code as PENDING, commit.
    Step 2 (no transaction open): send the email.
    Step 3 (transaction): record SENT and retire older codes of this purpose,
            or record FAILED and retire the new code (older codes stay usable).
    The plain code only exists in memory and in the email."""
    conn = get_db()
    code = f"{secrets.randbelow(1_000_000):06d}"

    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id FROM users WHERE user_id = %s FOR NO KEY UPDATE;", (user_id,))
            if cur.fetchone() is None:
                return OtpSendResult("failed")
            cooldown_wait, hourly_wait = _otp_send_waits(cur, user_id)
            if hourly_wait:
                return OtpSendResult("limit", hourly_wait)
            if cooldown_wait:
                return OtpSendResult("cooldown", cooldown_wait)
            cur.execute(
                """
                INSERT INTO email_otps (user_id, otp_hash, expires_at, purpose, delivery_status)
                VALUES (%s, %s, CURRENT_TIMESTAMP + make_interval(mins => %s), %s, 'PENDING')
                RETURNING otp_id;
                """,
                (user_id, hash_otp(code), OTP_TTL_MINUTES, purpose),
            )
            otp_id = cur.fetchone()["otp_id"]

    subject, body = _otp_email(purpose, code)
    error = None
    try:
        send_email(MAIL, email, subject, body)
    except MailError as exc:
        error = str(exc)[:255]
        app.logger.warning("Email for otp_id=%s (user_id=%s, %s) failed: %s", otp_id, user_id, purpose, error)

    with conn:
        with conn.cursor() as cur:
            if error is None:
                cur.execute(
                    "UPDATE email_otps SET delivery_status = 'SENT', delivered_at = CURRENT_TIMESTAMP "
                    "WHERE otp_id = %s;",
                    (otp_id,),
                )
                # A new code invalidates every older unused code of the same purpose.
                cur.execute(
                    """
                    UPDATE email_otps SET is_used = TRUE
                    WHERE user_id = %s AND purpose = %s AND is_used = FALSE AND otp_id <> %s;
                    """,
                    (user_id, purpose, otp_id),
                )
            else:
                cur.execute(
                    "UPDATE email_otps SET delivery_status = 'FAILED', is_used = TRUE, delivery_error = %s "
                    "WHERE otp_id = %s;",
                    (error, otp_id),
                )
    return OtpSendResult("sent" if error is None else "failed")


def consume_otp(cur, user_id: int, purpose: str, code: str):
    """Check a code inside the caller's transaction.

    Returns (status, attempts_left), status in ok | wrong | locked | expired | none.
    Only codes of the given purpose are considered, so a RESET_PASSWORD code
    can never verify an account through /verify-otp and vice versa."""
    cur.execute("SELECT user_id FROM users WHERE user_id = %s FOR NO KEY UPDATE;", (user_id,))
    cur.execute(
        """
        SELECT otp_id, otp_hash, failed_attempts,
               (expires_at <= CURRENT_TIMESTAMP) AS is_expired
        FROM email_otps
        WHERE user_id = %s
          AND purpose = %s
          AND is_used = FALSE
          AND (delivery_status IS NULL OR delivery_status IN ('PENDING', 'SENT'))
        ORDER BY created_at DESC, otp_id DESC
        LIMIT 1
        FOR UPDATE;
        """,
        (user_id, purpose),
    )
    otp = cur.fetchone()
    if otp is None:
        return "none", 0
    if otp["is_expired"]:
        return "expired", 0
    if hmac.compare_digest(otp["otp_hash"], hash_otp(code)) or hmac.compare_digest(otp["otp_hash"], legacy_hash_otp(code)):
        cur.execute("UPDATE email_otps SET is_used = TRUE WHERE otp_id = %s;", (otp["otp_id"],))
        return "ok", 0

    attempts = otp["failed_attempts"] + 1
    if attempts >= OTP_MAX_ATTEMPTS:
        cur.execute(
            "UPDATE email_otps SET failed_attempts = %s, is_used = TRUE WHERE otp_id = %s;",
            (attempts, otp["otp_id"]),
        )
        return "locked", 0
    cur.execute("UPDATE email_otps SET failed_attempts = %s WHERE otp_id = %s;", (attempts, otp["otp_id"]))
    return "wrong", OTP_MAX_ATTEMPTS - attempts


def verify_page_state(user_id: int):
    """Delivery status of the latest verification code and the resend wait, for the template."""
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT delivery_status, is_used, (expires_at > CURRENT_TIMESTAMP) AS not_expired
                FROM email_otps
                WHERE user_id = %s AND purpose = %s
                ORDER BY created_at DESC, otp_id DESC
                LIMIT 1;
                """,
                (user_id, OTP_PURPOSE_VERIFY),
            )
            latest = cur.fetchone()
            cooldown_wait, hourly_wait = _otp_send_waits(cur, user_id)

    if latest is None:
        delivery = "none"
    elif latest["delivery_status"] == "FAILED":
        delivery = "failed"
    elif latest["is_used"] or not latest["not_expired"]:
        delivery = "inactive"
    elif latest["delivery_status"] == "SENT":
        delivery = "sent"
    elif latest["delivery_status"] == "PENDING":
        delivery = "pending"
    else:
        delivery = "legacy"
    return {"delivery": delivery, "resend_wait": max(cooldown_wait, hourly_wait)}


def _wait_text(seconds: int) -> str:
    if seconds < 90:
        return f"{seconds} seconds"
    return f"{(seconds + 59) // 60} minutes"


def flash_otp_result(result: OtpSendResult, email: str):
    if result.status == "sent":
        if MAIL.is_console:
            flash("Development mode: no email was sent. The code was printed in the Flask terminal.", "success")
        else:
            flash(f"We emailed a new 6-digit code to {email}. It expires in {OTP_TTL_MINUTES} minutes.", "success")
    elif result.status == "cooldown":
        flash(f"A code was sent less than a minute ago. You can request another in {_wait_text(result.wait_seconds)}.", "error")
    elif result.status == "limit":
        flash(f"Too many codes requested. Try again in {_wait_text(result.wait_seconds)}.", "error")
    else:
        flash("We couldn't send the email, so no new code was sent. Please try 'Resend code' again in a moment.", "error")


# ============================================================
# HOMEPAGE
# ============================================================
# Used in marketplace queries on v_listing_cards: hide deactivated sellers.
ACTIVE_SELLER_SQL = "seller_id IN (SELECT user_id FROM users WHERE is_active = TRUE)"


@app.route("/")
def index():
    # 6.1: visitors see the public landing page. University content (listings,
    # Community, Clips, people) is only shown after sign-in, inside the
    # student's own university.
    if g.user is None:
        return render_template("landing.html", universities=active_universities())
    if not g.user["is_verified"]:
        session["pending_verify_user_id"] = g.user["user_id"]
        return redirect(url_for("verify_otp"))
    return marketplace_home()


def marketplace_home():
    search_query = request.args.get("q", "").strip()
    selected_category = request.args.get("category", "").strip()
    show_sold = request.args.get("show_sold") == "1"
    sort_by = request.args.get("sort", "newest").strip()

    order_clauses = {
        "newest": """
            CASE status
                WHEN 'AVAILABLE' THEN 1
                WHEN 'RESERVED' THEN 2
                ELSE 3
            END,
            created_at DESC
        """,
        "price_asc": """
            CASE status
                WHEN 'AVAILABLE' THEN 1
                WHEN 'RESERVED' THEN 2
                ELSE 3
            END,
            price ASC,
            created_at DESC
        """,
        "price_desc": """
            CASE status
                WHEN 'AVAILABLE' THEN 1
                WHEN 'RESERVED' THEN 2
                ELSE 3
            END,
            price DESC,
            created_at DESC
        """,
    }
    if sort_by not in order_clauses:
        sort_by = "newest"

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT category_id, category_name, parent_category_id
            FROM categories
            ORDER BY parent_category_id NULLS FIRST, category_name;
        """)
        categories = cur.fetchall()

        # Listings of deactivated sellers are hidden (kept in the database, not changed).
        if show_sold:
            sql = f"""
                SELECT *
                FROM v_listing_cards
                WHERE status IN ('AVAILABLE', 'RESERVED', 'SOLD', 'RENTED')
                  AND {ACTIVE_SELLER_SQL}
            """
        else:
            sql = f"""
                SELECT *
                FROM v_listing_cards
                WHERE status IN ('AVAILABLE', 'RESERVED')
                  AND {ACTIVE_SELLER_SQL}
            """
        params = []
        if g.user:
            # Students who blocked each other don't see each other's listings
            sql += " AND " + social.not_blocked_sql("%s", "seller_id")
            params.extend([g.user["user_id"], g.user["user_id"]])
            # 6.1: only listings from the viewer's own university
            sql += (" AND seller_id IN (SELECT su.user_id FROM users su"
                    " WHERE split_part(su.email, '@', 2) = ANY(%s))")
            params.append(community.viewer_domains(g.user))

        if search_query:
            sql += " AND (title ILIKE %s OR description ILIKE %s)"
            like_pattern = f"%{community.escape_like(search_query[:100])}%"
            params.extend([like_pattern, like_pattern])

        if selected_category.isdigit():
            sql += """
                AND (
                    category_id = %s
                    OR category_id IN (
                        SELECT category_id FROM categories WHERE parent_category_id = %s
                    )
                )
            """
            cat_id = int(selected_category)
            params.extend([cat_id, cat_id])

        sql += f" ORDER BY {order_clauses[sort_by]};"

        cur.execute(sql, params)
        listings = cur.fetchall()

        saved_listing_ids = set()
        if g.user:
            cur.execute(
                "SELECT listing_id FROM saved_listings WHERE user_id = %s;",
                (g.user["user_id"],),
            )
            saved_listing_ids = {row["listing_id"] for row in cur.fetchall()}

    return render_template(
        "index.html",
        listings=listings,
        categories=categories,
        search_query=search_query,
        selected_category=selected_category,
        show_sold=show_sold,
        sort_by=sort_by,
        saved_listing_ids=saved_listing_ids,
    )


# ============================================================
# AUTH ROUTES: Register, OTP Verify, Resend, Login, Logout
# ============================================================
@app.route("/register", methods=["GET", "POST"])
@csrf_required
def register():
    if g.user:
        return redirect(url_for("index"))

    def render(form, errors=None, existing_unverified=False, status=200):
        return render_template(
            "register.html",
            form=form,
            errors=errors or {},
            existing_unverified=existing_unverified,
            universities=active_universities(),
            **auth_page_context(),
        ), status

    if request.method == "GET":
        university = get_university(request.args.get("university")) or get_university(DEFAULT_UNIVERSITY_CODE)
        return render({"university": university.code})

    # Keep what the user typed (never the passwords) for re-display
    form = {key: request.form.get(key, "") for key in ("full_name", "user_name", "university", "email", "phone")}
    university = get_university(form["university"])

    if not MAIL.available or CAPTCHA.state == "unavailable":
        flash("Registration is temporarily unavailable because email or CAPTCHA is not configured on this server.", "error")
        return render(form, status=503)

    wait = auth_limit_hit("REGISTER")
    if wait:
        flash(f"Too many sign-up attempts from this network. Please try again in {rate_limits.wait_text(wait)}.", "error")
        return render(form, status=429)

    errors, clean = validate_registration(request.form, university)
    cap = captcha_check("register")
    if not cap.ok:
        errors["captcha"] = cap.message
    else:
        record_auth("REGISTER")
    if errors:
        flash("Please fix the highlighted fields.", "error")
        return render(form, errors, status=400)

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT is_verified FROM users WHERE email = %s;", (clean["email"],))
        existing = cur.fetchone()
        if existing:
            if not existing["is_verified"]:
                # Unfinished registration: never overwrite it and never create a second account.
                return render(form, existing_unverified=True, status=409)
            errors["email"] = "An account with this email already exists. Log in, or reset your password."
        cur.execute("SELECT 1 FROM users WHERE user_name = %s;", (clean["user_name"],))
        if cur.fetchone():
            errors["user_name"] = "That username is already taken."
        # Also matches older rows saved as +91XXXXXXXXXX or 0XXXXXXXXXX (read-only check).
        cur.execute(
            r"""
            SELECT 1 FROM users
            WHERE phone = %s
               OR regexp_replace(phone, '\D', '', 'g') IN (%s, '91' || %s, '0' || %s)
            LIMIT 1;
            """,
            (clean["phone"], clean["phone"], clean["phone"], clean["phone"]),
        )
        if cur.fetchone():
            errors["phone"] = "That phone number is already registered."
    if errors:
        flash("Please fix the highlighted fields.", "error")
        return render(form, errors, status=409)

    password_hash = generate_password_hash(request.form.get("password", ""))
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (user_name, full_name, email, phone, password_hash)
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING user_id, email;
                    """,
                    (clean["user_name"], clean["full_name"], clean["email"], clean["phone"], password_hash),
                )
                new_user = cur.fetchone()
    except psycopg2.errors.UniqueViolation as e:
        # Another request registered the same details a moment ago
        cname = e.diag.constraint_name or ""
        if "email" in cname:
            errors["email"] = "An account with this email already exists. Log in, or reset your password."
        elif "user_name" in cname:
            errors["user_name"] = "That username is already taken."
        elif "phone" in cname:
            errors["phone"] = "That phone number is already registered."
        flash("Please fix the highlighted fields." if errors else "Those account details are already in use.", "error")
        return render(form, errors, status=409)
    except (psycopg2.errors.CheckViolation, psycopg2.errors.RaiseException,
            psycopg2.errors.StringDataRightTruncation) as e:
        app.logger.warning("Registration rejected by the database: %s", e.diag.message_primary)
        flash("Those details were rejected. Please check them and try again.", "error")
        return render(form, status=400)

    session.clear()
    session["pending_verify_user_id"] = new_user["user_id"]

    result = issue_otp(new_user["user_id"], new_user["email"], OTP_PURPOSE_VERIFY)
    if result.status == "sent":
        if MAIL.is_console:
            flash("Account created. Development mode: no email was sent; the code was printed in the Flask terminal.", "success")
        else:
            flash(f"Account created. We emailed a 6-digit code to {new_user['email']}.", "success")
    else:
        flash("Your account was created, but we couldn't send the verification email. "
              "Use 'Resend code' below to try again.", "error")
    return redirect(url_for("verify_otp"))


@app.route("/verify-otp", methods=["GET", "POST"])
@csrf_required
def verify_otp():
    user_id = session.get("pending_verify_user_id")
    if not user_id:
        flash("No pending verification found. Please log in or sign up.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT user_id, email, is_verified, is_active FROM users WHERE user_id = %s;", (user_id,))
        target_user = cur.fetchone()

    if not target_user or not target_user["is_active"]:
        session.pop("pending_verify_user_id", None)
        return redirect(url_for("login"))

    if target_user["is_verified"]:
        session.pop("pending_verify_user_id", None)
        flash("Your email is already verified. Please log in.", "success")
        return redirect(url_for("login"))

    def render(status=200):
        return render_template(
            "verify_otp.html",
            email=target_user["email"],
            otp_ttl_minutes=OTP_TTL_MINUTES,
            **verify_page_state(user_id),
            **auth_page_context(),
        ), status

    if request.method == "POST":
        otp_input = request.form.get("otp", "").strip()
        if len(otp_input) != 6 or not otp_input.isdigit():
            flash("Please enter the 6-digit code from the email.", "error")
            return render(400)

        with conn:
            with conn.cursor() as cur:
                # Only VERIFY codes are checked here; password-reset codes never verify.
                status, attempts_left = consume_otp(cur, user_id, OTP_PURPOSE_VERIFY, otp_input)
                if status == "ok":
                    cur.execute("UPDATE users SET is_verified = TRUE WHERE user_id = %s;", (user_id,))

        if status != "ok":
            if status == "wrong":
                flash(f"Incorrect code. {attempts_left} attempt{'s' if attempts_left != 1 else ''} left.", "error")
            elif status == "locked":
                flash("Too many incorrect attempts. That code no longer works; request a new one.", "error")
            elif status == "expired":
                flash("That code has expired. Request a new one.", "error")
            else:
                flash("There is no active code for your account. Request a new one.", "error")
            return render(400)

        start_user_session(user_id)
        flash("University email verified! You are now logged in.", "success")
        return redirect(url_for("index"))

    return render()


@app.route("/resend-otp", methods=["POST"])
@csrf_required
def resend_otp():
    user_id = session.get("pending_verify_user_id")
    if not user_id:
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT email, is_verified, is_active FROM users WHERE user_id = %s;", (user_id,))
        user = cur.fetchone()

    if not user or not user["is_active"]:
        session.pop("pending_verify_user_id", None)
        return redirect(url_for("login"))
    if user["is_verified"]:
        session.pop("pending_verify_user_id", None)
        flash("Your email is already verified. Please log in.", "success")
        return redirect(url_for("login"))
    if not MAIL.available:
        flash("Email delivery is not configured on this server, so no code was sent.", "error")
        return redirect(url_for("verify_otp"))
    if CAPTCHA.state == "unavailable":
        flash("A new code can't be sent right now because the CAPTCHA isn't configured on this server.", "error")
        return redirect(url_for("verify_otp"))
    wait = auth_limit_hit("RESEND")
    if wait:
        flash(f"Too many code requests from this network. Please try again in {rate_limits.wait_text(wait)}.", "error")
        return redirect(url_for("verify_otp"))
    cap = captcha_check("resend")
    if not cap.ok:
        flash(cap.message + " No new code was sent.", "error")
        return redirect(url_for("verify_otp"))
    record_auth("RESEND")

    flash_otp_result(issue_otp(user_id, user["email"], OTP_PURPOSE_VERIFY), user["email"])
    return redirect(url_for("verify_otp"))


@app.route("/login", methods=["GET", "POST"])
@csrf_required
def login():
    if g.user:
        return redirect(url_for("index"))

    ip_hash = client_ip_hash()

    def captcha_needed(subject_hash=None) -> bool:
        if CAPTCHA.state == "dev_disabled":
            return False
        with get_db().cursor() as cur:
            return rate_limits.login_captcha_required(cur, ip_hash, subject_hash)

    def render(identifier="", status=200, captcha_required=False, captcha_error=""):
        return render_template(
            "login.html",
            identifier=identifier,
            universities=active_universities(),
            default_university=DEFAULT_UNIVERSITY_CODE,
            captcha_required=captcha_required,
            captcha_error=captcha_error,
            **auth_page_context(),
        ), status

    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip().lower()[:255]
        password = request.form.get("password", "")[:1024]

        wait = auth_limit_hit("LOGIN_FAIL")
        if wait:
            flash(f"Too many failed logins from this network. Please try again in {rate_limits.wait_text(wait)}.", "error")
            return render(identifier, 429, captcha_required=True)

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, user_name, email, password_hash, is_verified, is_active, deactivated_at
                FROM users
                WHERE email = %s OR user_name = %s;
                """,
                (identifier, identifier),
            )
            user = cur.fetchone()

        # Failed logins are counted per account (or per typed name when there is
        # no such account, so the answer never shows which names exist).
        subject_hash = auth_subject_hash("login", user["user_id"] if user else identifier)
        if captcha_needed(subject_hash):
            cap = captcha_check("login")
            if not cap.ok:
                message = cap.message
                if cap.reason == "missing":
                    message = "Please complete the check below, then log in again."
                return render(identifier, 400, captcha_required=True, captcha_error=message)

        # Same work whether or not the account exists (no timing hint).
        password_ok = check_password_hash(user["password_hash"] if user else _DUMMY_PASSWORD_HASH, password)
        if not user or not password_ok:
            record_auth("LOGIN_FAIL", subject_hash)
            flash("Invalid username/email or password.", "error")
            return render(identifier, 401, captcha_required=captcha_needed(subject_hash))

        with conn:
            with conn.cursor() as cur:
                rate_limits.clear_login_failures(cur, subject_hash)

        if not user["is_active"]:
            if user["deactivated_at"] is not None:
                # Self-deactivated: the correct password was just given, so offer
                # reactivation. The marker is short-lived and grants nothing else.
                session.clear()
                session["reactivate_user_id"] = user["user_id"]
                session["reactivate_until"] = int(time.time()) + REACTIVATE_WINDOW_SECONDS
                return redirect(url_for("reactivate_account"))
            # Suspended by the Global Admin (Batch 7): normal login cannot undo that.
            flash("This account has been suspended. Contact Silk Route support if you think this is a mistake.", "error")
            return render(identifier, 403)

        if not user["is_verified"]:
            # Resume an unfinished registration
            session.clear()
            session["pending_verify_user_id"] = user["user_id"]
            if not MAIL.available:
                flash("Your email isn't verified yet, and email delivery isn't configured on this server, "
                      "so we can't send a code right now.", "error")
                return redirect(url_for("verify_otp"))
            result = issue_otp(user["user_id"], user["email"], OTP_PURPOSE_VERIFY)
            if result.status == "cooldown":
                flash("Your email isn't verified yet. A code was sent less than a minute ago; "
                      "enter it below or request a new one shortly.", "success")
            else:
                if result.status == "sent":
                    flash("Your email isn't verified yet.", "success")
                flash_otp_result(result, user["email"])
            return redirect(url_for("verify_otp"))

        nxt = session.get("next_after_login") or ""
        start_user_session(user["user_id"])
        flash(f"Welcome back, @{user['user_name']}!", "success")
        if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
            return redirect(nxt)
        return redirect(url_for("index"))

    return render(captcha_required=captcha_needed())


GENERIC_RESET_MESSAGE = (
    "If an account exists for that email, we've tried to send it a password reset code. "
    "Codes expire after {ttl} minutes. If nothing arrives, check your spam folder or request another code in a minute."
)


@app.route("/forgot-password", methods=["GET", "POST"])
@csrf_required
def forgot_password():
    if g.user:
        return redirect(url_for("index"))

    def render(email="", errors=None, status=200):
        return render_template(
            "forgot_password.html", email=email, errors=errors or {}, **auth_page_context()
        ), status

    if request.method == "GET":
        return render(session.get("reset_email", ""))

    email = normalize_email(request.form.get("email"))
    if not MAIL.available or CAPTCHA.state == "unavailable":
        flash("Password reset is temporarily unavailable because email or CAPTCHA is not configured on this server.", "error")
        return render(email, status=503)

    wait = auth_limit_hit("RESET_REQUEST")
    if wait:
        flash(f"Too many reset requests from this network. Please try again in {rate_limits.wait_text(wait)}.", "error")
        return render(email, status=429)

    errors = {}
    if not email or "@" not in email or len(email) > 255:
        errors["email"] = "Enter the university email you registered with."
    cap = captcha_check("forgot")
    if not cap.ok:
        errors["captcha"] = cap.message
    if errors:
        return render(email, errors, 400)

    # Per-email limit (3 an hour). Over it, the answer looks exactly the same
    # but nothing is sent, so the page never reveals whether an account exists.
    email_hash = auth_subject_hash("reset", email)
    email_over_limit = bool(auth_limit_hit("RESET_REQUEST", email_hash))
    record_auth("RESET_REQUEST", email_hash)

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT user_id, is_active FROM users WHERE email = %s;", (email,))
        user = cur.fetchone()

    if user and user["is_active"] and not email_over_limit:
        result = issue_otp(user["user_id"], email, OTP_PURPOSE_RESET)
        if result.status != "sent":
            app.logger.info("Password reset code for user_id=%s not sent: %s", user["user_id"], result.status)

    # Same response whether or not the account exists, and whatever happened above.
    session["reset_email"] = email
    flash(GENERIC_RESET_MESSAGE.format(ttl=OTP_TTL_MINUTES), "success")
    return redirect(url_for("reset_password"))


@app.route("/reset-password", methods=["GET", "POST"])
@csrf_required
def reset_password():
    if g.user:
        return redirect(url_for("index"))

    email = session.get("reset_email")
    if not email:
        flash("Enter your email first to get a reset code.", "error")
        return redirect(url_for("forgot_password"))

    def render(errors=None, status=200):
        return render_template(
            "reset_password.html", email=email, errors=errors or {},
            otp_max_attempts=OTP_MAX_ATTEMPTS, **auth_page_context()
        ), status

    if request.method == "GET":
        return render()

    code = request.form.get("otp", "").strip()
    errors = {}
    if len(code) != 6 or not code.isdigit():
        errors["otp"] = "Enter the 6-digit code from the email."
    message = validate_new_password(request.form.get("password") or "", request.form.get("confirm_password") or "")
    if message:
        errors["password"] = message
    if errors:
        return render(errors, 400)

    conn = get_db()
    status, was_unverified = "none", False
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id, is_verified, is_active FROM users WHERE email = %s;", (email,))
            user = cur.fetchone()
            if user and user["is_active"]:
                # Only RESET_PASSWORD codes are checked here.
                status, _ = consume_otp(cur, user["user_id"], OTP_PURPOSE_RESET, code)
                if status == "ok":
                    was_unverified = not user["is_verified"]
                    cur.execute(
                        "UPDATE users SET password_hash = %s, is_verified = TRUE, "
                        "session_version = session_version + 1 WHERE user_id = %s;",
                        (generate_password_hash(request.form.get("password", "")), user["user_id"]),
                    )
                    # Retire every other outstanding code (both purposes) for this account
                    cur.execute(
                        "UPDATE email_otps SET is_used = TRUE WHERE user_id = %s AND is_used = FALSE;",
                        (user["user_id"],),
                    )

    if status != "ok":
        # Same message for wrong, expired, locked or unknown, so nothing reveals whether the account exists
        errors["otp"] = ("That code is incorrect or has expired. After "
                         f"{OTP_MAX_ATTEMPTS} incorrect attempts a code stops working; request a new one if needed.")
        return render(errors, 400)

    session.clear()
    if was_unverified:
        flash("Your password has been reset. Because you confirmed this email address, "
              "your account is now verified too. Please log in with your new password.", "success")
    else:
        flash("Your password has been reset. Please log in with your new password.", "success")
    return redirect(url_for("login"))


@app.route("/logout", methods=["POST"])
def logout():
    # A session holding only a pending OTP verification (no user_id) means the
    # user is leaving the verify screen; the account itself is kept as-is.
    exiting_verification = (
        "pending_verify_user_id" in session and "user_id" not in session
    )
    session.clear()
    if exiting_verification:
        flash("Verification cancelled. Your account is kept, so log in any time to finish verifying.", "success")
        return redirect(url_for("login"))
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


# ============================================================
# LISTING ROUTES: Create, Detail View, Soft-Remove, Save, Report
# ============================================================
@app.route("/listings/new", methods=["GET", "POST"])
@login_required
def new_listing():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            SELECT category_id, category_name, parent_category_id
            FROM categories
            ORDER BY parent_category_id NULLS FIRST, category_name;
        """)
        categories = cur.fetchall()

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        category_id = request.form.get("category_id", "").strip()
        listing_type = request.form.get("listing_type", "SALE").strip()
        item_condition = request.form.get("item_condition", "").strip() or None
        price_raw = request.form.get("price", "").strip()

        # Services do not have a physical condition
        if listing_type == "SERVICE":
            item_condition = None

        # Basic validation before touching disk or PostgreSQL
        if not title or not description or not category_id.isdigit():
            flash("Title, description, and category are required.", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        if len(title) > LISTING_TITLE_MAX_LENGTH:
            flash(f"Title must be {LISTING_TITLE_MAX_LENGTH} characters or fewer.", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        try:
            price = Decimal(price_raw)
            if not price.is_finite() or price < 0 or price > LISTING_PRICE_MAX:
                raise InvalidOperation
        except InvalidOperation:
            flash("Price must be a valid number between 0 and 99,999,999.", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        # Validate uploaded files (optional, up to 4 photos)
        uploaded_files = [f for f in request.files.getlist("images") if f and f.filename]
        if len(uploaded_files) > 4:
            flash("You can upload at most 4 images per listing.", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

        for f in uploaded_files:
            if not allowed_file(f.filename):
                flash(f"Unsupported file type: {f.filename}. Use PNG, JPG, JPEG, or WEBP.", "error")
                return render_template("new_listing.html", categories=categories, form=request.form)

        saved_disk_paths = []
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO listings
                            (seller_id, category_id, title, description, price, item_condition, listing_type, expires_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, LOCALTIMESTAMP + make_interval(days => %s))
                        RETURNING listing_id;
                        """,
                        (
                            g.user["user_id"],
                            int(category_id),
                            title,
                            description,
                            price,
                            item_condition,
                            listing_type,
                            LISTING_LIFETIME_DAYS,
                        ),
                    )
                    listing_id = cur.fetchone()["listing_id"]

                    for idx, file in enumerate(uploaded_files):
                        safe_name = secure_filename(file.filename)
                        ext = safe_name.rsplit(".", 1)[1].lower()
                        unique_name = f"{uuid.uuid4().hex}.{ext}"
                        disk_path = os.path.join(UPLOAD_FOLDER, unique_name)
                        file.save(disk_path)
                        saved_disk_paths.append(disk_path)

                        # First photo becomes primary (satisfies uq_one_primary_image)
                        cur.execute(
                            """
                            INSERT INTO images (listing_id, image_url, is_primary)
                            VALUES (%s, %s, %s);
                            """,
                            (listing_id, f"/static/uploads/{unique_name}", idx == 0),
                        )

            flash("Listing published!", "success")
            return redirect(url_for("listing_detail", listing_id=listing_id))

        except (
            psycopg2.errors.CheckViolation,
            psycopg2.errors.RaiseException,
            psycopg2.errors.StringDataRightTruncation,
            psycopg2.errors.NumericValueOutOfRange,
        ) as e:
            # Roll back any files saved to disk if PostgreSQL rejected the transaction
            for path in saved_disk_paths:
                if os.path.exists(path):
                    os.remove(path)
            flash(f"Could not create listing: {e.diag.message_primary}", "error")
            return render_template("new_listing.html", categories=categories, form=request.form)

    return render_template("new_listing.html", categories=categories, form={})


@app.route("/listing/<int:listing_id>")
@login_required
def listing_detail(listing_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT v.*, u.is_verified AS seller_is_verified, u.is_active AS seller_is_active,
                   u.bio AS seller_bio, u.avatar_url AS seller_avatar_url, u.email AS seller_email
            FROM v_listing_cards v
            JOIN users u ON v.seller_id = u.user_id
            WHERE v.listing_id = %s;
            """,
            (listing_id,),
        )
        listing = cur.fetchone()

        if not listing:
            abort(404)

        is_seller = g.user is not None and g.user["user_id"] == listing["seller_id"]
        seller_email = listing.pop("seller_email")
        # 6.1: a listing is visible only inside its seller's university
        if not is_seller and not same_university(seller_email):
            abort(404)
        seller_uni = university_for_email(seller_email)
        listing["seller_university"] = seller_uni.name if seller_uni else None
        if listing["status"] == "REMOVED" and not is_seller:
            abort(404)
        if not listing["seller_is_active"]:
            abort(404)
        if g.user and not is_seller and social.is_blocked(cur, g.user["user_id"], listing["seller_id"]):
            abort(404)
        cur.execute("SELECT expires_at FROM listings WHERE listing_id = %s;", (listing_id,))
        listing = dict(listing, expires_at=cur.fetchone()["expires_at"])

        cur.execute(
            """
            SELECT image_id, image_url, is_primary
            FROM images
            WHERE listing_id = %s
            ORDER BY is_primary DESC, image_id ASC;
            """,
            (listing_id,),
        )
        images = cur.fetchall()

        cur.execute("SELECT * FROM v_user_ratings WHERE user_id = %s;", (listing["seller_id"],))
        seller_rating = cur.fetchone()

        # Check database-backed saved/bookmark status for current user
        is_saved = False
        if g.user:
            cur.execute(
                """
                SELECT 1
                FROM saved_listings
                WHERE user_id = %s AND listing_id = %s;
                """,
                (g.user["user_id"], listing_id),
            )
            is_saved = cur.fetchone() is not None

        # Fetch offer context for the logged-in user
        my_offers = []
        seller_offers = []
        pending_offer_count = 0
        if g.user and is_seller:
            cur.execute(
                f"""
                SELECT o.offer_id, o.offered_price, o.status, o.created_at,
                       b.user_name AS buyer_username, b.full_name AS buyer_name, b.avatar_url AS buyer_avatar_url,
                       (SELECT ord.order_id FROM orders ord WHERE ord.offer_id = o.offer_id) AS order_id
                FROM offers o JOIN users b ON b.user_id = o.buyer_id
                WHERE o.listing_id = %(lid)s AND b.is_active AND {social.not_blocked_sql('%(uid)s', 'b.user_id')}
                ORDER BY CASE o.status WHEN 'PENDING' THEN 1 WHEN 'ACCEPTED' THEN 2 ELSE 3 END, o.created_at DESC;
                """,
                {"lid": listing_id, "uid": g.user["user_id"]},
            )
            seller_offers = cur.fetchall()
            pending_offer_count = sum(1 for o in seller_offers if o["status"] == "PENDING")
        elif g.user:
            cur.execute(
                """
                SELECT o.offer_id, o.offered_price, o.status, o.created_at,
                       (SELECT ord.order_id FROM orders ord WHERE ord.offer_id = o.offer_id) AS order_id
                FROM offers o
                WHERE o.listing_id = %s AND o.buyer_id = %s
                ORDER BY o.created_at DESC;
                """,
                (listing_id, g.user["user_id"]),
            )
            my_offers = cur.fetchall()

        # Reviews of the seller from buyers of THIS listing: the same rows the
        # seller's profile shows (one review record, two places).
        cur.execute(
            f"""
            SELECT r.review_id, r.rating, r.comment, r.created_at,
                   rv.user_name AS reviewer_username, rv.full_name AS reviewer_name,
                   rv.avatar_url AS reviewer_avatar_url
            FROM reviews r
            JOIN orders o ON o.order_id = r.order_id
            JOIN offers ofr ON ofr.offer_id = o.offer_id
            JOIN users rv ON rv.user_id = r.reviewer_id
            WHERE ofr.listing_id = %(lid)s AND r.reviewer_id = ofr.buyer_id
              AND rv.is_active AND {social.not_blocked_sql('%(uid)s', 'rv.user_id')}
            ORDER BY r.created_at DESC, r.review_id DESC
            LIMIT 50;
            """,
            {"lid": listing_id, "uid": g.user["user_id"]},
        )
        listing_reviews = cur.fetchall()
        reviews_to_write = _reviews_to_write(cur, g.user["user_id"], listing_id=listing_id)

    return render_template(
        "listing_detail.html",
        listing_reviews=listing_reviews,
        reviews_to_write=reviews_to_write,
        review_min=REVIEW_COMMENT_MIN,
        review_max=REVIEW_COMMENT_MAX,
        listing=listing,
        images=images,
        seller_rating=seller_rating,
        is_seller=is_seller,
        is_saved=is_saved,
        my_offers=my_offers,
        seller_offers=seller_offers,
        has_pending_offer=any(o["status"] == "PENDING" for o in my_offers),
        pending_offer_count=pending_offer_count,
    )


@app.route("/listing/<int:listing_id>/save", methods=["POST"])
def toggle_save_listing(listing_id):
    wants_json = "application/json" in request.headers.get("Accept", "")

    # save_action="save" / "unsave" makes the request idempotent, so a stale page or a
    # double click can never do the opposite of what the user sees.
    # Anything else falls back to the old toggle behaviour.
    action = request.form.get("save_action", "").strip().lower()
    if action not in ("save", "unsave"):
        action = "toggle"

    if g.user is None:
        if wants_json:
            return jsonify({"error": "Authentication required."}), 401
        flash("Please log in to save listings to your account.", "error")
        return redirect(url_for("login"))

    if not g.user["is_verified"]:
        # verify_otp needs this key, for fetch requests too
        session["pending_verify_user_id"] = g.user["user_id"]
        if wants_json:
            return jsonify({"error": "Email verification required."}), 403
        flash("Please verify your university email first.", "error")
        return redirect(url_for("verify_otp"))

    user_id = g.user["user_id"]
    conn = get_db()
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT l.status, u.email AS seller_email, l.seller_id FROM listings l "
                    "JOIN users u ON u.user_id = l.seller_id WHERE l.listing_id = %s;",
                    (listing_id,),
                )
                listing = cur.fetchone()
                if listing and listing["seller_id"] != user_id and not same_university(listing["seller_email"]):
                    listing = None  # 6.1: other universities' listings don't exist here
                if not listing or listing["status"] == "REMOVED":
                    if wants_json:
                        return jsonify({"error": "Listing not found."}), 404
                    abort(404)

                if action == "toggle":
                    cur.execute(
                        "SELECT 1 FROM saved_listings WHERE user_id = %s AND listing_id = %s;",
                        (user_id, listing_id),
                    )
                    action = "unsave" if cur.fetchone() else "save"

                if action == "unsave":
                    cur.execute(
                        "DELETE FROM saved_listings WHERE user_id = %s AND listing_id = %s;",
                        (user_id, listing_id),
                    )
                    saved = False
                else:
                    # Works with or without a UNIQUE (user_id, listing_id) constraint
                    cur.execute(
                        """
                        INSERT INTO saved_listings (user_id, listing_id)
                        SELECT %s, %s
                        WHERE NOT EXISTS (
                            SELECT 1 FROM saved_listings
                            WHERE user_id = %s AND listing_id = %s
                        );
                        """,
                        (user_id, listing_id, user_id, listing_id),
                    )
                    saved = True
    except psycopg2.errors.UniqueViolation:
        # A parallel request saved the same listing first: it is saved either way
        saved = True

    if wants_json:
        return jsonify({"saved": saved}), 200

    flash(
        "Listing saved to your account." if saved else "Removed from saved listings.",
        "success",
    )
    return redirect(url_for("listing_detail", listing_id=listing_id))


@app.route("/saved")
@login_required
def saved_listings():
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                v.*,
                s.saved_at
            FROM (
                -- GROUP BY collapses any duplicate saved rows into one card
                SELECT listing_id, MAX(created_at) AS saved_at
                FROM saved_listings
                WHERE user_id = %s
                GROUP BY listing_id
            ) s
            JOIN v_listing_cards v ON s.listing_id = v.listing_id
            JOIN users seller ON seller.user_id = v.seller_id AND seller.is_active = TRUE
            WHERE v.status <> 'REMOVED'
            ORDER BY s.saved_at DESC;
            """,
            (g.user["user_id"],),
        )
        listings = cur.fetchall()

    return render_template("saved.html", listings=listings)


@app.route("/listing/<int:listing_id>/report", methods=["POST"])
@login_required
def report_listing(listing_id):
    allowed_reasons = {
        "Wrong category",
        "Suspicious or spam",
        "Prohibited item",
        "Other",
    }
    reason = request.form.get("report_reason", "").strip()
    details = request.form.get("report_details", "").strip()[:500] or None

    if reason not in allowed_reasons:
        flash("Please select a valid report reason.", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT seller_id, status FROM listings WHERE listing_id = %s;",
                (listing_id,),
            )
            listing = cur.fetchone()

            if not listing or listing["status"] == "REMOVED":
                abort(404)

            if listing["seller_id"] == g.user["user_id"]:
                flash("You cannot report your own listing.", "error")
                return redirect(url_for("listing_detail", listing_id=listing_id))

            cur.execute(
                """
                INSERT INTO listing_reports (listing_id, reporter_id, reason, details)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (listing_id, reporter_id) DO NOTHING
                RETURNING report_id;
                """,
                (listing_id, g.user["user_id"], reason, details),
            )
            inserted = cur.fetchone()

    if inserted:
        flash("Report submitted. Thank you for helping keep Silk Route accurate.", "success")
    else:
        flash("You have already reported this listing.", "error")

    return redirect(url_for("listing_detail", listing_id=listing_id))


LISTING_LIFETIME_DAYS = 60
_EXPIRY_STATE = {"last": 0.0}


def expire_old_listings(conn) -> None:
    """Mark AVAILABLE listings past expires_at as EXPIRED.

    There is no background scheduler, so this runs when pages load, at most
    once every 10 minutes per app process. Sellers can renew from their
    dashboard or the listing page."""
    now = time.monotonic()
    if now - _EXPIRY_STATE["last"] < 600:
        return
    _EXPIRY_STATE["last"] = now
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE listings SET status = 'EXPIRED'
                    WHERE status = 'AVAILABLE' AND expires_at IS NOT NULL AND expires_at < LOCALTIMESTAMP;
                    """
                )
    except psycopg2.Error:
        app.logger.exception("Listing expiry check failed")
        conn.rollback()


def _listing_return_target(listing_id):
    """Where to go after a seller action: the dashboard if it came from there."""
    nxt = request.form.get("next", "")
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return url_for("listing_detail", listing_id=listing_id)


@app.route("/listing/<int:listing_id>/remove", methods=["POST"])
@login_required
def remove_listing(listing_id):
    """Take the seller's own listing off the marketplace (status REMOVED).

    Nothing is deleted: offers, orders and reviews stay for the record.
    A RESERVED listing has a transaction in progress, which must be
    completed or cancelled first; SOLD and RENTED listings are history."""
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT status FROM listings WHERE listing_id = %s AND seller_id = %s FOR UPDATE;",
                (listing_id, g.user["user_id"]),
            )
            row = cur.fetchone()
            if not row:
                abort(404)
            if row["status"] not in ("AVAILABLE", "EXPIRED"):
                reason = {
                    "RESERVED": "It has a transaction in progress. Complete or cancel that first.",
                    "REMOVED": "It's already removed.",
                }.get(row["status"], "Sold and rented listings stay as history.")
                flash("This listing can't be removed. " + reason, "error")
                return redirect(_listing_return_target(listing_id))
            cur.execute("UPDATE listings SET status = 'REMOVED' WHERE listing_id = %s;", (listing_id,))
            # Open offers on a removed listing can never be accepted
            cur.execute(
                "UPDATE offers SET status = 'CANCELLED' WHERE listing_id = %s AND status = 'PENDING';",
                (listing_id,),
            )

    flash("Listing removed. It no longer appears in the marketplace.", "success")
    nxt = request.form.get("next", "")
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return redirect(nxt)
    return redirect(url_for("dashboard", tab="marketplace"))


@app.route("/listing/<int:listing_id>/renew", methods=["POST"])
@login_required
def renew_listing(listing_id):
    """Put an expired (or soon expiring) listing back for another 60 days."""
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                UPDATE listings
                SET status = 'AVAILABLE', expires_at = LOCALTIMESTAMP + INTERVAL '{LISTING_LIFETIME_DAYS} days'
                WHERE listing_id = %s AND seller_id = %s AND status IN ('AVAILABLE', 'EXPIRED')
                RETURNING listing_id;
                """,
                (listing_id, g.user["user_id"]),
            )
            done = cur.fetchone()
    if done:
        flash(f"Listing renewed for {LISTING_LIFETIME_DAYS} days.", "success")
    else:
        flash("Only your available or expired listings can be renewed.", "error")
    return redirect(_listing_return_target(listing_id))


@app.route("/listing/<int:listing_id>/returned", methods=["POST"])
@login_required
def mark_rental_returned(listing_id):
    """A rented item came back: the listing is available again."""
    uid = g.user["user_id"]
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                f"""
                UPDATE listings
                SET status = 'AVAILABLE', expires_at = LOCALTIMESTAMP + INTERVAL '{LISTING_LIFETIME_DAYS} days'
                WHERE listing_id = %s AND seller_id = %s AND status = 'RENTED'
                RETURNING listing_id;
                """,
                (listing_id, uid),
            )
            done = cur.fetchone()
            if done:
                cur.execute(
                    """
                    INSERT INTO order_events (order_id, actor_id, event)
                    SELECT o.order_id, %s, 'RETURNED'
                    FROM orders o JOIN offers ofr ON ofr.offer_id = o.offer_id
                    WHERE ofr.listing_id = %s AND o.status = 'COMPLETED'
                    ORDER BY o.completed_at DESC NULLS LAST, o.order_id DESC
                    LIMIT 1;
                    """,
                    (uid, listing_id),
                )
    if done:
        flash("Marked as returned. The listing is available again.", "success")
    else:
        flash("Only your rented listings can be marked as returned.", "error")
    return redirect(_listing_return_target(listing_id))


# ============================================================
# OFFERS, DASHBOARD & ACID ORDER ROUTES
# ============================================================
# ============================================================
# EMAIL NOTIFICATIONS (offers and messages; see notifications.py)
# ============================================================
def _open_db_connection():
    """A standalone connection for the notification thread (no Flask g there)."""
    return psycopg2.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=os.getenv("DB_PORT", "5432"),
        dbname=os.getenv("DB_NAME", "campus_marketplace"),
        user=os.getenv("DB_USER", "postgres"),
        password=os.getenv("DB_PASSWORD"),
        cursor_factory=psycopg2.extras.RealDictCursor,
    )


def absolute_url(endpoint: str, **values) -> str:
    """Link for an email. PUBLIC_BASE_URL (optional) overrides the request's host."""
    base = (os.getenv("PUBLIC_BASE_URL") or request.url_root).rstrip("/")
    return base + url_for(endpoint, **values)


def notify(user_id: int, kind: str, event_key: str, subject: str, lines) -> str:
    body = "\n\n".join(lines) + (
        "\n\nYou can turn these emails off in Settings > Notifications: "
        + absolute_url("settings", _anchor="notifications") + "\n"
    )
    return notifications.queue_notification(
        get_db(), _open_db_connection, MAIL,
        user_id=user_id, kind=kind, event_key=event_key, subject=subject, body=body,
    )


def format_price(value) -> str:
    return "free" if value == 0 else f"\u20b9{value:,.0f}"


app.jinja_env.globals["format_price"] = format_price  # Batch 6: notification text macro on several pages


OFFER_NOTE = "Prices are agreed between students. Silk Route doesn't process payments."


def _parse_offer_price(raw: str):
    try:
        value = Decimal((raw or "").strip())
    except InvalidOperation:
        return None
    if not value.is_finite() or value < 0 or value > LISTING_PRICE_MAX or value != value.quantize(Decimal("0.01")):
        return None
    return value


@app.route("/listing/<int:listing_id>/offers", methods=["POST"])
@login_required
def make_offer(listing_id):
    uid = g.user["user_id"]
    offered_price = _parse_offer_price(request.form.get("offered_price"))
    if offered_price is None:
        flash("Enter a valid offer in rupees (0 or more, up to 2 decimals).", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT l.seller_id, l.title, l.status, l.price, u.is_active AS seller_is_active, u.email AS seller_email
            FROM listings l
            JOIN users u ON u.user_id = l.seller_id
            WHERE l.listing_id = %s;
            """,
            (listing_id,),
        )
        target = cur.fetchone()
        if not target or not target["seller_is_active"] or social.is_blocked(cur, uid, target["seller_id"]):
            abort(404)
        if target["seller_id"] != uid and not same_university(target["seller_email"]):
            abort(404)
    if target["seller_id"] == uid:
        flash("You can't make an offer on your own listing.", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))
    if target["status"] != "AVAILABLE":
        flash(f"This listing is {target['status'].lower()}, so it isn't taking offers.", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT 1 FROM offers WHERE listing_id = %s AND buyer_id = %s AND status = 'PENDING' FOR UPDATE;",
                    (listing_id, uid),
                )
                if cur.fetchone():
                    flash("You already have a pending offer on this listing. Withdraw it first to make a new one.",
                          "error")
                    return redirect(url_for("listing_detail", listing_id=listing_id))
                too_many = limit_message(cur, "offer", uid)
                if too_many:
                    flash(too_many, "error")
                    return redirect(url_for("listing_detail", listing_id=listing_id))
                cur.execute(
                    """
                    INSERT INTO offers (listing_id, buyer_id, offered_price)
                    VALUES (%s, %s, %s)
                    RETURNING offer_id;
                    """,
                    (listing_id, uid, offered_price),
                )
                offer_id = cur.fetchone()["offer_id"]
    except psycopg2.errors.UniqueViolation:
        flash("You already have a pending offer on this listing.", "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))
    except (psycopg2.errors.RaiseException, psycopg2.errors.CheckViolation) as e:
        # trg_no_self_offer, trg_offers_require_available_listing, ...
        flash(e.diag.message_primary, "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))

    flash("Offer sent. You'll be notified when the seller responds.", "success")
    notifications.create_in_app(
        conn, user_id=target["seller_id"], actor_id=uid,
        kind=notifications.IN_APP_OFFER_RECEIVED, dedupe_key=f"offer_received:{offer_id}", offer_id=offer_id,
    )
    notify(
        target["seller_id"], notifications.KIND_OFFER_RECEIVED, f"offer_received:{offer_id}",
        f"New offer on “{target['title'][:60]}”",
        [
            f"@{g.user['user_name']} offered {format_price(offered_price)} for your listing "
            f"“{target['title']}” on Silk Route.",
            "Review it in your dashboard: " + absolute_url("dashboard", tab="marketplace"),
        ],
    )
    return redirect(url_for("listing_detail", listing_id=listing_id))


def _dashboard_back():
    nxt = request.form.get("next", "")
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return redirect(nxt)
    return redirect(url_for("dashboard", tab="marketplace"))


@app.route("/offers/<int:offer_id>/accept", methods=["POST"])
@login_required
def accept_offer(offer_id):
    payment_method = request.form.get("payment_method", "CASH").strip().upper()
    if payment_method not in ("CASH", "UPI", "BANK_TRANSFER", "NONE"):
        payment_method = "CASH"
    meetup_location = community.clean_text(request.form.get("meetup_location"), single_line=True)[:100] or None
    uid = g.user["user_id"]

    conn = get_db()
    try:
        # One transaction: lock rows -> accept offer -> reserve listing -> create order
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT
                        ofr.offer_id, ofr.listing_id, ofr.buyer_id, ofr.status AS offer_status, ofr.offered_price,
                        l.seller_id, l.title, l.status AS listing_status, b.is_active AS buyer_is_active
                    FROM offers ofr
                    JOIN listings l ON ofr.listing_id = l.listing_id
                    JOIN users b ON b.user_id = ofr.buyer_id
                    WHERE ofr.offer_id = %s
                    FOR UPDATE OF ofr, l;
                    """,
                    (offer_id,),
                )
                row = cur.fetchone()

                if not row or row["seller_id"] != uid:
                    flash("Offer not found or you are not the seller.", "error")
                    return _dashboard_back()
                if row["offer_status"] != "PENDING":
                    flash(f"This offer is already {row['offer_status'].lower()}.", "error")
                    return _dashboard_back()
                if row["listing_status"] != "AVAILABLE":
                    flash(f"The listing is {row['listing_status'].lower()}, so offers can't be accepted now.", "error")
                    return _dashboard_back()
                if not row["buyer_is_active"] or social.is_blocked(cur, uid, row["buyer_id"]):
                    flash("This buyer's account isn't available any more.", "error")
                    return _dashboard_back()

                if row["offered_price"] == 0:
                    payment_method = "NONE"
                elif payment_method == "NONE":
                    payment_method = "CASH"

                cur.execute("UPDATE offers SET status = 'ACCEPTED' WHERE offer_id = %s;", (offer_id,))
                cur.execute("UPDATE listings SET status = 'RESERVED' WHERE listing_id = %s;", (row["listing_id"],))
                cur.execute(
                    """
                    INSERT INTO orders (offer_id, payment_method, meetup_location)
                    VALUES (%s, %s, %s) RETURNING order_id;
                    """,
                    (offer_id, payment_method, meetup_location),
                )
                order_id = cur.fetchone()["order_id"]
                cur.execute(
                    "INSERT INTO order_events (order_id, actor_id, event) VALUES (%s, %s, 'CREATED');",
                    (order_id, uid),
                )
    except (psycopg2.errors.UniqueViolation, psycopg2.errors.CheckViolation, psycopg2.errors.RaiseException) as e:
        flash(f"Could not accept offer: {e.diag.message_primary}", "error")
        return _dashboard_back()

    flash("Offer accepted. The listing is reserved. Once you've handed it over, "
          "both of you confirm to complete the transaction.", "success")
    notifications.create_in_app(
        conn, user_id=row["buyer_id"], actor_id=uid,
        kind=notifications.IN_APP_OFFER_ACCEPTED, dedupe_key=f"offer_decided:{offer_id}", offer_id=offer_id,
    )
    notify(
        row["buyer_id"], notifications.KIND_OFFER_DECIDED, f"offer_decided:{offer_id}",
        f"Your offer on “{row['title'][:60]}” was accepted",
        [
            f"@{g.user['user_name']} accepted your offer of {format_price(row['offered_price'])} "
            f"for “{row['title']}”.",
            "Arrange the handover and confirm it here: " + absolute_url("transaction_detail", order_id=order_id),
        ],
    )
    return redirect(url_for("transaction_detail", order_id=order_id))


@app.route("/offers/<int:offer_id>/reject", methods=["POST"])
@login_required
def reject_offer(offer_id):
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE offers ofr
                SET status = 'REJECTED'
                FROM listings l
                WHERE ofr.listing_id = l.listing_id
                  AND ofr.offer_id = %s
                  AND l.seller_id = %s
                  AND ofr.status = 'PENDING'
                RETURNING ofr.offer_id, ofr.buyer_id, ofr.offered_price, l.title;
                """,
                (offer_id, g.user["user_id"]),
            )
            updated = cur.fetchone()

    if updated:
        flash("Offer declined.", "success")
        notifications.create_in_app(
            conn, user_id=updated["buyer_id"], actor_id=g.user["user_id"],
            kind=notifications.IN_APP_OFFER_REJECTED, dedupe_key=f"offer_decided:{offer_id}", offer_id=offer_id,
        )
        notify(
            updated["buyer_id"], notifications.KIND_OFFER_DECIDED, f"offer_decided:{offer_id}",
            f"Your offer on “{updated['title'][:60]}” was declined",
            [
                f"@{g.user['user_name']} declined your offer of {format_price(updated['offered_price'])} "
                f"for “{updated['title']}”.",
                "Browse other listings: " + absolute_url("index"),
            ],
        )
    else:
        flash("Only pending offers on your own listings can be declined.", "error")
    return _dashboard_back()


@app.route("/offers/<int:offer_id>/withdraw", methods=["POST"])
@login_required
def withdraw_offer(offer_id):
    uid = g.user["user_id"]
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE offers ofr
                SET status = 'WITHDRAWN'
                FROM listings l
                WHERE l.listing_id = ofr.listing_id
                  AND ofr.offer_id = %s
                  AND ofr.buyer_id = %s
                  AND ofr.status = 'PENDING'
                RETURNING ofr.offer_id, l.seller_id;
                """,
                (offer_id, uid),
            )
            updated = cur.fetchone()

    if updated:
        flash("Offer withdrawn.", "success")
        notifications.create_in_app(
            conn, user_id=updated["seller_id"], actor_id=uid,
            kind=notifications.IN_APP_OFFER_WITHDRAWN, dedupe_key=f"offer_withdrawn:{offer_id}", offer_id=offer_id,
        )
    else:
        flash("Only your own pending offers can be withdrawn.", "error")
    nxt = request.form.get("next", "")
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return redirect(nxt)
    return redirect(_safe_back(url_for("dashboard", tab="marketplace")))


# ------------------------------------------------------------
# Transactions (orders). Lifecycle:
#   offer accepted -> order IN_PROGRESS, listing RESERVED
#   seller confirms handover + buyer confirms receipt (any order)
#   -> second confirmation: order COMPLETED, offer COMPLETED, listing
#      SOLD (sale, barter) / RENTED (rental) / AVAILABLE (service)
#   either side may cancel while IN_PROGRESS -> listing AVAILABLE again
# Every step is written to order_events.
# ------------------------------------------------------------
_ORDER_SQL = """
    SELECT
        o.order_id, o.offer_id, o.payment_method, o.meetup_location, o.status, o.created_at, o.completed_at,
        o.seller_confirmed_at, o.buyer_confirmed_at, o.cancelled_by, o.cancelled_at,
        ofr.offered_price, ofr.buyer_id, ofr.status AS offer_status,
        l.listing_id, l.title AS listing_title, l.listing_type, l.status AS listing_status, l.price AS asking_price,
        l.seller_id,
        (SELECT image_url FROM images im WHERE im.listing_id = l.listing_id
          ORDER BY im.is_primary DESC, im.image_id LIMIT 1) AS listing_image_url,
        buyer.user_name AS buyer_username, buyer.full_name AS buyer_name, buyer.avatar_url AS buyer_avatar_url,
        buyer.is_active AS buyer_is_active,
        seller.user_name AS seller_username, seller.full_name AS seller_name, seller.avatar_url AS seller_avatar_url,
        seller.is_active AS seller_is_active,
        r.review_id AS my_review_id, r.rating AS my_rating, r.comment AS my_review_comment,
        their.review_id AS their_review_id, their.rating AS their_rating, their.comment AS their_review_comment,
        (SELECT c.conversation_id FROM conversations c
          WHERE c.listing_id = l.listing_id AND c.buyer_id = ofr.buyer_id) AS conversation_id
    FROM orders o
    JOIN offers ofr ON o.offer_id = ofr.offer_id
    JOIN listings l ON ofr.listing_id = l.listing_id
    JOIN users buyer ON ofr.buyer_id = buyer.user_id
    JOIN users seller ON l.seller_id = seller.user_id
    LEFT JOIN reviews r ON r.order_id = o.order_id AND r.reviewer_id = %(uid)s
    LEFT JOIN reviews their ON their.order_id = o.order_id AND their.reviewer_id <> %(uid)s
"""


def _order_for(cur, order_id: int, uid: int):
    """The order if the viewer is its buyer or seller, else None."""
    cur.execute(
        _ORDER_SQL + " WHERE o.order_id = %(oid)s AND (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s);",
        {"uid": uid, "oid": order_id},
    )
    row = cur.fetchone()
    if row:
        row["role"] = "seller" if row["seller_id"] == uid else "buyer"
        row["other_id"] = row["buyer_id"] if row["role"] == "seller" else row["seller_id"]
    return row


@app.route("/orders/<int:order_id>/confirm", methods=["POST"])
@login_required
def confirm_order(order_id):
    """The seller confirms handing over, the buyer confirms receiving.
    The second confirmation completes the transaction."""
    uid = g.user["user_id"]
    conn = get_db()
    completed = False
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT o.order_id, o.status, o.seller_confirmed_at, o.buyer_confirmed_at,
                           ofr.offer_id, ofr.buyer_id, l.seller_id
                    FROM orders o
                    JOIN offers ofr ON ofr.offer_id = o.offer_id
                    JOIN listings l ON l.listing_id = ofr.listing_id
                    WHERE o.order_id = %s
                    FOR UPDATE OF o;
                    """,
                    (order_id,),
                )
                row = cur.fetchone()
                if not row or uid not in (row["buyer_id"], row["seller_id"]):
                    abort(404)
                if row["status"] != "IN_PROGRESS":
                    flash(f"This transaction is already {row['status'].lower()}.", "error")
                    return redirect(url_for("transaction_detail", order_id=order_id))
                is_seller = uid == row["seller_id"]
                column = "seller_confirmed_at" if is_seller else "buyer_confirmed_at"
                if row[column] is not None:
                    flash("You've already confirmed. Waiting for the other student.", "success")
                    return redirect(url_for("transaction_detail", order_id=order_id))
                cur.execute(f"UPDATE orders SET {column} = CURRENT_TIMESTAMP WHERE order_id = %s;", (order_id,))
                cur.execute(
                    "INSERT INTO order_events (order_id, actor_id, event) VALUES (%s, %s, %s);",
                    (order_id, uid, "SELLER_CONFIRMED" if is_seller else "BUYER_CONFIRMED"),
                )
                other_confirmed = row["buyer_confirmed_at" if is_seller else "seller_confirmed_at"] is not None
                if other_confirmed:
                    # trg_sync_order_status updates the offer and the listing
                    cur.execute(
                        """
                        UPDATE orders SET status = 'COMPLETED', completed_at = CURRENT_TIMESTAMP
                        WHERE order_id = %s;
                        """,
                        (order_id,),
                    )
                    cur.execute(
                        "INSERT INTO order_events (order_id, actor_id, event) VALUES (%s, NULL, 'COMPLETED');",
                        (order_id,),
                    )
                    completed = True
    except psycopg2.errors.RaiseException as e:
        flash(e.diag.message_primary, "error")
        return redirect(url_for("transaction_detail", order_id=order_id))

    other = row["buyer_id"] if uid == row["seller_id"] else row["seller_id"]
    if completed:
        flash("Transaction completed. You can now leave a review.", "success")
        notifications.create_in_app(
            conn, user_id=other, actor_id=uid, kind=notifications.IN_APP_ORDER_COMPLETED,
            dedupe_key=f"order_completed:{order_id}:{other}", offer_id=row["offer_id"],
        )
    else:
        flash("Confirmed. The transaction completes when the other student confirms too.", "success")
        notifications.create_in_app(
            conn, user_id=other, actor_id=uid, kind=notifications.IN_APP_ORDER_CONFIRMED,
            dedupe_key=f"order_confirmed:{order_id}:{uid}", offer_id=row["offer_id"],
        )
    return redirect(url_for("transaction_detail", order_id=order_id))


@app.route("/orders/<int:order_id>/complete", methods=["POST"])
@login_required
def complete_order(order_id):
    """Batch 1-5 route, kept for old pages: now the same as confirming."""
    return confirm_order(order_id=order_id)


@app.route("/orders/<int:order_id>/cancel", methods=["POST"])
@login_required
def cancel_order(order_id):
    uid = g.user["user_id"]
    conn = get_db()
    try:
        with conn:
            with conn.cursor() as cur:
                # trg_sync_order_status: offer -> CANCELLED, listing -> AVAILABLE
                cur.execute(
                    """
                    UPDATE orders o
                    SET status = 'CANCELLED', cancelled_by = %(uid)s, cancelled_at = CURRENT_TIMESTAMP
                    FROM offers ofr, listings l
                    WHERE o.offer_id = ofr.offer_id
                      AND ofr.listing_id = l.listing_id
                      AND o.order_id = %(oid)s
                      AND (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s)
                      AND o.status = 'IN_PROGRESS'
                    RETURNING o.order_id, ofr.offer_id, ofr.buyer_id, l.seller_id;
                    """,
                    {"uid": uid, "oid": order_id},
                )
                updated = cur.fetchone()
                if updated:
                    cur.execute(
                        "INSERT INTO order_events (order_id, actor_id, event) VALUES (%s, %s, 'CANCELLED');",
                        (order_id, uid),
                    )
    except psycopg2.errors.RaiseException as e:
        flash(e.diag.message_primary, "error")
        return redirect(url_for("transaction_detail", order_id=order_id))

    if updated:
        flash("Transaction cancelled. The listing is available again.", "success")
        other = updated["buyer_id"] if uid == updated["seller_id"] else updated["seller_id"]
        notifications.create_in_app(
            conn, user_id=other, actor_id=uid, kind=notifications.IN_APP_ORDER_CANCELLED,
            dedupe_key=f"order_cancelled:{order_id}", offer_id=updated["offer_id"],
        )
    else:
        flash("Only the buyer or seller can cancel a transaction that's in progress.", "error")
    return redirect(url_for("transaction_detail", order_id=order_id))


TRANSACTION_TABS = ("all", "purchases", "sales")
TRANSACTION_STATUSES = ("IN_PROGRESS", "COMPLETED", "CANCELLED")


@app.route("/transactions")
@login_required
def transactions():
    uid = g.user["user_id"]
    tab = request.args.get("tab", "all")
    if tab not in TRANSACTION_TABS:
        tab = "all"
    status = request.args.get("status", "").upper()
    if status not in TRANSACTION_STATUSES:
        status = ""
    where = ["(ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s)"]
    if tab == "purchases":
        where.append("ofr.buyer_id = %(uid)s")
    elif tab == "sales":
        where.append("l.seller_id = %(uid)s")
    if status:
        where.append("o.status = %(status)s")
    with get_db().cursor() as cur:
        cur.execute(
            _ORDER_SQL + " WHERE " + " AND ".join(where) + """
            ORDER BY CASE o.status WHEN 'IN_PROGRESS' THEN 1 ELSE 2 END, o.created_at DESC
            LIMIT 200;
            """,
            {"uid": uid, "status": status},
        )
        orders = cur.fetchall()
        cur.execute(
            """
            SELECT
                COUNT(*) FILTER (WHERE ofr.buyer_id = %(uid)s) AS purchases,
                COUNT(*) FILTER (WHERE l.seller_id = %(uid)s) AS sales,
                COUNT(*) FILTER (WHERE o.status = 'IN_PROGRESS') AS in_progress
            FROM orders o JOIN offers ofr ON ofr.offer_id = o.offer_id JOIN listings l ON l.listing_id = ofr.listing_id
            WHERE ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s;
            """,
            {"uid": uid},
        )
        counts = cur.fetchone()
    for o in orders:
        o["role"] = "seller" if o["seller_id"] == uid else "buyer"
    return render_template("transactions.html", orders=orders, tab=tab, status=status, counts=counts)


@app.route("/transactions/<int:order_id>")
@login_required
def transaction_detail(order_id):
    uid = g.user["user_id"]
    with get_db().cursor() as cur:
        order = _order_for(cur, order_id, uid)
        if not order:
            abort(404)
        cur.execute(
            """
            SELECT e.event, e.created_at, u.user_name AS actor_username, u.full_name AS actor_name
            FROM order_events e LEFT JOIN users u ON u.user_id = e.actor_id
            WHERE e.order_id = %s
            ORDER BY e.created_at, e.event_id;
            """,
            (order_id,),
        )
        events = cur.fetchall()
        blocked = social.is_blocked(cur, uid, order["other_id"])
    return render_template("transaction_detail.html", order=order, events=events, blocked=blocked,
                           offer_note=OFFER_NOTE)


@app.route("/transactions/<int:order_id>/chat", methods=["POST"])
@login_required
def transaction_chat(order_id):
    """Open the listing conversation between this order's buyer and seller
    (created if it doesn't exist yet). Only the two participants."""
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        order = _order_for(cur, order_id, uid)
    if not order:
        abort(404)
    if order["conversation_id"]:
        return redirect(url_for("chat", conversation_id=order["conversation_id"]))
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO conversations (listing_id, buyer_id) VALUES (%s, %s)
                    ON CONFLICT (listing_id, buyer_id) DO NOTHING RETURNING conversation_id;
                    """,
                    (order["listing_id"], order["buyer_id"]),
                )
                row = cur.fetchone()
                if not row:
                    cur.execute(
                        "SELECT conversation_id FROM conversations WHERE listing_id = %s AND buyer_id = %s;",
                        (order["listing_id"], order["buyer_id"]),
                    )
                    row = cur.fetchone()
    except psycopg2.errors.RaiseException as e:
        flash(e.diag.message_primary, "error")
        return redirect(url_for("transaction_detail", order_id=order_id))
    return redirect(url_for("chat", conversation_id=row["conversation_id"]))


DASHBOARD_TABS = ("overview", "marketplace", "community")


@app.route("/dashboard")
@login_required
def dashboard():
    """Personal home: marketplace, community and personal overview.
    Every number is a COUNT over the user's real rows."""
    uid = g.user["user_id"]
    tab = request.args.get("tab", "overview")
    if tab not in DASHBOARD_TABS:
        tab = "overview"
    listing_filter = request.args.get("listings", "active")
    if listing_filter not in ("active", "inactive", "all"):
        listing_filter = "active"
    conn = get_db()
    data = {"tab": tab, "listing_filter": listing_filter}

    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                COUNT(*) FILTER (WHERE status = 'AVAILABLE') AS available,
                COUNT(*) FILTER (WHERE status = 'RESERVED') AS reserved,
                COUNT(*) FILTER (WHERE status IN ('SOLD', 'RENTED')) AS sold,
                COUNT(*) FILTER (WHERE status IN ('REMOVED', 'EXPIRED')) AS inactive,
                COUNT(*) FILTER (WHERE status = 'EXPIRED') AS expired
            FROM listings WHERE seller_id = %(uid)s;
            """,
            {"uid": uid},
        )
        listing_counts = cur.fetchone()
        cur.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM offers o JOIN listings l ON l.listing_id = o.listing_id
                  WHERE l.seller_id = %(uid)s AND o.status = 'PENDING') AS offers_in,
                (SELECT COUNT(*) FROM offers o WHERE o.buyer_id = %(uid)s AND o.status = 'PENDING') AS offers_out,
                (SELECT COUNT(*) FROM orders o JOIN offers ofr ON ofr.offer_id = o.offer_id
                  JOIN listings l ON l.listing_id = ofr.listing_id
                  WHERE (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s) AND o.status = 'IN_PROGRESS') AS orders_open,
                (SELECT COUNT(*) FROM orders o JOIN offers ofr ON ofr.offer_id = o.offer_id
                  JOIN listings l ON l.listing_id = ofr.listing_id
                  WHERE (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s) AND o.status = 'COMPLETED') AS orders_done,
                (SELECT COUNT(*) FROM community_posts WHERE author_id = %(uid)s AND deleted_at IS NULL
                  AND post_kind = 'POST') AS posts,
                (SELECT COUNT(*) FROM community_posts WHERE author_id = %(uid)s AND deleted_at IS NULL
                  AND post_kind = 'SHORT') AS shorts,
                (SELECT COUNT(*) FROM community_posts p JOIN community_post_videos v ON v.post_id = p.post_id
                  WHERE p.author_id = %(uid)s AND p.deleted_at IS NULL AND p.post_kind = 'POST') AS videos,
                (SELECT COUNT(*) FROM community_comments WHERE author_id = %(uid)s AND deleted_at IS NULL) AS comments,
                (SELECT COUNT(*) FROM community_post_likes pl JOIN community_posts p ON p.post_id = pl.post_id
                  WHERE p.author_id = %(uid)s AND p.deleted_at IS NULL AND pl.user_id <> %(uid)s) AS likes_received,
                (SELECT COUNT(*) FROM community_post_likes WHERE user_id = %(uid)s) AS liked,
                (SELECT COUNT(*) FROM community_saved_posts WHERE user_id = %(uid)s) AS saved_posts,
                (SELECT COUNT(*) FROM saved_listings WHERE user_id = %(uid)s) AS saved_listings;
            """,
            {"uid": uid},
        )
        counts = cur.fetchone()
        data["follow"] = social.follow_counts(cur, uid)
        cur.execute("SELECT total_reviews, avg_rating FROM v_user_ratings WHERE user_id = %s;", (uid,))
        data["rating"] = cur.fetchone()
        data["reviews_to_write"] = _reviews_to_write(cur, uid, limit=5) if tab != "community" else []

        if tab == "overview":
            data["conversations"] = conversation_list(cur, uid)[:5]
            cur.execute(_NOTIFICATION_SQL + " ORDER BY n.created_at DESC, n.notification_id DESC LIMIT 6;",
                        dict(_scope()))
            data["notifications"] = [n for n in cur.fetchall()]
            data["activity"] = _marketplace_activity(cur, uid, 8)
            cur.execute(
                _ORDER_SQL + """
                WHERE (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s) AND o.status = 'IN_PROGRESS'
                ORDER BY o.created_at DESC LIMIT 5;
                """,
                {"uid": uid},
            )
            data["open_orders"] = cur.fetchall()
            for o in data["open_orders"]:
                o["role"] = "seller" if o["seller_id"] == uid else "buyer"

        elif tab == "marketplace":
            status_sql = {
                "active": "status IN ('AVAILABLE', 'RESERVED')",
                "inactive": "status IN ('SOLD', 'RENTED', 'REMOVED', 'EXPIRED')",
                "all": "TRUE",
            }[listing_filter]
            cur.execute(
                f"""
                SELECT v.*, l.expires_at,
                       (SELECT COUNT(*) FROM offers o WHERE o.listing_id = v.listing_id AND o.status = 'PENDING')
                           AS pending_offers,
                       (SELECT COUNT(*) FROM saved_listings s WHERE s.listing_id = v.listing_id) AS save_count
                FROM v_listing_cards v JOIN listings l ON l.listing_id = v.listing_id
                WHERE v.seller_id = %s AND v.{status_sql}
                ORDER BY CASE v.status WHEN 'AVAILABLE' THEN 1 WHEN 'RESERVED' THEN 2 WHEN 'EXPIRED' THEN 3 ELSE 4 END,
                         v.created_at DESC
                LIMIT 100;
                """,
                (uid,),
            )
            data["my_listings"] = cur.fetchall()
            cur.execute(
                f"""
                SELECT ofr.offer_id, ofr.offered_price, ofr.status, ofr.created_at,
                       l.listing_id, l.title AS listing_title, l.price AS asking_price, l.status AS listing_status,
                       buyer.user_name AS buyer_username, buyer.full_name AS buyer_name,
                       buyer.avatar_url AS buyer_avatar_url,
                       (SELECT o.order_id FROM orders o WHERE o.offer_id = ofr.offer_id) AS order_id
                FROM offers ofr
                JOIN listings l ON ofr.listing_id = l.listing_id
                JOIN users buyer ON ofr.buyer_id = buyer.user_id
                WHERE l.seller_id = %(uid)s AND buyer.is_active AND {social.not_blocked_sql('%(uid)s', 'buyer.user_id')}
                ORDER BY CASE ofr.status WHEN 'PENDING' THEN 1 WHEN 'ACCEPTED' THEN 2 ELSE 3 END, ofr.created_at DESC
                LIMIT 100;
                """,
                {"uid": uid},
            )
            data["incoming_offers"] = cur.fetchall()
            cur.execute(
                """
                SELECT ofr.offer_id, ofr.offered_price, ofr.status, ofr.created_at,
                       l.listing_id, l.title AS listing_title, l.price AS asking_price, l.status AS listing_status,
                       seller.user_name AS seller_username, seller.full_name AS seller_name,
                       (SELECT o.order_id FROM orders o WHERE o.offer_id = ofr.offer_id) AS order_id
                FROM offers ofr
                JOIN listings l ON ofr.listing_id = l.listing_id
                JOIN users seller ON l.seller_id = seller.user_id
                WHERE ofr.buyer_id = %s
                ORDER BY CASE ofr.status WHEN 'PENDING' THEN 1 WHEN 'ACCEPTED' THEN 2 ELSE 3 END, ofr.created_at DESC
                LIMIT 100;
                """,
                (uid,),
            )
            data["sent_offers"] = cur.fetchall()
            cur.execute(
                _ORDER_SQL + """
                WHERE ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s
                ORDER BY CASE o.status WHEN 'IN_PROGRESS' THEN 1 ELSE 2 END, o.created_at DESC LIMIT 20;
                """,
                {"uid": uid},
            )
            data["orders"] = cur.fetchall()
            for o in data["orders"]:
                o["role"] = "seller" if o["seller_id"] == uid else "buyer"
            data["reviews"] = _reviews_received(cur, uid, 10)
            data["activity"] = _marketplace_activity(cur, uid, 15)

        else:  # community
            scope = _scope()
            cur.execute(
                f"""
                SELECT {_POST_CARD_COLUMNS}
                FROM community_posts p JOIN users a ON a.user_id = p.author_id
                WHERE p.author_id = %(uid)s AND p.deleted_at IS NULL
                ORDER BY p.created_at DESC, p.post_id DESC LIMIT 10;
                """,
                scope,
            )
            data["my_posts"] = cur.fetchall()
            cur.execute(
                f"""
                SELECT cm.comment_id, cm.body, cm.created_at, p.post_id, p.title AS post_title, p.post_kind
                FROM community_comments cm
                JOIN community_posts p ON p.post_id = cm.post_id
                JOIN users a ON a.user_id = p.author_id
                WHERE cm.author_id = %(uid)s AND cm.deleted_at IS NULL AND {community.VISIBLE_POST_SQL}
                ORDER BY cm.created_at DESC LIMIT 8;
                """,
                scope,
            )
            data["my_comments"] = cur.fetchall()
            for key, table in (("liked_posts", "community_post_likes"), ("saved_posts", "community_saved_posts")):
                cur.execute(
                    f"""
                    SELECT {_POST_CARD_COLUMNS}
                    FROM {table} x
                    JOIN community_posts p ON p.post_id = x.post_id
                    JOIN users a ON a.user_id = p.author_id
                    WHERE x.user_id = %(uid)s AND {community.VISIBLE_POST_SQL}
                    ORDER BY x.created_at DESC LIMIT 6;
                    """,
                    scope,
                )
                data[key] = cur.fetchall()
            cur.execute(
                _NOTIFICATION_SQL + """
                  AND n.kind IN ('POST_COMMENT', 'COMMENT_REPLY', 'POST_LIKE', 'COMMENT_LIKE', 'FOLLOW')
                ORDER BY n.created_at DESC, n.notification_id DESC LIMIT 10;
                """,
                scope,
            )
            data["interactions"] = cur.fetchall()

    return render_template("dashboard.html", counts=counts, listing_counts=listing_counts,
                           category_by_code=community.CATEGORY_BY_CODE, **data)


def _reviews_received(cur, uid: int, limit: int):
    cur.execute(
        """
        SELECT r.review_id, r.rating, r.comment, r.created_at, o.order_id, l.listing_id, l.title AS listing_title,
               reviewer.user_name AS reviewer_username, reviewer.full_name AS reviewer_name,
               reviewer.avatar_url AS reviewer_avatar_url,
               CASE WHEN r.reviewer_id = ofr.buyer_id THEN 'Buyer' ELSE 'Seller' END AS reviewer_role
        FROM reviews r
        JOIN orders o ON r.order_id = o.order_id
        JOIN offers ofr ON o.offer_id = ofr.offer_id
        JOIN listings l ON ofr.listing_id = l.listing_id
        JOIN users reviewer ON r.reviewer_id = reviewer.user_id
        WHERE r.reviewer_id <> %(uid)s AND (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s)
          AND reviewer.is_active
        ORDER BY r.created_at DESC
        LIMIT %(limit)s;
        """,
        {"uid": uid, "limit": limit},
    )
    return cur.fetchall()


def _marketplace_activity(cur, uid: int, limit: int):
    """Recent offers and transaction steps involving the user, newest first."""
    cur.execute(
        """
        SELECT * FROM (
            SELECT ofr.created_at AS at, 'offer' AS what, ofr.status AS detail, ofr.offered_price AS amount,
                   l.listing_id, l.title AS listing_title, NULL::int AS order_id,
                   CASE WHEN ofr.buyer_id = %(uid)s THEN 'sent' ELSE 'received' END AS direction,
                   CASE WHEN ofr.buyer_id = %(uid)s THEN s.user_name ELSE b.user_name END AS other_username
            FROM offers ofr
            JOIN listings l ON l.listing_id = ofr.listing_id
            JOIN users b ON b.user_id = ofr.buyer_id
            JOIN users s ON s.user_id = l.seller_id
            WHERE ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s
            UNION ALL
            SELECT e.created_at, 'order', e.event, ofr.offered_price, l.listing_id, l.title, o.order_id,
                   CASE WHEN ofr.buyer_id = %(uid)s THEN 'purchase' ELSE 'sale' END,
                   CASE WHEN ofr.buyer_id = %(uid)s THEN s.user_name ELSE b.user_name END
            FROM order_events e
            JOIN orders o ON o.order_id = e.order_id
            JOIN offers ofr ON ofr.offer_id = o.offer_id
            JOIN listings l ON l.listing_id = ofr.listing_id
            JOIN users b ON b.user_id = ofr.buyer_id
            JOIN users s ON s.user_id = l.seller_id
            WHERE (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s) AND e.event <> 'CREATED'
        ) act
        ORDER BY at DESC
        LIMIT %(limit)s;
        """,
        {"uid": uid, "limit": limit},
    )
    return cur.fetchall()


# ============================================================
# CHAT, REVIEWS & USER PROFILE ROUTES
# ============================================================
@app.route("/listing/<int:listing_id>/message", methods=["POST"])
@login_required
def start_conversation(listing_id):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT u.is_active AS seller_is_active, u.email AS seller_email
            FROM listings l
            JOIN users u ON u.user_id = l.seller_id
            WHERE l.listing_id = %s;
            """,
            (listing_id,),
        )
        target = cur.fetchone()
    if not target or not target["seller_is_active"] or not same_university(target["seller_email"]):
        abort(404)
    try:
        with conn:
            with conn.cursor() as cur:
                # Idempotent insert: respects UNIQUE (listing_id, buyer_id)
                cur.execute(
                    """
                    INSERT INTO conversations (listing_id, buyer_id)
                    VALUES (%s, %s)
                    ON CONFLICT (listing_id, buyer_id) DO NOTHING
                    RETURNING conversation_id;
                    """,
                    (listing_id, g.user["user_id"]),
                )
                row = cur.fetchone()

                if not row:
                    cur.execute(
                        """
                        SELECT conversation_id
                        FROM conversations
                        WHERE listing_id = %s AND buyer_id = %s;
                        """,
                        (listing_id, g.user["user_id"]),
                    )
                    row = cur.fetchone()

        return redirect(url_for("chat", conversation_id=row["conversation_id"]))

    except psycopg2.errors.RaiseException as e:
        # Catches trg_no_self_conversation or deactivated/unverified triggers
        flash(e.diag.message_primary, "error")
        return redirect(url_for("listing_detail", listing_id=listing_id))


MESSAGE_MAX_LENGTH = 2000

# The other participant of conversation "c" (LEFT JOIN listings l) for viewer %(uid)s:
# the seller or the buyer for a listing conversation, the recipient or the
# starter for a direct one.
_OTHER_PARTICIPANT_SQL = (
    "CASE WHEN c.buyer_id = %(uid)s THEN COALESCE(l.seller_id, c.recipient_id) ELSE c.buyer_id END"
)
# Viewer %(uid)s takes part in conversation "c"
_PARTICIPANT_SQL = "(c.buyer_id = %(uid)s OR l.seller_id = %(uid)s OR c.recipient_id = %(uid)s)"


def conversation_list(cur, uid: int):
    """The viewer's conversations, newest activity first (listing and direct)."""
    cur.execute(
        f"""
        SELECT
            c.conversation_id,
            c.listing_id,
            c.buyer_id,
            c.recipient_id,
            c.created_at,
            l.title AS listing_title,
            l.status AS listing_status,
            other.user_id AS other_id,
            other.user_name AS other_username,
            other.full_name AS other_name,
            other.avatar_url AS other_avatar_url,
            other.is_active AS other_is_active,
            other.email AS other_email,
            CASE WHEN last_msg.deleted_at IS NOT NULL THEN 'Message deleted' ELSE last_msg.content END AS last_message,
            last_msg.sent_at AS last_message_at,
            last_msg.sender_id AS last_sender_id,
            COALESCE(unread.cnt, 0) AS unread_count
        FROM conversations c
        LEFT JOIN listings l ON c.listing_id = l.listing_id
        JOIN users other ON other.user_id = {_OTHER_PARTICIPANT_SQL}
        LEFT JOIN LATERAL (
            SELECT content, sent_at, sender_id, deleted_at
            FROM messages
            WHERE conversation_id = c.conversation_id
            ORDER BY sent_at DESC, message_id DESC
            LIMIT 1
        ) last_msg ON TRUE
        LEFT JOIN LATERAL (
            SELECT COUNT(*) AS cnt
            FROM messages
            WHERE conversation_id = c.conversation_id
              AND sender_id <> %(uid)s
              AND is_read = FALSE
        ) unread ON TRUE
        WHERE {_PARTICIPANT_SQL}
        ORDER BY COALESCE(last_msg.sent_at, c.created_at) DESC, c.conversation_id DESC;
        """,
        {"uid": uid},
    )
    return _add_other_university(cur.fetchall())


def _add_other_university(rows):
    """Replace each row's other_email with other_university (short name).
    The email address itself never reaches a template."""
    for row in rows:
        uni = university_for_email(row.pop("other_email", None))
        row["other_university"] = uni.short_name if uni else None
    return rows


def load_conversation(cur, conversation_id: int, uid: int):
    """One conversation seen from the viewer, or None if it doesn't exist.

    row["is_participant"] is False for anyone who isn't one of its two
    participants; callers must refuse access then."""
    cur.execute(
        f"""
        SELECT
            c.conversation_id,
            c.listing_id,
            c.buyer_id,
            c.recipient_id,
            COALESCE(l.seller_id, c.recipient_id) AS second_participant_id,
            {_PARTICIPANT_SQL} AS is_participant,
            l.title AS listing_title,
            l.price AS listing_price,
            l.status AS listing_status,
            other.user_id AS other_id,
            other.user_name AS other_username,
            other.full_name AS other_name,
            other.avatar_url AS other_avatar_url,
            other.is_active AS other_is_active,
            other.bio AS other_bio,
            other.email AS other_email,
            (SELECT li.image_url FROM images li WHERE li.listing_id = l.listing_id
              ORDER BY li.is_primary DESC, li.image_id LIMIT 1) AS listing_image_url
        FROM conversations c
        LEFT JOIN listings l ON c.listing_id = l.listing_id
        JOIN users other ON other.user_id = {_OTHER_PARTICIPANT_SQL}
        WHERE c.conversation_id = %(cid)s;
        """,
        {"uid": uid, "cid": conversation_id},
    )
    row = cur.fetchone()
    return _add_other_university([row])[0] if row else None


def conversation_messages(cur, conversation_id: int, after_id: int = 0, changed_since=None):
    """Messages with replies, shared posts, attachments and reactions, in one query."""
    cur.execute(
        messaging.message_rows_sql(community.VISIBLE_POST_SQL),
        dict(_scope(), cid=conversation_id, after=after_id, changed_since=changed_since),
    )
    return cur.fetchall()


def mark_conversation_read(conn, conversation_id: int, uid: int) -> None:
    """Mark the other person's messages read, and this conversation's
    new-message and reaction notifications (only those) for this viewer."""
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE messages
                SET is_read = TRUE, read_at = CURRENT_TIMESTAMP,
                    delivered_at = COALESCE(delivered_at, CURRENT_TIMESTAMP), updated_at = CURRENT_TIMESTAMP
                WHERE conversation_id = %s AND sender_id <> %s AND is_read = FALSE;
                """,
                (conversation_id, uid),
            )
            cur.execute(
                """
                UPDATE notifications SET is_read = TRUE, read_at = CURRENT_TIMESTAMP
                WHERE user_id = %s AND conversation_id = %s AND kind IN ('NEW_MESSAGE', 'MESSAGE_REACTION')
                  AND is_read = FALSE;
                """,
                (uid, conversation_id),
            )


def refresh_unread_counts(uid: int) -> None:
    with get_db().cursor() as cur:
        g.unread_count = count_unread_messages(cur, uid)
        g.unread_notifications = count_unread_notifications(cur, uid)


@app.route("/messages/new/<username>", methods=["POST"])
@login_required
@csrf_required
def start_direct_conversation(username):
    """Open (or reuse) the one direct conversation between the viewer and this student."""
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        target = _target_student(cur, username)
        if not target or (target["user_id"] != uid and social.is_blocked(cur, uid, target["user_id"])):
            abort(404)
        if target["user_id"] != uid and not same_university(target["email"]):
            abort(404)
    if target["user_id"] == uid:
        flash("You can't message yourself.", "error")
        return redirect(url_for("user_profile", username=target["user_name"]))
    try:
        cid = messaging.get_or_create_direct(conn, uid, target["user_id"])
    except messaging.MessagingError as exc:
        flash(str(exc), "error")
        return redirect(url_for("user_profile", username=target["user_name"]))
    return redirect(url_for("chat", conversation_id=cid))


@app.route("/inbox")
@login_required
def inbox():
    with get_db().cursor() as cur:
        conversations = conversation_list(cur, g.user["user_id"])
    return render_template("inbox.html", conversations=conversations, convo=None)


def _notify_new_message(conn, convo, recipient_id: int, uid: int, first_unread_id) -> None:
    """In-app + email notification, one per unread run (Batch 5 rule)."""
    if first_unread_id is None:
        return
    conversation_id = convo["conversation_id"]
    event_key = f"message:{conversation_id}:{recipient_id}:{first_unread_id}"
    notifications.create_in_app(
        conn, user_id=recipient_id, actor_id=uid, kind=notifications.IN_APP_NEW_MESSAGE,
        dedupe_key=event_key, conversation_id=conversation_id,
    )
    if convo["listing_id"] is not None:
        subject = f"New message about “{convo['listing_title'][:60]}”"
        first_line = (f"@{g.user['user_name']} sent you a message about "
                      f"“{convo['listing_title']}” on Silk Route.")
    else:
        subject = f"New message from @{g.user['user_name']}"
        first_line = f"@{g.user['user_name']} sent you a message on Silk Route."
    notify(
        recipient_id, notifications.KIND_NEW_MESSAGE, event_key, subject,
        [
            first_line,
            "Read and reply: " + absolute_url("chat", conversation_id=conversation_id),
            "You won't get another email for this conversation until you've read it.",
        ],
    )


def _first_unread_for(cur, conversation_id: int, recipient_id: int):
    cur.execute(
        """
        SELECT MIN(message_id) AS first_unread_id
        FROM messages
        WHERE conversation_id = %s AND sender_id <> %s AND is_read = FALSE;
        """,
        (conversation_id, recipient_id),
    )
    return cur.fetchone()["first_unread_id"]


def _chat_reply(conversation_id, error=None, status=400):
    """JSON for the chat's JavaScript, or a redirect for plain form posts."""
    if wants_json():
        if error:
            return jsonify(ok=False, error=error), status
        return jsonify(ok=True)
    if error:
        flash(error, "error")
    return redirect(url_for("chat", conversation_id=conversation_id))


def _classify_attachment(file_storage):
    """Upload purpose for a chat attachment, from what the file claims to be.
    The real type is then verified from the file's contents."""
    ext = (file_storage.filename or "").rsplit(".", 1)[-1].lower() if "." in (file_storage.filename or "") else ""
    if ext in ("png", "jpg", "jpeg", "webp"):
        return "chat_image"
    if ext in ("mp4", "mov", "m4v", "webm"):
        return "chat_video"
    return "chat_document"


@app.route("/chat/<int:conversation_id>", methods=["GET", "POST"])
@login_required
@csrf_required
def chat(conversation_id):
    uid = g.user["user_id"]
    conn = get_db()

    with conn.cursor() as cur:
        convo = load_conversation(cur, conversation_id, uid)
        if convo and convo["is_participant"]:
            blocked = messaging.other_participant_blocked(cur, conversation_id, uid)

    if not convo:
        abort(404)

    if not convo["is_participant"]:
        flash("You do not have access to this conversation.", "error")
        return redirect(url_for("inbox"))

    recipient_id = convo["other_id"]
    recipient_active = convo["other_is_active"]

    if request.method == "POST":
        if not recipient_active:
            return _chat_reply(conversation_id, "This student has deactivated their account, so new messages can't be sent.")
        if blocked:
            return _chat_reply(conversation_id, "You can't message this account.", 403)

        content = community.clean_text(request.form.get("content", ""))
        if len(content) > MESSAGE_MAX_LENGTH:
            return _chat_reply(conversation_id, f"Messages can be up to {MESSAGE_MAX_LENGTH:,} characters.")
        reply_raw = request.form.get("reply_to", "")
        reply_to = int(reply_raw) if reply_raw.isdigit() else None
        voice = request.files.get("voice")
        files = [f for f in request.files.getlist("attachments") if f and (f.filename or "").strip()]
        has_voice = voice is not None and (voice.filename or "").strip() != ""
        if has_voice and files:
            return _chat_reply(conversation_id, "Send a voice message on its own.")
        if len(files) > messaging.MAX_ATTACHMENTS:
            return _chat_reply(conversation_id, f"You can attach up to {messaging.MAX_ATTACHMENTS} files at once.")
        if not content and not files and not has_voice:
            return _chat_reply(conversation_id, "Message content cannot be empty.")

        with conn.cursor() as cur:
            too_many = limit_message(cur, "message", uid)
            if not too_many and (files or has_voice):
                purposes = [_classify_attachment(f) for f in files]
                if "chat_video" in purposes:
                    too_many = limit_message(cur, "video_upload", uid)
                too_many = too_many or limit_message(cur, "attachment", uid)
            if not too_many and reply_to:
                cur.execute("SELECT 1 FROM messages WHERE message_id = %s AND conversation_id = %s;",
                            (reply_to, conversation_id))
                if not cur.fetchone():
                    reply_to = None
        if too_many:
            return _chat_reply(conversation_id, too_many, 429)

        stored = []
        try:
            if has_voice:
                stored.append(media_store.store_upload(voice, "voice_note"))
            for f in files:
                stored.append(media_store.store_upload(f, _classify_attachment(f)))
        except media_store.MediaError as exc:
            for st in stored:
                media_store.delete_keys(st.written)
            return _chat_reply(conversation_id, str(exc))

        if has_voice:
            kind, auto = "VOICE", messaging.AUTO_TEXT["VOICE"]
        elif stored and all(st.kind == "DOCUMENT" for st in stored):
            kind = "FILE"
            auto = stored[0].original_name if len(stored) == 1 else f"{len(stored)} files"
        elif stored:
            kind = "MEDIA"
            images = sum(1 for st in stored if st.kind == "IMAGE")
            auto = (messaging.AUTO_TEXT["MEDIA_VIDEO"] if images == 0 and len(stored) == 1 else
                    messaging.AUTO_TEXT["MEDIA_IMAGES"] if len(stored) > 1 else messaging.AUTO_TEXT["MEDIA_IMAGE"])
        else:
            kind, auto = "TEXT", None
        is_auto = not content and auto is not None

        first_unread_id = None
        try:
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO messages (conversation_id, sender_id, content, kind, auto_text, reply_to_message_id)
                        VALUES (%s, %s, %s, %s, %s, %s) RETURNING message_id;
                        """,
                        (conversation_id, uid, content if content else auto, kind, is_auto, reply_to),
                    )
                    message_id = cur.fetchone()["message_id"]
                    for position, st in enumerate(stored):
                        media_id, _ = insert_media(cur, uid, st)
                        cur.execute(
                            "INSERT INTO message_attachments (message_id, media_id, position) VALUES (%s, %s, %s);",
                            (message_id, media_id, position),
                        )
                    first_unread_id = _first_unread_for(cur, conversation_id, recipient_id)
        except psycopg2.errors.RaiseException as e:
            for st in stored:
                media_store.delete_keys(st.written)
            return _chat_reply(conversation_id, e.diag.message_primary)
        except Exception:
            for st in stored:
                media_store.delete_keys(st.written)
            raise

        _notify_new_message(conn, convo, recipient_id, uid, first_unread_id)
        return _chat_reply(conversation_id)

    mark_conversation_read(conn, conversation_id, uid)
    with conn.cursor() as cur:
        messages = conversation_messages(cur, conversation_id)
        conversations = conversation_list(cur, uid)
        cur.execute("SELECT LOCALTIMESTAMP AS now;")
        server_time = cur.fetchone()["now"]
    # Keep sidebar badges accurate on this render
    refresh_unread_counts(uid)

    return render_template(
        "chat.html",
        convo=convo,
        messages=messages,
        conversations=conversations,
        other_username=convo["other_username"],
        other_name=convo["other_name"],
        other_is_active=recipient_active,
        blocked=blocked,
        message_max=MESSAGE_MAX_LENGTH,
        server_time=server_time.isoformat(),
        emoji_groups=messaging.EMOJI_GROUPS,
        quick_reactions=messaging.QUICK_REACTIONS,
        edit_window=messaging.EDIT_WINDOW_SECONDS,
        av_available=media_store.av_available(),
        report_reasons=social.REPORT_REASONS,
    )


@app.route("/chat/<int:conversation_id>/updates")
@login_required
def chat_updates(conversation_id):
    """New messages after ?after=<message_id>, plus already-shown messages
    that changed (edits, deletes, reactions, read state) since ?since=."""
    uid = g.user["user_id"]
    after = request.args.get("after", "0")
    after_id = int(after) if after.isdigit() else 0
    since = request.args.get("since") or None
    if since:
        try:
            datetime.fromisoformat(since)
        except ValueError:
            since = None
    conn = get_db()
    with conn.cursor() as cur:
        convo = load_conversation(cur, conversation_id, uid)
    if not convo or not convo["is_participant"]:
        abort(404)
    mark_conversation_read(conn, conversation_id, uid)
    with conn.cursor() as cur:
        cur.execute("SELECT LOCALTIMESTAMP AS now;")
        server_time = cur.fetchone()["now"]
        rows = conversation_messages(cur, conversation_id, after_id, since)
        blocked = messaging.other_participant_blocked(cur, conversation_id, uid)
    refresh_unread_counts(uid)
    new_messages = [m for m in rows if m["message_id"] > after_id]
    changed = [m for m in rows if m["message_id"] <= after_id]
    response = jsonify(
        html=render_template("_message_bubbles.html", messages=new_messages, convo=convo) if new_messages else "",
        changed=[{"id": m["message_id"],
                  "html": render_template("_message_bubbles.html", messages=[m], convo=convo)} for m in changed],
        last_id=new_messages[-1]["message_id"] if new_messages else after_id,
        since=server_time.isoformat(),
        can_send=bool(convo["other_is_active"]) and not blocked,
        unread_messages=g.unread_count,
        unread_notifications=g.unread_notifications,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _own_or_participant_message(cur, message_id: int, uid: int):
    """The message with its conversation, if the viewer takes part in it."""
    cur.execute(
        """
        SELECT m.message_id, m.conversation_id, m.sender_id, m.kind, m.content, m.sent_at, m.deleted_at,
               EXTRACT(EPOCH FROM (LOCALTIMESTAMP - m.sent_at)) AS age_seconds
        FROM messages m
        JOIN conversations c ON c.conversation_id = m.conversation_id
        LEFT JOIN listings l ON l.listing_id = c.listing_id
        WHERE m.message_id = %(mid)s
          AND (c.buyer_id = %(uid)s OR l.seller_id = %(uid)s OR c.recipient_id = %(uid)s);
        """,
        {"mid": message_id, "uid": uid},
    )
    return cur.fetchone()


@app.route("/messages/<int:message_id>/react", methods=["POST"])
@login_required
def react_message(message_id):
    uid = g.user["user_id"]
    emoji = (request.form.get("emoji") or "").strip()
    if emoji not in messaging.ALLOWED_REACTIONS:
        return jsonify(ok=False, error="That reaction isn't available."), 400
    conn = get_db()
    with conn.cursor() as cur:
        msg = _own_or_participant_message(cur, message_id, uid)
        if not msg or msg["deleted_at"]:
            abort(404)
        if messaging.other_participant_blocked(cur, msg["conversation_id"], uid):
            return jsonify(ok=False, error="You can't react in this conversation."), 403
    added = False
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT emoji FROM message_reactions WHERE message_id = %s AND user_id = %s;", (message_id, uid))
            current = cur.fetchone()
            if current and current["emoji"] == emoji:
                cur.execute("DELETE FROM message_reactions WHERE message_id = %s AND user_id = %s;", (message_id, uid))
            else:
                cur.execute(
                    """
                    INSERT INTO message_reactions (message_id, user_id, emoji) VALUES (%s, %s, %s)
                    ON CONFLICT (message_id, user_id) DO UPDATE SET emoji = EXCLUDED.emoji, created_at = CURRENT_TIMESTAMP;
                    """,
                    (message_id, uid, emoji),
                )
                added = True
            cur.execute("UPDATE messages SET updated_at = CURRENT_TIMESTAMP WHERE message_id = %s;", (message_id,))
    if added and msg["sender_id"] != uid:
        notifications.create_in_app(
            conn, user_id=msg["sender_id"], actor_id=uid, kind=notifications.IN_APP_MESSAGE_REACTION,
            dedupe_key=f"reaction:{message_id}:{uid}", conversation_id=msg["conversation_id"],
        )
    return jsonify(ok=True)


@app.route("/messages/<int:message_id>/edit", methods=["POST"])
@login_required
def edit_message(message_id):
    uid = g.user["user_id"]
    content = community.clean_text(request.form.get("content", ""))
    if not content:
        return jsonify(ok=False, error="A message can't be empty. Delete it instead."), 400
    if len(content) > MESSAGE_MAX_LENGTH:
        return jsonify(ok=False, error=f"Messages can be up to {MESSAGE_MAX_LENGTH:,} characters."), 400
    conn = get_db()
    with conn.cursor() as cur:
        msg = _own_or_participant_message(cur, message_id, uid)
    if not msg or msg["sender_id"] != uid:
        abort(404)
    if msg["deleted_at"] or msg["kind"] != "TEXT":
        return jsonify(ok=False, error="Only text messages can be edited."), 400
    if msg["age_seconds"] > messaging.EDIT_WINDOW_SECONDS:
        return jsonify(ok=False, error="Messages can only be edited for 15 minutes after sending."), 400
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE messages SET content = %s, edited_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
                WHERE message_id = %s AND sender_id = %s AND deleted_at IS NULL;
                """,
                (content, message_id, uid),
            )
    return jsonify(ok=True)


@app.route("/messages/<int:message_id>/delete", methods=["POST"])
@login_required
def delete_message(message_id):
    """Delete your own message for both people: text, reactions and files go."""
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        msg = _own_or_participant_message(cur, message_id, uid)
    if not msg or msg["sender_id"] != uid:
        abort(404)
    if msg["deleted_at"]:
        return jsonify(ok=True)
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE messages
                SET deleted_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP, content = '',
                    shared_post_id = NULL, auto_text = FALSE
                WHERE message_id = %s AND sender_id = %s;
                """,
                (message_id, uid),
            )
            cur.execute("DELETE FROM message_reactions WHERE message_id = %s;", (message_id,))
            cur.execute("DELETE FROM message_attachments WHERE message_id = %s RETURNING media_id;", (message_id,))
            keys = retire_media(cur, [r["media_id"] for r in cur.fetchall()])
    media_store.delete_keys(keys)
    if wants_json():
        return jsonify(ok=True)
    return redirect(url_for("chat", conversation_id=msg["conversation_id"]))


@app.route("/chat/<int:conversation_id>/block", methods=["POST"])
@login_required
def chat_block(conversation_id):
    """Block the other participant from the chat menu."""
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        convo = load_conversation(cur, conversation_id, uid)
    if not convo or not convo["is_participant"]:
        abort(404)
    with conn:
        with conn.cursor() as cur:
            social.apply_block(cur, uid, convo["other_id"])
    flash(f"You blocked @{convo['other_username']}. They aren't told.", "success")
    return redirect(url_for("chat", conversation_id=conversation_id))


# ------------------------------------------------------------
# Sharing posts and Shorts into conversations (a reference, not a copy)
# ------------------------------------------------------------
@app.route("/share/targets.json")
@login_required
def share_targets():
    """Recent conversations the viewer can send to, plus people matching ?q=."""
    uid = g.user["user_id"]
    q = community.clean_text(request.args.get("q"), single_line=True)[:60]
    with get_db().cursor() as cur:
        convos = [c for c in conversation_list(cur, uid) if c["other_is_active"]]
        cur.execute(
            "SELECT blocker_id, blocked_id FROM user_blocks WHERE blocker_id = %s OR blocked_id = %s;", (uid, uid)
        )
        blocked_ids = {r["blocked_id"] if r["blocker_id"] == uid else r["blocker_id"] for r in cur.fetchall()}
        people_rows = social.search_people(cur, uid, community.viewer_domains(g.user), q, limit=10) if q else []
    seen = set()
    out = []
    term = q.lower().lstrip("@")
    for c in convos:
        if c["other_id"] in blocked_ids or c["other_id"] in seen:
            continue
        if term and term not in c["other_username"].lower() and term not in c["other_name"].lower():
            continue
        if c["listing_id"]:
            continue  # shares go to the direct chat with that student
        seen.add(c["other_id"])
        out.append({"username": c["other_username"], "name": c["other_name"], "avatar": c["other_avatar_url"],
                    "note": "Recent chat"})
    for c in convos:  # students you only talked to about a listing
        if c["other_id"] in blocked_ids or c["other_id"] in seen:
            continue
        if term and term not in c["other_username"].lower() and term not in c["other_name"].lower():
            continue
        seen.add(c["other_id"])
        out.append({"username": c["other_username"], "name": c["other_name"], "avatar": c["other_avatar_url"],
                    "note": "Recent chat"})
    for p in people_rows:
        if p["user_id"] in seen:
            continue
        seen.add(p["user_id"])
        out.append({"username": p["user_name"], "name": p["full_name"], "avatar": p["avatar_url"],
                    "note": p["university_short"] or ""})
    response = jsonify(targets=out[:20])
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/share/post/<int:post_id>", methods=["POST"])
@login_required
def share_post(post_id):
    """Send a post or Short to up to 10 students as a message that points at
    the original. Each recipient's preview is checked again when shown."""
    uid = g.user["user_id"]
    usernames = []
    for raw in request.form.getlist("to"):
        name = (raw or "").strip().lower().lstrip("@")
        if name and name not in usernames:
            usernames.append(name)
    note = community.clean_text(request.form.get("note"))[: messaging.SHARE_NOTE_MAX]
    if not usernames:
        return jsonify(ok=False, error="Choose at least one person."), 400
    if len(usernames) > messaging.SHARE_MAX_RECIPIENTS:
        return jsonify(ok=False, error=f"You can share with up to {messaging.SHARE_MAX_RECIPIENTS} people at once."), 400
    conn = get_db()
    with conn.cursor() as cur:
        post = load_visible_post(cur, post_id)
        if not post:
            abort(404)
        cur.execute(
            """
            SELECT user_id, user_name, full_name, email FROM users
            WHERE user_name = ANY(%s) AND is_active = TRUE AND is_verified = TRUE;
            """,
            (usernames,),
        )
        recipients = cur.fetchall()
    sent, skipped = [], []
    label = messaging.AUTO_TEXT["SHARE_SHORT" if post["post_kind"] == "SHORT" else "SHARE"]
    for r in recipients:
        if r["user_id"] == uid:
            continue
        with conn.cursor() as cur:
            if social.is_blocked(cur, uid, r["user_id"]):
                skipped.append(r["user_name"])
                continue
            # The recipient must be able to see the post (same university, no block with the author)
            uni = university_for_email(r["email"])
            domains = list(uni.email_domains) if uni else [r["email"].rpartition("@")[2]]
            cur.execute(
                f"""
                SELECT 1 FROM community_posts p JOIN users a ON a.user_id = p.author_id
                WHERE p.post_id = %(pid)s AND {community.VISIBLE_POST_SQL};
                """,
                {"pid": post_id, "uid": r["user_id"], "domains": domains},
            )
            if not cur.fetchone():
                skipped.append(r["user_name"])
                continue
            too_many = limit_message(cur, "share", uid) or limit_message(cur, "message", uid)
        if too_many:
            return jsonify(ok=False, error=too_many, sent=sent, skipped=skipped), 429
        try:
            cid = messaging.get_or_create_direct(conn, uid, r["user_id"])
            with conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO messages (conversation_id, sender_id, content, kind, auto_text, shared_post_id)
                        VALUES (%s, %s, %s, 'SHARE', %s, %s);
                        """,
                        (cid, uid, note or label, not note, post_id),
                    )
                    first_unread_id = _first_unread_for(cur, cid, r["user_id"])
                    convo = load_conversation(cur, cid, uid)
        except (messaging.MessagingError, psycopg2.errors.RaiseException):
            skipped.append(r["user_name"])
            continue
        _notify_new_message(conn, convo, r["user_id"], uid, first_unread_id)
        sent.append(r["user_name"])
    found = {r["user_name"] for r in recipients}
    skipped += [u for u in usernames if u not in found and u != g.user["user_name"]]
    return jsonify(ok=bool(sent), sent=sent, skipped=skipped,
                   error=None if sent else "This couldn't be sent to the people you chose.")


REVIEW_COMMENT_MAX = 1000
REVIEW_COMMENT_MIN = 10   # 6.1: stars and written feedback go together (also chk_review_feedback)


def _reviews_to_write(cur, uid: int, listing_id=None, limit: int = 20):
    """COMPLETED transactions the viewer took part in and hasn't reviewed yet,
    with the person they would review. Optional: only one listing's."""
    cur.execute(
        f"""
        SELECT o.order_id, o.completed_at, l.listing_id, l.title AS listing_title,
               CASE WHEN ofr.buyer_id = %(uid)s THEN 'seller' ELSE 'buyer' END AS other_role,
               other.user_name AS other_username, other.full_name AS other_name,
               other.avatar_url AS other_avatar_url
        FROM orders o
        JOIN offers ofr ON ofr.offer_id = o.offer_id
        JOIN listings l ON l.listing_id = ofr.listing_id
        JOIN users other ON other.user_id = CASE WHEN ofr.buyer_id = %(uid)s THEN l.seller_id ELSE ofr.buyer_id END
        WHERE o.status = 'COMPLETED'
          AND (ofr.buyer_id = %(uid)s OR l.seller_id = %(uid)s)
          AND (%(lid)s::int IS NULL OR l.listing_id = %(lid)s::int)
          AND other.is_active
          AND {social.not_blocked_sql('%(uid)s', 'other.user_id')}
          AND NOT EXISTS (SELECT 1 FROM reviews r WHERE r.order_id = o.order_id AND r.reviewer_id = %(uid)s)
        ORDER BY o.completed_at DESC NULLS LAST, o.order_id DESC
        LIMIT %(limit)s;
        """,
        {"uid": uid, "lid": listing_id, "limit": limit},
    )
    return cur.fetchall()


@app.route("/orders/<int:order_id>/review", methods=["POST"])
@login_required
def submit_review(order_id):
    """One review per side, only on a COMPLETED transaction (also enforced
    by trg_validate_review and UNIQUE (order_id, reviewer_id))."""
    rating_raw = request.form.get("rating", "").strip()
    comment = community.clean_text(request.form.get("comment")) or ""
    nxt = request.form.get("next") or ""
    safe_next = nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt
    back = redirect(nxt if safe_next else url_for("transaction_detail", order_id=order_id))

    if not rating_raw.isdigit() or not 1 <= int(rating_raw) <= 5:
        flash("Choose a rating from 1 to 5 stars.", "error")
        return back
    if len(comment.strip()) < REVIEW_COMMENT_MIN:
        flash(f"Describe your experience too (at least {REVIEW_COMMENT_MIN} characters).", "error")
        return back
    if len(comment) > REVIEW_COMMENT_MAX:
        flash(f"Reviews can be up to {REVIEW_COMMENT_MAX:,} characters.", "error")
        return back

    conn = get_db()
    with conn.cursor() as cur:
        order = _order_for(cur, order_id, g.user["user_id"])
    if not order:
        abort(404)
    if order["status"] != "COMPLETED":
        flash("You can review once both of you have confirmed the transaction.", "error")
        return back
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO reviews (reviewer_id, order_id, rating, comment)
                    VALUES (%s, %s, %s, %s) RETURNING review_id;
                    """,
                    (g.user["user_id"], order_id, int(rating_raw), comment),
                )
                review_id = cur.fetchone()["review_id"]
        notifications.create_in_app(
            conn, user_id=order["other_id"], actor_id=g.user["user_id"],
            kind=notifications.IN_APP_REVIEW_RECEIVED, dedupe_key=f"review:{review_id}",
            offer_id=order.get("offer_id"),
        )
        flash("Review posted. It appears on their profile"
              + (" and on the listing." if order.get("buyer_id") == g.user["user_id"] else "."), "success")
    except psycopg2.errors.UniqueViolation:
        flash("You've already reviewed this transaction.", "error")
    except (psycopg2.errors.CheckViolation, psycopg2.errors.RaiseException) as e:
        flash(e.diag.message_primary, "error")
    return back


# ============================================================
# PEOPLE, FOLLOWS, BLOCKS AND USER REPORTS (Batch 6; queries in social.py)
# ============================================================
def _target_student(cur, username):
    """An active, verified student by username, or None."""
    cur.execute(
        """
        SELECT user_id, user_name, full_name, avatar_url, email FROM users
        WHERE user_name = LOWER(TRIM(%s)) AND is_active = TRUE AND is_verified = TRUE;
        """,
        (username,),
    )
    return cur.fetchone()


def _back_to(default):
    nxt = request.form.get("next") or request.args.get("next") or ""
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return redirect(nxt)
    return redirect(default)


@app.route("/user/<username>/follow", methods=["POST"])
@login_required
def follow_user(username):
    uid = g.user["user_id"]
    action = request.form.get("follow_action", "follow")
    conn = get_db()
    with conn.cursor() as cur:
        target = _target_student(cur, username)
        if not target or (target["user_id"] != uid and social.is_blocked(cur, uid, target["user_id"])):
            abort(404)
        if action != "unfollow" and target["user_id"] != uid and not same_university(target["email"]):
            abort(404)
    if target["user_id"] == uid:
        if wants_json():
            return jsonify(error="You can't follow yourself."), 400
        flash("You can't follow yourself.", "error")
        return _back_to(url_for("user_profile", username=target["user_name"]))

    created = False
    error = None
    try:
        with conn:
            with conn.cursor() as cur:
                if action == "unfollow":
                    cur.execute("DELETE FROM user_follows WHERE follower_id = %s AND followee_id = %s;",
                                (uid, target["user_id"]))
                else:
                    too_many = limit_message(cur, "follow", uid)
                    if too_many:
                        error = too_many
                    else:
                        cur.execute(
                            """
                            INSERT INTO user_follows (follower_id, followee_id) VALUES (%s, %s)
                            ON CONFLICT DO NOTHING RETURNING follower_id;
                            """,
                            (uid, target["user_id"]),
                        )
                        created = cur.fetchone() is not None
                counts = social.follow_counts(cur, target["user_id"], viewer_id=uid,
                                              domains=community.viewer_domains(g.user))
    except psycopg2.errors.RaiseException as e:
        error = e.diag.message_primary
    if error:
        if wants_json():
            return jsonify(error=error), 429 if "limit" in error else 400
        flash(error, "error")
        return _back_to(url_for("user_profile", username=target["user_name"]))
    if created:
        notifications.create_in_app(
            conn, user_id=target["user_id"], actor_id=uid, kind=notifications.IN_APP_FOLLOW,
            dedupe_key=f"follow:{uid}:{target['user_id']}",
        )
    following = action != "unfollow"
    if wants_json():
        return jsonify(following=following, followers=counts["followers"])
    return _back_to(url_for("user_profile", username=target["user_name"]))


@app.route("/user/<username>/followers")
@app.route("/user/<username>/following", endpoint="following_list")
@login_required
def follow_list(username):
    direction = "followers" if request.path.endswith("/followers") else "following"
    uid = g.user["user_id"]
    page_raw = request.args.get("page", "1")
    page = int(page_raw) if page_raw.isdigit() and 0 < int(page_raw) < 1000 else 1
    with get_db().cursor() as cur:
        cur.execute(
            """
            SELECT user_id, user_name, full_name, avatar_url, email FROM users
            WHERE user_name = LOWER(TRIM(%s)) AND is_active = TRUE;
            """,
            (username,),
        )
        profile = cur.fetchone()
        if not profile or (profile["user_id"] != uid and social.is_blocked(cur, uid, profile["user_id"])):
            abort(404)
        if profile["user_id"] != uid and not same_university(profile.pop("email")):
            abort(404)
        profile.pop("email", None)
        domains = community.viewer_domains(g.user)
        people, has_more = social.follow_list(cur, uid, profile["user_id"], direction, page, domains=domains)
        counts = social.follow_counts(cur, profile["user_id"], viewer_id=uid, domains=domains)
    return render_template("follow_list.html", profile=profile, people=people, direction=direction,
                           page=page, has_more=has_more, counts=counts)


@app.route("/user/<username>/block", methods=["POST"])
@login_required
def block_user(username):
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT user_id, user_name FROM users WHERE user_name = LOWER(TRIM(%s));", (username,))
        target = cur.fetchone()
    if not target:
        abort(404)
    if target["user_id"] == uid:
        flash("You can't block yourself.", "error")
        return _back_to(url_for("people"))
    with conn:
        with conn.cursor() as cur:
            social.apply_block(cur, uid, target["user_id"])
    flash(f"You blocked @{target['user_name']}. They aren't told. You can unblock them in Settings.", "success")
    return _back_to(url_for("people"))


@app.route("/user/<username>/unblock", methods=["POST"])
@login_required
def unblock_user(username):
    uid = g.user["user_id"]
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM user_blocks ub USING users u
                WHERE u.user_id = ub.blocked_id AND ub.blocker_id = %s AND u.user_name = LOWER(TRIM(%s))
                RETURNING u.user_name;
                """,
                (uid, username),
            )
            row = cur.fetchone()
    if row:
        flash(f"You unblocked @{row['user_name']}. Follows removed by the block are not restored.", "success")
    else:
        flash("That account isn't blocked.", "error")
    return _back_to(url_for("settings", _anchor="blocked"))


@app.route("/user/<username>/report", methods=["POST"])
@login_required
def report_user(username):
    uid = g.user["user_id"]
    reason = (request.form.get("reason") or "").strip().upper()
    details = community.clean_text(request.form.get("details"))[: social.REPORT_DETAILS_MAX] or None
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT user_id, user_name FROM users WHERE user_name = LOWER(TRIM(%s));", (username,))
        target = cur.fetchone()
    if not target:
        abort(404)
    back = url_for("user_profile", username=target["user_name"])
    if target["user_id"] == uid:
        flash("You can't report yourself.", "error")
        return _back_to(back)
    if reason not in social.REPORT_REASON_CODES:
        flash("Choose a reason for the report.", "error")
        return _back_to(back)
    with conn:
        with conn.cursor() as cur:
            too_many = limit_message(cur, "user_report", uid)
            if too_many:
                flash(too_many, "error")
                return _back_to(back)
            cur.execute(
                """
                INSERT INTO user_reports (reporter_id, reported_id, reason, details)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (reporter_id, reported_id) WHERE status = 'OPEN' DO NOTHING
                RETURNING report_id;
                """,
                (uid, target["user_id"], reason, details),
            )
            created = cur.fetchone() is not None
    if created:
        flash("Report sent to the moderators. Reporting doesn't block anyone; you can do that separately.",
              "success")
    else:
        flash("You've already reported this account. The moderators will review it.", "success")
    return _back_to(back)


@app.route("/people")
@login_required
def people():
    uid = g.user["user_id"]
    q = community.clean_text(request.args.get("q"), single_line=True)[:60]
    domains = community.viewer_domains(g.user)
    with get_db().cursor() as cur:
        results = social.search_people(cur, uid, domains, q) if q else []
        suggested = [] if q else social.suggested_people(cur, uid, domains)
        active = [] if q else social.recently_active_people(cur, uid, domains)
        if not q:
            cur.execute(
                f"""
                SELECT {social.PERSON_COLUMNS}
                FROM users u
                JOIN user_follows f ON f.followee_id = u.user_id AND f.follower_id = %(uid)s
                WHERE {social.PERSON_VISIBLE_SQL}
                ORDER BY f.created_at DESC LIMIT 12;
                """,
                {"uid": uid},
            )
            following = social.finish_people(cur.fetchall())
        else:
            following = []
    return render_template("people.html", q=q, results=results, suggested=suggested, active=active,
                           following=following, university=g.user["university"])


@app.route("/people/search.json")
@login_required
def people_search_json():
    """Students matching ?q= (same rules as /people), for the share sheet and Messages search."""
    q = community.clean_text(request.args.get("q"), single_line=True)[:60]
    if len(q.lstrip("@")) < 1:
        return jsonify(people=[])
    with get_db().cursor() as cur:
        rows = social.search_people(cur, g.user["user_id"], community.viewer_domains(g.user), q, limit=12)
    response = jsonify(people=[
        {"username": r["user_name"], "name": r["full_name"], "avatar": r["avatar_url"],
         "university": r["university_short"], "i_follow": r["i_follow"],
         "profile_url": url_for("user_profile", username=r["user_name"]),
         "message_url": url_for("start_direct_conversation", username=r["user_name"])}
        for r in rows
    ])
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/search")
def search():
    """Top-bar search: sends the query to the page that owns that kind of result."""
    q = (request.args.get("q") or "").strip()[:100]
    scope = request.args.get("scope", "listings")
    if scope == "people" and g.user:
        return redirect(url_for("people", q=q) if q else url_for("people"))
    if scope == "posts" and g.user:
        return redirect(url_for("community_feed", q=q) if q else url_for("community_feed"))
    if scope == "clips" and g.user:
        return redirect(url_for("shorts", q=q) if q else url_for("shorts"))
    return redirect(url_for("index", q=q) if q else url_for("index"))


# ============================================================
# STUDENT PROFILES
# ============================================================
PROFILE_TABS = ("listings", "posts", "videos", "reviews")
BIO_MAX_LENGTH = 280


def viewer_is_student() -> bool:
    """Signed in with an active, verified Silk Route account."""
    return bool(g.user and g.user["is_active"] and g.user["is_verified"])


@app.route("/user/<username>")
@login_required
def user_profile(username):
    tab = request.args.get("tab", "posts")
    if tab not in PROFILE_TABS:
        tab = "posts"

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                u.user_id, u.user_name, u.full_name, u.email, u.is_verified, u.created_at,
                u.bio, u.avatar_url, u.cover_url,
                COALESCE(s.profile_visibility, 'public') AS profile_visibility
            FROM users u
            LEFT JOIN user_settings s ON s.user_id = u.user_id
            WHERE u.user_name = LOWER(TRIM(%s))
              AND u.is_active = TRUE;
            """,
            (username,),
        )
        profile = cur.fetchone()

        if not profile:
            abort(404)

        is_owner = g.user is not None and g.user["user_id"] == profile["user_id"]
        # 6.1: profiles are visible only inside the same university
        if not is_owner and not same_university(profile["email"]):
            abort(404)

        # Privacy gate: checked before ANY profile data is loaded or rendered.
        if profile["profile_visibility"] == "students" and not is_owner and not viewer_is_student():
            return render_template("profile_private.html", username=profile["user_name"]), 403

        # Blocks (Batch 6): the blocked student sees the same page as for a
        # missing account; the blocker gets a way to unblock.
        if g.user and not is_owner:
            state = social.block_state(cur, g.user["user_id"], profile["user_id"])
            if state["blocked_me"] and not state["i_blocked"]:
                abort(404)
            if state["i_blocked"]:
                return render_template("profile_private.html", username=profile["user_name"],
                                       blocked_by_me=True), 200

        profile_domain = profile["email"].rpartition("@")[2]
        university = university_for_email(profile.pop("email"))

        cur.execute("SELECT total_reviews, avg_rating FROM v_user_ratings WHERE user_id = %s;", (profile["user_id"],))
        rating = cur.fetchone()
        follow = social.follow_counts(cur, profile["user_id"], viewer_id=g.user["user_id"] if g.user else None,
                                      domains=community.viewer_domains(g.user) if g.user else None)
        i_follow = follows_me = False
        if viewer_is_student() and not is_owner:
            cur.execute(
                """
                SELECT
                    EXISTS (SELECT 1 FROM user_follows WHERE follower_id = %(v)s AND followee_id = %(p)s) AS i_follow,
                    EXISTS (SELECT 1 FROM user_follows WHERE follower_id = %(p)s AND followee_id = %(v)s) AS follows_me;
                """,
                {"v": g.user["user_id"], "p": profile["user_id"]},
            )
            rel = cur.fetchone()
            i_follow, follows_me = rel["i_follow"], rel["follows_me"]

        # Listings: active ones, then sold / rented history (never removed or expired)
        cur.execute(
            """
            SELECT *
            FROM v_listing_cards
            WHERE seller_id = %s
              AND status IN ('AVAILABLE', 'RESERVED', 'SOLD', 'RENTED')
            ORDER BY
                CASE status WHEN 'AVAILABLE' THEN 1 WHEN 'RESERVED' THEN 2 ELSE 3 END,
                created_at DESC
            LIMIT 60;
            """,
            (profile["user_id"],),
        )
        listings = cur.fetchall()

        # Reviews RECEIVED by this user (derived without storing reviewee_id)
        cur.execute(
            """
            SELECT
                r.review_id, r.rating, r.comment, r.created_at,
                o.order_id, o.status AS order_status,
                l.listing_id, l.title AS listing_title,
                reviewer.user_name AS reviewer_username, reviewer.full_name AS reviewer_name,
                reviewer.avatar_url AS reviewer_avatar_url,
                CASE WHEN r.reviewer_id = ofr.buyer_id THEN 'Buyer' ELSE 'Seller' END AS reviewer_role
            FROM reviews r
            JOIN orders o ON r.order_id = o.order_id
            JOIN offers ofr ON o.offer_id = ofr.offer_id
            JOIN listings l ON ofr.listing_id = l.listing_id
            JOIN users reviewer ON r.reviewer_id = reviewer.user_id
            WHERE r.reviewer_id <> %s
              AND (ofr.buyer_id = %s OR l.seller_id = %s)
              AND reviewer.is_active
            ORDER BY r.created_at DESC
            LIMIT 50;
            """,
            (profile["user_id"], profile["user_id"], profile["user_id"]),
        )
        reviews = cur.fetchall()

        # Community posts and videos: Community is for signed-in students and
        # scoped to the viewer's university, so the same rules apply here.
        posts, videos, posts_hidden_reason = [], [], None
        post_count = video_count = 0
        if not viewer_is_student():
            posts_hidden_reason = "signin"
        elif not is_owner and profile_domain not in community.viewer_domains(g.user):
            posts_hidden_reason = "campus"
        else:
            params = {"uid": g.user["user_id"], "author": profile["user_id"],
                      "domains": community.viewer_domains(g.user) if not is_owner else [profile_domain]}
            cur.execute(
                f"""
                SELECT
                    COUNT(*) FILTER (WHERE p.post_kind = 'POST') AS posts,
                    COUNT(*) FILTER (WHERE p.post_kind = 'SHORT'
                                     OR EXISTS (SELECT 1 FROM community_post_videos v WHERE v.post_id = p.post_id))
                        AS videos
                FROM community_posts p JOIN users a ON a.user_id = p.author_id
                WHERE p.author_id = %(author)s AND {community.VISIBLE_POST_SQL};
                """,
                params,
            )
            c = cur.fetchone()
            post_count, video_count = c["posts"], c["videos"]
            if tab in ("posts", "videos"):
                extra = ("p.post_kind = 'POST'" if tab == "posts" else
                         "(p.post_kind = 'SHORT' OR EXISTS (SELECT 1 FROM community_post_videos v "
                         "WHERE v.post_id = p.post_id))")
                cur.execute(
                    f"""
                    SELECT {_POST_CARD_COLUMNS}
                    FROM community_posts p
                    JOIN users a ON a.user_id = p.author_id
                    WHERE p.author_id = %(author)s AND {extra} AND {community.VISIBLE_POST_SQL}
                    ORDER BY p.created_at DESC, p.post_id DESC
                    LIMIT 50;
                    """,
                    params,
                )
                rows = cur.fetchall()
                if tab == "posts":
                    posts = rows
                else:
                    videos = rows

    return render_template(
        "profile.html",
        profile=profile,
        university=university,
        rating=rating,
        reviews=reviews,
        listings=listings,
        tab=tab,
        is_owner=is_owner,
        posts=posts,
        videos=videos,
        post_count=post_count,
        video_count=video_count,
        posts_hidden_reason=posts_hidden_reason,
        follow=follow,
        i_follow=i_follow,
        follows_me=follows_me,
        can_message=viewer_is_student() and not is_owner,
        category_by_code=community.CATEGORY_BY_CODE,
        report_reasons=social.REPORT_REASONS,
    )


@app.route("/profile/edit", methods=["GET", "POST"])
@login_required
@csrf_required
def profile_edit():
    """Edit the logged-in user's own profile. There is no user id in the URL or
    the form, so nobody can edit another student's profile through this route."""
    me = g.user
    if request.method == "GET":
        return render_template("profile_edit.html", form=me, errors={})

    full_name = " ".join((request.form.get("full_name") or "").split())
    bio = (request.form.get("bio") or "").replace("\r\n", "\n").strip()
    errors = {}
    if len(full_name) < 2:
        errors["full_name"] = "Enter your full name."
    elif len(full_name) > 100:
        errors["full_name"] = "Full name must be at most 100 characters."
    if len(bio) > BIO_MAX_LENGTH:
        errors["bio"] = f"Bio must be at most {BIO_MAX_LENGTH} characters."

    uploads = {}
    for field, limit, label in (("avatar", AVATAR_MAX_BYTES, "Profile photo"), ("cover", COVER_MAX_BYTES, "Cover image")):
        f = request.files.get(field)
        if f and f.filename:
            try:
                uploads[field] = read_checked_image(f, limit, label)
            except ImageUploadError as exc:
                errors[field] = str(exc)

    if errors:
        form = dict(me)
        form.update(full_name=full_name, bio=bio)
        return render_template("profile_edit.html", form=form, errors=errors), 400

    new_avatar, new_cover = me["avatar_url"], me["cover_url"]
    if request.form.get("remove_avatar") == "1":
        new_avatar = None
    if request.form.get("remove_cover") == "1":
        new_cover = None

    written = []
    try:
        if "avatar" in uploads:
            new_avatar, path = save_profile_image(UPLOAD_FOLDER, *uploads["avatar"])
            written.append(path)
        if "cover" in uploads:
            new_cover, path = save_profile_image(UPLOAD_FOLDER, *uploads["cover"])
            written.append(path)

        conn = get_db()
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE users
                    SET full_name = %s, bio = %s, avatar_url = %s, cover_url = %s
                    WHERE user_id = %s;
                    """,
                    (full_name, bio or None, new_avatar, new_cover, me["user_id"]),
                )
    except Exception:
        for path in written:
            if os.path.exists(path):
                os.remove(path)
        raise

    # Old files are removed only after the database update succeeded.
    if me["avatar_url"] and me["avatar_url"] != new_avatar:
        delete_profile_image(UPLOAD_FOLDER, me["avatar_url"])
    if me["cover_url"] and me["cover_url"] != new_cover:
        delete_profile_image(UPLOAD_FOLDER, me["cover_url"])

    flash("Profile updated.", "success")
    return redirect(url_for("user_profile", username=me["user_name"]))


# ============================================================
# SETTINGS (every route acts on the logged-in user only)
# ============================================================
SETTINGS_SECTIONS = (
    ("account", "Account details"),
    ("password", "Password"),
    ("appearance", "Appearance"),
    ("privacy", "Privacy"),
    ("notifications", "Notifications"),
    ("blocked", "Blocked accounts"),
    ("manage", "Account management"),
)


def render_settings(errors=None, form=None, status=200):
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT phone FROM users WHERE user_id = %s;", (g.user["user_id"],))
        phone = cur.fetchone()["phone"]
        cur.execute(
            """
            SELECT u.user_name, u.full_name, u.avatar_url, ub.created_at
            FROM user_blocks ub JOIN users u ON u.user_id = ub.blocked_id
            WHERE ub.blocker_id = %s
            ORDER BY ub.created_at DESC;
            """,
            (g.user["user_id"],),
        )
        blocked_accounts = cur.fetchall()
    values = {"user_name": g.user["user_name"], "phone": phone or ""}
    values.update(form or {})
    return render_template(
        "settings.html",
        sections=SETTINGS_SECTIONS,
        settings_values=g.user_settings,
        form=values,
        errors=errors or {},
        mail_available=MAIL.available,
        blocked_accounts=blocked_accounts,
    ), status


@app.route("/settings")
@login_required
def settings():
    return render_settings()


@app.route("/settings/account", methods=["POST"])
@login_required
@csrf_required
def settings_account():
    me = g.user
    user_name = (request.form.get("user_name") or "").strip().lower()
    phone_raw = request.form.get("phone") or ""
    errors = {}
    if not USERNAME_RE.match(user_name):
        errors["user_name"] = "Username must be 3-30 characters: lowercase letters, numbers, _ or ."
    phone, message = normalize_phone(phone_raw)
    if message:
        errors["phone"] = message
    if errors:
        return render_settings(errors, {"user_name": user_name, "phone": phone_raw}, 400)

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM users WHERE user_name = %s AND user_id <> %s;", (user_name, me["user_id"]))
        if cur.fetchone():
            errors["user_name"] = "That username is already taken."
        cur.execute(
            r"""
            SELECT 1 FROM users
            WHERE user_id <> %s
              AND (phone = %s
                   OR regexp_replace(phone, '\D', '', 'g') IN (%s, '91' || %s, '0' || %s));
            """,
            (me["user_id"], phone, phone, phone, phone),
        )
        if cur.fetchone():
            errors["phone"] = "That phone number is already registered."
    if errors:
        return render_settings(errors, {"user_name": user_name, "phone": phone_raw}, 409)

    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE users SET user_name = %s, phone = %s WHERE user_id = %s;",
                    (user_name, phone, me["user_id"]),
                )
    except psycopg2.errors.UniqueViolation as e:
        cname = (e.diag.constraint_name or "").lower()
        key = "phone" if "phone" in cname else "user_name"
        errors[key] = "That phone number is already registered." if key == "phone" else "That username is already taken."
        return render_settings(errors, {"user_name": user_name, "phone": phone_raw}, 409)

    flash("Account details saved.", "success")
    return redirect(url_for("settings", _anchor="account"))


@app.route("/settings/password", methods=["POST"])
@login_required
@csrf_required
def settings_password():
    me = g.user
    current = request.form.get("current_password") or ""
    new = request.form.get("new_password") or ""
    confirm = request.form.get("confirm_password") or ""

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT password_hash FROM users WHERE user_id = %s;", (me["user_id"],))
        current_hash = cur.fetchone()["password_hash"]

    errors = {}
    if not check_password_hash(current_hash, current):
        errors["current_password"] = "Your current password is incorrect."
    else:
        message = validate_new_password(new, confirm)
        if message:
            errors["new_password"] = message
        elif check_password_hash(current_hash, new):
            errors["new_password"] = "Choose a password different from your current one."
    if errors:
        return render_settings(errors, status=400)

    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE users
                SET password_hash = %s, session_version = session_version + 1
                WHERE user_id = %s
                RETURNING session_version;
                """,
                (generate_password_hash(new), me["user_id"]),
            )
            session["sv"] = cur.fetchone()["session_version"]

    flash("Password changed. You've been logged out on your other devices.", "success")
    return redirect(url_for("settings", _anchor="password"))


@app.route("/settings/appearance", methods=["POST"])
@login_required
@csrf_required
def settings_appearance():
    theme = (request.form.get("theme") or "").strip().lower()
    wants_json = "application/json" in request.headers.get("Accept", "")
    if theme not in THEME_CHOICES:
        if wants_json:
            return jsonify({"ok": False, "error": "Unknown theme."}), 400
        flash("Choose Light, Dark or System.", "error")
        return redirect(url_for("settings", _anchor="appearance"))

    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            save_user_settings(cur, g.user["user_id"], theme=theme)
    if wants_json:
        return jsonify({"ok": True, "theme": theme})
    flash("Appearance saved.", "success")
    return redirect(url_for("settings", _anchor="appearance"))


@app.route("/settings/privacy", methods=["POST"])
@login_required
@csrf_required
def settings_privacy():
    visibility = (request.form.get("profile_visibility") or "").strip().lower()
    if visibility not in PROFILE_VISIBILITY_CHOICES:
        flash("Choose who can see your profile.", "error")
        return redirect(url_for("settings", _anchor="privacy"))
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            save_user_settings(cur, g.user["user_id"], profile_visibility=visibility)
    flash("Privacy setting saved.", "success")
    return redirect(url_for("settings", _anchor="privacy"))


@app.route("/settings/notifications", methods=["POST"])
@login_required
@csrf_required
def settings_notifications():
    values = {
        column: request.form.get(column) == "1"
        for column in ("email_offer_received", "email_offer_decided", "email_new_message")
    }
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            save_user_settings(cur, g.user["user_id"], **values)
    flash("Notification preferences saved.", "success")
    return redirect(url_for("settings", _anchor="notifications"))


@app.route("/settings/logout-others", methods=["POST"])
@login_required
@csrf_required
def settings_logout_others():
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE users SET session_version = session_version + 1 WHERE user_id = %s RETURNING session_version;",
                (g.user["user_id"],),
            )
            session["sv"] = cur.fetchone()["session_version"]
    flash("You've been logged out on every other device. This one stays signed in.", "success")
    return redirect(url_for("settings", _anchor="manage"))


@app.route("/account/switch", methods=["POST"])
@csrf_required
def switch_account():
    """Sign out here and go straight to the login page. Only one account is
    signed in per browser; no other accounts are remembered."""
    previous = g.user["user_name"] if g.user else None
    session.clear()
    if previous:
        flash(f"Signed out of @{previous}. Log in with another account.", "success")
    return redirect(url_for("login"))


@app.route("/settings/deactivate", methods=["POST"])
@login_required
@csrf_required
def settings_deactivate():
    me = g.user
    password = request.form.get("password") or ""
    if request.form.get("confirm") != "1":
        return render_settings({"deactivate": "Tick the box to confirm you understand what happens."}, status=400)

    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT password_hash FROM users WHERE user_id = %s FOR UPDATE;",
                (me["user_id"],),
            )
            if not check_password_hash(cur.fetchone()["password_hash"], password):
                return render_settings({"deactivate": "Your password is incorrect."}, status=400)

            # Keep the existing offer/order safeguards: an open deal must be
            # completed or cancelled first.
            cur.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE o.status = 'IN_PROGRESS') AS open_orders,
                    COUNT(*) FILTER (WHERE ofr.status = 'ACCEPTED' AND o.order_id IS NULL) AS accepted_offers
                FROM offers ofr
                JOIN listings l ON l.listing_id = ofr.listing_id
                LEFT JOIN orders o ON o.offer_id = ofr.offer_id
                WHERE ofr.buyer_id = %s OR l.seller_id = %s;
                """,
                (me["user_id"], me["user_id"]),
            )
            open_deals = cur.fetchone()
            if open_deals["open_orders"] or open_deals["accepted_offers"]:
                return render_settings(
                    {"deactivate": "You have an order in progress or an accepted offer. Complete or cancel it "
                                   "from your dashboard before deactivating."},
                    status=409,
                )

            # Your own pending offers as a buyer are withdrawn (sellers can't act on them).
            cur.execute(
                "UPDATE offers SET status = 'WITHDRAWN' WHERE buyer_id = %s AND status = 'PENDING';",
                (me["user_id"],),
            )
            cur.execute(
                """
                UPDATE users
                SET is_active = FALSE, deactivated_at = CURRENT_TIMESTAMP,
                    session_version = session_version + 1
                WHERE user_id = %s;
                """,
                (me["user_id"],),
            )

    session.clear()
    flash("Your account is deactivated. Log in with your password any time to reactivate it.", "success")
    return redirect(url_for("index"))


@app.route("/account/reactivate", methods=["GET", "POST"])
@csrf_required
def reactivate_account():
    user_id = session.get("reactivate_user_id")
    until = session.get("reactivate_until", 0)
    if not user_id or time.time() > until:
        session.pop("reactivate_user_id", None)
        session.pop("reactivate_until", None)
        flash("Log in with your password to reactivate your account.", "error")
        return redirect(url_for("login"))

    conn = get_db()
    with conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, user_name, is_active, deactivated_at FROM users WHERE user_id = %s;",
            (user_id,),
        )
        user = cur.fetchone()
    if not user or user["is_active"] or user["deactivated_at"] is None:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        with conn:
            with conn.cursor() as cur:
                # deactivated_at IS NOT NULL: administrator deactivations can never be undone here
                cur.execute(
                    """
                    UPDATE users SET is_active = TRUE, deactivated_at = NULL
                    WHERE user_id = %s AND is_active = FALSE AND deactivated_at IS NOT NULL
                    RETURNING user_id;
                    """,
                    (user_id,),
                )
                done = cur.fetchone()
        if not done:
            session.clear()
            return redirect(url_for("login"))
        start_user_session(user_id)
        flash(f"Welcome back, @{user['user_name']}! Your account is active again.", "success")
        return redirect(url_for("index"))

    return render_template("reactivate_account.html", username=user["user_name"])


# ============================================================
# COMMUNITY (Batch 5)
# Every route requires a signed-in, verified, active student
# (login_required; deactivated sessions are already cleared in
# load_logged_in_user). Every POST checks the CSRF token.
# ============================================================
def _scope():
    return {"domains": community.viewer_domains(g.user), "uid": g.user["user_id"]}


def same_university(email) -> bool:
    """True when this email address belongs to the signed-in viewer's university
    (6.1: listings, profiles and chats stay inside one university)."""
    if not g.user:
        return False
    domain = str(email or "").rpartition("@")[2].lower()
    return bool(domain) and domain in community.viewer_domains(g.user)


# Columns for a post card. Needs aliases p (post) and a (author) and %(uid)s.
_POST_CARD_COLUMNS = """
    p.post_id, p.category, p.title, p.body, p.created_at, p.updated_at,
    a.user_id AS author_id, a.user_name AS author_username, a.full_name AS author_name,
    a.avatar_url AS author_avatar_url,
    (SELECT COUNT(*) FROM community_post_likes pl WHERE pl.post_id = p.post_id) AS like_count,
    (SELECT COUNT(*) FROM community_comments cm JOIN users ca ON ca.user_id = cm.author_id
      WHERE cm.post_id = p.post_id AND cm.deleted_at IS NULL AND cm.hidden_at IS NULL AND ca.is_active = TRUE
    ) AS comment_count,
    EXISTS (SELECT 1 FROM community_post_likes pl WHERE pl.post_id = p.post_id AND pl.user_id = %(uid)s) AS liked,
    EXISTS (SELECT 1 FROM community_saved_posts sp WHERE sp.post_id = p.post_id AND sp.user_id = %(uid)s) AS saved,
    (SELECT image_url FROM community_post_images pi WHERE pi.post_id = p.post_id
      ORDER BY pi.position, pi.image_id LIMIT 1) AS first_image_url,
    (SELECT COUNT(*) FROM community_post_images pi WHERE pi.post_id = p.post_id) AS image_count,
    p.post_kind,
    (SELECT json_build_object('key', mf.public_key, 'mime', mf.mime_type, 'duration_ms', mf.duration_ms,
                              'width', mf.width, 'height', mf.height, 'poster', mf.poster_key IS NOT NULL)
       FROM community_post_videos pv JOIN media_files mf ON mf.media_id = pv.media_id
      WHERE pv.post_id = p.post_id AND mf.deleted_at IS NULL) AS video,
    (SELECT COUNT(DISTINCT sm.sender_id) FROM messages sm
      WHERE sm.shared_post_id = p.post_id AND sm.deleted_at IS NULL) AS share_count,
    (p.author_id = %(uid)s) AS is_mine
"""


def load_visible_post(cur, post_id: int):
    """The post if the viewer may see it (scoping + deactivation + deleted/hidden), else None."""
    cur.execute(
        f"""
        SELECT {_POST_CARD_COLUMNS}
        FROM community_posts p
        JOIN users a ON a.user_id = p.author_id
        WHERE p.post_id = %(post_id)s AND {community.VISIBLE_POST_SQL};
        """,
        dict(_scope(), post_id=post_id),
    )
    return cur.fetchone()


def load_visible_comment(cur, comment_id: int):
    """A visible comment on a visible post, else None."""
    cur.execute(
        f"""
        SELECT cm.comment_id, cm.post_id, cm.author_id, cm.parent_comment_id, cm.body
        FROM community_comments cm
        JOIN users ca ON ca.user_id = cm.author_id
        JOIN community_posts p ON p.post_id = cm.post_id
        JOIN users a ON a.user_id = p.author_id
        WHERE cm.comment_id = %(comment_id)s AND {community.VISIBLE_COMMENT_SQL} AND {community.VISIBLE_POST_SQL};
        """,
        dict(_scope(), comment_id=comment_id),
    )
    return cur.fetchone()


def community_redirect(default_endpoint="community_feed", **values):
    """Go back to a same-site page given in ?next / form next, else the default."""
    target = request.form.get("next") or request.args.get("next") or ""
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return redirect(target)
    return redirect(url_for(default_endpoint, **values))


@app.route("/community")
@login_required
def community_feed():
    category = (request.args.get("category") or "").strip().upper()
    if category not in community.CATEGORY_BY_CODE:
        category = ""
    q = community.clean_text(request.args.get("q"), single_line=True)[: community.SEARCH_MAX]
    if request.args.get("type") == "clips":
        return redirect(url_for("shorts", q=q) if q else url_for("shorts"))
    search_type = "people" if request.args.get("type") == "people" else "posts"
    tab = request.args.get("tab", "top" if not q else "latest")
    if tab not in community.FEED_TABS:
        tab = "top"
    page_raw = request.args.get("page", "1")
    page = int(page_raw) if page_raw.isdigit() and 0 < int(page_raw) < 10000 else 1

    if q and search_type == "people":
        with get_db().cursor() as cur:
            people_rows = social.search_people(cur, g.user["user_id"], community.viewer_domains(g.user), q, limit=40)
        return render_template(
            "community/feed.html", posts=[], people=people_rows, search_type="people", category="", q=q,
            tab=tab, page=1, pages=1, total=len(people_rows), shorts=[],
            categories=community.CATEGORIES, category_by_code=community.CATEGORY_BY_CODE,
        )

    params = _scope()
    where = [community.VISIBLE_POST_SQL, "p.post_kind = 'POST'"]
    if category:
        where.append("p.category = %(category)s")
        params["category"] = category
    if q:
        where.append("(p.title ILIKE %(q)s OR p.body ILIKE %(q)s)")
        params["q"] = f"%{community.escape_like(q)}%"
    if tab == "following":
        where.append("EXISTS (SELECT 1 FROM user_follows f WHERE f.follower_id = %(uid)s AND f.followee_id = p.author_id)")
    if tab == "top" and not q:
        where.append(f"p.created_at > LOCALTIMESTAMP - INTERVAL '{community.RANK_WINDOW_DAYS} days'")
    where_sql = " AND ".join(where)

    with get_db().cursor() as cur:
        cur.execute(
            f"SELECT COUNT(*) AS n FROM community_posts p JOIN users a ON a.user_id = p.author_id WHERE {where_sql};",
            params,
        )
        total = cur.fetchone()["n"]
        pages = max(1, -(-total // community.FEED_PAGE_SIZE))
        page = min(page, pages)
        page_params = dict(params, limit=community.FEED_PAGE_SIZE, offset=(page - 1) * community.FEED_PAGE_SIZE)
        if tab == "top":
            # Diminishing returns per author: an author's 2nd post counts half, the 3rd a quarter...
            cur.execute(
                f"""
                WITH scored AS (
                    SELECT p.post_id, p.author_id, p.created_at, {community.ranking_sql()} AS score
                    FROM community_posts p JOIN users a ON a.user_id = p.author_id
                    WHERE {where_sql}
                ),
                ranked AS (
                    SELECT post_id, score * POWER(0.5, ROW_NUMBER() OVER (PARTITION BY author_id ORDER BY score DESC) - 1)
                           AS final_score, created_at
                    FROM scored
                )
                SELECT {_POST_CARD_COLUMNS}, r.final_score
                FROM ranked r
                JOIN community_posts p ON p.post_id = r.post_id
                JOIN users a ON a.user_id = p.author_id
                ORDER BY r.final_score DESC, p.created_at DESC, p.post_id DESC
                LIMIT %(limit)s OFFSET %(offset)s;
                """,
                page_params,
            )
        else:
            cur.execute(
                f"""
                SELECT {_POST_CARD_COLUMNS}
                FROM community_posts p
                JOIN users a ON a.user_id = p.author_id
                WHERE {where_sql}
                ORDER BY p.created_at DESC, p.post_id DESC
                LIMIT %(limit)s OFFSET %(offset)s;
                """,
                page_params,
            )
        posts = cur.fetchall()
        shorts = []
        if not q and page == 1:
            cur.execute(
                f"""
                SELECT p.post_id, p.title, a.user_name AS author_username,
                       (SELECT mf.public_key FROM community_post_videos pv JOIN media_files mf ON mf.media_id = pv.media_id
                         WHERE pv.post_id = p.post_id AND mf.poster_key IS NOT NULL AND mf.deleted_at IS NULL) AS poster_key
                FROM community_posts p JOIN users a ON a.user_id = p.author_id
                WHERE {community.VISIBLE_POST_SQL} AND p.post_kind = 'SHORT'
                ORDER BY p.created_at DESC LIMIT 8;
                """,
                _scope(),
            )
            shorts = cur.fetchall()

    return render_template(
        "community/feed.html",
        posts=posts, people=[], search_type="posts", category=category, q=q, tab=tab, page=page, pages=pages,
        total=total, shorts=shorts,
        categories=community.CATEGORIES, category_by_code=community.CATEGORY_BY_CODE,
    )


def insert_media(cur, owner_id: int, stored) -> tuple:
    """Insert a media_files row for a stored upload. Returns (media_id, public_key)."""
    key = media_store.new_public_key()
    cur.execute(
        """
        INSERT INTO media_files (public_key, owner_id, kind, storage_key, poster_key, mime_type, byte_size,
                                 duration_ms, width, height, original_name)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING media_id;
        """,
        (key, owner_id, stored.kind, stored.key, stored.poster_key, stored.mime, stored.size,
         stored.duration_ms, stored.width, stored.height, (stored.original_name or "")[:200] or None),
    )
    return cur.fetchone()["media_id"], key


def retire_media(cur, media_ids) -> list:
    """Mark media rows deleted and return their storage keys, so the caller
    can remove the files after the transaction commits."""
    if not media_ids:
        return []
    cur.execute(
        """
        UPDATE media_files mf SET deleted_at = CURRENT_TIMESTAMP
        WHERE mf.media_id = ANY(%s) AND mf.deleted_at IS NULL
          -- never remove a file that something else still points at
          AND NOT EXISTS (SELECT 1 FROM message_attachments x WHERE x.media_id = mf.media_id)
          AND NOT EXISTS (SELECT 1 FROM community_post_videos x WHERE x.media_id = mf.media_id)
          AND NOT EXISTS (SELECT 1 FROM community_post_images x WHERE x.media_id = mf.media_id)
        RETURNING storage_key, poster_key;
        """,
        (list(media_ids),),
    )
    keys = []
    for r in cur.fetchall():
        keys.append(r["storage_key"])
        if r["poster_key"]:
            keys.append(r["poster_key"])
    return keys


def _render_post_form(post=None, values=None, errors=None, images=None, video=None, status=200):
    return render_template(
        "community/post_form.html",
        post=post, values=values or {}, errors=errors or {}, images=images or [], video=video,
        categories=community.CATEGORIES, limits=community, av_available=media_store.av_available(),
    ), status


def _chosen(file_storage):
    return file_storage is not None and (file_storage.filename or "").strip() != ""


def _store_post_images(cur, uid, post_id, images, start_position=0):
    """Store validated image bytes privately and link them to the post. Returns written keys."""
    written = []
    position = start_position
    for data, ext in images:
        stored = media_store.store_image_bytes(data, ext)
        written += stored.written
        media_id, key = insert_media(cur, uid, stored)
        cur.execute(
            "INSERT INTO community_post_images (post_id, image_url, position, media_id) VALUES (%s, %s, %s, %s);",
            (post_id, url_for("media_file", key=key), min(position, 9), media_id),
        )
        position += 1
    return written


@app.route("/community/new", methods=["GET", "POST"])
@login_required
@csrf_required
def community_new_post():
    if request.method == "GET":
        preset = (request.args.get("category") or "").upper()
        return _render_post_form(values={"category": preset if preset in community.CATEGORY_BY_CODE else ""})

    uid = g.user["user_id"]
    values, errors = community.validate_post(request.form)
    images = []
    video_file = request.files.get("video")
    if not errors:
        try:
            images = community.read_post_images(request.files.getlist("images"))
        except ImageUploadError as exc:
            errors["images"] = str(exc)
    if errors:
        return _render_post_form(values=values, errors=errors, status=400)

    conn = get_db()
    with conn.cursor() as cur:
        too_many = limit_message(cur, "post", uid) or (
            limit_message(cur, "video_upload", uid) if _chosen(video_file) else None)
    if too_many:
        return _render_post_form(values=values, errors={"form": too_many}, status=429)

    # Double-submit guard: the same post from the same author in the last 10 minutes
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT post_id FROM community_posts
            WHERE author_id = %s AND title = %s AND body = %s AND deleted_at IS NULL AND post_kind = 'POST'
              AND created_at > LOCALTIMESTAMP - INTERVAL '10 minutes'
            LIMIT 1;
            """,
            (uid, values["title"], values["body"]),
        )
        existing = cur.fetchone()
    if existing:
        flash("You've already posted this.", "success")
        return redirect(url_for("community_post", post_id=existing["post_id"]))

    stored_video = None
    if _chosen(video_file):
        try:
            stored_video = media_store.store_upload(video_file, "post_video")
        except media_store.MediaError as exc:
            return _render_post_form(values=values, errors={"video": str(exc)}, status=400)

    written = list(stored_video.written) if stored_video else []
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO community_posts (author_id, category, title, body, post_kind)
                    VALUES (%s, %s, %s, %s, 'POST') RETURNING post_id;
                    """,
                    (uid, values["category"], values["title"], values["body"]),
                )
                post_id = cur.fetchone()["post_id"]
                written += _store_post_images(cur, uid, post_id, images)
                if stored_video:
                    media_id, _ = insert_media(cur, uid, stored_video)
                    cur.execute("INSERT INTO community_post_videos (post_id, media_id) VALUES (%s, %s);",
                                (post_id, media_id))
    except Exception:
        media_store.delete_keys(written)
        raise
    flash("Posted to Community.", "success")
    return redirect(url_for("community_post", post_id=post_id))


def _post_comments(cur, post_id):
    cur.execute(
        f"""
        SELECT cm.comment_id, cm.parent_comment_id, cm.body, cm.created_at, cm.updated_at,
               cm.author_id, ca.user_name AS author_username, ca.full_name AS author_name,
               ca.avatar_url AS author_avatar_url,
               ({community.VISIBLE_COMMENT_SQL}) AS visible,
               (SELECT COUNT(*) FROM community_comment_likes cl WHERE cl.comment_id = cm.comment_id) AS like_count,
               EXISTS (SELECT 1 FROM community_comment_likes cl
                       WHERE cl.comment_id = cm.comment_id AND cl.user_id = %(uid)s) AS liked
        FROM community_comments cm
        JOIN users ca ON ca.user_id = cm.author_id
        WHERE cm.post_id = %(post_id)s
        ORDER BY cm.created_at, cm.comment_id;
        """,
        {"uid": g.user["user_id"], "post_id": post_id},
    )
    return community.build_comment_tree(cur.fetchall())


@app.route("/community/post/<int:post_id>")
@login_required
def community_post(post_id):
    with get_db().cursor() as cur:
        post = load_visible_post(cur, post_id)
        if not post:
            abort(404)
        cur.execute(
            "SELECT image_id, image_url FROM community_post_images WHERE post_id = %s ORDER BY position, image_id;",
            (post_id,),
        )
        images = cur.fetchall()
        comments = _post_comments(cur, post_id)
        cur.execute(
            "SELECT EXISTS (SELECT 1 FROM user_follows WHERE follower_id = %s AND followee_id = %s) AS f;",
            (g.user["user_id"], post["author_id"]),
        )
        i_follow_author = cur.fetchone()["f"]
    return render_template(
        "community/post.html",
        post=post, images=images, comments=comments, i_follow_author=i_follow_author,
        category_by_code=community.CATEGORY_BY_CODE, report_reasons=community.REPORT_REASONS,
        limits=community,
    )


def _own_post_or_404(cur, post_id):
    """The viewer's own, not deleted post (hidden posts can't be edited)."""
    cur.execute(
        """
        SELECT post_id, author_id, category, title, body, hidden_at, post_kind
        FROM community_posts
        WHERE post_id = %s AND author_id = %s AND deleted_at IS NULL;
        """,
        (post_id, g.user["user_id"]),
    )
    post = cur.fetchone()
    if not post:
        abort(404)
    return post


def _post_video(cur, post_id):
    cur.execute(
        """
        SELECT mf.media_id, mf.public_key AS key, mf.duration_ms, mf.mime_type AS mime, mf.width, mf.height,
               mf.poster_key IS NOT NULL AS poster
        FROM community_post_videos pv JOIN media_files mf ON mf.media_id = pv.media_id
        WHERE pv.post_id = %s AND mf.deleted_at IS NULL;
        """,
        (post_id,),
    )
    return cur.fetchone()


@app.route("/community/post/<int:post_id>/edit", methods=["GET", "POST"])
@login_required
@csrf_required
def community_edit_post(post_id):
    uid = g.user["user_id"]
    conn = get_db()
    with conn.cursor() as cur:
        post = _own_post_or_404(cur, post_id)
        if post["hidden_at"]:
            flash("A moderator has hidden this post, so it can't be edited.", "error")
            return redirect(url_for("community_feed"))
        cur.execute(
            """
            SELECT image_id, image_url, media_id FROM community_post_images
            WHERE post_id = %s ORDER BY position, image_id;
            """,
            (post_id,),
        )
        images = cur.fetchall()
        video = _post_video(cur, post_id)

    if request.method == "GET":
        return _render_post_form(post=post, values=post, images=images, video=video)

    values, errors = community.validate_post(request.form)
    remove_ids = {int(x) for x in request.form.getlist("remove_image") if x.isdigit()}
    keep = [img for img in images if img["image_id"] not in remove_ids]
    remove_video = request.form.get("remove_video") == "1" and video is not None
    video_file = request.files.get("video")
    new_images = []
    if post["post_kind"] == "SHORT":
        # A Short is its video: only the caption and category can change here
        remove_video, video_file, remove_ids, keep = False, None, set(), images
    if not errors and post["post_kind"] == "POST":
        try:
            new_images = community.read_post_images(request.files.getlist("images"), already=len(keep))
        except ImageUploadError as exc:
            errors["images"] = str(exc)
    if not errors and _chosen(video_file) and video is not None and not remove_video:
        errors["video"] = "A post can have one video. Remove the current one first."
    if errors:
        return _render_post_form(post=post, values=values, errors=errors, images=images, video=video, status=400)

    stored_video = None
    if _chosen(video_file):
        with conn.cursor() as cur:
            too_many = limit_message(cur, "video_upload", uid)
        if too_many:
            return _render_post_form(post=post, values=values, errors={"video": too_many}, images=images,
                                     video=video, status=429)
        try:
            stored_video = media_store.store_upload(video_file, "post_video")
        except media_store.MediaError as exc:
            return _render_post_form(post=post, values=values, errors={"video": str(exc)}, images=images,
                                     video=video, status=400)

    removed = [img for img in images if img["image_id"] in remove_ids]
    written = list(stored_video.written) if stored_video else []
    old_keys = []
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE community_posts
                    SET category = %s, title = %s, body = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE post_id = %s AND author_id = %s AND deleted_at IS NULL;
                    """,
                    (values["category"], values["title"], values["body"], post_id, uid),
                )
                if removed:
                    cur.execute(
                        "DELETE FROM community_post_images WHERE post_id = %s AND image_id = ANY(%s);",
                        (post_id, [img["image_id"] for img in removed]),
                    )
                    old_keys += retire_media(cur, [img["media_id"] for img in removed if img["media_id"]])
                written += _store_post_images(cur, uid, post_id, new_images, start_position=len(keep))
                if remove_video:
                    cur.execute("DELETE FROM community_post_videos WHERE post_id = %s;", (post_id,))
                    old_keys += retire_media(cur, [video["media_id"]])
                if stored_video:
                    media_id, _ = insert_media(cur, uid, stored_video)
                    cur.execute("INSERT INTO community_post_videos (post_id, media_id) VALUES (%s, %s);",
                                (post_id, media_id))
    except Exception:
        media_store.delete_keys(written)
        raise
    media_store.delete_keys(old_keys)
    for img in removed:
        if not img["media_id"]:
            community.delete_post_image_file(UPLOAD_FOLDER, img["image_url"])
    flash("Post updated.", "success")
    if post["post_kind"] == "SHORT":
        return redirect(url_for("shorts", start=post_id))
    return redirect(url_for("community_post", post_id=post_id))


@app.route("/community/post/<int:post_id>/delete", methods=["POST"])
@login_required
@csrf_required
def community_delete_post(post_id):
    """Soft-delete the author's own post and remove its image and video files.

    The row stays (deleted_at) so comments, reports and shared-message
    references keep working: everywhere they appear, a deleted post shows as
    unavailable. Uploaded files are deleted from disk, so nothing stays
    reachable by URL."""
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE community_posts SET deleted_at = CURRENT_TIMESTAMP
                WHERE post_id = %s AND author_id = %s AND deleted_at IS NULL
                RETURNING post_id, post_kind;
                """,
                (post_id, g.user["user_id"]),
            )
            done = cur.fetchone()
            if not done:
                abort(404)
            cur.execute(
                "DELETE FROM community_post_images WHERE post_id = %s RETURNING image_url, media_id;",
                (post_id,),
            )
            images = cur.fetchall()
            cur.execute("DELETE FROM community_post_videos WHERE post_id = %s RETURNING media_id;", (post_id,))
            media_ids = [r["media_id"] for r in cur.fetchall()] + [i["media_id"] for i in images if i["media_id"]]
            keys = retire_media(cur, media_ids)
            cur.execute("DELETE FROM community_saved_posts WHERE post_id = %s;", (post_id,))
    media_store.delete_keys(keys)
    for img in images:
        if not img["media_id"]:
            community.delete_post_image_file(UPLOAD_FOLDER, img["image_url"])
    flash("Clip deleted." if done["post_kind"] == "SHORT" else "Post deleted.", "success")
    if wants_json():
        return jsonify(deleted=True)
    nxt = request.form.get("next", "")
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt and f"/post/{post_id}" not in nxt:
        return redirect(nxt)
    return redirect(url_for("shorts") if done["post_kind"] == "SHORT" else url_for("community_feed"))


@app.route("/community/post/<int:post_id>/like", methods=["POST"])
@login_required
@csrf_required
def community_like_post(post_id):
    uid = g.user["user_id"]
    action = request.form.get("like_action", "like")
    conn = get_db()
    with conn.cursor() as cur:
        post = load_visible_post(cur, post_id)
    if not post:
        abort(404)
    created = False
    with conn:
        with conn.cursor() as cur:
            if action == "unlike":
                cur.execute("DELETE FROM community_post_likes WHERE post_id = %s AND user_id = %s;", (post_id, uid))
            else:
                cur.execute(
                    """
                    INSERT INTO community_post_likes (post_id, user_id) VALUES (%s, %s)
                    ON CONFLICT DO NOTHING RETURNING post_id;
                    """,
                    (post_id, uid),
                )
                created = cur.fetchone() is not None
            cur.execute("SELECT COUNT(*) AS n FROM community_post_likes WHERE post_id = %s;", (post_id,))
            count = cur.fetchone()["n"]
    if created:
        notifications.create_in_app(
            conn, user_id=post["author_id"], actor_id=uid, kind=notifications.IN_APP_POST_LIKE,
            dedupe_key=f"post_like:{post_id}:{uid}", post_id=post_id,
        )
    if wants_json():
        return jsonify(liked=action != "unlike", count=count)
    return community_redirect("community_post", post_id=post_id)


@app.route("/community/post/<int:post_id>/save", methods=["POST"])
@login_required
@csrf_required
def community_save_post(post_id):
    uid = g.user["user_id"]
    action = request.form.get("save_action", "save")
    conn = get_db()
    with conn.cursor() as cur:
        if action != "unsave" and not load_visible_post(cur, post_id):
            abort(404)
    with conn:
        with conn.cursor() as cur:
            if action == "unsave":
                cur.execute("DELETE FROM community_saved_posts WHERE post_id = %s AND user_id = %s;", (post_id, uid))
            else:
                cur.execute(
                    "INSERT INTO community_saved_posts (post_id, user_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;",
                    (post_id, uid),
                )
    if wants_json():
        return jsonify(saved=action != "unsave")
    if action != "unsave":
        flash("Saved. Find it under Saved posts.", "success")
    return community_redirect("community_post", post_id=post_id)


@app.route("/community/saved")
@login_required
def community_saved():
    with get_db().cursor() as cur:
        cur.execute(
            f"""
            SELECT {_POST_CARD_COLUMNS}
            FROM community_saved_posts s
            JOIN community_posts p ON p.post_id = s.post_id
            JOIN users a ON a.user_id = p.author_id
            WHERE s.user_id = %(uid)s AND {community.VISIBLE_POST_SQL}
            ORDER BY s.created_at DESC
            LIMIT 200;
            """,
            _scope(),
        )
        posts = cur.fetchall()
    return render_template("community/saved.html", posts=posts, category_by_code=community.CATEGORY_BY_CODE)


@app.route("/community/post/<int:post_id>/comments", methods=["POST"])
@login_required
@csrf_required
def community_add_comment(post_id):
    uid = g.user["user_id"]
    conn = get_db()
    body, error = community.validate_comment(request.form.get("body"))
    parent_raw = request.form.get("parent_id", "")
    with conn.cursor() as cur:
        post = load_visible_post(cur, post_id)
        if not post:
            abort(404)
        parent = None
        if parent_raw.isdigit():
            parent = load_visible_comment(cur, int(parent_raw))
            if not parent or parent["post_id"] != post_id:
                abort(404)
            # One level deep: a reply to a reply joins the top-level thread
            if parent["parent_comment_id"] is not None:
                cur.execute(
                    "SELECT comment_id, author_id, parent_comment_id, post_id FROM community_comments WHERE comment_id = %s;",
                    (parent["parent_comment_id"],),
                )
                top = cur.fetchone()
                reply_to_author = parent["author_id"]
                parent = dict(top, reply_to_author=reply_to_author)
            else:
                parent = dict(parent, reply_to_author=parent["author_id"])
    if error:
        if wants_json():  # Batch 6: Shorts comment panel posts with fetch
            return jsonify(error=error), 400
        flash(error, "error")
        return redirect(url_for("community_post", post_id=post_id) + "#comments")

    comment_id = None
    with conn:
        with conn.cursor() as cur:
            too_many = limit_message(cur, "comment", uid)
            if too_many:
                if wants_json():
                    return jsonify(error=too_many), 429
                flash(too_many, "error")
                return redirect(url_for("community_post", post_id=post_id) + "#comments")
            cur.execute(
                """
                SELECT comment_id FROM community_comments
                WHERE post_id = %s AND author_id = %s AND body = %s
                  AND parent_comment_id IS NOT DISTINCT FROM %s AND deleted_at IS NULL
                  AND created_at > LOCALTIMESTAMP - INTERVAL '2 minutes'
                LIMIT 1;
                """,
                (post_id, uid, body, parent["comment_id"] if parent else None),
            )
            if cur.fetchone():
                return redirect(url_for("community_post", post_id=post_id) + "#comments")
            cur.execute(
                """
                INSERT INTO community_comments (post_id, author_id, parent_comment_id, body)
                VALUES (%s, %s, %s, %s) RETURNING comment_id;
                """,
                (post_id, uid, parent["comment_id"] if parent else None, body),
            )
            comment_id = cur.fetchone()["comment_id"]

    # Notify: the person replied to (if any), and the post's author, once each
    replied_to = parent["reply_to_author"] if parent else None
    if replied_to is not None:
        notifications.create_in_app(
            conn, user_id=replied_to, actor_id=uid, kind=notifications.IN_APP_COMMENT_REPLY,
            dedupe_key=f"reply:{comment_id}", post_id=post_id, comment_id=comment_id,
        )
    if post["author_id"] != replied_to:
        notifications.create_in_app(
            conn, user_id=post["author_id"], actor_id=uid, kind=notifications.IN_APP_POST_COMMENT,
            dedupe_key=f"comment:{comment_id}", post_id=post_id, comment_id=comment_id,
        )
    if wants_json():
        return jsonify(comment_id=comment_id)
    return redirect(url_for("community_post", post_id=post_id) + f"#c{comment_id}")


def _own_comment_or_404(cur, comment_id):
    cur.execute(
        f"""
        SELECT cm.comment_id, cm.post_id
        FROM community_comments cm
        JOIN community_posts p ON p.post_id = cm.post_id
        JOIN users a ON a.user_id = p.author_id
        WHERE cm.comment_id = %(comment_id)s AND cm.author_id = %(uid)s
          AND cm.deleted_at IS NULL AND cm.hidden_at IS NULL AND {community.VISIBLE_POST_SQL};
        """,
        dict(_scope(), comment_id=comment_id),
    )
    row = cur.fetchone()
    if not row:
        abort(404)
    return row


@app.route("/community/comment/<int:comment_id>/edit", methods=["POST"])
@login_required
@csrf_required
def community_edit_comment(comment_id):
    conn = get_db()
    with conn.cursor() as cur:
        row = _own_comment_or_404(cur, comment_id)
    body, error = community.validate_comment(request.form.get("body"))
    if error:
        flash(error, "error")
        return redirect(url_for("community_post", post_id=row["post_id"]) + f"#c{comment_id}")
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE community_comments SET body = %s, updated_at = CURRENT_TIMESTAMP
                WHERE comment_id = %s AND author_id = %s AND deleted_at IS NULL;
                """,
                (body, comment_id, g.user["user_id"]),
            )
    flash("Comment updated.", "success")
    return redirect(url_for("community_post", post_id=row["post_id"]) + f"#c{comment_id}")


@app.route("/community/comment/<int:comment_id>/delete", methods=["POST"])
@login_required
@csrf_required
def community_delete_comment(comment_id):
    conn = get_db()
    with conn.cursor() as cur:
        row = _own_comment_or_404(cur, comment_id)
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE community_comments SET deleted_at = CURRENT_TIMESTAMP
                WHERE comment_id = %s AND author_id = %s AND deleted_at IS NULL;
                """,
                (comment_id, g.user["user_id"]),
            )
    flash("Comment deleted.", "success")
    return redirect(url_for("community_post", post_id=row["post_id"]) + "#comments")


@app.route("/community/comment/<int:comment_id>/like", methods=["POST"])
@login_required
@csrf_required
def community_like_comment(comment_id):
    uid = g.user["user_id"]
    action = request.form.get("like_action", "like")
    conn = get_db()
    with conn.cursor() as cur:
        comment = load_visible_comment(cur, comment_id)
    if not comment:
        abort(404)
    created = False
    with conn:
        with conn.cursor() as cur:
            if action == "unlike":
                cur.execute("DELETE FROM community_comment_likes WHERE comment_id = %s AND user_id = %s;", (comment_id, uid))
            else:
                cur.execute(
                    """
                    INSERT INTO community_comment_likes (comment_id, user_id) VALUES (%s, %s)
                    ON CONFLICT DO NOTHING RETURNING comment_id;
                    """,
                    (comment_id, uid),
                )
                created = cur.fetchone() is not None
            cur.execute("SELECT COUNT(*) AS n FROM community_comment_likes WHERE comment_id = %s;", (comment_id,))
            count = cur.fetchone()["n"]
    if created:
        notifications.create_in_app(
            conn, user_id=comment["author_id"], actor_id=uid, kind=notifications.IN_APP_COMMENT_LIKE,
            dedupe_key=f"comment_like:{comment_id}:{uid}", post_id=comment["post_id"], comment_id=comment_id,
        )
    if wants_json():
        return jsonify(liked=action != "unlike", count=count)
    return redirect(url_for("community_post", post_id=comment["post_id"]) + f"#c{comment_id}")


@app.route("/community/report", methods=["POST"])
@login_required
@csrf_required
def community_report():
    uid = g.user["user_id"]
    target_type = request.form.get("target_type")
    target_raw = request.form.get("target_id", "")
    reason = (request.form.get("reason") or "").strip().upper()
    details = community.clean_text(request.form.get("details"))[: community.REPORT_DETAILS_MAX] or None
    if target_type not in ("post", "comment") or not target_raw.isdigit():
        abort(400)
    target_id = int(target_raw)

    conn = get_db()
    with conn.cursor() as cur:
        if target_type == "post":
            target = load_visible_post(cur, target_id)
            post_id = target_id
        else:
            target = load_visible_comment(cur, target_id)
            post_id = target["post_id"] if target else None
    if not target:
        abort(404)
    back = url_for("community_post", post_id=post_id) + ("" if target_type == "post" else f"#c{target_id}")
    if reason not in community.REPORT_REASON_CODES:
        flash("Choose a reason for the report.", "error")
        return redirect(back)
    if target["author_id"] == uid:
        flash("You can't report your own content.", "error")
        return redirect(back)

    with conn:
        with conn.cursor() as cur:
            too_many = limit_message(cur, "report", uid)
            if too_many:
                flash(too_many, "error")
                return redirect(back)
            if target_type == "post":
                cur.execute(
                    """
                    INSERT INTO community_reports (reporter_id, post_id, reason, details)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (post_id, reporter_id) WHERE post_id IS NOT NULL DO NOTHING
                    RETURNING report_id;
                    """,
                    (uid, target_id, reason, details),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO community_reports (reporter_id, comment_id, reason, details)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (comment_id, reporter_id) WHERE comment_id IS NOT NULL DO NOTHING
                    RETURNING report_id;
                    """,
                    (uid, target_id, reason, details),
                )
            inserted = cur.fetchone()
    if inserted:
        flash("Report sent. Thanks for helping keep Community useful.", "success")
    else:
        flash("You've already reported this.", "error")
    return redirect(back)


# ============================================================
# CLIPS (called Shorts until 6.1): vertical videos up to 60 seconds. A Clip
# is a community post with post_kind = 'SHORT' (the stored value is unchanged)
# and one video, so likes, comments, saves, reports, moderation and
# visibility all work the same way as for posts. Old /shorts links redirect.
# ============================================================
CLIPS_SEEN_MAX = 400  # ids the browser already shows (sent back so pages never repeat)


def _shorts_query(tab: str, extra_where: str = "") -> str:
    where = [community.VISIBLE_POST_SQL, "p.post_kind = 'SHORT'",
             "EXISTS (SELECT 1 FROM community_post_videos pv JOIN media_files mf ON mf.media_id = pv.media_id "
             "WHERE pv.post_id = p.post_id AND mf.deleted_at IS NULL)",
             "NOT (p.post_id = ANY(%(seen)s::int[]))"]
    if tab == "following":
        where.append("EXISTS (SELECT 1 FROM user_follows f WHERE f.follower_id = %(uid)s AND f.followee_id = p.author_id)")
    if extra_where:
        where.append(extra_where)
    # For You: everyone's Clips from your university, your own included but
    # ranked after other students' (6.1: an empty feed hid your own uploads).
    order = (f"(p.author_id = %(uid)s), ({community.ranking_sql()}) DESC, p.created_at DESC, p.post_id DESC"
             if tab == "for_you" else "p.created_at DESC, p.post_id DESC")
    return f"""
        SELECT {_POST_CARD_COLUMNS},
               EXISTS (SELECT 1 FROM user_follows f WHERE f.follower_id = %(uid)s AND f.followee_id = p.author_id)
                   AS i_follow_author
        FROM community_posts p
        JOIN users a ON a.user_id = p.author_id
        WHERE {' AND '.join(where)}
        ORDER BY {order}
        LIMIT %(limit)s
    """


def _load_shorts(cur, tab: str, seen=()):
    """The next page of Clips, leaving out every id the browser already has.
    Excluding by id (not OFFSET) means a changing ranking can't repeat or skip one."""
    params = dict(_scope(), limit=community.SHORTS_PAGE_SIZE + 1, seen=list(seen)[:CLIPS_SEEN_MAX])
    cur.execute(_shorts_query(tab), params)
    rows = cur.fetchall()
    return rows[: community.SHORTS_PAGE_SIZE], len(rows) > community.SHORTS_PAGE_SIZE


def _parse_seen(raw: str):
    return [int(x) for x in (raw or "").split(",")[:CLIPS_SEEN_MAX] if x.isdigit() and len(x) < 10]


def _search_clips(cur, q: str, limit: int = 60):
    """Clips whose title or caption matches, with the same rules as the feed."""
    params = dict(_scope(), q=f"%{community.escape_like(q)}%", limit=limit, seen=[])
    cur.execute(_shorts_query("latest", "(p.title ILIKE %(q)s OR p.body ILIKE %(q)s)"), params)
    return cur.fetchall()


@app.route("/clips")
@login_required
def shorts():
    tab = request.args.get("tab", "for_you")
    if tab not in community.SHORTS_TABS:
        tab = "for_you"
    q = community.clean_text(request.args.get("q"), single_line=True)[: community.SEARCH_MAX]
    if q:
        with get_db().cursor() as cur:
            results = _search_clips(cur, q)
        return render_template("shorts/search.html", q=q, results=results)
    start_raw = request.args.get("start", "")
    start = int(start_raw) if start_raw.isdigit() and len(start_raw) < 10 else None
    with get_db().cursor() as cur:
        first = []
        if start:
            cur.execute(
                _shorts_query("latest", "p.post_id = %(start)s"),
                dict(_scope(), start=start, limit=1, seen=[]),
            )
            first = cur.fetchall()
        items, has_more = _load_shorts(cur, tab, seen=[start] if first else [])
    return render_template("shorts/feed.html", items=first + items, tab=tab, has_more=has_more,
                           start=start if first else None, report_reasons=community.REPORT_REASONS,
                           category_by_code=community.CATEGORY_BY_CODE)


@app.route("/clips/more")
@login_required
def shorts_more():
    tab = request.args.get("tab", "for_you")
    if tab not in community.SHORTS_TABS:
        tab = "for_you"
    seen = _parse_seen(request.args.get("seen", ""))
    exclude_raw = request.args.get("exclude", "")  # Batch 6 pages still send this
    if exclude_raw.isdigit() and len(exclude_raw) < 10:
        seen.append(int(exclude_raw))
    with get_db().cursor() as cur:
        items, has_more = _load_shorts(cur, tab, seen=seen)
    response = jsonify(
        html=render_template("shorts/_items.html", items=items, report_reasons=community.REPORT_REASONS,
                             category_by_code=community.CATEGORY_BY_CODE),
        has_more=has_more,
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/clips/<int:post_id>")
@login_required
def short_link(post_id):
    return redirect(url_for("shorts", start=post_id))


@app.route("/shorts", methods=["GET", "POST"])
@app.route("/shorts/<path:rest>", methods=["GET", "POST"])
def legacy_shorts(rest=""):
    """Shorts were renamed Clips in 6.1: old links and open forms keep working
    (308 keeps the method and body of a POST)."""
    target = "/clips" + ("/" + rest if rest else "")
    if request.query_string:
        target += "?" + request.query_string.decode("latin-1")
    return redirect(target, code=308)


@app.route("/clips/new", methods=["GET", "POST"])
@login_required
def shorts_new():
    form = {"title": "", "category": "GENERAL"}
    if request.method == "GET":
        return render_template("shorts/upload.html", form=form, errors={}, categories=community.CATEGORIES,
                               av_available=media_store.av_available())
    uid = g.user["user_id"]
    form = {"title": community.clean_text(request.form.get("title"), single_line=True),
            "category": (request.form.get("category") or "GENERAL").strip().upper()}
    errors = {}
    if form["category"] not in community.CATEGORY_BY_CODE:
        errors["category"] = "Choose a category."
    if len(form["title"]) < community.TITLE_MIN:
        errors["title"] = f"Write a caption of at least {community.TITLE_MIN} characters."
    elif len(form["title"]) > community.TITLE_MAX:
        errors["title"] = f"Captions can be up to {community.TITLE_MAX} characters."
    video_file = request.files.get("video")
    if not _chosen(video_file):
        errors["video"] = "Choose a video."
    conn = get_db()
    if not errors:
        with conn.cursor() as cur:
            too_many = limit_message(cur, "post", uid) or limit_message(cur, "video_upload", uid)
        if too_many:
            errors["form"] = too_many
    stored = None
    if not errors:
        try:
            stored = media_store.store_upload(video_file, "short_video")
        except media_store.MediaError as exc:
            errors["video"] = str(exc)
    if errors:
        return render_template("shorts/upload.html", form=form, errors=errors, categories=community.CATEGORIES,
                               av_available=media_store.av_available()), 400
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO community_posts (author_id, category, title, body, post_kind)
                    VALUES (%s, %s, %s, '', 'SHORT') RETURNING post_id;
                    """,
                    (uid, form["category"], form["title"]),
                )
                post_id = cur.fetchone()["post_id"]
                media_id, _ = insert_media(cur, uid, stored)
                cur.execute("INSERT INTO community_post_videos (post_id, media_id) VALUES (%s, %s);",
                            (post_id, media_id))
    except Exception:
        media_store.delete_keys(stored.written)
        raise
    flash("Your Clip is live.", "success")
    return redirect(url_for("shorts", start=post_id, tab="latest"))


@app.route("/community/post/<int:post_id>/comments-panel")
@login_required
def community_comments_panel(post_id):
    """Comments for the Shorts side sheet (same data and rules as the post page)."""
    with get_db().cursor() as cur:
        post = load_visible_post(cur, post_id)
        if not post:
            abort(404)
        comments = _post_comments(cur, post_id)
    response = app.make_response(render_template(
        "community/_comments.html", post=post, comments=comments, report_reasons=community.REPORT_REASONS,
        limits=community, next_url=url_for("shorts", start=post_id), compact=True))
    response.headers["Cache-Control"] = "no-store"
    return response


# ============================================================
# PRIVATE MEDIA (Batch 6)
# ============================================================
def _media_allowed(cur, media, uid: int) -> bool:
    """May this viewer fetch this file? Owner, or someone who can see the
    post it belongs to, or a participant of the conversation it was sent in."""
    if media["owner_id"] == uid:
        return True
    cur.execute(
        f"""
        SELECT 1
        FROM community_posts p
        JOIN users a ON a.user_id = p.author_id
        WHERE {community.VISIBLE_POST_SQL}
          AND (p.post_id IN (SELECT post_id FROM community_post_videos WHERE media_id = %(mid)s)
               OR p.post_id IN (SELECT post_id FROM community_post_images WHERE media_id = %(mid)s))
        LIMIT 1;
        """,
        dict(_scope(), mid=media["media_id"]),
    )
    if cur.fetchone():
        return True
    cur.execute(
        """
        SELECT 1
        FROM message_attachments ma
        JOIN messages m ON m.message_id = ma.message_id
        JOIN conversations c ON c.conversation_id = m.conversation_id
        LEFT JOIN listings l ON l.listing_id = c.listing_id
        WHERE ma.media_id = %(mid)s AND m.deleted_at IS NULL
          AND (c.buyer_id = %(uid)s OR l.seller_id = %(uid)s OR c.recipient_id = %(uid)s)
        LIMIT 1;
        """,
        {"mid": media["media_id"], "uid": uid},
    )
    return cur.fetchone() is not None


@app.route("/media/<key>")
@app.route("/media/<key>/poster", endpoint="media_poster")
@login_required
def media_file(key):
    if not re.fullmatch(r"[0-9a-f]{32}", key or ""):
        abort(404)
    poster = request.path.endswith("/poster")
    with get_db().cursor() as cur:
        cur.execute(
            """
            SELECT media_id, owner_id, kind, storage_key, poster_key, mime_type, original_name
            FROM media_files WHERE public_key = %s AND deleted_at IS NULL;
            """,
            (key,),
        )
        media = cur.fetchone()
        if not media or not _media_allowed(cur, media, g.user["user_id"]):
            abort(404)
    path = media_store.open_path(media["poster_key"] if poster else media["storage_key"])
    if not path:
        abort(404)
    is_document = media["kind"] == "DOCUMENT" and not poster
    response = send_file(
        path,
        mimetype="image/jpeg" if poster else media["mime_type"],
        conditional=True,  # Range requests, so videos and audio can seek
        as_attachment=is_document,
        download_name=(media["original_name"] or "file") if is_document else None,
        max_age=0,
    )
    response.headers["Cache-Control"] = "private, max-age=3600"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Content-Security-Policy"] = "sandbox; default-src 'none'"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return response


# Batch 7: the old role-based report queue was replaced by the Global Admin
# area in admin.py (separate admin accounts, /admin/...).


# ============================================================
# IN-APP NOTIFICATIONS (Batch 5)
# ============================================================
NOTIFICATIONS_PAGE_SIZE = 30

# One row per notification with everything needed to word it and to decide
# whether its target is still available to this viewer. Only the viewer's
# own rows are ever selected (n.user_id = %(uid)s).
_NOTIFICATION_SQL = f"""
    SELECT n.notification_id, n.kind, n.is_read, n.created_at,
           n.post_id, n.comment_id, n.conversation_id, n.offer_id,
           actor.user_name AS actor_username, actor.full_name AS actor_name, actor.avatar_url AS actor_avatar_url,
           p.title AS post_title,
           l.title AS listing_title,
           o.offered_price,
           ord.order_id,
           CASE
               WHEN n.kind = 'FOLLOW' THEN TRUE
               WHEN n.post_id IS NOT NULL THEN
                   EXISTS (SELECT 1 FROM community_posts p2 JOIN users a ON a.user_id = p2.author_id
                           WHERE p2.post_id = n.post_id AND {community.VISIBLE_POST_SQL.replace('p.', 'p2.')})
                   AND (n.comment_id IS NULL OR EXISTS (
                           SELECT 1 FROM community_comments cm JOIN users ca ON ca.user_id = cm.author_id
                           WHERE cm.comment_id = n.comment_id AND {community.VISIBLE_COMMENT_SQL}))
               WHEN n.conversation_id IS NOT NULL THEN
                   EXISTS (SELECT 1 FROM conversations c LEFT JOIN listings cl ON cl.listing_id = c.listing_id
                           WHERE c.conversation_id = n.conversation_id
                             AND (c.buyer_id = %(uid)s OR cl.seller_id = %(uid)s OR c.recipient_id = %(uid)s))
               WHEN n.offer_id IS NOT NULL THEN o.offer_id IS NOT NULL
               ELSE FALSE
           END AS available
    FROM notifications n
    JOIN users actor ON actor.user_id = n.actor_id
    LEFT JOIN community_posts p ON p.post_id = n.post_id
    LEFT JOIN offers o ON o.offer_id = n.offer_id
    LEFT JOIN listings l ON l.listing_id = o.listing_id
    LEFT JOIN orders ord ON ord.offer_id = o.offer_id
    WHERE n.user_id = %(uid)s
      AND actor.is_active = TRUE
      AND {social.not_blocked_sql('%(uid)s', 'actor.user_id')}
      AND (n.kind <> 'POST_LIKE' OR EXISTS (SELECT 1 FROM community_post_likes x
                                            WHERE x.post_id = n.post_id AND x.user_id = n.actor_id))
      AND (n.kind <> 'COMMENT_LIKE' OR EXISTS (SELECT 1 FROM community_comment_likes x
                                               WHERE x.comment_id = n.comment_id AND x.user_id = n.actor_id))
"""


def notification_target(n) -> str:
    """Where a notification leads. Every target is re-checked when opened."""
    kind = n["kind"]
    if kind == "FOLLOW":
        return url_for("user_profile", username=n["actor_username"])
    if kind == "REVIEW_RECEIVED":
        return url_for("user_profile", username=g.user["user_name"], tab="reviews")
    if kind in ("ORDER_CONFIRMED", "ORDER_COMPLETED", "ORDER_CANCELLED") or (
            kind == "OFFER_ACCEPTED" and n.get("order_id")):
        if n.get("order_id"):
            return url_for("transaction_detail", order_id=n["order_id"])
        return url_for("transactions")
    if kind in ("OFFER_RECEIVED", "OFFER_ACCEPTED", "OFFER_REJECTED", "OFFER_WITHDRAWN"):
        return url_for("dashboard", tab="marketplace")
    if kind in ("NEW_MESSAGE", "MESSAGE_REACTION"):
        return url_for("chat", conversation_id=n["conversation_id"])
    if n["comment_id"]:
        return url_for("community_post", post_id=n["post_id"]) + f"#c{n['comment_id']}"
    return url_for("community_post", post_id=n["post_id"])


@app.route("/notifications")
@login_required
def notifications_center():
    page_raw = request.args.get("page", "1")
    page = int(page_raw) if page_raw.isdigit() and 0 < int(page_raw) < 10000 else 1
    with get_db().cursor() as cur:
        cur.execute(
            _NOTIFICATION_SQL + " ORDER BY n.created_at DESC, n.notification_id DESC LIMIT %(limit)s OFFSET %(offset)s;",
            {"uid": g.user["user_id"], "domains": community.viewer_domains(g.user),
             "limit": NOTIFICATIONS_PAGE_SIZE + 1, "offset": (page - 1) * NOTIFICATIONS_PAGE_SIZE},
        )
        rows = cur.fetchall()
    has_more = len(rows) > NOTIFICATIONS_PAGE_SIZE
    return render_template("notifications.html", items=rows[:NOTIFICATIONS_PAGE_SIZE], page=page, has_more=has_more,
                           format_price=format_price)


@app.route("/notifications/<int:notification_id>/open", methods=["POST"])
@login_required
@csrf_required
def notification_open(notification_id):
    """Mark THIS notification read (only if it is the viewer's) and follow it."""
    uid = g.user["user_id"]
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE notifications SET is_read = TRUE, read_at = COALESCE(read_at, CURRENT_TIMESTAMP)
                WHERE notification_id = %s AND user_id = %s;
                """,
                (notification_id, uid),
            )
    with conn.cursor() as cur:
        cur.execute(
            _NOTIFICATION_SQL + " AND n.notification_id = %(nid)s;",
            {"uid": uid, "domains": community.viewer_domains(g.user), "nid": notification_id},
        )
        n = cur.fetchone()
    if not n:
        abort(404)
    if not n["available"]:
        flash("That item is no longer available.", "error")
        return redirect(url_for("notifications_center"))
    return redirect(notification_target(n))


@app.route("/notifications/read-all", methods=["POST"])
@login_required
@csrf_required
def notifications_read_all():
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE notifications SET is_read = TRUE, read_at = CURRENT_TIMESTAMP
                WHERE user_id = %s AND is_read = FALSE;
                """,
                (g.user["user_id"],),
            )
    flash("All notifications marked as read.", "success")
    return redirect(url_for("notifications_center"))


# Batch 7: Global Admin area (/admin/...), separate accounts and sessions
admin_area.init_app(app, captcha_check=lambda action: captcha_check(action),
                    client_ip_hash=lambda: client_ip_hash(), auth_page_context=lambda: auth_page_context())


if __name__ == "__main__":
    # Never run the Werkzeug debugger outside development
    app.run(debug=(APP_ENV == "development"))