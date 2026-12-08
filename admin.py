"""Silk Route Global Admin (Batch 7).

One kind of administrator for now: the Global Admin, who controls the whole
platform. Admin accounts live in their own table (platform_admins), apart from
student accounts: no university email, no student registration, no email
verification. The first admin is created on the server with

    flask --app app create-global-admin

There is no web page that creates an admin.

Security rules
  * Every /admin route checks the admin session on the server. Anyone else
    gets "page not found", so the area isn't advertised.
  * Admin and student sessions never mix: signing in as admin ends any
    student session in that browser, and the other way round.
  * An admin session ends after 30 minutes without activity, and at once when
    the admin's password changes (session_version).
  * Every action needs CSRF (global CSRFProtect) and a reason, and is written
    to admin_audit_log, which the database refuses to change or delete.
  * The database keeps at least one active Global Admin (trigger).
"""

import json
import re
import time
from functools import wraps

import click
import psycopg2
from flask import (Blueprint, abort, flash, g, redirect, render_template, request, session, url_for)
from flask.cli import with_appcontext
from werkzeug.security import check_password_hash, generate_password_hash

import rate_limits
from db import get_db
from universities import university_for_email

bp = Blueprint("admin", __name__, url_prefix="/admin")

ADMIN_IDLE_SECONDS = 30 * 60
ADMIN_PASSWORD_MIN = 12
LOGIN_WINDOW_MINUTES = 15
LOGIN_CAPTCHA_AFTER = 3      # failed admin logins (per email) before the CAPTCHA appears
LOGIN_BLOCK_AFTER = 10       # failed admin logins (per email) before a 15-minute stop
LOGIN_BLOCK_IP_AFTER = 30    # failed admin logins from one network before a 15-minute stop
REASON_MIN, REASON_MAX = 5, 500
PAGE_SIZE = 50
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_hooks = {}


def init_app(app, captcha_check, client_ip_hash, auth_page_context):
    """Register the admin area. The hooks come from app.py so Turnstile and
    the keyed IP hash work exactly as on the student pages."""
    _hooks.update(captcha_check=captcha_check, client_ip_hash=client_ip_hash,
                  auth_page_context=auth_page_context)
    app.register_blueprint(bp)
    app.cli.add_command(create_global_admin)


# ============================================================
# Session
# ============================================================
def _clear_admin_session():
    for key in ("admin_id", "admin_sv", "admin_seen"):
        session.pop(key, None)


@bp.before_request
def load_admin():
    g.admin = None
    if request.endpoint == "admin.login":
        return None
    admin_id = session.get("admin_id")
    had_session = bool(admin_id)
    if admin_id:
        with get_db().cursor() as cur:
            cur.execute("SELECT admin_id, email, display_name, is_active, session_version, last_login_at "
                        "FROM platform_admins WHERE admin_id = %s;", (admin_id,))
            row = cur.fetchone()
        fresh = time.time() - float(session.get("admin_seen", 0)) < ADMIN_IDLE_SECONDS
        if row and row["is_active"] and row["session_version"] == session.get("admin_sv") and fresh:
            g.admin = row
            session["admin_seen"] = int(time.time())
            return None
        _clear_admin_session()
    if had_session:
        flash("Your admin session ended. Please sign in again.", "error")
        return redirect(url_for("admin.login"))
    abort(404)  # not an admin: the area doesn't exist for you


@bp.after_request
def no_store(response):
    """Admin pages hold private data: never keep them in a browser or proxy cache."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


def _admin_ip_hash():
    return _hooks["client_ip_hash"]()


# ============================================================
# Audit log
# ============================================================
def audit(cur, action, target_type=None, target_id=None, label=None, reason=None, details=None, admin_id=None):
    cur.execute(
        """
        INSERT INTO admin_audit_log (admin_id, action, target_type, target_id, target_label, reason, details)
        VALUES (%s, %s, %s, %s, %s, %s, %s);
        """,
        (admin_id if admin_id is not None else (g.admin["admin_id"] if g.get("admin") else None),
         action, target_type, target_id, (label or "")[:200] or None, (reason or "")[:500] or None,
         json.dumps(details) if details else None),
    )


def _reason():
    """The reason typed in the form, or None with a flash when it's missing."""
    reason = " ".join((request.form.get("reason") or "").split())
    if len(reason) < REASON_MIN:
        flash(f"Please give a reason (at least {REASON_MIN} characters).", "error")
        return None
    return reason[:REASON_MAX]


def _back(default):
    nxt = request.form.get("next") or ""
    if nxt.startswith("/admin") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return default


# ============================================================
# Login / logout / account
# ============================================================
@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin_id"):
        # Already signed in (load_admin isn't run for this page)
        with get_db().cursor() as cur:
            cur.execute("SELECT is_active, session_version FROM platform_admins WHERE admin_id = %s;",
                        (session["admin_id"],))
            row = cur.fetchone()
        if row and row["is_active"] and row["session_version"] == session.get("admin_sv"):
            return redirect(url_for("admin.overview"))
        _clear_admin_session()

    ctx = _hooks["auth_page_context"]()

    def render(email="", status=200, captcha_required=False, captcha_error=""):
        return render_template("admin/login.html", email=email, captcha_required=captcha_required,
                               captcha_error=captcha_error, **ctx), status

    ip_hash = _admin_ip_hash()

    def counts(subject_hash):
        with get_db().cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*) FILTER (WHERE subject_hash = %(s)s) AS email_fails,
                       COUNT(*) FILTER (WHERE ip_hash = %(ip)s) AS ip_fails
                FROM auth_attempts
                WHERE kind = 'ADMIN_LOGIN_FAIL' AND (subject_hash = %(s)s OR ip_hash = %(ip)s)
                  AND created_at > LOCALTIMESTAMP - make_interval(mins => %(m)s);
                """,
                {"s": subject_hash or "", "ip": ip_hash, "m": LOGIN_WINDOW_MINUTES},
            )
            return cur.fetchone()

    if request.method == "GET":
        return render(captcha_required=ctx["captcha_state"] != "dev_disabled"
                      and counts(None)["ip_fails"] >= LOGIN_CAPTCHA_AFTER)

    email = (request.form.get("email") or "").strip().lower()[:255]
    password = (request.form.get("password") or "")[:1024]
    subject_hash = rate_limits.auth_key(_secret(), "admin-login:" + email)
    c = counts(subject_hash)
    if c["email_fails"] >= LOGIN_BLOCK_AFTER or c["ip_fails"] >= LOGIN_BLOCK_IP_AFTER:
        return render(email, 429, captcha_required=True,
                      captcha_error="Too many failed sign-ins. Please wait 15 minutes and try again.")
    captcha_required = ctx["captcha_state"] != "dev_disabled" and (
        c["email_fails"] >= LOGIN_CAPTCHA_AFTER or c["ip_fails"] >= LOGIN_CAPTCHA_AFTER)
    if captcha_required:
        cap = _hooks["captcha_check"]("admin_login")
        if not cap.ok:
            msg = "Please complete the check below, then sign in again." if cap.reason == "missing" else cap.message
            return render(email, 400, captcha_required=True, captcha_error=msg)

    with get_db().cursor() as cur:
        cur.execute("SELECT admin_id, password_hash, is_active, session_version FROM platform_admins WHERE email = %s;",
                    (email,))
        row = cur.fetchone()
    ok = check_password_hash(row["password_hash"] if row else _DUMMY_HASH, password)
    conn = get_db()
    if not row or not ok or not row["is_active"]:
        with conn:
            with conn.cursor() as cur:
                rate_limits.record_auth_attempt(cur, "ADMIN_LOGIN_FAIL", ip_hash, subject_hash)
        c = counts(subject_hash)
        flash("Wrong admin email or password.", "error")
        return render(email, 401, captcha_required=ctx["captcha_state"] != "dev_disabled" and (
            c["email_fails"] >= LOGIN_CAPTCHA_AFTER or c["ip_fails"] >= LOGIN_CAPTCHA_AFTER))

    with conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM auth_attempts WHERE kind = 'ADMIN_LOGIN_FAIL' AND subject_hash = %s;", (subject_hash,))
            cur.execute("UPDATE platform_admins SET last_login_at = LOCALTIMESTAMP WHERE admin_id = %s;", (row["admin_id"],))
            audit(cur, "ADMIN_LOGIN", "admin", row["admin_id"], email, admin_id=row["admin_id"])
    session.clear()  # never mix a student session with the admin session
    session["admin_id"] = row["admin_id"]
    session["admin_sv"] = row["session_version"]
    session["admin_seen"] = int(time.time())
    return redirect(url_for("admin.overview"))


@bp.route("/logout", methods=["POST"])
def logout():
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            audit(cur, "ADMIN_LOGOUT", "admin", g.admin["admin_id"], g.admin["email"])
    session.clear()
    flash("You're signed out of the admin area.", "success")
    return redirect(url_for("admin.login"))


@bp.route("/account", methods=["GET", "POST"])
def account():
    if request.method == "POST":
        current = request.form.get("current_password") or ""
        new = request.form.get("new_password") or ""
        confirm = request.form.get("confirm_password") or ""
        with get_db().cursor() as cur:
            cur.execute("SELECT password_hash FROM platform_admins WHERE admin_id = %s;", (g.admin["admin_id"],))
            stored = cur.fetchone()["password_hash"]
        problem = None
        if not check_password_hash(stored, current):
            problem = "Your current password is wrong."
        else:
            problem = password_problem(new, confirm)
        if problem:
            flash(problem, "error")
            return render_template("admin/account.html", admin=g.admin, section="account"), 400
        conn = get_db()
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE platform_admins SET password_hash = %s, password_changed_at = LOCALTIMESTAMP, "
                    "session_version = session_version + 1 WHERE admin_id = %s RETURNING session_version;",
                    (generate_password_hash(new), g.admin["admin_id"]),
                )
                session["admin_sv"] = cur.fetchone()["session_version"]  # this browser stays signed in
                audit(cur, "ADMIN_PASSWORD_CHANGED", "admin", g.admin["admin_id"], g.admin["email"],
                      reason="Password changed from the admin area")
        flash("Password changed. Any other browser signed in as admin was signed out.", "success")
        return redirect(url_for("admin.account"))
    return render_template("admin/account.html", admin=g.admin, section="account")


# ============================================================
# Overview
# ============================================================
@bp.route("/")
def overview():
    with get_db().cursor() as cur:
        cur.execute(
            """
            SELECT
              (SELECT COUNT(*) FROM users) AS users_total,
              (SELECT COUNT(*) FROM users WHERE is_verified) AS users_verified,
              (SELECT COUNT(*) FROM users WHERE is_active) AS users_active,
              (SELECT COUNT(*) FROM user_suspensions WHERE lifted_at IS NULL) AS users_suspended,
              (SELECT COUNT(*) FROM users WHERE NOT is_active AND deactivated_at IS NOT NULL) AS users_self_deactivated,
              (SELECT COUNT(*) FROM users WHERE is_demo) AS users_demo,
              (SELECT COUNT(*) FROM users WHERE created_at > LOCALTIMESTAMP - INTERVAL '7 days') AS users_new_7d,
              (SELECT COUNT(*) FROM listings) AS listings_total,
              (SELECT COUNT(*) FROM listings WHERE status = 'AVAILABLE') AS listings_available,
              (SELECT COUNT(*) FROM listings WHERE status IN ('SOLD', 'RENTED')) AS listings_sold,
              (SELECT COUNT(*) FROM listings WHERE status = 'REMOVED') AS listings_removed,
              (SELECT COUNT(*) FROM listings WHERE removed_by_admin_at IS NOT NULL AND status = 'REMOVED') AS listings_removed_admin,
              (SELECT COUNT(*) FROM community_posts WHERE deleted_at IS NULL AND post_kind <> 'SHORT') AS posts_total,
              (SELECT COUNT(*) FROM community_posts WHERE deleted_at IS NULL AND post_kind = 'SHORT') AS clips_total,
              (SELECT COUNT(*) FROM community_posts WHERE deleted_at IS NULL AND hidden_at IS NOT NULL) AS posts_hidden,
              (SELECT COUNT(*) FROM orders) AS transactions_total,
              (SELECT COUNT(*) FROM orders WHERE status = 'COMPLETED') AS transactions_completed,
              (SELECT COUNT(*) FROM community_posts WHERE created_at > LOCALTIMESTAMP - INTERVAL '7 days') AS posts_new_7d,
              (SELECT COUNT(*) FROM listings WHERE created_at > LOCALTIMESTAMP - INTERVAL '7 days') AS listings_new_7d,
              (SELECT COUNT(*) FROM user_reports WHERE status = 'OPEN') AS reports_users,
              (SELECT COUNT(*) FROM listing_reports WHERE status = 'OPEN') AS reports_listings,
              (SELECT COUNT(*) FROM community_reports WHERE status = 'OPEN' AND post_id IS NOT NULL) AS reports_posts,
              (SELECT COUNT(*) FROM community_reports WHERE status = 'OPEN' AND comment_id IS NOT NULL) AS reports_comments;
            """
        )
        stats = cur.fetchone()
        cur.execute(_ACTIVITY_SQL + " ORDER BY l.created_at DESC, l.log_id DESC LIMIT 8;")
        recent = cur.fetchall()
    stats["reports_open"] = (stats["reports_users"] + stats["reports_listings"]
                             + stats["reports_posts"] + stats["reports_comments"])
    return render_template("admin/overview.html", stats=stats, recent=recent, admin=g.admin, section="overview")


# ============================================================
# Users
# ============================================================
def _like(q):
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


@bp.route("/users")
def users():
    q = (request.args.get("q") or "").strip()[:100]
    state = request.args.get("state") or "all"
    where, params = ["TRUE"], {}
    if q:
        where.append("(u.full_name ILIKE %(q)s OR u.user_name ILIKE %(q)s OR u.email ILIKE %(q)s)")
        params["q"] = _like(q)
    state_sql = {
        "active": "u.is_active",
        "suspended": "EXISTS (SELECT 1 FROM user_suspensions s WHERE s.user_id = u.user_id AND s.lifted_at IS NULL)",
        "unverified": "NOT u.is_verified",
        "demo": "u.is_demo",
        "flagged": "(SELECT COUNT(*) FROM user_reports r WHERE r.reported_id = u.user_id AND r.status = 'ACTIONED') "
                   "+ (SELECT COUNT(*) FROM user_suspensions s WHERE s.user_id = u.user_id) > 0",
    }
    if state in state_sql:
        where.append(state_sql[state])
    else:
        state = "all"
    with get_db().cursor() as cur:
        cur.execute(
            f"""
            SELECT u.user_id, u.user_name, u.full_name, u.email, u.is_verified, u.is_active, u.is_demo,
                   u.deactivated_at, u.created_at,
                   EXISTS (SELECT 1 FROM user_suspensions s WHERE s.user_id = u.user_id AND s.lifted_at IS NULL) AS suspended,
                   (SELECT COUNT(*) FROM user_reports r WHERE r.reported_id = u.user_id) AS times_reported,
                   (SELECT COUNT(*) FROM user_suspensions s WHERE s.user_id = u.user_id) AS suspensions
            FROM users u
            WHERE {' AND '.join(where)}
            ORDER BY u.created_at DESC, u.user_id DESC
            LIMIT {PAGE_SIZE};
            """,
            params,
        )
        rows = cur.fetchall()
    for r in rows:
        uni = university_for_email(r["email"])
        r["university"] = uni.short_name if uni else ""
    return render_template("admin/users.html", rows=rows, q=q, state=state, admin=g.admin, section="users")


def _load_user(cur, user_id):
    cur.execute(
        """
        SELECT u.user_id, u.user_name, u.full_name, u.email, u.phone, u.bio, u.is_verified, u.is_active,
               u.is_demo, u.deactivated_at, u.created_at, u.avatar_url
        FROM users u WHERE u.user_id = %s;
        """,
        (user_id,),
    )
    return cur.fetchone()


@bp.route("/users/<int:user_id>")
def user_detail(user_id):
    with get_db().cursor() as cur:
        user = _load_user(cur, user_id)
        if not user:
            abort(404)
        uni = university_for_email(user["email"])
        user["university"] = uni.name if uni else "Unknown"
        cur.execute("SELECT * FROM user_suspensions WHERE user_id = %s ORDER BY suspended_at DESC;", (user_id,))
        suspensions = cur.fetchall()
        user["suspended"] = any(s["lifted_at"] is None for s in suspensions)
        cur.execute("""SELECT listing_id, title, price, status, created_at, removed_by_admin_at
                       FROM listings WHERE seller_id = %s ORDER BY created_at DESC LIMIT 50;""", (user_id,))
        listings = cur.fetchall()
        cur.execute("""SELECT post_id, title, post_kind, category, created_at, hidden_at, deleted_at
                       FROM community_posts WHERE author_id = %s ORDER BY created_at DESC LIMIT 50;""", (user_id,))
        posts = cur.fetchall()
        cur.execute(_REPORTS_SQL + " WHERE x.target_user_id = %(u)s ORDER BY x.created_at DESC LIMIT 50;", {"u": user_id})
        reports_about = cur.fetchall()
        cur.execute(_REPORTS_SQL + " WHERE x.reporter_id = %(u)s ORDER BY x.created_at DESC LIMIT 50;", {"u": user_id})
        reports_made = cur.fetchall()
        cur.execute("""SELECT COUNT(*) FILTER (WHERE o.status = 'COMPLETED') AS completed, COUNT(*) AS total
                       FROM orders o JOIN offers f ON f.offer_id = o.offer_id JOIN listings l ON l.listing_id = f.listing_id
                       WHERE f.buyer_id = %(u)s OR l.seller_id = %(u)s;""", {"u": user_id})
        tx = cur.fetchone()
    return render_template("admin/user.html", user=user, suspensions=suspensions, listings=listings, posts=posts,
                           reports_about=reports_about, reports_made=reports_made, tx=tx,
                           admin=g.admin, section="users")


def suspend_user(cur, user_id, reason):
    """Suspend: the account stops working and every browser is signed out.
    Nothing is deleted. Returns False when already suspended."""
    cur.execute("SELECT user_name FROM users WHERE user_id = %s FOR UPDATE;", (user_id,))
    row = cur.fetchone()
    if not row:
        return False
    cur.execute("SELECT 1 FROM user_suspensions WHERE user_id = %s AND lifted_at IS NULL;", (user_id,))
    if cur.fetchone():
        return False
    cur.execute("INSERT INTO user_suspensions (user_id, reason, suspended_by) VALUES (%s, %s, %s);",
                (user_id, reason, g.admin["admin_id"]))
    # deactivated_at is cleared so the student's own "reactivate" can't undo a suspension
    cur.execute("UPDATE users SET is_active = FALSE, deactivated_at = NULL, "
                "session_version = session_version + 1 WHERE user_id = %s;", (user_id,))
    audit(cur, "USER_SUSPENDED", "user", user_id, "@" + row["user_name"], reason)
    return True


@bp.route("/users/<int:user_id>/suspend", methods=["POST"])
def user_suspend(user_id):
    reason = _reason()
    back = _back(url_for("admin.user_detail", user_id=user_id))
    if not reason:
        return redirect(back)
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            done = suspend_user(cur, user_id, reason)
    flash("Account suspended and signed out everywhere." if done else "That account is already suspended.",
          "success" if done else "error")
    return redirect(back)


@bp.route("/users/<int:user_id>/reactivate", methods=["POST"])
def user_reactivate(user_id):
    reason = _reason()
    back = _back(url_for("admin.user_detail", user_id=user_id))
    if not reason:
        return redirect(back)
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """UPDATE user_suspensions SET lifted_at = LOCALTIMESTAMP, lifted_by = %s, lift_reason = %s
                   WHERE user_id = %s AND lifted_at IS NULL RETURNING suspension_id;""",
                (g.admin["admin_id"], reason, user_id),
            )
            done = cur.fetchone()
            if done:
                cur.execute("UPDATE users SET is_active = TRUE WHERE user_id = %s RETURNING user_name;", (user_id,))
                audit(cur, "USER_REACTIVATED", "user", user_id, "@" + cur.fetchone()["user_name"], reason)
    flash("Account reactivated. The student can sign in again." if done else "That account isn't suspended.",
          "success" if done else "error")
    return redirect(back)


@bp.route("/users/<int:user_id>/sign-out", methods=["POST"])
def user_sign_out(user_id):
    reason = _reason()
    back = _back(url_for("admin.user_detail", user_id=user_id))
    if not reason:
        return redirect(back)
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET session_version = session_version + 1 WHERE user_id = %s RETURNING user_name;",
                        (user_id,))
            row = cur.fetchone()
            if not row:
                abort(404)
            audit(cur, "USER_SIGNED_OUT", "user", user_id, "@" + row["user_name"], reason)
    flash("The student was signed out on every device.", "success")
    return redirect(back)


# ============================================================
# Listings
# ============================================================
LISTING_STATUSES = ("AVAILABLE", "RESERVED", "SOLD", "RENTED", "EXPIRED", "REMOVED")
REMOVABLE = ("AVAILABLE", "EXPIRED", "SOLD", "RENTED")


@bp.route("/listings")
def listings():
    q = (request.args.get("q") or "").strip()[:100]
    status = (request.args.get("status") or "").upper()
    where, params = ["TRUE"], {}
    if q:
        where.append("(l.title ILIKE %(q)s OR u.user_name ILIKE %(q)s OR u.full_name ILIKE %(q)s)")
        params["q"] = _like(q)
    if status == "ADMIN_REMOVED":
        where.append("l.status = 'REMOVED' AND l.removed_by_admin_at IS NOT NULL")
    elif status in LISTING_STATUSES:
        where.append("l.status = %(st)s")
        params["st"] = status
    else:
        status = ""
    with get_db().cursor() as cur:
        cur.execute(
            f"""
            SELECT l.listing_id, l.title, l.price, l.status, l.listing_type, l.created_at,
                   l.removed_by_admin_at, l.removed_prev_status,
                   u.user_id AS seller_id, u.user_name AS seller_username, u.full_name AS seller_name,
                   u.is_active AS seller_active,
                   (SELECT COUNT(*) FROM listing_reports r WHERE r.listing_id = l.listing_id AND r.status = 'OPEN') AS open_reports
            FROM listings l JOIN users u ON u.user_id = l.seller_id
            WHERE {' AND '.join(where)}
            ORDER BY l.created_at DESC, l.listing_id DESC
            LIMIT {PAGE_SIZE};
            """,
            params,
        )
        rows = cur.fetchall()
    return render_template("admin/listings.html", rows=rows, q=q, status=status, statuses=LISTING_STATUSES,
                           admin=g.admin, section="listings")


def remove_listing(cur, listing_id, reason):
    cur.execute("SELECT status, title FROM listings WHERE listing_id = %s FOR UPDATE;", (listing_id,))
    row = cur.fetchone()
    if not row:
        return "missing"
    if row["status"] not in REMOVABLE:
        return row["status"]
    cur.execute(
        """UPDATE listings SET removed_prev_status = status, status = 'REMOVED',
                  removed_by_admin_at = LOCALTIMESTAMP, removed_by_admin = %s
           WHERE listing_id = %s;""",
        (g.admin["admin_id"], listing_id),
    )
    audit(cur, "LISTING_REMOVED", "listing", listing_id, row["title"], reason, {"previous_status": row["status"]})
    return "ok"


@bp.route("/listings/<int:listing_id>/remove", methods=["POST"])
def listing_remove(listing_id):
    reason = _reason()
    back = _back(url_for("admin.listings"))
    if not reason:
        return redirect(back)
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            result = remove_listing(cur, listing_id, reason)
    if result == "ok":
        flash("Listing removed from Silk Route.", "success")
    elif result == "missing":
        abort(404)
    elif result == "RESERVED":
        flash("This listing has a transaction in progress. Suspend the seller instead, or wait until it ends.", "error")
    else:
        flash("This listing is already removed.", "error")
    return redirect(back)


@bp.route("/listings/<int:listing_id>/restore", methods=["POST"])
def listing_restore(listing_id):
    reason = _reason()
    back = _back(url_for("admin.listings"))
    if not reason:
        return redirect(back)
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(
                """UPDATE listings SET status = COALESCE(removed_prev_status, 'AVAILABLE'),
                          removed_by_admin_at = NULL, removed_by_admin = NULL, removed_prev_status = NULL
                   WHERE listing_id = %s AND status = 'REMOVED' AND removed_by_admin_at IS NOT NULL
                   RETURNING title, status;""",
                (listing_id,),
            )
            row = cur.fetchone()
            if row:
                audit(cur, "LISTING_RESTORED", "listing", listing_id, row["title"], reason, {"restored_status": row["status"]})
    flash("Listing restored." if row else "Only listings removed by an admin can be restored here.",
          "success" if row else "error")
    return redirect(back)


# ============================================================
# Community: posts, Clips, comments
# ============================================================
@bp.route("/community")
def community():
    kind = request.args.get("kind") if request.args.get("kind") in ("posts", "clips", "comments") else "posts"
    state = request.args.get("state") if request.args.get("state") in ("visible", "hidden") else "all"
    q = (request.args.get("q") or "").strip()[:100]
    params = {}
    with get_db().cursor() as cur:
        if kind == "comments":
            where = ["c.deleted_at IS NULL"]
            if state == "hidden":
                where.append("c.hidden_at IS NOT NULL")
            elif state == "visible":
                where.append("c.hidden_at IS NULL")
            if q:
                where.append("(c.body ILIKE %(q)s OR u.user_name ILIKE %(q)s)")
                params["q"] = _like(q)
            cur.execute(
                f"""
                SELECT c.comment_id, c.post_id, LEFT(c.body, 300) AS body, c.created_at, c.hidden_at,
                       u.user_id AS author_id, u.user_name AS author_username, p.title AS post_title,
                       (SELECT COUNT(*) FROM community_reports r WHERE r.comment_id = c.comment_id AND r.status = 'OPEN') AS open_reports
                FROM community_comments c JOIN users u ON u.user_id = c.author_id
                JOIN community_posts p ON p.post_id = c.post_id
                WHERE {' AND '.join(where)}
                ORDER BY c.created_at DESC LIMIT {PAGE_SIZE};
                """,
                params,
            )
        else:
            where = ["p.deleted_at IS NULL", "p.post_kind = 'SHORT'" if kind == "clips" else "p.post_kind <> 'SHORT'"]
            if state == "hidden":
                where.append("p.hidden_at IS NOT NULL")
            elif state == "visible":
                where.append("p.hidden_at IS NULL")
            if q:
                where.append("(p.title ILIKE %(q)s OR p.body ILIKE %(q)s OR u.user_name ILIKE %(q)s)")
                params["q"] = _like(q)
            cur.execute(
                f"""
                SELECT p.post_id, p.title, LEFT(COALESCE(p.body, ''), 200) AS body, p.category, p.post_kind,
                       p.created_at, p.hidden_at,
                       u.user_id AS author_id, u.user_name AS author_username,
                       (SELECT COUNT(*) FROM community_comments c WHERE c.post_id = p.post_id AND c.deleted_at IS NULL) AS comments,
                       (SELECT COUNT(*) FROM community_reports r WHERE r.post_id = p.post_id AND r.status = 'OPEN') AS open_reports
                FROM community_posts p JOIN users u ON u.user_id = p.author_id
                WHERE {' AND '.join(where)}
                ORDER BY p.created_at DESC LIMIT {PAGE_SIZE};
                """,
                params,
            )
        rows = cur.fetchall()
    return render_template("admin/community.html", rows=rows, kind=kind, state=state, q=q,
                           admin=g.admin, section="community")


def set_hidden(cur, what, item_id, hide, reason):
    table, key = ("community_posts", "post_id") if what == "post" else ("community_comments", "comment_id")
    label_col = "title" if what == "post" else "LEFT(body, 80)"
    cond = "hidden_at IS NULL" if hide else "hidden_at IS NOT NULL"
    cur.execute(
        f"UPDATE {table} SET hidden_at = {'LOCALTIMESTAMP' if hide else 'NULL'} "
        f"WHERE {key} = %s AND deleted_at IS NULL AND {cond} RETURNING {label_col} AS label;",
        (item_id,),
    )
    row = cur.fetchone()
    if row:
        audit(cur, f"{what.upper()}_{'HIDDEN' if hide else 'RESTORED'}", what, item_id, row["label"], reason)
    return bool(row)


@bp.route("/<any(post, comment):what>/<int:item_id>/<any(hide, restore):action>", methods=["POST"])
def content_visibility(what, item_id, action):
    reason = _reason()
    back = _back(url_for("admin.community"))
    if not reason:
        return redirect(back)
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            done = set_hidden(cur, what, item_id, action == "hide", reason)
    noun = "Post" if what == "post" else "Comment"
    if done:
        flash(f"{noun} {'hidden from students' if action == 'hide' else 'restored'}.", "success")
    else:
        flash(f"Nothing changed: the {noun.lower()} is already {'hidden' if action == 'hide' else 'visible'} or was deleted.", "error")
    return redirect(back)


# ============================================================
# Reports (users, listings, posts, comments) in one list
# ============================================================
_REPORTS_SQL = """
    SELECT x.* FROM (
        SELECT 'user' AS rtype, r.report_id, r.reason, r.details, r.status, r.created_at, r.reviewed_at,
               r.decision_note, r.reporter_id, rep.user_name AS reporter_username,
               r.reported_id AS target_user_id, tu.user_name AS target_username,
               r.reported_id AS target_id, '@' || tu.user_name AS target_label,
               tu.full_name AS preview, NOT tu.is_active AS target_gone
        FROM user_reports r JOIN users rep ON rep.user_id = r.reporter_id JOIN users tu ON tu.user_id = r.reported_id
        UNION ALL
        SELECT 'listing', r.report_id, r.reason, r.details::text, r.status, r.created_at, r.reviewed_at,
               r.decision_note, r.reporter_id, rep.user_name,
               l.seller_id, tu.user_name, l.listing_id, l.title, LEFT(l.description, 200), l.status = 'REMOVED'
        FROM listing_reports r JOIN users rep ON rep.user_id = r.reporter_id
        JOIN listings l ON l.listing_id = r.listing_id JOIN users tu ON tu.user_id = l.seller_id
        UNION ALL
        SELECT CASE WHEN r.comment_id IS NULL THEN 'post' ELSE 'comment' END, r.report_id, r.reason, r.details,
               r.status, r.created_at, r.reviewed_at, r.decision_note, r.reporter_id, rep.user_name,
               COALESCE(cm.author_id, p.author_id), tu.user_name,
               COALESCE(r.comment_id, r.post_id), p.title,
               LEFT(COALESCE(cm.body, p.body, ''), 200),
               COALESCE(cm.hidden_at, p.hidden_at, cm.deleted_at, p.deleted_at) IS NOT NULL
        FROM community_reports r JOIN users rep ON rep.user_id = r.reporter_id
        LEFT JOIN community_comments cm ON cm.comment_id = r.comment_id
        JOIN community_posts p ON p.post_id = COALESCE(r.post_id, cm.post_id)
        JOIN users tu ON tu.user_id = COALESCE(cm.author_id, p.author_id)
    ) x
"""
REPORT_TABLES = {"user": "user_reports", "listing": "listing_reports", "post": "community_reports",
                 "comment": "community_reports"}


@bp.route("/reports")
def reports():
    rtype = request.args.get("type") if request.args.get("type") in REPORT_TABLES else "all"
    status = (request.args.get("status") or "OPEN").upper()
    if status not in ("OPEN", "REVIEWED", "ACTIONED", "DISMISSED", "ALL"):
        status = "OPEN"
    where, params = ["TRUE"], {}
    if rtype != "all":
        where.append("x.rtype = %(t)s")
        params["t"] = rtype
    if status != "ALL":
        where.append("x.status = %(s)s")
        params["s"] = status
    with get_db().cursor() as cur:
        cur.execute(_REPORTS_SQL + f" WHERE {' AND '.join(where)} ORDER BY x.created_at DESC LIMIT 200;", params)
        rows = cur.fetchall()
        cur.execute(_REPORTS_SQL.replace("SELECT x.* FROM", "SELECT x.rtype, COUNT(*) AS n FROM", 1)
                    + " WHERE x.status = 'OPEN' GROUP BY x.rtype;")
        open_counts = {r["rtype"]: r["n"] for r in cur.fetchall()}
    return render_template("admin/reports.html", rows=rows, rtype=rtype, status=status, open_counts=open_counts,
                           admin=g.admin, section="reports")


@bp.route("/reports/<any(user, listing, post, comment):rtype>/<int:report_id>", methods=["POST"])
def report_decide(rtype, report_id):
    decision = request.form.get("decision")
    if decision not in ("dismiss", "reviewed", "act"):
        abort(400)
    back = _back(url_for("admin.reports"))
    note = _reason()
    if not note:
        return redirect(back)
    table = REPORT_TABLES[rtype]
    conn = get_db()
    with conn:
        with conn.cursor() as cur:
            cur.execute(_REPORTS_SQL + " WHERE x.rtype = %(t)s AND x.report_id = %(id)s;", {"t": rtype, "id": report_id})
            rep = cur.fetchone()
            if not rep:
                abort(404)
            action_msg = ""
            if decision == "act":
                if rtype == "user":
                    action_msg = "Account suspended." if suspend_user(cur, rep["target_id"], note) else "The account was already suspended."
                elif rtype == "listing":
                    res = remove_listing(cur, rep["target_id"], note)
                    action_msg = {"ok": "Listing removed."}.get(res, "The listing couldn't be removed (already removed or a transaction is in progress).")
                else:
                    action_msg = ("Hidden from students." if set_hidden(cur, rtype, rep["target_id"], True, note)
                                  else "It was already hidden or deleted.")
            new_status = {"dismiss": "DISMISSED", "reviewed": "REVIEWED", "act": "ACTIONED"}[decision]
            cur.execute(
                f"""UPDATE {table} SET status = %s, reviewed_at = LOCALTIMESTAMP, reviewed_by_admin = %s, decision_note = %s
                    WHERE report_id = %s;""",
                (new_status, g.admin["admin_id"], note, report_id),
            )
            audit(cur, "REPORT_" + new_status, rtype + "_report", report_id, rep["target_label"], note,
                  {"report_type": rtype, "target_id": rep["target_id"]})
    flash(("Report updated. " + action_msg).strip(), "success")
    return redirect(back)


# ============================================================
# Activity log (read only)
# ============================================================
_ACTIVITY_SQL = """
    SELECT l.log_id, l.action, l.target_type, l.target_id, l.target_label, l.reason, l.created_at,
           a.email AS admin_email, a.display_name AS admin_name
    FROM admin_audit_log l LEFT JOIN platform_admins a ON a.admin_id = l.admin_id
"""


@bp.route("/activity")
def activity():
    action = (request.args.get("action") or "").upper()
    params, where = {}, ""
    if re.fullmatch(r"[A-Z_]{3,40}", action or ""):
        where = " WHERE l.action = %(a)s"
        params["a"] = action
    else:
        action = ""
    with get_db().cursor() as cur:
        cur.execute(_ACTIVITY_SQL + where + " ORDER BY l.created_at DESC, l.log_id DESC LIMIT 300;", params)
        rows = cur.fetchall()
        cur.execute("SELECT DISTINCT action FROM admin_audit_log ORDER BY action;")
        actions = [r["action"] for r in cur.fetchall()]
    return render_template("admin/activity.html", rows=rows, action=action, actions=actions,
                           admin=g.admin, section="activity")


# ============================================================
# One-time setup: flask --app app create-global-admin
# ============================================================
_DUMMY_HASH = generate_password_hash("not-a-real-password-for-timing-only")


def _secret():
    from flask import current_app
    import os
    return ((os.getenv("OTP_PEPPER") or "").strip() or current_app.secret_key).encode("utf-8")


def password_problem(password, confirm):
    if len(password) < ADMIN_PASSWORD_MIN:
        return f"The admin password must be at least {ADMIN_PASSWORD_MIN} characters."
    if len(password) > 128:
        return "The admin password must be 128 characters or fewer."
    if not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        return "Use at least one letter and one number in the admin password."
    if password != confirm:
        return "The two passwords don't match."
    return None


@click.command("create-global-admin")
@click.option("--email", prompt="Admin email", help="Email the Global Admin signs in with (any domain).")
@click.option("--name", default="Global Admin", show_default=True, help="Name shown in the admin area.")
@click.option("--reset-password", is_flag=True, help="Set a new password for an existing admin instead.")
@with_appcontext
def create_global_admin(email, name, reset_password):
    """Create the first Silk Route Global Admin (or reset an admin's password)."""
    email = (email or "").strip().lower()
    if not EMAIL_RE.match(email) or len(email) > 255:
        raise click.ClickException("That isn't a valid email address.")
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("SELECT admin_id FROM platform_admins WHERE email = %s;", (email,))
        existing = cur.fetchone()
        cur.execute("SELECT COUNT(*) AS n FROM platform_admins WHERE is_active;")
        active = cur.fetchone()["n"]
    if reset_password and not existing:
        raise click.ClickException("No admin has that email. Nothing was changed.")
    if not reset_password and existing:
        raise click.ClickException("An admin with that email already exists. Use --reset-password to change its password.")
    if not reset_password and active:
        raise click.ClickException("A Global Admin already exists. This one-time setup can't create another. Nothing was changed.")
    password = click.prompt("Admin password (at least 12 characters, not shown)", hide_input=True)
    confirm = click.prompt("Type it again", hide_input=True)
    problem = password_problem(password, confirm)
    if problem:
        raise click.ClickException(problem + " Nothing was changed.")
    with conn:
        with conn.cursor() as cur:
            if reset_password:
                cur.execute(
                    "UPDATE platform_admins SET password_hash = %s, password_changed_at = LOCALTIMESTAMP, "
                    "session_version = session_version + 1, is_active = TRUE WHERE admin_id = %s;",
                    (generate_password_hash(password), existing["admin_id"]),
                )
                audit(cur, "ADMIN_PASSWORD_RESET", "admin", existing["admin_id"], email,
                      "Password reset with the server command", admin_id=existing["admin_id"])
            else:
                try:
                    cur.execute(
                        "INSERT INTO platform_admins (email, display_name, password_hash) VALUES (%s, %s, %s) "
                        "RETURNING admin_id;",
                        (email, (name or "Global Admin").strip()[:100] or "Global Admin", generate_password_hash(password)),
                    )
                except psycopg2.errors.UniqueViolation:
                    raise click.ClickException("An admin with that email already exists. Nothing was changed.")
                new_id = cur.fetchone()["admin_id"]
                audit(cur, "ADMIN_CREATED", "admin", new_id, email, "First Global Admin created with the server command",
                      admin_id=new_id)
    click.echo(("Password updated for " if reset_password else "Global Admin created: ") + email)
    click.echo("Sign in at /admin/login")
