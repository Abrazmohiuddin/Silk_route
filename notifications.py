"""Notifications for Silk Route: emails (Batch 4) and in-app (Batch 5).

In-app notifications (Batch 5) are rows in the `notifications` table,
created by create_in_app() after the action has been committed. They are
independent of email: the three email preferences only control emails.
See create_in_app() below.

Email notifications (Batch 4, unchanged):

How a notification is sent:
  1. After the user's action has been committed, queue_notification() checks
     the recipient (active, verified, preference switched on) and claims the
     event by inserting a row into notification_events. event_key is UNIQUE,
     so the same event is claimed once at most, even across restarts or
     double clicks. A duplicate claim sends nothing.
  2. The email is sent on a small background thread, so the page doesn't wait
     for the mail server.
  3. The thread records SENT or FAILED on that row.

Limitations (by design, documented in TESTING.md):
  * Delivery is best-effort. A FAILED email is not retried, because the event
    has already been claimed.
  * The queue lives in memory. If the app stops between claiming an event and
    sending it, that row stays PENDING and the email is never sent.
  * The thread pool is per process. That's fine for `python app.py`; with
    several worker processes each has its own pool, and deduplication still
    holds because it is enforced by the database.

Account security emails (verification and password-reset codes) do NOT go
through this module and can never be switched off.
"""
import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from mailer import MailError, send_email

log = logging.getLogger("silk_route.notifications")

KIND_OFFER_RECEIVED = "OFFER_RECEIVED"
KIND_OFFER_DECIDED = "OFFER_DECIDED"
KIND_NEW_MESSAGE = "NEW_MESSAGE"

# notification kind -> user_settings column that switches it on/off
PREFERENCE_COLUMN = {
    KIND_OFFER_RECEIVED: "email_offer_received",
    KIND_OFFER_DECIDED: "email_offer_decided",
    KIND_NEW_MESSAGE: "email_new_message",
}

_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="silk-notify")
_futures = set()
_futures_lock = threading.Lock()


def queue_notification(conn, connect, mail_config, *, user_id, kind, event_key, subject, body):
    """Claim the event and send it in the background.

    Returns "queued", "duplicate", "skipped" (inactive / unverified / switched
    off) or "unavailable" (email not configured). Never raises: a notification
    problem must not break the action that triggered it."""
    try:
        if not mail_config.available:
            return "unavailable"
        column = PREFERENCE_COLUMN[kind]
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    f"""
                    SELECT u.email, u.is_active, u.is_verified,
                           COALESCE(s.{column}, TRUE) AS wants_email
                    FROM users u
                    LEFT JOIN user_settings s ON s.user_id = u.user_id
                    WHERE u.user_id = %s;
                    """,
                    (user_id,),
                )
                row = cur.fetchone()
                if not row or not row["is_active"] or not row["is_verified"] or not row["wants_email"]:
                    return "skipped"
                cur.execute(
                    """
                    INSERT INTO notification_events (user_id, kind, event_key)
                    VALUES (%s, %s, %s)
                    ON CONFLICT (event_key) DO NOTHING
                    RETURNING event_id;
                    """,
                    (user_id, kind, event_key[:120]),
                )
                claimed = cur.fetchone()
        if not claimed:
            return "duplicate"

        future = _executor.submit(_deliver, connect, mail_config, claimed["event_id"], row["email"], subject, body)
        with _futures_lock:
            _futures.add(future)
        future.add_done_callback(_forget)
        return "queued"
    except Exception:  # noqa: BLE001 - never let a notification break the user's action
        log.exception("Could not queue notification %s for user_id=%s", kind, user_id)
        return "skipped"


def _forget(future):
    with _futures_lock:
        _futures.discard(future)


def _deliver(connect, mail_config, event_id, email, subject, body):
    error = None
    try:
        send_email(mail_config, email, subject, body)
    except MailError as exc:
        error = str(exc)[:255]
    except Exception as exc:  # noqa: BLE001
        error = f"Unexpected error: {type(exc).__name__}"[:255]
    if error:
        log.warning("Notification email event_id=%s failed: %s", event_id, error)

    try:
        conn = connect()
        try:
            with conn:
                with conn.cursor() as cur:
                    if error is None:
                        cur.execute(
                            "UPDATE notification_events SET status = 'SENT', sent_at = CURRENT_TIMESTAMP "
                            "WHERE event_id = %s;",
                            (event_id,),
                        )
                    else:
                        cur.execute(
                            "UPDATE notification_events SET status = 'FAILED', error = %s WHERE event_id = %s;",
                            (error, event_id),
                        )
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        log.exception("Could not record result for notification event_id=%s", event_id)


def wait_until_idle(timeout: float = 10.0) -> bool:
    """Wait for queued emails to finish (used by tests). Returns True if idle."""
    with _futures_lock:
        pending = list(_futures)
    for future in pending:
        try:
            future.result(timeout=timeout)
        except Exception:  # noqa: BLE001
            return False
    return True


# ============================================================
# In-app notifications (Batch 5)
# ============================================================
IN_APP_OFFER_RECEIVED = "OFFER_RECEIVED"
IN_APP_OFFER_ACCEPTED = "OFFER_ACCEPTED"
IN_APP_OFFER_REJECTED = "OFFER_REJECTED"
IN_APP_NEW_MESSAGE = "NEW_MESSAGE"
IN_APP_POST_COMMENT = "POST_COMMENT"
IN_APP_COMMENT_REPLY = "COMMENT_REPLY"
IN_APP_POST_LIKE = "POST_LIKE"
IN_APP_COMMENT_LIKE = "COMMENT_LIKE"

# Batch 6
IN_APP_FOLLOW = "FOLLOW"
IN_APP_OFFER_WITHDRAWN = "OFFER_WITHDRAWN"
IN_APP_ORDER_CONFIRMED = "ORDER_CONFIRMED"
IN_APP_ORDER_COMPLETED = "ORDER_COMPLETED"
IN_APP_ORDER_CANCELLED = "ORDER_CANCELLED"
IN_APP_MESSAGE_REACTION = "MESSAGE_REACTION"

# 6.1
IN_APP_REVIEW_RECEIVED = "REVIEW_RECEIVED"

IN_APP_KINDS = {
    IN_APP_OFFER_RECEIVED, IN_APP_OFFER_ACCEPTED, IN_APP_OFFER_REJECTED, IN_APP_NEW_MESSAGE,
    IN_APP_POST_COMMENT, IN_APP_COMMENT_REPLY, IN_APP_POST_LIKE, IN_APP_COMMENT_LIKE,
    IN_APP_FOLLOW, IN_APP_OFFER_WITHDRAWN, IN_APP_ORDER_CONFIRMED, IN_APP_ORDER_COMPLETED,
    IN_APP_ORDER_CANCELLED, IN_APP_MESSAGE_REACTION, IN_APP_REVIEW_RECEIVED,
}


def create_in_app(conn, *, user_id, actor_id, kind, dedupe_key,
                  post_id=None, comment_id=None, conversation_id=None, offer_id=None) -> str:
    """Store one in-app notification.

    Returns "created", "duplicate" (dedupe_key already used, so nothing new),
    "self" (the user caused it) or "skipped" (recipient inactive/unverified,
    or an error). Never raises: a notification problem must not break the
    action that triggered it. No message or comment text is stored.
    Nothing is created between two students when either has blocked the other (Batch 6)."""
    if kind not in IN_APP_KINDS:
        return "skipped"
    if actor_id is not None and actor_id == user_id:
        return "self"
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO notifications
                        (user_id, actor_id, kind, dedupe_key, post_id, comment_id, conversation_id, offer_id)
                    SELECT u.user_id, %s, %s, %s, %s, %s, %s, %s
                    FROM users u
                    WHERE u.user_id = %s AND u.is_active = TRUE AND u.is_verified = TRUE
                      AND NOT EXISTS (SELECT 1 FROM user_blocks ub
                                      WHERE (ub.blocker_id = u.user_id AND ub.blocked_id = %s)
                                         OR (ub.blocker_id = %s AND ub.blocked_id = u.user_id))
                    ON CONFLICT (dedupe_key) DO NOTHING
                    RETURNING notification_id;
                    """,
                    (actor_id, kind, dedupe_key[:120], post_id, comment_id, conversation_id, offer_id, user_id,
                     actor_id, actor_id),
                )
                if cur.fetchone():
                    return "created"
                cur.execute("SELECT 1 FROM notifications WHERE dedupe_key = %s;", (dedupe_key[:120],))
                return "duplicate" if cur.fetchone() else "skipped"
    except Exception:  # noqa: BLE001
        log.exception("Could not create in-app notification %s for user_id=%s", kind, user_id)
        try:
            conn.rollback()
        except Exception:  # noqa: BLE001
            pass
        return "skipped"
