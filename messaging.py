"""Chat helpers for Silk Route (Batch 6). Routes stay in app.py.

Rules, in one place:
  * Only the two participants of a conversation can read it, send to it,
    react, or fetch its attachments.
  * Blocked pairs can't send (also refused by trg_validate_message_sender)
    or start chats (trg_no_self_conversation). History stays readable.
  * Edit: your own text messages, within 15 minutes, not deleted.
  * Delete: your own messages, any time, for both people. The text,
    reactions and attachment files are removed; the bubble says
    "Message deleted".
  * Reactions: one emoji per person per message, from EMOJI below
    (the picker shows the same list; anything else is refused).
  * Replies must point at a message in the same conversation.
  * A shared post is stored as a reference (messages.shared_post_id). Its
    preview is checked for each viewer when shown, so a deleted, hidden,
    other-campus or blocked author's post shows as unavailable.
"""
from rate_limits import limit_message

EDIT_WINDOW_SECONDS = 15 * 60
SHARE_MAX_RECIPIENTS = 10
SHARE_NOTE_MAX = 500
MAX_ATTACHMENTS = 4

AUTO_TEXT = {
    "MEDIA_IMAGE": "Photo",
    "MEDIA_IMAGES": "Photos",
    "MEDIA_VIDEO": "Video",
    "FILE": "File",
    "VOICE": "Voice message",
    "SHARE": "Shared a post",
    "SHARE_SHORT": "Shared a Clip",
}

QUICK_REACTIONS = ("❤️", "\U0001F602", "\U0001F62E", "\U0001F622", "\U0001F44D", "\U0001F525")

# The emoji picker (and the only reactions the server accepts)
EMOJI_GROUPS = (
    ("Smileys", "😀 😃 😄 😁 😆 😅 😂 🤣 🙂 🙃 😉 😊 😇 🥰 😍 🤩 😘 😗 😚 😋 😛 😜 🤪 😝 🤗 🤭 🤫 🤔 🤐 🤨 "
                "😐 😑 😶 😏 😒 🙄 😬 😌 😔 😪 😴 😷 🤒 🤕 🥵 🥶 😵 🤯 🥳 😎 🤓 🧐 😕 😟 🙁 😮 😯 😲 😳 🥺 "
                "😦 😧 😨 😰 😥 😢 😭 😱 😖 😣 😞 😓 😩 😫 🥱 😤 😡 😠 🤬"),
    ("Gestures", "👍 👎 👌 🤌 ✌️ 🤞 🤟 🤘 🤙 👈 👉 👆 👇 ☝️ 👋 🤚 🖐️ ✋ 👏 🙌 👐 🤲 🤝 🙏 💪 ✍️"),
    ("Hearts", "❤️ 🧡 💛 💚 💙 💜 🖤 🤍 🤎 💔 ❣️ 💕 💞 💓 💗 💖 💘 💝"),
    ("Things", "🔥 ✨ ⭐ 🌟 💯 ✅ ❌ ❓ ❗ 💡 🎉 🎊 🎁 🏆 🎓 📚 📖 ✏️ 📝 💻 📱 🎧 🎮 ⚽ 🏏 🏀 🚲 🚌 ☕ "
               "🍵 🍕 🍔 🍟 🍩 🍪 🎂 🍎 🌙 ☀️ 🌧️ ❄️ 🌸 🌿 🏔️ 🕌 🏠 💰 🛒 📦 ⏰ 📍"),
)
EMOJI = tuple(e for _, group in EMOJI_GROUPS for e in group.split())
ALLOWED_REACTIONS = frozenset(EMOJI) | frozenset(QUICK_REACTIONS)


class MessagingError(Exception):
    """Shown to the user as-is."""


def other_participant_blocked(cur, conversation_id: int, uid: int) -> bool:
    cur.execute(
        """
        SELECT EXISTS (
            SELECT 1 FROM conversations c
            LEFT JOIN listings l ON l.listing_id = c.listing_id
            JOIN user_blocks ub ON
                (ub.blocker_id = %(uid)s AND ub.blocked_id =
                    CASE WHEN c.buyer_id = %(uid)s THEN COALESCE(l.seller_id, c.recipient_id) ELSE c.buyer_id END)
             OR (ub.blocked_id = %(uid)s AND ub.blocker_id =
                    CASE WHEN c.buyer_id = %(uid)s THEN COALESCE(l.seller_id, c.recipient_id) ELSE c.buyer_id END)
            WHERE c.conversation_id = %(cid)s
        ) AS blocked;
        """,
        {"uid": uid, "cid": conversation_id},
    )
    return cur.fetchone()["blocked"]


def get_or_create_direct(conn, uid: int, target_id: int) -> int:
    """The one direct conversation between two students, created if needed.
    Raises MessagingError when it can't be started."""
    import psycopg2.errors  # local: keeps this module importable without a DB

    if target_id == uid:
        raise MessagingError("You can't message yourself.")
    pair_sql = """
        SELECT conversation_id FROM conversations
        WHERE listing_id IS NULL
          AND LEAST(buyer_id, recipient_id) = LEAST(%(a)s, %(b)s)
          AND GREATEST(buyer_id, recipient_id) = GREATEST(%(a)s, %(b)s);
    """
    pair = {"a": uid, "b": target_id}
    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(pair_sql, pair)
                row = cur.fetchone()
                if row:
                    return row["conversation_id"]
                too_many = limit_message(cur, "direct_conversation", uid)
                if too_many:
                    raise MessagingError(too_many)
                cur.execute(
                    """
                    INSERT INTO conversations (listing_id, buyer_id, recipient_id)
                    VALUES (NULL, %s, %s)
                    ON CONFLICT ((LEAST(buyer_id, recipient_id)), (GREATEST(buyer_id, recipient_id)))
                        WHERE listing_id IS NULL
                    DO NOTHING
                    RETURNING conversation_id;
                    """,
                    (uid, target_id),
                )
                row = cur.fetchone()
                if not row:  # created by the other student at the same moment
                    cur.execute(pair_sql, pair)
                    row = cur.fetchone()
                return row["conversation_id"]
    except psycopg2.errors.RaiseException as e:
        raise MessagingError(e.diag.message_primary)


def message_rows_sql(visible_post_sql: str) -> str:
    """One query for a conversation's messages with everything a bubble needs:
    reply preview, shared post (checked for this viewer), attachments and
    reactions. Parameters: %(cid)s, %(after)s, %(uid)s, %(domains)s,
    %(changed_since)s (NULL = ignore) and %(limit)s."""
    return f"""
        SELECT m.message_id, m.sender_id, m.content, m.kind, m.auto_text, m.is_read, m.sent_at,
               m.edited_at, m.deleted_at, m.delivered_at, m.read_at, m.reply_to_message_id, m.shared_post_id,
               u.user_name AS sender_username,
               rp.message_id AS reply_id, rp.sender_id AS reply_sender_id, rp.kind AS reply_kind,
               CASE WHEN rp.deleted_at IS NULL THEN rp.content END AS reply_content,
               rp.deleted_at IS NOT NULL AS reply_deleted, ru.user_name AS reply_sender_username,
               sp.post_id AS share_post_id, sp.title AS share_title, sp.body AS share_body,
               sp.post_kind AS share_kind, sp.author_username AS share_author_username,
               sp.author_name AS share_author_name, sp.author_avatar_url AS share_author_avatar_url,
               sp.thumb_url AS share_thumb_url, sp.has_video AS share_has_video,
               COALESCE(att.items, '[]'::json) AS attachments,
               COALESCE(rx.items, '[]'::json) AS reactions
        FROM messages m
        JOIN users u ON u.user_id = m.sender_id
        LEFT JOIN messages rp ON rp.message_id = m.reply_to_message_id AND rp.conversation_id = m.conversation_id
        LEFT JOIN users ru ON ru.user_id = rp.sender_id
        LEFT JOIN LATERAL (
            SELECT p.post_id, p.title, LEFT(p.body, 220) AS body, p.post_kind,
                   a.user_name AS author_username, a.full_name AS author_name, a.avatar_url AS author_avatar_url,
                   COALESCE(
                       (SELECT '/media/' || mf.public_key || '/poster' FROM community_post_videos v
                         JOIN media_files mf ON mf.media_id = v.media_id
                         WHERE v.post_id = p.post_id AND mf.poster_key IS NOT NULL AND mf.deleted_at IS NULL),
                       (SELECT pi.image_url FROM community_post_images pi WHERE pi.post_id = p.post_id
                         ORDER BY pi.position, pi.image_id LIMIT 1)
                   ) AS thumb_url,
                   EXISTS (SELECT 1 FROM community_post_videos v WHERE v.post_id = p.post_id) AS has_video
            FROM community_posts p
            JOIN users a ON a.user_id = p.author_id
            WHERE p.post_id = m.shared_post_id AND {visible_post_sql}
        ) sp ON m.shared_post_id IS NOT NULL
        LEFT JOIN LATERAL (
            SELECT json_agg(json_build_object(
                       'key', mf.public_key, 'kind', mf.kind, 'mime', mf.mime_type,
                       'duration_ms', mf.duration_ms, 'width', mf.width, 'height', mf.height,
                       'name', mf.original_name, 'size', mf.byte_size, 'poster', mf.poster_key IS NOT NULL)
                   ORDER BY ma.position, ma.attachment_id) AS items
            FROM message_attachments ma
            JOIN media_files mf ON mf.media_id = ma.media_id
            WHERE ma.message_id = m.message_id AND mf.deleted_at IS NULL
        ) att ON TRUE
        LEFT JOIN LATERAL (
            SELECT json_agg(json_build_object('emoji', r.emoji, 'n', r.n, 'mine', r.mine)
                            ORDER BY r.n DESC, r.first_at) AS items
            FROM (SELECT emoji, COUNT(*) AS n, bool_or(user_id = %(uid)s) AS mine, MIN(created_at) AS first_at
                  FROM message_reactions WHERE message_id = m.message_id GROUP BY emoji) r
        ) rx ON TRUE
        WHERE m.conversation_id = %(cid)s
          AND (
              m.message_id > %(after)s
              OR (%(changed_since)s::timestamp IS NOT NULL AND m.updated_at > %(changed_since)s::timestamp)
          )
        ORDER BY m.sent_at ASC, m.message_id ASC
    """


def preview_text(row) -> str:
    """Short text for the conversation list and reply quotes."""
    if row.get("deleted_at"):
        return "Message deleted"
    return row.get("content") or ""
