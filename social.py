"""Follows, blocks, user reports and People queries for Silk Route (Batch 6).

Blocking, in one place. A pair is blocked when either student blocked
the other. Every list, feed, search, profile, chat and notification uses
NOT_BLOCKED_SQL (or is_blocked) so the rule can't drift between pages.
The database also refuses follows, new chats and messages between a
blocked pair (see db/batch6_social_media_migration.sql).
"""
from universities import university_for_email

REPORT_REASONS = (
    ("SPAM", "Spam or fake account"),
    ("HARASSMENT", "Harassment or bullying"),
    ("IMPERSONATION", "Pretending to be someone else"),
    ("SCAM", "Scam or fraud"),
    ("INAPPROPRIATE", "Inappropriate content"),
    ("OTHER", "Something else"),
)
REPORT_REASON_CODES = {code for code, _ in REPORT_REASONS}
REPORT_DETAILS_MAX = 500
PEOPLE_PAGE_SIZE = 24
FOLLOW_PAGE_SIZE = 40


def not_blocked_sql(viewer: str, other: str) -> str:
    """SQL: no block in either direction between two user-id expressions."""
    return (
        f"NOT EXISTS (SELECT 1 FROM user_blocks ub WHERE "
        f"(ub.blocker_id = {viewer} AND ub.blocked_id = {other}) OR "
        f"(ub.blocker_id = {other} AND ub.blocked_id = {viewer}))"
    )


def is_blocked(cur, a: int, b: int) -> bool:
    if a is None or b is None or a == b:
        return False
    cur.execute(
        """
        SELECT 1 FROM user_blocks
        WHERE (blocker_id = %s AND blocked_id = %s) OR (blocker_id = %s AND blocked_id = %s)
        LIMIT 1;
        """,
        (a, b, b, a),
    )
    return cur.fetchone() is not None


def block_state(cur, viewer: int, other: int) -> dict:
    """{'i_blocked': bool, 'blocked_me': bool} between the viewer and another student."""
    cur.execute(
        """
        SELECT
            EXISTS (SELECT 1 FROM user_blocks WHERE blocker_id = %(v)s AND blocked_id = %(o)s) AS i_blocked,
            EXISTS (SELECT 1 FROM user_blocks WHERE blocker_id = %(o)s AND blocked_id = %(v)s) AS blocked_me;
        """,
        {"v": viewer, "o": other},
    )
    return cur.fetchone()


# Columns for a person card. Needs alias u and %(uid)s (the viewer).
PERSON_COLUMNS = """
    u.user_id, u.user_name, u.full_name, u.avatar_url, u.bio, u.email,
    EXISTS (SELECT 1 FROM user_follows f WHERE f.follower_id = %(uid)s AND f.followee_id = u.user_id) AS i_follow,
    EXISTS (SELECT 1 FROM user_follows f WHERE f.follower_id = u.user_id AND f.followee_id = %(uid)s) AS follows_me,
    (SELECT COUNT(*) FROM user_follows f JOIN users fu ON fu.user_id = f.follower_id
      WHERE f.followee_id = u.user_id AND fu.is_active) AS follower_count
"""

# A person the viewer may see in lists: active, verified, not the viewer, not blocked.
PERSON_VISIBLE_SQL = (
    "u.is_active = TRUE AND u.is_verified = TRUE AND u.user_id <> %(uid)s AND "
    + not_blocked_sql("%(uid)s", "u.user_id")
)
# Same university as the viewer (by verified email domain, like Community)
SAME_CAMPUS_SQL = "split_part(u.email, '@', 2) = ANY(%(domains)s)"


def finish_people(rows):
    """Add the university (from the email domain) and drop the email."""
    out = []
    for r in rows:
        r = dict(r)
        uni = university_for_email(r.pop("email", None))
        r["university_short"] = uni.short_name if uni else None
        r["university_name"] = uni.name if uni else None
        out.append(r)
    return out


def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def search_people(cur, uid: int, domains, q: str, limit: int = PEOPLE_PAGE_SIZE):
    """Students at the viewer's university whose name or username matches."""
    term = escape_like(q.lstrip("@"))
    cur.execute(
        f"""
        SELECT {PERSON_COLUMNS}
        FROM users u
        WHERE {PERSON_VISIBLE_SQL} AND {SAME_CAMPUS_SQL}
          AND (u.user_name ILIKE %(prefix)s OR u.full_name ILIKE %(any)s)
        ORDER BY (u.user_name ILIKE %(prefix)s) DESC, (u.full_name ILIKE %(prefix)s) DESC, u.full_name
        LIMIT %(limit)s;
        """,
        {"uid": uid, "domains": list(domains), "prefix": term + "%", "any": "%" + term + "%", "limit": limit},
    )
    return finish_people(cur.fetchall())


def suggested_people(cur, uid: int, domains, limit: int = 8):
    """Real signals only: followed by people you follow, or people you've
    dealt with (chats, transactions, comments on your posts). Each row says why."""
    cur.execute(
        f"""
        WITH mutual AS (
            SELECT f2.followee_id AS user_id, COUNT(*) AS n
            FROM user_follows f1
            JOIN user_follows f2 ON f2.follower_id = f1.followee_id
            WHERE f1.follower_id = %(uid)s
            GROUP BY f2.followee_id
        ),
        contact AS (
            SELECT CASE WHEN c.buyer_id = %(uid)s THEN COALESCE(l.seller_id, c.recipient_id) ELSE c.buyer_id END AS user_id
            FROM conversations c LEFT JOIN listings l ON l.listing_id = c.listing_id
            WHERE c.buyer_id = %(uid)s OR l.seller_id = %(uid)s OR c.recipient_id = %(uid)s
            UNION
            SELECT cm.author_id FROM community_comments cm
            JOIN community_posts p ON p.post_id = cm.post_id
            WHERE p.author_id = %(uid)s AND cm.deleted_at IS NULL
        )
        SELECT {PERSON_COLUMNS},
               COALESCE(m.n, 0) AS mutual_count,
               (ct.user_id IS NOT NULL) AS is_contact
        FROM users u
        LEFT JOIN mutual m ON m.user_id = u.user_id
        LEFT JOIN (SELECT DISTINCT user_id FROM contact) ct ON ct.user_id = u.user_id
        WHERE {PERSON_VISIBLE_SQL} AND {SAME_CAMPUS_SQL}
          AND (m.user_id IS NOT NULL OR ct.user_id IS NOT NULL)
          AND NOT EXISTS (SELECT 1 FROM user_follows f WHERE f.follower_id = %(uid)s AND f.followee_id = u.user_id)
        ORDER BY COALESCE(m.n, 0) DESC, (ct.user_id IS NOT NULL) DESC, u.full_name
        LIMIT %(limit)s;
        """,
        {"uid": uid, "domains": list(domains), "limit": limit},
    )
    return finish_people(cur.fetchall())


def recently_active_people(cur, uid: int, domains, limit: int = 12):
    """Students who posted, commented, uploaded a Short or listed something
    in the last 14 days (real timestamps, newest first)."""
    cur.execute(
        f"""
        WITH activity AS (
            SELECT author_id AS user_id, MAX(created_at) AS at FROM community_posts
            WHERE deleted_at IS NULL AND hidden_at IS NULL AND created_at > LOCALTIMESTAMP - INTERVAL '14 days'
            GROUP BY author_id
            UNION ALL
            SELECT author_id, MAX(created_at) FROM community_comments
            WHERE deleted_at IS NULL AND hidden_at IS NULL AND created_at > LOCALTIMESTAMP - INTERVAL '14 days'
            GROUP BY author_id
            UNION ALL
            SELECT seller_id, MAX(created_at) FROM listings
            WHERE status <> 'REMOVED' AND created_at > LOCALTIMESTAMP - INTERVAL '14 days'
            GROUP BY seller_id
        ),
        last_seen AS (SELECT user_id, MAX(at) AS last_active FROM activity GROUP BY user_id)
        SELECT {PERSON_COLUMNS}, ls.last_active
        FROM last_seen ls
        JOIN users u ON u.user_id = ls.user_id
        WHERE {PERSON_VISIBLE_SQL} AND {SAME_CAMPUS_SQL}
        ORDER BY ls.last_active DESC
        LIMIT %(limit)s;
        """,
        {"uid": uid, "domains": list(domains), "limit": limit},
    )
    return finish_people(cur.fetchall())


def follow_counts(cur, user_id: int, viewer_id=None, domains=None) -> dict:
    """Follower / following counts. With a viewer, they count exactly the
    people the followers/following lists show that viewer (6.1: active,
    verified, not blocked with the viewer, same university)."""
    extra = ""
    params = {"u": user_id}
    if viewer_id is not None:
        extra += " AND " + not_blocked_sql("%(v)s", "x.user_id")
        params["v"] = viewer_id
    if domains is not None:
        extra += " AND split_part(x.email, '@', 2) = ANY(%(domains)s)"
        params["domains"] = list(domains)
    cur.execute(
        f"""
        SELECT
            (SELECT COUNT(*) FROM user_follows f JOIN users x ON x.user_id = f.follower_id
              WHERE f.followee_id = %(u)s AND x.is_active AND x.is_verified{extra}) AS followers,
            (SELECT COUNT(*) FROM user_follows f JOIN users x ON x.user_id = f.followee_id
              WHERE f.follower_id = %(u)s AND x.is_active AND x.is_verified{extra}) AS following;
        """,
        params,
    )
    return cur.fetchone()


def follow_list(cur, uid: int, profile_id: int, direction: str, page: int, domains=None):
    """Followers or following of a profile, as person cards for the viewer.
    Accounts blocked with the viewer and deactivated accounts are left out."""
    if direction == "followers":
        join = "JOIN user_follows f ON f.follower_id = u.user_id AND f.followee_id = %(pid)s"
    else:
        join = "JOIN user_follows f ON f.followee_id = u.user_id AND f.follower_id = %(pid)s"
    visible = ("u.is_active = TRUE AND u.is_verified = TRUE AND "
               + not_blocked_sql("%(uid)s", "u.user_id"))
    if domains is not None:  # 6.1: only people from the viewer's university
        visible += " AND " + SAME_CAMPUS_SQL
    cur.execute(
        f"""
        SELECT {PERSON_COLUMNS}, f.created_at AS followed_at
        FROM users u
        {join}
        WHERE {visible}
        ORDER BY f.created_at DESC, u.user_id DESC
        LIMIT %(limit)s OFFSET %(offset)s;
        """,
        {"uid": uid, "pid": profile_id, "limit": FOLLOW_PAGE_SIZE + 1, "offset": (page - 1) * FOLLOW_PAGE_SIZE,
         "domains": list(domains or [])},
    )
    rows = finish_people(cur.fetchall())
    return rows[:FOLLOW_PAGE_SIZE], len(rows) > FOLLOW_PAGE_SIZE


def apply_block(cur, blocker: int, blocked: int) -> None:
    """Record a block and undo what it must: follows both ways, and pending
    offers between the two (the blocker's own become WITHDRAWN, the other
    student's on the blocker's listings become REJECTED). Runs inside the
    caller's transaction. Nothing is sent to the blocked student."""
    cur.execute(
        "INSERT INTO user_blocks (blocker_id, blocked_id) VALUES (%s, %s) ON CONFLICT DO NOTHING;",
        (blocker, blocked),
    )
    cur.execute(
        """
        DELETE FROM user_follows
        WHERE (follower_id = %(a)s AND followee_id = %(b)s) OR (follower_id = %(b)s AND followee_id = %(a)s);
        """,
        {"a": blocker, "b": blocked},
    )
    cur.execute(
        """
        UPDATE offers o SET status = 'WITHDRAWN'
        FROM listings l
        WHERE l.listing_id = o.listing_id AND o.status = 'PENDING'
          AND o.buyer_id = %(a)s AND l.seller_id = %(b)s;
        """,
        {"a": blocker, "b": blocked},
    )
    cur.execute(
        """
        UPDATE offers o SET status = 'REJECTED'
        FROM listings l
        WHERE l.listing_id = o.listing_id AND o.status = 'PENDING'
          AND o.buyer_id = %(b)s AND l.seller_id = %(a)s;
        """,
        {"a": blocker, "b": blocked},
    )
    # Notifications between them are hidden at read time (list and unread
    # count), not deleted, so unblocking brings back what is still relevant.
    # Nothing new is created and the blocked student is not told.
