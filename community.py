"""Community helpers for Silk Route (no routes here; see app.py).

Who can see what, in one place, so the feed, search, single posts,
profiles, saved posts and notifications all follow the same rules:

  * Community is for signed-in, verified, active students only
    (enforced by login_required on every community route).
  * University scoping: a post belongs to its author's university, which
    follows from the author's verified email domain, exactly like
    university_for_email() everywhere else. A viewer only sees posts by
    authors whose email domain is one of their own university's domains.
  * Deactivated authors: their posts are hidden everywhere; their comments
    are hidden, or shown as a placeholder when other students replied to
    them. Everything comes back if they reactivate.
  * Deleted (by the author) or hidden (by a moderator) posts and comments
    are treated the same way as deactivated authors' content.
  * Blocks (Batch 6): posts and comments by a student the viewer blocked,
    or who blocked the viewer, are hidden the same way. VISIBLE_POST_SQL and
    VISIBLE_COMMENT_SQL therefore need %(uid)s (the viewer) as well.
  * Post kinds (Batch 6): POST (regular, may have one video) and SHORT
    (a vertical video of up to 60 seconds, shown in the Shorts section).
"""
import os
import re
import uuid
from dataclasses import dataclass

from profile_media import ImageUploadError, read_checked_image

# ------------------------------------------------------------
# Categories (must match chk_community_post_category in the migration)
# ------------------------------------------------------------
@dataclass(frozen=True)
class Category:
    code: str
    label: str
    hint: str


CATEGORIES = (
    Category("GENERAL", "General", "Anything for your campus"),
    Category("DISCUSSION", "Discussion", "Open conversation and opinions"),
    Category("QUESTION", "Question", "Ask other students"),
    Category("ANNOUNCEMENT", "Announcement", "Campus news and notices"),
    Category("ACADEMICS", "Academics", "Courses, exams, notes, projects"),
    Category("RECOMMENDATION", "Recommendation", "Places, people, resources"),
    Category("EVENTS", "Events & opportunities", "Events, internships, clubs"),
    Category("LOST_FOUND", "Lost & found", "Lost something, or found it"),
)
CATEGORY_BY_CODE = {c.code: c for c in CATEGORIES}

# ------------------------------------------------------------
# Limits (titles/bodies must match the CHECK constraints)
# ------------------------------------------------------------
TITLE_MIN, TITLE_MAX = 3, 150
BODY_MAX = 5000
COMMENT_MAX = 2000
REPORT_DETAILS_MAX = 500
MAX_IMAGES_PER_POST = 4
IMAGE_MAX_BYTES = 2 * 1024 * 1024
FEED_PAGE_SIZE = 15
SEARCH_MAX = 80

REPORT_REASONS = (
    ("SPAM", "Spam or advertising"),
    ("HARASSMENT", "Harassment or hate"),
    ("INAPPROPRIATE", "Inappropriate content"),
    ("SCAM", "Scam or misleading"),
    ("OTHER", "Something else"),
)
REPORT_REASON_CODES = {code for code, _ in REPORT_REASONS}

COMMUNITY_UPLOAD_SUBDIR = "community"
COMMUNITY_URL_PREFIX = "/static/uploads/community/"

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value, *, single_line=False) -> str:
    """Strip control characters and surrounding space; normalise newlines."""
    text = _CONTROL_CHARS.sub("", str(value or "")).replace("\r\n", "\n").replace("\r", "\n")
    if single_line:
        text = " ".join(text.split())
    return text.strip()


def validate_post(form):
    """Return (values, errors) for a create/edit post form."""
    errors = {}
    title = clean_text(form.get("title"), single_line=True)
    body = clean_text(form.get("body"))
    category = (form.get("category") or "").strip().upper()

    if category not in CATEGORY_BY_CODE:
        errors["category"] = "Choose a category."
    if len(title) < TITLE_MIN:
        errors["title"] = f"Title must be at least {TITLE_MIN} characters."
    elif len(title) > TITLE_MAX:
        errors["title"] = f"Title must be {TITLE_MAX} characters or fewer."
    if len(body) > BODY_MAX:
        errors["body"] = f"Post text must be {BODY_MAX:,} characters or fewer (now {len(body):,})."
    return {"title": title, "body": body, "category": category}, errors


def validate_comment(raw):
    body = clean_text(raw)
    if not body:
        return body, "Write something before posting."
    if len(body) > COMMENT_MAX:
        return body, f"Comments must be {COMMENT_MAX:,} characters or fewer."
    return body, None


def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def viewer_domains(user) -> list:
    """Email domains of the viewer's university (used to scope Community).

    Falls back to the viewer's own email domain when the domain is not in
    the university registry, so scoping never widens to everyone."""
    uni = user.get("university")
    if uni:
        return list(uni.email_domains)
    return [str(user.get("email") or "").rpartition("@")[2].lower()]


# SQL fragment: the post "p" (author "a") is visible to the viewer.
# Parameters: %(domains)s = viewer_domains(...)
VISIBLE_POST_SQL = """
    p.deleted_at IS NULL
    AND p.hidden_at IS NULL
    AND a.is_active = TRUE
    AND split_part(a.email, '@', 2) = ANY(%(domains)s)
    AND NOT EXISTS (SELECT 1 FROM user_blocks ub
                    WHERE (ub.blocker_id = %(uid)s AND ub.blocked_id = a.user_id)
                       OR (ub.blocker_id = a.user_id AND ub.blocked_id = %(uid)s))
"""

# SQL fragment: comment "cm" (author "ca") is shown with its text
VISIBLE_COMMENT_SQL = """
    cm.deleted_at IS NULL AND cm.hidden_at IS NULL AND ca.is_active = TRUE
    AND NOT EXISTS (SELECT 1 FROM user_blocks ubc
                    WHERE (ubc.blocker_id = %(uid)s AND ubc.blocked_id = ca.user_id)
                       OR (ubc.blocker_id = ca.user_id AND ubc.blocked_id = %(uid)s))
"""


# ------------------------------------------------------------
# Images: same checks as profile photos (extension + size + magic bytes)
# ------------------------------------------------------------
def read_post_images(files, already: int = 0):
    """Validate uploaded files. Return [(bytes, ext), ...] or raise ImageUploadError."""
    chosen = [f for f in files if f and (f.filename or "").strip()]
    if already + len(chosen) > MAX_IMAGES_PER_POST:
        raise ImageUploadError(f"A post can have at most {MAX_IMAGES_PER_POST} images.")
    return [read_checked_image(f, IMAGE_MAX_BYTES, "Each image") for f in chosen]


def save_post_image(upload_root: str, data: bytes, ext: str) -> tuple:
    folder = os.path.join(upload_root, COMMUNITY_UPLOAD_SUBDIR)
    os.makedirs(folder, exist_ok=True)
    name = f"{uuid.uuid4().hex}.{ext}"
    path = os.path.join(folder, name)
    with open(path, "wb") as fh:
        fh.write(data)
    return COMMUNITY_URL_PREFIX + name, path


def delete_post_image_file(upload_root: str, url) -> None:
    """Best-effort removal of an image file the author removed from a post."""
    if not url or not url.startswith(COMMUNITY_URL_PREFIX):
        return
    name = url[len(COMMUNITY_URL_PREFIX):]
    if not name or "/" in name or "\\" in name or name.startswith("."):
        return
    path = os.path.join(upload_root, COMMUNITY_UPLOAD_SUBDIR, name)
    if os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass


def build_comment_tree(rows):
    """Turn flat comment rows (oldest first) into [top, ...] with top['replies'].

    Rows that should not be shown (deleted, hidden, deactivated author) are
    dropped, unless a top-level one still has visible replies: then it stays
    as a placeholder (row['placeholder'] = True) so the replies make sense."""
    tops, by_id = [], {}
    for r in rows:
        r = dict(r)
        r["replies"] = []
        if r["parent_comment_id"] is None:
            tops.append(r)
            by_id[r["comment_id"]] = r
    for r in rows:
        if r["parent_comment_id"] is not None and r["visible"]:
            parent = by_id.get(r["parent_comment_id"])
            if parent is not None:
                parent["replies"].append(dict(r, replies=[]))
    shown = []
    for t in tops:
        if t["visible"]:
            shown.append(t)
        elif t["replies"]:
            t["placeholder"] = True
            shown.append(t)
    return shown


# ------------------------------------------------------------
# Batch 6: post kinds, feed tabs and ranking
# ------------------------------------------------------------
KIND_POST = "POST"
KIND_SHORT = "SHORT"
FEED_TABS = ("top", "latest", "following")
SHORTS_TABS = ("for_you", "following", "latest")
SHORTS_PAGE_SIZE = 8
RANK_WINDOW_DAYS = 30


def ranking_sql(follow_boost: float = 1.5) -> str:
    """Score for the Top / For You tabs. Needs aliases p, a and %(uid)s.

    score = (likes + 2 x distinct commenters + 1.5 x saves + 1.5 x shares + 1)
            / (age in hours + 2) ^ 1.3
            x 1.5 if the viewer follows the author

    Everything comes from real rows. The age decay keeps the feed moving, so
    an old popular post doesn't stay on top. Diminishing returns per author
    (see ranked_order_sql) keep one student from filling a page."""
    return f"""
        (
            (SELECT COUNT(*) FROM community_post_likes x WHERE x.post_id = p.post_id)
            + 2 * (SELECT COUNT(DISTINCT x.author_id) FROM community_comments x
                   WHERE x.post_id = p.post_id AND x.deleted_at IS NULL AND x.hidden_at IS NULL
                     AND x.author_id <> p.author_id)
            + 1.5 * (SELECT COUNT(*) FROM community_saved_posts x WHERE x.post_id = p.post_id)
            + 1.5 * (SELECT COUNT(DISTINCT x.sender_id) FROM messages x
                     WHERE x.shared_post_id = p.post_id AND x.deleted_at IS NULL)
            + 1
        )
        / POWER(EXTRACT(EPOCH FROM (LOCALTIMESTAMP - p.created_at)) / 3600.0 + 2, 1.3)
        * CASE WHEN EXISTS (SELECT 1 FROM user_follows f
                            WHERE f.follower_id = %(uid)s AND f.followee_id = p.author_id)
               THEN {follow_boost} ELSE 1 END
    """
