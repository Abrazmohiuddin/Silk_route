"""Profile photo and cover image uploads for Silk Route.

Checks, in order: a file was chosen, the extension is PNG/JPG/JPEG/WEBP,
the size is within the limit, and the file's first bytes really are that
kind of image (a renamed .exe or .html is refused). Files are stored under
a random name in static/uploads/profiles/, so a user never controls the
stored file name.
"""
import os
import uuid

PROFILE_UPLOAD_SUBDIR = "profiles"
PROFILE_URL_PREFIX = "/static/uploads/profiles/"

AVATAR_MAX_BYTES = 2 * 1024 * 1024
COVER_MAX_BYTES = 3 * 1024 * 1024

_EXTENSION_KIND = {"png": "png", "jpg": "jpeg", "jpeg": "jpeg", "webp": "webp"}
_KIND_EXTENSION = {"png": "png", "jpeg": "jpg", "webp": "webp"}


class ImageUploadError(Exception):
    """Shown to the user as-is."""


def sniff_image_kind(head: bytes):
    """Return 'png', 'jpeg' or 'webp' from a file's first bytes, or None."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    return None


def read_checked_image(file_storage, max_bytes: int, label: str):
    """Validate an uploaded image. Return (bytes, extension) or raise ImageUploadError."""
    filename = (file_storage.filename or "").strip()
    ext = filename.rsplit(".", 1)[1].lower() if "." in filename else ""
    if ext not in _EXTENSION_KIND:
        raise ImageUploadError(f"{label} must be a PNG, JPG or WEBP image.")

    data = file_storage.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ImageUploadError(f"{label} must be {max_bytes // (1024 * 1024)} MB or smaller.")
    if not data:
        raise ImageUploadError(f"{label} file is empty.")

    kind = sniff_image_kind(data[:16])
    if kind is None or kind != _EXTENSION_KIND[ext]:
        raise ImageUploadError(f"{label} is not a valid {ext.upper()} image.")
    return data, _KIND_EXTENSION[kind]


def save_profile_image(upload_root: str, data: bytes, ext: str) -> tuple:
    """Write the image under a random name. Return (public_url, disk_path)."""
    folder = os.path.join(upload_root, PROFILE_UPLOAD_SUBDIR)
    os.makedirs(folder, exist_ok=True)
    name = f"{uuid.uuid4().hex}.{ext}"
    disk_path = os.path.join(folder, name)
    with open(disk_path, "wb") as fh:
        fh.write(data)
    return PROFILE_URL_PREFIX + name, disk_path


def disk_path_for(upload_root: str, url):
    """Disk path of a stored profile image, or None if the URL isn't one of ours."""
    if not url or not url.startswith(PROFILE_URL_PREFIX):
        return None
    name = url[len(PROFILE_URL_PREFIX):]
    if not name or "/" in name or "\\" in name or name.startswith("."):
        return None
    return os.path.join(upload_root, PROFILE_UPLOAD_SUBDIR, name)


def delete_profile_image(upload_root: str, url) -> None:
    """Best-effort removal of a replaced or removed image."""
    path = disk_path_for(upload_root, url)
    if path and os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass
