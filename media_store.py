"""Private media storage for Silk Route (Batch 6): videos, Shorts, chat
images, documents and voice notes.

How an upload is handled:
  1. The upload is streamed to a temporary file in media/tmp/ in 1 MB
     chunks, stopping as soon as the size limit is passed. Large videos are
     never loaded into memory.
  2. The file's real type is checked from its contents, never from the
     browser's file name or MIME type:
       * images: file signature (PNG / JPEG / WEBP)
       * videos and audio: ffprobe reads the container, codecs and real
         duration (FFmpeg must be installed; see TESTING.md)
       * documents: PDF signature, Office files opened as ZIP and checked
         for the right structure and for macros, plain text must be UTF-8
  3. Videos and audio are re-packaged with "ffmpeg -c copy" (no
     re-encoding): this writes a correct duration into browser recordings
     and puts MP4 index data first so playback starts before the whole file
     has downloaded. A poster frame is taken from videos.
  4. The final file gets a random name under media/<kind>/. The database
     row (media_files) stores only that key, never a path.

Files are served only through app.py's /media/<key> route, which checks
that the viewer may see the post or conversation the file belongs to.
Nothing here is under static/, so there is no unauthenticated URL.

Moving to object storage later (S3, R2, MinIO...): replace save_final(),
open_path() and delete_keys() below; the rest of the app only deals with
keys and media_files rows.
"""
import json
import os
import shutil
import subprocess
import uuid
import zipfile
from dataclasses import dataclass, field

CHUNK = 1024 * 1024

# Upload rules per purpose: kind, max bytes, max duration (seconds)
@dataclass(frozen=True)
class Rule:
    kind: str
    max_bytes: int
    max_seconds: float = 0
    label: str = "File"


RULES = {
    "post_video": Rule("VIDEO", 100 * 1024 * 1024, 180, "Video"),
    "short_video": Rule("VIDEO", 50 * 1024 * 1024, 60, "Clip"),
    "chat_video": Rule("VIDEO", 50 * 1024 * 1024, 180, "Video"),
    "voice_note": Rule("AUDIO", 3 * 1024 * 1024, 120, "Voice message"),
    "post_image": Rule("IMAGE", 2 * 1024 * 1024, 0, "Each image"),
    "chat_image": Rule("IMAGE", 5 * 1024 * 1024, 0, "Each image"),
    "chat_document": Rule("DOCUMENT", 10 * 1024 * 1024, 0, "File"),
}

VIDEO_CODECS = {"h264", "vp8", "vp9", "av1"}
AUDIO_CODECS = {"aac", "opus", "vorbis", "mp3"}

DOCUMENT_TYPES = {
    # ext: (mime, OOXML main part or None)
    "pdf": ("application/pdf", None),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "word/document.xml"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xl/workbook.xml"),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "ppt/presentation.xml"),
    "txt": ("text/plain; charset=utf-8", None),
}
IMAGE_MIME = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}


class MediaError(Exception):
    """Shown to the user as-is."""


@dataclass
class Stored:
    kind: str
    key: str
    mime: str
    size: int
    duration_ms: int = None
    width: int = None
    height: int = None
    poster_key: str = None
    original_name: str = None
    written: list = field(default_factory=list)


# ------------------------------------------------------------
# Configuration
# ------------------------------------------------------------
_root = None


def init(root: str) -> None:
    global _root
    _root = root
    for sub in ("tmp", "video", "audio", "image", "document", "poster"):
        os.makedirs(os.path.join(_root, sub), exist_ok=True)


def ffprobe_path():
    return os.getenv("FFPROBE_PATH") or shutil.which("ffprobe")


def ffmpeg_path():
    return os.getenv("FFMPEG_PATH") or shutil.which("ffmpeg")


def av_available() -> bool:
    return bool(ffprobe_path() and ffmpeg_path())


AV_UNAVAILABLE = ("Video and voice uploads are switched off because FFmpeg isn't installed on the server. "
                  "Text, photos and files still work.")


# ------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------
def _ext(filename) -> str:
    name = (filename or "").strip()
    return name.rsplit(".", 1)[1].lower() if "." in name else ""


def _clean_original_name(filename) -> str:
    name = os.path.basename((filename or "").replace("\\", "/")).strip()
    name = "".join(ch for ch in name if ch.isprintable() and ch not in '<>:"/\\|?*')
    return name[-120:] or "file"


def _stream_to_temp(file_storage, max_bytes: int, label: str) -> tuple:
    """Copy the upload to media/tmp in chunks. Return (path, size)."""
    if not file_storage or not (file_storage.filename or "").strip():
        raise MediaError(f"{label}: no file was chosen.")
    path = os.path.join(_root, "tmp", uuid.uuid4().hex)
    size = 0
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, "wb") as out:
            while True:
                chunk = file_storage.stream.read(CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise MediaError(f"{label} must be {max_bytes // (1024 * 1024)} MB or smaller.")
                out.write(chunk)
    except BaseException:
        _remove(path)
        raise
    if size == 0:
        _remove(path)
        raise MediaError(f"{label} file is empty.")
    return path, size


def _remove(path) -> None:
    if path and os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass


def _run(args, timeout=90):
    return subprocess.run(args, capture_output=True, timeout=timeout, check=False)


def sniff_image(head: bytes):
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    return None


# ------------------------------------------------------------
# ffprobe
# ------------------------------------------------------------
def probe(path) -> dict:
    """Container, streams and real duration (seconds) of an audio/video file."""
    res = _run([ffprobe_path(), "-v", "error", "-print_format", "json",
                "-show_format", "-show_streams", path], timeout=30)
    if res.returncode != 0:
        raise MediaError("This file isn't a playable video or audio file.")
    try:
        info = json.loads(res.stdout.decode("utf-8", "replace") or "{}")
    except ValueError:
        raise MediaError("This file isn't a playable video or audio file.")
    fmt = info.get("format") or {}
    streams = info.get("streams") or []
    duration = _float(fmt.get("duration"))
    if not duration:
        # Browser recordings (MediaRecorder WebM) often carry no duration:
        # read the last packet time instead (demux only, no decoding).
        res2 = _run([ffprobe_path(), "-v", "error", "-show_entries", "packet=pts_time",
                     "-of", "csv=p=0", path], timeout=60)
        times = [_float(x.split(",")[0]) for x in res2.stdout.decode("ascii", "replace").split()]
        times = [t for t in times if t is not None]
        duration = max(times) if times else None
    return {"format": fmt.get("format_name") or "", "streams": streams, "duration": duration}


def _float(v):
    try:
        f = float(v)
        return f if f == f and f >= 0 else None
    except (TypeError, ValueError):
        return None


def _check_av(info: dict, rule: Rule) -> dict:
    fmt = info["format"]
    is_mp4 = "mp4" in fmt or "mov" in fmt
    is_webm = "webm" in fmt or "matroska" in fmt
    if not (is_mp4 or is_webm):
        raise MediaError(f"{rule.label} must be MP4, MOV or WEBM.")
    video = [s for s in info["streams"] if s.get("codec_type") == "video"
             and not (s.get("disposition") or {}).get("attached_pic")]
    audio = [s for s in info["streams"] if s.get("codec_type") == "audio"]
    for s in audio:
        if s.get("codec_name") not in AUDIO_CODECS:
            raise MediaError(f"{rule.label} uses an audio format browsers can't play ({s.get('codec_name')}).")
    if rule.kind == "VIDEO":
        if not video:
            raise MediaError(f"{rule.label} has no video track.")
        codec = video[0].get("codec_name")
        if codec == "hevc":
            raise MediaError("This video is HEVC (High Efficiency), which most browsers can't play. "
                             "On iPhone, choose Settings > Camera > Formats > Most Compatible, or export it as H.264.")
        if codec not in VIDEO_CODECS:
            raise MediaError(f"{rule.label} uses a video format browsers can't play ({codec}). Use H.264 MP4 or WEBM.")
    else:
        if video:
            raise MediaError(f"{rule.label} must be audio only.")
        if not audio:
            raise MediaError(f"{rule.label} has no audio.")
    duration = info["duration"]
    if duration is None:
        raise MediaError(f"Couldn't read how long this {rule.label.lower()} is.")
    if duration > rule.max_seconds + 0.5:
        limit = rule.max_seconds
        limit_text = f"{int(limit)} seconds" if limit < 120 else f"{int(limit // 60)} minutes"
        raise MediaError(f"{rule.label} must be {limit_text} or shorter (this one is {duration:.0f} seconds).")
    out = {"duration_ms": int(round(duration * 1000)), "ext": "mp4" if is_mp4 else "webm"}
    if video:
        out["width"], out["height"] = video[0].get("width"), video[0].get("height")
        rotation = _rotation(video[0])
        if rotation in (90, 270) and out["width"] and out["height"]:
            out["width"], out["height"] = out["height"], out["width"]
    return out


def _rotation(stream) -> int:
    try:
        r = int(float((stream.get("tags") or {}).get("rotate", 0)))
    except (TypeError, ValueError):
        r = 0
    for sd in stream.get("side_data_list") or []:
        if "rotation" in sd:
            try:
                r = int(float(sd["rotation"]))
            except (TypeError, ValueError):
                pass
    return abs(r) % 360


# ------------------------------------------------------------
# Public API
# ------------------------------------------------------------
def store_upload(file_storage, purpose: str) -> Stored:
    """Validate and store one upload. Raises MediaError with a user-facing message.

    On success the file is in its final place; the caller inserts the
    media_files row and must call delete_keys(stored.written) if the
    database transaction fails."""
    rule = RULES[purpose]
    if rule.kind in ("VIDEO", "AUDIO") and not av_available():
        raise MediaError(AV_UNAVAILABLE)
    original = _clean_original_name(getattr(file_storage, "filename", ""))
    tmp, size = _stream_to_temp(file_storage, rule.max_bytes, rule.label)
    try:
        if rule.kind == "IMAGE":
            return _store_image(tmp, size, original, rule)
        if rule.kind == "DOCUMENT":
            return _store_document(tmp, size, original, rule)
        return _store_av(tmp, original, rule)
    except subprocess.TimeoutExpired:
        raise MediaError(f"{rule.label} took too long to check. Try a shorter or smaller file.")
    except OSError:
        # Disk full, permissions, antivirus lock... Never a 500 with a half-written file.
        raise MediaError("The server couldn't save this file right now (storage problem). Try again later.")
    finally:
        _remove(tmp)


def _final_path(sub: str, ext: str) -> tuple:
    key = f"{sub}/{uuid.uuid4().hex}.{ext}"
    return key, os.path.join(_root, *key.split("/"))


def _store_image(tmp, size, original, rule) -> Stored:
    with open(tmp, "rb") as fh:
        kind = sniff_image(fh.read(16))
    if kind is None or _ext(original) not in ("png", "jpg", "jpeg", "webp"):
        raise MediaError(f"{rule.label} must be a PNG, JPG or WEBP image.")
    if {"jpeg": "jpg"}.get(_ext(original), _ext(original)) != kind:
        raise MediaError(f"{rule.label} is not a valid {_ext(original).upper()} image.")
    key, path = _final_path("image", kind)
    _copy_final(tmp, path)
    return Stored("IMAGE", key, IMAGE_MIME[kind], size, original_name=original, written=[key])


def _store_document(tmp, size, original, rule) -> Stored:
    ext = _ext(original)
    if ext not in DOCUMENT_TYPES:
        raise MediaError("Files must be PDF, Word (DOCX), Excel (XLSX), PowerPoint (PPTX) or plain text (TXT).")
    mime, main_part = DOCUMENT_TYPES[ext]
    with open(tmp, "rb") as fh:
        head = fh.read(8)
    if ext == "pdf":
        if not head.startswith(b"%PDF-"):
            raise MediaError("This file is not a valid PDF.")
    elif ext == "txt":
        with open(tmp, "rb") as fh:
            data = fh.read()
        if b"\x00" in data:
            raise MediaError("This text file contains binary data.")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise MediaError("Text files must be UTF-8.")
    else:
        if not head.startswith(b"PK\x03\x04") or not zipfile.is_zipfile(tmp):
            raise MediaError(f"This file is not a valid {ext.upper()} document.")
        try:
            with zipfile.ZipFile(tmp) as zf:
                infos = zf.infolist()
                names = {i.filename for i in infos}
                if len(infos) > 3000 or sum(i.file_size for i in infos) > 200 * 1024 * 1024:
                    raise MediaError("This document is too large when unpacked.")
                if "[Content_Types].xml" not in names or main_part not in names:
                    raise MediaError(f"This file is not a valid {ext.upper()} document.")
                if any(n.lower().endswith("vbaproject.bin") for n in names):
                    raise MediaError("Documents with macros can't be sent.")
        except zipfile.BadZipFile:
            raise MediaError(f"This file is not a valid {ext.upper()} document.")
    key, path = _final_path("document", ext)
    _copy_final(tmp, path)
    return Stored("DOCUMENT", key, mime, size, original_name=original, written=[key])


def _copy_final(tmp, path) -> None:
    try:
        shutil.copyfile(tmp, path)
    except BaseException:
        _remove(path)
        raise


def _store_av(tmp, original, rule) -> Stored:
    meta = _check_av(probe(tmp), rule)
    sub = "video" if rule.kind == "VIDEO" else "audio"
    key, path = _final_path(sub, meta["ext"])
    try:
        return _store_av_files(tmp, original, rule, meta, key, path)
    except BaseException:
        _remove(path)
        raise


def _store_av_files(tmp, original, rule, meta, key, path) -> Stored:
    args = [ffmpeg_path(), "-v", "error", "-y", "-i", tmp, "-map", "0:v:0?", "-map", "0:a:0?",
            "-c", "copy", "-map_metadata", "-1"]
    if meta["ext"] == "mp4":
        args += ["-movflags", "+faststart", "-f", "mp4"]
    else:
        args += ["-f", "webm"]
    res = _run(args + [path], timeout=120)
    if res.returncode != 0 or not os.path.isfile(path) or os.path.getsize(path) == 0:
        _remove(path)
        raise MediaError(f"This {rule.label.lower()} couldn't be processed. Try exporting it as MP4 (H.264).")
    written = [key]
    poster_key = None
    if rule.kind == "VIDEO":
        poster_key, poster_path = _final_path("poster", "jpg")
        seek = "0.5" if meta["duration_ms"] > 1500 else "0"
        try:
            res = _run([ffmpeg_path(), "-v", "error", "-y", "-ss", seek, "-i", path, "-frames:v", "1",
                        "-vf", "scale='min(720,iw)':-2", "-q:v", "4", poster_path], timeout=60)
        except BaseException:
            _remove(poster_path)
            raise
        if res.returncode == 0 and os.path.isfile(poster_path):
            written.append(poster_key)
        else:
            _remove(poster_path)
            poster_key = None
    mime = ("video/" if rule.kind == "VIDEO" else "audio/") + meta["ext"]
    return Stored(rule.kind, key, mime, os.path.getsize(path), duration_ms=meta["duration_ms"],
                  width=meta.get("width"), height=meta.get("height"), poster_key=poster_key,
                  original_name=original, written=written)


def store_image_bytes(data: bytes, ext: str, original: str = None) -> Stored:
    """Store an image that was already checked (profile_media.read_checked_image)."""
    kind = sniff_image(data[:16])
    if kind is None:
        raise MediaError("This is not a valid image.")
    key, path = _final_path("image", kind)
    with open(path, "wb") as fh:
        fh.write(data)
    return Stored("IMAGE", key, IMAGE_MIME[kind], len(data), original_name=_clean_original_name(original),
                  written=[key])


def open_path(key):
    """Disk path for a stored key, or None if the key isn't one of ours."""
    if not key or ".." in key or key.startswith("/") or "\\" in key:
        return None
    parts = key.split("/")
    if len(parts) != 2 or parts[0] not in ("video", "audio", "image", "document", "poster"):
        return None
    path = os.path.join(_root, *parts)
    return path if os.path.isfile(path) else None


def delete_keys(keys) -> None:
    for key in keys or ():
        path = open_path(key)
        if path:
            _remove(path)


def new_public_key() -> str:
    return uuid.uuid4().hex
