#!/usr/bin/env python3
"""RafiDrive web — private iPhone-Photos-style gallery over the vault.

Security model (worldwide reachable, so layers):
  1. Unguessable hostname (random subdomain) behind Cloudflare Tunnel.
  2. Device token in the first link -> HttpOnly cookie. Without it the
     PIN screen is not even shown (plain 404).
  3. PIN (owner-chosen) with per-IP lockout after 5 failures.
  4. Signed session cookie, CSRF token on every mutation, strict CSP.
The vault itself stays encrypted at rest; Telegram only ever sees
random-named encrypted chunks. Thumbnails live only on Kali (0600 dir)
and are served only to an authenticated session.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from rafidrive import (Drive, LocalBackend, MirrorWorker, TelegramBackend,
                       Vault, decrypt_chunk, mirror_backend_from_secrets,
                       mirror_disabled_status, session_auth_fingerprint)

HOME = Path(os.environ.get("RAFIDRIVE_HOME", Path.home() / ".config/rafidrive"))
PIN_HASH = os.environ.get("RAFIDRIVE_PIN_SHA256", "")
_cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "")
_cred_file = Path(_cred_dir) / "passphrase" if _cred_dir else None
PASSPHRASE = (_cred_file.read_text().strip()
              if _cred_file and _cred_file.exists()
              else os.environ.get("RAFIDRIVE_PASSPHRASE", ""))
SESSION_DAYS = 180  # owner asked not to log in again and again
PORT = int(os.environ.get("RAFIDRIVE_PORT", "8787"))
STATIC = Path(__file__).parent / "static"
THUMBS = HOME / "thumbs"
CACHE = HOME / "cache"
STAGING = HOME / "staging"
for d in (THUMBS, CACHE, STAGING):
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)

IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic", ".heif", ".bmp"}
VIDEO_EXT = {".mp4", ".mov", ".m4v", ".webm", ".mkv", ".avi"}

# Chunked-upload limits, shared by the browser (session+CSRF) and app
# (X-App-Token) lanes. The app is told to send APP_CHUNK_SIZE pieces;
# up to MAX_CHUNK_BYTES is accepted so a client may batch two.
MAX_UPLOAD_BYTES = 64 * 1024**3
APP_CHUNK_SIZE = 8 * 1024 * 1024
MAX_CHUNK_BYTES = 16 * 1024 * 1024
# Abandoned resumable uploads keep a `.part` so the client can resume.
# After this many seconds without a write they are deleted. 0 disables.
STAGING_MAX_AGE = max(0.0, float(os.environ.get(
    "RAFIDRIVE_STAGING_MAX_AGE", str(7 * 24 * 3600))))
# Leave this many free bytes on the staging filesystem before accepting
# another upload init, chunk, or oneshot body.
STAGING_MIN_FREE = max(0, int(os.environ.get(
    "RAFIDRIVE_STAGING_MIN_FREE", str(256 * 1024 * 1024))))
UPLOAD_ID_RE = re.compile(r"[0-9a-f]{24}")
# Staging meta/part updates serialise per upload (striped locks):
# parallel chunk workers of one upload must not lose each other's
# ranges, but unrelated uploads no longer queue behind one global
# lock while a 16MiB chunk is written to disk.
STAGING_STRIPES = [threading.Lock() for _ in range(64)]


def staging_lock(upload_id: str) -> threading.Lock:
    return STAGING_STRIPES[hash(upload_id) % len(STAGING_STRIPES)]


# Preview tiers (long edge, JPEG quality), generated at upload time
# from the staged file — never first generated on a detail view.
# 480 = grid tile (~130 CSS px at retina 3x) and the historical
# /thumb default; 960 = video poster / medium; 1600 = detail view,
# sharper than the phone screen (~1320 device px) so the photo is
# crisp immediately while the original streams in behind it.
# Measured on a photo-like 4032x3024 image: 480/q80 ~50KB,
# 960/q82 ~147KB, 1600/q84 ~305KB.
PREVIEW_TIERS = (480, 960, 1600)
PREVIEW_QUALITY = {480: 80, 960: 82, 1600: 84}
# Streaming lookahead: chunks fetched ahead of the write position.
# Bounds RAM (window x chunk size) and wasted Telegram downloads
# when a player closes an open-ended Range early.
STREAM_WINDOW = max(1, int(os.environ.get("RAFIDRIVE_STREAM_WINDOW", "6")))
PREFETCH_CHUNKS = max(0, int(os.environ.get("RAFIDRIVE_PREFETCH_CHUNKS", "2")))
CACHE_CAP = int(float(os.environ.get("RAFIDRIVE_CACHE_GB", "20")) * 1024**3)


def _swallow(fn, *args):
    try:
        fn(*args)
    except Exception:
        pass


def etag_matches(header: str | None, etag: str) -> bool:
    """If-None-Match: '*', a list, or weak validators all count."""
    if not header:
        return False
    for cand in header.split(","):
        cand = cand.strip()
        if cand == "*" or cand.removeprefix("W/") == etag:
            return True
    return False


def merge_ranges(ranges) -> list[list[int]]:
    """Sorted, coalesced [start, end) ranges (adjacent merged)."""
    out: list[list[int]] = []
    for a, b in sorted((int(a), int(b)) for a, b in ranges or []):
        if b <= a:
            continue
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def covered_bytes(meta: dict) -> int:
    """Bytes provably received, from recorded ranges. Legacy oneshot
    metas carry no ranges but are only written once fully received."""
    ranges = merge_ranges(meta.get("ranges"))
    if ranges:
        return sum(b - a for a, b in ranges)
    size = int(meta.get("size") or 0)
    return size if size and int(meta.get("received") or 0) >= size else 0


def received_ranges(meta: dict) -> list[list[int]]:
    ranges = merge_ranges(meta.get("ranges"))
    size = int(meta.get("size") or 0)
    if not ranges and size and covered_bytes(meta) >= size:
        return [[0, size]]  # legacy oneshot meta, fully received
    return ranges


def staging_space_status(needed: int = 0, staging: Path | None = None) -> dict:
    """Whether staging can accept `needed` more bytes plus the reserve."""
    root = staging or STAGING
    try:
        free = int(shutil.disk_usage(root).free)
    except OSError as e:
        return {"ok": False, "error": "storage unavailable",
                "detail": str(e)[:120]}
    needed = max(0, int(needed or 0))
    reserve = STAGING_MIN_FREE
    if free < needed + reserve:
        return {"ok": False, "error": "insufficient storage",
                "free_bytes": free, "needed_bytes": needed,
                "reserve_bytes": reserve}
    return {"ok": True, "free_bytes": free}


def _staging_job_active(meta: dict | None) -> bool:
    """True while a queued/running job still needs this staged .part."""
    if not meta or STATE is None:
        return False
    job_id = meta.get("job_id")
    if not job_id:
        return False
    job = STATE.jobs.get(job_id) or {}
    return job.get("state") not in (None, "done", "error")


def cleanup_stale_staging(now: float | None = None,
                          max_age: float | None = None,
                          staging: Path | None = None) -> list[str]:
    """Delete abandoned upload `.part` files older than max_age.

    Age is the `.part` mtime, which chunk writes refresh, so an
    in-progress resume is kept. Parts whose encrypt/verify job is
    still running are kept even if the mtime is old. The matching
    `.json` meta is removed with the part. Returns deleted upload ids.
    """
    root = staging or STAGING
    age_limit = STAGING_MAX_AGE if max_age is None else float(max_age)
    if age_limit <= 0:
        return []
    now = time.time() if now is None else float(now)
    removed: list[str] = []
    try:
        parts = list(root.glob("*.part"))
    except OSError:
        return []
    for part in parts:
        upload_id = part.stem
        if not UPLOAD_ID_RE.fullmatch(upload_id):
            continue
        try:
            mtime = part.stat().st_mtime
        except OSError:
            continue
        if now - mtime <= age_limit:
            continue
        meta = None
        meta_p = root / f"{upload_id}.json"
        if meta_p.exists():
            try:
                meta = json.loads(meta_p.read_text())
            except Exception:
                meta = None
        if _staging_job_active(meta):
            continue
        with staging_lock(upload_id):
            try:
                if not part.exists():
                    continue
                if now - part.stat().st_mtime <= age_limit:
                    continue
            except OSError:
                continue
            part.unlink(missing_ok=True)
            meta_p.unlink(missing_ok=True)
            removed.append(upload_id)
    return removed


def sanitize_zip_entry_name(stored_path: str) -> str:
    """Return a zip-slip-safe relative entry name for a stored path.

    Stored vault paths are written into shared folder zips. `..`,
    leading slashes, backslashes, and empty names are rewritten so
    extraction cannot escape the destination directory. Colliding
    names are uniquified by the caller.
    """
    raw = (stored_path or "").replace("\\", "/").replace("\x00", "")
    parts: list[str] = []
    escaped = False
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            else:
                escaped = True
            continue
        parts.append(part)
    if not escaped and parts:
        return "/".join(parts)
    leaf = Path(raw).name.replace("\x00", "")
    if leaf and leaf not in (".", ".."):
        return leaf
    return "unnamed"


def unique_zip_entry_name(stored_path: str, used: set[str]) -> str:
    """Sanitize `stored_path` and avoid collisions inside one zip."""
    name = sanitize_zip_entry_name(stored_path)
    if name not in used:
        used.add(name)
        return name
    i = 2
    while f"{name}__{i}" in used:
        i += 1
    candidate = f"{name}__{i}"
    used.add(candidate)
    return candidate


def kind_of(path: str) -> str:
    ext = Path(path).suffix.lower()
    return "photo" if ext in IMAGE_EXT else "video" if ext in VIDEO_EXT else "file"


def _valid_gps(lat, lon):
    """(lat, lon) rounded for storage, or None when implausible.
    (0, 0) is rejected: cameras write it for 'no fix', and a pin in
    the Gulf of Guinea helps nobody."""
    try:
        lat, lon = float(lat), float(lon)
    except (TypeError, ValueError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    if lat == 0 and lon == 0:
        return None
    return round(lat, 7), round(lon, 7)


def _dms_to_degrees(dms, ref, positive: str, negative: str):
    """EXIF GPS coordinate: (degrees, minutes, seconds) rationals
    plus a hemisphere ref ('N'/'S' or 'E'/'W', sometimes bytes)."""
    try:
        deg, minutes, seconds = (float(v) for v in dms)
    except (TypeError, ValueError):
        return None
    if isinstance(ref, bytes):
        ref = ref.decode("ascii", "ignore")
    ref = str(ref or "").strip("\x00 ").upper()[:1]
    if ref not in (positive, negative):
        return None
    value = deg + minutes / 60 + seconds / 3600
    return -value if ref == negative else value


def _tiff_gps(buf, base: int):
    """GPS from a TIFF header at buf[base:] (the payload after an
    'Exif\\0\\0' marker). Minimal read-only IFD walk: IFD0 ->
    GPSInfo pointer (0x8825) -> GPS IFD tags 1-4. Every offset is
    bounds-checked; any inconsistency returns None."""
    import struct
    try:
        order = bytes(buf[base:base + 2])
        fmt = "<" if order == b"II" else ">" if order == b"MM" else None
        if fmt is None:
            return None

        def u16(off):
            return struct.unpack_from(fmt + "H", buf, base + off)[0]

        def u32(off):
            return struct.unpack_from(fmt + "I", buf, base + off)[0]

        if u16(2) != 42:
            return None

        def entries(ifd_off):
            out = {}
            for i in range(u16(ifd_off)):
                at = ifd_off + 2 + i * 12
                out[u16(at)] = (u16(at + 2), u32(at + 4), at + 8)
            return out

        def ascii_value(entry):
            typ, count, at = entry
            if typ != 2 or count == 0 or count > 64:
                return None
            raw = bytes(buf[base + at:base + at + count]) \
                if count <= 4 else bytes(
                    buf[base + u32(at):base + u32(at) + count])
            return raw.decode("ascii", "ignore")

        def rationals(entry):
            typ, count, at = entry
            if typ != 5 or count != 3:
                return None
            off = u32(at)
            vals = []
            for i in range(3):
                num, den = u32(off + i * 8), u32(off + i * 8 + 4)
                vals.append(num / den if den else 0.0)
            return vals

        gps_ptr = entries(u32(4)).get(0x8825)
        if gps_ptr is None:
            return None
        gps = entries(u32(gps_ptr[2]))
        lat = _dms_to_degrees(rationals(gps[2]), ascii_value(gps[1]),
                              "N", "S")
        lon = _dms_to_degrees(rationals(gps[4]), ascii_value(gps[3]),
                              "E", "W")
        if lat is None or lon is None:
            return None
        return _valid_gps(lat, lon)
    except Exception:
        return None


def _gps_from_embedded_exif(local: Path):
    """Scan for an embedded 'Exif\\0\\0' TIFF blob. This is how
    HEIC carries EXIF (an Exif item inside the ISOBMFF container)
    and Pillow without pillow-heif cannot open HEIC at all, while
    ffprobe does not surface its GPS. mmap keeps RAM flat; the
    size cap keeps a huge video from being scanned end to end
    (videos get GPS from the ffprobe tag below instead)."""
    import mmap
    try:
        if local.stat().st_size > 256 * 1024**2:
            return None
        with open(local, "rb") as fh:
            with mmap.mmap(fh.fileno(), 0,
                           access=mmap.ACCESS_READ) as buf:
                pos = 0
                for _ in range(20):
                    at = buf.find(b"Exif\x00\x00", pos)
                    if at < 0:
                        return None
                    gps = _tiff_gps(buf, at + 6)
                    if gps:
                        return gps
                    pos = at + 6
    except Exception:
        pass
    return None


def extract_gps(local: Path):
    """(lat, lon) from a local original, or None. Pillow EXIF GPS
    IFD first (JPEG/PNG/WebP/TIFF — no new dependency); when Pillow
    cannot even open the file (HEIC without pillow-heif, MOV/MP4
    video), fall back to the embedded-EXIF scan (HEIC) and then
    ffprobe's location tag (ISO 6709, the
    com.apple.quicktime.location.ISO6709 form iPhones write).
    A file Pillow opens but has no GPS IFD truly has no location,
    so no scan/subprocess is spent on it."""
    pillow_opened = False
    try:
        from PIL import Image
        with Image.open(local) as im:
            pillow_opened = True
            gps = im.getexif().get_ifd(0x8825)  # GPSInfo IFD
        if gps:
            lat = _dms_to_degrees(gps.get(2), gps.get(1), "N", "S")
            lon = _dms_to_degrees(gps.get(4), gps.get(3), "E", "W")
            if lat is not None and lon is not None:
                return _valid_gps(lat, lon)
    except Exception:
        pass
    if pillow_opened:
        return None
    gps = _gps_from_embedded_exif(local)
    if gps:
        return gps
    try:
        probe = subprocess.run(
            ["ffprobe", "-v", "quiet", "-print_format", "json",
             "-show_format", "-show_streams", str(local)],
            capture_output=True, text=True, timeout=30)
        data = json.loads(probe.stdout or "{}")
        tag_sets = [data.get("format", {}).get("tags", {})]
        tag_sets += [s.get("tags", {}) for s in data.get("streams", [])]
        for tags in tag_sets:
            for key, value in tags.items():
                if "location" not in key.lower():
                    continue
                # ISO 6709: +33.3100+044.4000+038.000/ (alt optional)
                m = re.match(r"([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)",
                             str(value).strip())
                if m:
                    return _valid_gps(m.group(1), m.group(2))
    except Exception:
        pass
    return None


# ------------------------------------------------------------------ state
class State:
    def __init__(self):
        self.vault = Vault(HOME)
        self.vault.unlock(passphrase=PASSPHRASE)
        if os.environ.get("RAFIDRIVE_LOCAL") or \
                not self.vault.secrets.get("session"):
            # Before Telegram login the site still serves (empty library);
            # uploads land in the local store and stats say "not linked".
            backend = LocalBackend(HOME / "local-store")
        else:
            backend = TelegramBackend(self.vault, pace_seconds=1.0).connect()
        # Manifest pushes coalesce over a short window (bulk uploads
        # otherwise upload the whole manifest per file, twice with
        # verification). flush on SIGTERM closes the window.
        self.drive = Drive(HOME, self.vault, backend, manifest_debounce=
                           float(os.environ.get(
                               "RAFIDRIVE_MANIFEST_DEBOUNCE", "8")))
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        # Second copy on the mirror account (Rafraf): gentle worker,
        # only when mirror secrets exist. Failure to connect must
        # never take the gallery down.
        self.mirror = None
        try:
            mb = mirror_backend_from_secrets(self.vault)
            if mb is not None:
                self.mirror = MirrorWorker(
                    self.drive, mb, HOME,
                    session_fp=session_auth_fingerprint(
                        self.vault.secrets.get("mirror_session")))
                self.mirror.start()
        except Exception as e:
            print(f"mirror disabled: {type(e).__name__}", file=sys.stderr)
        self.meta_db = sqlite3.connect(HOME / "media.sqlite",
                                       check_same_thread=False, timeout=30)
        self.meta_db.execute("PRAGMA journal_mode=WAL")
        self.meta_db.execute("PRAGMA synchronous=NORMAL")
        self.meta_db.execute("PRAGMA busy_timeout=30000")
        self.meta_db.execute(
            "CREATE TABLE IF NOT EXISTS media(sha256 TEXT PRIMARY KEY,"
            "kind TEXT,w INTEGER,h INTEGER,duration REAL,thumb INTEGER,"
            "lat REAL,lon REAL,gps_checked INTEGER)")
        # Map columns for libraries created before GPS existed.
        # gps_checked separates 'checked, no location' from 'never
        # looked', so the optional backfill runs each file once.
        cols = {r[1] for r in self.meta_db.execute(
            "PRAGMA table_info(media)")}
        for col, decl in (("lat", "REAL"), ("lon", "REAL"),
                          ("gps_checked", "INTEGER")):
            if col not in cols:
                self.meta_db.execute(
                    f"ALTER TABLE media ADD COLUMN {col} {decl}")
        self.meta_db.commit()
        for suffix in ("", "-wal", "-shm"):
            p = HOME / f"media.sqlite{suffix}"
            if p.exists():
                os.chmod(p, 0o600)
        # device token: stored hashed; the link carries the raw token once
        token_file = HOME / "device_token.sha256"
        self.device_hash = token_file.read_text().strip() \
            if token_file.exists() else ""
        self.session_key = hashlib.sha256(
            b"rafidrive-session" + self.vault.master).digest()
        self.failures: dict[str, list[float]] = {}
        # Listing response cache: key -> (fingerprint, body, gzip, etag)
        self._listing_cache: dict[tuple, tuple] = {}
        self._folders_cache: dict[tuple, tuple] = {}
        self._listing_lock = threading.Lock()
        # Chunk cache: single-flight downloads + in-memory accounting
        # (trim used to stat+sort the whole cache dir on every miss,
        # and eviction was FIFO by write time, not LRU by use).
        self._cache_lock = threading.Lock()
        self._cache_inflight: dict[str, threading.Event] = {}
        self._cache_errors: dict[str, BaseException] = {}
        self._cache_bytes: int | None = None  # lazy scan on first use
        self._cache_access: dict[str, float] = {}
        # Preview generation single-flight per content hash.
        self._preview_locks: dict[str, threading.Lock] = {}
        self._preview_locks_guard = threading.Lock()

    def add_job(self, job_id: str, job: dict):
        # Jobs are only a status cache; without pruning the dict
        # grows for the whole life of the process.
        self.jobs[job_id] = job
        if len(self.jobs) > 200:
            for old in list(self.jobs)[:-100]:
                if self.jobs[old].get("state") in ("done", "error"):
                    del self.jobs[old]

    # ---- auth helpers
    def check_device(self, raw: str) -> bool:
        return bool(raw) and hmac.compare_digest(
            hashlib.sha256(raw.encode()).hexdigest(), self.device_hash)

    def make_session(self) -> str:
        exp = str(int(time.time()) + SESSION_DAYS * 86400)
        sig = hmac.new(self.session_key, exp.encode(),
                       hashlib.sha256).hexdigest()
        return f"{exp}.{sig}"

    def check_session(self, raw: str) -> bool:
        try:
            exp, sig = raw.split(".", 1)
            if int(exp) < time.time():
                return False
            want = hmac.new(self.session_key, exp.encode(),
                            hashlib.sha256).hexdigest()
            return hmac.compare_digest(sig, want)
        except Exception:
            return False

    def csrf(self, session: str) -> str:
        return hmac.new(self.session_key, ("csrf" + session).encode(),
                        hashlib.sha256).hexdigest()[:32]

    # ---- media metadata / previews
    @staticmethod
    def preview_path(sha: str, width: int = 480) -> Path:
        # 480 keeps the historical name so existing clients/caches
        # and the thumb flag keep meaning exactly what they meant.
        return THUMBS / (f"{sha}.jpg" if width == 480
                         else f"{sha}_{width}.jpg")

    def _preview_lock(self, sha: str) -> threading.Lock:
        with self._preview_locks_guard:
            return self._preview_locks.setdefault(sha, threading.Lock())

    @staticmethod
    def _save_preview(im, sha: str, width: int, icc=None):
        """Resize (never upscale) + mild unsharp + atomic JPEG save.
        Lanczos + unsharp is visibly crisper than the old bicubic
        thumbnail at the same byte size."""
        from PIL import Image, ImageFilter
        tier = im.copy()
        tier.thumbnail((width, width), Image.LANCZOS)
        if tier.size != im.size:
            tier = tier.filter(ImageFilter.UnsharpMask(
                radius=2, percent=60, threshold=2))
        out = State.preview_path(sha, width)
        tmp = THUMBS / f"{sha}_{width}.{secrets.token_hex(6)}.tmp.jpg"
        kw = {"quality": PREVIEW_QUALITY[width]}
        if icc:
            kw["icc_profile"] = icc  # keep Display P3 tagging
        tier.convert("RGB").save(tmp, "JPEG", **kw)
        os.chmod(tmp, 0o600)
        tmp.replace(out)

    def make_previews(self, local: Path, sha: str, kind: str) -> dict:
        """All preview tiers from a local original (the staged upload,
        before it is deleted) so detail views are sharp instantly
        from Kali disk. Cascade: decode once, resize largest first,
        derive smaller tiers from it. Photos get 480/960/1600,
        videos a 480/960 poster. Also refreshes the media row."""
        info = {"kind": kind, "w": None, "h": None, "duration": None,
                "thumb": 0, "lat": None, "lon": None}
        # GPS from the original while it is still local (staged
        # upload or backfill assembly) — the encrypted chunks on
        # Telegram are never re-read for this on the upload path.
        if kind in ("photo", "video"):
            gps = extract_gps(local)
            if gps:
                info["lat"], info["lon"] = gps
        try:
            if kind == "photo":
                self._photo_previews(local, sha, info)
            elif kind == "video":
                self._video_previews(local, sha, info)
        except Exception as e:
            print(f"preview failed {sha[:8]}: {e}", file=sys.stderr)
        info["thumb"] = 1 if self.preview_path(sha).exists() else 0
        with self.lock:
            # Upsert, never REPLACE: a re-run that fails to decode
            # (or finds no GPS this time) must not wipe dimensions
            # or coordinates an earlier run already stored.
            self.meta_db.execute(
                "INSERT INTO media(sha256,kind,w,h,duration,thumb,"
                "lat,lon,gps_checked) VALUES (?,?,?,?,?,?,?,?,1) "
                "ON CONFLICT(sha256) DO UPDATE SET "
                "kind=excluded.kind,"
                "w=COALESCE(excluded.w,media.w),"
                "h=COALESCE(excluded.h,media.h),"
                "duration=COALESCE(excluded.duration,media.duration),"
                "thumb=excluded.thumb,"
                "lat=COALESCE(excluded.lat,media.lat),"
                "lon=COALESCE(excluded.lon,media.lon),"
                "gps_checked=1",
                (sha, info["kind"], info["w"], info["h"],
                 info["duration"], info["thumb"],
                 info["lat"], info["lon"]))
            self.meta_db.commit()
        return info

    # Historical name; upload job and any external caller keep working.
    make_thumb = make_previews

    def _photo_previews(self, local: Path, sha: str, info: dict):
        from PIL import Image, ImageOps
        try:
            with Image.open(local) as im:
                # libjpeg DCT scaling: decode a 12MP JPEG at half
                # size when the largest tier is 1600 — same output
                # sharpness, a fraction of the decode cost.
                im.draft("RGB", (1600, 1600))
                icc = im.info.get("icc_profile")
                im = ImageOps.exif_transpose(im)
                # draft may have shrunk im; true size is in the
                # header only before draft, so re-read it cheaply.
                with Image.open(local) as hdr:
                    w, h = hdr.size
                    orient = hdr.getexif().get(274, 1)
                info["w"], info["h"] = (h, w) if orient in (5, 6, 7, 8) \
                    else (w, h)
                base = im.convert("RGB")
        except Exception:
            # HEIC/HEIF: Pillow without pillow-heif cannot decode
            # iPhone photos; ffmpeg can. Decode once at 1600, then
            # cascade the smaller tiers with Pillow.
            probe = subprocess.run(
                ["ffprobe", "-v", "quiet", "-print_format", "json",
                 "-show_streams", str(local)],
                capture_output=True, text=True, timeout=30)
            for s in json.loads(probe.stdout or "{}").get("streams", []):
                if s.get("codec_type") == "video":
                    w, h = s.get("width"), s.get("height")
                    rot = 0
                    for sd in s.get("side_data_list", []):
                        rot = sd.get("rotation", rot)
                    info["w"], info["h"] = (h, w) if abs(rot) in (90, 270) \
                        else (w, h)
            tmp = THUMBS / f"{sha}.{secrets.token_hex(6)}.src.jpg"
            try:
                subprocess.run(
                    ["ffmpeg", "-y", "-v", "quiet", "-i", str(local),
                     "-frames:v", "1", "-vf", "scale='min(1600,iw)':-2",
                     "-q:v", "3", str(tmp)], timeout=120, check=False)
                if not tmp.exists():
                    return
                with Image.open(tmp) as im:
                    base = ImageOps.exif_transpose(im).convert("RGB")
                icc = None
            finally:
                tmp.unlink(missing_ok=True)
        # Largest first; smaller tiers cascade from the 1600 image
        # (still >3x the 480 target, so no visible quality loss).
        self._save_preview(base, sha, 1600, icc)
        with Image.open(self.preview_path(sha, 1600)) as big:
            big = big.convert("RGB")
            self._save_preview(big, sha, 960, icc)
            self._save_preview(big, sha, 480, icc)

    def _video_previews(self, local: Path, sha: str, info: dict):
        from PIL import Image
        probe = subprocess.run(
            ["ffprobe", "-v", "quiet", "-print_format", "json",
             "-show_streams", "-show_format", str(local)],
            capture_output=True, text=True, timeout=30)
        data = json.loads(probe.stdout or "{}")
        for s in data.get("streams", []):
            if s.get("codec_type") == "video":
                info["w"], info["h"] = s.get("width"), s.get("height")
        info["duration"] = float(
            data.get("format", {}).get("duration") or 0) or None
        tmp = THUMBS / f"{sha}.{secrets.token_hex(6)}.frame.jpg"
        try:
            for seek in ("0.5", "0"):  # sub-0.5s clips have no 0.5s frame
                subprocess.run(
                    ["ffmpeg", "-y", "-v", "quiet", "-ss", seek,
                     "-i", str(local), "-frames:v", "1",
                     "-vf", "scale='min(960,iw)':-2", "-q:v", "3",
                     str(tmp)], timeout=60, check=False)
                if tmp.exists() and tmp.stat().st_size > 0:
                    break
            if not tmp.exists():
                return
            with Image.open(tmp) as im:
                frame = im.convert("RGB")
            self._save_preview(frame, sha, 960)
            self._save_preview(frame, sha, 480)
        finally:
            tmp.unlink(missing_ok=True)

    def _assemble_original(self, row: dict, tmp: Path):
        """Decrypt-assemble a stored original to a local temp file
        (chunk cache first, Telegram if cold). Caller deletes it.
        Shared by preview backfill and GPS backfill."""
        with self.drive.index.lock:
            chunks = self.drive.index.db.execute(
                "SELECT * FROM chunks WHERE file_id=? "
                "ORDER BY idx", (row["id"],)).fetchall()
        with open(tmp, "wb") as out:
            for c in chunks:
                src = self.chunk_path(c["plain_sha"], c["plain_size"])
                with open(src, "rb") as fh:
                    shutil.copyfileobj(fh, out, 1024 * 1024)
        os.chmod(tmp, 0o600)

    def ensure_preview(self, row: dict, width: int) -> Path | None:
        """Preview file for a tier, generating it if missing.
        New uploads already have every tier; this is the backfill
        path for photos uploaded before tiers existed: the original
        is assembled from chunks (cache first, Telegram if cold),
        previews are generated once, then served from disk forever.
        Videos are not backfilled this way (whole-file download for
        a poster) — they fall back to the largest existing tier."""
        sha, kind = row["sha256"], kind_of(row["path"])
        want = self.preview_path(sha, width)
        if want.exists():
            return want
        if kind == "photo" and row["size"] <= 128 * 1024**2:
            with self._preview_lock(sha):
                if want.exists():
                    return want
                tmp = STAGING / f"preview-{secrets.token_hex(8)}.src"
                try:
                    self._assemble_original(row, tmp)
                    self.make_previews(tmp, sha, kind)
                except Exception as e:
                    print(f"preview backfill {sha[:8]}: {e}",
                          file=sys.stderr)
                finally:
                    tmp.unlink(missing_ok=True)
            if want.exists():
                return want
        for tier in sorted(PREVIEW_TIERS, reverse=True):
            if tier <= width and self.preview_path(sha, tier).exists():
                return self.preview_path(sha, tier)
        return self.preview_path(sha) if self.preview_path(sha).exists() \
            else None

    def media_info(self, sha: str, path: str) -> dict:
        return self.media_infos([sha]).get(sha) or {
            "kind": kind_of(path), "w": None, "h": None,
            "duration": None, "thumb": False, "lat": None, "lon": None}

    def media_infos(self, shas) -> dict:
        """Batch media lookup: one query for a whole listing page
        instead of one query (and lock) per file."""
        out = {}
        shas = list(dict.fromkeys(shas))
        for i in range(0, len(shas), 500):
            part = shas[i:i + 500]
            marks = ",".join("?" * len(part))
            with self.lock:
                rows = self.meta_db.execute(
                    "SELECT sha256,kind,w,h,duration,thumb,lat,lon "
                    f"FROM media WHERE sha256 IN ({marks})",
                    part).fetchall()
            for r in rows:
                out[r[0]] = {"kind": r[1], "w": r[2], "h": r[3],
                             "duration": r[4], "thumb": bool(r[5]),
                             "lat": r[6], "lon": r[7]}
        return out

    # ---- listing fingerprint / cache
    def listing_fingerprint(self) -> tuple:
        """Cheap aggregate that changes on every listing-visible
        mutation (new version, delete/restore swap, verify flip,
        media/thumb update), including writes from another process.
        Validates the serialized-listing cache and derives its ETag,
        so a 304 answer costs two aggregate queries, not a rebuild."""
        with self.drive.index.lock:
            f = self.drive.index.db.execute(
                "SELECT COUNT(*), COALESCE(MAX(id),0),"
                " COALESCE(SUM(size),0), COALESCE(SUM(verified*id),0),"
                " COALESCE(SUM(CASE WHEN deleted_at IS NOT NULL"
                "              THEN id ELSE 0 END),0),"
                " COALESCE(MAX(created_at),0) FROM files").fetchone()
        with self.lock:
            m = self.meta_db.execute(
                "SELECT COUNT(*), COALESCE(SUM(thumb),0),"
                " COALESCE(SUM(COALESCE(w,0)+COALESCE(h,0)),0),"
                " COALESCE(SUM(COALESCE(duration,0)),0),"
                " COALESCE(SUM(lat IS NOT NULL),0),"
                " COALESCE(SUM(COALESCE(lat,0)),0),"
                " COALESCE(SUM(COALESCE(lon,0)),0),"
                " COALESCE(SUM(COALESCE(gps_checked,0)),0) FROM media"
            ).fetchone()
        return (tuple(f), tuple(m))

    # ---- chunk cache for streaming
    def _cache_scan_locked(self):
        total = 0
        for f in CACHE.iterdir():
            try:
                st = f.stat()
            except OSError:
                continue
            if f.suffix == ".part":
                if time.time() - st.st_mtime > 3600:
                    f.unlink(missing_ok=True)  # stale writer tmp
                continue
            total += st.st_size
            self._cache_access.setdefault(f.name, st.st_mtime)
        self._cache_bytes = total

    def _cache_account_locked(self, sha: str, size: int):
        if self._cache_bytes is None:
            self._cache_scan_locked()
        else:
            self._cache_bytes += size
        self._cache_access[sha] = time.time()
        if self._cache_bytes > CACHE_CAP:
            self._trim_cache_locked()

    def _trim_cache_locked(self):
        # Rescan for ground truth, evict least-recently-used down to
        # 90% of cap so trims are rare, not per-chunk.
        self._cache_scan_locked()
        if self._cache_bytes <= CACHE_CAP:
            return
        target = int(CACHE_CAP * 0.9)
        entries = []
        for f in CACHE.iterdir():
            if f.suffix == ".part":
                continue
            try:
                entries.append((self._cache_access.get(
                    f.name, f.stat().st_mtime), f.stat().st_size, f))
            except OSError:
                continue
        for _, size, f in sorted(entries):
            if self._cache_bytes <= target:
                break
            try:
                f.unlink()
                self._cache_bytes -= size
                self._cache_access.pop(f.name, None)
            except OSError:
                pass

    def cache_store(self, plain_sha: str, plain: bytes):
        """Warm the streaming cache with plaintext already in hand
        (upload/verify path). Content-addressed and hash-verified by
        the caller, so this can never poison the cache."""
        cached = CACHE / plain_sha
        if cached.exists():
            with self._cache_lock:
                self._cache_access[plain_sha] = time.time()
            return
        tmp = CACHE / f"{plain_sha}.{secrets.token_hex(6)}.part"
        try:
            tmp.write_bytes(plain)
            os.chmod(tmp, 0o600)
            tmp.replace(cached)
        except OSError:
            tmp.unlink(missing_ok=True)
            return
        with self._cache_lock:
            self._cache_account_locked(plain_sha, len(plain))

    def chunk_path(self, plain_sha: str,
                   expected_size: int | None = None) -> Path:
        """Cached plaintext chunk as a file (sendfile-able), fetching
        + decrypting from Telegram on a miss. Single-flight: parallel
        Range requests for one cold chunk share ONE Telegram download
        instead of stampeding it. Cache writes are atomic renames of
        hash-verified plaintext, so a hit needs only a size check,
        not a re-read + re-hash of 16MiB per Range request."""
        cached = CACHE / plain_sha
        while True:
            try:
                st = cached.stat()
                if expected_size is None or st.st_size == expected_size:
                    with self._cache_lock:
                        self._cache_access[plain_sha] = time.time()
                    return cached
                cached.unlink(missing_ok=True)  # torn/foreign file
            except OSError:
                pass
            with self._cache_lock:
                event = self._cache_inflight.get(plain_sha)
                if event is None:
                    event = threading.Event()
                    self._cache_inflight[plain_sha] = event
                    leader = True
                else:
                    leader = False
            if not leader:
                event.wait()
                with self._cache_lock:
                    err = self._cache_errors.pop(plain_sha, None)
                if cached.exists():
                    continue
                if err is not None:
                    raise err
                continue
            try:
                with self.drive.index.lock:
                    store = self.drive.index.db.execute(
                        "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                        (plain_sha,)).fetchone()
                if not store:
                    raise KeyError(plain_sha)
                plain = decrypt_chunk(
                    self.vault.master,
                    self.drive.backend.download(store["msg_id"]),
                    plain_sha)
                tmp = CACHE / f"{plain_sha}.{secrets.token_hex(6)}.part"
                try:
                    tmp.write_bytes(plain)
                    os.chmod(tmp, 0o600)
                    tmp.replace(cached)
                except OSError:
                    tmp.unlink(missing_ok=True)
                    # Disk full etc.: still serve this request from a
                    # private temp copy rather than failing playback.
                    tmp = CACHE / f"{plain_sha}.{secrets.token_hex(6)}.part"
                    tmp.write_bytes(plain)
                    os.chmod(tmp, 0o600)
                    return tmp
                with self._cache_lock:
                    self._cache_account_locked(plain_sha, len(plain))
                return cached
            except BaseException as e:
                with self._cache_lock:
                    self._cache_errors[plain_sha] = e
                raise
            finally:
                with self._cache_lock:
                    self._cache_inflight.pop(plain_sha, None)
                event.set()

    def chunk_plain(self, plain_sha: str) -> bytes:
        return self.chunk_path(plain_sha).read_bytes()

    def prefetch_chunks(self, plain_shas):
        """Warm upcoming chunks in the background (video playback:
        the next Range the player asks for is already local, or
        joins the in-flight download via single-flight)."""
        for sha in plain_shas:
            if not (CACHE / sha).exists():
                threading.Thread(
                    target=lambda s=sha: _swallow(self.chunk_path, s),
                    daemon=True).start()

    def backfill_previews(self):
        """Opt-in (RAFIDRIVE_BACKFILL_PREVIEWS=1): generate missing
        1600px previews for the existing photo library in the
        background, paced so Telegram is not hammered. Off by
        default — first detail view backfills that one photo."""
        with self.drive.index.lock:
            rows = [dict(r) for r in self.drive.index.db.execute(
                "SELECT f.* FROM files f JOIN (SELECT path,"
                " MAX(version) v FROM files GROUP BY path) m"
                " ON f.path=m.path AND f.version=m.v"
                " WHERE f.deleted_at IS NULL")]
        for row in rows:
            if kind_of(row["path"]) == "photo" and not \
                    self.preview_path(row["sha256"], 1600).exists():
                self.ensure_preview(row, 1600)
                time.sleep(1)

    def backfill_gps(self):
        """Opt-in (RAFIDRIVE_BACKFILL_GPS=1): extract GPS for the
        existing library in the background, paced so Telegram is
        not hammered. Each original is assembled once, checked,
        and marked gps_checked — checked-with-no-location files
        are never downloaded again, so leaving the flag on across
        restarts costs one aggregate scan. New uploads get GPS at
        upload time and never reach this path. Size caps match
        preview backfill for photos; videos cap higher but still
        bounded (a multi-GB original is not worth a map pin)."""
        with self.drive.index.lock:
            rows = [dict(r) for r in self.drive.index.db.execute(
                "SELECT f.* FROM files f JOIN (SELECT path,"
                " MAX(version) v FROM files GROUP BY path) m"
                " ON f.path=m.path AND f.version=m.v"
                " WHERE f.deleted_at IS NULL")]
        with self.lock:
            checked = {r[0] for r in self.meta_db.execute(
                "SELECT sha256 FROM media WHERE gps_checked=1")}
        seen = set()
        for row in rows:
            sha, kind = row["sha256"], kind_of(row["path"])
            if sha in checked or sha in seen:
                continue
            seen.add(sha)
            cap = 128 * 1024**2 if kind == "photo" else 256 * 1024**2
            if kind not in ("photo", "video") or row["size"] > cap:
                continue
            tmp = STAGING / f"gps-{secrets.token_hex(8)}.src"
            try:
                with self._preview_lock(sha):
                    self._assemble_original(row, tmp)
                    gps = extract_gps(tmp)
                lat, lon = gps if gps else (None, None)
                thumb = 1 if self.preview_path(sha).exists() else 0
                with self.lock:
                    self.meta_db.execute(
                        "INSERT INTO media(sha256,kind,thumb,lat,lon,"
                        "gps_checked) VALUES (?,?,?,?,?,1) "
                        "ON CONFLICT(sha256) DO UPDATE SET "
                        "lat=COALESCE(excluded.lat,media.lat),"
                        "lon=COALESCE(excluded.lon,media.lon),"
                        "gps_checked=1",
                        (sha, kind, thumb, lat, lon))
                    self.meta_db.commit()
            except Exception as e:
                print(f"gps backfill {sha[:8]}: {e}", file=sys.stderr)
            finally:
                tmp.unlink(missing_ok=True)
            time.sleep(1)

STATE: State | None = None


# ------------------------------------------------------------------ http
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RafiDrive"
    # Per-operation socket timeout: a stalled client must not pin a
    # handler thread forever (slow-loris / dead phone mid-upload).
    timeout = 300
    _response_started = False

    def log_message(self, fmt, *args):  # never log tokens/queries
        pass

    def setup(self):
        super().setup()
        # Small API/thumb responses must not wait on Nagle + delayed
        # ACK (up to ~40ms each through the tunnel).
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP,
                                       socket.TCP_NODELAY, 1)
        except OSError:
            pass

    # ---------- plumbing
    def send_bytes(self, code, body: bytes, ctype="application/json",
                   extra=None):
        extra = dict(extra or {})
        # Gzip text payloads (listings are the big one: ~1.15MB of
        # JSON for 5000 files -> ~79KB). Media bytes never recompress.
        if (len(body) > 1024 and "Content-Encoding" not in extra
                and ctype.startswith(("application/json", "text/",
                                      "application/manifest"))
                and "gzip" in (self.headers.get("Accept-Encoding") or "")):
            body = gzip.compress(body, 6)
            extra["Content-Encoding"] = "gzip"
            extra["Vary"] = "Accept-Encoding"
        self._response_started = True
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Strict-Transport-Security",
                         "max-age=31536000; includeSubDomains")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy",
                         "camera=(), microphone=(), geolocation=(), "
                         "payment=(), usb=()")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, code, obj, extra=None):
        self.send_bytes(code, json.dumps(
            obj, ensure_ascii=False, separators=(",", ":")).encode(),
            extra=extra)

    def send_cached_json(self, body: bytes, gz: bytes, etag: str):
        """Pre-serialized listing body with ETag/304 + gzip. The
        caller validated the fingerprint, so a matching validator
        is answered without rebuilding or resending the listing."""
        headers = {"ETag": etag, "Cache-Control": "private, no-cache",
                   "Vary": "Accept-Encoding"}
        if etag_matches(self.headers.get("If-None-Match"), etag):
            return self.send_bytes(304, b"", extra=headers)
        if "gzip" in (self.headers.get("Accept-Encoding") or ""):
            headers["Content-Encoding"] = "gzip"
            return self.send_bytes(200, gz, extra=headers)
        self.send_bytes(200, body, extra=headers)

    def send_file_slice(self, path: Path, offset: int, count: int):
        """Zero-copy file slice via sendfile (thumb/preview/chunk
        ranges); falls back to buffered copy where unavailable.
        Caller has already sent headers and flushed wfile."""
        with open(path, "rb") as fh:
            sent = 0
            try:
                while sent < count:
                    n = os.sendfile(self.connection.fileno(),
                                    fh.fileno(), offset + sent,
                                    count - sent)
                    if n <= 0:
                        raise OSError("sendfile stalled")
                    sent += n
                return
            except (OSError, AttributeError):
                if sent:
                    raise  # partial body already out; never duplicate
                fh.seek(offset)
                remaining = count
                while remaining > 0:
                    block = fh.read(min(1024 * 1024, remaining))
                    if not block:
                        break
                    self.wfile.write(block)
                    remaining -= len(block)

    def cookies(self) -> dict:
        out = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def body_json(self) -> dict:
        # Browser-lane JSON bodies are tiny; cap them like the app
        # lane instead of reading an unbounded Content-Length.
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > 64 * 1024:
            self.close_connection = True
            raise ValueError("bad body size")
        data = json.loads(self.rfile.read(n) or b"{}")
        if not isinstance(data, dict):
            raise ValueError("bad json")
        return data

    def _drain_small_body(self):
        """Consume a small request body the route does not use, so
        HTTP/1.1 keep-alive does not parse it as the next request."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if 0 < n <= 64 * 1024:
            self.rfile.read(n)
        elif n != 0:
            self.close_connection = True

    def authed(self) -> bool:
        return STATE.check_session(self.cookies().get("rd_session", ""))

    def require_auth(self) -> bool:
        if self.authed():
            return True
        self.send_json(401, {"error": "auth"})
        return False

    def require_csrf(self) -> bool:
        want = STATE.csrf(self.cookies().get("rd_session", ""))
        if hmac.compare_digest(self.headers.get("X-CSRF", ""), want):
            return True
        self.send_json(403, {"error": "csrf"})
        return False

    def send_error(self, code, message=None, explain=None):
        # Never the stdlib HTML error page: clients (AVPlayer, the app)
        # get short JSON for every failure, 501 included.
        try:
            self.send_json(code, {"error": message or "error"})
        except Exception:
            self.close_connection = True

    def do_HEAD(self):
        # AVPlayer / URLSession probe with HEAD before streaming.
        self.do_GET()

    def do_GET(self):
        self._guarded(self._do_GET)

    def do_POST(self):
        self._guarded(self._do_POST)

    def _guarded(self, fn):
        """No route may die with a dropped connection and no answer:
        an unhandled exception becomes a 500 JSON (or a clean close
        if a partial response already went out)."""
        try:
            fn()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception as e:
            print(f"handler error {self.command} "
                  f"{urllib.parse.urlparse(self.path).path}: "
                  f"{type(e).__name__}: {e}", file=sys.stderr)
            self.close_connection = True
            if not self._response_started:
                try:
                    self.send_json(500, {"error": "server error"})
                except Exception:
                    pass

    def _method_not_allowed(self):
        self.send_json(405, {"error": "method not allowed"})

    do_OPTIONS = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_TRACE = _method_not_allowed

    # ---------- routes
    def _do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path
        if path == "/api/app/ping":
            return self.api_app_ping()
        if path == "/api/app/stats":
            return self.api_app_stats()
        if path == "/api/app/upload/status":
            return self.api_app_upload_status(q)
        if path == "/api/app/files":
            return self.api_app_files(q)
        if path == "/api/app/map":
            return self.api_app_map(q)
        m = re.match(r"^/api/app/file/(\d+)/(thumb|content|download)$", path)
        if m:
            return self.api_app_file(int(m.group(1)), m.group(2), q)
        if path == "/api/app/trash":
            return self.api_app_trash(q)
        if path == "/api/app/exists":
            return self.api_app_exists(q)
        m = re.match(r"^/s/([A-Za-z0-9_-]{20,})$", path)
        if m:
            return self.api_share_download(m.group(1))
        if path == "/":
            return self.serve_index(q)
        if path in ("/manifest.webmanifest", "/sw.js", "/icon-180.png",
                    "/icon-512.png", "/app.js", "/app.css"):
            return self.serve_static(path)
        if path == "/api/me":
            if not self.authed():
                return self.send_json(401, {"error": "auth"})
            return self.send_json(200, {
                "csrf": STATE.csrf(self.cookies().get("rd_session", ""))})
        if path == "/api/files":
            return self.api_files(q) if self.require_auth() else None
        if path == "/api/trash":
            return self.api_trash(q) if self.require_auth() else None
        if path == "/api/stats":
            return self.api_stats() if self.require_auth() else None
        m = re.match(r"^/api/file/(\d+)/(thumb|content|download)$", path)
        if m:
            return self.api_file(int(m.group(1)), m.group(2), q) \
                if self.require_auth() else None
        m = re.match(r"^/api/jobs/([\w-]+)$", path)
        if m:
            return self.send_json(200, STATE.jobs.get(
                m.group(1), {"state": "unknown"})) \
                if self.require_auth() else None
        self.send_json(404, {"error": "not found"})

    def _do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/login":
            return self.api_login()
        if path == "/api/upload/oneshot":
            return self.api_upload_oneshot()
        if path == "/api/app/upload/init":
            return self.api_app_upload_init()
        if path == "/api/app/upload/chunk":
            return self.api_app_upload_chunk()
        if path == "/api/app/upload/complete":
            return self.api_app_upload_complete()
        m = re.match(r"^/api/app/file/(\d+)/(delete|restore)$", path)
        if m:
            return self.api_app_delete_restore(int(m.group(1)), m.group(2))
        if path == "/api/app/share":
            return self.api_app_share_create()
        if path == "/api/app/files/batch":
            return self.api_app_batch()
        if not self.require_auth() or not self.require_csrf():
            return
        if path == "/api/upload/init":
            return self.api_upload_init()
        if path == "/api/upload/chunk":
            return self.api_upload_chunk()
        if path == "/api/upload/complete":
            return self.api_upload_complete()
        if path == "/api/files/batch":
            return self.api_batch()
        m = re.match(r"^/api/file/(\d+)/(delete|restore)$", path)
        if m:
            return self.api_delete_restore(int(m.group(1)), m.group(2))
        self.send_json(404, {"error": "not found"})

    # ---------- pages / static
    def serve_index(self, q):
        extra = {}
        token = (q.get("k") or [""])[0]
        if token and STATE.check_device(token):
            extra["Set-Cookie"] = (
                f"rd_device={token}; Path=/; Max-Age={365*86400}; "
                "HttpOnly; Secure; SameSite=Lax")
        has_device = STATE.check_device(
            self.cookies().get("rd_device", "")) or bool(extra)
        if not has_device and not self.authed():
            return self.send_bytes(404, b"not found", "text/plain")
        html = (STATIC / "index.html").read_bytes()
        extra["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' blob: data:; "
            "media-src 'self' blob:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        extra["Cache-Control"] = "no-store"
        self.send_bytes(200, html, "text/html; charset=utf-8", extra)

    _static_cache: dict = {}

    def serve_static(self, path):
        f = STATIC / path.lstrip("/")
        try:
            st = f.stat()
        except OSError:
            return self.send_json(404, {"error": "not found"})
        ctype = {".js": "text/javascript", ".css": "text/css",
                 ".png": "image/png",
                 ".webmanifest": "application/manifest+json"}[f.suffix]
        # In-memory (body, gzip, etag) keyed by mtime+size: no disk
        # read, hash, or recompression per request.
        hit = self._static_cache.get(path)
        if not hit or hit[0] != (st.st_mtime_ns, st.st_size):
            body = f.read_bytes()
            etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
            gz = gzip.compress(body, 6) if f.suffix in (
                ".js", ".css", ".webmanifest") else None
            hit = ((st.st_mtime_ns, st.st_size), body, gz, etag)
            self._static_cache[path] = hit
        _, body, gz, etag = hit
        if etag_matches(self.headers.get("If-None-Match"), etag):
            return self.send_bytes(304, b"", ctype, {"ETag": etag})
        headers = {"Cache-Control": "no-cache", "ETag": etag}
        if gz and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            headers["Content-Encoding"] = "gzip"
            headers["Vary"] = "Accept-Encoding"
            return self.send_bytes(200, gz, ctype, headers)
        self.send_bytes(200, body, ctype, headers)

    # ---------- auth
    def _audit(self, ip: str, ok: bool):
        try:
            with open(HOME / "login-audit.log", "a") as fh:
                fh.write(f"{int(time.time())} {ip} "
                         f"{'ok' if ok else 'fail'}\n")
            os.chmod(HOME / "login-audit.log", 0o600)
        except Exception:
            pass

    def api_login(self):
        if not STATE.check_device(self.cookies().get("rd_device", "")):
            return self.send_json(404, {"error": "not found"})
        ip = self.headers.get("CF-Connecting-IP") or self.client_address[0]
        pin = str(self.body_json().get("pin", ""))
        pin_ok = bool(PIN_HASH) and hmac.compare_digest(
            hashlib.sha256(pin.encode()).hexdigest(), PIN_HASH)
        now = time.time()
        lock_file = HOME / "lockouts.json"

        def save_locks(locks):
            tmp = HOME / f"lockouts.{secrets.token_hex(6)}.tmp"
            tmp.write_text(json.dumps(locks))
            os.chmod(tmp, 0o600)
            tmp.replace(lock_file)

        with STATE.lock:
            try:
                locks = json.loads(lock_file.read_text())
            except Exception:
                locks = {}
            fails = [t for t in locks.get(ip, []) if now - t < 3600]
            if len(fails) >= 5:
                outcome = ("locked", len(fails))
            elif not pin_ok:
                fails.append(now)
                locks[ip] = fails
                save_locks(locks)
                outcome = ("bad", len(fails))
            else:
                locks.pop(ip, None)
                save_locks(locks)
                outcome = ("ok", 0)
        if outcome[0] == "locked":
            self._audit(ip, False)
            return self.send_json(429, {"error": "locked",
                                        "retry_after": 3600})
        if outcome[0] == "bad":
            self._audit(ip, False)
            time.sleep(min(4, outcome[1]))
            return self.send_json(401, {"error": "pin",
                                        "left": max(0, 5 - outcome[1])})
        self._audit(ip, True)
        session = STATE.make_session()
        self.send_json(200, {"ok": True, "csrf": STATE.csrf(session)}, {
            "Set-Cookie": f"rd_session={session}; Path=/; "
                          f"Max-Age={SESSION_DAYS*86400}; HttpOnly; Secure; "
                          "SameSite=Lax"})

    # ---------- listing
    @staticmethod
    def _kind_sql(col="f.path"):
        # Suffix comparison, not 15 LIKEs per row. The length/char
        # guards keep dotfiles (".jpg" alone) as 'file', matching
        # kind_of()/Path.suffix semantics.
        def cond(exts):
            e4 = [e for e in sorted(exts) if len(e) == 4]
            e5 = [e for e in sorted(exts) if len(e) == 5]
            parts = []
            if e4:
                lst = ",".join(f"'{e}'" for e in e4)
                parts.append(
                    f"(length({col})>4 AND substr(lower({col}),-4) "
                    f"IN ({lst}) AND substr({col},-5,1) "
                    f"<> '/')")
            if e5:
                lst = ",".join(f"'{e}'" for e in e5)
                parts.append(
                    f"(length({col})>5 AND substr(lower({col}),-5) "
                    f"IN ({lst}) AND substr({col},-6,1) "
                    f"<> '/')")
            return "(" + " OR ".join(parts) + ")"
        return (f"CASE WHEN {cond(IMAGE_EXT)} THEN 'photo' "
                f"WHEN {cond(VIDEO_EXT)} THEN 'video' ELSE 'file' END")

    @staticmethod
    def _page_params(q):
        """Optional ?limit=&offset= (absent = full list, as before).
        Invalid values are ignored rather than failing old clients."""
        def num(name):
            try:
                return int((q.get(name) or [None])[0])
            except (TypeError, ValueError):
                return None
        limit, offset = num("limit"), num("offset") or 0
        if limit is not None:
            limit = min(5000, max(1, limit))
        return limit, max(0, offset)

    def file_obj(self, row, info=None) -> dict:
        if info is None:
            info = STATE.media_info(row["sha256"], row["path"])
        return {"id": row["id"], "path": row["path"],
                "name": Path(row["path"]).name,
                "folder": str(Path(row["path"]).parent)
                if "/" in row["path"] else "",
                "size": row["size"], "version": row["version"],
                "verified": bool(row["verified"]),
                "mirrored": STATE.drive.file_mirrored(row["id"])
                if STATE.mirror else False,
                "created_at": row["created_at"], **info}

    def _listing_response(self, key, build):
        """Serialized listing from the fingerprint-validated cache.
        build() -> dict runs only on a cache miss; a repeat request
        (filter toggle, app refresh, search backspace) is two
        aggregate queries + a 304 or a cached gzip body."""
        fingerprint = STATE.listing_fingerprint()
        etag = '"' + hashlib.sha256(
            repr((key, fingerprint)).encode()).hexdigest()[:24] + '"'
        with STATE._listing_lock:
            hit = STATE._listing_cache.get(key)
            if hit and hit[0] == fingerprint:
                body, gz = hit[1], hit[2]
                return self.send_cached_json(body, gz, etag)
        if etag_matches(self.headers.get("If-None-Match"), etag):
            return self.send_bytes(304, b"", extra={
                "ETag": etag, "Cache-Control": "private, no-cache",
                "Vary": "Accept-Encoding"})
        body = json.dumps(build(), ensure_ascii=False,
                          separators=(",", ":")).encode()
        gz = gzip.compress(body, 6)
        with STATE._listing_lock:
            if len(STATE._listing_cache) > 32:
                STATE._listing_cache.clear()
            STATE._listing_cache[key] = (fingerprint, body, gz)
        self.send_cached_json(body, gz, etag)

    def api_files(self, q):
        filt = (q.get("filter") or ["all"])[0]
        query = (q.get("q") or [""])[0].lower()
        limit, offset = self._page_params(q)
        key = ("files", filt, query, limit, offset)

        def build():
            where = ["f.deleted_at IS NULL"]
            args: list = []
            kind_filter = {"photos": "photo", "videos": "video",
                           "files": "file"}.get(filt)
            if kind_filter:
                where.append(f"{self._kind_sql()} = ?")
                args.append(kind_filter)
            if query:
                esc = query.replace("\\", "\\\\").replace("%", "\\%") \
                    .replace("_", "\\_")
                where.append("lower(f.path) LIKE ? ESCAPE '\\'")
                args.append(f"%{esc}%")
            base = ("FROM files f JOIN (SELECT path, MAX(version) v "
                    "FROM files GROUP BY path) m "
                    "ON f.path=m.path AND f.version=m.v WHERE "
                    + " AND ".join(where))
            # total+folders cover the whole filtered set even for a
            # single page; cache them per fingerprint so paging
            # through a big library does not rescan every path.
            fp = STATE.listing_fingerprint()
            fkey = ("folders", filt, query)
            with STATE._listing_lock:
                fhit = STATE._folders_cache.get(fkey)
            if fhit and fhit[0] == fp:
                total, folders = fhit[1], fhit[2]
                paths = None
            else:
                with STATE.drive.index.lock:
                    total = STATE.drive.index.db.execute(
                        f"SELECT COUNT(*) {base}", args).fetchone()[0]
                    paths = [r[0] for r in STATE.drive.index.db.execute(
                        f"SELECT f.path {base}", args)]
                folders = sorted({str(Path(p).parent) for p in paths
                                  if "/" in p})
                with STATE._listing_lock:
                    if len(STATE._folders_cache) > 32:
                        STATE._folders_cache.clear()
                    STATE._folders_cache[fkey] = (fp, total, folders)
            sql = (f"SELECT f.* {base} "
                   "ORDER BY f.created_at DESC, f.id DESC")
            page_args = list(args)
            if limit is not None:
                sql += " LIMIT ? OFFSET ?"
                page_args += [limit, offset]
            with STATE.drive.index.lock:
                rows = [dict(r) for r in STATE.drive.index.db.execute(
                    sql, page_args)]
            infos = STATE.media_infos([r["sha256"] for r in rows])
            out = []
            for r in rows:
                info = infos.get(r["sha256"]) or {
                    "kind": kind_of(r["path"]), "w": None, "h": None,
                    "duration": None, "thumb": False,
                    "lat": None, "lon": None}
                out.append(self.file_obj(r, info))
            next_offset = offset + len(out) if limit is not None \
                and offset + len(out) < total else None
            return {"files": out, "folders": folders, "total": total,
                    "limit": limit, "offset": offset,
                    "next_offset": next_offset}
        self._listing_response(key, build)

    def api_trash(self, q=None):
        limit, offset = self._page_params(q or {})
        key = ("trash", limit, offset)

        def build():
            with STATE.drive.index.lock:
                total = STATE.drive.index.db.execute(
                    "SELECT COUNT(*) FROM files "
                    "WHERE deleted_at IS NOT NULL").fetchone()[0]
                sql = ("SELECT * FROM files WHERE deleted_at IS NOT NULL "
                       "ORDER BY deleted_at DESC, id DESC")
                args: list = []
                if limit is not None:
                    sql += " LIMIT ? OFFSET ?"
                    args = [limit, offset]
                rows = [dict(r) for r in
                        STATE.drive.index.db.execute(sql, args)]
            infos = STATE.media_infos([r["sha256"] for r in rows])
            out = [self.file_obj(r, infos.get(r["sha256"]) or {
                "kind": kind_of(r["path"]), "w": None, "h": None,
                "duration": None, "thumb": False,
                    "lat": None, "lon": None}) for r in rows]
            next_offset = offset + len(out) if limit is not None \
                and offset + len(out) < total else None
            return {"files": out, "total": total, "limit": limit,
                    "offset": offset, "next_offset": next_offset}
        self._listing_response(key, build)

    def api_stats(self):
        # One aggregate query instead of loading every row to count
        # kinds in Python.
        with STATE.drive.index.lock:
            row = STATE.drive.index.db.execute(
                "SELECT COUNT(*), COALESCE(SUM(f.size),0),"
                f" COALESCE(SUM({self._kind_sql()}='photo'),0),"
                f" COALESCE(SUM({self._kind_sql()}='video'),0),"
                f" COALESCE(SUM({self._kind_sql()}='file'),0) "
                "FROM files f JOIN (SELECT path, MAX(version) v "
                "FROM files GROUP BY path) m "
                "ON f.path=m.path AND f.version=m.v "
                "WHERE f.deleted_at IS NULL").fetchone()
        self.send_json(200, {
            "files": row[0], "bytes": row[1], "photo": row[2],
            "video": row[3], "file": row[4],
            "telegram": bool(STATE.vault.secrets.get("channel_id")),
            "mirror": STATE.mirror.status() if STATE.mirror
            else mirror_disabled_status(STATE.vault)})

    # ---------- file content
    def api_file(self, file_id: int, what: str, q=None,
                 cacheable: bool = True):
        q = q or {}
        with STATE.drive.index.lock:
            row = STATE.drive.index.db.execute(
                "SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if not row:
            return self.send_json(404, {"error": "not found"})
        row = dict(row)
        if what == "thumb":
            return self._serve_preview(row, q)
        with STATE.drive.index.lock:
            chunks = [dict(c) for c in STATE.drive.index.db.execute(
                "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
                (file_id,))]
        total = row["size"]
        # Content is immutable per file id (a new version is a new
        # id), so its SHA-256 is a perfect validator and clients may
        # keep it: reopening a photo/video is then local, with no
        # Telegram round trip. Share links opt out (cacheable=False)
        # so expiry still means expiry.
        etag = f'"{row["sha256"]}"'
        range_h = self.headers.get("Range", "")
        if cacheable and not range_h and etag_matches(
                self.headers.get("If-None-Match"), etag):
            return self.send_bytes(304, b"", extra={
                "ETag": etag,
                "Cache-Control": "private, max-age=31536000, immutable"})
        ctype = {".heic": "image/heic", ".heif": "image/heif",
                 ".mov": "video/quicktime", ".m4v": "video/x-m4v",
                 ".mkv": "video/x-matroska"}.get(
                     Path(row["path"]).suffix.lower()) or \
            mimetypes.guess_type(row["path"])[0] or \
            "application/octet-stream"
        start, end = 0, total - 1
        m = re.match(r"bytes=(\d*)-(\d*)", range_h)
        if m and self.headers.get("If-Range") not in (None, etag):
            m = None  # stale validator: send the whole current file
        if m and total:
            if m.group(1):
                start = int(m.group(1))
                if m.group(2):
                    end = min(int(m.group(2)), total - 1)
            elif m.group(2):  # suffix range: last N bytes
                start = max(0, total - int(m.group(2)))
            if start > end:
                return self.send_bytes(416, b"", extra={
                    "Content-Range": f"bytes */{total}"})
        length = max(0, end - start + 1) if total else 0
        self._response_started = True
        self.send_response(206 if m else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", etag)
        if m:
            self.send_header("Content-Range",
                             f"bytes {start}-{end}/{total}")
        if what == "download":
            name = urllib.parse.quote(Path(row["path"]).name)
            self.send_header("Content-Disposition",
                             f"attachment; filename*=UTF-8''{name}")
        self.send_header("Cache-Control",
                         "private, max-age=31536000, immutable"
                         if cacheable else "private, no-store")
        self.send_header("Content-Security-Policy", "sandbox")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.flush()
        # Chunk plan with absolute positions.
        plan, pos = [], 0
        for c in chunks:
            plan.append((c, pos))
            pos += c["plain_size"]
        needed = [(c, p) for c, p in plan
                  if p + c["plain_size"] > start and p <= end]
        if self.command == "HEAD":
            # Player probe: warm the first chunk so the following
            # GET starts from local disk. Never fetch a body for HEAD.
            if what == "content" and needed and \
                    kind_of(row["path"]) in ("video", "photo"):
                STATE.prefetch_chunks([needed[0][0]["plain_sha"]])
            return
        # Bounded lookahead window of chunk fetches, written in
        # order via sendfile slices of the cache files: a small
        # Range no longer reads/decrypts/copies a whole 16MiB chunk
        # in RAM, and an open-ended video Range closed early wastes
        # at most STREAM_WINDOW chunk downloads, not the whole file.
        from concurrent.futures import ThreadPoolExecutor
        try:
            with ThreadPoolExecutor(max_workers=STREAM_WINDOW) as pool:
                futures = [pool.submit(STATE.chunk_path,
                                       c["plain_sha"], c["plain_size"])
                           for c, _ in needed[:STREAM_WINDOW]]
                for i, (c, cpos) in enumerate(needed):
                    path = futures[i].result()
                    if i + STREAM_WINDOW < len(needed):
                        nxt = needed[i + STREAM_WINDOW][0]
                        futures.append(pool.submit(
                            STATE.chunk_path, nxt["plain_sha"],
                            nxt["plain_size"]))
                    lo = max(0, start - cpos)
                    hi = min(c["plain_size"], end - cpos + 1)
                    if hi > lo:
                        self.send_file_slice(path, lo, hi - lo)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
            return
        except Exception as e:
            # Headers (with Content-Length) already sent: the only
            # honest move is closing so the client sees truncation
            # instead of waiting for bytes that will never come.
            print(f"stream error file {file_id}: {e}", file=sys.stderr)
            self.close_connection = True
            return
        # Sequential playback: warm the chunks after this Range so
        # the player's next request hits local disk (or joins the
        # in-flight download). Photos are single-chunk in practice.
        if what == "content" and PREFETCH_CHUNKS and \
                kind_of(row["path"]) == "video" and needed:
            last_idx = chunks.index(needed[-1][0]) \
                if needed[-1][0] in chunks else -1
            upcoming = [c["plain_sha"] for c in
                        chunks[last_idx + 1:
                               last_idx + 1 + PREFETCH_CHUNKS]]
            STATE.prefetch_chunks(upcoming)

    def _serve_preview(self, row: dict, q):
        """GET thumb[?w=480|960|1600]. Default is the historical
        480px grid thumb; w=1600 is the sharp detail preview.
        Content-addressed name -> strong ETag + immutable caching,
        so the app/browser keeps previews and revalidates for free."""
        try:
            width = int((q.get("w") or [480])[0])
        except (TypeError, ValueError):
            width = 480
        if width not in PREVIEW_TIERS:
            width = min(PREVIEW_TIERS, key=lambda t: abs(t - width))
        path = STATE.ensure_preview(row, width)
        if path is None:
            return self.send_json(404, {"error": "no thumb"})
        # ETag reflects the tier actually served (fallback included).
        served = 480 if path.name == f"{row['sha256']}.jpg" else int(
            path.stem.rsplit("_", 1)[1])
        etag = f'"{row["sha256"]}-{served}"'
        headers = {"ETag": etag,
                   "Cache-Control": "private, max-age=31536000, immutable"}
        if etag_matches(self.headers.get("If-None-Match"), etag):
            return self.send_bytes(304, b"", "image/jpeg", headers)
        try:
            size = path.stat().st_size
        except OSError:
            return self.send_json(404, {"error": "no thumb"})
        self._response_started = True
        self.send_response(200)
        self.send_header("Content-Type", "image/jpeg")
        self.send_header("Content-Length", str(size))
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.flush()
        if self.command != "HEAD":
            try:
                self.send_file_slice(path, 0, size)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True

    def api_delete_restore(self, file_id: int, action: str):
        self._drain_small_body()
        with STATE.drive.index.lock:
            row = STATE.drive.index.db.execute(
                "SELECT path FROM files WHERE id=?",
                (file_id,)).fetchone()
        if not row:
            return self.send_json(404, {"error": "not found"})
        with STATE.lock:
            if action == "delete":
                STATE.drive.rm(row["path"])
            else:
                STATE.drive.restore(row["path"])
        self.send_json(200, {"ok": True})

    def _batch_delete_restore(self, data: dict):
        """{action: delete|restore, ids: [...]} in one request, one
        transaction, one manifest push — replacing the client loop
        of per-file requests (each with its own paced manifest
        upload). Unknown ids are skipped; done = actually changed."""
        action = data.get("action")
        ids = data.get("ids")
        if action not in ("delete", "restore") or \
                not isinstance(ids, list) or len(ids) > 1000 or \
                not all(isinstance(i, int) and not isinstance(i, bool)
                        for i in ids):
            return self.send_json(400, {"error": "action/ids"})
        with STATE.drive.index.lock:
            marks = ",".join("?" * len(ids)) or "NULL"
            rows = STATE.drive.index.db.execute(
                f"SELECT path FROM files WHERE id IN ({marks})",
                ids).fetchall() if ids else []
        paths = [r["path"] for r in rows]
        with STATE.lock:
            done = STATE.drive.rm_many(paths) if action == "delete" \
                else STATE.drive.restore_many(paths)
        self.send_json(200, {"ok": True, "done": done})

    def api_batch(self):
        self._batch_delete_restore(self.body_json())

    # ---------- app-token auth (oneshot + /api/app/*)
    def _require_app_token(self) -> str | None:
        """X-App-Token against its SHA256 on disk. Failure is a plain
        404 after a delay, audited — the endpoint does not exist for
        anyone without the token. Returns the client IP on success."""
        ip = self.headers.get("CF-Connecting-IP") or self.client_address[0]
        token = self.headers.get("X-App-Token", "")
        token_file = HOME / "app-token.sha256"
        ok = False
        if token and token_file.exists():
            ok = hmac.compare_digest(
                hashlib.sha256(token.encode()).hexdigest(),
                token_file.read_text().strip())
        if not ok:
            self._audit(ip, False)
            time.sleep(2)
            # Drain a small body (init/complete JSON) so the 404 is
            # delivered cleanly; a large unread body means the
            # connection must not be reused for the next request.
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if 0 < n <= 1024 * 1024:
                self.rfile.read(n)
            elif n != 0:
                self.close_connection = True
            self.send_json(404, {"error": "not found"})
            return None
        return ip

    def api_app_ping(self):
        """LAN discovery for the app: only answers with a valid token."""
        if self._require_app_token() is not None:
            self.send_json(200, {"ok": True})

    # ---------- upload (resumable chunks from the phone)
    def api_upload_oneshot(self):
        """One-shot upload for iOS Shortcuts share sheet: select photos
        in Apple Photos -> Share -> RafiDrive shortcut -> here.
        Auth is a separate long app token (hashed on disk), same
        lockout discipline as PIN login."""
        ip = self._require_app_token()
        if ip is None:
            return
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        name = Path((q.get("name") or ["file"])[0]).name or "file"
        folder = (q.get("folder") or ["من الصور"])[0].strip(" /")
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > 2 * 1024**3:
            self.close_connection = True
            return self.send_json(413, {"error": "bad size"})
        space = staging_space_status(n)
        if not space["ok"]:
            self.close_connection = True
            return self.send_json(507, space)
        upload_id = secrets.token_hex(12)
        part = STAGING / f"{upload_id}.part"
        remaining = n
        with open(part, "wb") as fh:
            while remaining > 0:
                block = self.rfile.read(min(1024 * 1024, remaining))
                if not block:
                    break
                fh.write(block)
                remaining -= len(block)
        if remaining:
            part.unlink(missing_ok=True)
            return self.send_json(400, {"error": "incomplete"})
        os.chmod(part, 0o600)
        job_id = secrets.token_hex(8)
        meta = {"name": name, "folder": folder, "size": n,
                "received": n, "ranges": [[0, n]], "job_id": job_id}
        self._write_meta(upload_id, meta)
        STATE.add_job(job_id, {"state": "queued", "name": name,
                               "progress": 0})
        threading.Thread(target=self._run_job,
                         args=(job_id, part, meta), daemon=True).start()
        self._audit(ip, True)
        return self.send_json(200, {"ok": True, "job_id": job_id,
                                    "name": name})

    # ---------- chunked upload core (browser session + app token)
    @staticmethod
    def _write_meta(upload_id: str, meta: dict):
        tmp = STAGING / f"{upload_id}.json.tmp"
        tmp.write_text(json.dumps(meta))
        os.chmod(tmp, 0o600)
        tmp.replace(STAGING / f"{upload_id}.json")

    @staticmethod
    def _load_meta(upload_id: str):
        """Staging meta dict or None — bad id, unknown, or corrupt.
        Meta outlives the .part as a tombstone after verification,
        so a repeated complete/status still resolves."""
        if not UPLOAD_ID_RE.fullmatch(upload_id or ""):
            return None
        meta_p = STAGING / f"{upload_id}.json"
        if not meta_p.exists():
            return None
        try:
            return json.loads(meta_p.read_text())
        except Exception:
            return None

    @classmethod
    def _load_upload(cls, upload_id: str):
        """(part, meta) or None when the staged data is not there."""
        meta = cls._load_meta(upload_id)
        part = STAGING / f"{upload_id}.part"
        if meta is None or not part.exists():
            return None
        return part, meta

    def _parse_init(self, data: dict):
        """(name, folder, size) or None after sending the error."""
        name = Path(str(data.get("name", "file"))).name
        folder = re.sub(r"[^\w\-/ ]", "", str(data.get("folder", "")),
                        flags=re.UNICODE).strip("/")
        raw = data.get("size", 0)
        if not name:
            self.send_json(400, {"error": "bad name"})
            return None
        if isinstance(raw, bool) or not isinstance(raw, (int, float)) \
                or int(raw) != raw:
            self.send_json(400, {"error": "bad size"})
            return None
        size = int(raw)
        if size < 0 or size > MAX_UPLOAD_BYTES:
            self.send_json(413, {"error": "too large"})
            return None
        space = staging_space_status(size)
        if not space["ok"]:
            self.send_json(507, space)
            return None
        return name, folder, size

    def _create_upload(self, name: str, folder: str, size: int) -> str:
        upload_id = secrets.token_hex(12)
        meta = {"name": name, "folder": folder, "size": size,
                "received": 0, "ranges": [], "created": time.time()}
        part = STAGING / f"{upload_id}.part"
        part.write_bytes(b"")
        os.chmod(part, 0o600)
        self._write_meta(upload_id, meta)
        return upload_id

    def _body_json_capped(self, cap: int = 64 * 1024):
        """JSON object body for app endpoints, or None after sending
        the error. Init/complete bodies are tiny; cap them."""
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > cap:
            self.close_connection = True
            self.send_json(413, {"error": "bad body"})
            return None
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            self.send_json(400, {"error": "bad json"})
            return None
        if not isinstance(data, dict):
            self.send_json(400, {"error": "bad json"})
            return None
        return data

    def _receive_chunk(self):
        """Shared chunk receiver; caller has already authenticated
        (session+CSRF or app token). Headers: X-Upload-Id, X-Offset;
        raw body up to MAX_CHUNK_BYTES, must lie within the declared
        size. Records merged ranges so status/resume can find gaps."""
        upload_id = self.headers.get("X-Upload-Id", "")
        try:
            offset = int(self.headers.get("X-Offset") or 0)
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            offset, n = -1, -1

        def reject(code, obj):
            # Drain a within-limit body so the error is delivered
            # cleanly; an over-limit body is never read and the
            # connection must not be reused.
            if 0 < n <= MAX_CHUNK_BYTES:
                self.rfile.read(n)
            elif n != 0:
                self.close_connection = True
            return self.send_json(code, obj)

        if not UPLOAD_ID_RE.fullmatch(upload_id):
            return reject(400, {"error": "bad id"})
        if offset < 0 or n < 0 or n > MAX_CHUNK_BYTES:
            return reject(413, {"error": "bad chunk"})
        with staging_lock(upload_id):
            loaded = self._load_upload(upload_id)
            size = int(loaded[1].get("size") or 0) if loaded else None
        if size is None:  # reject drains the body; keep it lock-free
            return reject(404, {"error": "unknown upload"})
        if offset > size or offset + n > size:
            return reject(400, {"error": "out of range", "size": size})
        space = staging_space_status(n)
        if not space["ok"]:
            return reject(507, space)
        data = self.rfile.read(n) if n else b""
        if len(data) < n:
            return reject(400, {"error": "incomplete chunk"})
        with staging_lock(upload_id):
            loaded = self._load_upload(upload_id)
            if loaded is None:
                return self.send_json(404, {"error": "unknown upload"})
            part, meta = loaded
            job_id = meta.get("job_id")
            if job_id and STATE.jobs.get(job_id, {}).get("state") \
                    != "error":
                return self.send_json(409, {"error": "already completed",
                                            "job_id": job_id})
            if data:
                try:
                    with open(part, "r+b") as fh:
                        fh.seek(offset)
                        fh.write(data)
                except OSError:
                    # Verify thread deleted staging after completion;
                    # answer instead of dropping the connection.
                    return self.send_json(409, {
                        "error": "already completed",
                        "job_id": meta.get("job_id")})
                meta["received"] = max(int(meta.get("received") or 0),
                                       offset + len(data))
                meta["ranges"] = merge_ranges(
                    list(meta.get("ranges") or [])
                    + [[offset, offset + len(data)]])
                self._write_meta(upload_id, meta)
            ranges = received_ranges(meta)
            received = int(meta.get("received") or 0)
        self.send_json(200, {"received": received,
                             "received_ranges": ranges})

    def _complete_upload(self, upload_id: str):
        """Shared completion: full coverage with no gaps, then the
        usual encrypt/verify job. Idempotent — a repeat call returns
        the same job instead of uploading a second version."""
        if not UPLOAD_ID_RE.fullmatch(upload_id or ""):
            return self.send_json(400, {"error": "bad id"})
        with staging_lock(upload_id):
            loaded = self._load_upload(upload_id)
            if loaded is None:
                meta = self._load_meta(upload_id)
                if meta and meta.get("job_id"):
                    # already completed and verified; staging data
                    # is gone but the job id still resolves
                    return self.send_json(200,
                                          {"job_id": meta["job_id"]})
                return self.send_json(404, {"error": "unknown upload"})
            part, meta = loaded
            job_id = meta.get("job_id")
            if job_id and STATE.jobs.get(job_id, {}).get("state") \
                    != "error":
                return self.send_json(200, {"job_id": job_id})
            size = int(meta.get("size") or 0)
            ranges = received_ranges(meta)
            covered = 0
            for a, b in ranges:
                if a > covered:
                    return self.send_json(409, {
                        "error": "gap", "at": covered,
                        "received_ranges": ranges})
                covered = max(covered, b)
            if covered < size:
                return self.send_json(409, {
                    "error": "incomplete", "received": covered,
                    "received_ranges": ranges})
            if part.stat().st_size != size:
                return self.send_json(409, {
                    "error": "incomplete",
                    "received": part.stat().st_size,
                    "received_ranges": ranges})
            job_id = secrets.token_hex(8)
            meta["job_id"] = job_id
            self._write_meta(upload_id, meta)
            STATE.add_job(job_id, {"state": "queued",
                                   "name": meta["name"], "progress": 0})
        threading.Thread(target=self._run_job,
                         args=(job_id, part, meta), daemon=True).start()
        self.send_json(200, {"job_id": job_id})

    # ---------- browser chunked upload (session + CSRF)
    def api_upload_init(self):
        if not os.environ.get("RAFIDRIVE_LOCAL") and \
                not STATE.vault.secrets.get("channel_id"):
            return self.send_json(409, {"error": "telegram not linked yet"})
        parsed = self._parse_init(self.body_json())
        if parsed is None:
            return
        upload_id = self._create_upload(*parsed)
        self.send_json(200, {"upload_id": upload_id})

    def api_upload_chunk(self):
        self._receive_chunk()

    def api_upload_complete(self):
        self._complete_upload(str(self.body_json().get("upload_id", "")))

    # ---------- app chunked upload (X-App-Token, resumable)
    def api_app_stats(self):
        # Same payload as /api/stats, app-token lane for the iOS home card.
        if self._require_app_token() is None:
            return
        self.api_stats()

    def api_app_files(self, q):
        # Same payload as /api/files (?filter=all|photos|videos|files&q=),
        # app-token lane for the in-app gallery.
        if self._require_app_token() is None:
            return
        self.api_files(q)

    def api_app_map(self, q):
        """Files that carry GPS coordinates, app-token lane for the
        in-app map. Same file objects as /api/app/files (lat/lon
        included), latest version only, trash excluded. The media
        table lives in its own sqlite file, so coordinates are
        joined in Python: one indexed lookup of located hashes,
        then batched IN queries against the index."""
        if self._require_app_token() is None:
            return
        limit, offset = self._page_params(q)
        limit = min(limit or 10000, 10000)
        key = ("map", limit, offset)

        def build():
            with STATE.lock:
                located = [r[0] for r in STATE.meta_db.execute(
                    "SELECT sha256 FROM media WHERE lat IS NOT NULL "
                    "AND lon IS NOT NULL")]
            rows = []
            for i in range(0, len(located), 500):
                part = located[i:i + 500]
                marks = ",".join("?" * len(part))
                with STATE.drive.index.lock:
                    rows += [dict(r) for r in
                             STATE.drive.index.db.execute(
                                 "SELECT f.* FROM files f JOIN "
                                 "(SELECT path, MAX(version) v FROM "
                                 "files GROUP BY path) m "
                                 "ON f.path=m.path AND f.version=m.v "
                                 "WHERE f.deleted_at IS NULL "
                                 f"AND f.sha256 IN ({marks})", part)]
            rows.sort(key=lambda r: (r["created_at"], r["id"]),
                      reverse=True)
            total = len(rows)
            page = rows[offset:offset + limit]
            infos = STATE.media_infos([r["sha256"] for r in page])
            out = [self.file_obj(r, infos.get(r["sha256"]))
                   for r in page]
            next_offset = offset + len(out) \
                if offset + len(out) < total else None
            return {"files": out, "total": total, "limit": limit,
                    "offset": offset, "next_offset": next_offset}
        self._listing_response(key, build)

    def api_app_file(self, file_id: int, what: str, q=None):
        # thumb[?w=] / content (Range) / download, app-token lane.
        if self._require_app_token() is None:
            return
        self.api_file(file_id, what, q)

    def api_app_trash(self, q=None):
        # Same payload as /api/trash, app-token lane for the app trash tab.
        if self._require_app_token() is None:
            return
        self.api_trash(q)

    def api_app_batch(self):
        # Batch delete/restore, app-token lane (see _batch_delete_restore).
        if self._require_app_token() is None:
            return
        data = self._body_json_capped()
        if data is not None:
            self._batch_delete_restore(data)

    def api_app_delete_restore(self, file_id: int, action: str):
        # Tombstone delete / restore, app-token lane.
        if self._require_app_token() is None:
            return
        self.api_delete_restore(file_id, action)

    def api_app_exists(self, q):
        # Dedup probe before upload: content hash already in the vault?
        if self._require_app_token() is None:
            return
        digest = (q.get("hash") or [""])[0].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            return self.send_json(400, {"error": "hash"})
        with STATE.drive.index.lock:
            row = STATE.drive.index.db.execute(
                "SELECT 1 FROM files WHERE sha256=? AND deleted_at "
                "IS NULL AND verified=1 LIMIT 1", (digest,)).fetchone()
        self.send_json(200, {"exists": bool(row)})

    # ---------- expiring share links
    # Token is random, only its SHA256 is stored (shares.json, 0600).
    # GET /s/<token> downloads that one file until expiry; no other
    # route opens. Creation needs the app token.
    def _shares(self) -> dict:
        path = HOME / "shares.json"
        try:
            return json.loads(path.read_text())
        except (OSError, ValueError):
            return {}

    def _save_shares(self, shares: dict):
        path = HOME / "shares.json"
        now = time.time()
        shares = {k: v for k, v in shares.items()
                  if v.get("expires", 0) > now}
        # Atomic: a torn write used to lose every share link, and a
        # concurrent reader saw {} and answered 404.
        tmp = HOME / f"shares.{secrets.token_hex(6)}.tmp"
        tmp.write_text(json.dumps(shares))
        os.chmod(tmp, 0o600)
        tmp.replace(path)

    def api_app_share_create(self):
        if self._require_app_token() is None:
            return
        data = self._body_json_capped()
        if data is None:
            return
        try:
            hours = min(24 * 30, max(1, int(data.get("hours") or 24)))
        except (TypeError, ValueError):
            return self.send_json(400, {"error": "hours"})
        folder = str(data.get("folder") or "")
        entry = {"expires": time.time() + hours * 3600}
        if folder:
            esc = folder.replace("\\", "\\\\").replace("%", "\\%") \
                .replace("_", "\\_")
            with STATE.drive.index.lock:
                rows = STATE.drive.index.db.execute(
                    "SELECT COUNT(*) FROM files WHERE deleted_at IS NULL "
                    "AND path LIKE ? ESCAPE '\\'",
                    (esc + "/%",)).fetchone()
            if not rows or not rows[0]:
                return self.send_json(404, {"error": "not found"})
            entry["folder"] = folder
        else:
            try:
                file_id = int(data.get("file_id"))
            except (TypeError, ValueError):
                return self.send_json(400, {"error": "file_id/folder"})
            with STATE.drive.index.lock:
                row = STATE.drive.index.db.execute(
                    "SELECT id FROM files WHERE id=? "
                    "AND deleted_at IS NULL", (file_id,)).fetchone()
            if not row:
                return self.send_json(404, {"error": "not found"})
            entry["file_id"] = file_id
        token = secrets.token_urlsafe(32)
        expires = entry["expires"]
        with STATE.lock:
            shares = self._shares()
            shares[hashlib.sha256(token.encode()).hexdigest()] = entry
            self._save_shares(shares)
        self.send_json(200, {"path": f"/s/{token}", "expires": expires})

    def api_share_download(self, token: str):
        digest = hashlib.sha256(token.encode()).hexdigest()
        entry = self._shares().get(digest)
        if not entry or entry.get("expires", 0) <= time.time():
            return self.send_bytes(404, b"not found", "text/plain")
        if entry.get("folder"):
            if self.command == "HEAD":
                return self.send_bytes(200, b"", "application/zip")
            return self._share_folder_zip(entry["folder"])
        self.api_file(int(entry["file_id"]), "download",
                      cacheable=False)

    def _share_folder_zip(self, folder: str):
        """Album share: build a zip of the folder (decrypted on Kali)
        and stream it. Capped at 2 GiB total to bound disk/CPU.
        Chunks copy file-to-file and the zip is sendfiled — the old
        version held the whole zip (up to 2GiB) in RAM to send it."""
        esc = folder.replace("\\", "\\\\").replace("%", "\\%") \
            .replace("_", "\\_")
        with STATE.drive.index.lock:
            rows = [dict(r) for r in STATE.drive.index.db.execute(
                "SELECT * FROM files WHERE deleted_at IS NULL "
                "AND path LIKE ? ESCAPE '\\' ORDER BY path",
                (esc + "/%",))]
            plan = []
            for r in rows:
                plan.append((r, [dict(c) for c in
                                 STATE.drive.index.db.execute(
                                     "SELECT * FROM chunks WHERE file_id=? "
                                     "ORDER BY idx", (r["id"],))]))
        total = sum(r["size"] for r in rows)
        if not rows or total > 2 * 1024**3:
            return self.send_bytes(404, b"not found", "text/plain")
        tmp = STAGING / f"share-{secrets.token_hex(8)}.zip"
        try:
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as zf:
                used_names: set[str] = set()
                for r, chunks in plan:
                    entry = unique_zip_entry_name(r["path"], used_names)
                    with zf.open(entry, "w", force_zip64=True) as out:
                        for c in chunks:
                            src = STATE.chunk_path(c["plain_sha"],
                                                   c["plain_size"])
                            with open(src, "rb") as fh:
                                shutil.copyfileobj(fh, out, 1024 * 1024)
            size = tmp.stat().st_size
            name = urllib.parse.quote(Path(folder).name + ".zip")
            self._response_started = True
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition",
                             f"attachment; filename*=UTF-8''{name}")
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.flush()
            if self.command != "HEAD":
                self.send_file_slice(tmp, 0, size)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        finally:
            tmp.unlink(missing_ok=True)

    def api_app_upload_init(self):
        if self._require_app_token() is None:
            return
        data = self._body_json_capped()
        if data is None:
            return
        parsed = self._parse_init(data)
        if parsed is None:
            return
        upload_id = self._create_upload(*parsed)
        self.send_json(200, {"upload_id": upload_id,
                             "chunk_size": APP_CHUNK_SIZE})

    def api_app_upload_chunk(self):
        if self._require_app_token() is None:
            return
        self._receive_chunk()

    def api_app_upload_status(self, q):
        if self._require_app_token() is None:
            return
        upload_id = (q.get("upload_id") or [""])[0]
        with staging_lock(upload_id):
            loaded = self._load_upload(upload_id)
            meta = loaded[1] if loaded else self._load_meta(upload_id)
            if meta is None or (loaded is None
                                and not meta.get("job_id")):
                return self.send_json(404, {"error": "unknown upload"})
            out = {"size": int(meta.get("size") or 0),
                   "received_ranges": received_ranges(meta)}
        self.send_json(200, out)

    def api_app_upload_complete(self):
        if self._require_app_token() is None:
            return
        data = self._body_json_capped()
        if data is None:
            return
        self._complete_upload(str(data.get("upload_id", "")))

    def _run_job(self, job_id, part: Path, meta: dict):
        job = STATE.jobs[job_id]
        remote = f"{meta['folder']}/{meta['name']}" \
            if meta["folder"] else meta["name"]
        # Bounded retry: the phone already deleted its copy when
        # complete() answered, so a transient put/verify failure
        # must not sit silent until the next server restart.
        # Staging is only deleted after verification passes.
        # Previews generate in parallel with the Telegram upload
        # (from the staged file), so the photo is sharp at every
        # tier the moment it appears — not generated on first view.
        # The preview thread hashes the part itself to name files by
        # content hash; that read overlaps the network-bound upload.
        preview_thread = None
        if kind_of(remote) in ("photo", "video"):
            def _previews():
                try:
                    digest = hashlib.sha256()
                    with open(part, "rb") as fh:
                        for block in iter(lambda: fh.read(1024 * 1024),
                                          b""):
                            digest.update(block)
                    STATE.make_previews(part, digest.hexdigest(),
                                        kind_of(remote))
                except Exception as e:
                    print(f"preview job {remote}: {e}", file=sys.stderr)
            preview_thread = threading.Thread(target=_previews,
                                              daemon=True)
            preview_thread.start()
        last_error = None
        for attempt in range(3):
            try:
                job["state"] = "encrypting"
                def _prog(done, total):
                    job["progress"] = 10 + int(80 * done / max(1, total))
                result = None
                if attempt:
                    # A previous attempt may have inserted the file
                    # and then failed (e.g. manifest push): reuse
                    # that row instead of creating a duplicate version.
                    digest = hashlib.sha256()
                    with open(part, "rb") as fh:
                        for block in iter(lambda: fh.read(1024 * 1024), b""):
                            digest.update(block)
                    with STATE.drive.index.lock:
                        row = STATE.drive.index.db.execute(
                            "SELECT id, sha256 FROM files WHERE path=? "
                            "AND sha256=? AND deleted_at IS NULL "
                            "ORDER BY version DESC LIMIT 1",
                            (remote, digest.hexdigest())).fetchone()
                    if row:
                        result = {"id": row["id"], "sha256": row["sha256"]}
                if result is None:
                    # upload first (file appears immediately), verify
                    # in background; staging survives until verified
                    # chunk_sink warms the streaming cache with the
                    # plaintext already in hand: first open is local.
                    result = STATE.drive.put(
                        part, remote, verify=False, progress=_prog,
                        chunk_sink=STATE.cache_store)
                job["progress"] = 90
                # previews must finish before verification deletes
                # the staged part; fall back to generating here if
                # the parallel thread somehow did not produce them
                if preview_thread is not None:
                    preview_thread.join()
                    preview_thread = None
                if kind_of(remote) in ("photo", "video") and not \
                        STATE.preview_path(result["sha256"]).exists():
                    STATE.make_previews(part, result["sha256"],
                                        kind_of(remote))
                STATE.drive.verify_file(result["id"],
                                        chunk_sink=STATE.cache_store)
                # staged data goes; the meta stays as a tombstone
                # (pruned at next startup) so a repeated complete
                # or status still resolves to this job
                part.unlink(missing_ok=True)
                job.update({"state": "done", "progress": 100,
                            "path": remote, "verified": True})
                return
            except Exception as e:
                last_error = e
                print(f"job {job_id} attempt {attempt + 1} failed "
                      f"{remote}: {e}", file=sys.stderr)
                if attempt < 2:
                    time.sleep(5 * (attempt + 1))
        job.update({"state": "error",
                    "error": str(last_error)[:200]})
        # staging stays on Kali; resume_staging retries after restart


def resume_staging():
    """After a restart: re-queue staged uploads that fully arrived
    (browser may be long closed) and re-verify unverified files
    whose staging copy survived. Nothing waits on the phone.

    A staged file is only treated as already-stored when the index
    row matches its content hash. Matching by path alone deleted
    staged uploads whose name collided with a different stored file,
    and leaked staging forever when that file was already verified.
    """
    for meta_p in STAGING.glob("*.json"):
        try:
            meta = json.loads(meta_p.read_text())
            part = meta_p.with_suffix(".part")
            if not part.exists():
                meta_p.unlink(missing_ok=True)  # prune tombstone
                continue
            remote = f"{meta['folder']}/{meta['name']}" \
                if meta.get("folder") else meta["name"]
            full = part.stat().st_size == meta.get("size") \
                and covered_bytes(meta) >= int(meta.get("size") or 0)
            if not full:
                continue  # partial upload; client may still resume it
            digest = hashlib.sha256()
            with open(part, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(block)
            with STATE.drive.index.lock:
                row = STATE.drive.index.db.execute(
                    "SELECT id, verified FROM files WHERE path=? "
                    "AND sha256=? AND deleted_at IS NULL "
                    "ORDER BY version DESC LIMIT 1",
                    (remote, digest.hexdigest())).fetchone()
            if row and row["verified"]:
                part.unlink(missing_ok=True)  # stored+verified already
                continue
            if row:
                fid = row["id"]
                def _v(fid=fid, part=part):
                    try:
                        STATE.drive.verify_file(fid,
                                                chunk_sink=STATE.cache_store)
                        part.unlink(missing_ok=True)  # meta = tombstone
                    except Exception as e:
                        print(f"resume verify: {e}", file=sys.stderr)
                threading.Thread(target=_v, daemon=True).start()
            else:
                # coverage check above matters: a sparse .part whose
                # last chunk arrived first has full size but
                # zero-filled gaps — never queue that as finished
                # reuse the job id complete() already handed out, so
                # a repeat complete() after restart stays idempotent
                job_id = meta.get("job_id") or secrets.token_hex(8)
                if job_id in STATE.jobs:
                    continue
                STATE.add_job(job_id, {"state": "queued",
                                       "name": meta["name"],
                                       "progress": 0})
                threading.Thread(target=Handler._run_job,
                                 args=(Handler, job_id, part, meta),
                                 daemon=True).start()
        except Exception as e:
            print(f"resume staging {meta_p}: {e}", file=sys.stderr)


def main():
    global STATE
    STATE = State()

    def _shutdown(signum, frame):
        # Close the manifest debounce window before systemd stops us.
        try:
            STATE.drive.flush_manifest()
        except Exception as e:
            print(f"manifest flush on shutdown: {e}", file=sys.stderr)
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    cleanup_stale_staging()
    if STAGING_MAX_AGE > 0:
        def _staging_cleanup_loop():
            interval = max(60.0, min(3600.0, STAGING_MAX_AGE / 4))
            while True:
                time.sleep(interval)
                try:
                    cleanup_stale_staging()
                except Exception as e:
                    print(f"staging cleanup: {e}", file=sys.stderr)
        threading.Thread(target=_staging_cleanup_loop, daemon=True).start()
    threading.Thread(target=resume_staging, daemon=True).start()
    if os.environ.get("RAFIDRIVE_BACKFILL_PREVIEWS"):
        threading.Thread(target=STATE.backfill_previews,
                         daemon=True).start()
    if os.environ.get("RAFIDRIVE_BACKFILL_GPS"):
        threading.Thread(target=STATE.backfill_gps,
                         daemon=True).start()
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"RafiDrive web on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
