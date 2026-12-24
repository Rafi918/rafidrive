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
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from rafidrive import Drive, LocalBackend, TelegramBackend, Vault, decrypt_chunk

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
# Serialises staging meta/part updates: parallel chunk workers (the
# gallery sends several at once) must not lose each other's ranges.
STAGING_LOCK = threading.Lock()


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


def kind_of(path: str) -> str:
    ext = Path(path).suffix.lower()
    return "photo" if ext in IMAGE_EXT else "video" if ext in VIDEO_EXT else "file"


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
        self.drive = Drive(HOME, self.vault, backend)
        self.lock = threading.Lock()
        self.jobs: dict[str, dict] = {}
        self.meta_db = sqlite3.connect(HOME / "media.sqlite",
                                       check_same_thread=False)
        self.meta_db.execute(
            "CREATE TABLE IF NOT EXISTS media(sha256 TEXT PRIMARY KEY,"
            "kind TEXT,w INTEGER,h INTEGER,duration REAL,thumb INTEGER)")
        self.meta_db.commit()
        # device token: stored hashed; the link carries the raw token once
        token_file = HOME / "device_token.sha256"
        self.device_hash = token_file.read_text().strip() \
            if token_file.exists() else ""
        self.session_key = hashlib.sha256(
            b"rafidrive-session" + self.vault.master).digest()
        self.failures: dict[str, list[float]] = {}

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

    # ---- media metadata / thumbnails
    def make_thumb(self, local: Path, sha: str, kind: str) -> dict:
        info = {"kind": kind, "w": None, "h": None, "duration": None,
                "thumb": 0}
        out = THUMBS / f"{sha}.jpg"
        try:
            if kind == "photo":
                from PIL import Image, ImageOps
                try:
                    with Image.open(local) as im:
                        im = ImageOps.exif_transpose(im)
                        info["w"], info["h"] = im.size
                        im.thumbnail((480, 480))
                        im.convert("RGB").save(out, "JPEG", quality=78)
                except Exception:
                    # HEIC/HEIF: Pillow without pillow-heif cannot decode
                    # iPhone photos; ffmpeg can.
                    subprocess.run(
                        ["ffmpeg", "-y", "-v", "quiet", "-i", str(local),
                         "-frames:v", "1", "-vf", "scale=480:-2",
                         str(out)], timeout=60, check=False)
                    if out.exists():
                        with Image.open(out) as im:
                            info["w"], info["h"] = im.size
                info["thumb"] = 1 if out.exists() else 0
            elif kind == "video":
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
                subprocess.run(
                    ["ffmpeg", "-y", "-v", "quiet", "-ss", "0.5",
                     "-i", str(local), "-frames:v", "1",
                     "-vf", "scale=480:-2", str(out)],
                    timeout=60, check=False)
                info["thumb"] = 1 if out.exists() else 0
        except Exception:
            pass
        if out.exists():
            os.chmod(out, 0o600)
        with self.lock:
            self.meta_db.execute(
                "INSERT OR REPLACE INTO media VALUES (?,?,?,?,?,?)",
                (sha, info["kind"], info["w"], info["h"],
                 info["duration"], info["thumb"]))
            self.meta_db.commit()
        return info

    def media_info(self, sha: str, path: str) -> dict:
        row = self.meta_db.execute(
            "SELECT kind,w,h,duration,thumb FROM media WHERE sha256=?",
            (sha,)).fetchone()
        if row:
            return {"kind": row[0], "w": row[1], "h": row[2],
                    "duration": row[3], "thumb": bool(row[4])}
        return {"kind": kind_of(path), "w": None, "h": None,
                "duration": None, "thumb": False}

    # ---- chunk cache for streaming
    def chunk_plain(self, plain_sha: str) -> bytes:
        cached = CACHE / plain_sha
        if cached.exists():
            return cached.read_bytes()
        store = self.drive.index.db.execute(
            "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
            (plain_sha,)).fetchone()
        if not store:
            raise KeyError(plain_sha)
        plain = decrypt_chunk(self.vault.master,
                              self.drive.backend.download(store["msg_id"]),
                              plain_sha)
        tmp = cached.with_suffix(".part")
        tmp.write_bytes(plain)
        os.chmod(tmp, 0o600)
        tmp.replace(cached)
        self._trim_cache()
        return plain

    def _trim_cache(self, cap: int = 20 * 1024**3):
        files = sorted(CACHE.iterdir(), key=lambda p: p.stat().st_mtime)
        total = sum(p.stat().st_size for p in files)
        for p in files:
            if total <= cap:
                break
            total -= p.stat().st_size
            p.unlink(missing_ok=True)


STATE: State | None = None


# ------------------------------------------------------------------ http
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RafiDrive"

    def log_message(self, fmt, *args):  # never log tokens/queries
        pass

    # ---------- plumbing
    def send_bytes(self, code, body: bytes, ctype="application/json",
                   extra=None):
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
        self.send_bytes(code, json.dumps(obj, ensure_ascii=False).encode(),
                        extra=extra)

    def cookies(self) -> dict:
        out = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def body_json(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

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

    def _method_not_allowed(self):
        self.send_json(405, {"error": "method not allowed"})

    do_OPTIONS = _method_not_allowed
    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_TRACE = _method_not_allowed

    # ---------- routes
    def do_GET(self):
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
        m = re.match(r"^/api/app/file/(\d+)/(thumb|content|download)$", path)
        if m:
            return self.api_app_file(int(m.group(1)), m.group(2))
        if path == "/api/app/trash":
            return self.api_app_trash()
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
            return self.api_trash() if self.require_auth() else None
        if path == "/api/stats":
            return self.api_stats() if self.require_auth() else None
        m = re.match(r"^/api/file/(\d+)/(thumb|content|download)$", path)
        if m:
            return self.api_file(int(m.group(1)), m.group(2)) \
                if self.require_auth() else None
        m = re.match(r"^/api/jobs/([\w-]+)$", path)
        if m:
            return self.send_json(200, STATE.jobs.get(
                m.group(1), {"state": "unknown"})) \
                if self.require_auth() else None
        self.send_json(404, {"error": "not found"})

    def do_POST(self):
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
        if not self.require_auth() or not self.require_csrf():
            return
        if path == "/api/upload/init":
            return self.api_upload_init()
        if path == "/api/upload/chunk":
            return self.api_upload_chunk()
        if path == "/api/upload/complete":
            return self.api_upload_complete()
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

    def serve_static(self, path):
        f = STATIC / path.lstrip("/")
        if not f.exists():
            return self.send_json(404, {"error": "not found"})
        ctype = {".js": "text/javascript", ".css": "text/css",
                 ".png": "image/png",
                 ".webmanifest": "application/manifest+json"}[f.suffix]
        body = f.read_bytes()
        etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        if self.headers.get("If-None-Match") == etag:
            return self.send_bytes(304, b"", ctype, {"ETag": etag})
        headers = {"Cache-Control": "no-cache", "ETag": etag}
        if (f.suffix in (".js", ".css", ".webmanifest")
                and "gzip" in (self.headers.get("Accept-Encoding") or "")):
            body = gzip.compress(body, 6)
            headers["Content-Encoding"] = "gzip"
            headers["Vary"] = "Accept-Encoding"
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
        now = time.time()
        lock_file = HOME / "lockouts.json"
        try:
            locks = json.loads(lock_file.read_text())
        except Exception:
            locks = {}
        fails = [t for t in locks.get(ip, []) if now - t < 3600]
        if len(fails) >= 5:
            self._audit(ip, False)
            return self.send_json(429, {"error": "locked",
                                        "retry_after": 3600})
        pin = str(self.body_json().get("pin", ""))
        pin_ok = bool(PIN_HASH) and hmac.compare_digest(
            hashlib.sha256(pin.encode()).hexdigest(), PIN_HASH)
        if not pin_ok:
            fails.append(now)
            locks[ip] = fails
            lock_file.write_text(json.dumps(locks))
            os.chmod(lock_file, 0o600)
            self._audit(ip, False)
            time.sleep(min(4, len(fails)))
            return self.send_json(401, {"error": "pin",
                                        "left": max(0, 5 - len(fails))})
        locks.pop(ip, None)
        lock_file.write_text(json.dumps(locks))
        self._audit(ip, True)
        session = STATE.make_session()
        self.send_json(200, {"ok": True, "csrf": STATE.csrf(session)}, {
            "Set-Cookie": f"rd_session={session}; Path=/; "
                          f"Max-Age={SESSION_DAYS*86400}; HttpOnly; Secure; "
                          "SameSite=Lax"})

    # ---------- listing
    def file_obj(self, row) -> dict:
        info = STATE.media_info(row["sha256"], row["path"])
        return {"id": row["id"], "path": row["path"],
                "name": Path(row["path"]).name,
                "folder": str(Path(row["path"]).parent)
                if "/" in row["path"] else "",
                "size": row["size"], "version": row["version"],
                "verified": bool(row["verified"]),
                "created_at": row["created_at"], **info}

    def api_files(self, q):
        filt = (q.get("filter") or ["all"])[0]
        query = (q.get("q") or [""])[0].lower()
        with STATE.lock:
            rows = STATE.drive.ls()
        out = []
        for r in rows:
            o = self.file_obj(r)
            if filt == "photos" and o["kind"] != "photo":
                continue
            if filt == "videos" and o["kind"] != "video":
                continue
            if filt == "files" and o["kind"] != "file":
                continue
            if query and query not in o["path"].lower():
                continue
            out.append(o)
        out.sort(key=lambda o: -o["created_at"])
        folders = sorted({o["folder"] for o in out if o["folder"]})
        self.send_json(200, {"files": out, "folders": folders})

    def api_trash(self):
        rows = STATE.drive.index.db.execute(
            "SELECT * FROM files WHERE deleted_at IS NOT NULL "
            "ORDER BY deleted_at DESC").fetchall()
        self.send_json(200, {"files": [self.file_obj(dict(r)) for r in rows]})

    def api_stats(self):
        with STATE.lock:
            rows = STATE.drive.ls()
        by_kind = {"photo": 0, "video": 0, "file": 0}
        for r in rows:
            by_kind[kind_of(r["path"])] += 1
        self.send_json(200, {
            "files": len(rows), "bytes": sum(r["size"] for r in rows),
            **by_kind,
            "telegram": bool(STATE.vault.secrets.get("channel_id"))})

    # ---------- file content
    def api_file(self, file_id: int, what: str):
        row = STATE.drive.index.db.execute(
            "SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
        if not row:
            return self.send_json(404, {"error": "not found"})
        row = dict(row)
        if what == "thumb":
            thumb = THUMBS / f"{row['sha256']}.jpg"
            if not thumb.exists():
                return self.send_json(404, {"error": "no thumb"})
            return self.send_bytes(200, thumb.read_bytes(), "image/jpeg",
                                   {"Cache-Control": "private, max-age=31536000, immutable"})
        chunks = STATE.drive.index.db.execute(
            "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
            (file_id,)).fetchall()
        total = row["size"]
        ctype = {".heic": "image/heic", ".heif": "image/heif",
                 ".mov": "video/quicktime", ".m4v": "video/x-m4v",
                 ".mkv": "video/x-matroska"}.get(
                     Path(row["path"]).suffix.lower()) or \
            mimetypes.guess_type(row["path"])[0] or \
            "application/octet-stream"
        start, end = 0, total - 1
        range_h = self.headers.get("Range", "")
        m = re.match(r"bytes=(\d*)-(\d*)", range_h)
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
        self.send_response(206 if m else 200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        if m:
            self.send_header("Content-Range",
                             f"bytes {start}-{end}/{total}")
        if what == "download":
            name = urllib.parse.quote(Path(row["path"]).name)
            self.send_header("Content-Disposition",
                             f"attachment; filename*=UTF-8''{name}")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Security-Policy", "sandbox")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command == "HEAD":
            return  # headers only; never fetch/decrypt chunks for HEAD
        # prefetch needed chunks in parallel, write in order
        from concurrent.futures import ThreadPoolExecutor
        needed, pos = [], 0
        for c in chunks:
            csize = c["plain_size"]
            if pos + csize > start and pos <= end:
                needed.append((c, pos))
            pos += csize
        try:
            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(STATE.chunk_plain, c["plain_sha"])
                           for c, _ in needed]
                for (c, cpos), fut in zip(needed, futures):
                    plain = fut.result()
                    lo = max(0, start - cpos)
                    hi = min(c["plain_size"], end - cpos + 1)
                    self.wfile.write(plain[lo:hi])
        except (BrokenPipeError, ConnectionResetError):
            pass

    def api_delete_restore(self, file_id: int, action: str):
        row = STATE.drive.index.db.execute(
            "SELECT path FROM files WHERE id=?", (file_id,)).fetchone()
        if not row:
            return self.send_json(404, {"error": "not found"})
        with STATE.lock:
            if action == "delete":
                STATE.drive.rm(row["path"])
            else:
                STATE.drive.restore(row["path"])
        self.send_json(200, {"ok": True})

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
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 2 * 1024**3:
            return self.send_json(413, {"error": "bad size"})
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
        STATE.jobs[job_id] = {"state": "queued", "name": name,
                              "progress": 0}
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
        if not re.fullmatch(r"[0-9a-f]{24}", upload_id or ""):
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

        if not re.fullmatch(r"[0-9a-f]{24}", upload_id):
            return reject(400, {"error": "bad id"})
        if offset < 0 or n < 0 or n > MAX_CHUNK_BYTES:
            return reject(413, {"error": "bad chunk"})
        with STAGING_LOCK:
            loaded = self._load_upload(upload_id)
            size = int(loaded[1].get("size") or 0) if loaded else None
        if size is None:  # reject drains the body; keep it lock-free
            return reject(404, {"error": "unknown upload"})
        if offset > size or offset + n > size:
            return reject(400, {"error": "out of range", "size": size})
        data = self.rfile.read(n) if n else b""
        if len(data) < n:
            return reject(400, {"error": "incomplete chunk"})
        with STAGING_LOCK:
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
                with open(part, "r+b") as fh:
                    fh.seek(offset)
                    fh.write(data)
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
        if not re.fullmatch(r"[0-9a-f]{24}", upload_id or ""):
            return self.send_json(400, {"error": "bad id"})
        with STAGING_LOCK:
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
            STATE.jobs[job_id] = {"state": "queued",
                                  "name": meta["name"], "progress": 0}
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

    def api_app_file(self, file_id: int, what: str):
        # thumb / content (Range streaming) / download, app-token lane.
        if self._require_app_token() is None:
            return
        self.api_file(file_id, what)

    def api_app_trash(self):
        # Same payload as /api/trash, app-token lane for the app trash tab.
        if self._require_app_token() is None:
            return
        self.api_trash()

    def api_app_delete_restore(self, file_id: int, action: str):
        # Tombstone delete / restore, app-token lane (batch = client loop).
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
        row = STATE.drive.index.db.execute(
            "SELECT 1 FROM files WHERE sha256=? AND deleted_at IS NULL "
            "LIMIT 1", (digest,)).fetchone()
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
        path.write_text(json.dumps(shares))
        os.chmod(path, 0o600)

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
            rows = STATE.drive.index.db.execute(
                "SELECT COUNT(*) FROM files WHERE deleted_at IS NULL "
                "AND path LIKE ?", (folder + "/%",)).fetchone()
            if not rows or not rows[0]:
                return self.send_json(404, {"error": "not found"})
            entry["folder"] = folder
        else:
            try:
                file_id = int(data.get("file_id"))
            except (TypeError, ValueError):
                return self.send_json(400, {"error": "file_id/folder"})
            row = STATE.drive.index.db.execute(
                "SELECT id FROM files WHERE id=? AND deleted_at IS NULL",
                (file_id,)).fetchone()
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
        self.api_file(int(entry["file_id"]), "download")

    def _share_folder_zip(self, folder: str):
        """Album share: build a zip of the folder (decrypted on Kali)
        and stream it. Capped at 2 GiB total to bound disk/CPU."""
        rows = STATE.drive.index.db.execute(
            "SELECT * FROM files WHERE deleted_at IS NULL AND path LIKE ? "
            "ORDER BY path", (folder + "/%",)).fetchall()
        total = sum(r["size"] for r in rows)
        if not rows or total > 2 * 1024**3:
            return self.send_bytes(404, b"not found", "text/plain")
        tmp = STAGING / f"share-{secrets.token_hex(8)}.zip"
        try:
            with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED) as zf:
                for r in rows:
                    chunks = STATE.drive.index.db.execute(
                        "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
                        (r["id"],)).fetchall()
                    with zf.open(r["path"], "w", force_zip64=True) as out:
                        for c in chunks:
                            out.write(STATE.chunk_plain(c["plain_sha"]))
            data = tmp.read_bytes()
        finally:
            tmp.unlink(missing_ok=True)
        name = urllib.parse.quote(Path(folder).name + ".zip")
        self.send_bytes(200, data, "application/zip", {
            "Content-Disposition": f"attachment; filename*=UTF-8''{name}",
            "Cache-Control": "private, no-store"})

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
        with STAGING_LOCK:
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
        try:
            job["state"] = "encrypting"
            remote = f"{meta['folder']}/{meta['name']}" \
                if meta["folder"] else meta["name"]
            def _prog(done, total):
                job["progress"] = 10 + int(80 * done / max(1, total))
            # upload first (file appears immediately), verify in
            # background; staging survives until verification passes
            result = STATE.drive.put(part, remote, verify=False,
                                     progress=_prog)
            def _verify():
                try:
                    STATE.drive.verify_file(result["id"])
                    # staged data goes; the meta stays as a tombstone
                    # (pruned at next startup) so a repeated complete
                    # or status still resolves to this job
                    part.unlink(missing_ok=True)
                except Exception as e:
                    print(f"verify failed {remote}: {e}", file=sys.stderr)
            job["progress"] = 90
            # thumbnail before the verify thread can delete the part
            STATE.make_thumb(part, result["sha256"], kind_of(remote))
            threading.Thread(target=_verify, daemon=True).start()
            job.update({"state": "done", "progress": 100,
                        "path": remote, "verified": False})
        except Exception as e:
            job.update({"state": "error", "error": str(e)[:200]})
        finally:
            pass  # staging deleted by the verify thread on success
            # on failure the staged file stays on Kali for retry —
            # never delete the only copy before verification passes


def resume_staging():
    """After a restart: re-queue staged uploads that fully arrived
    (browser may be long closed) and re-verify unverified files
    whose staging copy survived. Nothing waits on the phone."""
    for meta_p in STAGING.glob("*.json"):
        try:
            meta = json.loads(meta_p.read_text())
            part = meta_p.with_suffix(".part")
            if not part.exists():
                meta_p.unlink(missing_ok=True)  # prune tombstone
                continue
            remote = f"{meta['folder']}/{meta['name']}" \
                if meta.get("folder") else meta["name"]
            row = STATE.drive.index.db.execute(
                "SELECT id, verified FROM files WHERE path=? "
                "AND deleted_at IS NULL ORDER BY version DESC",
                (remote,)).fetchone()
            if row and not row["verified"]:
                fid = row["id"]
                def _v(fid=fid, part=part, meta_p=meta_p):
                    try:
                        STATE.drive.verify_file(fid)
                        part.unlink(missing_ok=True)  # meta = tombstone
                    except Exception as e:
                        print(f"resume verify: {e}", file=sys.stderr)
                threading.Thread(target=_v, daemon=True).start()
            elif not row and part.stat().st_size == meta.get("size") \
                    and covered_bytes(meta) >= int(meta.get("size") or 0):
                # coverage check matters: a sparse .part whose last
                # chunk arrived first has full size but zero-filled
                # gaps — never queue that as a finished upload
                # reuse the job id complete() already handed out, so
                # a repeat complete() after restart stays idempotent
                job_id = meta.get("job_id") or secrets.token_hex(8)
                if job_id in STATE.jobs:
                    continue
                STATE.jobs[job_id] = {"state": "queued",
                                      "name": meta["name"],
                                      "progress": 0}
                threading.Thread(target=Handler._run_job,
                                 args=(Handler, job_id, part, meta),
                                 daemon=True).start()
        except Exception as e:
            print(f"resume staging {meta_p}: {e}", file=sys.stderr)


def main():
    global STATE
    STATE = State()
    threading.Thread(target=resume_staging, daemon=True).start()
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"RafiDrive web on 127.0.0.1:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
