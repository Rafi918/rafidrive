#!/usr/bin/env python3
"""RafiDrive — encrypted Telegram vault for Kali.

Safety defaults (the whole point):
- Encryption is mandatory and authenticated: AES-256-GCM per chunk,
  random nonce, AAD bound to the plaintext SHA-256. No plaintext, no
  real filenames, and no folder names ever reach Telegram.
- A file is only marked stored AFTER its chunks are re-downloaded,
  decrypted and hash-verified (unless --fast is explicitly given,
  which leaves it flagged UNVERIFIED). This is the exact failure
  that silently ate data in Tele2Drive issue #9.
- Delete = tombstone. Telegram messages survive until an explicit
  purge after a retention window. Versions are kept.
- One private channel for everything; folders live only in the
  encrypted manifest (no channel-per-folder, no channel limits).
- Manifest snapshots are encrypted and uploaded after every change,
  so losing the local index is recoverable.
- Secrets (api_hash, Telegram session) live only inside an
  Argon2id-wrapped vault file (0600). Login codes and passwords are
  typed by the owner on the Kali terminal, never sent anywhere else.
- Uploads are paced and FloodWait is respected; concurrency is 1
  by default to stay far from Telegram flood limits.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import zlib
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"RFD1"
DEFAULT_CHUNK = 512 * 1024 * 1024          # 512 MiB plaintext per message
TELEGRAM_LIMIT = 1900 * 1024 * 1024        # stay safely under 2 GiB
RETENTION_DAYS = 30


def normalize_remote_path(remote_path: str) -> str:
    """Normalize a vault path for a new CLI upload.

    Vault paths are POSIX-style and relative. `.` segments and
    redundant slashes are collapsed, leading slashes are stripped,
    and any `..` that would escape the vault root is refused.
    Existing stored paths are left untouched: get/rm/restore still
    look up the exact path recorded in the index.
    """
    if not isinstance(remote_path, str):
        raise SystemExit("مسار بعيد غير صالح")
    raw = remote_path.replace("\\", "/").strip()
    if not raw:
        raise SystemExit("مسار بعيد غير صالح")
    parts: list[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise SystemExit(f"مسار بعيد غير آمن: {remote_path}")
            parts.pop()
            continue
        if "\x00" in part:
            raise SystemExit(f"مسار بعيد غير صالح: {remote_path}")
        parts.append(part)
    if not parts:
        raise SystemExit(f"مسار بعيد غير صالح: {remote_path}")
    return "/".join(parts)


# ---------------------------------------------------------------- crypto
def _argon2id(passphrase: str, salt: bytes) -> bytes:
    return hash_secret_raw(passphrase.encode(), salt, time_cost=3,
                           memory_cost=256 * 1024, parallelism=2,
                           hash_len=32, type=Type.ID)


def _seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def _open(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def encrypt_chunk(master: bytes, plain: bytes, plain_sha: str) -> bytes:
    return MAGIC + _seal(master, plain, b"rafidrive-chunk-v1:" + plain_sha.encode())


def _capture(fn, arg):
    """fn(arg) -> None, or the exception it raised (for pool.map)."""
    try:
        fn(arg)
        return None
    except Exception as e:
        return e


def decrypt_chunk(master: bytes, blob: bytes, plain_sha: str) -> bytes:
    if not blob.startswith(MAGIC):
        raise ValueError("bad chunk magic")
    plain = _open(master, blob[len(MAGIC):],
                  b"rafidrive-chunk-v1:" + plain_sha.encode())
    if hashlib.sha256(plain).hexdigest() != plain_sha:
        raise ValueError("chunk hash mismatch after decrypt")
    return plain


# ---------------------------------------------------------------- vault
class Vault:
    """vault.json holds only wrapped keys; secrets.enc holds the rest."""

    def __init__(self, home: Path):
        self.home = home
        self.meta_path = home / "vault.json"
        self.secrets_path = home / "secrets.enc"
        self.master: bytes | None = None
        self.meta: dict = {}
        self.secrets: dict = {}

    @property
    def exists(self) -> bool:
        return self.meta_path.exists()

    def create(self, passphrase: str) -> str:
        self.home.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)
        salt = secrets.token_bytes(16)
        self.master = secrets.token_bytes(32)
        kek = _argon2id(passphrase, salt)
        self.meta = {
            "version": 1,
            "kdf_salt": base64.b64encode(salt).decode(),
            "wrapped_master": base64.b64encode(
                _seal(kek, self.master, b"rafidrive-master-v1")).decode(),
            "chunk_size": DEFAULT_CHUNK,
            "created_at": int(time.time()),
        }
        self._write_meta()
        self.save_secrets()
        # Recovery key = the master key itself, shown once, kept offline.
        return base64.b32encode(self.master).decode().rstrip("=")

    def unlock(self, passphrase: str | None = None,
               recovery_key: str | None = None) -> None:
        self.meta = json.loads(self.meta_path.read_text())
        if recovery_key:
            pad = "=" * (-len(recovery_key) % 8)
            self.master = base64.b32decode(recovery_key.upper() + pad)
        else:
            salt = base64.b64decode(self.meta["kdf_salt"])
            kek = _argon2id(passphrase, salt)
            try:
                self.master = _open(
                    kek, base64.b64decode(self.meta["wrapped_master"]),
                    b"rafidrive-master-v1")
            except InvalidTag:
                raise SystemExit("كلمة المرور غلط — الخزنة ما انفتحت")
        if self.secrets_path.exists():
            self.secrets = json.loads(_open(
                self.master, self.secrets_path.read_bytes(),
                b"rafidrive-secrets-v1"))

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        """Write+fsync+rename+fsync-dir: a power cut must not leave a
        zero-length vault/secrets file behind the rename."""
        tmp = path.with_suffix(".tmp")
        with open(tmp, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        tmp.replace(path)
        try:
            dfd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass

    def _write_meta(self) -> None:
        self._atomic_write(self.meta_path,
                           json.dumps(self.meta, indent=2).encode())

    def save_secrets(self) -> None:
        blob = _seal(self.master, json.dumps(self.secrets).encode(),
                     b"rafidrive-secrets-v1")
        self._atomic_write(self.secrets_path, blob)

    @property
    def chunk_size(self) -> int:
        return int(self.meta.get("chunk_size", DEFAULT_CHUNK))


# ---------------------------------------------------------------- index
SCHEMA = """
CREATE TABLE IF NOT EXISTS files(
  id INTEGER PRIMARY KEY, path TEXT NOT NULL, size INTEGER NOT NULL,
  sha256 TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
  verified INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, deleted_at INTEGER);
CREATE TABLE IF NOT EXISTS chunks(
  file_id INTEGER NOT NULL, idx INTEGER NOT NULL,
  plain_sha TEXT NOT NULL, plain_size INTEGER NOT NULL,
  PRIMARY KEY(file_id, idx));
CREATE TABLE IF NOT EXISTS chunk_store(
  plain_sha TEXT PRIMARY KEY, msg_id INTEGER NOT NULL,
  enc_size INTEGER NOT NULL, uploaded_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_files_path ON files(path, version);
CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256);
CREATE INDEX IF NOT EXISTS idx_files_live ON files(deleted_at, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_chunks_sha ON chunks(plain_sha);
CREATE TABLE IF NOT EXISTS mirror_chunks(
  plain_sha TEXT PRIMARY KEY, msg_id INTEGER NOT NULL,
  enc_size INTEGER NOT NULL, copied_at INTEGER NOT NULL,
  verified INTEGER NOT NULL DEFAULT 0);
"""


class Index:
    def __init__(self, home: Path):
        import threading
        # One shared connection, many threads (HTTP handlers, job and
        # verify threads): sqlite3 connections are not safe for
        # concurrent use, and `with self.db:` transaction state is
        # per-connection, so every multi-statement DB section must
        # hold this lock. Callers doing raw db.execute outside Drive
        # should hold it too.
        self.lock = threading.RLock()
        self.db = sqlite3.connect(home / "index.sqlite",
                                  check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        # WAL: gallery reads no longer block behind upload writes (and
        # vice versa); NORMAL sync keeps commits cheap on the HDD/SD
        # class storage this runs on. The -wal/-shm sidecars get the
        # same 0600 as the database itself.
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute("PRAGMA cache_size=-16000")
        self.db.executescript(SCHEMA)
        for suffix in ("", "-wal", "-shm"):
            p = home / f"index.sqlite{suffix}"
            if p.exists():
                os.chmod(p, 0o600)

    def latest(self, path: str):
        """Newest version overall; callers check deleted_at themselves,
        so tombstoning v2 never resurrects v1."""
        return self.db.execute(
            "SELECT * FROM files WHERE path=? "
            "ORDER BY version DESC LIMIT 1", (path,)).fetchone()

    def manifest(self) -> dict:
        with self.lock:
            files = [dict(r) for r in self.db.execute("SELECT * FROM files")]
            chunks = [dict(r) for r in
                      self.db.execute("SELECT * FROM chunks")]
            store = [dict(r) for r in
                     self.db.execute("SELECT * FROM chunk_store")]
            mirror = [dict(r) for r in
                      self.db.execute("SELECT * FROM mirror_chunks")]
        return {"version": 2, "exported_at": int(time.time()),
                "files": files, "chunks": chunks, "chunk_store": store,
                "mirror_chunks": mirror}

    def load_manifest(self, m: dict) -> None:
        with self.lock, self.db:
            for t in ("files", "chunks", "chunk_store", "mirror_chunks"):
                self.db.execute(f"DELETE FROM {t}")
            for r in m["files"]:
                self.db.execute(
                    "INSERT INTO files VALUES (?,?,?,?,?,?,?,?)",
                    (r["id"], r["path"], r["size"], r["sha256"], r["version"],
                     r["verified"], r["created_at"], r["deleted_at"]))
            for r in m["chunks"]:
                self.db.execute("INSERT INTO chunks VALUES (?,?,?,?)",
                                (r["file_id"], r["idx"], r["plain_sha"],
                                 r["plain_size"]))
            for r in m["chunk_store"]:
                self.db.execute("INSERT INTO chunk_store VALUES (?,?,?,?)",
                                (r["plain_sha"], r["msg_id"], r["enc_size"],
                                 r["uploaded_at"]))
            for r in m.get("mirror_chunks", []):  # v1 manifests lack it
                self.db.execute(
                    "INSERT INTO mirror_chunks VALUES (?,?,?,?,?)",
                    (r["plain_sha"], r["msg_id"], r["enc_size"],
                     r["copied_at"], r["verified"]))


# ---------------------------------------------------------------- backends
class LocalBackend:
    """Directory-backed store. Used for tests and offline development."""

    def __init__(self, root: Path):
        import threading
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._next = max([int(p.stem) for p in root.glob("*.bin")] + [0]) + 1

    def upload(self, blob: bytes, name: str) -> int:
        # Parallel put() workers share this backend: without the lock
        # two uploads can take the same msg_id and overwrite each other.
        with self._lock:
            msg_id = self._next
            self._next += 1
        tmp = self.root / f"{msg_id}.{secrets.token_hex(4)}.tmp"
        tmp.write_bytes(blob)
        tmp.replace(self.root / f"{msg_id}.bin")
        return msg_id

    def download(self, msg_id: int) -> bytes:
        return (self.root / f"{msg_id}.bin").read_bytes()

    def delete(self, msg_id: int) -> None:
        (self.root / f"{msg_id}.bin").unlink(missing_ok=True)

    def set_manifest(self, blob: bytes) -> int:
        return self.upload(blob, "manifest.bin")


class TelegramBackend:
    """Async Telethon on its own loop thread: uploads, downloads and
    streaming run concurrently on one session instead of queueing
    behind each other. part_size 512KB cuts a 16MiB chunk from 128
    sequential requests to 32."""

    def __init__(self, vault: Vault, pace_seconds: float = 0.7,
                 secrets_override: dict | None = None,
                 pace_jitter: float = 0.0, caps: dict | None = None,
                 label: str = "RafiDrive Kali"):
        import asyncio
        import threading
        self.vault = vault
        self.pace = pace_seconds
        self.pace_jitter = pace_jitter
        self.label = label
        self._secrets = secrets_override or vault.secrets
        self._caps = caps or {}
        self.channel_id = self._secrets.get("channel_id")
        self.client = None
        self._channel_entity = None
        self._last_send = 0.0
        self._last_pin = 0.0
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._loop.run_forever, daemon=True, name="telegram")
        self._thread.start()
        self._up_sem = None
        self._down_sem = None
        self._send_lock = None
        # Global part concurrency caps. Per-chunk semaphores alone let
        # 8 uploads x 32 parts (256 requests) or 6 downloads x 16
        # parts (96) pile onto one MTProto session + proxy; past the
        # bandwidth limit that only adds queueing and memory. The caps
        # are env-tunable so Kali can A/B them without a code edit:
        #   RAFIDRIVE_TG_UP_PARTS / RAFIDRIVE_TG_DOWN_PARTS (default 32)
        #   RAFIDRIVE_TG_UP_CHUNKS / RAFIDRIVE_TG_DOWN_CHUNKS (8 / 6)
        self._up_parts = max(1, int(self._caps.get("up_parts") or
            os.environ.get("RAFIDRIVE_TG_UP_PARTS", "32")))
        self._down_parts = max(1, int(self._caps.get("down_parts") or
            os.environ.get("RAFIDRIVE_TG_DOWN_PARTS", "32")))
        self._up_part_sem = None
        self._down_part_sem = None
        # msg_id -> (fetched_at, doc_id, access_hash, file_reference,
        # size). Skips one get_messages RPC per chunk download; the
        # file_reference is refreshed on expiry (see _download).
        self._doc_cache: dict[int, tuple] = {}
        self._doc_ttl = float(os.environ.get(
            "RAFIDRIVE_TG_DOC_TTL", "1800"))

    def _run(self, coro):
        import asyncio
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result()

    def connect(self):
        self._run(self._connect())
        return self

    async def _connect(self):
        import asyncio
        from telethon import TelegramClient
        from telethon.sessions import StringSession
        from telethon.tl.types import PeerChannel
        s = self._secrets
        self.client = TelegramClient(
            StringSession(s.get("session") or None),
            int(s["api_id"]), s["api_hash"],
            device_model=self.label, system_version="Linux",
            app_version="1.0",
            flood_sleep_threshold=0)  # surface FloodWait, never auto-hammer
        await self.client.connect()
        if not await self.client.is_user_authorized():
            raise SystemExit("مو مسجل دخول — شغّل: rafidrive login")
        self._channel_entity = await self.client.get_entity(
            PeerChannel(int(self.channel_id)))
        self._up_sem = asyncio.Semaphore(max(1, int(
            self._caps.get("up_chunks") or
            os.environ.get("RAFIDRIVE_TG_UP_CHUNKS", "8"))))
        self._down_sem = asyncio.Semaphore(max(1, int(
            self._caps.get("down_chunks") or
            os.environ.get("RAFIDRIVE_TG_DOWN_CHUNKS", "6"))))
        self._up_part_sem = asyncio.Semaphore(self._up_parts)
        self._down_part_sem = asyncio.Semaphore(self._down_parts)
        self._send_lock = asyncio.Lock()

    async def _pace(self):
        import asyncio
        async with self._send_lock:
            gap = self.pace + (secrets.randbelow(1000) / 1000.0
                               * self.pace_jitter)
            wait = gap - (time.time() - self._last_send)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_send = time.time()

    async def _upload(self, blob: bytes, name: str) -> int:
        """Parallel part upload: 512KB parts fly 16 at a time instead
        of one waiting for the previous — this is the real speed."""
        import asyncio
        from telethon.errors import FloodWaitError
        from telethon.tl.functions.upload import SaveBigFilePartRequest
        from telethon.tl.types import InputFileBig
        blob = bytes(blob)  # bytearray slices break TL serialization
        part_size = 512 * 1024
        parts = [blob[i:i + part_size]
                 for i in range(0, len(blob), part_size)] or [b""]
        file_id = secrets.randbits(63)

        async def send_part(i, data):
            async with self._up_part_sem:
                while True:
                    try:
                        await self.client(SaveBigFilePartRequest(
                            file_id, i, len(parts), data))
                        return
                    except FloodWaitError as e:
                        if e.seconds > 120:
                            raise
                        await asyncio.sleep(e.seconds + 5)

        async with self._up_sem:
            await asyncio.gather(
                *(send_part(i, p) for i, p in enumerate(parts)))
            handle = InputFileBig(file_id, len(parts), name)
            while True:
                try:
                    await self._pace()
                    msg = await self.client.send_file(
                        self._channel_entity, handle,
                        file_name=name, force_document=True)
                    return msg.id
                except FloodWaitError as e:
                    if e.seconds > 120:
                        raise
                    print(f"تيليجرام طلب انتظار {e.seconds} ثانية — ننتظر",
                          file=sys.stderr)
                    await asyncio.sleep(e.seconds + 5)

    async def _doc_location(self, msg_id: int, fresh: bool = False):
        """(location, size) for a chunk message, cached for _doc_ttl
        so repeat downloads skip the get_messages round trip."""
        from telethon.tl.types import InputDocumentFileLocation
        hit = self._doc_cache.get(msg_id)
        if hit and not fresh and time.time() - hit[0] < self._doc_ttl:
            _, doc_id, access_hash, ref, size = hit
        else:
            msg = await self.client.get_messages(
                self._channel_entity, ids=msg_id)
            if msg is None or msg.document is None:
                raise ValueError(f"الرسالة {msg_id} مو موجودة بالقناة")
            doc = msg.document
            doc_id, access_hash = doc.id, doc.access_hash
            ref, size = doc.file_reference, doc.size
            self._doc_cache[msg_id] = (time.time(), doc_id, access_hash,
                                       ref, size)
        return InputDocumentFileLocation(doc_id, access_hash, ref, ""), size

    async def _download(self, msg_id: int) -> bytearray:
        """Parallel part download under the global part cap. Parts
        land directly in one preallocated buffer (no join copy), a
        FloodWait retries just that part instead of failing the whole
        chunk mid-stream, and an expired file_reference refreshes the
        document location and retries once."""
        import asyncio
        from telethon.errors import FloodWaitError
        from telethon.tl.functions.upload import GetFileRequest
        async with self._down_sem:
            for attempt in (0, 1):
                location, size = await self._doc_location(
                    msg_id, fresh=bool(attempt))
                part_size = 512 * 1024
                offsets = list(range(0, size, part_size)) or [0]
                out = bytearray(size)

                async def fetch(offset):
                    async with self._down_part_sem:
                        for tries in range(6):
                            try:
                                res = await self.client(GetFileRequest(
                                    location, offset, part_size))
                                out[offset:offset + len(res.bytes)] = \
                                    res.bytes
                                return
                            except FloodWaitError as e:
                                if tries == 5:
                                    raise
                                await asyncio.sleep(e.seconds + 5)

                try:
                    await asyncio.gather(*(fetch(o) for o in offsets))
                    return out
                except Exception:
                    # Stale file_reference is the common failure here;
                    # one fresh-location retry, then surface the error.
                    self._doc_cache.pop(msg_id, None)
                    if attempt:
                        raise

    async def _delete(self, msg_id: int) -> None:
        await self.client.delete_messages(self._channel_entity, [msg_id])

    async def _set_manifest(self, blob: bytes) -> int:
        msg_id = await self._upload(blob, "manifest.bin")
        if time.time() - self._last_pin > 3600:
            try:
                await self.client.pin_message(
                    self._channel_entity, msg_id, notify=False)
                self._last_pin = time.time()
            except Exception:
                pass
        return msg_id

    async def _latest_manifest_blob(self) -> bytes | None:
        async for msg in self.client.iter_messages(
                self._channel_entity, limit=200):
            if msg.document and msg.file and msg.file.name == "manifest.bin":
                return await self._download(msg.id)
        return None

    def upload(self, blob: bytes, name: str) -> int:
        # Telethon's TL layer rejects bytearray ("bytes or str
        # expected"); _download returns bytearray, so a
        # download->upload path (mirror copy) must coerce here.
        return self._run(self._upload(bytes(blob), name))

    def download(self, msg_id: int) -> bytes:
        return bytes(self._run(self._download(msg_id)))

    def delete(self, msg_id: int) -> None:
        return self._run(self._delete(msg_id))

    def set_manifest(self, blob: bytes) -> int:
        return self._run(self._set_manifest(blob))

    def latest_manifest_blob(self) -> bytes | None:
        blob = self._run(self._latest_manifest_blob())
        return bytes(blob) if blob is not None else None


# ---------------------------------------------------------------- drive
class Drive:
    def __init__(self, home: Path, vault: Vault, backend,
                 manifest_debounce: float = 0.0):
        self.home = home
        self.vault = vault
        self.backend = backend
        self.index = Index(home)
        # >0 (web server): coalesce manifest pushes. Every put/verify/
        # delete used to upload the whole manifest (paced send), so a
        # 100-photo bulk upload meant ~200 manifest uploads. With a
        # debounce window a burst becomes one trailing push. The local
        # index stays authoritative; only the recovery snapshot lags
        # by the window, and flush_manifest() on shutdown closes it.
        # CLI keeps 0 = immediate, exactly as before.
        self._manifest_debounce = manifest_debounce
        self._manifest_lock = threading.Lock()
        self._manifest_timer: threading.Timer | None = None
        self._manifest_pending = False

    # -- manifest replication
    def push_manifest(self) -> None:
        if not self._manifest_debounce:
            return self._push_manifest_now()
        with self._manifest_lock:
            self._manifest_pending = True
            if self._manifest_timer is None:
                self._manifest_timer = threading.Timer(
                    self._manifest_debounce, self.flush_manifest)
                self._manifest_timer.daemon = True
                self._manifest_timer.start()

    def flush_manifest(self) -> None:
        with self._manifest_lock:
            timer, self._manifest_timer = self._manifest_timer, None
            pending, self._manifest_pending = self._manifest_pending, False
        if timer is not None:
            timer.cancel()
        if pending:
            self._push_manifest_now()

    def _push_manifest_now(self) -> None:
        raw = json.dumps(self.index.manifest(),
                         separators=(",", ":")).encode()
        # Large libraries: zlib before sealing cuts the manifest
        # upload several-fold. Small ones keep the exact old format;
        # pull_manifest reads both ("Z1" prefix can never start JSON).
        # Note: an OLD binary cannot read a compressed manifest —
        # recovery-only path, local index is unaffected.
        payload = b"Z1" + zlib.compress(raw, 6) if len(raw) > 256 * 1024 \
            else raw
        blob = MAGIC + _seal(self.vault.master, payload,
                             b"rafidrive-manifest-v1")
        self.backend.set_manifest(blob)

    def pull_manifest(self) -> bool:
        blob = getattr(self.backend, "latest_manifest_blob", lambda: None)()
        if not blob:
            return False
        plain = _open(self.vault.master, blob[len(MAGIC):],
                      b"rafidrive-manifest-v1")
        if plain.startswith(b"Z1"):
            plain = zlib.decompress(plain[2:])
        m = json.loads(plain)
        self.index.load_manifest(m)
        return True


    # -- second copy (mirror on a second account, gentle by design)
    def mirror_pending(self, limit: int = 1) -> list:
        """Verified live chunks not yet copied+verified on mirror,
        oldest file first. Deleted files are not mirrored."""
        with self.index.lock:
            return self.index.db.execute(
                "SELECT c.plain_sha, cs.msg_id, cs.enc_size FROM chunks c "
                "JOIN files f ON f.id=c.file_id AND f.verified=1 "
                "AND f.deleted_at IS NULL "
                "JOIN chunk_store cs ON cs.plain_sha=c.plain_sha "
                "LEFT JOIN mirror_chunks m ON m.plain_sha=c.plain_sha "
                "AND m.verified=1 WHERE m.plain_sha IS NULL "
                "GROUP BY c.plain_sha ORDER BY MIN(f.created_at), c.idx "
                "LIMIT ?", (limit,)).fetchall()

    def mirror_copy_chunk(self, mirror_backend, plain_sha: str) -> int:
        """Copy one encrypted blob primary->mirror, then re-download
        from mirror and hash-verify before recording verified=1.
        Same ciphertext, same keys: mirror alone + manifest + master
        key recovers everything."""
        with self.index.lock:
            row = self.index.db.execute(
                "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                (plain_sha,)).fetchone()
        if not row:
            raise ValueError("قطعة مفقودة من الأساسي")
        # TelegramBackend._download yields bytearray; Telethon upload
        # rejects it. Coerce so any backend pair is safe.
        blob = bytes(self.backend.download(row["msg_id"]))
        decrypt_chunk(self.vault.master, blob, plain_sha)  # sanity
        msg_id = mirror_backend.upload(
            blob, secrets.token_hex(16) + ".bin")
        back = mirror_backend.download(msg_id)
        decrypt_chunk(self.vault.master, back, plain_sha)
        with self.index.lock, self.index.db:
            self.index.db.execute(
                "INSERT OR REPLACE INTO mirror_chunks VALUES (?,?,?,?,1)",
                (plain_sha, msg_id, len(blob), int(time.time())))
        return len(blob)

    def mirror_status(self) -> dict:
        with self.index.lock:
            q = lambda sql: self.index.db.execute(sql).fetchone()[0]
            total = q("SELECT COUNT(DISTINCT c.plain_sha) FROM chunks c "
                      "JOIN files f ON f.id=c.file_id AND f.verified=1 "
                      "AND f.deleted_at IS NULL")
            done = q("SELECT COUNT(*) FROM mirror_chunks WHERE verified=1")
            files_total = q("SELECT COUNT(*) FROM files WHERE verified=1 "
                            "AND deleted_at IS NULL")
            files_done = q(
                "SELECT COUNT(*) FROM files f WHERE f.verified=1 "
                "AND f.deleted_at IS NULL AND NOT EXISTS ("
                "SELECT 1 FROM chunks c LEFT JOIN mirror_chunks m "
                "ON m.plain_sha=c.plain_sha AND m.verified=1 "
                "WHERE c.file_id=f.id AND m.plain_sha IS NULL)")
        return {"chunks_done": done, "chunks_total": total,
                "files_done": files_done, "files_total": files_total}

    def file_mirrored(self, file_id: int) -> bool:
        with self.index.lock:
            n = self.index.db.execute(
                "SELECT COUNT(*) FROM chunks c LEFT JOIN mirror_chunks m "
                "ON m.plain_sha=c.plain_sha AND m.verified=1 "
                "WHERE c.file_id=? AND m.plain_sha IS NULL",
                (file_id,)).fetchone()[0]
        return n == 0

    # -- put / get
    def put(self, local: Path, remote_path: str, verify: bool = True,
            progress=None, chunk_sink=None) -> dict:
        """Chunks upload+verify in parallel; a chunk is only recorded
        after its re-downloaded copy decrypts and its hash matches,
        exactly as before — just overlapped. chunk_sink(plain_sha,
        plain), if given, receives each plaintext chunk (the web
        server warms its streaming cache with it, so a just-uploaded
        file opens from local disk instead of re-downloading from
        Telegram; bytes are content-addressed by their own verified
        hash, so caching before Telegram verification cannot serve
        wrong data). Sink failures never fail the upload."""
        from concurrent.futures import ThreadPoolExecutor, as_completed
        size = local.stat().st_size
        whole = hashlib.sha256()
        chunk_rows = []
        with open(local, "rb") as fh:
            idx = 0
            while True:
                plain = fh.read(self.vault.chunk_size)
                if not plain:
                    break
                whole.update(plain)
                chunk_rows.append(
                    (idx, hashlib.sha256(plain).hexdigest(), len(plain)))
                idx += 1
        done_count = [0]
        reused = uploaded = 0

        def store_chunk(idx):
            sha = chunk_rows[idx][1]
            with open(local, "rb") as fh:
                fh.seek(idx * self.vault.chunk_size)
                plain = fh.read(chunk_rows[idx][2])
            # The file may have changed between the hashing pass and
            # now (late chunk write into staging, edited source):
            # never store bytes under a hash they do not match, or
            # verify=False would record a permanently corrupt chunk.
            if hashlib.sha256(plain).hexdigest() != sha:
                raise ValueError("الملف تغيّر أثناء الرفع — أعد المحاولة")
            if chunk_sink is not None:
                try:
                    chunk_sink(sha, plain)
                except Exception:
                    pass
            with self.index.lock:
                row = self.index.db.execute(
                    "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                    (sha,)).fetchone()
            if row:
                return "reused"
            blob = encrypt_chunk(self.vault.master, plain, sha)
            assert len(blob) < TELEGRAM_LIMIT, "chunk too large"
            name = secrets.token_hex(16) + ".bin"
            msg_id = self.backend.upload(blob, name)
            if verify:
                back = self.backend.download(msg_id)
                decrypt_chunk(self.vault.master, back, sha)
            with self.index.lock, self.index.db:
                self.index.db.execute(
                    "INSERT OR REPLACE INTO chunk_store VALUES (?,?,?,?)",
                    (sha, msg_id, len(blob), int(time.time())))
            return "uploaded"

        if chunk_rows:
            # as_completed, not map: progress reflects chunks actually
            # done, not head-of-line order.
            with ThreadPoolExecutor(max_workers=8) as pool:
                futures = [pool.submit(store_chunk, i)
                           for i in range(len(chunk_rows))]
                for fut in as_completed(futures):
                    if fut.result() == "reused":
                        reused += 1
                    else:
                        uploaded += 1
                    done_count[0] += 1
                    if progress:
                        progress(done_count[0], len(chunk_rows))
        # Version allocation + insert must be atomic: two concurrent
        # puts of the same path otherwise both take version N and the
        # listing (MAX(version) join) returns the path twice.
        with self.index.lock, self.index.db:
            prev = self.index.latest(remote_path)
            version = (prev["version"] + 1) if prev else 1
            cur = self.index.db.execute(
                "INSERT INTO files(path,size,sha256,version,verified,"
                "created_at) VALUES (?,?,?,?,?,?)",
                (remote_path, size, whole.hexdigest(), version,
                 1 if verify else 0, int(time.time())))
            file_id = cur.lastrowid
            self.index.db.executemany(
                "INSERT INTO chunks VALUES (?,?,?,?)",
                [(file_id, i, s_, n) for i, s_, n in chunk_rows])
        self.push_manifest()
        return {"id": file_id, "path": remote_path, "size": size,
                "version": version,
                "chunks": len(chunk_rows), "uploaded": uploaded,
                "reused": reused, "verified": verify,
                "sha256": whole.hexdigest()}

    def verify_file(self, file_id: int, chunk_sink=None) -> bool:
        """Background verification: every chunk re-downloaded,
        decrypted and hash-checked; only then verified=1.
        chunk_sink(plain_sha, plain) optionally keeps the verified
        plaintext (web streaming cache) instead of discarding the
        download the verification just paid for."""
        from concurrent.futures import ThreadPoolExecutor
        with self.index.lock:
            chunks = self.index.db.execute(
                "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
                (file_id,)).fetchall()

        def check(c):
            with self.index.lock:
                store = self.index.db.execute(
                    "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                    (c["plain_sha"],)).fetchone()
            if not store:
                raise ValueError("قطعة مفقودة")
            plain = decrypt_chunk(self.vault.master,
                                  self.backend.download(store["msg_id"]),
                                  c["plain_sha"])
            if chunk_sink is not None:
                try:
                    chunk_sink(c["plain_sha"], plain)
                except Exception:
                    pass
        if chunks:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(check, chunks))
        with self.index.lock, self.index.db:
            self.index.db.execute(
                "UPDATE files SET verified=1 WHERE id=?", (file_id,))
        self.push_manifest()
        return True

    def get(self, remote_path: str, dest: Path) -> dict:
        with self.index.lock:
            row = self.index.latest(remote_path)
            if not row or row["deleted_at"] is not None:
                raise SystemExit(f"مو موجود: {remote_path}")
            plan = []
            for c in self.index.db.execute(
                    "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
                    (row["id"],)):
                store = self.index.db.execute(
                    "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                    (c["plain_sha"],)).fetchone()
                if not store:
                    raise SystemExit("قطعة مفقودة من الفهرس")
                plan.append((c["plain_sha"], store["msg_id"]))
        whole = hashlib.sha256()
        tmp = dest.with_suffix(dest.suffix + ".part")
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Bounded lookahead window: chunks download in parallel but
        # only WINDOW plaintexts are ever held, however slow the disk.
        from concurrent.futures import ThreadPoolExecutor
        window = 4

        def fetch(item):
            plain_sha, msg_id = item
            return decrypt_chunk(self.vault.master,
                                 self.backend.download(msg_id), plain_sha)
        try:
            with open(tmp, "wb") as out, \
                    ThreadPoolExecutor(max_workers=window) as pool:
                futures = [pool.submit(fetch, item)
                           for item in plan[:window]]
                for i in range(len(plan)):
                    plain = futures[i].result()
                    if i + window < len(plan):
                        futures.append(pool.submit(
                            fetch, plan[i + window]))
                    whole.update(plain)
                    out.write(plain)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        if whole.hexdigest() != row["sha256"]:
            tmp.unlink(missing_ok=True)
            raise SystemExit("بصمة الملف ما طابقت — ما سلّمتك ملف تالف")
        tmp.replace(dest)
        return {"path": remote_path, "size": row["size"],
                "sha256": row["sha256"]}
    def ls(self, prefix: str = "") -> list[dict]:
        esc = prefix.replace("\\", "\\\\").replace("%", "\\%") \
            .replace("_", "\\_")
        with self.index.lock:
            rows = self.index.db.execute(
                "SELECT f.* FROM files f JOIN (SELECT path, MAX(version) v "
                "FROM files GROUP BY path) m "
                "ON f.path=m.path AND f.version=m.v "
                "WHERE f.deleted_at IS NULL AND f.path LIKE ? ESCAPE '\\' "
                "ORDER BY f.path",
                (esc + "%",)).fetchall()
        return [dict(r) for r in rows]

    def rm(self, remote_path: str) -> None:
        with self.index.lock, self.index.db:
            row = self.index.latest(remote_path)
            if not row or row["deleted_at"] is not None:
                raise SystemExit(f"مو موجود: {remote_path}")
            self.index.db.execute(
                "UPDATE files SET deleted_at=? WHERE id=?",
                (int(time.time()), row["id"]))
        self.push_manifest()

    def restore(self, remote_path: str) -> None:
        with self.index.lock, self.index.db:
            latest = self.index.latest(remote_path)
            if not latest or latest["deleted_at"] is None:
                # A newer live version exists (or nothing at all):
                # restoring an older tombstone would leave two live
                # versions and the listing would hide the restored one.
                raise SystemExit("ما لكيت نسخة محذوفة لهذا المسار")
            self.index.db.execute(
                "UPDATE files SET deleted_at=NULL WHERE id=?",
                (latest["id"],))
        self.push_manifest()

    def rm_many(self, paths) -> int:
        """Batch tombstone: one transaction, one manifest push.
        Missing/already-deleted paths are skipped; returns count.
        (Per-file rm() in a loop paid a paced manifest upload each.)"""
        done = 0
        with self.index.lock, self.index.db:
            for path in paths:
                row = self.index.latest(path)
                if row and row["deleted_at"] is None:
                    self.index.db.execute(
                        "UPDATE files SET deleted_at=? WHERE id=?",
                        (int(time.time()), row["id"]))
                    done += 1
        if done:
            self.push_manifest()
        return done

    def restore_many(self, paths) -> int:
        """Batch restore, same latest-version rule as restore()."""
        done = 0
        with self.index.lock, self.index.db:
            for path in paths:
                latest = self.index.latest(path)
                if latest and latest["deleted_at"] is not None:
                    self.index.db.execute(
                        "UPDATE files SET deleted_at=NULL WHERE id=?",
                        (latest["id"],))
                    done += 1
        if done:
            self.push_manifest()
        return done

    def purge(self, force: bool = False) -> int:
        """Permanently delete tombstoned chunks past retention.

        Only paths whose LATEST version is tombstoned past the cutoff
        are purged. The old query matched any tombstoned version, so
        delete-v1 + upload-v2 (live) + purge 31 days later deleted the
        live v2 and its chunks too.
        """
        cutoff = int(time.time()) if force else \
            int(time.time()) - RETENTION_DAYS * 86400
        with self.index.lock:
            dead_paths = [r["path"] for r in self.index.db.execute(
                "SELECT f.path FROM files f JOIN (SELECT path, "
                "MAX(version) v FROM files GROUP BY path) m "
                "ON f.path=m.path AND f.version=m.v "
                "WHERE f.deleted_at IS NOT NULL AND f.deleted_at<=?",
                (cutoff,))]
            if not dead_paths:
                return 0
            # Purging a path removes its whole version history, so an
            # older version can never resurface pointing at deleted
            # chunks. Snapshot everything under the lock; backend
            # deletes happen outside it.
            marks = ",".join("?" * len(dead_paths))
            dead_files = [r["id"] for r in self.index.db.execute(
                f"SELECT id FROM files WHERE path IN ({marks})",
                dead_paths)]
            live_shas = {r[0] for r in self.index.db.execute(
                "SELECT DISTINCT c.plain_sha FROM chunks c JOIN files f "
                f"ON c.file_id=f.id WHERE f.path NOT IN ({marks})",
                dead_paths)}
            plan = []  # (sha, msg_id) chunks safe to delete remotely
            seen = set()
            for fid in dead_files:
                for c in self.index.db.execute(
                        "SELECT plain_sha FROM chunks WHERE file_id=?",
                        (fid,)):
                    sha = c["plain_sha"]
                    if sha in live_shas or sha in seen:
                        continue
                    seen.add(sha)
                    store = self.index.db.execute(
                        "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                        (sha,)).fetchone()
                    if store:
                        plan.append((sha, store["msg_id"]))
        purged = 0
        for sha, msg_id in plan:
            self.backend.delete(msg_id)
            with self.index.lock, self.index.db:
                self.index.db.execute(
                    "DELETE FROM chunk_store WHERE plain_sha=?", (sha,))
            purged += 1
        with self.index.lock, self.index.db:
            for fid in dead_files:
                self.index.db.execute(
                    "DELETE FROM chunks WHERE file_id=?", (fid,))
                self.index.db.execute(
                    "DELETE FROM files WHERE id=?", (fid,))
        self.push_manifest()
        return purged

    def verify_all(self) -> dict:
        """Every chunk of every live file, checked 8-wide across
        files instead of one chunk at a time."""
        from concurrent.futures import ThreadPoolExecutor
        plans = {}   # path -> [(plain_sha, msg_id)] or exception
        for row in self.ls():
            try:
                with self.index.lock:
                    plan = []
                    for c in self.index.db.execute(
                            "SELECT * FROM chunks WHERE file_id=? "
                            "ORDER BY idx", (row["id"],)):
                        store = self.index.db.execute(
                            "SELECT msg_id FROM chunk_store "
                            "WHERE plain_sha=?",
                            (c["plain_sha"],)).fetchone()
                        if not store:
                            raise ValueError("قطعة مفقودة")
                        plan.append((c["plain_sha"], store["msg_id"]))
                plans[row["path"]] = plan
            except Exception as e:
                plans[row["path"]] = e

        def check(item):
            plain_sha, msg_id = item
            decrypt_chunk(self.vault.master,
                          self.backend.download(msg_id), plain_sha)
        tasks = [item for plan in plans.values()
                 if isinstance(plan, list) for item in plan]
        # Dedup identical chunks shared between files.
        tasks = list(dict.fromkeys(tasks))
        failed = set()
        if tasks:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for item, fut in zip(tasks, pool.map(
                        lambda it: _capture(check, it), tasks)):
                    if fut is not None:
                        failed.add(item[0])
        ok = bad = 0
        for path, plan in plans.items():
            if isinstance(plan, Exception):
                bad += 1
                print(f"تالف/مفقود: {path} ({plan})", file=sys.stderr)
            elif any(sha in failed for sha, _ in plan):
                bad += 1
                print(f"تالف/مفقود: {path} (قطعة)", file=sys.stderr)
            else:
                ok += 1
        return {"ok": ok, "bad": bad}



# ---------------------------------------------------------------- mirror
# Session isolation (2026-12-25 incident): the first mirror setup copied
# the tg-bridge's Telethon session file, so the mirror worker and the
# bridge shared ONE MTProto auth key. Telegram killed that key with
# AuthKeyDuplicatedError and the bridge died with it. The mirror must
# therefore only ever run on a session created by its OWN fresh login
# (mirror_setup.py --login qr|code), never on a copied session file.
# Enforcement, in order:
#   1. mirror_setup.py refuses --session files outright and only stores
#      a session it just logged in, tagged mirror_session_origin=
#      "independent-login" plus the auth-key fingerprint.
#   2. mirror_backend_from_secrets() refuses to even connect when the
#      origin tag is missing (legacy copied session), the fingerprint
#      does not match, or the key equals the primary account's key.
#   3. A fatal auth error (AuthKeyDuplicated & friends) stops the
#      mirror FOREVER for that fingerprint, persisted in
#      mirror-state.json; restarts do not retry it. Only a brand-new
#      independent login (different fingerprint) clears the stop.

MIRROR_SESSION_ORIGIN = "independent-login"

FATAL_MIRROR_ERRORS = ("AuthKeyDuplicatedError", "AuthKeyUnregisteredError",
                       "SessionRevokedError", "UserDeactivatedBanError",
                       "PhoneNumberBannedError")
_FATAL_MIRROR_MARKERS = ("AUTH_KEY_DUPLICATED", "AUTH_KEY_UNREGISTERED",
                         "SESSION_REVOKED", "USER_DEACTIVATED_BAN",
                         "PHONE_NUMBER_BANNED")


def session_auth_fingerprint(string_session) -> str | None:
    """SHA-256 of the MTProto auth key inside a Telethon StringSession,
    or None if unparseable / no key. Pure parsing, no Telethon import:
    format is version char + urlsafe-b64(dc, ip, port, 256-byte key),
    so the key is always the last 256 decoded bytes. Two StringSessions
    sharing an auth key fingerprint identically even across DC/IP."""
    if not string_session or not isinstance(string_session, str):
        return None
    try:
        raw = base64.urlsafe_b64decode(string_session[1:])
    except Exception:
        return None
    if len(raw) not in (263, 275):  # IPv4 / IPv6 StringSession structs
        return None
    key = raw[-256:]
    if not any(key):
        return None
    return hashlib.sha256(key).hexdigest()


def is_fatal_mirror_error(exc: BaseException) -> bool:
    """True for auth/session death that must stop the mirror forever
    for this session. Walks the cause chain: Telethon errors can reach
    us wrapped, and the RPC error name may only survive in the text."""
    seen = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if type(cur).__name__ in FATAL_MIRROR_ERRORS:
            return True
        text = str(cur).upper()
        if any(m in text for m in _FATAL_MIRROR_MARKERS):
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def mirror_session_problem(secrets: dict) -> str | None:
    """Why the stored mirror session must not be used, or None if it
    is a vetted independent session. 'not_configured' = no mirror yet;
    every other value means: do not connect, re-run mirror_setup.py
    with a fresh login. Never returns secret material."""
    if not secrets.get("mirror_session") or \
            not secrets.get("mirror_channel_id"):
        return "not_configured"
    if secrets.get("mirror_session_origin") != MIRROR_SESSION_ORIGIN:
        # Pre-2026-12-25 setups copied another client's session file
        # (the bridge's). That key is dead or someone else's: refuse.
        return "legacy_shared_session"
    fp = session_auth_fingerprint(secrets["mirror_session"])
    if fp is None:
        return "bad_session"
    stored = secrets.get("mirror_session_fp")
    if stored and stored != fp:
        return "fingerprint_mismatch"
    if secrets.get("mirror_session_dead_fp") == fp:
        return "session_dead"
    primary_fp = session_auth_fingerprint(secrets.get("session"))
    if primary_fp is not None and primary_fp == fp:
        return "same_as_primary"
    return None


def _mirror_state_path(home: Path) -> Path:
    return home / "mirror-state.json"


def _read_mirror_state(home: Path) -> dict:
    try:
        return json.loads(_mirror_state_path(home).read_text())
    except Exception:
        return {}


def _write_mirror_state(home: Path, state: dict) -> None:
    path = _mirror_state_path(home)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def record_mirror_session_death(home: Path, session_fp: str | None,
                                reason: str) -> None:
    """Persist the permanent stop for one session fingerprint, so a
    service restart never reconnects a duplicated/dead key."""
    state = _read_mirror_state(home)
    state.update({"stopped_forever": True, "stopped_fp": session_fp,
                  "stopped_reason": reason,
                  "last_error": reason[:200]})
    try:
        _write_mirror_state(home, state)
    except OSError:
        pass


class MirrorWorker:
    """Second-copy worker, deliberately slow to protect the mirror
    account (Rafraf): one chunk at a time, long jittered gaps between
    messages, a daily byte cap, and automatic long pauses on any
    danger signal. State persists in mirror-state.json so pauses and
    the daily cap survive restarts; progress itself lives in the
    mirror_chunks table, so a restart simply resumes the scan.
    Env: RAFIDRIVE_MIRROR_GAP (s, default 8), _JITTER (8),
    _DAILY_BYTES (default 6 GiB), _ENABLED (0 disables)."""

    def __init__(self, drive: Drive, mirror_backend, home: Path,
                 session_fp: str | None = None):
        self.drive = drive
        self.backend = mirror_backend
        self.home = home
        self.session_fp = session_fp
        self.state_path = home / "mirror-state.json"
        self.gap = float(os.environ.get("RAFIDRIVE_MIRROR_GAP", "8"))
        self.jitter = float(os.environ.get("RAFIDRIVE_MIRROR_JITTER", "8"))
        self.daily_cap = int(os.environ.get(
            "RAFIDRIVE_MIRROR_DAILY_BYTES", str(6 * 1024 ** 3)))
        self.state = {"pause_until": 0, "day": "", "bytes_today": 0,
                      "last_error": "", "copied_total": 0,
                      "stopped_forever": False, "stopped_fp": None,
                      "stopped_reason": ""}
        try:
            self.state.update(json.loads(self.state_path.read_text()))
        except Exception:
            pass
        # A permanent stop binds to the session fingerprint that died.
        # A fresh independent login has a different fingerprint and is
        # the ONLY thing that clears it (legacy stops recorded before
        # fingerprints existed clear the same way, because the backend
        # factory only hands us a vetted independent session now).
        if self.state.get("stopped_forever") and session_fp and \
                self.state.get("stopped_fp") != session_fp:
            self.state.update({"stopped_forever": False,
                               "stopped_fp": None, "stopped_reason": "",
                               "pause_until": 0, "last_error": ""})
            self._save()
        self._stop = threading.Event()

    def _save(self):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state))
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_path)

    def _danger_pause(self, exc: Exception) -> float | None:
        """Seconds to pause for a danger signal, None = ordinary
        error (short backoff). Auth/session errors stop forever:
        retrying a duplicated/dead session only makes it worse."""
        name = type(exc).__name__
        if is_fatal_mirror_error(exc):
            self.state.update({
                "stopped_forever": True,
                "stopped_fp": self.session_fp,
                "stopped_reason": name})
            try:
                self._save()  # persist now, not after the next loop
            except OSError:
                pass
            return None
        if name in ("PeerFloodError", "FloodPremiumWaitError"):
            return 24 * 3600
        secs = getattr(exc, "seconds", None)
        if name == "FloodWaitError" and secs:
            return max(secs * 4, 3600)  # wait 4x what Telegram asked
        if name in ("SlowModeWaitError",):
            return max((secs or 60) * 4, 900)
        return None

    def status(self) -> dict:
        st = self.drive.mirror_status()
        st.update({"enabled": True,
                   "paused_until": int(self.state["pause_until"]),
                   "bytes_today": self.state["bytes_today"],
                   "daily_cap": self.daily_cap,
                   "last_error": self.state["last_error"],
                   "stopped": bool(self.state["stopped_forever"]),
                   "stopped_reason": self.state.get("stopped_reason", "")})
        return st

    def run_forever(self):
        import datetime
        backoff = 60
        while not self._stop.is_set():
            try:
                if self.state["stopped_forever"]:
                    return
                now = time.time()
                if now < self.state["pause_until"]:
                    self._stop.wait(min(300, self.state["pause_until"] - now))
                    continue
                today = datetime.date.today().isoformat()
                if self.state["day"] != today:
                    self.state.update(day=today, bytes_today=0)
                    self._save()
                if self.state["bytes_today"] >= self.daily_cap:
                    self._stop.wait(1800)  # resume tomorrow, quietly
                    continue
                pending = self.drive.mirror_pending(limit=1)
                if not pending:
                    self._stop.wait(120)  # idle scan for new verified files
                    continue
                sha = pending[0]["plain_sha"]
                n = self.drive.mirror_copy_chunk(self.backend, sha)
                self.state["bytes_today"] += n
                self.state["copied_total"] += 1
                self.state["last_error"] = ""
                self._save()
                backoff = 60
                # manifest to mirror hourly-ish: after every ~50 chunks
                if self.state["copied_total"] % 50 == 0:
                    try:
                        raw = json.dumps(self.drive.index.manifest(),
                                         separators=(",", ":")).encode()
                        payload = b"Z1" + zlib.compress(raw, 6) \
                            if len(raw) > 256 * 1024 else raw
                        self.backend.set_manifest(
                            MAGIC + _seal(self.drive.vault.master, payload,
                                          b"rafidrive-manifest-v1"))
                    except Exception:
                        pass
                gap = self.gap + secrets.randbelow(1000) / 1000.0 * self.jitter
                self._stop.wait(gap)
            except Exception as e:
                pause = self._danger_pause(e)
                self.state["last_error"] = f"{type(e).__name__}: {e}"[:200]
                if pause:
                    self.state["pause_until"] = time.time() + pause
                self._save()
                print(f"mirror: {self.state['last_error']}", file=sys.stderr)
                if self.state["stopped_forever"]:
                    return
                self._stop.wait(pause and 60 or backoff)
                backoff = min(backoff * 2, 1800)

    def start(self):
        t = threading.Thread(target=self.run_forever, daemon=True,
                             name="mirror")
        t.start()
        return t


def mirror_backend_from_secrets(vault: Vault):
    """Mirror TelegramBackend from vault secrets mirror_* keys, or
    None when not set up. Caps balance speed vs account safety:
    1 chunk at a time and 8 parts each way (primary uses 8 chunks /
    32 parts), 10s+jitter message pace. Posting to your OWN private
    channel is the lowest-risk Telegram action; the real load is
    part uploads, so that is what stays capped."""
    s = vault.secrets
    if os.environ.get("RAFIDRIVE_MIRROR_ENABLED", "1") == "0":
        return None
    problem = mirror_session_problem(s)
    if problem is not None:
        if problem != "not_configured":
            print(f"mirror disabled: {problem} — re-run mirror_setup.py "
                  f"for a fresh independent login; refusing to connect "
                  f"with the stored session", file=sys.stderr)
        return None
    fp = session_auth_fingerprint(s["mirror_session"])
    state = _read_mirror_state(vault.home)
    if state.get("stopped_forever") and state.get("stopped_fp") == fp:
        # This exact key already died once; never reconnect it.
        print("mirror disabled: session_dead "
              f"({state.get('stopped_reason') or 'fatal auth error'}) — "
              "re-run mirror_setup.py for a fresh independent login",
              file=sys.stderr)
        return None
    override = {"session": s["mirror_session"],
                "api_id": s.get("mirror_api_id") or s["api_id"],
                "api_hash": s.get("mirror_api_hash") or s["api_hash"],
                "channel_id": s["mirror_channel_id"]}
    backend = TelegramBackend(
        vault, pace_seconds=10.0, pace_jitter=10.0,
        secrets_override=override, label="RafiDrive Second Copy",
        caps={"up_chunks": 1, "down_chunks": 1,
              "up_parts": 8, "down_parts": 8})
    try:
        return backend.connect()
    except BaseException as e:
        # TelegramBackend._connect raises SystemExit for an
        # unauthorized session; that must disable the mirror, never
        # take the gallery down, and never be retried on restart.
        if isinstance(e, SystemExit) or is_fatal_mirror_error(e):
            reason = "session_unauthorized" if isinstance(e, SystemExit) \
                else type(e).__name__
            record_mirror_session_death(vault.home, fp, reason)
            print(f"mirror disabled: {reason} — session stopped "
                  f"permanently; re-run mirror_setup.py for a fresh "
                  f"independent login", file=sys.stderr)
            return None
        raise


def mirror_disabled_status(vault: Vault) -> dict:
    """Stats payload when no mirror worker is running: say WHY, so a
    dead/shared session is visible instead of a bare enabled:false."""
    if os.environ.get("RAFIDRIVE_MIRROR_ENABLED", "1") == "0":
        return {"enabled": False, "reason": "disabled_by_env"}
    problem = mirror_session_problem(vault.secrets)
    if problem is not None:
        return {"enabled": False, "reason": problem}
    fp = session_auth_fingerprint(vault.secrets.get("mirror_session"))
    state = _read_mirror_state(vault.home)
    if state.get("stopped_forever") and state.get("stopped_fp") == fp:
        return {"enabled": False, "reason": "session_dead",
                "stopped_reason": state.get("stopped_reason", "")}
    return {"enabled": False, "reason": "connect_failed"}

# ---------------------------------------------------------------- cli
def home_dir() -> Path:
    return Path(os.environ.get("RAFIDRIVE_HOME",
                               Path.home() / ".config" / "rafidrive"))


def unlock_vault(home: Path) -> Vault:
    v = Vault(home)
    if not v.exists:
        raise SystemExit("ماكو خزنة بعد — شغّل: rafidrive init")
    pw = os.environ.get("RAFIDRIVE_PASSPHRASE") or \
        getpass.getpass("كلمة مرور الخزنة: ")
    v.unlock(passphrase=pw)
    return v


def open_drive(home: Path, local: bool = False) -> Drive:
    v = unlock_vault(home)
    if local or os.environ.get("RAFIDRIVE_LOCAL"):
        backend = LocalBackend(home / "local-store")
    else:
        backend = TelegramBackend(v).connect()
    return Drive(home, v, backend)


def cmd_init(args):
    home = home_dir()
    v = Vault(home)
    if v.exists:
        raise SystemExit("الخزنة موجودة أصلاً")
    pw = getpass.getpass("اختر كلمة مرور قوية للخزنة: ")
    if pw != getpass.getpass("عيدها: ") or len(pw) < 12:
        raise SystemExit("كلمتين ما تطابقن أو قصيرة (12 حرف على الأقل)")
    recovery = v.create(pw)
    print("\nمفتاح الاسترجاع — اكتبه بورقة واحفظه بعيد عن الجهاز،")
    print("يظهر مرة وحدة بس، وبدونه وبدون كلمة المرور ملفاتك تضيع نهائياً:\n")
    print("  " + "-".join(recovery[i:i + 8]
                            for i in range(0, len(recovery), 8)))
    print("\nالخطوة الجاية: rafidrive login")


def cmd_login(args):
    """Interactive login ON the Kali terminal. Codes never leave it.

    Uses telethon.sync directly: TelegramBackend.client is None until
    its async _connect() runs, so the old code crashed on .start().
    An existing channel_id is reused — creating a fresh channel on
    re-login would orphan every chunk/manifest in the old one.
    """
    home = home_dir()
    v = unlock_vault(home)
    print("من my.telegram.org بحسابك الثانوي أنشئ تطبيق وجيب API ID وHash.")
    print("اكتبهم هنا بالترمنال مباشرة — لا ترسلهم بأي محادثة.")
    api_id = input("API ID: ").strip()
    api_hash = getpass.getpass("API Hash: ").strip()
    from telethon.sync import TelegramClient
    from telethon.sessions import StringSession
    from telethon.tl.functions.channels import CreateChannelRequest
    client = TelegramClient(
        StringSession(v.secrets.get("session") or None),
        int(api_id), api_hash,
        device_model="RafiDrive Kali", system_version="Linux",
        app_version="1.0")
    client.start()  # prompts phone / code / 2FA on this terminal
    try:
        me = client.get_me()
        print(f"تم الدخول: {me.first_name} (@{me.username}) id={me.id}")
        v.secrets.update({"api_id": api_id, "api_hash": api_hash})
        if not v.secrets.get("channel_id"):
            result = client(CreateChannelRequest(
                title="RafiDrive Vault",
                about="Encrypted vault. Do not delete messages here.",
                megagroup=False))
            channel = result.chats[0]
            v.secrets["channel_id"] = channel.id
            print(f"انعملت قناة خاصة للخزنة: {channel.id}")
        v.secrets["session"] = client.session.save()
        v.save_secrets()
    finally:
        client.disconnect()
    print("انحفظت الجلسة مشفّرة داخل الخزنة. فعّل التحقق بخطوتين بالحساب.")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rafidrive",
                                 description="خزنة ملفات مشفّرة على تيليجرام")
    ap.add_argument("--local", action="store_true",
                    help="مخزن محلي للتجربة بدل تيليجرام")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sub.add_parser("login")
    p = sub.add_parser("put"); p.add_argument("file"); p.add_argument("remote", nargs="?")
    p.add_argument("--fast", action="store_true",
                   help="بدون تحقق بعد الرفع (ينعلم غير موثّق)")
    p = sub.add_parser("get"); p.add_argument("remote"); p.add_argument("dest", nargs="?")
    p = sub.add_parser("ls"); p.add_argument("prefix", nargs="?", default="")
    p = sub.add_parser("rm"); p.add_argument("remote")
    p = sub.add_parser("restore"); p.add_argument("remote")
    p = sub.add_parser("purge"); p.add_argument("--force", action="store_true")
    sub.add_parser("verify")
    sub.add_parser("pull-manifest")
    sub.add_parser("status")
    sub.add_parser("mirror-status")
    args = ap.parse_args(argv)
    home = home_dir()

    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "login":
        return cmd_login(args)

    drive = open_drive(home, local=args.local)
    if args.cmd == "put":
        local = Path(args.file)
        remote = normalize_remote_path(args.remote or local.name)
        r = drive.put(local, remote, verify=not args.fast)
        print(f"انرفع {r['path']} ({r['size']} بايت، {r['chunks']} قطعة، "
              f"جديد {r['uploaded']}، مكرر {r['reused']}) "
              f"{'وموثّق بالبصمة ✓' if r['verified'] else 'غير موثّق ⚠'}")
    elif args.cmd == "get":
        dest = Path(args.dest or Path(args.remote).name)
        r = drive.get(args.remote, dest)
        print(f"نزل {r['path']} → {dest} والبصمة مطابقة ✓")
    elif args.cmd == "ls":
        for r in drive.ls(args.prefix):
            mark = "✓" if r["verified"] else "⚠ غير موثّق"
            print(f"{r['size']:>12}  v{r['version']}  {mark}  {r['path']}")
    elif args.cmd == "rm":
        drive.rm(args.remote)
        print(f"انحذف {args.remote} (يبقى قابل للاسترجاع {RETENTION_DAYS} يوم)")
    elif args.cmd == "restore":
        drive.restore(args.remote)
        print(f"استرجع {args.remote} ✓")
    elif args.cmd == "purge":
        print(f"انمسحت نهائياً {drive.purge(force=args.force)} قطعة")
    elif args.cmd == "verify":
        r = drive.verify_all()
        print(f"سليم {r['ok']}، تالف/مفقود {r['bad']}")
    elif args.cmd == "pull-manifest":
        print("استرجع الفهرس من القناة ✓" if drive.pull_manifest()
              else "ما لكيت فهرس بالقناة")
    elif args.cmd == "mirror-status":
        print(json.dumps(drive.mirror_status(), ensure_ascii=False))
    elif args.cmd == "status":
        files = drive.ls()
        total = sum(r["size"] for r in files)
        print(f"ملفات: {len(files)}، الحجم الكلي: {total / 1e9:.2f} GB، "
              f"حجم القطعة: {drive.vault.chunk_size // (1024*1024)} MiB")


if __name__ == "__main__":
    main()
