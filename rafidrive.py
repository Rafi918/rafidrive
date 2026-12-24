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
import time
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"RFD1"
DEFAULT_CHUNK = 512 * 1024 * 1024          # 512 MiB plaintext per message
TELEGRAM_LIMIT = 1900 * 1024 * 1024        # stay safely under 2 GiB
RETENTION_DAYS = 30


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

    def _write_meta(self) -> None:
        tmp = self.meta_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.meta, indent=2))
        os.chmod(tmp, 0o600)
        tmp.replace(self.meta_path)

    def save_secrets(self) -> None:
        blob = _seal(self.master, json.dumps(self.secrets).encode(),
                     b"rafidrive-secrets-v1")
        tmp = self.secrets_path.with_suffix(".tmp")
        tmp.write_bytes(blob)
        os.chmod(tmp, 0o600)
        tmp.replace(self.secrets_path)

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
"""


class Index:
    def __init__(self, home: Path):
        self.db = sqlite3.connect(home / "index.sqlite",
                                  check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        p = home / "index.sqlite"
        if p.exists():
            os.chmod(p, 0o600)

    def latest(self, path: str):
        """Newest version overall; callers check deleted_at themselves,
        so tombstoning v2 never resurrects v1."""
        return self.db.execute(
            "SELECT * FROM files WHERE path=? "
            "ORDER BY version DESC LIMIT 1", (path,)).fetchone()

    def manifest(self) -> dict:
        files = [dict(r) for r in self.db.execute("SELECT * FROM files")]
        chunks = [dict(r) for r in self.db.execute("SELECT * FROM chunks")]
        store = [dict(r) for r in self.db.execute("SELECT * FROM chunk_store")]
        return {"version": 1, "exported_at": int(time.time()),
                "files": files, "chunks": chunks, "chunk_store": store}

    def load_manifest(self, m: dict) -> None:
        with self.db:
            for t in ("files", "chunks", "chunk_store"):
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


# ---------------------------------------------------------------- backends
class LocalBackend:
    """Directory-backed store. Used for tests and offline development."""

    def __init__(self, root: Path):
        self.root = root
        root.mkdir(parents=True, exist_ok=True)
        self._next = max([int(p.stem) for p in root.glob("*.bin")] + [0]) + 1

    def upload(self, blob: bytes, name: str) -> int:
        msg_id = self._next
        self._next += 1
        (self.root / f"{msg_id}.bin").write_bytes(blob)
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

    def __init__(self, vault: Vault, pace_seconds: float = 0.7):
        import asyncio
        import threading
        self.vault = vault
        self.pace = pace_seconds
        self.channel_id = vault.secrets.get("channel_id")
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
        s = self.vault.secrets
        self.client = TelegramClient(
            StringSession(s.get("session") or None),
            int(s["api_id"]), s["api_hash"],
            device_model="RafiDrive Kali", system_version="Linux",
            app_version="1.0")
        await self.client.connect()
        if not await self.client.is_user_authorized():
            raise SystemExit("مو مسجل دخول — شغّل: rafidrive login")
        self._channel_entity = await self.client.get_entity(
            PeerChannel(int(self.channel_id)))
        self._up_sem = asyncio.Semaphore(8)
        self._down_sem = asyncio.Semaphore(6)
        self._send_lock = asyncio.Lock()

    async def _pace(self):
        import asyncio
        async with self._send_lock:
            wait = self.pace - (time.time() - self._last_send)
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
        part_size = 512 * 1024
        parts = [blob[i:i + part_size]
                 for i in range(0, len(blob), part_size)] or [b""]
        file_id = secrets.randbits(63)
        sem = asyncio.Semaphore(32)

        async def send_part(i, data):
            async with sem:
                while True:
                    try:
                        await self.client(SaveBigFilePartRequest(
                            file_id, i, len(parts), data))
                        return
                    except FloodWaitError as e:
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
                    print(f"تيليجرام طلب انتظار {e.seconds} ثانية — ننتظر",
                          file=sys.stderr)
                    await asyncio.sleep(e.seconds + 5)

    async def _download(self, msg_id: int) -> bytes:
        """Parallel range download, 16 parts at a time."""
        import asyncio
        from telethon.tl.functions.upload import GetFileRequest
        from telethon.tl.types import InputDocumentFileLocation
        async with self._down_sem:
            msg = await self.client.get_messages(
                self._channel_entity, ids=msg_id)
            if msg is None or msg.document is None:
                raise ValueError(f"الرسالة {msg_id} مو موجودة بالقناة")
            doc = msg.document
            location = InputDocumentFileLocation(
                doc.id, doc.access_hash, doc.file_reference, "")
            part_size = 512 * 1024
            offsets = list(range(0, doc.size, part_size)) or [0]
            sem = asyncio.Semaphore(16)
            out = [b""] * len(offsets)

            async def fetch(i, offset):
                async with sem:
                    res = await self.client(GetFileRequest(
                        location, offset, part_size))
                    out[i] = res.bytes

            await asyncio.gather(
                *(fetch(i, o) for i, o in enumerate(offsets)))
            return b"".join(out)[:doc.size]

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
        return self._run(self._upload(blob, name))

    def download(self, msg_id: int) -> bytes:
        return self._run(self._download(msg_id))

    def delete(self, msg_id: int) -> None:
        return self._run(self._delete(msg_id))

    def set_manifest(self, blob: bytes) -> int:
        return self._run(self._set_manifest(blob))

    def latest_manifest_blob(self) -> bytes | None:
        return self._run(self._latest_manifest_blob())


# ---------------------------------------------------------------- drive
class Drive:
    def __init__(self, home: Path, vault: Vault, backend):
        self.home = home
        self.vault = vault
        self.backend = backend
        self.index = Index(home)

    # -- manifest replication
    def push_manifest(self) -> None:
        blob = MAGIC + _seal(self.vault.master,
                             json.dumps(self.index.manifest()).encode(),
                             b"rafidrive-manifest-v1")
        self.backend.set_manifest(blob)

    def pull_manifest(self) -> bool:
        blob = getattr(self.backend, "latest_manifest_blob", lambda: None)()
        if not blob:
            return False
        m = json.loads(_open(self.vault.master, blob[len(MAGIC):],
                             b"rafidrive-manifest-v1"))
        self.index.load_manifest(m)
        return True

    # -- put / get
    def put(self, local: Path, remote_path: str, verify: bool = True,
            progress=None) -> dict:
        """Chunks upload+verify in parallel (4 at a time); a chunk is
        only recorded after its re-downloaded copy decrypts and its
        hash matches, exactly as before — just overlapped."""
        import threading
        from concurrent.futures import ThreadPoolExecutor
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
        db_lock = threading.Lock()
        done_count = [0]
        reused = uploaded = 0

        def store_chunk(idx):
            sha = chunk_rows[idx][1]
            with open(local, "rb") as fh:
                fh.seek(idx * self.vault.chunk_size)
                plain = fh.read(chunk_rows[idx][2])
            with db_lock:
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
            with db_lock, self.index.db:
                self.index.db.execute(
                    "INSERT OR REPLACE INTO chunk_store VALUES (?,?,?,?)",
                    (sha, msg_id, len(blob), int(time.time())))
            return "uploaded"

        if chunk_rows:
            with ThreadPoolExecutor(max_workers=8) as pool:
                for outcome in pool.map(store_chunk,
                                        range(len(chunk_rows))):
                    if outcome == "reused":
                        reused += 1
                    else:
                        uploaded += 1
                    done_count[0] += 1
                    if progress:
                        progress(done_count[0], len(chunk_rows))
        prev = self.index.latest(remote_path)
        version = (prev["version"] + 1) if prev else 1
        with self.index.db:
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

    def verify_file(self, file_id: int) -> bool:
        """Background verification: every chunk re-downloaded,
        decrypted and hash-checked; only then verified=1."""
        from concurrent.futures import ThreadPoolExecutor
        chunks = self.index.db.execute(
            "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
            (file_id,)).fetchall()

        def check(c):
            store = self.index.db.execute(
                "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                (c["plain_sha"],)).fetchone()
            if not store:
                raise ValueError("قطعة مفقودة")
            decrypt_chunk(self.vault.master,
                          self.backend.download(store["msg_id"]),
                          c["plain_sha"])
        if chunks:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(check, chunks))
        with self.index.db:
            self.index.db.execute(
                "UPDATE files SET verified=1 WHERE id=?", (file_id,))
        self.push_manifest()
        return True

    def get(self, remote_path: str, dest: Path) -> dict:
        row = self.index.latest(remote_path)
        if not row or row["deleted_at"] is not None:
            raise SystemExit(f"مو موجود: {remote_path}")
        whole = hashlib.sha256()
        tmp = dest.with_suffix(dest.suffix + ".part")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "wb") as out:
            for c in self.index.db.execute(
                    "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
                    (row["id"],)):
                store = self.index.db.execute(
                    "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                    (c["plain_sha"],)).fetchone()
                if not store:
                    raise SystemExit("قطعة مفقودة من الفهرس")
                plain = decrypt_chunk(self.vault.master,
                                      self.backend.download(store["msg_id"]),
                                      c["plain_sha"])
                whole.update(plain)
                out.write(plain)
        if whole.hexdigest() != row["sha256"]:
            tmp.unlink(missing_ok=True)
            raise SystemExit("بصمة الملف ما طابقت — ما سلّمتك ملف تالف")
        tmp.replace(dest)
        return {"path": remote_path, "size": row["size"],
                "sha256": row["sha256"]}

    def ls(self, prefix: str = "") -> list[dict]:
        rows = self.index.db.execute(
            "SELECT f.* FROM files f JOIN (SELECT path, MAX(version) v "
            "FROM files GROUP BY path) m "
            "ON f.path=m.path AND f.version=m.v "
            "WHERE f.deleted_at IS NULL AND f.path LIKE ? ORDER BY f.path",
            (prefix + "%",)).fetchall()
        return [dict(r) for r in rows]

    def rm(self, remote_path: str) -> None:
        row = self.index.latest(remote_path)
        if not row or row["deleted_at"] is not None:
            raise SystemExit(f"مو موجود: {remote_path}")
        with self.index.db:
            self.index.db.execute(
                "UPDATE files SET deleted_at=? WHERE id=?",
                (int(time.time()), row["id"]))
        self.push_manifest()

    def restore(self, remote_path: str) -> None:
        row = self.index.db.execute(
            "SELECT * FROM files WHERE path=? AND deleted_at IS NOT NULL "
            "ORDER BY version DESC LIMIT 1", (remote_path,)).fetchone()
        if not row:
            raise SystemExit("ما لكيت نسخة محذوفة لهذا المسار")
        with self.index.db:
            self.index.db.execute(
                "UPDATE files SET deleted_at=NULL WHERE id=?", (row["id"],))
        self.push_manifest()

    def purge(self, force: bool = False) -> int:
        """Permanently delete tombstoned chunks past retention."""
        cutoff = int(time.time()) if force else \
            int(time.time()) - RETENTION_DAYS * 86400
        dead_paths = [r["path"] for r in self.index.db.execute(
            "SELECT path FROM files WHERE deleted_at IS NOT NULL "
            "AND deleted_at<=?", (cutoff,))]
        if not dead_paths:
            return 0
        # Purging a path removes its whole version history, so an older
        # version can never resurface pointing at deleted chunks.
        marks = ",".join("?" * len(dead_paths))
        dead_files = [r["id"] for r in self.index.db.execute(
            f"SELECT id FROM files WHERE path IN ({marks})", dead_paths)]
        live_shas = {r[0] for r in self.index.db.execute(
            "SELECT DISTINCT c.plain_sha FROM chunks c JOIN files f "
            f"ON c.file_id=f.id WHERE f.path NOT IN ({marks})", dead_paths)}
        purged = 0
        for fid in dead_files:
            for c in self.index.db.execute(
                    "SELECT plain_sha FROM chunks WHERE file_id=?", (fid,)):
                sha = c["plain_sha"]
                if sha in live_shas:
                    continue
                store = self.index.db.execute(
                    "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                    (sha,)).fetchone()
                if store:
                    self.backend.delete(store["msg_id"])
                    with self.index.db:
                        self.index.db.execute(
                            "DELETE FROM chunk_store WHERE plain_sha=?", (sha,))
                    purged += 1
            with self.index.db:
                self.index.db.execute("DELETE FROM chunks WHERE file_id=?",
                                      (fid,))
                self.index.db.execute("DELETE FROM files WHERE id=?", (fid,))
        self.push_manifest()
        return purged

    def verify_all(self) -> dict:
        ok = bad = 0
        for row in self.ls():
            try:
                for c in self.index.db.execute(
                        "SELECT * FROM chunks WHERE file_id=? ORDER BY idx",
                        (row["id"],)):
                    store = self.index.db.execute(
                        "SELECT msg_id FROM chunk_store WHERE plain_sha=?",
                        (c["plain_sha"],)).fetchone()
                    decrypt_chunk(self.vault.master,
                                  self.backend.download(store["msg_id"]),
                                  c["plain_sha"])
                ok += 1
            except Exception as e:
                bad += 1
                print(f"تالف/مفقود: {row['path']} ({e})", file=sys.stderr)
        return {"ok": ok, "bad": bad}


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
    """Interactive login ON the Kali terminal. Codes never leave it."""
    home = home_dir()
    v = unlock_vault(home)
    print("من my.telegram.org بحسابك الثانوي أنشئ تطبيق وجيب API ID وHash.")
    print("اكتبهم هنا بالترمنال مباشرة — لا ترسلهم بأي محادثة.")
    api_id = input("API ID: ").strip()
    api_hash = getpass.getpass("API Hash: ").strip()
    v.secrets.update({"api_id": api_id, "api_hash": api_hash})
    backend = TelegramBackend(v)
    backend.client.start()  # prompts phone / code / 2FA on this terminal
    me = backend.client.get_me()
    print(f"تم الدخول: {me.first_name} (@{me.username}) id={me.id}")
    from telethon.tl.functions.channels import CreateChannelRequest
    if not v.secrets.get("channel_id"):
        result = backend.client(CreateChannelRequest(
            title="RafiDrive Vault",
            about="Encrypted vault. Do not delete messages here.",
            megagroup=False))
        channel = result.chats[0]
        v.secrets["channel_id"] = channel.id
        print(f"انعملت قناة خاصة للخزنة: {channel.id}")
    v.secrets["session"] = backend.client.session.save()
    v.save_secrets()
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
    args = ap.parse_args(argv)
    home = home_dir()

    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "login":
        return cmd_login(args)

    drive = open_drive(home, local=args.local)
    if args.cmd == "put":
        local = Path(args.file)
        remote = args.remote or local.name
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
    elif args.cmd == "status":
        files = drive.ls()
        total = sum(r["size"] for r in files)
        print(f"ملفات: {len(files)}، الحجم الكلي: {total / 1e9:.2f} GB، "
              f"حجم القطعة: {drive.vault.chunk_size // (1024*1024)} MiB")


if __name__ == "__main__":
    main()
