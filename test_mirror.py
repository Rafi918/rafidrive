#!/usr/bin/env python3
"""Mirror (second copy) tests with local backends."""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
os.environ.setdefault("RAFIDRIVE_MIRROR_GAP", "0")
os.environ.setdefault("RAFIDRIVE_MIRROR_JITTER", "0")

import rafidrive  # noqa: E402
from rafidrive import (Drive, LocalBackend, MirrorWorker, Vault,  # noqa: E402
                       is_fatal_mirror_error, mirror_backend_from_secrets,
                       mirror_disabled_status, mirror_session_problem,
                       session_auth_fingerprint)


def fake_string_session(key: bytes, dc: int = 2,
                        ip: bytes = b"\x5d\xb8\xd8\x5a") -> str:
    """Telethon StringSession wire format, built by hand (no login)."""
    import base64
    import struct
    raw = struct.pack(">B", dc) + ip + struct.pack(">H", 443) + key
    return "1" + base64.urlsafe_b64encode(raw).decode()


class FloodWaitError(Exception):
    seconds = 300


class PeerFloodError(Exception):
    pass


def main():
    with tempfile.TemporaryDirectory() as td:
        home = Path(td)
        v = Vault(home)
        v.create("test-passphrase-123")
        v.meta["chunk_size"] = 1024
        primary = LocalBackend(home / "primary")
        mirror = LocalBackend(home / "mirror")
        drive = Drive(home, v, primary)

        f1 = home / "a.bin"; f1.write_bytes(os.urandom(3000))
        f2 = home / "b.bin"; f2.write_bytes(os.urandom(500))
        r1 = drive.put(f1, "a.bin", verify=True)
        r2 = drive.put(f2, "b.bin", verify=False)  # unverified: not mirrored

        st = drive.mirror_status()
        assert st["files_total"] == 1 and st["files_done"] == 0, st
        assert st["chunks_total"] == 3, st

        worker = MirrorWorker(drive, mirror, home)
        # danger-signal policy
        assert worker._danger_pause(FloodWaitError()) == 3600
        assert worker._danger_pause(PeerFloodError()) == 24 * 3600
        class AuthKeyDuplicatedError(Exception): pass
        worker._danger_pause(AuthKeyDuplicatedError())
        assert worker.state["stopped_forever"] is True
        worker.state["stopped_forever"] = False

        # copy all pending sequentially (worker loop body, one pass)
        while True:
            pending = drive.mirror_pending(limit=1)
            if not pending:
                break
            drive.mirror_copy_chunk(mirror, pending[0]["plain_sha"])
        st = drive.mirror_status()
        assert st["chunks_done"] == 3 and st["files_done"] == 1, st
        assert drive.file_mirrored(r1["id"]) is True
        assert drive.file_mirrored(r2["id"]) is False

        # resume: fresh Drive on same home sees mirror progress
        drive2 = Drive(home, v, primary)
        assert drive2.mirror_status()["chunks_done"] == 3
        assert drive2.mirror_pending() == []

        # manifest roundtrip carries mirror rows; v1 manifest still loads
        m = drive.index.manifest()
        assert len(m["mirror_chunks"]) == 3
        drive2.index.load_manifest(m)
        m1 = {k: val for k, val in m.items() if k != "mirror_chunks"}
        drive2.index.load_manifest(m1)  # must not crash

        # daily cap + pause persist across worker instances
        worker.state.update(day="2026-12-24", bytes_today=123,
                            pause_until=time.time() + 9999)
        worker._save()
        w2 = MirrorWorker(drive, mirror, home)
        assert w2.state["bytes_today"] == 123
        assert w2.state["pause_until"] > time.time()
        assert w2.status()["enabled"] is True

        # deleted file leaves the mirror queue
        drive.verify_file(r2["id"])
        assert drive.mirror_status()["files_total"] == 2
        drive.rm("b.bin")
        assert drive.mirror_status()["files_total"] == 1

        # regression 2026-12-24: live mirror died with "bytes or str
        # expected, not bytearray" — Telegram _download returns
        # bytearray and Telethon upload rejects it. Simulate both.
        class StrictBackend:
            def __init__(self, inner): self.inner = inner
            def download(self, msg_id):
                return bytearray(self.inner.download(msg_id))
            def upload(self, blob, name):
                if not isinstance(blob, bytes):
                    raise TypeError(
                        "bytes or str expected, not "
                        + type(blob).__name__)
                return self.inner.upload(blob, name)
            def __getattr__(self, k): return getattr(self.inner, k)

        drive3 = Drive(home, v, StrictBackend(primary))
        drive3.index.db.execute("DELETE FROM mirror_chunks")
        drive3.index.db.commit()
        strict_mirror = StrictBackend(LocalBackend(home / "mirror2"))
        while True:
            pending = drive3.mirror_pending(limit=1)
            if not pending:
                break
            drive3.mirror_copy_chunk(strict_mirror,
                                     pending[0]["plain_sha"])
        assert drive3.mirror_status()["files_done"] == 1
    # ---- session isolation (2026-12-25 AuthKeyDuplicated incident) ----
    key_a, key_b, key_c = os.urandom(256), os.urandom(256), os.urandom(256)
    sess_a = fake_string_session(key_a)
    # same auth key, other DC/IP: same fingerprint (shared key detected)
    assert session_auth_fingerprint(sess_a) == \
        session_auth_fingerprint(fake_string_session(
            key_a, dc=4, ip=b"\x01\x02\x03\x04"))
    assert session_auth_fingerprint(sess_a) != \
        session_auth_fingerprint(fake_string_session(key_b))
    assert session_auth_fingerprint(fake_string_session(bytes(256))) is None
    assert session_auth_fingerprint("garbage") is None
    assert session_auth_fingerprint(None) is None
    assert session_auth_fingerprint("") is None

    fp_b = session_auth_fingerprint(fake_string_session(key_b))
    base = {"session": sess_a, "api_id": "1", "api_hash": "h",
            "mirror_session": fake_string_session(key_b),
            "mirror_channel_id": 42}
    # legacy copied session (no origin tag): refused, never connected
    assert mirror_session_problem(base) == "legacy_shared_session"
    assert mirror_session_problem({}) == "not_configured"
    good = dict(base, mirror_session_origin="independent-login",
                mirror_session_fp=fp_b)
    assert mirror_session_problem(good) is None
    assert mirror_session_problem(
        dict(good, mirror_session_fp="0" * 64)) == "fingerprint_mismatch"
    assert mirror_session_problem(
        dict(good, mirror_session_dead_fp=fp_b)) == "session_dead"
    same = dict(good, mirror_session=sess_a,
                mirror_session_fp=session_auth_fingerprint(sess_a))
    assert mirror_session_problem(same) == "same_as_primary"

    with tempfile.TemporaryDirectory() as td2:
        home2 = Path(td2)
        v2 = Vault(home2)
        v2.create("test-passphrase-456")
        # legacy session: factory returns None WITHOUT constructing a
        # backend (i.e. without any chance of connecting the dead key)
        built = []

        class FakeBackend:
            def __init__(self, *a, **k):
                built.append(1)
                self.exc = FakeBackend.next_exc

            def connect(self):
                if self.exc:
                    raise self.exc
                return self
        FakeBackend.next_exc = None
        real_backend = rafidrive.TelegramBackend
        rafidrive.TelegramBackend = FakeBackend
        try:
            v2.secrets.update(base)
            assert mirror_backend_from_secrets(v2) is None
            assert built == [], "legacy session must never connect"
            assert mirror_disabled_status(v2)["reason"] == \
                "legacy_shared_session"

            # vetted session whose connect dies with AuthKeyDuplicated:
            # permanent stop persisted, second attempt never connects
            class AuthKeyDuplicatedError(Exception):
                pass
            v2.secrets.update(good)
            FakeBackend.next_exc = AuthKeyDuplicatedError(
                "AUTH_KEY_DUPLICATED")
            assert mirror_backend_from_secrets(v2) is None
            assert len(built) == 1
            st2 = rafidrive._read_mirror_state(home2)
            assert st2["stopped_forever"] is True
            assert st2["stopped_fp"] == fp_b
            assert mirror_backend_from_secrets(v2) is None
            assert len(built) == 1, "dead session must not be retried"
            assert mirror_disabled_status(v2)["reason"] == "session_dead"

            # unauthorized (SystemExit from _connect): same treatment,
            # and it must not propagate and kill the gallery
            fp_c = session_auth_fingerprint(fake_string_session(key_c))
            v2.secrets.update(
                mirror_session=fake_string_session(key_c),
                mirror_session_fp=fp_c)
            FakeBackend.next_exc = SystemExit("not logged in")
            assert mirror_backend_from_secrets(v2) is None
            assert rafidrive._read_mirror_state(home2)["stopped_fp"] == fp_c

            # healthy vetted session connects
            FakeBackend.next_exc = None
            (home2 / "mirror-state.json").unlink()
            assert mirror_backend_from_secrets(v2) is not None
        finally:
            rafidrive.TelegramBackend = real_backend

        # worker stop binds to fingerprint: new login clears, same not
        drive_h = Drive(home2, v2, LocalBackend(home2 / "p"))
        rafidrive._write_mirror_state(home2, {
            "stopped_forever": True, "stopped_fp": fp_b,
            "stopped_reason": "AuthKeyDuplicatedError",
            "bytes_today": 7, "day": "2026-12-25", "copied_total": 3,
            "pause_until": 0, "last_error": "x"})
        w_same = MirrorWorker(drive_h, LocalBackend(home2 / "m"), home2,
                              session_fp=fp_b)
        assert w_same.state["stopped_forever"] is True
        w_new = MirrorWorker(drive_h, LocalBackend(home2 / "m"), home2,
                             session_fp=fp_c)
        assert w_new.state["stopped_forever"] is False
        assert w_new.state["bytes_today"] == 7  # counters survive
        # fatal detection: wrapped + message-only forms; persists at once
        try:
            try:
                raise AuthKeyDuplicatedError("dup")
            except Exception as inner:
                raise RuntimeError("wrapped") from inner
        except RuntimeError as wrapped:
            assert is_fatal_mirror_error(wrapped)
            w_new._danger_pause(wrapped)
        assert w_new.state["stopped_forever"] is True
        assert rafidrive._read_mirror_state(home2)["stopped_fp"] == fp_c
        assert is_fatal_mirror_error(Exception("AUTH_KEY_DUPLICATED"))
        assert not is_fatal_mirror_error(Exception("network down"))

    # mirror_setup: session files refused before touching the vault;
    # new-session validation; state reset keeps counters
    import mirror_setup
    assert mirror_setup.main(
        ["--session", "/home/rafi/tg-bridge/bridge.session"]) == 2
    assert mirror_setup.main(
        ["--session", "/home/rafi/telnet_hunter/reader.session"]) == 2
    assert "REFUSED" in mirror_setup.refuse_session_file("x.session")
    assert mirror_setup.validate_new_session(
        fake_string_session(key_b), {"session": sess_a}) == fp_b
    for bad_secrets in ({"session": fake_string_session(key_b)},
                        {"mirror_session": fake_string_session(key_b)}):
        try:
            mirror_setup.validate_new_session(
                fake_string_session(key_b), bad_secrets)
            raise AssertionError("shared key accepted")
        except ValueError:
            pass
    with tempfile.TemporaryDirectory() as td3:
        home3 = Path(td3)
        rafidrive._write_mirror_state(home3, {
            "stopped_forever": True, "stopped_fp": fp_b,
            "bytes_today": 9, "copied_total": 4})
        assert mirror_setup.reset_mirror_state(home3, fp_b) is False
        assert mirror_setup.reset_mirror_state(home3, fp_c) is True
        st3 = rafidrive._read_mirror_state(home3)
        assert st3["stopped_forever"] is False and st3["bytes_today"] == 9
        # QR renderer works offline with a dummy token
        assert mirror_setup.render_qr("tg://login?token=TESTDUMMY") is True

    # full setup flow against a fake Telethon (no network, no login):
    # fresh QR login -> reuse channel -> encrypted store -> stop cleared
    import asyncio
    import types as _types

    def install_fake_telethon(username, new_key):
        created = []
        fake = _types.ModuleType("telethon")
        sessions = _types.ModuleType("telethon.sessions")
        errors = _types.ModuleType("telethon.errors")
        tl = _types.ModuleType("telethon.tl")
        funcs = _types.ModuleType("telethon.tl.functions")
        chans = _types.ModuleType("telethon.tl.functions.channels")
        tltypes = _types.ModuleType("telethon.tl.types")

        class FakeStringSession:
            def __init__(self, s=None):
                self.auth_key = None
                self._s = s

            def save(self):
                return fake_string_session(new_key)
        sessions.StringSession = FakeStringSession

        class SessionPasswordNeededError(Exception):
            pass
        errors.SessionPasswordNeededError = SessionPasswordNeededError

        class CreateChannelRequest:
            def __init__(self, **k):
                created.append(k)
        chans.CreateChannelRequest = CreateChannelRequest

        class PeerChannel:
            def __init__(self, cid):
                self.channel_id = cid
        tltypes.PeerChannel = PeerChannel

        class FakeQR:
            url = "tg://login?token=FAKE"

            async def wait(self, timeout=None):
                return None

        class FakeClient:
            logged_out = False
            disconnected = False

            def __init__(self, session, api_id, api_hash, **k):
                assert session.auth_key is None  # starts empty, always
                self.session = session

            async def connect(self):
                pass

            async def qr_login(self):
                return FakeQR()

            async def get_me(self):
                return _types.SimpleNamespace(username=username, id=999)

            async def get_entity(self, peer):
                return peer

            async def log_out(self):
                FakeClient.logged_out = True

            async def disconnect(self):
                FakeClient.disconnected = True

            async def __call__(self, req):
                return _types.SimpleNamespace(
                    chats=[_types.SimpleNamespace(id=777)])
        fake.TelegramClient = FakeClient
        mods = {"telethon": fake, "telethon.sessions": sessions,
                "telethon.errors": errors, "telethon.tl": tl,
                "telethon.tl.functions": funcs,
                "telethon.tl.functions.channels": chans,
                "telethon.tl.types": tltypes}
        saved = {k: sys.modules.get(k) for k in mods}
        sys.modules.update(mods)
        return saved, created, FakeClient

    def restore_modules(saved):
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v

    with tempfile.TemporaryDirectory() as td4:
        home4 = Path(td4)
        v4 = Vault(home4)
        v4.create("test-passphrase-789")
        v4.secrets.update({
            "session": sess_a, "api_id": "1", "api_hash": "h",
            "mirror_session": fake_string_session(key_b),  # legacy dead
            "mirror_channel_id": 42, "mirror_username": "Rafraf_AI"})
        v4.save_secrets()
        rafidrive._write_mirror_state(home4, {
            "stopped_forever": True, "stopped_fp": fp_b,
            "bytes_today": 5, "copied_total": 2})
        args = _types.SimpleNamespace(login="qr",
                                      expect_username="Rafraf_AI")
        saved, created, FakeClient = install_fake_telethon(
            "Rafraf_AI", key_c)
        try:
            rc = asyncio.run(mirror_setup.run_setup(args, v4, "1", "h"))
        finally:
            restore_modules(saved)
        assert rc == 0 and created == [], "must reuse channel 42"
        assert v4.secrets["mirror_channel_id"] == 42
        assert v4.secrets["mirror_session_origin"] == "independent-login"
        assert v4.secrets["mirror_session_fp"] == \
            session_auth_fingerprint(fake_string_session(key_c))
        assert mirror_session_problem(v4.secrets) is None
        assert rafidrive._read_mirror_state(home4)["stopped_forever"] \
            is False
        # stored encrypted: session string nowhere in secrets.enc bytes
        assert fake_string_session(key_c).encode() not in \
            (home4 / "secrets.enc").read_bytes()
        # and a fresh unlock sees the independent session
        v4b = Vault(home4)
        v4b.unlock(passphrase="test-passphrase-789")
        assert mirror_session_problem(v4b.secrets) is None

        # wrong account scans: fresh session revoked, config untouched
        before = dict(v4.secrets)
        saved, created, FakeClient = install_fake_telethon(
            "SomeoneElse", os.urandom(256))
        try:
            rc = asyncio.run(mirror_setup.run_setup(args, v4, "1", "h"))
        finally:
            restore_modules(saved)
        assert rc == 4 and FakeClient.logged_out is True
        assert v4.secrets == before

    print("ALL MIRROR TESTS PASSED")


if __name__ == "__main__":
    main()
