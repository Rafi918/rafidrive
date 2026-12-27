#!/usr/bin/env python3
"""Reliability/security tests: stale .part cleanup, disk-space guard,
zip entry sanitization, and CLI remote_path normalization.

Run: python3 test_reliability.py   (local backend, no Telegram)
"""
import hashlib
import http.client
import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
_UNIT_HOME = Path(tempfile.mkdtemp(prefix="rafidrive-rel-"))
os.environ["RAFIDRIVE_HOME"] = str(_UNIT_HOME)
from rafidrive import Drive, LocalBackend, Vault, main as drive_main  # noqa: E402
from rafidrive import normalize_remote_path  # noqa: E402
import rafidrive_web as web  # noqa: E402

PASS = "correct horse battery staple"
TOKEN = "test-app-token-reliability"
PORT = None


def make_drive(tmp: Path, chunk=1024):
    v = Vault(tmp)
    v.create(PASS)
    v.meta["chunk_size"] = chunk
    v._write_meta()
    return Drive(tmp, v, LocalBackend(tmp / "store"))


def test_normalize_remote_path():
    assert normalize_remote_path("docs/a.bin") == "docs/a.bin"
    assert normalize_remote_path("docs/./a.bin") == "docs/a.bin"
    assert normalize_remote_path("docs//a.bin") == "docs/a.bin"
    assert normalize_remote_path("/docs/a.bin") == "docs/a.bin"
    assert normalize_remote_path("docs\\a.bin") == "docs/a.bin"
    assert normalize_remote_path("docs/../a.bin") == "a.bin"
    for bad in ("", "   ", "..", "../x", "/../x", "foo/../../x", "a/\x00b"):
        try:
            normalize_remote_path(bad)
            raise AssertionError(f"accepted unsafe path {bad!r}")
        except SystemExit:
            pass
    print("normalize_remote_path OK")


def test_cli_put_normalizes_without_rewriting_stored_paths():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        home = tmp / "home"
        home.mkdir()
        v = Vault(home)
        v.create(PASS)
        v.meta["chunk_size"] = 1024
        v._write_meta()
        src = tmp / "a.bin"
        src.write_bytes(b"hello-cli")
        env_home = os.environ.get("RAFIDRIVE_HOME")
        env_pw = os.environ.get("RAFIDRIVE_PASSPHRASE")
        os.environ["RAFIDRIVE_HOME"] = str(home)
        os.environ["RAFIDRIVE_PASSPHRASE"] = PASS
        try:
            drive_main(["--local", "put", str(src), "docs/./nested/a.bin"])
            drive = Drive(home, v, LocalBackend(home / "local-store"))
            assert [r["path"] for r in drive.ls()] == ["docs/nested/a.bin"]
            out = tmp / "out.bin"
            drive.get("docs/nested/a.bin", out)
            assert out.read_bytes() == b"hello-cli"
            try:
                drive_main(["--local", "put", str(src), "../escape.bin"])
                raise AssertionError("CLI put accepted ../ path")
            except SystemExit:
                pass
            # A path already stored under a literal name stays reachable
            # by that exact name; get/rm are not rewritten.
            legacy = tmp / "legacy.bin"
            legacy.write_bytes(b"legacy")
            drive.put(legacy, "../legacy.bin")
            drive.get("../legacy.bin", tmp / "legacy-out.bin")
            assert (tmp / "legacy-out.bin").read_bytes() == b"legacy"
        finally:
            if env_home is None:
                os.environ.pop("RAFIDRIVE_HOME", None)
            else:
                os.environ["RAFIDRIVE_HOME"] = env_home
            if env_pw is None:
                os.environ.pop("RAFIDRIVE_PASSPHRASE", None)
            else:
                os.environ["RAFIDRIVE_PASSPHRASE"] = env_pw
    print("CLI put normalize + existing stored paths OK")


def test_sanitize_zip_entry_name():
    assert web.sanitize_zip_entry_name("album/photo.jpg") == "album/photo.jpg"
    assert web.sanitize_zip_entry_name("/album/photo.jpg") == "album/photo.jpg"
    assert web.sanitize_zip_entry_name("album\\photo.jpg") == "album/photo.jpg"
    assert web.sanitize_zip_entry_name("album/./photo.jpg") == "album/photo.jpg"
    slipped = web.sanitize_zip_entry_name("album/../../etc/passwd")
    assert ".." not in slipped.split("/")
    assert not slipped.startswith("/")
    assert slipped == "passwd"
    leading = web.sanitize_zip_entry_name("../../etc/passwd")
    assert leading == "passwd"
    assert web.sanitize_zip_entry_name("..") == "unnamed"
    assert web.sanitize_zip_entry_name("") == "unnamed"
    used: set[str] = set()
    a = web.unique_zip_entry_name("album/../../x.txt", used)
    b = web.unique_zip_entry_name("../x.txt", used)
    assert a == "x.txt" and b == "x.txt__2"
    # Building a zip with the helper must not emit traversal names.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        used = set()
        for stored in ("album/ok.txt", "album/../../evil.txt",
                       "/abs/path.txt"):
            zf.writestr(web.unique_zip_entry_name(stored, used), b"x")
    buf.seek(0)
    with zipfile.ZipFile(buf) as zf:
        names = zf.namelist()
    assert names == ["album/ok.txt", "evil.txt", "abs/path.txt"], names
    for name in names:
        assert ".." not in Path(name).parts
        assert not name.startswith("/")
    print("zip entry sanitization OK")


def test_stale_part_cleanup():
    with tempfile.TemporaryDirectory() as d:
        staging = Path(d)
        now = time.time()
        fresh_id = "a" * 24
        stale_id = "b" * 24
        active_id = "c" * 24
        other = staging / "share-deadbeef.part"
        for uid, age, job in (
            (fresh_id, 10, None),
            (stale_id, 10_000, None),
            (active_id, 10_000, "encrypting"),
        ):
            part = staging / f"{uid}.part"
            part.write_bytes(b"partial")
            os.utime(part, (now - age, now - age))
            meta = {"name": "f.bin", "size": 100, "received": 7}
            if job:
                meta["job_id"] = "job-" + uid[:8]
            (staging / f"{uid}.json").write_text(json.dumps(meta))
        other.write_bytes(b"not-an-upload")
        os.utime(other, (now - 10_000, now - 10_000))

        class Dummy:
            jobs = {"job-" + active_id[:8]: {"state": "encrypting"}}

        old_state = web.STATE
        web.STATE = Dummy()
        try:
            removed = web.cleanup_stale_staging(
                now=now, max_age=3600, staging=staging)
        finally:
            web.STATE = old_state
        assert removed == [stale_id], removed
        assert (staging / f"{fresh_id}.part").exists()
        assert (staging / f"{fresh_id}.json").exists()
        assert not (staging / f"{stale_id}.part").exists()
        assert not (staging / f"{stale_id}.json").exists()
        assert (staging / f"{active_id}.part").exists()
        assert other.exists()
        # max_age 0 disables cleanup
        assert web.cleanup_stale_staging(
            now=now, max_age=0, staging=staging) == []
        assert (staging / f"{fresh_id}.part").exists()
    print("stale .part cleanup OK")


def test_disk_space_status():
    class Usage:
        def __init__(self, free):
            self.free = free
            self.total = free
            self.used = 0

    with patch.object(web.shutil, "disk_usage", return_value=Usage(1000)):
        old = web.STAGING_MIN_FREE
        web.STAGING_MIN_FREE = 100
        try:
            ok = web.staging_space_status(50)
            assert ok["ok"] is True and ok["free_bytes"] == 1000
            low = web.staging_space_status(950)
            assert low["ok"] is False
            assert low["error"] == "insufficient storage"
            assert low["needed_bytes"] == 950
            assert low["reserve_bytes"] == 100
            assert low["free_bytes"] == 1000
        finally:
            web.STAGING_MIN_FREE = old
    print("disk-space status OK")


def req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data


def app(method, path, body=None, headers=None):
    h = {"X-App-Token": TOKEN}
    h.update(headers or {})
    return req(method, path, body=body, headers=h)


def app_json(path, obj):
    st, data = app("POST", path, body=json.dumps(obj).encode(),
                   headers={"Content-Type": "application/json"})
    try:
        return st, json.loads(data or b"{}")
    except Exception:
        return st, {"_raw": data[:200]}


def boot(home, td, extra_env=None):
    global PORT
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        PORT = s.getsockname()[1]
    env = {**os.environ,
           "RAFIDRIVE_HOME": str(home),
           "RAFIDRIVE_PASSPHRASE": PASS,
           "RAFIDRIVE_LOCAL": "1",
           "RAFIDRIVE_PORT": str(PORT),
           **(extra_env or {})}
    log = open(Path(td) / "server.log", "ab")
    proc = subprocess.Popen(
        [sys.executable, str(HERE / "rafidrive_web.py")],
        cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    deadline = time.time() + 30
    while True:
        if proc.poll() is not None:
            raise AssertionError("server exited early")
        try:
            st, _ = app("GET", "/api/app/ping")
            if st == 200:
                return proc, log
        except OSError:
            pass
        assert time.time() < deadline, "server never came up"
        time.sleep(0.3)


def wait_verified(path, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st, data = app("GET", "/api/app/files?limit=5000")
        files = json.loads(data)["files"]
        for f in files:
            if f["path"] == path and f["verified"]:
                return f
        time.sleep(0.3)
    raise AssertionError(f"{path} never verified")


def test_http_low_disk_and_zip_slip():
    with tempfile.TemporaryDirectory() as td:
        home = Path(td) / "home"
        home.mkdir()
        Vault(home).create(PASS)
        (home / "app-token.sha256").write_text(
            hashlib.sha256(TOKEN.encode()).hexdigest())

        proc, log = boot(home, td, {
            "RAFIDRIVE_STAGING_MIN_FREE": str(10**18),
        })
        try:
            st, body = app_json("/api/app/upload/init",
                                {"name": "a.bin", "folder": "album",
                                 "size": 4})
            assert st == 507, (st, body)
            assert body.get("error") == "insufficient storage", body
            assert "free_bytes" in body and "needed_bytes" in body
            print("low disk-space init rejected OK")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            log.close()

        proc, log = boot(home, td)
        try:
            payload = b"zip-ok"
            st, body = app_json("/api/app/upload/init",
                                {"name": "ok.txt", "folder": "album",
                                 "size": len(payload)})
            assert st == 200, body
            uid = body["upload_id"]
            st, data = app("POST", "/api/app/upload/chunk", body=payload,
                           headers={"X-Upload-Id": uid, "X-Offset": "0"})
            assert st == 200, data
            st, body = app_json("/api/app/upload/complete",
                                {"upload_id": uid})
            assert st == 200 and body.get("job_id"), body
            wait_verified("album/ok.txt")

            # Simulate a historically stored traversal path under the
            # same folder prefix so the share zip would have emitted it.
            db = sqlite3.connect(home / "index.sqlite")
            db.execute("UPDATE files SET path=? WHERE path=?",
                       ("album/../../evil.txt", "album/ok.txt"))
            db.commit()
            db.close()

            st, body = app_json("/api/app/share",
                                {"folder": "album", "hours": 1})
            assert st == 200 and body.get("path"), (st, body)
            token_path = body["path"]
            st, zdata = req("GET", token_path)
            assert st == 200, st
            with zipfile.ZipFile(io.BytesIO(zdata)) as zf:
                names = zf.namelist()
                assert names, names
                for name in names:
                    assert ".." not in name.split("/"), names
                    assert not name.startswith("/"), names
                    assert "\\" not in name, names
                assert names == ["evil.txt"], names
                assert zf.read("evil.txt") == payload
            print("shared zip path-traversal sanitization OK")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            log.close()
            if sys.exc_info()[0] is not None:
                print(Path(td, "server.log").read_text()[-3000:])


if __name__ == "__main__":
    test_normalize_remote_path()
    test_cli_put_normalizes_without_rewriting_stored_paths()
    test_sanitize_zip_entry_name()
    test_stale_part_cleanup()
    test_disk_space_status()
    test_http_low_disk_and_zip_slip()
    print("ALL RELIABILITY TESTS PASSED")
