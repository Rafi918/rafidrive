#!/usr/bin/env python3
"""Performance/sharpness tests: preview tiers generated at upload,
listing pagination+ETag+gzip, content ETag/Range, batch delete,
single-flight chunk cache, manifest debounce+compression.

Run: python3 test_perf_server.py   (local backend, no Telegram)
"""
import gzip
import hashlib
import http.client
import io
import json
import os
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
# rafidrive_web reads RAFIDRIVE_HOME at import; point it at a temp dir
# before importing it for the single-flight unit test.
_UNIT_HOME = Path(tempfile.mkdtemp(prefix="rafidrive-unit-"))
os.environ["RAFIDRIVE_HOME"] = str(_UNIT_HOME)
from rafidrive import Drive, LocalBackend, Vault, encrypt_chunk  # noqa: E402
import rafidrive_web as web  # noqa: E402

PASS = "correct horse battery staple"
TOKEN = "test-app-token-not-a-real-secret"
PORT = None


def make_drive(tmp: Path, chunk=1024, **kw):
    v = Vault(tmp)
    v.create(PASS)
    v.meta["chunk_size"] = chunk
    v._write_meta()
    return Drive(tmp, v, LocalBackend(tmp / "store"), **kw)


class CountingBackend(LocalBackend):
    def __init__(self, root):
        super().__init__(root)
        self.manifest_pushes = 0
        self.last_manifest = None

    def set_manifest(self, blob):
        self.manifest_pushes += 1
        self.last_manifest = blob
        return super().set_manifest(blob)


def test_manifest_debounce_compression_batch():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        v = Vault(tmp); v.create(PASS)
        v.meta["chunk_size"] = 4096; v._write_meta()
        backend = CountingBackend(tmp / "store")
        drive = Drive(tmp, v, backend, manifest_debounce=0.4)
        for i in range(3):
            src = tmp / f"f{i}.bin"; src.write_bytes(os.urandom(5000))
            drive.put(src, f"f{i}.bin")
        assert backend.manifest_pushes == 0, backend.manifest_pushes
        time.sleep(0.7)
        assert backend.manifest_pushes == 1, backend.manifest_pushes
        # batch delete: one transaction, one (debounced) manifest push
        assert drive.rm_many(["f0.bin", "f1.bin", "missing.bin"]) == 2
        assert [r["path"] for r in drive.ls()] == ["f2.bin"]
        drive.flush_manifest()
        assert backend.manifest_pushes == 2, backend.manifest_pushes
        assert drive.restore_many(["f0.bin", "f1.bin"]) == 2
        drive.flush_manifest()
        assert len(drive.ls()) == 3
        # compression kicks in only for large manifests; pull reads it
        with drive.index.lock, drive.index.db:
            for i in range(3000):
                drive.index.db.execute(
                    "INSERT INTO files(path,size,sha256,version,verified,"
                    "created_at) VALUES (?,?,?,?,1,?)",
                    (f"bulk/IMG_{i}.HEIC", 3000000, f"{i:064x}", 1,
                     1700000000 + i))
        drive._push_manifest_now()
        blob = backend.last_manifest
        from rafidrive import MAGIC, _open
        plain = _open(v.master, blob[len(MAGIC):],
                      b"rafidrive-manifest-v1")
        assert plain.startswith(b"Z1"), "large manifest not compressed"
        import zlib
        raw = zlib.decompress(plain[2:])
        assert len(raw) > 256 * 1024 and len(blob) < len(raw) // 3, \
            (len(blob), len(raw))
        backend.latest_manifest_blob = lambda: blob
        assert drive.pull_manifest()
        assert len(drive.ls()) == 3003
    print("manifest debounce/compression/batch OK")


def test_chunk_sink_and_parallel_get():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        drive = make_drive(tmp, chunk=1024)
        data = os.urandom(50_000)
        src = tmp / "a.bin"; src.write_bytes(data)
        sunk = {}
        r = drive.put(src, "a.bin", verify=False,
                      chunk_sink=lambda sha, plain: sunk.__setitem__(
                          sha, plain))
        assert len(sunk) == r["chunks"] == 49
        assert b"".join(sunk[k] for k in
                        [c["plain_sha"] for c in drive.index.db.execute(
                            "SELECT plain_sha FROM chunks ORDER BY idx")]
                        ) == data
        sunk.clear()
        assert drive.verify_file(r["id"],
                                 chunk_sink=lambda sha, plain:
                                 sunk.__setitem__(sha, plain))
        assert len(sunk) == 49
        out = tmp / "out.bin"
        drive.get("a.bin", out)
        assert out.read_bytes() == data
    print("chunk_sink + parallel get OK")


def test_single_flight_chunk_cache():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        cache = tmp / "cache"; cache.mkdir()
        old_cache, old_cap = web.CACHE, web.CACHE_CAP
        web.CACHE = cache
        try:
            master = os.urandom(32)
            plain = os.urandom(200_000)
            sha = hashlib.sha256(plain).hexdigest()
            blob = encrypt_chunk(master, plain, sha)
            downloads = [0]

            class Backend:
                def download(self, msg_id):
                    downloads[0] += 1
                    time.sleep(0.3)  # cold Telegram chunk
                    return blob

            state = web.State.__new__(web.State)
            state.vault = type("V", (), {"master": master})()
            db = sqlite3.connect(":memory:", check_same_thread=False)
            db.row_factory = sqlite3.Row
            db.execute("CREATE TABLE chunk_store(plain_sha TEXT,"
                       "msg_id INTEGER)")
            db.execute("INSERT INTO chunk_store VALUES (?,1)", (sha,))
            state.drive = type("D", (), {
                "backend": Backend(),
                "index": type("I", (), {
                    "lock": threading.RLock(), "db": db})()})()
            state._cache_lock = threading.Lock()
            state._cache_inflight = {}
            state._cache_errors = {}
            state._cache_bytes = None
            state._cache_access = {}
            results = []
            threads = [threading.Thread(
                target=lambda: results.append(
                    state.chunk_path(sha, len(plain)).read_bytes()))
                for _ in range(8)]
            [t.start() for t in threads]
            [t.join() for t in threads]
            assert downloads[0] == 1, downloads
            assert results == [plain] * 8
            # cache_store warms without a download; trim respects cap
            plain2 = os.urandom(50_000)
            sha2 = hashlib.sha256(plain2).hexdigest()
            state.cache_store(sha2, plain2)
            assert (cache / sha2).read_bytes() == plain2
            web.CACHE_CAP = 100_000
            state._cache_bytes = 10**9  # force trim accounting
            with state._cache_lock:
                state._trim_cache_locked()
            total = sum(f.stat().st_size for f in cache.iterdir())
            assert total <= 100_000, total
        finally:
            web.CACHE, web.CACHE_CAP = old_cache, old_cap
    print("single-flight chunk cache + LRU trim OK")


# ------------------------------------------------------------------ http
def req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, data, hdrs


def app(method, path, body=None, headers=None):
    h = {"X-App-Token": TOKEN}
    h.update(headers or {})
    return req(method, path, body=body, headers=h)


def app_json(path, obj):
    st, data, _ = app("POST", path, body=json.dumps(obj).encode(),
                      headers={"Content-Type": "application/json"})
    return st, json.loads(data or b"{}")


def upload(name, folder, data):
    st, body = app_json("/api/app/upload/init",
                        {"name": name, "folder": folder, "size": len(data)})
    assert st == 200, body
    uid = body["upload_id"]
    st, data_b, _ = app("POST", "/api/app/upload/chunk", body=data,
                        headers={"X-Upload-Id": uid, "X-Offset": "0"})
    assert st == 200, data_b
    st, body = app_json("/api/app/upload/complete", {"upload_id": uid})
    assert st == 200 and body["job_id"], body


def wait_verified(path, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st, data, _ = app("GET", "/api/app/files?limit=5000")
        files = json.loads(data)["files"]
        for f in files:
            if f["path"] == path and f["verified"]:
                return f
        time.sleep(0.3)
    raise AssertionError(f"{path} never verified")


def test_http_perf_and_previews():
    global PORT
    from PIL import Image, ImageDraw
    rng = random.Random(7)
    im = Image.new("RGB", (2400, 1800), (90, 130, 170))
    dr = ImageDraw.Draw(im)
    for _ in range(800):
        x, y = rng.randrange(2400), rng.randrange(1800)
        dr.ellipse([x, y, x + rng.randrange(5, 60), y + rng.randrange(5, 60)],
                   fill=(rng.randrange(256),) * 3)
    buf = io.BytesIO(); im.save(buf, "JPEG", quality=92)
    photo = buf.getvalue()
    blob_data = rng.randbytes(500_000)

    with tempfile.TemporaryDirectory() as td:
        home = Path(td) / "home"; home.mkdir()
        v = Vault(home); v.create(PASS)
        v.meta["chunk_size"] = 65536; v._write_meta()  # multi-chunk files
        (home / "app-token.sha256").write_text(
            hashlib.sha256(TOKEN.encode()).hexdigest())
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]
        env = {**os.environ, "RAFIDRIVE_HOME": str(home),
               "RAFIDRIVE_PASSPHRASE": PASS, "RAFIDRIVE_LOCAL": "1",
               "RAFIDRIVE_PORT": str(PORT)}
        log = open(Path(td) / "server.log", "wb")
        proc = subprocess.Popen(
            [sys.executable, str(HERE / "rafidrive_web.py")],
            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.time() + 30
            while True:
                try:
                    if app("GET", "/api/app/ping")[0] == 200:
                        break
                except OSError:
                    pass
                assert time.time() < deadline, "server never came up"
                time.sleep(0.3)

            upload("IMG_1.jpg", "صور", photo)
            upload("data.bin", "صور", blob_data)
            f_photo = wait_verified("صور/IMG_1.jpg")
            f_blob = wait_verified("صور/data.bin")
            sha = f_photo["sha256"] if "sha256" in f_photo else None
            # listing does not expose sha; read it from the index
            db = sqlite3.connect(f"file:{home}/index.sqlite?mode=ro",
                                 uri=True)
            sha = db.execute("SELECT sha256 FROM files WHERE id=?",
                             (f_photo["id"],)).fetchone()[0]
            db.close()

            # previews generated at upload, all tiers, right sizes
            thumbs = home / "thumbs"
            sizes = {}
            for w, name in ((480, f"{sha}.jpg"), (960, f"{sha}_960.jpg"),
                            (1600, f"{sha}_1600.jpg")):
                p = thumbs / name
                assert p.exists(), f"missing preview {name}"
                with Image.open(p) as pim:
                    assert max(pim.size) == w, (w, pim.size)
                sizes[w] = p.stat().st_size
            assert sizes[480] < sizes[960] < sizes[1600], sizes
            print(f"preview tiers at upload OK {sizes}")

            # thumb ETag/304 + tier serving
            st, data, hdrs = app(
                "GET", f"/api/app/file/{f_photo['id']}/thumb?w=1600")
            assert st == 200 and len(data) == sizes[1600], (st, len(data))
            assert "immutable" in hdrs["cache-control"]
            etag = hdrs["etag"]
            st, data, _ = app(
                "GET", f"/api/app/file/{f_photo['id']}/thumb?w=1600",
                headers={"If-None-Match": etag})
            assert st == 304 and data == b"", st
            st, data, _ = app("GET", f"/api/app/file/{f_photo['id']}/thumb")
            assert st == 200 and len(data) == sizes[480]
            print("thumb tier + ETag/304 OK")

            # backfill: delete detail preview, first view regenerates it
            (thumbs / f"{sha}_1600.jpg").unlink()
            st, data, _ = app(
                "GET", f"/api/app/file/{f_photo['id']}/thumb?w=1600")
            assert st == 200 and len(data) == sizes[1600], st
            assert (thumbs / f"{sha}_1600.jpg").exists()
            print("preview backfill on first view OK")

            # content: ETag/304, immutable, exact multi-chunk Range,
            # stale If-Range falls back to full body
            st, data, hdrs = app(
                "GET", f"/api/app/file/{f_blob['id']}/content")
            assert st == 200 and data == blob_data
            assert "immutable" in hdrs["cache-control"]
            cetag = hdrs["etag"]
            st, data, _ = app(
                "GET", f"/api/app/file/{f_blob['id']}/content",
                headers={"If-None-Match": cetag})
            assert st == 304 and data == b""
            st, data, hdrs = app(
                "GET", f"/api/app/file/{f_blob['id']}/content",
                headers={"Range": "bytes=60000-130000"})
            assert st == 206 and data == blob_data[60000:130001], st
            assert hdrs["content-range"] == \
                f"bytes 60000-130000/{len(blob_data)}"
            st, data, _ = app(
                "GET", f"/api/app/file/{f_blob['id']}/content",
                headers={"Range": "bytes=0-9", "If-Range": '"stale"'})
            assert st == 200 and data == blob_data
            st, data, _ = app(
                "HEAD", f"/api/app/file/{f_blob['id']}/content")
            assert st == 200 and data == b""
            print("content ETag/immutable/Range/If-Range OK")

            # listing: pagination, total/next, gzip, ETag/304, filter
            st, data, hdrs = app("GET", "/api/app/files?limit=1&offset=0")
            page = json.loads(data)
            assert page["total"] == 2 and len(page["files"]) == 1
            assert page["next_offset"] == 1 and page["folders"] == ["صور"]
            st, data, _ = app("GET", "/api/app/files?limit=1&offset=1")
            page2 = json.loads(data)
            assert len(page2["files"]) == 1 and page2["next_offset"] is None
            assert page["files"][0]["id"] != page2["files"][0]["id"]
            st, data, hdrs = app("GET", "/api/app/files",
                                 headers={"Accept-Encoding": "gzip"})
            assert hdrs.get("content-encoding") == "gzip"
            assert len(json.loads(gzip.decompress(data))["files"]) == 2
            letag = hdrs["etag"]
            st, data, _ = app("GET", "/api/app/files",
                              headers={"If-None-Match": letag})
            assert st == 304 and data == b""
            st, data, _ = app("GET", "/api/app/files?filter=photos")
            assert [f["name"] for f in json.loads(data)["files"]] == \
                ["IMG_1.jpg"]
            print("listing pagination/gzip/ETag/filter OK")

            # batch delete -> trash -> batch restore; listing ETag
            # must change after the mutation (no stale cache)
            st, body = app_json("/api/app/files/batch",
                                {"action": "delete",
                                 "ids": [f_photo["id"], f_blob["id"], 99999]})
            assert st == 200 and body["done"] == 2, body
            st, data, hdrs = app("GET", "/api/app/files",
                                 headers={"If-None-Match": letag})
            assert st == 200 and json.loads(data)["total"] == 0
            st, data, _ = app("GET", "/api/app/trash")
            assert len(json.loads(data)["files"]) == 2
            st, body = app_json("/api/app/files/batch",
                                {"action": "restore",
                                 "ids": [f_photo["id"], f_blob["id"]]})
            assert st == 200 and body["done"] == 2, body
            st, data, _ = app("GET", "/api/app/files")
            assert json.loads(data)["total"] == 2
            print("batch delete/restore + cache invalidation OK")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()
            if sys.exc_info()[0] is not None:
                print(Path(td, "server.log").read_text()[-3000:])
    print("http perf/previews OK")


if __name__ == "__main__":
    test_manifest_debounce_compression_batch()
    test_chunk_sink_and_parallel_get()
    test_single_flight_chunk_cache()
    test_http_perf_and_previews()
    print("ALL PERF TESTS PASSED")
