#!/usr/bin/env python3
"""Local test for GPS extraction + /api/app/map.

Boots rafidrive_web.py in RAFIDRIVE_LOCAL mode against a throwaway
vault/home, uploads (app-token oneshot) a JPEG with EXIF GPS, a JPEG
without, and checks: coordinates stored at upload time, the map
endpoint returns only located files, /api/app/files carries lat/lon,
wrong token gets the plain 404, delete removes the pin and restore
brings it back. Then it wipes the stored coordinates (simulating a
pre-GPS library), restarts with RAFIDRIVE_BACKFILL_GPS=1, and checks
the backfill restores them from the stored original.

Run: python3 test_gps_map.py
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
import urllib.parse
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
# rafidrive_web creates its home dirs at import; point it at scratch.
os.environ.setdefault("RAFIDRIVE_HOME",
                      tempfile.mkdtemp(prefix="rafidrive-gps-test-"))
from rafidrive import Vault  # noqa: E402
from rafidrive_web import extract_gps  # noqa: E402

TOKEN = "test-app-token-for-gps-map"
PASS = "correct horse battery staple"
PORT = None
# 33°18'36"N 44°24'0"E
WANT_LAT, WANT_LON = 33.31, 44.4


def gps_jpeg(lat_ref="N", lat=(33.0, 18.0, 36.0),
             lon_ref="E", lon=(44.0, 24.0, 0.0)):
    from PIL import Image
    im = Image.new("RGB", (320, 240), (200, 100, 50))
    exif = Image.Exif()
    exif[274] = 1
    exif[0x8825] = {1: lat_ref, 2: lat, 3: lon_ref, 4: lon}
    buf = io.BytesIO()
    im.save(buf, "JPEG", exif=exif.tobytes())
    return buf.getvalue()


def plain_jpeg():
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (320, 240), (50, 100, 200)).save(buf, "JPEG")
    return buf.getvalue()


def req(method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    try:
        return resp.status, json.loads(data or b"{}")
    except Exception:
        return resp.status, {"_raw": data[:200]}


def app(method, path, body=None, headers=None, token=TOKEN):
    h = {"X-App-Token": token}
    h.update(headers or {})
    return req(method, path, body=body, headers=h)


def upload(name, data):
    q = urllib.parse.urlencode({"name": name, "folder": "صور"})
    st, body = app("POST", f"/api/upload/oneshot?{q}", body=data,
                   headers={"Content-Type": "application/octet-stream"})
    assert st == 200, (st, body)


def wait_map(count, timeout=30):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        st, body = app("GET", "/api/app/map")
        assert st == 200, (st, body)
        last = body
        if body.get("total") == count:
            return body
        time.sleep(0.3)
    raise AssertionError(f"map total never became {count}: {last}")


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
                return proc
        except OSError:
            pass
        assert time.time() < deadline, "server never came up"
        time.sleep(0.3)


def main():
    # unit: hemisphere signs + no-GPS + garbage
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "sw.jpg"
        p.write_bytes(gps_jpeg("S", (33.0, 51.0, 0.0),
                               "W", (151.0, 12.0, 0.0)))
        lat, lon = extract_gps(p)
        assert abs(lat + 33.85) < 1e-6 and abs(lon + 151.2) < 1e-6, (lat, lon)
        p.write_bytes(plain_jpeg())
        assert extract_gps(p) is None
        p.write_bytes(b"not an image at all")
        assert extract_gps(p) is None
        # HEIC-shaped: Pillow cannot open it, GPS lives in an
        # embedded Exif TIFF blob inside the container.
        from PIL import Image
        exif = Image.Exif()
        exif[274] = 1
        exif[0x8825] = {1: "N", 2: (33.0, 18.0, 36.0),
                        3: "E", 4: (44.0, 24.0, 0.0)}
        heic = Path(td) / "fake.heic"
        heic.write_bytes(b"\x00\x00\x00\x18ftypheic" + b"\x00" * 5000
                         + exif.tobytes() + b"\x00" * 1000)
        lat, lon = extract_gps(heic)
        assert abs(lat - WANT_LAT) < 1e-6 and abs(lon - WANT_LON) < 1e-6
    print("extract_gps unit ok")

    with tempfile.TemporaryDirectory() as td:
        home = Path(td) / "home"
        home.mkdir()
        Vault(home).create(PASS)
        (home / "app-token.sha256").write_text(
            hashlib.sha256(TOKEN.encode()).hexdigest())
        proc = boot(home, td)
        try:
            upload("baghdad.jpg", gps_jpeg())
            upload("nowhere.jpg", plain_jpeg())
            body = wait_map(1)
            pin = body["files"][0]
            assert pin["name"] == "baghdad.jpg", pin
            assert abs(pin["lat"] - WANT_LAT) < 1e-6, pin
            assert abs(pin["lon"] - WANT_LON) < 1e-6, pin
            assert pin["thumb"] is True, pin
            print("upload-time GPS + map endpoint ok")

            st, body = app("GET", "/api/app/files?filter=photos")
            assert st == 200, (st, body)
            by_name = {f["name"]: f for f in body["files"]}
            assert abs(by_name["baghdad.jpg"]["lat"] - WANT_LAT) < 1e-6
            assert by_name["nowhere.jpg"]["lat"] is None
            assert by_name["nowhere.jpg"]["lon"] is None
            print("files listing lat/lon ok")

            st, _ = app("GET", "/api/app/map", token="wrong-token")
            assert st == 404, st
            print("wrong-token 404 ok")

            fid = pin["id"]
            st, _ = app("POST", f"/api/app/file/{fid}/delete", body=b"{}")
            assert st == 200, st
            wait_map(0)
            st, _ = app("POST", f"/api/app/file/{fid}/restore", body=b"{}")
            assert st == 200, st
            wait_map(1)
            print("delete hides pin, restore brings it back ok")
        finally:
            proc.terminate()
            proc.wait(timeout=10)

        # Simulate a pre-GPS library, then backfill on restart.
        db = sqlite3.connect(home / "media.sqlite")
        db.execute("UPDATE media SET lat=NULL, lon=NULL, gps_checked=NULL")
        db.commit()
        db.close()
        proc = boot(home, td, {"RAFIDRIVE_BACKFILL_GPS": "1"})
        try:
            body = wait_map(1)
            pin = body["files"][0]
            assert abs(pin["lat"] - WANT_LAT) < 1e-6, pin
            assert abs(pin["lon"] - WANT_LON) < 1e-6, pin
            # the no-GPS photo is marked checked, not re-downloaded
            # (backfill is paced 1s/file, so poll for it)
            deadline = time.time() + 30
            while True:
                db = sqlite3.connect(f"file:{home}/media.sqlite?mode=ro",
                                     uri=True)
                rows = db.execute(
                    "SELECT gps_checked, lat FROM media").fetchall()
                db.close()
                if len(rows) == 2 and all(r[0] == 1 for r in rows):
                    break
                assert time.time() < deadline, rows
                time.sleep(0.3)
            print("backfill restores GPS + marks checked ok")
        finally:
            proc.terminate()
            proc.wait(timeout=10)
    print("ALL GPS MAP TESTS PASSED")


if __name__ == "__main__":
    main()
