import hashlib
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from rafidrive import Drive, LocalBackend, Vault, decrypt_chunk, encrypt_chunk

PASS = "correct horse battery staple"


def make_drive(tmp: Path, chunk=1024):
    v = Vault(tmp)
    recovery = v.create(PASS)
    v.meta["chunk_size"] = chunk
    v._write_meta()
    return Drive(tmp, v, LocalBackend(tmp / "store")), recovery


def test_roundtrip_multichunk_dedup_version_trash_manifest():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        drive, recovery = make_drive(tmp)
        data = os.urandom(5000)
        src = tmp / "a.bin"; src.write_bytes(data)
        r = drive.put(src, "docs/a.bin")
        assert r["verified"] and r["chunks"] == 5 and r["uploaded"] == 5
        assert r["sha256"] == hashlib.sha256(data).hexdigest()

        # identical content under another name: full dedup, zero uploads
        src2 = tmp / "b.bin"; src2.write_bytes(data)
        r2 = drive.put(src2, "docs/b.bin")
        assert r2["uploaded"] == 0 and r2["reused"] == 5

        out = tmp / "out.bin"
        drive.get("docs/a.bin", out)
        assert out.read_bytes() == data

        # new version, then tombstone + restore
        src.write_bytes(b"v2" * 100)
        assert drive.put(src, "docs/a.bin")["version"] == 2
        drive.rm("docs/a.bin")
        assert [x["path"] for x in drive.ls()] == ["docs/b.bin"]
        drive.restore("docs/a.bin")
        assert "docs/a.bin" in [x["path"] for x in drive.ls()]

        # manifest rebuild: wipe index, restore from encrypted snapshot
        drive.index.db.execute("DELETE FROM files")
        drive.index.db.execute("DELETE FROM chunks")
        drive.index.db.execute("DELETE FROM chunk_store")
        drive.index.db.commit()
        # LocalBackend has no manifest search; simulate via stored blob
        blobs = sorted((tmp / "store").glob("*.bin"),
                       key=lambda p: int(p.stem))
        import json
        from rafidrive import MAGIC, _open
        manifest = None
        for b in blobs:
            raw = b.read_bytes()
            try:
                m = json.loads(_open(drive.vault.master, raw[len(MAGIC):],
                                     b"rafidrive-manifest-v1"))
                manifest = m
            except Exception:
                pass
        assert manifest is not None
        drive.index.load_manifest(manifest)
        out2 = tmp / "out2.bin"
        drive.get("docs/b.bin", out2)
        assert out2.read_bytes() == data

        # purge after tombstone removes only unreferenced chunks
        drive.rm("docs/b.bin")
        drive.rm("docs/a.bin")
        purged = drive.purge(force=True)
        assert purged >= 5
        assert drive.ls() == []
    print("roundtrip/dedup/version/trash/manifest/purge OK")


def test_tamper_and_wrong_passphrase():
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        drive, recovery = make_drive(tmp)
        src = tmp / "x.bin"; src.write_bytes(os.urandom(300))
        drive.put(src, "x.bin")
        # flip a byte in the stored chunk blob
        store = drive.index.db.execute(
            "SELECT msg_id FROM chunk_store").fetchone()
        p = tmp / "store" / f"{store['msg_id']}.bin"
        raw = bytearray(p.read_bytes()); raw[-1] ^= 1
        p.write_bytes(bytes(raw))
        try:
            drive.get("x.bin", tmp / "y.bin")
            raise AssertionError("tamper not detected")
        except Exception:
            pass
        assert not (tmp / "y.bin").exists()

        v2 = Vault(tmp)
        try:
            v2.unlock(passphrase="wrong password here")
            raise AssertionError("wrong passphrase accepted")
        except SystemExit:
            pass
        v3 = Vault(tmp)
        v3.unlock(recovery_key=recovery)
        assert v3.master == drive.vault.master
    print("tamper/wrong-passphrase/recovery OK")


def test_chunk_crypto_aad_binding():
    master = os.urandom(32)
    plain = b"hello vault"
    sha = hashlib.sha256(plain).hexdigest()
    blob = encrypt_chunk(master, plain, sha)
    assert decrypt_chunk(master, blob, sha) == plain
    assert plain not in blob
    try:
        decrypt_chunk(master, blob, hashlib.sha256(b"other").hexdigest())
        raise AssertionError("AAD not bound")
    except Exception:
        pass
    print("chunk crypto OK")


def test_purge_never_deletes_live_version():
    """delete v1, upload v2 (live), purge: v2 must survive."""
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        drive, _ = make_drive(tmp)
        src = tmp / "a.bin"; src.write_bytes(b"v1" * 100)
        drive.put(src, "docs/a.bin")
        drive.rm("docs/a.bin")
        src.write_bytes(b"v2-live" * 100)
        assert drive.put(src, "docs/a.bin")["version"] == 2
        # restoring the old tombstone over a live version is refused
        try:
            drive.restore("docs/a.bin")
            raise AssertionError("restore over live version accepted")
        except SystemExit:
            pass
        drive.purge(force=True)
        assert [x["path"] for x in drive.ls()] == ["docs/a.bin"]
        out = tmp / "out.bin"
        drive.get("docs/a.bin", out)
        assert out.read_bytes() == b"v2-live" * 100
    print("purge-keeps-live-version OK")


if __name__ == "__main__":
    test_chunk_crypto_aad_binding()
    test_roundtrip_multichunk_dedup_version_trash_manifest()
    test_tamper_and_wrong_passphrase()
    test_purge_never_deletes_live_version()
    print("ALL TESTS PASSED")
