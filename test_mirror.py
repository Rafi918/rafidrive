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

from rafidrive import Drive, LocalBackend, MirrorWorker, Vault  # noqa: E402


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
    print("ALL MIRROR TESTS PASSED")


if __name__ == "__main__":
    main()
