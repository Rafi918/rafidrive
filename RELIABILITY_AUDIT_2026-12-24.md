# RafiDrive reliability audit — 2026-12-24

Scope: `~/workspace/rafidrive-ios/` + `~/workspace/rafidrive/`.
Small safe fixes were applied in place (listed below). Everything else
is documented here, prioritised. Nothing was pushed/deployed.

Note: a parallel speed agent was editing `UploadEngine.swift`,
`APIClient.swift`, `GalleryView.swift`, `ContentView.swift`,
`OnDeviceAI.swift`, `ThumbnailView.swift`, `FileHasher.swift` during
this audit. Fixes in speed files are marked ⚡ and are correctness-only;
re-verify they survive that agent's merge.

## Critical bugs fixed

1. **iOS chunked upload stuck forever after app kill** ⚡
   `UploadEngine.didComplete`: `pendingChunkOffsets` is in-memory only.
   After relaunch it is `nil`, and `pending?.isEmpty ?? false` meant
   `finishChunked` was never called — every chunk on the server, item
   `.uploading` forever. Now decided from persisted `completedOffsets`;
   missing chunks re-drive through server status.
2. **Server purge deleted live files** (`rafidrive.py:purge`)
   Matched any tombstoned version: delete v1 → upload v2 (live) →
   purge after retention deleted v2 + its chunks. Now only paths whose
   latest version is tombstoned past cutoff. Regression test added.
3. **resume_staging matched by path only** (`rafidrive_web.py`)
   A staged upload whose name collided with a different stored file
   was verified-against/deleted (data loss) or leaked forever. Now
   matched by content SHA-256; verified match cleans staging.
4. **Job failure was silent until server restart** (`_run_job`)
   Phone deletes its copy when `complete` answers, but a failed
   put/verify sat in staging with job=error and no retry. Now bounded
   3-attempt retry (reusing an already-inserted row, no duplicate
   version), verify inline, job `done` only after verification.
5. **`/api/app/exists` matched unverified files** — client marked
   duplicate and deleted its copy before server verification finished.
   Now `verified=1` only.
6. **PIN lockout bypass by parallel guesses** — read-modify-write of
   `lockouts.json` was unsynchronised and non-atomic. Now serialised
   under `STATE.lock` + atomic rename. Same atomic fix for `shares.json`
   (torn write lost every share link).
7. **Shared sqlite connection used concurrently without a lock**
   (`Index.lock` added; Drive put/verify/get/ls/rm/restore/purge/
   manifest sections hold it; version allocation is atomic).
   Remaining raw `db.execute` call sites in `rafidrive_web.py`
   (trash/files/share/zip listings) still need the same treatment —
   see below.
8. **Unhandled handler exceptions dropped connections with no answer**
   (`rafidrive_web.py`): top-level guard → 500 JSON / clean close;
   streaming errors close instead of hanging the client on a
   Content-Length that will never arrive; socket timeout 300s;
   browser JSON bodies capped at 64 KiB.
9. **Delete/restore left the `{}` body unread** — HTTP/1.1 keep-alive
   parsed it as the next request. Now drained (both lanes).
10. **Pause/remove during async upload start was overridden** ⚡
    Hash/init/status/complete awaits now re-check state+active;
    `markDone`/`markDuplicate`/`fail` refuse to override
    paused/done/duplicate. Fresh item snapshot before starting.
11. **`cmd_login` crashed** (`TelegramBackend.client` is None until
    async connect) and **login_daemon created a new channel on every
    re-login** (orphaning all chunks/manifest). Both reuse existing
    `channel_id`; login code file always deleted.
12. **Corrupt queue.json was silently overwritten** — `QueueStore.load`
    returned `[]` on decode failure and the next save destroyed the
    queue. Now preserved as `queue-corrupt-<ts>.json`.
13. **Path traversal via file names** — iOS import suggested-name and
    `downloadFile` destination ⚡ now leaf-name only; download dirs are
    unique per download (concurrent same-name downloads deleted each
    other's result).
14. **Keychain delete-then-add** lost the credential if add failed.
    Now update-first.
15. **BGAppRefresh double `setTaskCompleted`** (expiration vs work
    race) + no cancellation. Exactly-once completion box; submit
    failures logged instead of `try?`.
16. **Share Extension finished on first `.uploading` + 700 ms** —
    remaining items might never get background tasks and stall until
    the app opens. Now waits until every item settled + 2 s.
17. Smaller: `sliceChunk` truncate + short-read failure ⚡;
    Live Activity adoption after relaunch ⚡; chunk cache unique tmp +
    hash-verified cache hits + trim race guard; thumbnail unique tmp;
    `LocalBackend` msg-id race + atomic write; vault/secrets
    fsync-before-rename; `Drive.put` re-hashes chunk before storing
    (file changed mid-upload no longer records corrupt chunk under
    verify=False); restore-over-live-version refused; zero-byte
    oneshot accepted; jobs dict pruned; BackupManager empty-export no
    longer advances watermark, temp/partial-import cleanup, mid-scan
    change re-scan; web UI job poll no longer spins forever on
    `unknown`; Settings token trimmed.

## Verified

- `test_rafidrive.py` — ALL PASSED (incl. new purge regression test).
- `test_app_upload.py` — ALL PASSED.
- `node --check static/app.js` — ok.
- Swift: **not compiled** (no toolchain on this VM). Changes are
  small/exact-match; build on Bitrise/Kali before trusting.

## Documented, not fixed (prioritised)

### Data-loss / stall risks
1. **complete ≠ verified on the client.** iOS `markDone` deletes the
   inbox copy when the server accepts the job, before encrypt/verify.
   Server staging + retry (fixed above) covers most of it, but the
   honest fix is a job-status poll or a verified callback before
   deleting local. Same for `UploadedRegistry` recording at markDone.
2. **Cross-process queue clobber.** App and Share Extension each hold
   an in-memory queue; `persist()` overwrites the other's additions
   made since last merge, and `mergePersistedQueue` never propagates
   deletions/state. Needs tombstones or a real read-modify-write under
   file coordination. Orphan inbox files are never garbage-collected
   (also chunk tmp files, local thumbs) — disk leak, no GC anywhere.
3. **Auto-backup watermark advances at enqueue, not at verified
   upload.** A permanently failed/removed item is never re-scanned.
   Same-creationDate assets beyond the 200 batch are skipped forever
   (`creationDate > watermark`); assets imported with old creation
   dates are never backed up. Needs per-asset state, not a watermark.
4. **Manifest push failure after DB insert** (put/rm/restore/purge/
   verify): caller sees failure, state already changed; retry can
   duplicate a version (mitigated in `_run_job` only).
5. **Telegram backend**: `_run` has no timeout (hung call pins a job
   thread forever); FloodWait retries forever with no cap; download
   short-parts / expired file references are not retried; orphan
   uploaded parts/messages on failure are never cleaned.
6. **Memory**: vault chunk = 512 MiB; `chunk_plain` + `api_file`
   prefetch (6 workers) can hold multiple whole chunks in RAM —
   OOM would kill the whole server. Album zip builds the whole zip
   in memory (2 GiB cap). Needs streaming/windowed prefetch.
7. **Staging never expires**: partial uploads (client gone) and
   failed jobs keep `.part` forever; no quota per upload beyond the
   64 GiB declared size; disk-full is unhandled in chunk receive.

### Races / silent failures
8. Remaining raw `index.db` / `meta_db` reads in `rafidrive_web.py`
   outside `Index.lock` (trash, share create/download, zip, stats).
9. Parallel same-content items both upload (dedup check is not
   serialised by hash); two concurrent puts of same content both
   upload chunks to Telegram, one message orphaned by INSERT OR REPLACE.
10. `cancelTasks` is async (`getAllTasks`) but chunk files are deleted
    immediately and reused by name on retry — a not-yet-cancelled task
    can read the new slice for the old request.
11. Delegate callbacks hop to MainActor via unstructured Tasks;
    ordering of didReceive/didComplete is assumed, not guaranteed
    (error body can be lost, small `responseData` leak).
12. `backgroundCompletionHandler` can be overwritten/leaked, and if
    `urlSessionDidFinishEvents` fired before it was set it is never
    called. Needs a handler queue.
13. Auto-backup gates (charging/night/Wi-Fi) have no wake-up timer:
    plugging in or 23:00 arriving does nothing until foreground/BG
    refresh. `retryAfter`/speed-cap sleep Tasks are never cancelled
    (harmless but accumulate).
14. Gallery `load()` races (filter change): older response can
    overwrite newer; `ContentTags` reclassifies untaggable thumbs
    every load (fix was in a speed file mid-edit — check); Vision
    continuation double-resume if `perform` throws after completion.
15. Widget/Live Activity snapshot has no staleness check in the
    widget (`snapshotUpdated` written, never read).
16. `QueueStore.save` / registry save ignore coordination and write
    errors; App Group container appearing/disappearing between
    installs orphans the queue in the other container silently.
17. Server: `_share_folder_zip` entry paths come from stored paths
    (CLI `put` can store `../` names → zip-slip on extraction);
    `api_file` ignores multi-range; share/lockout files have no fsync;
    `media.sqlite` has no timeout/WAL/chmod.
18. iOS: zero-byte one-shot now accepted server-side, but a missing
    Content-Length also reads as 0. `existsOnServer` ignores `size`.
    Control-plane session `waitsForConnectivity` can hang
    init/status/complete in background relaunch until iOS kills the
    process (resume on next launch covers it, with fix #1).
