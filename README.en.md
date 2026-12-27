<div align="center">

# RafiDrive

**An encrypted file vault over a private Telegram channel — with a web gallery and an iOS app.**

Files are encrypted on your device before upload, so Telegram only ever
sees encrypted chunks with random names: no content, no file names, no folders.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org)
[![Encryption](https://img.shields.io/badge/Encryption-AES--256--GCM-orange.svg)](#security-honestly)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20iOS-lightgrey.svg)](#ios-app)

[Website](https://dev-rafi.me/projects/rafidrive/) ·
[iOS app](https://github.com/Rafi918/rafidrive-ios) ·
[Security tools](https://github.com/Rafi918/rafi-cyber-tools)

**English** · [العربية](README.md)

</div>

> [!WARNING]
> **Secondary account only, second copy only.** Never make RafiDrive your
> only copy — a banned or lost account takes the vault with it.

## Screenshots

Marketing shots are drawn programmatically with demo data only
([`scripts/generate_screenshots.py`](scripts/generate_screenshots.py)) —
no real photos or real file names, ever. The generated files are not
checked into the repository; run the script locally to produce them.

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Features](#features)
- [Security, honestly](#security-honestly)
- [Quick start](#quick-start)
- [Performance and previews](#performance-and-previews)
- [Web gallery](#web-gallery)
- [iOS app](#ios-app)
- [Honest limits](#honest-limits)
- [FAQ](#faq)
- [License](#license)

## What it does

| Capability | CLI | Web gallery | iOS app |
| --- | :---: | :---: | :---: |
| Encrypted upload & download | ✅ | ✅ | ✅ |
| Background upload & resume | — | ✅ | ✅ |
| Gallery: thumbnails, search, albums | — | ✅ | ✅ |
| Direct video playback | — | ✅ | ✅ |
| Trash & restore (30 days) | ✅ | ✅ | ✅ |
| Old versions | ✅ | ✅ | — |
| Full verification from the channel | ✅ | — | — |
| Auto-backup of new photos | — | — | ✅ |

## How it works

```mermaid
flowchart LR
    A[Your file] -->|Split + AES-256-GCM| B[Encrypted chunks<br/>random names]
    B -->|Upload| C[Private Telegram channel]
    C -->|Re-download + hash match| D{Verified?}
    D -->|Yes| E[Counts as uploaded]
    D -->|No| F[Stays local<br/>never deleted]
```

1. **Split & encrypt** — the file is split into chunks; each chunk is
   encrypted with AES-256-GCM under a vault key wrapped with Argon2id,
   bound to the SHA-256 hash of the plaintext.
2. **Upload** — chunks reach the channel as `.bin` files with random
   names. Names and folders never leave your device except inside an
   encrypted index.
3. **Verify** — every chunk is re-downloaded, decrypted, and hash-matched
   before the file counts as uploaded. Anything unverified is never
   deleted from your device.
4. **Restore** — downloads decrypt locally. The encrypted index copied to
   the channel lets you rebuild the vault if the device is lost.

## Features

- **Mandatory encryption** — there is no "no encryption" mode at all.
- **Verify after upload** — every chunk's hash is matched before it counts.
- **Trash & versions** — deletion is a recoverable hide for 30 days;
  permanent purge only on explicit command. Old versions are kept.
- **Deduplication** — duplicate chunks are never uploaded twice.
- **Encrypted index backup** — rebuild the vault after losing the device.
- **Fast parallel upload** — phone chunks and MTProto parts in parallel,
  with background verification so files appear instantly.
- **Full phone gallery** — thumbnails, search, albums, video streaming,
  multi-select.

## Security, honestly

| | |
| --- | --- |
| **Telegram sees** | Encrypted chunks with random names, their size and upload time |
| **Telegram never sees** | File contents, names, or folders |
| **Your key stays yours** | The vault password never leaves your device and is never stored in plain text |
| **Does not protect you from** | An unlocked device in someone else's hands — the local index shows names, though content stays encrypted |
| **No recovery by anyone** | Losing both the password and the recovery key means permanent loss, by design |

The web gallery is layered: a private hostname, a device token (without
it, 404 and no login screen at all), a PIN with persistent attempt
lockout, signed sessions, and strict security headers on every response.

## Quick start

Requires Python 3.11+, a **secondary** Telegram account, and API
credentials from [my.telegram.org](https://my.telegram.org).

```bash
git clone https://github.com/Rafi918/rafidrive.git
cd rafidrive
pip install -r requirements.txt

python3 rafidrive.py init     # vault password + recovery key (keep it on paper)
python3 rafidrive.py login    # API ID/Hash + secondary number and login code
```

Daily use:

```bash
python3 rafidrive.py put file.zip folder/file.zip   # upload
python3 rafidrive.py ls                             # list
python3 rafidrive.py get folder/file.zip             # download & decrypt
python3 rafidrive.py rm folder/file.zip              # trash, 30 days
python3 rafidrive.py restore folder/file.zip         # restore from trash
python3 rafidrive.py verify                         # re-verify everything from the channel
python3 rafidrive.py status                         # vault status
```

Tests (no Telegram, local backend):

```bash
python3 test_rafidrive.py
python3 test_mirror.py
python3 test_perf_server.py
python3 test_gps_map.py
python3 test_reliability.py
```

## Performance and previews

- **Sharp previews at upload time**: every photo generates three sizes
  during upload (480 for the grid, 960, and 1600 for detail — wider than
  a phone screen) with Lanczos + light sharpening, so a photo opens
  sharp instantly from the host disk while the original arrives behind
  it. Videos get 480/960 posters. Request:
  `GET /api/file/<id>/thumb?w=1600` (without `w` it stays 480 as before).
  Older photos generate their size on first view, then it's cached; or
  set `RAFIDRIVE_BACKFILL_PREVIEWS=1` once to generate everything quietly
  in the background (it downloads originals from Telegram, so don't
  leave it on without need).
- **File list**: optional `?limit=&offset=` (without it, the full list as
  before) with `total/next_offset`, ETag/304, gzip, and a cache that
  invalidates automatically on any change. Content and thumbnails are
  `immutable` with content-hash ETags, so reopening is local, no Telegram.
- **Video streaming**: bounded download window + next-chunk prefetch +
  single-flight (parallel Range requests for a cold chunk share one
  download) + sendfile for cached slices.
- **Batch delete/restore**: `POST /api/files/batch` or
  `/api/app/files/batch` with `{"action":"delete","ids":[...]}` — one
  request, one transaction, instead of a loop of requests.
- Optional environment tuning: `RAFIDRIVE_MANIFEST_DEBOUNCE` (seconds,
  default 8), `RAFIDRIVE_CACHE_GB` (20), `RAFIDRIVE_STREAM_WINDOW` (6),
  `RAFIDRIVE_PREFETCH_CHUNKS` (2),
  `RAFIDRIVE_TG_UP_PARTS`/`RAFIDRIVE_TG_DOWN_PARTS` (32/32 caps on
  parallel Telegram part requests), `RAFIDRIVE_TG_DOC_TTL` (1800),
  `RAFIDRIVE_STAGING_MAX_AGE` (seconds before an abandoned partial
  upload is deleted, default 7 days; 0 disables cleanup),
  `RAFIDRIVE_STAGING_MIN_FREE` (bytes that must remain free before
  an upload chunk is accepted, default 256MiB).

## Web gallery

A phone photos-and-files interface (a PWA you add to the home screen),
with a device token and PIN, resumable chunked upload, thumbnails,
search, albums, and video streaming.

```bash
RAFIDRIVE_PIN_SHA256=<sha256 of the PIN> python3 rafidrive_web.py
```

It listens on `127.0.0.1:8787` — put it behind your own tunnel or proxy,
and never expose it directly to the public internet.

## iOS app

A native SwiftUI app with true background upload: start an upload, leave
the app, lock the screen, and it finishes on its own. Full gallery,
auto-backup of new items, biometric lock, and Live Activity.

Source and builds: [Rafi918/rafidrive-ios](https://github.com/Rafi918/rafidrive-ios)

## Second copy on a second account

Every verified chunk is copied in the background to a private channel
on a second Telegram account, same encryption, hash-verified after
copying. Copying is deliberately gentle to protect that account: one
chunk at a time, long jittered gaps between messages, a daily cap, and
automatic long pauses on any Telegram restriction signal. Per-file
state (`mirrored`) and totals in `/api/app/stats`; resumes by itself
after restarts. One-time setup via `mirror_setup.py` on the host, with
a fresh login (QR or code) used by the mirror alone — copying another
client's session file (e.g. a bridge's) is refused in code, because
sharing one auth key gets both sessions killed with
`AuthKeyDuplicatedError`. See
[`docs/MIRROR_REACTIVATION.md`](docs/MIRROR_REACTIVATION.md).

## Honest limits

- **Secondary account only, second copy only** — not a replacement for an
  independent backup, and no encouragement to delete originals relying
  on it alone.
- Needs an internet connection; offline only for what you downloaded.
- Telegram caps a single chunk under 2GB; larger files split automatically.
- Speed is governed by Telegram and your connection, not by encryption.
- The host device must stay on as the gateway for the gallery and app.

## FAQ

**Is the space really "unlimited"?**
No announced space cap on Telegram, but it is not risk-free: the account
can be banned or lost, which is why this is always a second copy.

**Can Telegram read my files?**
No. It only receives encrypted chunks with random names. Names and
folders live inside an encrypted index that only your vault key opens.

**I forgot the vault password?**
The recovery key you saved at creation is the only way back. Losing both
is permanent loss — by design, there is no back door for anyone.

**Should I use my main account?**
No. A dedicated secondary account, so your daily account is never at risk.

## License

[MIT](LICENSE) © Rafi Raad — [dev-rafi.me](https://dev-rafi.me)
