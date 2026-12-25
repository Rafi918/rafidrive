#!/usr/bin/env python3
"""One-time setup / re-activation of the second copy (mirror) on Kali.

SESSION ISOLATION RULE (2026-12-25 incident): the mirror gets its OWN
fresh Telegram login, created here, so its MTProto auth key is shared
with nobody. The first setup copied the tg-bridge's session file; the
bridge and the mirror worker then fought over one auth key until
Telegram killed it with AuthKeyDuplicatedError and the bridge died.
Therefore this script:
  * REFUSES any existing session file (--session) outright — the
    bridge's, a reader's, anyone's. There is no flag to allow it.
  * Starts from an empty StringSession and logs in fresh, once, with
    Rafi present: QR scan (default) or phone code. The new session
    shows in Telegram Settings > Devices as "RafiDrive Second Copy"
    and can be revoked there without touching the bridge.
  * Stores the session only inside the vault's encrypted secrets.enc,
    tagged mirror_session_origin="independent-login" with the auth-key
    fingerprint. rafidrive.mirror_backend_from_secrets() refuses to
    connect with anything that lacks that tag.
  * Reuses the existing mirror channel when one is already recorded,
    so chunks already copied stay valid and nothing is re-copied.
  * Clears the worker's permanent stop only because the new session's
    fingerprint differs from the dead one.

Run on Kali as user rafi (Telegram routing is per-user there), with
the rafidrive web service STOPPED, Rafi at the screen:
  RAFIDRIVE_HOME=/data/rafidrive/data \
  RAFIDRIVE_PASSPHRASE=<from systemd cred, never typed in chat> \
  /data/rafidrive/app/.venv/bin/python mirror_setup.py \
      --api-env /home/rafi/telnet_hunter/.api_env \
      --expect-username Rafraf_AI --replace-session
--api-env only supplies the app api_id/api_hash (shared app creds are
fine; the auth key is what must be unique). Without --api-env the
vault's stored api_id/api_hash are reused. --check verifies the
stored mirror config offline and connects to nothing.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from rafidrive import (MIRROR_SESSION_ORIGIN, Vault, home_dir,  # noqa: E402
                       is_fatal_mirror_error, mirror_session_problem,
                       session_auth_fingerprint)

DEVICE_LABEL = "RafiDrive Second Copy"
QR_ATTEMPTS = 5            # re-render a fresh QR this many times
QR_TOTAL_SECONDS = 10 * 60


def read_api_env(path: Path) -> tuple[str, str]:
    vals = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().removeprefix("export ").strip()
        vals[k] = v.strip().strip('"').strip("'")
    return vals["TG_API_ID"], vals["TG_API_HASH"]


def refuse_session_file(path: str) -> str:
    """The refusal message for --session. Kept pure for tests."""
    return (
        f"REFUSED: --session {path!r} will not be used.\n"
        "The mirror must never run on a copied session file: sharing "
        "one MTProto auth key with the tg-bridge (or any other client) "
        "is exactly what killed the bridge session with "
        "AuthKeyDuplicatedError on 2026-12-25. Run without --session "
        "and log in fresh here (--login qr, the default, or "
        "--login code) so the mirror gets its own independent session.")


def validate_new_session(new_string_session: str, secrets: dict) -> str:
    """Fingerprint of a just-logged-in session, or raise ValueError.
    A fresh login cannot collide with the primary or the previous
    mirror key; if it somehow does, storing it would recreate the
    shared-key incident, so abort instead."""
    fp = session_auth_fingerprint(new_string_session)
    if fp is None:
        raise ValueError("new session has no usable auth key")
    if fp == session_auth_fingerprint(secrets.get("session")):
        raise ValueError("new mirror session shares the primary "
                         "account's auth key — aborting, nothing stored")
    if fp == session_auth_fingerprint(secrets.get("mirror_session")):
        raise ValueError("new mirror session is identical to the old "
                         "one — aborting, nothing stored")
    return fp


def reset_mirror_state(home: Path, new_fp: str) -> bool:
    """Clear the worker's permanent stop for a NEW session fingerprint.
    Counters (daily bytes, copied total) survive. Returns True if a
    stop was cleared. If the stop somehow binds to new_fp itself it
    is left alone — that key is dead and must not be retried."""
    from rafidrive import _read_mirror_state, _write_mirror_state
    state = _read_mirror_state(home)
    if not state.get("stopped_forever"):
        return False
    if state.get("stopped_fp") == new_fp:
        return False
    state.update({"stopped_forever": False, "stopped_fp": None,
                  "stopped_reason": "", "pause_until": 0,
                  "last_error": ""})
    _write_mirror_state(home, state)
    return True


def store_mirror_secrets(vault: Vault, *, string_session: str, fp: str,
                         api_id: str, api_hash: str, channel_id: int,
                         username: str | None, account_id: int) -> None:
    vault.secrets.update({
        "mirror_session": string_session,
        "mirror_session_origin": MIRROR_SESSION_ORIGIN,
        "mirror_session_fp": fp,
        "mirror_session_created_at": int(time.time()),
        "mirror_api_id": str(api_id),
        "mirror_api_hash": api_hash,
        "mirror_channel_id": channel_id,
        "mirror_username": username,
        "mirror_account_id": account_id,
    })
    vault.secrets.pop("mirror_session_dead_fp", None)
    vault.save_secrets()  # encrypted secrets.enc, atomic, 0600


def render_qr(url: str) -> bool:
    """Draw the login QR in the terminal. The URL carries a short-lived
    login token: it goes to the terminal / a renderer's stdin only,
    never to argv (visible in ps), a file, or a log."""
    try:
        import segno
        segno.make(url, error="m").terminal(compact=True)
        return True
    except ImportError:
        pass
    try:
        import qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data(url)
        qr.print_ascii(invert=True)
        return True
    except ImportError:
        pass
    import shutil
    import subprocess
    exe = shutil.which("qrencode")
    if exe:
        subprocess.run([exe, "-t", "ANSIUTF8", "-m", "1"],
                       input=url.encode(), check=False)
        return True
    print("No QR renderer found (pip install segno). One-time login "
          "URL — open it ONLY in the Telegram app where the mirror "
          "account is logged in, do not share or screenshot it:")
    print(url)
    return False


async def login_qr(client) -> None:
    """Fresh QR login. Rafi scans with the app where the mirror
    account is logged in: Settings > Devices > Link Desktop Device.
    (Tapping a tg://login link does not complete the login.)"""
    from telethon.errors import SessionPasswordNeededError
    deadline = time.time() + QR_TOTAL_SECONDS
    for attempt in range(1, QR_ATTEMPTS + 1):
        if time.time() >= deadline:
            break
        qr = await client.qr_login()
        print(f"\nScan this QR with the mirror account's Telegram app "
              f"(Settings > Devices > Link Desktop Device). Make the "
              f"terminal fullscreen / font bigger if scanning is hard. "
              f"[attempt {attempt}/{QR_ATTEMPTS}]:\n")
        render_qr(qr.url)
        try:
            await qr.wait(timeout=max(1, deadline - time.time()))
            return
        except asyncio.TimeoutError:
            print("QR expired — generating a fresh one…")
        except SessionPasswordNeededError:
            pw = getpass.getpass("2FA password (typed here only): ")
            await client.sign_in(password=pw)
            return
    raise SystemExit("QR login timed out — nothing stored, "
                     "run again when ready to scan")


async def login_code(client) -> None:
    """Fresh phone-code login, all typed on this terminal. The code
    arrives inside the mirror account's Telegram app (or by SMS);
    never relay it through chat."""
    from telethon.errors import SessionPasswordNeededError
    phone = input("Mirror account phone (+964…): ").strip()
    sent = await client.send_code_request(phone)
    code = getpass.getpass("Login code (from the app/SMS): ").strip()
    try:
        await client.sign_in(phone=phone, code=code,
                             phone_code_hash=sent.phone_code_hash)
    except SessionPasswordNeededError:
        pw = getpass.getpass("2FA password (typed here only): ")
        await client.sign_in(password=pw)


async def run_setup(args, vault: Vault, api_id: str, api_hash: str) -> int:
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    from telethon.tl.functions.channels import CreateChannelRequest
    from telethon.tl.types import PeerChannel

    # Empty session by construction: no auth key exists until the
    # login below creates one, so it cannot be anyone else's key.
    client = TelegramClient(StringSession(), int(api_id), api_hash,
                            device_model=DEVICE_LABEL,
                            system_version="Linux", app_version="1.0",
                            flood_sleep_threshold=0)
    assert client.session.auth_key is None, "session must start empty"
    await client.connect()
    try:
        if args.login == "code":
            await login_code(client)
        else:
            await login_qr(client)
        me = await client.get_me()
        if (me.username or "").lower() != args.expect_username.lower():
            # Wrong account scanned: revoke the session we just made
            # on it, store nothing.
            print(f"account mismatch (not @{args.expect_username}) — "
                  f"revoking this fresh session, nothing stored",
                  file=sys.stderr)
            await client.log_out()
            return 4
        string_session = client.session.save()
        try:
            fp = validate_new_session(string_session, vault.secrets)
        except ValueError as e:
            print(f"{e}; revoking this fresh session", file=sys.stderr)
            await client.log_out()
            return 5

        channel_id = vault.secrets.get("mirror_channel_id")
        if channel_id:
            # Reuse: chunks already copied there stay valid. If the
            # channel is unreachable, abort WITHOUT overwriting the
            # stored config — creating a new channel silently would
            # orphan every copied chunk.
            try:
                await client.get_entity(PeerChannel(int(channel_id)))
            except Exception as e:
                print(f"existing mirror channel {channel_id} not "
                      f"reachable ({type(e).__name__}) — aborting, "
                      f"stored config untouched; revoking this fresh "
                      f"session", file=sys.stderr)
                await client.log_out()
                return 6
            print(f"reusing existing mirror channel {channel_id}")
        else:
            result = await client(CreateChannelRequest(
                title="RafiDrive Second Copy",
                about="Encrypted second copy. Do not delete messages here.",
                megagroup=False))
            channel_id = result.chats[0].id
            print(f"created private mirror channel {channel_id}")

        store_mirror_secrets(
            vault, string_session=string_session, fp=fp,
            api_id=api_id, api_hash=api_hash, channel_id=channel_id,
            username=me.username, account_id=me.id)
        cleared = reset_mirror_state(vault.home, fp)
        print(f"independent mirror session stored encrypted for "
              f"@{me.username} (fingerprint {fp[:12]}…, device "
              f"\"{DEVICE_LABEL}\")"
              + ("; permanent stop cleared" if cleared else ""))
        print("Now start the rafidrive web service; the mirror worker "
              "resumes from the existing mirror_chunks progress.")
        return 0
    except BaseException as e:
        if is_fatal_mirror_error(e):
            print(f"fatal auth error during setup "
                  f"({type(e).__name__}) — nothing stored; do not "
                  f"retry with any copied session", file=sys.stderr)
            return 7
        raise
    finally:
        await client.disconnect()  # disconnect only: session stays valid


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Fresh independent login for the RafiDrive mirror")
    ap.add_argument("--login", choices=("qr", "code"), default="qr",
                    help="fresh login method (default: qr)")
    ap.add_argument("--session", default=None,
                    help="REFUSED: existing session files are never used")
    ap.add_argument("--api-env", default=None,
                    help="file with TG_API_ID/TG_API_HASH (app creds)")
    ap.add_argument("--expect-username", default="Rafraf_AI")
    ap.add_argument("--replace-session", action="store_true",
                    help="replace an existing stored mirror session "
                         "with a fresh independent login")
    ap.add_argument("--check", action="store_true",
                    help="offline check of stored mirror config; "
                         "connects to nothing")
    args = ap.parse_args(argv)

    if args.session:
        print(refuse_session_file(args.session), file=sys.stderr)
        return 2
    if os.environ.get("RAFIDRIVE_MIRROR_SESSION"):
        print("REFUSED: RAFIDRIVE_MIRROR_SESSION is set; a pasted "
              "session string is a copied auth key and will not be "
              "used. Unset it and log in fresh.", file=sys.stderr)
        return 2

    home = home_dir()
    vault = Vault(home)
    pw = os.environ.get("RAFIDRIVE_PASSPHRASE")
    if not pw:
        print("RAFIDRIVE_PASSPHRASE missing — abort", file=sys.stderr)
        return 2
    vault.unlock(passphrase=pw)

    problem = mirror_session_problem(vault.secrets)
    if args.check:
        fp = session_auth_fingerprint(vault.secrets.get("mirror_session"))
        print(f"mirror config: problem={problem or 'none'} "
              f"origin={vault.secrets.get('mirror_session_origin')!r} "
              f"channel={vault.secrets.get('mirror_channel_id')} "
              f"username={vault.secrets.get('mirror_username')} "
              f"fingerprint={fp[:12] + '…' if fp else None}")
        return 0 if problem is None else 1

    if vault.secrets.get("mirror_session") and not args.replace_session:
        print(f"a mirror session is already stored "
              f"(problem={problem or 'none'}). To re-activate with a "
              f"fresh independent login, re-run with --replace-session "
              f"(the existing mirror channel and copied chunks are "
              f"kept).")
        return 0 if problem is None else 1

    if args.api_env:
        api_id, api_hash = read_api_env(Path(args.api_env))
    elif os.environ.get("TG_API_ID") and os.environ.get("TG_API_HASH"):
        api_id = os.environ["TG_API_ID"]
        api_hash = os.environ["TG_API_HASH"]
    elif vault.secrets.get("mirror_api_id") or vault.secrets.get("api_id"):
        # App credentials only — sharing api_id/api_hash does not share
        # the auth key; the fresh login below is what isolates us.
        api_id = vault.secrets.get("mirror_api_id") or \
            vault.secrets["api_id"]
        api_hash = vault.secrets.get("mirror_api_hash") or \
            vault.secrets["api_hash"]
    else:
        print("no API credentials: pass --api-env or set "
              "TG_API_ID/TG_API_HASH", file=sys.stderr)
        return 2

    print("Stop the rafidrive web service before continuing if it is "
          "running, so the old worker cannot race the new session.")
    return asyncio.run(run_setup(args, vault, api_id, api_hash))


if __name__ == "__main__":
    raise SystemExit(main())
