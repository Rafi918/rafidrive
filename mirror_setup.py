#!/usr/bin/env python3
"""One-time setup of the second copy (mirror) on Kali.

Reads the existing Rafraf Telethon session file + API env, verifies
the account really is the expected one, creates ONE new private
channel for storage, and stores mirror_* secrets inside the vault's
encrypted secrets.enc. Prints no secret values. Touches nothing else
on the account: no groups, no profile, no messages anywhere else.

Run on Kali as user rafi (Telegram routing is per-user there):
  RAFIDRIVE_HOME=/data/rafidrive/data \
  RAFIDRIVE_PASSPHRASE=<from systemd cred, never typed in chat> \
  /data/rafidrive/app/.venv/bin/python mirror_setup.py \
      --session /home/rafi/telnet_hunter/reader.session \
      --api-env /home/rafi/telnet_hunter/.api_env \
      --expect-username Rafraf_AI
Idempotent: if mirror_channel_id already exists in the vault, it
only verifies and exits (never creates a second channel).
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from rafidrive import Vault, home_dir  # noqa: E402


def read_api_env(path: Path) -> tuple[str, str]:
    vals = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals["TG_API_ID"], vals["TG_API_HASH"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--session", required=True,
                    help="path to Telethon .session file (without suffix ok)")
    ap.add_argument("--api-env", required=True)
    ap.add_argument("--expect-username", default="Rafraf_AI")
    args = ap.parse_args()

    home = home_dir()
    vault = Vault(home)
    pw = os.environ.get("RAFIDRIVE_PASSPHRASE")
    if not pw:
        print("RAFIDRIVE_PASSPHRASE missing — abort", file=sys.stderr)
        return 2
    vault.unlock(passphrase=pw)
    if vault.secrets.get("mirror_channel_id"):
        print("mirror already set up — nothing to do")
        return 0

    api_id, api_hash = read_api_env(Path(args.api_env))
    session_path = args.session
    if session_path.endswith(".session"):
        session_path = session_path[: -len(".session")]

    from telethon.sync import TelegramClient
    from telethon.tl.functions.channels import CreateChannelRequest

    client = TelegramClient(session_path, int(api_id), api_hash,
                            device_model="RafiDrive Second Copy",
                            system_version="Linux", app_version="1.0",
                            flood_sleep_threshold=0)
    client.connect()
    try:
        if not client.is_user_authorized():
            print("session not authorized — abort, nothing changed",
                  file=sys.stderr)
            return 3
        me = client.get_me()
        if (me.username or "").lower() != args.expect_username.lower():
            print(f"account mismatch (not @{args.expect_username}) — abort",
                  file=sys.stderr)
            return 4
        result = client(CreateChannelRequest(
            title="RafiDrive Second Copy",
            about="Encrypted second copy. Do not delete messages here.",
            megagroup=False))
        channel = result.chats[0]
        # Convert file session to a StringSession for the vault. NOTE:
        # this is the SAME auth key the bridge may use; the mirror
        # worker stops forever on AuthKeyDuplicatedError rather than
        # fighting over the session.
        from telethon.sessions import StringSession
        string_session = StringSession.save(client.session)
        vault.secrets.update({
            "mirror_session": string_session,
            "mirror_api_id": api_id,
            "mirror_api_hash": api_hash,
            "mirror_channel_id": channel.id,
            "mirror_username": me.username,
        })
        vault.save_secrets()
        print(f"mirror channel created (id {channel.id}) for "
              f"@{me.username}; secrets stored encrypted in vault")
        return 0
    finally:
        client.disconnect()


if __name__ == "__main__":
    raise SystemExit(main())
