#!/usr/bin/env python3
"""One-shot Telegram login for RafiDrive.

Sends the login code, waits for it in a 0600 file (placed there by the
owner's agent after the owner relays it), signs in with the owner's
2FA password, creates the private vault channel, and stores the
session encrypted inside the vault. The code and phone files are
deleted on completion. Nothing secret is ever printed.
"""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rafidrive import Vault  # noqa: E402
from telethon.sync import TelegramClient  # noqa: E402
from telethon.sessions import StringSession  # noqa: E402
from telethon.errors import SessionPasswordNeededError  # noqa: E402
from telethon.tl.functions.channels import CreateChannelRequest  # noqa: E402

HOME = Path(os.environ.get("RAFIDRIVE_HOME",
            Path.home() / ".config/rafidrive"))
STATUS = HOME / "login-status.txt"
CODE_FILE = HOME / "login-code.txt"
PHONE_FILE = HOME / "login-phone.txt"


def status(text: str):
    STATUS.write_text(text)
    os.chmod(STATUS, 0o600)


def main():
    # TG_API_ID / TG_API_HASH come from the environment only
    # (get them from my.telegram.org; never commit them).
    api_id = int(os.environ["TG_API_ID"])
    api_hash = os.environ["TG_API_HASH"]
    phone = PHONE_FILE.read_text().strip()

    client = TelegramClient(StringSession(), api_id, api_hash,
                            device_model="RafiDrive",
                            system_version="Linux", app_version="1.0",
                            connection_retries=3, timeout=15)
    client.connect()
    sent = client.send_code_request(phone)
    status("waiting_code")
    code = None
    deadline = time.time() + 15 * 60
    while time.time() < deadline:
        if CODE_FILE.exists():
            code = CODE_FILE.read_text().strip()
            if code:
                break
        time.sleep(2)
    if not code:
        status("timeout_no_code")
        return
    try:
        client.sign_in(phone=phone, code=code,
                       phone_code_hash=sent.phone_code_hash)
    except SessionPasswordNeededError:
        client.sign_in(password=os.environ["RAFIDRIVE_2FA"])
    me = client.get_me()
    vault = Vault(HOME)
    vault.unlock(passphrase=os.environ["RAFIDRIVE_PASSPHRASE"])
    # Reuse the existing vault channel on re-login: a fresh channel
    # would orphan every chunk and manifest in the old one.
    channel_id = vault.secrets.get("channel_id")
    if not channel_id:
        result = client(CreateChannelRequest(
            title="RafiDrive Vault",
            about="Encrypted vault. Do not delete messages here.",
            megagroup=False))
        channel_id = result.chats[0].id
    vault.secrets.update({
        "api_id": str(api_id), "api_hash": api_hash,
        "session": client.session.save(),
        "channel_id": channel_id,
        "account_id": me.id, "username": me.username,
    })
    vault.save_secrets()
    status(f"done id={me.id} username={me.username} channel={channel_id}")
    PHONE_FILE.unlink(missing_ok=True)
    client.disconnect()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # status carries the error class only
        status(f"error {type(e).__name__}: {str(e)[:160]}")
        raise
    finally:
        # The login code is single-use: never leave it on disk,
        # including on timeout/error paths.
        CODE_FILE.unlink(missing_ok=True)
