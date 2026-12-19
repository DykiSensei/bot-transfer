"""Local-only admin browser smoke test. Needs node + playwright and a local Chromium."""

import os
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import uvicorn

from bot_transfer.admin_app import create_admin_app


def main():
    for key in list(os.environ):
        if key.startswith(("BOT_TRANSFER_", "RESTIC_")):
            os.environ.pop(key)
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        token = secrets.token_urlsafe(32)
        listener.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{listener.getsockname()[1]}"
        server = uvicorn.Server(
            uvicorn.Config(create_admin_app(Path(tmp), token), log_level="error")
        )
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [listener]}, daemon=True
        )
        thread.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            if not server.started:
                raise RuntimeError("local test server did not start")
            subprocess.run(
                ["node", str(Path(__file__).with_suffix(".cjs"))],
                env={**os.environ, "PANEL_TEST_ORIGIN": url, "PANEL_TEST_TOKEN": token},
                check=True,
                timeout=65,
            )
        finally:
            server.should_exit = True
            thread.join(5)


if __name__ == "__main__":
    main()
