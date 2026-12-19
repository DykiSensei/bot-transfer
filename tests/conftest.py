"""Keep tests independent of host credentials, real data directories and remote services."""

import os
import socket

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith(("BOT_TRANSFER_", "RESTIC_")):
            monkeypatch.delenv(key)
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path / "local"))

    original = socket.socket.connect

    def local_only(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6) and address[0] not in (
            "127.0.0.1",
            "::1",
        ):
            raise AssertionError("network disabled in local tests")
        return original(sock, address)

    monkeypatch.setattr(socket.socket, "connect", local_only)
