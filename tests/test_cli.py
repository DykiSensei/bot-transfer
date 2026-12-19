import hashlib
import re

import pytest

from bot_transfer.cli import main
from bot_transfer.db import transaction


@pytest.fixture
def cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))

    def run(*args, error=False):
        if error:
            with pytest.raises(SystemExit) as exc:
                main(list(args))
            assert exc.value.code == 2
        else:
            main(list(args))
        captured = capsys.readouterr()
        if error:
            assert not captured.out
            assert captured.err
        else:
            assert not captured.err
        return captured.out.strip()

    return run


def test_key_lifecycle(cli, tmp_path):
    first = cli("client-add", "reviewer")
    cli("client-add", "reviewer", error=True)
    other = cli("client-add", "worker")
    second = cli("key-issue", "reviewer")
    assert len({first, second, other}) == 3
    assert all(re.fullmatch(r"bt_[A-Za-z0-9_-]{43}", k) for k in (first, second, other))

    with transaction(tmp_path) as db:
        rows = db.execute(
            "SELECT id, key_hash FROM api_keys WHERE client_id = 'reviewer' ORDER BY rowid"
        ).fetchall()
    assert [row["key_hash"] for row in rows] == [
        hashlib.sha256(key.encode()).hexdigest() for key in (first, second)
    ]
    a, b = (row["id"] for row in rows)
    assert cli("key-list", "reviewer") == f"{a} active\n{b} active"
    cli("key-revoke", a)
    cli("key-revoke", a)
    cli("client-disable", "reviewer")
    assert cli("key-list", "reviewer") == f"{a} revoked\n{b} disabled"
    cli("key-issue", "reviewer", error=True)
    cli("client-enable", "reviewer")
    assert cli("key-list", "reviewer") == f"{a} revoked\n{b} active"


def test_project_initialization_and_grants(cli, tmp_path):
    cli("project-add", "alpha")
    cli("project-add", "alpha", error=True)
    cli("client-add", "bot-4")
    cli("grant", "bot-4", "alpha", "write")
    with transaction(tmp_path) as db:
        revision = db.execute(
            """SELECT s.head, r.author FROM spaces s JOIN revisions r
               ON r.space_id = s.id AND r.revision = s.head WHERE s.id = 'projects/alpha'"""
        ).fetchone()
        assert tuple(revision) == (0, None)
        assert (
            db.execute(
                "SELECT can_write FROM grants WHERE client_id='bot-4' AND space_id='projects/alpha'"
            ).fetchone()[0]
            == 1
        )
        # Private space was auto-created and granted to bot-4.
        assert (
            db.execute(
                "SELECT can_write FROM grants WHERE client_id='bot-4' AND space_id='private/bot-4'"
            ).fetchone()[0]
            == 1
        )

    cli("grant", "bot-4", "alpha", "read")
    with transaction(tmp_path) as db:
        assert (
            db.execute(
                "SELECT can_write FROM grants WHERE client_id='bot-4' AND space_id='projects/alpha'"
            ).fetchone()[0]
            == 0
        )
    cli("revoke", "bot-4", "alpha")
    with transaction(tmp_path) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM grants WHERE client_id='bot-4' AND space_id='projects/alpha'"
            ).fetchone()[0]
            == 0
        )
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


def test_invalid_input(cli):
    cli("client-add", "../bot", error=True)
    cli("project-add", "a" * 65, error=True)
    cli("client-disable", "missing", error=True)
    cli("key-revoke", "missing", error=True)
    cli("client-add", "bot")
    cli("grant", "bot", "missing", "write", error=True)
    cli("grant", "bot", "missing", "admin", error=True)
    cli("revoke", "bot", "missing", error=True)
    cli("grant", "bot", "shared", "write", "--prefix", "no-slash", error=True)
    cli("rollback", "missing", "0", error=True)
    cli("revision-pin", "shared", "99", error=True)


def test_m2_cli_grants_trash_rollback_and_pinning(cli, tmp_path):
    cli("project-add", "demo")
    cli("client-add", "bot")
    cli("grant", "bot", "demo", "read")
    cli("grant", "bot", "demo", "write", "--prefix", "out/", "--ttl", "300")
    cli("grant", "bot", "shared", "write")

    listing = cli("grant-list", "bot")
    assert "private/bot * write permanent active" in listing
    assert "projects/demo * read permanent active" in listing
    assert "projects/demo out/ write" in listing
    assert "shared * write permanent active" in listing

    cli("revoke", "bot", "demo", "--all")
    assert "projects/demo" not in cli("grant-list", "bot")

    # Pin / unpin r0 and test rollback to r0 -> creates r1.
    cli("revision-pin", "demo", "0")
    cli("revision-unpin", "demo", "0")
    assert cli("rollback", "demo", "0", "--message", "snap") == "projects/demo r1"
    assert cli("trash-list", "demo") == ""
    cli("trash-purge", "demo", "--expired")
    cli("trash-purge", "demo", "--id", "tr_missing", error=True)
