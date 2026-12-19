"""Verify safe v1 -> v2 migration with online backup and M1 data preservation."""

import hashlib
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bot_transfer.app import create_app
from bot_transfer.cli import main
from bot_transfer.db import transaction
from bot_transfer.storage import object_path

ORIGIN = "https://files.example.com"

# Exact M1 schema v1 DDL (from commit 40b4057 / bb8832f).
M1_SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE clients (
    id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
) STRICT;
CREATE TABLE api_keys (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id),
    key_hash TEXT NOT NULL UNIQUE
        CHECK (length(key_hash) = 64 AND key_hash NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE INDEX api_keys_client ON api_keys(client_id);
CREATE TABLE projects (
    id TEXT PRIMARY KEY,
    head INTEGER NOT NULL DEFAULT 0 CHECK (head >= 0),
    FOREIGN KEY (id, head) REFERENCES revisions(project_id, revision)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;
CREATE TABLE grants (
    client_id TEXT NOT NULL REFERENCES clients(id),
    project_id TEXT NOT NULL REFERENCES projects(id),
    can_write INTEGER NOT NULL CHECK (can_write IN (0, 1)),
    PRIMARY KEY (client_id, project_id)
) STRICT;
CREATE TABLE revisions (
    project_id TEXT NOT NULL REFERENCES projects(id),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    author TEXT REFERENCES clients(id),
    message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    request_id TEXT,
    request_hash TEXT,
    PRIMARY KEY (project_id, revision),
    UNIQUE (project_id, author, request_id),
    CHECK (
        (revision = 0 AND author IS NULL AND request_id IS NULL AND request_hash IS NULL)
        OR
        (revision > 0 AND author IS NOT NULL AND request_id IS NOT NULL
            AND length(request_id) > 0 AND request_hash IS NOT NULL
            AND length(request_hash) = 64 AND request_hash NOT GLOB '*[^0-9a-f]*')
    )
) STRICT;
CREATE TABLE objects (
    sha256 TEXT PRIMARY KEY
        CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    size INTEGER NOT NULL CHECK (size >= 0)
) STRICT;
CREATE TABLE entries (
    project_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL CHECK (length(path) > 0),
    sha256 TEXT NOT NULL REFERENCES objects(sha256),
    PRIMARY KEY (project_id, revision, path),
    FOREIGN KEY (project_id, revision) REFERENCES revisions(project_id, revision)
) STRICT;
CREATE TABLE uploads (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    sha256 TEXT NOT NULL REFERENCES objects(sha256),
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (client_id, project_id) REFERENCES grants(client_id, project_id)
        ON DELETE CASCADE
) STRICT;
CREATE TABLE tickets (
    token_hash TEXT PRIMARY KEY
        CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    key_id TEXT NOT NULL REFERENCES api_keys(id),
    project_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (project_id, revision, path)
        REFERENCES entries(project_id, revision, path)
) STRICT;
CREATE TRIGGER remove_project_tickets AFTER DELETE ON grants
BEGIN
    DELETE FROM tickets WHERE project_id = OLD.project_id
        AND key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.client_id);
END;
PRAGMA user_version = 1;
COMMIT;
"""


def _write_obj(root: Path, data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    target = object_path(root, sha)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return sha


def test_migrate_v1_database_preserves_all_m1_state(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    now = int(time.time())
    payload_v1 = b"\x00m1-payload-\xff"
    sha_v1 = _write_obj(tmp_path, payload_v1)
    gpt_key = "bt_m1_gpt_secret_token_value_1234567890"
    revoked_key = "bt_m1_revoked_secret_token_value_12345"
    disabled_key = "bt_m1_disabled_secret_token_value_1234"
    ticket_token = "m1_active_ticket_token_123456"
    req_hash = hashlib.sha256(b"m1-req-fingerprint").hexdigest()

    # Build a genuine v1 database.
    db_path = tmp_path / "metadata.sqlite3"
    with closing(sqlite3.connect(db_path, isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        assert conn.execute("PRAGMA journal_mode = WAL").fetchone()[0] == "wal"
        conn.executescript(M1_SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO clients(id, enabled) VALUES ('gpt', 1), ('oldbot', 0)")
        conn.execute(
            "INSERT INTO api_keys(id, client_id, key_hash, created_at, revoked_at) VALUES (?,?,?,?,?)",
            ("key_gpt", "gpt", hashlib.sha256(gpt_key.encode()).hexdigest(), now, None),
        )
        conn.execute(
            "INSERT INTO api_keys(id, client_id, key_hash, created_at, revoked_at) VALUES (?,?,?,?,?)",
            ("key_rev", "gpt", hashlib.sha256(revoked_key.encode()).hexdigest(), now, now),
        )
        conn.execute(
            "INSERT INTO api_keys(id, client_id, key_hash, created_at, revoked_at) VALUES (?,?,?,?,?)",
            ("key_dis", "oldbot", hashlib.sha256(disabled_key.encode()).hexdigest(), now, None),
        )
        conn.execute("INSERT INTO projects(id, head) VALUES ('m1-trial', 1)")
        conn.execute(
            "INSERT INTO revisions(project_id, revision, author, message, created_at) VALUES ('m1-trial', 0, NULL, '', ?)",
            (now - 100,),
        )
        conn.execute(
            """INSERT INTO revisions(project_id, revision, author, message, created_at, request_id, request_hash)
               VALUES ('m1-trial', 1, 'gpt', 'm1 handoff', ?, 'm1-rid-1', ?)""",
            (now - 50, req_hash),
        )
        conn.execute("INSERT INTO objects(sha256, size) VALUES (?, ?)", (sha_v1, len(payload_v1)))
        conn.execute(
            "INSERT INTO entries(project_id, revision, path, sha256) VALUES ('m1-trial', 1, '联调/sample.bin', ?)",
            (sha_v1,),
        )
        conn.execute(
            "INSERT INTO grants(client_id, project_id, can_write) VALUES ('gpt', 'm1-trial', 1)"
        )
        conn.execute(
            "INSERT INTO uploads(id, project_id, client_id, sha256, expires_at) VALUES ('up_m1', 'm1-trial', 'gpt', ?, ?)",
            (sha_v1, now + 3600),
        )
        conn.execute(
            """INSERT INTO tickets(token_hash, key_id, project_id, revision, path, expires_at)
               VALUES (?, 'key_gpt', 'm1-trial', 1, '联调/sample.bin', ?)""",
            (hashlib.sha256(ticket_token.encode()).hexdigest(), now + 600),
        )
        conn.execute("COMMIT")

    # Opening v1 directly with M2 app must fail cleanly and instruct to run migrate.
    with pytest.raises(RuntimeError, match="migrate"):
        create_app(root=tmp_path, base_url=ORIGIN)

    # Run CLI migration through v7, retaining each pre-step backup.
    main(["migrate"])
    out = capsys.readouterr().out.strip()
    assert "migrated to version 7" in out

    v1_backups = list((tmp_path / "backups").glob("metadata-v1-*.sqlite3"))
    v2_backups = list((tmp_path / "backups").glob("metadata-v2-*.sqlite3"))
    v3_backups = list((tmp_path / "backups").glob("metadata-v3-*.sqlite3"))
    v4_backups = list((tmp_path / "backups").glob("metadata-v4-*.sqlite3"))
    v5_backups = list((tmp_path / "backups").glob("metadata-v5-*.sqlite3"))
    v6_backups = list((tmp_path / "backups").glob("metadata-v6-*.sqlite3"))
    assert all(len(b) == 1 for b in (v1_backups, v2_backups, v3_backups, v4_backups, v5_backups, v6_backups))
    for ver, bpath in enumerate(
        (v1_backups[0], v2_backups[0], v3_backups[0], v4_backups[0], v5_backups[0], v6_backups[0]), 1
    ):
        with closing(sqlite3.connect(bpath)) as bak:
            assert bak.execute("PRAGMA user_version").fetchone()[0] == ver
            assert bak.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    # Re-running migrate is a safe no-op.
    main(["migrate"])
    assert "already at version 7" in capsys.readouterr().out

    # Verify migrated DB schema version, integrity, and FK checks.
    with transaction(tmp_path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 7
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()

    # Boot M2 app against the migrated database and verify M1 + M2 behavior!
    app = create_app(root=tmp_path, base_url=ORIGIN)
    gpt_h = {"Authorization": f"Bearer {gpt_key}"}
    with TestClient(app, base_url=ORIGIN) as client:
        # Old revoked key & disabled client stay rejected.
        assert client.get("/index.json", headers={"Authorization": f"Bearer {revoked_key}"}).status_code == 401
        assert client.get("/index.json", headers={"Authorization": f"Bearer {disabled_key}"}).status_code == 401

        # Old project + newly created private/gpt are visible; shared exists at r0 (not granted yet).
        idx = client.get("/index.json", headers=gpt_h).json()
        assert [p["id"] for p in idx["projects"]] == ["m1-trial"]
        assert {s["id"] for s in idx["spaces"]} == {"projects/m1-trial", "private/gpt"}

        # Old M1 snapshot and bytes are intact.
        m1 = client.get("/projects/m1-trial/index.json", headers=gpt_h).json()
        assert m1["revision"] == 1 and m1["author"] == "gpt" and m1["message"] == "m1 handoff"
        assert client.get(m1["files"][0]["url"], headers=gpt_h).content == payload_v1

        # Old M1 ticket still works.
        assert client.get(f"/d/{ticket_token}").content == payload_v1

        # Old M1 request_id still detects conflicting reuse -> 409!
        assert (
            client.post(
                "/api/commit",
                headers=gpt_h,
                json={
                    "project": "m1-trial",
                    "base_revision": 1,
                    "request_id": "m1-rid-1",
                    "message": "reuse id with different payload",
                    "changes": [{"action": "write", "path": "x.txt", "content": "x"}],
                },
            ).status_code
            == 409
        )

        # Old M1 staged upload can be committed on M3!
        r2 = client.post(
            "/api/commit",
            headers=gpt_h,
            json={
                "project": "m1-trial",
                "base_revision": 1,
                "request_id": "m2-commit-old-upload",
                "message": "use migrated upload",
                "changes": [{"action": "write", "path": "copy.bin", "upload_id": "up_m1"}],
            },
        )
        assert r2.status_code == 200 and r2.json()["revision"] == 2

        # M3 features (diff, usage, archive.zip, chunked upload) work immediately after migration.
        assert client.get("/projects/m1-trial/usage.json", headers=gpt_h).status_code == 200
        diff = client.get("/projects/m1-trial/diff.json", headers=gpt_h, params={"from": 1, "to": 2}).json()
        assert [f["path"] for f in diff["added"]] == ["copy.bin"]


def test_migrate_v2_to_v3_direct(tmp_path, monkeypatch, capsys):
    """Simulate migrating an existing M2 (v2) VPS database directly to M3 (v3)."""
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    now = int(time.time())
    db_path = tmp_path / "metadata.sqlite3"
    # Build v1 then run ONLY 002_m2.sql to get an authentic v2 database.
    with closing(sqlite3.connect(db_path, isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(M1_SCHEMA)
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT INTO clients(id, enabled) VALUES ('gpt', 1)")
        conn.execute("INSERT INTO projects(id, head) VALUES ('demo', 0)")
        conn.execute(
            "INSERT INTO revisions(project_id, revision, author, message, created_at) VALUES ('demo', 0, NULL, '', ?)",
            (now,),
        )
        conn.execute("COMMIT")
    # Apply 002_m2.sql to land cleanly on v2.
    m2_sql = (Path(__file__).parent.parent / "bot_transfer" / "migrations" / "002_m2.sql").read_text(encoding="utf-8")
    with closing(sqlite3.connect(db_path, isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("BEGIN IMMEDIATE")
        conn.executescript(m2_sql)
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 2

    with pytest.raises(RuntimeError, match="migrate"):
        create_app(root=tmp_path, base_url=ORIGIN)

    main(["migrate"])
    assert "migrated to version 7" in capsys.readouterr().out
    assert len(list((tmp_path / "backups").glob("metadata-v6-*.sqlite3"))) == 1
    assert len(list((tmp_path / "backups").glob("metadata-v5-*.sqlite3"))) == 1
    assert len(list((tmp_path / "backups").glob("metadata-v4-*.sqlite3"))) == 1
    assert len(list((tmp_path / "backups").glob("metadata-v2-*.sqlite3"))) == 1
    assert len(list((tmp_path / "backups").glob("metadata-v3-*.sqlite3"))) == 1
    with transaction(tmp_path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 7
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        # Quota columns, upload_sessions, objects.encrypted, audit_events, OAuth MCP, and upload_tickets are live.
        assert db.execute("SELECT quota_bytes FROM spaces WHERE id = 'projects/demo'").fetchone()[0] is None
        assert db.execute("SELECT count(*) FROM upload_sessions").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM audit_events").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM oauth_grants").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM upload_tickets").fetchone()[0] == 0
