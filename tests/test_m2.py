"""M2 collaboration tests: spaces, scoped/expiring grants, merge, trash, rollback, and GC."""

import json
from hashlib import sha256
from time import time

import pytest
from fastapi.testclient import TestClient

from bot_transfer.app import create_app
from bot_transfer.cli import main
from bot_transfer.db import transaction
from bot_transfer.storage import object_path

ORIGIN = "https://files.example.com"


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))

    def cli(*args, error=False):
        if error:
            with pytest.raises(SystemExit) as exc:
                main(list(args))
            assert exc.value.code == 2
        else:
            main(list(args))
        captured = capsys.readouterr()
        return captured.out.strip()

    cli("project-add", "alpha")
    keys = {}
    for name in ("gpt", "claude", "claw"):
        keys[name] = {"Authorization": "Bearer " + cli("client-add", name)}
    cli("grant", "gpt", "alpha", "write")
    cli("grant", "claude", "alpha", "write")
    cli("grant", "claw", "alpha", "write")

    app = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app, base_url=ORIGIN) as client:
        yield tmp_path, cli, client, keys


def _commit(client, headers, *, base, rid, changes, space=None, project=None, msg="m2"):
    body = {
        "base_revision": base,
        "request_id": rid,
        "message": msg,
        "changes": changes,
    }
    if space is not None:
        body["space"] = space
    if project is not None:
        body["project"] = project
    return client.post("/api/commit", headers=headers, json=body)


def test_shared_and_private_spaces(env):
    _, cli, client, keys = env
    gpt, claude = keys["gpt"], keys["claude"]

    # Private space is auto-initialized and readable/writable only by owner by default.
    idx_gpt = client.get("/index.json", headers=gpt).json()
    assert {s["id"] for s in idx_gpt["spaces"]} == {"projects/alpha", "private/gpt"}
    assert client.get("/private/gpt/index.json", headers=gpt).status_code == 200
    assert client.get("/private/gpt/index.json", headers=claude).status_code == 404
    assert client.get("/shared/index.json", headers=gpt).status_code == 404

    # Write into private/gpt using canonical space field.
    res = _commit(
        client,
        gpt,
        space="private/gpt",
        base=0,
        rid="priv-1",
        changes=[{"action": "write", "path": "drafts/note.txt", "content": "secret draft"}],
    )
    assert res.status_code == 200
    assert res.json()["space"] == "private/gpt" and res.json()["project"] is None
    manifest = client.get("/private/gpt/index.json", headers=gpt).json()
    assert manifest["files"][0]["path"] == "drafts/note.txt"
    assert (
        client.get(manifest["files"][0]["url"], headers=gpt).content == b"secret draft"
    )
    assert client.get(manifest["files"][0]["url"], headers=claude).status_code == 404

    # Grant shared space to gpt (write) and claude (read).
    cli("grant", "gpt", "shared", "write")
    cli("grant", "claude", "shared", "read")
    up = client.post(
        "/api/upload",
        headers=gpt,
        data={"space": "shared"},
        files={"file": ("s.bin", b"shared-bytes")},
    )
    assert up.status_code == 200
    res = _commit(
        client,
        gpt,
        space="shared",
        base=0,
        rid="sh-1",
        changes=[
            {"action": "write", "path": "drop/s.bin", "upload_id": up.json()["upload_id"]}
        ],
    )
    assert res.status_code == 200
    shared_manifest = client.get("/shared/index.json", headers=claude).json()
    assert (
        client.get(shared_manifest["files"][0]["url"], headers=claude).content
        == b"shared-bytes"
    )
    # Claude is read-only on shared.
    assert (
        _commit(
            client,
            claude,
            space="shared",
            base=1,
            rid="sh-2",
            changes=[{"action": "write", "path": "drop/c.txt", "content": "no"}],
        ).status_code
        == 403
    )

    # Specifying both or neither of project/space is rejected with 422.
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            space="projects/alpha",
            base=0,
            rid="both",
            changes=[{"action": "write", "path": "a.txt", "content": "x"}],
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/upload",
            headers=gpt,
            data={"project": "alpha", "space": "projects/alpha"},
            files={"file": ("x", b"x")},
        ).status_code
        == 422
    )


def test_directory_and_temporary_grants(env):
    root, cli, client, keys = env
    gpt, claw = keys["gpt"], keys["claw"]

    # Populate two directories in alpha.
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=0,
            rid="seed",
            changes=[
                {"action": "write", "path": "src/app.py", "content": "print(1)"},
                {"action": "write", "path": "reports/r1.txt", "content": "ok"},
                {"action": "mkdir", "path": "reports/empty"},
                {"action": "mkdir", "path": "src/hidden"},
            ],
        ).status_code
        == 200
    )

    # Replace claw's whole-project grant with directory-scoped write on reports/ only.
    cli("revoke", "claw", "alpha")
    cli("grant", "claw", "alpha", "write", "--prefix", "reports/")

    # Manifest only reveals reports/* files and dirs; src/* is completely hidden.
    manifest = client.get("/projects/alpha/index.json", headers=claw).json()
    assert [f["path"] for f in manifest["files"]] == ["reports/r1.txt"]
    assert manifest["directories"] == ["reports/empty"]
    # Direct download and ticket on unauthorized path return 404 (no existence leak).
    assert (
        client.get("/projects/alpha/revisions/1/files/src/app.py", headers=claw).status_code
        == 404
    )
    assert (
        client.post(
            "/api/ticket",
            headers=claw,
            json={"project": "alpha", "revision": 1, "path": "src/app.py"},
        ).status_code
        == 404
    )

    # Claw can write inside reports/, cannot write to src/, cannot move out of reports/.
    assert (
        _commit(
            client,
            claw,
            project="alpha",
            base=1,
            rid="w-ok",
            changes=[{"action": "write", "path": "reports/r2.txt", "content": "pass"}],
        ).status_code
        == 200
    )
    assert (
        _commit(
            client,
            claw,
            project="alpha",
            base=2,
            rid="w-deny",
            changes=[{"action": "write", "path": "src/evil.py", "content": "nope"}],
        ).status_code
        == 403
    )
    assert (
        _commit(
            client,
            claw,
            project="alpha",
            base=2,
            rid="move-out",
            changes=[{"action": "move", "from_path": "reports/r2.txt", "path": "src/r2.txt"}],
        ).status_code
        == 403
    )

    # Temporary grant expiry invalidates both direct API access and previously issued tickets.
    cli("grant", "claw", "alpha", "write", "--prefix", "reports/", "--ttl", "60")
    grant_listing = cli("grant-list", "claw")
    assert "projects/alpha reports/ write" in grant_listing and "active" in grant_listing

    ticket_url = client.post(
        "/api/ticket",
        headers=claw,
        json={"project": "alpha", "revision": 2, "path": "reports/r2.txt"},
    ).json()["url"]
    assert client.get(ticket_url).content == b"pass"

    # Simulate grant expiration in SQLite.
    with transaction(root, write=True) as db:
        db.execute(
            "UPDATE grants SET expires_at = ? WHERE client_id = 'claw' AND space_id = 'projects/alpha'",
            (int(time()) - 10,),
        )
    assert client.get("/projects/alpha/index.json", headers=claw).status_code == 404
    assert client.get(ticket_url).status_code == 404

    # Re-granting over an expired grant must NOT revive tickets from the expired session.
    cli("grant", "claw", "alpha", "read", "--prefix", "reports/", "--ttl", "300")
    assert client.get("/projects/alpha/index.json", headers=claw).status_code == 200
    assert client.get(ticket_url).status_code == 404


def test_mkdir_move_delete_and_auto_merge(env):
    _, _, client, keys = env
    gpt, claude, claw = keys["gpt"], keys["claude"], keys["claw"]

    # r1: seed files and empty dir
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=0,
            rid="seed",
            changes=[
                {"action": "write", "path": "a.txt", "content": "A"},
                {"action": "write", "path": "b.txt", "content": "B"},
                {"action": "write", "path": "dir/x.txt", "content": "X"},
                {"action": "mkdir", "path": "dir/sub"},
                {"action": "mkdir", "path": "empty"},
            ],
        ).status_code
        == 200
    )

    # Concurrent edits from base=1 on DIFFERENT files both succeed (auto-merge!).
    r2 = _commit(
        client,
        gpt,
        project="alpha",
        base=1,
        rid="c1",
        changes=[{"action": "write", "path": "a.txt", "content": "A2"}],
    )
    assert r2.status_code == 200 and r2.json()["revision"] == 2 and not r2.json()["merged"]

    r3 = _commit(
        client,
        claude,
        project="alpha",
        base=1,
        rid="c2",
        changes=[{"action": "write", "path": "b.txt", "content": "B2"}],
    )
    assert r3.status_code == 200 and r3.json()["revision"] == 3 and r3.json()["merged"]

    # Both edits are preserved in r3!
    m3 = client.get("/projects/alpha/index.json", headers=claw).json()
    files3 = {f["path"]: client.get(f["url"], headers=claw).text for f in m3["files"]}
    assert files3["a.txt"] == "A2" and files3["b.txt"] == "B2"

    # Concurrent edit from base=1 on SAME file (a.txt) conflicts -> 409!
    assert (
        _commit(
            client,
            claw,
            project="alpha",
            base=1,
            rid="c3-conflict",
            changes=[{"action": "write", "path": "a.txt", "content": "A-claw"}],
        ).status_code
        == 409
    )

    # Concurrent file-vs-dir collision (writing file "newdir" while r4 wrote "newdir/file.txt") -> 409!
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=3,
            rid="c4",
            changes=[{"action": "write", "path": "newdir/file.txt", "content": "hi"}],
        ).status_code
        == 200
    )
    assert (
        _commit(
            client,
            claude,
            project="alpha",
            base=3,
            rid="c5-block",
            changes=[{"action": "write", "path": "newdir", "content": "blocker"}],
        ).status_code
        == 409
    )

    # Directory move + concurrent independent file write auto-merge!
    r5 = _commit(
        client,
        gpt,
        project="alpha",
        base=4,
        rid="c5-move-dir",
        changes=[{"action": "move", "from_path": "dir", "path": "moved_dir"}],
    )
    assert r5.status_code == 200 and r5.json()["revision"] == 5

    # Concurrent edit to moved source file "dir/x.txt" from base=4 conflicts -> 409!
    assert (
        _commit(
            client,
            claude,
            project="alpha",
            base=4,
            rid="c6-move-conflict",
            changes=[{"action": "write", "path": "dir/x.txt", "content": "X2"}],
        ).status_code
        == 409
    )

    # Concurrent delete of empty dir & independent file write from base=4 auto-merges -> r6!
    r6 = _commit(
        client,
        claw,
        project="alpha",
        base=4,
        rid="c6-del-empty",
        changes=[
            {"action": "delete", "path": "empty"},
            {"action": "write", "path": "c.txt", "content": "C"},
        ],
    )
    assert r6.status_code == 200 and r6.json()["revision"] == 6 and r6.json()["merged"]

    m6 = client.get("/projects/alpha/index.json", headers=gpt).json()
    paths6 = {f["path"] for f in m6["files"]}
    assert "moved_dir/x.txt" in paths6 and "dir/x.txt" not in paths6 and "c.txt" in paths6
    assert "moved_dir/sub" in m6["directories"] and "empty" not in m6["directories"]

    # Deleting non-empty dir returns 409.
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=6,
            rid="del-nonempty",
            changes=[{"action": "delete", "path": "moved_dir"}],
        ).status_code
        == 409
    )


def test_trash_restore_history_and_rollback(env):
    _, cli, client, keys = env
    gpt, claude = keys["gpt"], keys["claude"]

    # r1: create two files
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=0,
            rid="r1",
            changes=[
                {"action": "write", "path": "secret/doc.txt", "content": "v1-secret"},
                {"action": "write", "path": "public/readme.txt", "content": "hello"},
            ],
        ).status_code
        == 200
    )

    # r2: soft-delete both files
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=1,
            rid="r2",
            changes=[
                {"action": "delete", "path": "secret/doc.txt"},
                {"action": "delete", "path": "public/readme.txt"},
            ],
        ).status_code
        == 200
    )

    # Restrict claude to public/ only: claude cannot see or restore secret/doc.txt!
    cli("revoke", "claude", "alpha")
    cli("grant", "claude", "alpha", "write", "--prefix", "public/")

    trash_gpt = client.get("/projects/alpha/trash.json", headers=gpt).json()["items"]
    trash_claude = client.get("/projects/alpha/trash.json", headers=claude).json()["items"]
    assert len(trash_gpt) == 2
    assert [i["path"] for i in trash_claude] == ["public/readme.txt"]

    secret_item = next(i for i in trash_gpt if i["path"] == "secret/doc.txt")
    public_item = next(i for i in trash_gpt if i["path"] == "public/readme.txt")

    # Claude trying to steal secret item by restoring into public/ must fail with 404.
    assert (
        client.post(
            "/api/trash/restore",
            headers=claude,
            json={
                "project": "alpha",
                "trash_id": secret_item["id"],
                "request_id": "steal",
                "target_path": "public/stolen.txt",
            },
        ).status_code
        == 404
    )

    # Claude restores public/readme.txt -> r3 (idempotent on retry).
    restore_req = {
        "project": "alpha",
        "trash_id": public_item["id"],
        "request_id": "restore-pub",
    }
    r3 = client.post("/api/trash/restore", headers=claude, json=restore_req)
    assert r3.status_code == 200 and r3.json()["revision"] == 3
    assert client.post("/api/trash/restore", headers=claude, json=restore_req).json() == r3.json()

    # r4: gpt overwrites public/readme.txt
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=3,
            rid="r4",
            changes=[{"action": "write", "path": "public/readme.txt", "content": "v4"}],
        ).status_code
        == 200
    )

    # Admin CLI rollback to r1 creates NEW revision r5 without losing r1..r4!
    out = cli("rollback", "alpha", "1", "--message", "restore baseline")
    assert out == "projects/alpha r5"

    m5 = client.get("/projects/alpha/index.json", headers=gpt).json()
    assert m5["revision"] == 5 and m5["author"] is None and m5["message"] == "restore baseline"
    files5 = {f["path"]: client.get(f["url"], headers=gpt).text for f in m5["files"]}
    assert files5 == {"secret/doc.txt": "v1-secret", "public/readme.txt": "hello"}

    # Full history r5..r0 is intact, including r4!
    hist = client.get("/projects/alpha/history.json", headers=gpt).json()
    assert hist["head"] == 5
    assert [r["revision"] for r in hist["revisions"]] == [5, 4, 3, 2, 1, 0]
    m4 = client.get("/projects/alpha/revisions/4/index.json", headers=gpt).json()
    assert client.get(m4["files"][0]["url"], headers=gpt).text == "v4"


def test_retention_pinning_and_safe_gc(env):
    root, cli, client, keys = env
    gpt = keys["gpt"]

    # Create 24 revisions (r1..r24):
    # - r1 has a unique file "old_pinned.txt" -> we will PIN r1
    # - r2 deletes "old_pinned.txt" (putting it in trash) and writes "prunable.txt"
    # - r3 deletes "prunable.txt" (trash item we will let expire) and writes "trash_protected.txt"
    # - r4 deletes "trash_protected.txt" (trash item kept unexpired!)
    # - r5..r24 write "latest.txt" with distinct content so r0..r4 fall outside the latest-20 window!
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=0,
            rid="r1",
            changes=[{"action": "write", "path": "old_pinned.txt", "content": "keep-pinned"}],
        ).status_code
        == 200
    )
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=1,
            rid="r2",
            changes=[
                {"action": "delete", "path": "old_pinned.txt"},
                {"action": "write", "path": "prunable.txt", "content": "will-be-gced"},
            ],
        ).status_code
        == 200
    )
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=2,
            rid="r3",
            changes=[
                {"action": "delete", "path": "prunable.txt"},
                {"action": "write", "path": "trash_protected.txt", "content": "saved-by-trash"},
            ],
        ).status_code
        == 200
    )
    assert (
        _commit(
            client,
            gpt,
            project="alpha",
            base=3,
            rid="r4",
            changes=[{"action": "delete", "path": "trash_protected.txt"}],
        ).status_code
        == 200
    )
    for rev in range(5, 25):
        assert (
            _commit(
                client,
                gpt,
                project="alpha",
                base=rev - 1,
                rid=f"r{rev}",
                changes=[{"action": "write", "path": "latest.txt", "content": f"v{rev}"}],
            ).status_code
            == 200
        )

    # Pin r1 for long-term retention.
    cli("revision-pin", "alpha", "1")

    # Stage an active upload referencing a unique object so GC must NOT delete it.
    upload_bytes = b"active-upload-object"
    up_sha = sha256(upload_bytes).hexdigest()
    assert (
        client.post(
            "/api/upload",
            headers=gpt,
            data={"project": "alpha"},
            files={"file": ("u.bin", upload_bytes)},
        ).status_code
        == 200
    )

    pinned_sha = sha256(b"keep-pinned").hexdigest()
    prunable_sha = sha256(b"will-be-gced").hexdigest()
    trash_protected_sha = sha256(b"saved-by-trash").hexdigest()

    now = int(time())
    old_ts = now - 40 * 86400  # 40 days ago (outside 30-day retention)

    with transaction(root, write=True) as db:
        # Age all revisions, objects, and prunable trash item; keep trash_protected unexpired!
        db.execute("UPDATE revisions SET created_at = ?", (old_ts,))
        db.execute("UPDATE objects SET created_at = ?", (old_ts,))
        db.execute(
            "UPDATE trash SET expires_at = ? WHERE path != 'trash_protected.txt'",
            (now - 10,),
        )
        db.execute(
            "UPDATE trash SET expires_at = ? WHERE path = 'trash_protected.txt'",
            (now + 10000,),
        )

    stats = json.loads(cli("gc", "--now", str(now), "--grace", "0"))
    # M5 ordinary GC may no longer evict committed data solely because of age.
    assert stats["pruned_revisions"] == 0
    assert stats["deleted_objects"] == 0
    hist = client.get("/projects/alpha/history.json", headers=gpt).json()
    revs = [r["revision"] for r in hist["revisions"]]
    assert 1 in revs and 5 in revs and 24 in revs
    assert set(revs) == set(range(25))

    # Verify disk object preservation vs deletion:
    assert object_path(root, pinned_sha).exists()
    assert object_path(root, up_sha).exists()
    assert object_path(root, trash_protected_sha).exists()
    assert object_path(root, prunable_sha).exists()

    # Restoring a live trash entry still works after metadata GC.
    trash_items = client.get("/projects/alpha/trash.json", headers=gpt).json()["items"]
    assert [i["path"] for i in trash_items] == ["trash_protected.txt"]
    restored = client.post(
        "/api/trash/restore",
        headers=gpt,
        json={
            "project": "alpha",
            "trash_id": trash_items[0]["id"],
            "request_id": "restore-after-gc",
        },
    )
    assert restored.status_code == 200 and restored.json()["revision"] == 25
    m25 = client.get("/projects/alpha/index.json", headers=gpt).json()
    f_map = {f["path"]: f["url"] for f in m25["files"]}
    assert client.get(f_map["trash_protected.txt"], headers=gpt).text == "saved-by-trash"

    # Database integrity & FK checks are clean.
    with transaction(root) as db:
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
