"""M5 tests only use disposable SQLite databases and local, synthetic payloads."""

import io
import json
from hashlib import sha256
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from bot_transfer import commits, quotas
from bot_transfer.app import create_app
from bot_transfer.archive_worker import sync_once
from bot_transfer.cli import main
from bot_transfer.crypto import (
    MAGIC,
    generate_master_key,
    key_fingerprint,
    parse_master_key,
)
from bot_transfer.db import transaction
from bot_transfer.pressure import content_lock, sweep
from bot_transfer.storage import object_path, part_path


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    for name in (
        "MASTER_KEY",
        "MASTER_KEY_FILE",
        "MASTER_KEY_FINGERPRINT",
        "REQUIRE_ENCRYPTION",
        "ARCHIVE_TOKEN_FILE",
        "ARCHIVE_ENABLED",
        "BACKUP_KEY",
        "BACKUP_KEY_FILE",
    ):
        monkeypatch.delenv("BOT_TRANSFER_" + name, raising=False)
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))

    def cli(*args):
        main(list(args))
        return capsys.readouterr().out.strip()

    cli("project-add", "demo")
    key = cli("client-add", "writer")
    cli("grant", "writer", "demo", "write")
    with TestClient(
        create_app(tmp_path), headers={"Authorization": "Bearer " + key}
    ) as client:
        yield client, cli


def commit(client, *changes, base=0):
    return client.post(
        "/api/commit",
        json={
            "project": "demo",
            "base_revision": base,
            "request_id": f"c{base}",
            "message": "test",
            "changes": list(changes),
        },
    )


def start(client, data, digest=None):
    return client.post(
        "/api/uploads/init",
        json={
            "project": "demo",
            "total_size": len(data),
            "sha256": digest or sha256(data).hexdigest(),
            "chunk_size": 4096,
        },
    )


def write(path, text):
    return {"action": "write", "path": path, "content": text}


def strict(monkeypatch):
    key = generate_master_key()
    monkeypatch.setenv("BOT_TRANSFER_REQUIRE_ENCRYPTION", "1")
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY", key)
    monkeypatch.setenv(
        "BOT_TRANSFER_MASTER_KEY_FINGERPRINT", key_fingerprint(parse_master_key(key))
    )


def test_strict_key_and_backup(env, tmp_path, monkeypatch):
    client, cli = env
    monkeypatch.setenv("BOT_TRANSFER_REQUIRE_ENCRYPTION", "1")
    with pytest.raises(RuntimeError, match="requires"):
        create_app(tmp_path)
    strict(monkeypatch)
    create_app(tmp_path)
    destination = str(tmp_path / "backup.enc")
    with pytest.raises(SystemExit):
        cli("backup", destination)
    with pytest.raises(SystemExit):
        cli("backup", destination, "--encrypt")
    monkeypatch.setenv("BOT_TRANSFER_BACKUP_KEY", generate_master_key())
    assert json.loads(cli("backup", destination, "--encrypt"))["archive_encrypted"]
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY", generate_master_key())
    with pytest.raises(RuntimeError, match="mismatch"):
        create_app(tmp_path)
    with pytest.raises(RuntimeError, match="mismatch"):
        commit(client, write("x", "secret"))
    assert not list((tmp_path / "objects").rglob("pending-*"))


def test_encrypted_parts_quota_and_assembly(env, tmp_path, monkeypatch):
    client, cli = env
    strict(monkeypatch)
    data = b"secret marker" * 10500
    cli("quota-set", "demo", str(len(data)))
    sid = start(client, data).json()["session_id"]
    url = "/api/uploads/" + sid
    for i in range(0, len(data), 4096):
        n = i // 4096 + 1
        assert (
            client.post(f"{url}/parts/{n}", content=data[i : i + 4096]).status_code
            == 200
        )
        disk = part_path(tmp_path, sid, n).read_bytes()
        assert disk.startswith(MAGIC) and b"secret marker" not in disk
    done = client.post(url + "/complete")
    assert done.status_code == 200
    obj = object_path(tmp_path, sha256(data).hexdigest())
    assert obj.read_bytes().startswith(MAGIC)
    action = {"action": "write", "path": "a", "upload_id": done.json()["upload_id"]}
    assert commit(client, action, write("b", "extra")).status_code == 507
    assert commit(client, action).status_code == 200
    assert client.get(url).status_code == 404
    usage = client.get("/projects/demo/usage.json").json()
    assert usage["staged_bytes"] == 0 and usage["unique_bytes"] == len(data)
    assert client.get("/projects/demo/revisions/1/files/a").content == data
    assert json.loads(cli("storage-check"))["reserved_bytes"] == 0


def test_quota_rollback_and_inventory(env, tmp_path, monkeypatch):
    client, cli = env
    cli("client-quota-set", "writer", "4")
    assert commit(client, write("x", "a")).status_code == 200
    res = client.post(
        "/api/upload", data={"project": "demo"}, files={"file": ("a", b"abcd")}
    )
    assert res.status_code == 507
    assert not object_path(tmp_path, sha256(b"abcd").hexdigest()).exists()

    def fail(*args, **kwargs):
        raise OSError("forced registration failure")

    monkeypatch.setattr(commits, "register", fail)
    with pytest.raises(OSError, match="forced registration"):
        commit(client, write("y", "bb"), base=1)
    assert not object_path(tmp_path, sha256(b"bb").hexdigest()).exists()
    assert client.get("/projects/demo/revisions/1/files/x").content == b"a"
    report = json.loads(cli("storage-check"))
    assert not report["unregistered_objects"] and not report["missing_objects"]
    assert not report["temporary_files"]


def test_watermarks_and_limits(env, monkeypatch):
    client, cli = env
    monkeypatch.setenv("BOT_TRANSFER_MAX_FILES", "1")
    assert commit(client, write("x", "a"), write("y", "b")).status_code == 507
    assert commit(client, write("x", "a")).status_code == 200
    for _ in range(3):
        assert start(client, b"x").status_code == 200
    res = start(client, b"x")
    assert res.status_code == 429 and res.headers["Retry-After"]
    cli("client-disable", "writer")
    assert json.loads(cli("storage-check"))["reserved_bytes"] == 0
    cli("client-enable", "writer")
    disk = SimpleNamespace(total=100 * 1024**3, free=15 * 1024**3)
    monkeypatch.setattr(quotas.shutil, "disk_usage", lambda _: disk)
    assert start(client, b"x").status_code == 507
    assert commit(client, write("x", "b"), base=1).status_code == 507
    assert client.get("/projects/demo/revisions/1/files/x").content == b"a"
    assert json.loads(cli("storage-check"))["level"] == "stop"


def test_enrollment_protects_old_revisions_even_if_suspended(env, tmp_path):
    client, cli = env
    cli("archive-enable", "demo")
    for base in range(21):
        assert commit(client, write("x", str(base)), base=base).status_code == 200
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE revisions SET created_at=1")
    cli("archive-suspend", "demo")
    assert json.loads(cli("gc"))["pruned_revisions"] == 0
    assert client.get("/projects/demo/revisions/1/files/x").content == b"0"


class LocalArchive:
    def __init__(self, client, token):
        self.client = client
        self.headers = {"Authorization": "Bearer " + token}
        self.offsets = []

    def request(self, endpoint, *, params=None, body=None, offset=0):
        headers = {**self.headers, "Content-Type": "application/json"}
        if endpoint == "object":
            self.offsets.append(offset)
        if offset:
            headers["Range"] = f"bytes={offset}-"
        response = self.client.request(
            "POST" if body else "GET",
            "/api/archive/" + endpoint,
            headers=headers,
            params=params,
            content=body,
        )
        stream = io.BytesIO(response.content)
        stream.status = response.status_code
        stream.headers = response.headers
        return stream


def test_archive_no_deletion_resume_and_isolation(env, tmp_path, monkeypatch):
    client, cli = env
    strict(monkeypatch)
    assert client.get("/api/archive/pending").status_code == 404
    token = cli("keygen-archive")
    token_path = tmp_path / "worker.key"
    token_path.write_text(token)
    monkeypatch.setenv("BOT_TRANSFER_ARCHIVE_TOKEN_FILE", str(token_path))
    remote = LocalArchive(client, token)
    assert remote.request("pending").status == 404
    monkeypatch.setenv("BOT_TRANSFER_ARCHIVE_ENABLED", "1")
    assert client.get("/api/archive/pending").status_code == 401
    assert client.post("/api/archive/confirm", json={}).status_code == 401
    assert client.get("/index.json", headers=remote.headers).status_code == 401
    assert (
        client.post("/api/commit", headers=remote.headers, json={}).status_code == 401
    )
    data = "中文 test" * 500
    digest = sha256(data.encode()).hexdigest()
    assert commit(client, write("file.txt", data)).status_code == 200
    assert commit(client, write("f2.txt", data), base=1).status_code == 200
    assert json.load(remote.request("pending")) == []
    cli("archive-enable", "demo")
    assert [r["revision"] for r in json.load(remote.request("pending"))] == [0, 1, 2]
    query = {"space": "projects/demo", "revision": 1}
    assert (
        remote.request(
            "object", params={**query, "space": "shared", "sha256": digest}
        ).status
        == 404
    )
    bad = {**query, "manifest_sha256": "0" * 64}
    assert remote.offsets == [0]  # the denied cross-space request
    remote.offsets.clear()
    assert remote.request("confirm", body=json.dumps(bad).encode()).status == 409
    mount = tmp_path / "fake_mount"
    mount.mkdir()
    (mount / ".bot-transfer-volume").write_text("test")
    with pytest.raises(RuntimeError, match="mounted"):
        sync_once(remote, mount, "test")
    with pytest.raises(RuntimeError, match="mounted"):
        sync_once(remote, mount, "wrong")
    folder = mount / "BotTransfer" / "objects" / digest[:2]
    folder.mkdir(parents=True)
    part = folder / (digest + ".part")
    part.write_bytes(b"x" * len(data.encode()))
    with pytest.raises(ValueError, match="digest"):
        sync_once(remote, mount, "test", local=True)
    assert [r["revision"] for r in json.load(remote.request("pending"))] == [1, 2]
    part.write_bytes(data.encode()[:17])
    assert sync_once(remote, mount, "test", local=True) == 2
    assert remote.offsets == [17]
    assert (folder / digest).read_bytes() == data.encode()
    assert sync_once(remote, mount, "test", local=True) == 0
    assert (
        len(
            list(
                (mount / "BotTransfer" / "projects" / "demo" / "revisions").glob(
                    "*.json"
                )
            )
        )
        == 3
    )
    snapshot = json.load(remote.request("manifest", params=query))
    ack = json.dumps({**query, "manifest_sha256": snapshot["manifest_sha256"]}).encode()
    assert remote.request("confirm", body=ack).status == 200
    with transaction(tmp_path) as db:
        assert db.execute("SELECT count(*) FROM archive_receipts").fetchone()[0] == 3
        assert (
            db.execute(
                "SELECT count(*) FROM audit_events WHERE action='archive.confirm'"
            ).fetchone()[0]
            == 3
        )
    assert object_path(tmp_path, digest).exists()
    cli("archive-suspend", "demo")
    assert remote.request("manifest", params=query).status == 404
    assert remote.request("confirm", body=ack).status == 404


def test_pressure_only_oldest_first_with_no_receipt(env, tmp_path, monkeypatch):
    client, cli = env
    from time import time

    now = int(time())
    monkeypatch.setattr("bot_transfer.pressure.time", SimpleNamespace(time=lambda: now))
    monkeypatch.setenv("BOT_TRANSFER_MIN_FREE_BYTES", "1")
    disk = SimpleNamespace(total=1000, free=500)
    monkeypatch.setattr(quotas.shutil, "disk_usage", lambda _: disk)
    # Model a small volume only after the normal uploads are complete.
    disk.total = 10**9
    disk.free = 5 * 10**8
    values = ["a" * 51, "b" * 70, "c" * 80]
    digests = [sha256(v.encode()).hexdigest() for v in values]
    for i, value in enumerate(values):
        assert commit(client, write(f"{i}.txt", value), base=i).status_code == 200
    ticket = client.post(
        "/api/ticket", json={"project": "demo", "revision": 3, "path": "0.txt"}
    ).json()
    with transaction(tmp_path, write=True) as db:
        for digest, age in zip(digests, [90000, 86400, 86399], strict=True):
            db.execute(
                "UPDATE objects SET published_at=? WHERE sha256=?", (now - age, digest)
            )
    assert not sweep(tmp_path, apply=True)["items"]  # no pressure
    disk.total, disk.free = 1000, 200
    preview = json.loads(cli("storage-pressure"))
    assert preview["without_receipt"] == 1
    assert [r["sha256"] for r in preview["items"]] == digests[:1]
    assert object_path(tmp_path, digests[0]).exists()
    with content_lock(tmp_path), pytest.raises(RuntimeError, match="in progress"):
        sweep(tmp_path, apply=True)
    assert json.loads(cli("storage-pressure", "--apply"))["deleted_objects"] == 1
    disk.free = 250
    assert not sweep(tmp_path, apply=True)["items"]
    assert not object_path(tmp_path, digests[0]).exists()
    assert object_path(tmp_path, digests[1]).exists()
    assert client.get(ticket["url"]).status_code == 404
    assert client.get("/projects/demo/revisions/3/files/0.txt").status_code == 410
    assert client.get("/projects/demo/revisions/3/archive.zip").status_code == 410
    assert client.get("/projects/demo/revisions/3/bundle.txt").status_code == 410
    assert (
        client.get("/projects/demo/index.json").json()["files"][0]["available"] is False
    )
    assert client.get("/projects/demo/usage.json").json()["unique_bytes"] == 150
    assert not json.loads(cli("storage-check"))["missing_objects"]
    disk.free = 100
    assert [r["sha256"] for r in sweep(tmp_path)["items"]] == [digests[1]]
    assert object_path(tmp_path, digests[2]).exists()
    disk.total, disk.free = 10**9, 5 * 10**8
    assert commit(client, write("0.txt", values[0]), base=3).status_code == 200
    assert client.get("/projects/demo/revisions/4/files/0.txt").text == values[0]
    assert client.get(ticket["url"]).status_code == 404
    disk.free = 10**8
    assert [r["sha256"] for r in sweep(tmp_path)["items"]] == [digests[1]]


def test_pressure_deduplicated_references_and_pending_upload(
    env, tmp_path, monkeypatch
):
    client, _ = env
    assert (
        commit(client, write("old.txt", "old"), write("shared", "same")).status_code
        == 200
    )
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE objects SET published_at=1")
    assert commit(client, write("copy", "same"), base=1).status_code == 200
    assert (
        client.post(
            "/api/upload", data={"project": "demo"}, files={"file": ("a", b"old")}
        ).status_code
        == 200
    )
    monkeypatch.setattr(
        quotas.shutil, "disk_usage", lambda _: SimpleNamespace(total=10**10, free=10**9)
    )
    assert not sweep(tmp_path)["items"]
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE uploads SET expires_at=1")
    assert [r["sha256"] for r in sweep(tmp_path)["items"]] == [
        sha256(b"old").hexdigest()
    ]


def test_interrupted_eviction_and_watermark_recheck(env, tmp_path, monkeypatch):
    client, cli = env
    assert commit(client, write("a", "first"), write("b", "second")).status_code == 200
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE objects SET published_at=size")
    disk = SimpleNamespace(total=10**10, free=10**9)
    monkeypatch.setattr(quotas.shutil, "disk_usage", lambda _: disk)

    def fail(*args):
        raise OSError("interrupted")

    with monkeypatch.context() as mp:
        mp.setattr("bot_transfer.pressure.delete_object", fail)
        with pytest.raises(OSError, match="interrupted"):
            sweep(tmp_path, apply=True)
    assert json.loads(cli("storage-check"))["interrupted_evictions"] == 1
    disk.free = 5 * 10**9
    assert sweep(tmp_path, apply=True)["deleted_objects"] == 0
    assert client.get("/projects/demo/revisions/1/files/a").text == "first"
    assert json.loads(cli("storage-check"))["interrupted_evictions"] == 0

    disk.free = 10**9
    from bot_transfer.storage import delete_object

    def free_space(root, digest):
        disk.free = 3 * 10**9
        return delete_object(root, digest)

    monkeypatch.setattr("bot_transfer.pressure.delete_object", free_space)
    result = sweep(tmp_path, apply=True)
    assert len(result["items"]) == 2 and result["deleted_objects"] == 1
    assert client.get("/projects/demo/revisions/1/files/b").text == "second"
