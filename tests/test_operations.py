"""M5 operational acceptance using local disposable volumes and the real FastAPI apps."""

import json
import threading
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from bot_transfer import admin_security, maintenance, quotas
from bot_transfer.admin_app import create_admin_app
from bot_transfer.app import create_app
from bot_transfer.cli import main
from bot_transfer.db import transaction
from bot_transfer.guard import Budget

TOKEN = "local-only-admin-credential-for-tests"


@pytest.fixture
def setup(tmp_path, monkeypatch, capsys):
    for field in (
        "MASTER_KEY",
        "MASTER_KEY_FILE",
        "MASTER_KEY_FINGERPRINT",
        "REQUIRE_ENCRYPTION",
        "ARCHIVE_TOKEN_FILE",
        "ARCHIVE_ENABLED",
        "ADMIN_TOKEN",
        "ADMIN_TOKEN_FILE",
        "PRESSURE_HIGH",
        "PRESSURE_LOW",
        "MIN_FREE_BYTES",
        "REQUEST_BURST",
        "REQUEST_RATE",
    ):
        monkeypatch.delenv("BOT_TRANSFER_" + field, raising=False)
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))

    def cli(*args):
        main(list(args))
        return capsys.readouterr().out.strip()

    cli("project-add", "demo")
    a = cli("client-add", "writer")
    b = cli("client-add", "reader")
    cli("grant", "writer", "demo", "write")
    cli("grant", "reader", "demo", "read", "--prefix", "public/")
    with TestClient(create_app(tmp_path)) as client:
        client.headers.update({"Authorization": "Bearer " + a})
        assert (
            client.post(
                "/api/commit",
                json={
                    "project": "demo",
                    "base_revision": 0,
                    "request_id": "one",
                    "message": "confidential note",
                    "changes": [
                        {"action": "write", "path": "private/a", "content": "private"},
                        {
                            "action": "write",
                            "path": "public/demo",
                            "content": "read me",
                        },
                    ],
                },
            ).status_code
            == 200
        )
        yield client, cli, {"Authorization": "Bearer " + b}


def login(client, token=TOKEN):
    res = client.post(
        "/admin/api/session", headers={"Authorization": "Bearer " + token}
    )
    assert res.status_code == 200
    return {"Authorization": "Bearer " + res.json()["session"]}


def confirm(client, headers, path):
    result = client.post("/admin/api/confirm", headers=headers, params={"path": path})
    return {**headers, "X-Admin-Confirm": result.json()["confirmation"]}


def test_admin_session_rotation_expiry_and_replay(setup, tmp_path, monkeypatch):
    keyfile = tmp_path / "admin.key"
    keyfile.write_text(TOKEN)
    monkeypatch.setenv("BOT_TRANSFER_ADMIN_TOKEN_FILE", str(keyfile))
    clock = SimpleNamespace(monotonic=lambda: 1000)
    monkeypatch.setattr(admin_security, "time", clock)
    with TestClient(create_admin_app(tmp_path)) as a:
        url = "/admin/api/storage"
        assert (
            a.get(url, headers={"Authorization": "Bearer " + TOKEN}).status_code == 401
        )
        h = login(a)
        assert a.get(url, headers=h).status_code == 200
        p = {"mode": "preview", "minutes": 5}
        assert a.post(url + "/policy", headers=h, json=p).status_code == 403
        action = confirm(a, h, "/storage/policy")
        assert a.post(url + "/policy", headers=action, json=p).status_code == 200
        assert a.post(url + "/policy", headers=action, json=p).status_code == 403
        assert (
            a.post(url + "/policy", headers=confirm(a, h, "/gc"), json=p).status_code
            == 403
        )
        assert (
            a.post(
                url + "/policy",
                headers=confirm(a, h, "/storage/policy"),
                json={"low": 80, "high": 70},
            ).status_code
            == 422
        )
        clock.monotonic = lambda: 1900
        assert a.get(url, headers=h).status_code == 401
        h = login(a)
        keyfile.write_text(TOKEN + "-rotated")
        assert a.get(url, headers=h).status_code == 401
        h = login(a, TOKEN + "-rotated")
        assert a.post("/admin/api/logout", headers=h).status_code == 200
        assert a.get(url, headers=h).status_code == 401


def test_api_lifespan_runs_and_stops_scheduler(tmp_path, monkeypatch):
    completed = threading.Event()
    threads = []
    check = maintenance.check

    def observe(root):
        threads.append(threading.current_thread())
        report = check(root)
        if report and report["mode"] == "preview":
            completed.set()

    monkeypatch.setattr(maintenance, "POLL_SECONDS", 0.05)
    monkeypatch.setattr(maintenance, "check", observe)
    with TestClient(create_app(tmp_path)):
        assert completed.wait(5)
        assert maintenance.status(tmp_path)["scheduled"]["deleted_objects"] == 0
    assert threads and all(not t.is_alive() for t in threads)


def test_scheduler_modes_alerts_retention_and_recovery(setup, tmp_path, monkeypatch):
    client, cli, _ = setup
    cli("archive-enable", "demo")
    with transaction(tmp_path, write=True) as db:
        db.execute(
            "UPDATE objects SET published_at=1 WHERE size=7 AND sha256=(SELECT sha256 FROM entries WHERE path='private/a')"
        )
        db.execute("UPDATE audit_events SET created_at=1")
    disk = SimpleNamespace(total=10**10, free=10**9)
    monkeypatch.setattr(quotas.shutil, "disk_usage", lambda _: disk)
    with TestClient(create_admin_app(tmp_path, TOKEN)) as a:
        h = login(a)
        url = "/admin/api/storage"

        def configure(mode):
            response = a.post(
                url + "/policy",
                headers=confirm(a, h, "/storage/policy"),
                json={"mode": mode},
            )
            assert response.status_code == 200
            with transaction(tmp_path, write=True) as db:
                maintenance.save(db, "due", 0)

        assert maintenance.check(tmp_path)["mode"] == "preview"
        assert maintenance.check(tmp_path) is None
        with transaction(tmp_path) as db:
            assert db.execute(
                "SELECT 1 FROM audit_events WHERE created_at=1"
            ).fetchone()
        live = a.get(url, headers=h).json()
        assert not live["archive"]["enabled"]
        assert {i["code"] for i in live["alerts"]} == {
            "capacity",
            "shortfall",
            "only_copy",
        }
        assert live["plan"]["count"] == 1
        configure("off")
        assert maintenance.check(tmp_path) is None
        configure("apply")
        manual = a.post(url + "/preview", headers=h).json()
        assert manual["last"]["deleted_objects"] == 0
        assert (
            client.get("/projects/demo/revisions/1/files/private/a").status_code == 200
        )
        assert maintenance.check(tmp_path)["deleted_objects"] == 1
        assert (
            client.get("/projects/demo/revisions/1/files/private/a").status_code == 410
        )
        assert (
            client.get("/projects/demo/revisions/1/files/public/demo").status_code
            == 200
        )
        disk.free = 6 * 10**9
        assert not a.post(url + "/preview", headers=h).json()["alerts"]
        with transaction(tmp_path) as db:
            assert not db.execute(
                "SELECT 1 FROM audit_events WHERE created_at=1"
            ).fetchone()
            assert (
                db.execute(
                    "SELECT count(*) FROM audit_events WHERE action='alert.capacity'"
                ).fetchone()[0]
                == 1
            )
            assert (
                db.execute(
                    "SELECT count(*) FROM audit_events WHERE action='alert.resolved'"
                ).fetchone()[0]
                >= 1
            )


def test_permissions_and_actor_audit(setup, tmp_path):
    client, _, h = setup
    public = client.get("/projects/demo/index.json", headers=h).json()
    assert public["message"] == "" and not public["author"] and not public["created_at"]
    assert [r["path"] for r in public["files"]] == ["public/demo"]
    for path in ("usage.json", "history.json"):
        assert client.get("/projects/demo/" + path, headers=h).status_code == 403
        assert client.get("/projects/demo/" + path).status_code == 200
    with transaction(tmp_path) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM audit_events WHERE actor='reader' AND action='access.denied'"
            ).fetchone()[0]
            == 2
        )
        assert not db.execute(
            "SELECT 1 FROM audit_events WHERE detail LIKE '%confidential note%'"
        ).fetchone()


def test_rate_limits_isolate_clients_and_release(setup, tmp_path, monkeypatch):
    client, _, reader = setup
    monkeypatch.setenv("BOT_TRANSFER_REQUEST_BURST", "1")
    monkeypatch.setenv("BOT_TRANSFER_REQUEST_RATE", "1")
    with TestClient(create_app(tmp_path)) as c:
        assert c.get("/index.json", headers=reader).status_code == 200
        limited = c.get("/index.json", headers=reader)
        assert limited.status_code == 429 and limited.headers["retry-after"]
        assert (
            c.get(
                "/index.json",
                headers={"Authorization": client.headers["authorization"]},
            ).status_code
            == 200
        )
    monkeypatch.setenv("BOT_TRANSFER_REQUEST_BURST", "60")
    budget = Budget()
    budget.acquire("reader", "zip")
    with pytest.raises(HTTPException, match="429"):
        budget.acquire("reader", "zip")
    budget.release("reader", "zip")
    budget.acquire("reader", "zip")
    budget.acquire("writer", "bundle")
    budget.acquire("third", "zip")
    with pytest.raises(HTTPException, match="429"):
        budget.acquire("fourth", "bundle")
    budget.acquire("worker", "archive")


def test_scheduler_failure_and_archive_incident(setup, tmp_path, monkeypatch):
    _, cli, _ = setup
    cli("archive-enable", "demo")
    monkeypatch.setenv("BOT_TRANSFER_ARCHIVE_ENABLED", "1")
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE revisions SET created_at=1")
        maintenance.save(db, "worker", {"at": 1, "failure": True})

    def fail(*_):
        raise OSError("secret that should not appear")

    monkeypatch.setattr(maintenance, "inventory", fail)
    report = maintenance.check(tmp_path)
    assert report["failure"] == "OSError"
    status = maintenance.status(tmp_path)
    assert {a["code"] for a in status["alerts"]} >= {
        "maintenance",
        "worker",
        "archive_error",
        "overdue",
    }
    assert "secret that" not in json.dumps(status)
    monkeypatch.delenv("BOT_TRANSFER_ARCHIVE_ENABLED")
    remaining = {a["code"] for a in maintenance.status(tmp_path)["alerts"]}
    assert "maintenance" in remaining
    assert not remaining.intersection({"worker", "overdue", "archive_error"})


def test_alert_repeat_recovery_and_late_job(setup, tmp_path, monkeypatch):
    from bot_transfer.crypto import generate_master_key

    _, cli, _ = setup
    out = str(tmp_path / "snapshot.enc")
    with pytest.raises(SystemExit):
        cli("backup", out, "--encrypt")
    clock = SimpleNamespace(time=lambda: 1900000000)
    monkeypatch.setattr(maintenance, "time", clock)
    maintenance.check(tmp_path)
    clock.time = lambda: 1900003599
    assert {"backup", "late"} <= {
        a["code"] for a in maintenance.status(tmp_path)["alerts"]
    }
    maintenance.check(tmp_path, force_preview=True)
    clock.time = lambda: 1900003600
    maintenance.check(tmp_path)
    with transaction(tmp_path) as db:
        assert (
            db.execute(
                "SELECT count(*) FROM audit_events WHERE action='alert.backup'"
            ).fetchone()[0]
            == 2
        )
    monkeypatch.setenv("BOT_TRANSFER_BACKUP_KEY", generate_master_key())
    cli("backup", out, "--encrypt")
    maintenance.check(tmp_path, force_preview=True)
    assert not {"backup", "late"} & {
        a["code"] for a in maintenance.status(tmp_path)["alerts"]
    }


def test_missing_content_blocks_both_cleanup_paths(setup, tmp_path, monkeypatch):
    from bot_transfer.storage import object_path

    _, cli, _ = setup
    disk = SimpleNamespace(total=10**10, free=10**9)
    monkeypatch.setattr(quotas.shutil, "disk_usage", lambda _: disk)
    with transaction(tmp_path, write=True) as db:
        db.execute("UPDATE objects SET published_at=1")
        first, second = [
            object_path(tmp_path, row[0])
            for row in db.execute("SELECT sha256 FROM objects")
        ]
        maintenance.save(db, "policy", {"mode": "apply", "warn": 94, "high": 95})
    first.unlink()
    assert maintenance.check(tmp_path)["missing_objects"] == 1
    alerts = {row["code"] for row in maintenance.status(tmp_path)["alerts"]}
    assert {"missing", "capacity"} <= alerts
    disk.free = 10**8
    with pytest.raises(SystemExit):
        cli("storage-pressure", "--apply")
    assert second.is_file()


def test_maintenance_lock_returns_retryable_status(setup, tmp_path):
    from bot_transfer.pressure import content_lock

    client, _, _ = setup
    path = "/projects/demo/revisions/1/files/public/demo"
    with content_lock(tmp_path, exclusive=True):
        response = client.get(path)
        assert response.status_code == 503 and response.headers["Retry-After"] == "5"
    assert client.get(path).status_code == 200


def test_streaming_backup_limits_and_tamper(setup, tmp_path, monkeypatch):
    import os

    from bot_transfer.backup import BACKUP_AAD, create_backup, restore_backup
    from bot_transfer.crypto import decrypt_bytes

    client, _, _ = setup
    payload = os.urandom(3 * 1024 * 1024)
    assert (
        client.post(
            "/api/upload",
            data={"project": "demo"},
            files={"file": ("large.bin", payload)},
        ).status_code
        == 200
    )
    key = os.urandom(32)
    archive = tmp_path / "copy.enc"
    create_backup(tmp_path, archive, archive_key=key)
    data = archive.read_bytes()
    assert decrypt_bytes(data, key, BACKUP_AAD).startswith(b"\x1f\x8b")
    archive.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    target = tmp_path / "restored"
    with pytest.raises(ValueError, match="authentication"):
        restore_backup(archive, target, archive_key=key)
    assert not target.exists()
    archive.write_bytes(data)
    restored = restore_backup(archive, target, archive_key=key)
    assert restored.objects_restored == 3
    with transaction(target) as db:
        assert not db.execute("SELECT * FROM grants").fetchall()
        assert not db.execute("SELECT * FROM uploads").fetchall()
        assert not db.execute("SELECT * FROM runtime_state").fetchall()
