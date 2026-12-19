"""Run via docker compose exec -T admin python - in a fresh compose.m5-test.yaml lab ONLY."""

import hashlib
import http.client
import io
import json
import os
import shutil
import sqlite3
import tempfile
import time
from contextlib import closing, redirect_stdout
from pathlib import Path
from urllib.parse import urlsplit

from bot_transfer.cli import main as cli_main
from bot_transfer.crypto import MAGIC, generate_master_key
from bot_transfer.db import data_root, migrate_database, transaction
from bot_transfer.storage import object_path, part_path

ROOT = Path("/lab/storage")
MIB = 1024**2
ADMIN = 28081
API = 28080
OFF = {"mode": "preview", "minutes": 10, "warn": 70, "high": 80, "low": 75}


def log(event, **fields):
    print(
        json.dumps(
            {"time": time.strftime("%FT%TZ", time.gmtime()), "test": event, **fields}
        ),
        flush=True,
    )


def cli(*args):
    out = io.StringIO()
    with redirect_stdout(out):
        cli_main(list(args))
    return out.getvalue().strip()


def request(
    path, token=None, data=None, *, code=200, port=API, headers=None, raw=False
):
    h = dict(headers or {})
    if token:
        h["Authorization"] = "Bearer " + token
    if isinstance(data, dict):
        h["Content-Type"] = "application/json"
        data = json.dumps(data).encode()
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=12)) as c:
        c.request("GET" if data is None else "POST", path, data, h)
        res = c.getresponse()
        content = res.read()
        if res.status != code:
            raise RuntimeError(f"HTTP {res.status}, expected {code}, port {port}")
        if code == 429:
            assert int(res.getheader("Retry-After")) >= 1
        if code >= 400:
            return None
        if raw:
            return content
        return json.loads(content)


def admin(path, token=None, data=None, **kwargs):
    return request("/admin/api/" + path, token, data, port=ADMIN, **kwargs)


def set_policy(session, policy):
    challenge = admin("confirm?path=/storage/policy", session, {})["confirmation"]
    h = {"X-Admin-Confirm": challenge}
    current = admin("storage/policy", session, policy, headers=h)
    assert current["policy"] == policy
    admin("storage/policy", session, policy, headers=h, code=403)
    return current


def check_environment():
    if not __debug__ or os.getenv("M5_ISOLATED_TRIAL") != "1" or data_root() != ROOT:
        raise RuntimeError("Requires disposable M5 trial")
    assert set(os.listdir("/sys/class/net")) == {"lo"}
    assert os.getenv("BOT_TRANSFER_ARCHIVE_ENABLED") == "0"
    assert not os.getenv("BOT_TRANSFER_ARCHIVE_TOKEN_FILE")
    assert os.getenv("BOT_TRANSFER_REQUIRE_ENCRYPTION") == "1"
    assert shutil.disk_usage(ROOT).total == 64 * MIB
    assert any(
        line.split()[1:3] == ["/lab", "tmpfs"]
        for line in Path("/proc/mounts").read_text().splitlines()
    )
    with transaction(ROOT) as db:
        for table in ("objects", "clients", "archive_spaces", "archive_receipts"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert db.execute("PRAGMA user_version").fetchone()[0] == 7
    assert request("/openapi.json")["info"]["version"] == "4.0.0"
    assert b"/admin/assets/" in request(
        "/", port=ADMIN, raw=True
    ) or b"/assets/" in request("/", port=ADMIN, raw=True)
    request("/index.json", code=401)
    admin("overview", code=401)
    log(
        "isolation",
        network="loopback-only",
        test_volume_mib=64,
        protocol="4.0",
        archive=False,
    )


def migration():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        path = root / "metadata.sqlite3"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(Path("schema-v4.sql").read_text())
            assert db.execute("PRAGMA user_version").fetchone()[0] == 4
        backups = migrate_database(root)
        assert len(backups) == 3 and all(b.is_file() for b in backups)
        with transaction(root) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 7
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        log("synthetic-v4-migration", schema=5, backups=1, integrity="ok")


def stage(key, payload):
    digest = hashlib.sha256(payload).hexdigest()
    chunk = MIB
    sid = request(
        "/api/uploads/init",
        key,
        {
            "project": "lab",
            "total_size": len(payload),
            "sha256": digest,
            "chunk_size": chunk,
        },
    )["session_id"]
    url = "/api/uploads/" + sid
    for n, i in enumerate(range(0, len(payload), chunk), 1):
        request(url + "/parts/" + str(n), key, payload[i : i + chunk])
        assert part_path(ROOT, sid, n).read_bytes().startswith(MAGIC)
    uid = request(url + "/complete", key, {})["upload_id"]
    assert object_path(ROOT, digest).read_bytes().startswith(MAGIC)
    return uid, digest


def commit(key, base, changes):
    result = request(
        "/api/commit",
        key,
        {
            "project": "lab",
            "base_revision": base,
            "request_id": f"lab{base}",
            "message": "lab note",
            "changes": changes,
        },
    )
    assert result["revision"] == base + 1


def backup():
    with tempfile.TemporaryDirectory() as td:
        archive = Path(td) / "test.enc"
        target = Path(td) / "restore"
        os.environ["BOT_TRANSFER_BACKUP_KEY"] = generate_master_key()
        try:
            snap = json.loads(cli("backup", str(archive), "--encrypt"))
            restored = json.loads(cli("restore", str(archive), str(target)))
        finally:
            os.environ.pop("BOT_TRANSFER_BACKUP_KEY")
        assert snap["archive_encrypted"] and restored["encrypted_verified"] == 3
        assert restored["integrity"] == "ok"
        with transaction(target) as db:
            assert not db.execute(
                "SELECT 1 FROM api_keys WHERE revoked_at IS NULL"
            ).fetchone()
            for table in ("tickets", "grants", "runtime_state"):
                assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
        log("backup-restore", encrypted_verified=3, old_keys_active=0, integrity="ok")


def fill_to(stream, percent):
    disk = shutil.disk_usage(ROOT)
    assert disk.total == 64 * MIB
    size = stream.tell() + disk.total * percent // 100 - disk.used + 4096
    assert 0 < size < 57 * MIB
    if size < stream.tell():
        stream.truncate(size)
        stream.seek(size)
    while stream.tell() < size:
        stream.write(b"Z" * min(MIB, size - stream.tell()))
    stream.flush()


def run(session):
    overview = admin("overview", session)
    assert overview["encryption_active"] and not overview["clients_total"]
    initial = admin("storage", session)
    for _ in range(15):
        if initial["scheduled"]:
            break
        time.sleep(1)
        initial = admin("storage", session)
    assert initial["policy"] == OFF and not initial["archive"]["enabled"]
    assert initial["scheduled"]["mode"] == "preview"
    admin("storage/policy", session, OFF, code=403)
    cli("project-add", "lab")
    writer = cli("client-add", "writer")
    reader = cli("client-add", "reader")
    cli("grant", "writer", "lab", "write")
    cli("grant", "reader", "lab", "read", "--prefix", "public/")
    assert request("/index.json", writer)["protocol"] == "4.0"
    admin("session", writer, {}, code=401)
    request("/api/archive/pending", writer, code=404)
    request("/api/archive/heartbeat", writer, {}, code=404)
    log(
        "auth",
        anonymous=401,
        bot_admin_login=401,
        unconfirmed_policy=403,
        archive_pending=404,
        archive_heartbeat=404,
        default_preview=True,
    )
    paths = ["private/old.bin", "private/later.bin", "public/fresh.bin"]
    payloads = [os.urandom(5 * MIB), os.urandom(300000), os.urandom(160000)]
    staged = [stage(writer, p) for p in payloads]
    digests = [s[1] for s in staged]
    changes = [
        {"action": "write", "path": path, "upload_id": s[0]}
        for path, s in zip(paths, staged, strict=True)
    ]
    commit(writer, 0, changes)
    base = "/projects/lab/revisions/1/"
    urls = [base + "files/" + p for p in paths]
    assert request(urls[0], writer, raw=True) == payloads[0]
    assert (
        request(
            urls[2], reader, headers={"Range": "bytes=65500-131100"}, code=206, raw=True
        )
        == payloads[2][65500:131101]
    )
    assert admin("overview", session)["objects_encrypted"] == 3
    ticket = urlsplit(
        request(
            "/api/ticket", writer, {"project": "lab", "revision": 1, "path": paths[0]}
        )["url"]
    ).path
    assert request(ticket, raw=True) == payloads[0]
    log(
        "encrypted-transfer",
        total_bytes=sum(map(len, payloads)),
        object_count=3,
        range_bytes=65601,
        sha256=digests[0],
        ticket=200,
    )
    manifest = request("/projects/lab/index.json", reader)
    assert [item["path"] for item in manifest["files"]] == [paths[2]]
    assert not manifest["message"] and not manifest["author"]
    request(urls[0], reader, code=404)
    request("/projects/lab/usage.json", reader, code=403)
    request("/projects/lab/history.json", reader, code=403)
    for _ in range(30):
        request("/projects/lab/history.json", writer)
    request("/projects/lab/history.json", writer, code=429)
    request("/index.json", reader)
    log(
        "access-and-rate",
        visible_files=1,
        other_files=404,
        space_usage=403,
        history_request_31=429,
        retry_after=True,
        other_identity=200,
    )
    backup()
    filler = ROOT.parent / "trial-fill"
    with filler.open("xb", buffering=0) as stream:
        fill_to(stream, 86)
        first = admin("storage/preview", session, {})
        assert first["plan"]["count"] == 0 and first["plan"]["shortfall_bytes"] > 0
        assert {"capacity", "shortfall"} <= {a["code"] for a in first["alerts"]}
        request(
            "/api/uploads/init",
            writer,
            {
                "project": "lab",
                "total_size": 4096,
                "sha256": digests[0],
                "chunk_size": 4096,
            },
            code=507,
        )
        log(
            "pressure-all-young",
            used_percent=first["disk"]["used_percent"],
            new_upload=507,
            eligible=0,
            alerts=[a["code"] for a in first["alerts"]],
        )
        fill_to(stream, 65)
        now = int(time.time())
        with transaction(ROOT, write=True) as db:
            for age, sha in zip((48, 25), digests[:2], strict=True):
                db.execute(
                    "UPDATE objects SET published_at=? WHERE sha256=?",
                    (now - age * 3600, sha),
                )
        normal = admin("storage/preview", session, {})
        assert normal["plan"]["count"] == 0 and not normal["alerts"]
        log("ample-space", used_percent=normal["disk"]["used_percent"], candidates=0)
        # Leave room for the SQLite WAL to shrink between two requests.
        fill_to(stream, 81)
        preview = admin("storage/preview", session, {})
        assert 80 <= preview["disk"]["used_percent"] <= 82
        assert preview["last"]["deleted_objects"] == 0
        assert [r["sha256"] for r in preview["plan"]["items"]] == digests[:1]
        assert preview["plan"]["without_receipt"] == 1
        assert request(urls[0], writer, raw=True) == payloads[0]
        log(
            "preview",
            used_percent=preview["disk"]["used_percent"],
            eligible_age_hours=[48, 25],
            unconfirmed_candidates=1,
            deleted=0,
        )
        settings = {**OFF, "mode": "apply", "minutes": 1}
        current = set_policy(session, settings)
        due = current["due"]
        log("scheduled-apply-armed", due=due, interval_seconds=60)
        while time.time() < due + 35:
            time.sleep(3)
            result = admin("storage", session)
            if result["scheduled"].get("at", 0) >= due:
                break
        else:
            raise RuntimeError("scheduler timeout")
        scheduled = result["scheduled"]
        log(
            "scheduled-apply",
            at=scheduled["at"],
            mode=scheduled["mode"],
            deleted=scheduled.get("deleted_objects"),
            used_percent=result["disk"]["used_percent"],
            failure=scheduled.get("failure"),
        )
        assert scheduled["mode"] == "apply" and scheduled["deleted_objects"] == 1
        assert result["disk"]["used_percent"] <= 75
        assert not object_path(ROOT, digests[0]).exists()
        for i in (1, 2):
            assert request(urls[i], writer, raw=True) == payloads[i]
        request(ticket, code=404)
        request(urls[0], writer, code=410)
        request(urls[0], reader, code=404)
        request(base + "archive.zip", writer, code=410)
        manifest = request("/projects/lab/index.json", writer)
        assert [r["path"] for r in manifest["files"] if not r["available"]] == paths[:1]
        log(
            "retention",
            oldest=410,
            second_oldest=200,
            fresh=200,
            old_ticket=404,
            unauthorized=404,
            zip=410,
        )
    filler.unlink()
    set_policy(session, OFF)
    state = admin("storage/preview", session, {})
    assert not state["alerts"] and not state["archive"]["enabled"]
    upload, digest = stage(writer, payloads[0])
    assert digest == digests[0]
    commit(writer, 1, [{"action": "write", "path": paths[0], "upload_id": upload}])
    assert request(urls[0], writer, raw=True) == payloads[0]
    request(ticket, code=404)
    cli("client-disable", "reader")
    request("/index.json", reader, code=401)
    cli("client-disable", "writer")
    request("/index.json", writer, code=401)
    with transaction(ROOT) as db:
        assert (
            db.execute(
                "SELECT published_at FROM objects WHERE sha256=?", (digest,)
            ).fetchone()[0]
            >= due
        )
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        for table in (
            "archive_spaces",
            "archive_receipts",
            "pending_evictions",
            "tickets",
        ):
            assert not db.execute(f"SELECT 1 FROM {table}").fetchone()
        entry = db.execute(
            "SELECT actor,detail FROM audit_events WHERE action='storage.evict' AND target=?",
            (digest,),
        ).fetchone()
        assert entry[0] == "scheduler" and "confirmed=0" in entry[1]
        assert db.execute(
            "SELECT 1 FROM audit_events WHERE action='alert.resolved'"
        ).fetchone()
        audit = json.dumps([list(r) for r in db.execute("SELECT * FROM audit_events")])
        assert all(
            item not in audit
            for item in (
                writer,
                reader,
                ticket,
                session,
                Path("/lab-admin").read_text(),
                "lab note",
            )
        )
    log(
        "recovery",
        alerts=0,
        restored_old_revision=200,
        old_ticket=404,
        revoked_clients=2,
        archive_receipts=0,
        integrity="ok",
        audit_secrets=0,
    )


def main():
    check_environment()
    migration()
    session = admin("session", Path("/lab-admin").read_text(), {})["session"]
    try:
        run(session)
    finally:
        set_policy(session, OFF)
        admin("logout", session, {})
        admin("overview", session, code=401)
    log("passed", policy="preview", logout=401)


if __name__ == "__main__":
    main()
