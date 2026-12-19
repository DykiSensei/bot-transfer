"""M4 tests: encryption at rest, Range streaming, audit sanitization, Admin UI/API, recovery drill, and 4th client."""

import io
import json
import zipfile
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from bot_transfer.admin_app import create_admin_app
from bot_transfer.app import create_app
from bot_transfer.cli import main
from bot_transfer.crypto import MAGIC, generate_master_key, is_encrypted_file
from bot_transfer.storage import object_path

ORIGIN = "https://files.example.com"
ADMIN_TOKEN = "admin-secret-token-for-m4-tests-123456"


def _cli(capsys, *args, error=False):
    if error:
        with pytest.raises(SystemExit) as exc:
            main(list(args))
        assert exc.value.code == 2
    else:
        main(list(args))
    return capsys.readouterr().out.strip()


def test_encryption_at_rest_range_zip_bundle_and_migration(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    monkeypatch.delenv("BOT_TRANSFER_MASTER_KEY", raising=False)
    monkeypatch.delenv("BOT_TRANSFER_MASTER_KEY_FILE", raising=False)

    # 1. Start in plaintext mode and commit an existing file.
    _cli(capsys, "project-add", "alpha")
    gpt_key = _cli(capsys, "client-add", "gpt")
    _cli(capsys, "grant", "gpt", "alpha", "write")
    gpt_h = {"Authorization": f"Bearer {gpt_key}"}

    plain_text = "pre-encryption-plaintext-secret-marker"
    plain_sha = sha256(plain_text.encode()).hexdigest()

    app_plain = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app_plain, base_url=ORIGIN) as client:
        assert (
            client.post(
                "/api/commit",
                headers=gpt_h,
                json={
                    "project": "alpha",
                    "base_revision": 0,
                    "request_id": "pre-enc",
                    "message": "plaintext",
                    "changes": [{"action": "write", "path": "old.txt", "content": plain_text}],
                },
            ).status_code
            == 200
        )
    assert not is_encrypted_file(object_path(tmp_path, plain_sha))

    # 2. Generate master key, store in separate file OUTSIDE data dir, run encrypt-migrate.
    master_key = _cli(capsys, "keygen-master")
    key_file = tmp_path.parent / f"master-{tmp_path.name}.key"
    key_file.write_text(master_key, encoding="utf-8")
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY_FILE", str(key_file))

    mig = json.loads(_cli(capsys, "encrypt-migrate"))
    assert mig["converted"] == 1 and mig["already_encrypted"] == 0
    raw_disk = object_path(tmp_path, plain_sha).read_bytes()
    assert raw_disk.startswith(MAGIC)
    assert plain_text.encode() not in raw_disk

    # 3. Upload a multi-chunk (>128 KiB, crossing 64 KiB encryption chunk boundaries!) binary with encryption active.
    big_bin = bytes(range(256)) * 600 + b"UNIQUE-SECRET-PAYLOAD-12345"
    assert len(big_bin) > 150000
    big_sha = sha256(big_bin).hexdigest()

    app_enc = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app_enc, base_url=ORIGIN) as client:
        # Pre-existing migrated file still downloads cleanly!
        m1 = client.get("/projects/alpha/index.json", headers=gpt_h).json()
        assert client.get(m1["files"][0]["url"], headers=gpt_h).text == plain_text

        # Single-shot encrypted upload + commit.
        up = client.post(
            "/api/upload",
            headers=gpt_h,
            data={"project": "alpha", "size": str(len(big_bin)), "sha256": big_sha},
            files={"file": ("big.bin", big_bin)},
        ).json()
        assert is_encrypted_file(object_path(tmp_path, big_sha))
        assert b"UNIQUE-SECRET-PAYLOAD-12345" not in object_path(tmp_path, big_sha).read_bytes()

        assert (
            client.post(
                "/api/commit",
                headers=gpt_h,
                json={
                    "project": "alpha",
                    "base_revision": 1,
                    "request_id": "enc-big",
                    "message": "encrypted",
                    "changes": [
                        {"action": "write", "path": "data/big.bin", "upload_id": up["upload_id"]},
                        {"action": "write", "path": "docs/note.md", "content": "加密文档内容"},
                    ],
                },
            ).status_code
            == 200
        )

        # Full download matches byte-for-byte.
        full_res = client.get("/projects/alpha/revisions/2/files/data/big.bin", headers=gpt_h)
        assert full_res.status_code == 200 and full_res.content == big_bin

        # Cross-chunk HTTP Range request (bytes 65500..131100 crosses 64 KiB and 128 KiB boundaries!).
        part = client.get(
            "/projects/alpha/revisions/2/files/data/big.bin",
            headers={**gpt_h, "Range": "bytes=65500-131100"},
        )
        assert part.status_code == 206
        assert part.content == big_bin[65500:131101]
        assert part.headers["content-range"] == f"bytes 65500-131100/{len(big_bin)}"

        # Out-of-range returns 416.
        assert (
            client.get(
                "/projects/alpha/revisions/2/files/data/big.bin",
                headers={**gpt_h, "Range": f"bytes={len(big_bin)}-"},
            ).status_code
            == 416
        )

        # Ticket download + ticket Range works transparently on encrypted objects!
        t_url = client.post(
            "/api/ticket",
            headers=gpt_h,
            json={"project": "alpha", "revision": 2, "path": "data/big.bin"},
        ).json()["url"]
        t_part = client.get(t_url, headers={"Range": "bytes=-27"})
        assert t_part.status_code == 206 and t_part.content == b"UNIQUE-SECRET-PAYLOAD-12345"

        # archive.zip and bundle.txt transparently decrypt!
        z_bytes = client.get("/projects/alpha/revisions/2/archive.zip", headers=gpt_h).content
        with zipfile.ZipFile(io.BytesIO(z_bytes)) as zf:
            assert zf.read("data/big.bin") == big_bin
            assert zf.read("docs/note.md").decode("utf-8") == "加密文档内容"
        b_text = client.get("/projects/alpha/revisions/2/bundle.txt", headers=gpt_h).text
        assert "加密文档内容" in b_text and plain_text in b_text

        # Tampering 1 byte of ciphertext on disk fails GCM authentication!
        obj_file = object_path(tmp_path, plain_sha)
        corrupted = bytearray(obj_file.read_bytes())
        corrupted[-1] ^= 0xFF
        obj_file.write_bytes(bytes(corrupted))
        with pytest.raises(ValueError, match="authentication failed"):
            client.get("/projects/alpha/revisions/2/files/old.txt", headers=gpt_h)


def test_audit_desensitization_admin_panel_and_fourth_client_onboarding(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY", generate_master_key())

    # Admin app refuses weak/missing admin token.
    with pytest.raises(RuntimeError, match="BOT_TRANSFER_ADMIN_TOKEN"):
        create_admin_app(root=tmp_path, admin_token="short")

    admin_app = create_admin_app(root=tmp_path, admin_token=ADMIN_TOKEN)
    bot_app = create_app(root=tmp_path, base_url=ORIGIN)
    admin_h = {"Authorization": f"Bearer {ADMIN_TOKEN}"}

    with TestClient(admin_app) as admin, TestClient(bot_app, base_url=ORIGIN) as bot:
        # Built Vue 3 SPA is served at '/' with strict security headers.
        spa = admin.get("/")
        assert spa.status_code == 200 and "Bot Transfer 管理面板" in spa.text
        assert spa.headers["x-frame-options"] == "DENY"
        assert "no-store" in spa.headers["cache-control"]

        # Unauthenticated admin API rejected (401) and audited.
        assert admin.get("/admin/api/overview").status_code == 401

        session = admin.post("/admin/api/session",headers=admin_h).json()["session"]
        admin_h = {"Authorization": f"Bearer {session}"}
        # Create project & 4th independent client ("bot-4") solely via Admin API (zero server changes!).
        assert admin.post("/admin/api/projects", headers=admin_h, json={"id": "prod"}).status_code == 200
        created = admin.post("/admin/api/clients", headers=admin_h, json={"id": "bot-4"}).json()
        bot4_secret = created["secret"]
        bot4_key_id = created["key_id"]
        assert bot4_secret.startswith("bt_")

        assert (
            admin.post(
                "/admin/api/grants",
                headers=admin_h,
                json={"client": "bot-4", "space": "projects/prod", "mode": "write", "prefix": "", "ttl_seconds": 3600},
            ).status_code
            == 200
        )

        # 4th client reads public /skill.md, discovers spaces, commits, issues ticket, downloads!
        assert bot.get("/skill.md").status_code == 200
        bot4_h = {"Authorization": f"Bearer {bot4_secret}"}
        assert "projects/prod" in {s["id"] for s in bot.get("/index.json", headers=bot4_h).json()["spaces"]}

        secret_body = "SUPER-CONFIDENTIAL-CONTENT-DO-NOT-LOG"
        assert (
            bot.post(
                "/api/commit",
                headers=bot4_h,
                json={
                    "space": "projects/prod",
                    "base_revision": 0,
                    "request_id": "bot4-first",
                    "message": "hello from 4th client",
                    "changes": [{"action": "write", "path": "handoff.md", "content": secret_body}],
                },
            ).status_code
            == 200
        )
        t_res = bot.post(
            "/api/ticket",
            headers=bot4_h,
            json={"space": "projects/prod", "revision": 1, "path": "handoff.md"},
        ).json()
        ticket_token = t_res["url"].rsplit("/", 1)[-1]
        assert bot.get(t_res["url"]).text == secret_body

        # Trigger a 401 with an invalid key to ensure failed auth is audited without leaking the key.
        bogus_key = "bt_bogus_secret_key_never_store_in_audit_999"
        assert bot.get("/index.json", headers={"Authorization": f"Bearer {bogus_key}"}).status_code == 401

        # Revoke key via Admin API -> bot-4 immediately blocked (401) and old ticket fails (404).
        assert admin.post(f"/admin/api/keys/{bot4_key_id}/revoke", headers=admin_h).status_code == 200
        assert bot.get("/index.json", headers=bot4_h).status_code == 401
        assert bot.get(t_res["url"]).status_code == 404

        # Admin overview, GC, and audit query all succeed.
        ov = admin.get("/admin/api/overview", headers=admin_h).json()
        assert ov["encryption_active"] is True and ov["objects_encrypted"] >= 1
        nonce = admin.post("/admin/api/confirm?path=/gc",headers=admin_h).json()["confirmation"]
        assert admin.post("/admin/api/gc", headers={**admin_h,"X-Admin-Confirm":nonce}).status_code == 200

        events = admin.get("/admin/api/audit", headers=admin_h, params={"limit": 100}).json()["events"]
        actions = {e["action"] for e in events}
        assert {"admin.project_add", "admin.client_add", "admin.grant", "commit.publish", "ticket.issue", "ticket.redeem", "admin.key_revoke", "auth.denied"}.issubset(actions)

        # CRITICAL SECURITY ASSERTION: zero leakage of secrets, tickets, admin token, or file content in audit log!
        serialized = json.dumps(events, ensure_ascii=False)
        for forbidden in (bot4_secret, bogus_key, ticket_token, ADMIN_TOKEN, secret_body):
            assert forbidden not in serialized


def test_encrypted_backup_and_empty_environment_recovery_drill(tmp_path, monkeypatch, capsys):
    src_root = tmp_path / "source_data"
    restore_root = tmp_path / "restored_data"
    backup_file = tmp_path / "backups" / "drill.tar.gz.enc"

    master_key = generate_master_key()
    backup_key = generate_master_key()
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(src_root))
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY", master_key)
    monkeypatch.setenv("BOT_TRANSFER_BACKUP_KEY", backup_key)

    # 1. Populate source environment with encrypted files, directory grant, and trash item.
    _cli(capsys, "project-add", "alpha")
    gpt_key = _cli(capsys, "client-add", "gpt")
    claw_key = _cli(capsys, "client-add", "claw")
    _cli(capsys, "grant", "gpt", "alpha", "write")
    _cli(capsys, "grant", "claw", "alpha", "read", "--prefix", "reports/")
    gpt_h = {"Authorization": f"Bearer {gpt_key}"}
    claw_h = {"Authorization": f"Bearer {claw_key}"}

    bin_sample = b"\x00\x01\xffencrypted-drill-payload" * 500
    bin_sha = sha256(bin_sample).hexdigest()

    app1 = create_app(root=src_root, base_url=ORIGIN)
    with TestClient(app1, base_url=ORIGIN) as client:
        up = client.post(
            "/api/upload",
            headers=gpt_h,
            data={"project": "alpha"},
            files={"file": ("sample.bin", bin_sample)},
        ).json()
        assert (
            client.post(
                "/api/commit",
                headers=gpt_h,
                json={
                    "project": "alpha",
                    "base_revision": 0,
                    "request_id": "drill-1",
                    "message": "seed",
                    "changes": [
                        {"action": "write", "path": "reports/data.bin", "upload_id": up["upload_id"]},
                        {"action": "write", "path": "secret/private.txt", "content": "top-secret"},
                        {"action": "write", "path": "reports/deleted.txt", "content": "in-trash"},
                    ],
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/commit",
                headers=gpt_h,
                json={
                    "project": "alpha",
                    "base_revision": 1,
                    "request_id": "drill-2",
                    "message": "soft delete",
                    "changes": [{"action": "delete", "path": "reports/deleted.txt"}],
                },
            ).status_code
            == 200
        )

    # 2. Create encrypted backup archive.
    b_res = json.loads(_cli(capsys, "backup", str(backup_file), "--encrypt"))
    assert b_res["archive_encrypted"] is True and b_res["encrypted_objects"] == 3
    assert backup_file.read_bytes().startswith(MAGIC)

    # Wrong backup key fails cleanly.
    monkeypatch.setenv("BOT_TRANSFER_BACKUP_KEY", generate_master_key())
    _cli(capsys, "restore", str(backup_file), str(restore_root), error=True)

    # 3. Restore into brand-new empty directory with correct keys and verify cryptographic integrity!
    monkeypatch.setenv("BOT_TRANSFER_BACKUP_KEY", backup_key)
    r_res = json.loads(_cli(capsys, "restore", str(backup_file), str(restore_root)))
    assert r_res["integrity"] == "ok" and r_res["objects_restored"] == 3 and r_res["encrypted_verified"] == 3

    # Refuses to overwrite non-empty target directory.
    _cli(capsys, "restore", str(backup_file), str(restore_root), error=True)

    # 4. Boot fresh app strictly on restore_root (independent of src_root!) and verify EVERYTHING!
    app2 = create_app(root=restore_root, base_url=ORIGIN)
    with TestClient(app2, base_url=ORIGIN) as client:
        # M5 requires new credentials and reviewed grants after disaster recovery.
        assert client.get("/index.json",headers=gpt_h).status_code==401
        assert client.get("/index.json",headers=claw_h).status_code==401
        monkeypatch.setenv("BOT_TRANSFER_DATA",str(restore_root))
        for identity in ("gpt","claw"):
            _cli(capsys,"client-enable",identity)
        gpt_h={"Authorization":"Bearer "+_cli(capsys,"key-issue","gpt")}
        claw_h={"Authorization":"Bearer "+_cli(capsys,"key-issue","claw")}
        _cli(capsys,"grant","gpt","alpha","write")
        _cli(capsys,"grant","claw","alpha","read","--prefix","reports/")
        m_claw = client.get("/projects/alpha/index.json", headers=claw_h).json()
        assert [f["path"] for f in m_claw["files"]] == ["reports/data.bin"]
        dl = client.get(m_claw["files"][0]["url"], headers=claw_h).content
        assert dl == bin_sample and sha256(dl).hexdigest() == bin_sha
        assert client.get("/projects/alpha/revisions/2/files/secret/private.txt", headers=claw_h).status_code == 404

        # Trash item survived backup + restore and can be restored!
        trash = client.get("/projects/alpha/trash.json", headers=gpt_h).json()["items"]
        assert [t["path"] for t in trash] == ["reports/deleted.txt"]
        assert (
            client.post(
                "/api/trash/restore",
                headers=gpt_h,
                json={"project": "alpha", "trash_id": trash[0]["id"], "request_id": "post-restore"},
            ).status_code
            == 200
        )
        m3 = client.get("/projects/alpha/index.json", headers=gpt_h).json()
        restored_entry = next(f for f in m3["files"] if f["path"] == "reports/deleted.txt")
        assert client.get(restored_entry["url"], headers=gpt_h).text == "in-trash"
