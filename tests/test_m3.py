"""M3 tests: resumable chunked uploads, quotas, diff, archive.zip, bundle.txt, and skill.md."""

import io
import json
import zipfile
from hashlib import sha256
from time import time

import pytest
from fastapi.testclient import TestClient

from bot_transfer.app import create_app
from bot_transfer.cli import main
from bot_transfer.db import transaction
from bot_transfer.storage import chunk_dir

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
        return capsys.readouterr().out.strip()

    cli("project-add", "alpha")
    keys = {}
    for name in ("gpt", "claude", "claw"):
        keys[name] = {"Authorization": "Bearer " + cli("client-add", name)}
    cli("grant", "gpt", "alpha", "write")
    cli("grant", "claude", "alpha", "write")
    cli("grant", "claw", "alpha", "write", "--prefix", "reports/")

    app = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app, base_url=ORIGIN) as client:
        yield tmp_path, cli, client, keys


def _commit(client, headers, *, base, rid, changes, space="projects/alpha", msg="m3"):
    return client.post(
        "/api/commit",
        headers=headers,
        json={
            "space": space,
            "base_revision": base,
            "request_id": rid,
            "message": msg,
            "changes": changes,
        },
    )


def test_resumable_chunked_upload_and_abort(env):
    root, cli, client, keys = env
    gpt, claude = keys["gpt"], keys["claude"]

    # 18,000 bytes split across 4,096-byte chunks -> 5 parts (4 full + 1 remainder of 1616 bytes).
    payload = bytes(range(256)) * 70 + b"tail-bytes" * 8
    assert len(payload) == 18000
    full_sha = sha256(payload).hexdigest()
    chunk_size = 4096

    init_res = client.post(
        "/api/uploads/init",
        headers=gpt,
        json={
            "space": "projects/alpha",
            "total_size": len(payload),
            "sha256": full_sha,
            "chunk_size": chunk_size,
        },
    )
    assert init_res.status_code == 200
    sess = init_res.json()
    sid = sess["session_id"]
    assert sess["part_count"] == 5 and sess["received_parts"] == []

    # Another client cannot see or touch gpt's upload session.
    assert client.get(f"/api/uploads/{sid}", headers=claude).status_code == 404
    assert client.post(f"/api/uploads/{sid}/abort", headers=claude).status_code == 404

    # Upload parts 1 and 3 out of order, then simulate interruption.
    parts = [payload[i : i + chunk_size] for i in range(0, len(payload), chunk_size)]
    assert len(parts) == 5

    # Bad sha256 or bad size on a part is rejected with 422.
    assert (
        client.post(
            f"/api/uploads/{sid}/parts/1",
            headers=gpt,
            params={"sha256": "0" * 64},
            content=parts[0],
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/uploads/{sid}/parts/1", headers=gpt, content=parts[0][:-1]
        ).status_code
        == 422
    )

    assert (
        client.post(
            f"/api/uploads/{sid}/parts/1",
            headers=gpt,
            params={"sha256": sha256(parts[0]).hexdigest()},
            content=parts[0],
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/uploads/{sid}/parts/3", headers=gpt, content=parts[2]
        ).status_code
        == 200
    )

    # Completing before all parts arrive returns 409.
    assert client.post(f"/api/uploads/{sid}/complete", headers=gpt).status_code == 409

    # Resume: query session status to discover missing parts, retry part 3 idempotently, upload 2, 4, 5.
    status = client.get(f"/api/uploads/{sid}", headers=gpt).json()
    assert status["received_parts"] == [1, 3]
    for idx in (3, 2, 4, 5):
        r = client.post(
            f"/api/uploads/{sid}/parts/{idx}",
            headers=gpt,
            content=parts[idx - 1],
        )
        assert r.status_code == 200

    # Complete (and verify idempotent second complete before commit).
    completed = client.post(f"/api/uploads/{sid}/complete", headers=gpt)
    assert completed.status_code == 200
    up = completed.json()
    assert up["size"] == len(payload) and up["sha256"] == full_sha
    assert client.post(f"/api/uploads/{sid}/complete", headers=gpt).json() == up
    assert not chunk_dir(root, sid).exists()

    # Commit the assembled upload and verify byte-for-byte download!
    committed = _commit(
        client,
        gpt,
        base=0,
        rid="chunked-1",
        changes=[{"action": "write", "path": "big/archive.bin", "upload_id": up["upload_id"]}],
    )
    assert committed.status_code == 200 and committed.json()["revision"] == 1
    m = client.get("/projects/alpha/index.json", headers=claude).json()
    downloaded = client.get(m["files"][0]["url"], headers=claude).content
    assert downloaded == payload and sha256(downloaded).hexdigest() == full_sha

    # Zero-byte chunked upload also works cleanly.
    empty_sha = sha256(b"").hexdigest()
    z_sid = client.post(
        "/api/uploads/init",
        headers=gpt,
        json={"project": "alpha", "total_size": 0, "sha256": empty_sha, "chunk_size": 4096},
    ).json()["session_id"]
    assert client.post(f"/api/uploads/{z_sid}/parts/1", headers=gpt, content=b"").status_code == 200
    assert client.post(f"/api/uploads/{z_sid}/complete", headers=gpt).status_code == 200

    # Wrong expected total sha256 fails on complete with 422.
    bad_sid = client.post(
        "/api/uploads/init",
        headers=gpt,
        json={"project": "alpha", "total_size": 4, "sha256": "f" * 64, "chunk_size": 4096},
    ).json()["session_id"]
    assert client.post(f"/api/uploads/{bad_sid}/parts/1", headers=gpt, content=b"abcd").status_code == 200
    assert client.post(f"/api/uploads/{bad_sid}/complete", headers=gpt).status_code == 422
    assert client.post(f"/api/uploads/{bad_sid}/abort", headers=gpt).status_code == 200
    assert not chunk_dir(root, bad_sid).exists()

    # Expired session and its chunk directory are cleaned by GC.
    exp_sid = client.post(
        "/api/uploads/init",
        headers=gpt,
        json={"project": "alpha", "total_size": 4, "sha256": sha256(b"1234").hexdigest(), "chunk_size": 4096},
    ).json()["session_id"]
    assert client.post(f"/api/uploads/{exp_sid}/parts/1", headers=gpt, content=b"1234").status_code == 200
    assert chunk_dir(root, exp_sid).exists()
    with transaction(root, write=True) as db:
        db.execute("UPDATE upload_sessions SET expires_at = 0 WHERE id = ?", (exp_sid,))
    stats = json.loads(cli("gc", "--now", str(int(time()) + 10), "--grace", "0"))
    assert stats["expired_sessions"] == 1
    assert not chunk_dir(root, exp_sid).exists()


def test_quotas_and_usage_accounting(env):
    _, cli, client, keys = env
    gpt = keys["gpt"]

    # Set space quota on alpha to 10 KiB.
    cli("quota-set", "alpha", "10K")
    usage0 = client.get("/projects/alpha/usage.json", headers=gpt).json()
    assert usage0["quota_bytes"] == 10240 and usage0["unique_bytes"] == 0 and usage0["remaining_bytes"] == 10240

    # Inline commit of 6000 bytes succeeds.
    body_6k = "a" * 6000
    assert (
        _commit(
            client,
            gpt,
            base=0,
            rid="q1",
            changes=[{"action": "write", "path": "a.txt", "content": body_6k}],
        ).status_code
        == 200
    )

    # Single-shot upload of 5000 new bytes exceeds 10 KiB -> 507!
    assert (
        client.post(
            "/api/upload",
            headers=gpt,
            data={"project": "alpha"},
            files={"file": ("big.bin", b"b" * 5000)},
        ).status_code
        == 507
    )

    # Deduplicated re-upload of identical 6000 bytes already in alpha costs 0 extra bytes -> 200!
    assert (
        client.post(
            "/api/upload",
            headers=gpt,
            data={"project": "alpha"},
            files={"file": ("dup.bin", body_6k.encode())},
        ).status_code
        == 200
    )

    # Chunked upload session reserves its total_size against quota; aborting frees it!
    chunk_4k = b"c" * 4000
    s1 = client.post(
        "/api/uploads/init",
        headers=gpt,
        json={"project": "alpha", "total_size": 4000, "sha256": sha256(chunk_4k).hexdigest(), "chunk_size": 4096},
    )
    assert s1.status_code == 200
    sid = s1.json()["session_id"]

    # A second 1000-byte session now exceeds remaining 240 bytes -> 507!
    assert (
        client.post(
            "/api/uploads/init",
            headers=gpt,
            json={"project": "alpha", "total_size": 1000, "sha256": sha256(b"d" * 1000).hexdigest(), "chunk_size": 4096},
        ).status_code
        == 507
    )

    # Completing s1 does NOT double-count s1's own reservation against itself -> 200!
    assert client.post(f"/api/uploads/{sid}/parts/1", headers=gpt, content=chunk_4k).status_code == 200
    assert client.post(f"/api/uploads/{sid}/complete", headers=gpt).status_code == 200

    # CLI usage & client quota check.
    cli_u = json.loads(cli("usage", "alpha"))
    assert cli_u["unique_bytes"] == 10000 and cli_u["remaining_bytes"] == 240

    cli("client-quota-set", "gpt", "1K")
    assert (
        _commit(
            client,
            gpt,
            space="private/gpt",
            base=0,
            rid="cq-over",
            changes=[{"action": "write", "path": "x.txt", "content": "x" * 2000}],
        ).status_code
        == 507
    )
    cli("quota-set", "alpha", "unlimited")
    cli("client-quota-set", "gpt", "unlimited")
    assert client.get("/projects/alpha/usage.json", headers=gpt).json()["quota_bytes"] is None


def test_diff_archive_bundle_and_authorization_isolation(env):
    _, _, client, keys = env
    gpt, claw = keys["gpt"], keys["claw"]

    # r1: seed authorized (reports/) and unauthorized (src/, .env, node_modules/) files.
    bin_bytes = b"\x89PNG\r\n\x1a\n\x00binary-payload"
    up_bin = client.post(
        "/api/upload",
        headers=gpt,
        data={"project": "alpha"},
        files={"file": ("logo.png", bin_bytes)},
    ).json()["upload_id"]
    up_rep_bin = client.post(
        "/api/upload",
        headers=gpt,
        data={"project": "alpha"},
        files={"file": ("chart.bin", b"\x00\x01\x02")},
    ).json()["upload_id"]

    assert (
        _commit(
            client,
            gpt,
            base=0,
            rid="r1",
            changes=[
                {"action": "write", "path": "src/main.py", "content": "print('v1')\n"},
                {"action": "write", "path": ".env", "content": "SECRET=topsecret\n"},
                {"action": "write", "path": "node_modules/pkg/index.js", "content": "module.exports=1\n"},
                {"action": "write", "path": "assets/logo.png", "upload_id": up_bin},
                {"action": "write", "path": "reports/summary.md", "content": "报告第一版\n"},
                {"action": "write", "path": "reports/chart.bin", "upload_id": up_rep_bin},
                {"action": "write", "path": "reports/.env", "content": "TOKEN=hide-me\n"},
                {"action": "mkdir", "path": "reports/empty_sub"},
                {"action": "mkdir", "path": "src/hidden_dir"},
            ],
        ).status_code
        == 200
    )

    # r2: modify, add, delete files in both src/ and reports/.
    assert (
        _commit(
            client,
            gpt,
            base=1,
            rid="r2",
            changes=[
                {"action": "write", "path": "src/main.py", "content": "print('v2')\n"},
                {"action": "write", "path": "src/extra.py", "content": "x = 1\n"},
                {"action": "write", "path": "reports/summary.md", "content": "报告第二版：完整内容测试截断\n"},
                {"action": "write", "path": "reports/new.txt", "content": "added\n"},
                {"action": "delete", "path": "reports/chart.bin"},
                {"action": "delete", "path": "src/hidden_dir"},
                {"action": "mkdir", "path": "reports/added_dir"},
            ],
        ).status_code
        == 200
    )

    # 1. Diff: gpt sees everything; claw (reports/ only) NEVER sees src/!
    diff_gpt = client.get("/projects/alpha/diff.json", headers=gpt, params={"from": 1, "to": 2}).json()
    assert {f["path"] for f in diff_gpt["added"]} == {"src/extra.py", "reports/new.txt"}
    assert {f["path"] for f in diff_gpt["modified"]} == {"src/main.py", "reports/summary.md"}
    assert {f["path"] for f in diff_gpt["deleted"]} == {"reports/chart.bin"}
    assert diff_gpt["directories_added"] == ["reports/added_dir"]
    assert diff_gpt["directories_deleted"] == ["src/hidden_dir"]

    diff_claw = client.get("/projects/alpha/diff.json", headers=claw, params={"from": 1, "to": 2}).json()
    assert [f["path"] for f in diff_claw["added"]] == ["reports/new.txt"]
    assert [f["path"] for f in diff_claw["modified"]] == ["reports/summary.md"]
    assert [f["path"] for f in diff_claw["deleted"]] == ["reports/chart.bin"]
    assert diff_claw["directories_added"] == ["reports/added_dir"]
    assert diff_claw["directories_deleted"] == []
    assert client.get(diff_claw["added"][0]["url"], headers=claw).text == "added\n"

    # 2. Archive ZIP: preserves structure & empty dirs, strictly enforces authorization!
    zip_gpt_res = client.get("/projects/alpha/revisions/2/archive.zip", headers=gpt)
    assert zip_gpt_res.status_code == 200 and zip_gpt_res.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(zip_gpt_res.content)) as zf:
        names = set(zf.namelist())
        assert {"src/main.py", "assets/logo.png", "reports/summary.md", "reports/empty_sub/", "reports/added_dir/"}.issubset(names)
        assert zf.read("assets/logo.png") == bin_bytes

    zip_claw_res = client.get("/projects/alpha/revisions/2/archive.zip", headers=claw)
    assert zip_claw_res.status_code == 200
    with zipfile.ZipFile(io.BytesIO(zip_claw_res.content)) as zf:
        claw_names = set(zf.namelist())
        assert all(n.startswith("reports/") for n in claw_names)
        assert "reports/summary.md" in claw_names and "reports/empty_sub/" in claw_names
        assert not any(n.startswith(("src/", ".env", "assets/", "node_modules/")) for n in claw_names)

    # 3. Bundle text: skips binary/deps/sensitive, handles UTF-8 truncation, NEVER discloses unauthorized files!
    bundle_gpt = client.get(
        "/projects/alpha/revisions/1/bundle.txt", headers=gpt
    ).text
    assert "=== FILE: src/main.py" in bundle_gpt
    assert "=== FILE: reports/summary.md" in bundle_gpt
    assert "SECRET=topsecret" not in bundle_gpt
    assert "TOKEN=hide-me" not in bundle_gpt
    assert "- .env (sensitive config)" in bundle_gpt
    assert "- node_modules/pkg/index.js (dependency/build directory)" in bundle_gpt
    assert "- assets/logo.png (binary)" in bundle_gpt

    # Extension filter & UTF-8 safe truncation on claw (strictly scoped to reports/).
    bundle_claw = client.get(
        "/projects/alpha/revisions/2/bundle.txt",
        headers=claw,
        params={"ext": "md", "max_file_bytes": 10},
    ).text
    assert "## Truncated" in bundle_claw
    assert "reports/summary.md" in bundle_claw
    assert "- reports/new.txt (extension filtered)" in bundle_claw
    assert "- reports/.env (sensitive config)" in bundle_claw
    # Zero leakage of unauthorized paths even in Skipped section!
    assert "src/" not in bundle_claw and "node_modules" not in bundle_claw and "logo.png" not in bundle_claw

    # 4. Public /skill.md requires no auth and documents Protocol 4.0.
    skill_res = client.get("/skill.md")
    assert skill_res.status_code == 200
    assert "Protocol 4.0" in skill_res.text and ORIGIN in skill_res.text
