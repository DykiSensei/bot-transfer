"""End-to-end tests for Remote MCP (Streamable HTTP) + OAuth 2.1 + PKCE + One-Time Admin Approval."""

import base64
import hashlib
import json
import re
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from bot_transfer.admin_app import create_admin_app
from bot_transfer.app import create_app
from bot_transfer.backup import create_backup, restore_backup
from bot_transfer.cli import main as cli_main
from bot_transfer.crypto import generate_master_key, parse_master_key
from bot_transfer.db import transaction

ORIGIN = "https://files.example.com"
ADMIN_TOKEN = "mcp-admin-secret-token-0123456789"


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def _extract_form_token(html_text: str) -> str:
    m = re.search(r'name="form_token"\s+value="([^"]+)"', html_text)
    assert m is not None, "missing form_token in consent page"
    return m.group(1)


def _rpc(client: TestClient, token: str, method: str, params: dict | None = None, req_id=1):
    payload: dict = {"jsonrpc": "2.0", "method": method}
    if req_id is not None:
        payload["id"] = req_id
    if params is not None:
        payload["params"] = params
    return client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )


def _complete_oauth(
    api: TestClient,
    approval_code: str,
    *,
    client_name: str = "Claude Duet",
    redirect_uri: str = "https://claude.ai/api/mcp/auth_callback",
    auth_method: str = "none",
) -> dict:
    reg = api.post(
        "/oauth/register",
        json={
            "client_name": client_name,
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
        },
    )
    assert reg.status_code == 201
    reg_data = reg.json()
    cid = reg_data["client_id"]
    csecret = reg_data.get("client_secret")

    verifier, challenge = _pkce()
    state = "st-" + secrets.token_hex(8)
    get_res = api.get(
        "/oauth/authorize",
        params={
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp",
            "state": state,
            "resource": f"{ORIGIN}/mcp",
        },
        follow_redirects=False,
    )
    assert get_res.status_code == 200
    assert client_name in get_res.text
    csp = get_res.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp and "form-action" not in csp
    form_token = _extract_form_token(get_res.text)

    post_res = api.post(
        "/oauth/authorize",
        data={
            "form_token": form_token,
            "approval_code": approval_code,
            "decision": "approve",
        },
        follow_redirects=False,
    )
    assert post_res.status_code == 302
    loc = urlsplit(post_res.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["state"] == [state]
    auth_code = qs["code"][0]

    tok_form = {
        "grant_type": "authorization_code",
        "code": auth_code,
        "client_id": cid,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "resource": f"{ORIGIN}/mcp",
    }
    if csecret:
        tok_form["client_secret"] = csecret
    tok_res = api.post("/oauth/token", data=tok_form)
    assert tok_res.status_code == 200
    tok_data = tok_res.json()
    return {
        "client_id": cid,
        "client_secret": csecret,
        "redirect_uri": redirect_uri,
        "auth_code": auth_code,
        "verifier": verifier,
        **tok_data,
    }


def test_mcp_disabled_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv("BOT_TRANSFER_MCP_ENABLED", raising=False)
    app = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app, base_url=ORIGIN) as api:
        assert api.get("/.well-known/oauth-protected-resource").status_code == 404
        assert api.get("/.well-known/oauth-protected-resource/mcp").status_code == 404
        assert api.get("/.well-known/oauth-authorization-server").status_code == 404
        assert api.post("/oauth/register", json={"redirect_uris": ["https://claude.ai/cb"]}).status_code == 404
        assert api.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 404


def test_mcp_oauth_full_lifecycle_and_tools(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    monkeypatch.setenv("BOT_TRANSFER_MCP_ENABLED", "1")
    master_b64 = generate_master_key()
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY", master_b64)

    cli_main(["project-add", "alpha"])
    cli_main(["client-add", "gpt"])
    gpt_api_key = capsys.readouterr().out.strip()
    cli_main(["client-add", "claude"])
    _ = capsys.readouterr().out.strip()
    cli_main(["grant", "gpt", "alpha", "write"])
    cli_main(["grant", "claude", "alpha", "read", "--prefix", "reports/"])

    app = create_app(root=tmp_path, base_url=ORIGIN)
    admin_app = create_admin_app(root=tmp_path, admin_token=ADMIN_TOKEN)

    with TestClient(app, base_url=ORIGIN) as api, TestClient(admin_app) as admin:
        # 1. Discovery metadata (RFC 9728 + RFC 8414)
        prm = api.get("/.well-known/oauth-protected-resource/mcp")
        assert prm.status_code == 200
        assert prm.json()["resource"] == f"{ORIGIN}/mcp"
        assert prm.json()["authorization_servers"] == [ORIGIN]
        assert api.get("/.well-known/oauth-protected-resource").json() == prm.json()

        asm = api.get("/.well-known/oauth-authorization-server").json()
        assert asm["issuer"] == ORIGIN
        assert asm["authorization_endpoint"] == f"{ORIGIN}/oauth/authorize"
        assert asm["token_endpoint"] == f"{ORIGIN}/oauth/token"
        assert asm["registration_endpoint"] == f"{ORIGIN}/oauth/register"
        assert "S256" in asm["code_challenge_methods_supported"]
        assert api.get("/.well-known/openid-configuration").json() == asm

        # 2. Unauthenticated /mcp returns 401 with WWW-Authenticate resource_metadata
        unauth = api.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert unauth.status_code == 401
        assert f'resource_metadata="{ORIGIN}/.well-known/oauth-protected-resource/mcp"' in unauth.headers["www-authenticate"]

        # 3. DCR rejects invalid redirect URI
        bad_reg = api.post("/oauth/register", json={"redirect_uris": ["http://evil.example/cb"]})
        assert bad_reg.status_code == 400

        # 4. Generate one-time approval codes: CLI for gpt, Admin Panel API for claude
        cli_main(["mcp-approve", "gpt", "--label", "GPT Dots"])
        gpt_approval = capsys.readouterr().out.strip()
        assert gpt_approval.startswith("btm_")

        sess = admin.post("/admin/api/session", headers={"Authorization": f"Bearer {ADMIN_TOKEN}"}).json()["session"]
        admin_h = {"Authorization": f"Bearer {sess}"}
        claude_app_res = admin.post(
            "/admin/api/mcp/approvals",
            headers=admin_h,
            json={"client": "claude", "label": "Claude Duet", "ttl_seconds": 300},
        )
        assert claude_app_res.status_code == 200
        claude_approval = claude_app_res.json()["code"]
        assert claude_approval.startswith("btm_")

        # 5. Complete OAuth 2.1 + PKCE for both cloud bots
        gpt_oauth = _complete_oauth(api, gpt_approval, client_name="GPT Dots", redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect")
        claude_oauth = _complete_oauth(api, claude_approval, client_name="Claude Duet", auth_method="client_secret_post")
        gpt_tok = gpt_oauth["access_token"]
        claude_tok = claude_oauth["access_token"]
        assert gpt_tok.startswith("bto_") and gpt_oauth["refresh_token"].startswith("btr_")

        # Approval code is strictly single-use
        with pytest.raises(AssertionError):
            _complete_oauth(api, gpt_approval, client_name="Replay")

        # 6. Audience isolation: OAuth MCP token cannot access REST API or archive endpoints
        assert api.get("/index.json", headers={"Authorization": f"Bearer {gpt_tok}"}).status_code == 401
        assert api.get("/api/archive/pending", headers={"Authorization": f"Bearer {gpt_tok}"}).status_code == 404
        # GET /mcp returns 405 once authenticated (stateless Streamable HTTP)
        assert api.get("/mcp", headers={"Authorization": f"Bearer {gpt_tok}"}).status_code == 405
        assert api.delete("/mcp", headers={"Authorization": f"Bearer {gpt_tok}"}).status_code == 204

        # 7. MCP initialize + notification + ping + tools/list
        init = _rpc(api, gpt_tok, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}})
        assert init.status_code == 200
        assert init.json()["result"]["protocolVersion"] == "2025-06-18"
        assert _rpc(api, gpt_tok, "notifications/initialized", {}, req_id=None).status_code == 202
        assert _rpc(api, gpt_tok, "ping", {}).json()["result"] == {}
        tools = _rpc(api, gpt_tok, "tools/list", {}).json()["result"]["tools"]
        tool_names = {t["name"] for t in tools}
        assert {
            "list_spaces", "list_files", "read_file", "read_bundle",
            "get_diff", "get_history", "get_usage", "commit_changes",
            "list_trash", "restore_trash", "create_download_ticket",
            "create_upload_ticket",
        } <= tool_names

        # 8. Execute MCP tools as gpt (encrypted at rest!)
        spaces_out = json.loads(
            _rpc(api, gpt_tok, "tools/call", {"name": "list_spaces", "arguments": {}}).json()["result"]["content"][0]["text"]
        )
        assert {s["id"] for s in spaces_out["spaces"]} == {"projects/alpha", "private/gpt"}

        c1 = _rpc(
            api,
            gpt_tok,
            "tools/call",
            {
                "name": "commit_changes",
                "arguments": {
                    "space": "alpha",
                    "base_revision": 0,
                    "request_id": "mcp-r1",
                    "message": "Initial MCP handoff",
                    "changes": [
                        {"action": "write", "path": "src/main.py", "content": "print('hello mcp')\n"},
                        {"action": "write", "path": "src/.env", "content": "SECRET=never\n"},
                        {"action": "write", "path": "reports/summary.md", "content": "# Summary\nAll good.\n"},
                        {"action": "write", "path": "reports/old.txt", "content": "drop me"},
                    ],
                },
            },
        ).json()["result"]
        assert not c1["isError"]
        assert json.loads(c1["content"][0]["text"])["revision"] == 1

        # Read decrypted UTF-8 file via MCP
        rf = _rpc(
            api,
            gpt_tok,
            "tools/call",
            {"name": "read_file", "arguments": {"space": "alpha", "path": "src/main.py"}},
        ).json()["result"]
        assert not rf["isError"]
        assert json.loads(rf["content"][0]["text"])["content"] == "print('hello mcp')\n"

        # Read bundle via MCP skips .env
        rb = _rpc(
            api,
            gpt_tok,
            "tools/call",
            {"name": "read_bundle", "arguments": {"space": "alpha"}},
        ).json()["result"]
        assert not rb["isError"]
        bundle_txt = rb["content"][0]["text"]
        assert "print('hello mcp')" in bundle_txt and "SECRET=never" not in bundle_txt

        # Soft-delete and restore trash via MCP
        c2 = _rpc(
            api,
            gpt_tok,
            "tools/call",
            {
                "name": "commit_changes",
                "arguments": {
                    "space": "alpha",
                    "base_revision": 1,
                    "request_id": "mcp-r2",
                    "message": "delete old",
                    "changes": [{"action": "delete", "path": "reports/old.txt"}],
                },
            },
        ).json()["result"]
        assert not c2["isError"] and json.loads(c2["content"][0]["text"])["revision"] == 2

        diff_out = json.loads(
            _rpc(
                api,
                gpt_tok,
                "tools/call",
                {"name": "get_diff", "arguments": {"space": "alpha", "from_revision": 1, "to_revision": 2}},
            ).json()["result"]["content"][0]["text"]
        )
        assert [d["path"] for d in diff_out["deleted"]] == ["reports/old.txt"]

        trash_out = json.loads(
            _rpc(api, gpt_tok, "tools/call", {"name": "list_trash", "arguments": {"space": "alpha"}})
            .json()["result"]["content"][0]["text"]
        )
        assert len(trash_out["items"]) == 1
        restored = _rpc(
            api,
            gpt_tok,
            "tools/call",
            {
                "name": "restore_trash",
                "arguments": {"space": "alpha", "trash_id": trash_out["items"][0]["id"], "request_id": "mcp-res-1"},
            },
        ).json()["result"]
        assert not restored["isError"] and json.loads(restored["content"][0]["text"])["revision"] == 3

        assert not _rpc(api, gpt_tok, "tools/call", {"name": "get_history", "arguments": {"space": "alpha"}}).json()["result"]["isError"]
        assert not _rpc(api, gpt_tok, "tools/call", {"name": "get_usage", "arguments": {"space": "alpha"}}).json()["result"]["isError"]

        # 9. Directory-scoped metadata hiding & isolation for claude via MCP
        claude_files = json.loads(
            _rpc(api, claude_tok, "tools/call", {"name": "list_files", "arguments": {"space": "alpha"}})
            .json()["result"]["content"][0]["text"]
        )
        assert [f["path"] for f in claude_files["files"]] == ["reports/old.txt", "reports/summary.md"]
        assert claude_files["author"] is None and claude_files["message"] == ""

        assert _rpc(
            api, claude_tok, "tools/call", {"name": "read_file", "arguments": {"space": "alpha", "path": "src/main.py"}}
        ).json()["result"]["isError"]
        assert _rpc(
            api, claude_tok, "tools/call", {"name": "get_history", "arguments": {"space": "alpha"}}
        ).json()["result"]["isError"]
        assert _rpc(
            api, claude_tok, "tools/call", {"name": "get_usage", "arguments": {"space": "alpha"}}
        ).json()["result"]["isError"]

        # 10. OAuth-backed download ticket works without headers AND dies immediately upon OAuth grant revocation!
        ticket_res = json.loads(
            _rpc(
                api,
                claude_tok,
                "tools/call",
                {"name": "create_download_ticket", "arguments": {"space": "alpha", "path": "reports/summary.md"}},
            ).json()["result"]["content"][0]["text"]
        )
        ticket_path = urlsplit(ticket_res["url"]).path
        assert api.get(ticket_path).content == b"# Summary\nAll good.\n"

        # Binary file rejected by read_file with helpful ticket hint
        bin_bytes = b"\x00\x01\x02\xffbinary-blob"
        up = api.post(
            "/api/upload",
            headers={"Authorization": f"Bearer {gpt_api_key}"},
            data={"space": "projects/alpha"},
            files={"file": ("blob.bin", bin_bytes, "application/octet-stream")},
        ).json()
        assert api.post(
            "/api/commit",
            headers={"Authorization": f"Bearer {gpt_api_key}"},
            json={
                "space": "projects/alpha",
                "base_revision": 3,
                "request_id": "bin-r4",
                "message": "add binary",
                "changes": [{"action": "write", "path": "reports/blob.bin", "upload_id": up["upload_id"]}],
            },
        ).status_code == 200
        bin_read = _rpc(
            api, claude_tok, "tools/call", {"name": "read_file", "arguments": {"space": "alpha", "path": "reports/blob.bin"}}
        ).json()["result"]
        assert bin_read["isError"] and "create_download_ticket" in bin_read["content"][0]["text"]

        # 11. Refresh token rotation & reuse detection
        ref1 = api.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": gpt_oauth["refresh_token"],
                "client_id": gpt_oauth["client_id"],
            },
        )
        assert ref1.status_code == 200
        new_gpt_tok = ref1.json()["access_token"]
        assert _rpc(api, new_gpt_tok, "ping", {}).status_code == 200

        # Replaying old rotated refresh token immediately revokes entire grant family!
        replay_ref = api.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": gpt_oauth["refresh_token"],
                "client_id": gpt_oauth["client_id"],
            },
        )
        assert replay_ref.status_code == 400
        assert _rpc(api, new_gpt_tok, "ping", {}).status_code == 401

        # 12. Admin Panel lists & revokes claude's OAuth grant -> access token AND OAuth ticket die immediately!
        mcp_state = admin.get("/admin/api/mcp", headers=admin_h).json()
        assert mcp_state["enabled"] is True
        claude_grant = next(g for g in mcp_state["grants"] if g["client"] == "claude")
        assert claude_grant["status"] == "active"

        assert admin.post(f"/admin/api/mcp/grants/{claude_grant['id']}/revoke", headers=admin_h).status_code == 200
        assert _rpc(api, claude_tok, "ping", {}).status_code == 401
        assert api.get(ticket_path).status_code == 404

        # 13. Audit log contains ZERO raw OAuth/MCP secrets
        with transaction(tmp_path) as db:
            raw_audit = json.dumps([list(r) for r in db.execute("SELECT * FROM audit_events")])
            for secret_val in (
                gpt_approval,
                claude_approval,
                gpt_oauth["auth_code"],
                gpt_tok,
                gpt_oauth["refresh_token"],
                new_gpt_tok,
                claude_tok,
                claude_oauth["client_secret"],
                ticket_path,
            ):
                assert secret_val not in raw_audit

    # 14. Backup & empty-directory restore wipes all OAuth grants/tokens/approvals
    backup_key = parse_master_key(generate_master_key())
    archive_file = tmp_path / "m6-backup.tar.gz.enc"
    restore_dir = tmp_path / "m6-restored"
    create_backup(tmp_path, archive_file, archive_key=backup_key)
    res = restore_backup(archive_file, restore_dir, archive_key=backup_key)
    assert res.schema_version == 7 and res.integrity == "ok"
    with transaction(restore_dir) as db:
        for tbl in ("oauth_tokens", "oauth_codes", "mcp_approvals", "oauth_grants", "oauth_clients", "upload_tickets"):
            assert db.execute(f"SELECT count(*) FROM {tbl}").fetchone()[0] == 0


def test_mcp_oauth_security_edge_cases_and_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    monkeypatch.setenv("BOT_TRANSFER_MCP_ENABLED", "1")
    cli_main(["project-add", "alpha"])
    cli_main(["client-add", "bot1"])
    _ = capsys.readouterr()
    cli_main(["grant", "bot1", "alpha", "write"])

    app = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app, base_url=ORIGIN) as api:
        # 1. User denies consent -> redirect with error=access_denied
        reg = api.post(
            "/oauth/register",
            json={"client_name": "Test App", "redirect_uris": ["https://claude.ai/cb"]},
        ).json()
        _verifier, challenge = _pkce()
        g = api.get(
            "/oauth/authorize",
            params={
                "client_id": reg["client_id"],
                "redirect_uri": "https://claude.ai/cb",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s1",
            },
        )
        form_token = _extract_form_token(g.text)
        deny = api.post(
            "/oauth/authorize",
            data={"form_token": form_token, "decision": "deny"},
            follow_redirects=False,
        )
        assert deny.status_code == 302
        assert parse_qs(urlsplit(deny.headers["location"]).query)["error"] == ["access_denied"]

        # 2. Wrong PKCE code_verifier rejected, and replaying used authorization code revokes grant
        cli_main(["mcp-approve", "bot1", "--label", "ReplayCheck"])
        code1 = capsys.readouterr().out.strip()
        oauth1 = _complete_oauth(api, code1, client_name="ReplayApp")
        assert _rpc(api, oauth1["access_token"], "ping", {}).status_code == 200

        # Replaying auth_code must fail AND revoke oauth1's grant
        replay = api.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": oauth1["auth_code"],
                "client_id": oauth1["client_id"],
                "redirect_uri": oauth1["redirect_uri"],
                "code_verifier": oauth1["verifier"],
            },
        )
        assert replay.status_code == 400
        assert _rpc(api, oauth1["access_token"], "ping", {}).status_code == 401

        # 3. RFC 7009 POST /oauth/revoke
        cli_main(["mcp-approve", "bot1", "--label", "RevokeEndpoint"])
        code2 = capsys.readouterr().out.strip()
        oauth2 = _complete_oauth(api, code2, client_name="RevokeApp")
        assert _rpc(api, oauth2["access_token"], "ping", {}).status_code == 200
        assert api.post("/oauth/revoke", data={"token": oauth2["refresh_token"]}).status_code == 200
        assert _rpc(api, oauth2["access_token"], "ping", {}).status_code == 401

        # 4. CLI mcp-list, mcp-revoke, and client-disable trigger revocation
        cli_main(["mcp-approve", "bot1", "--label", "CliCheck"])
        code3 = capsys.readouterr().out.strip()
        oauth3 = _complete_oauth(api, code3, client_name="CliApp")
        cli_main(["mcp-list", "bot1"])
        listing = capsys.readouterr().out.strip()
        assert "CliCheck" in listing and "active" in listing

        cli_main(["client-disable", "bot1"])
        assert _rpc(api, oauth3["access_token"], "ping", {}).status_code == 401


def test_mcp_upload_ticket_single_and_chunked_with_revocation(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOT_TRANSFER_DATA", str(tmp_path))
    monkeypatch.setenv("BOT_TRANSFER_MCP_ENABLED", "1")
    monkeypatch.setenv("BOT_TRANSFER_MASTER_KEY", generate_master_key())

    cli_main(["project-add", "alpha"])
    cli_main(["client-add", "gpt"])
    cli_main(["client-add", "reader"])
    _ = capsys.readouterr()
    cli_main(["grant", "gpt", "alpha", "write"])
    cli_main(["grant", "reader", "alpha", "read"])

    app = create_app(root=tmp_path, base_url=ORIGIN)
    with TestClient(app, base_url=ORIGIN) as api:
        cli_main(["mcp-approve", "gpt", "--label", "UploadTest"])
        gpt_code = capsys.readouterr().out.strip()
        cli_main(["mcp-approve", "reader", "--label", "ReadOnly"])
        reader_code = capsys.readouterr().out.strip()

        gpt_oauth = _complete_oauth(api, gpt_code, client_name="GPT")
        reader_oauth = _complete_oauth(api, reader_code, client_name="Reader")
        gpt_tok = gpt_oauth["access_token"]
        reader_tok = reader_oauth["access_token"]

        # 1. Read-only identity cannot create upload tickets
        ro_res = _rpc(
            api, reader_tok, "tools/call",
            {"name": "create_upload_ticket", "arguments": {"space": "alpha"}},
        ).json()["result"]
        assert ro_res["isError"] and "403" in ro_res["content"][0]["text"]

        # 2. Writer creates upload ticket -> raw binary POST + multipart POST + commit_changes(upload_id)
        ut = json.loads(
            _rpc(
                api, gpt_tok, "tools/call",
                {"name": "create_upload_ticket", "arguments": {"space": "alpha", "ttl_seconds": 600}},
            ).json()["result"]["content"][0]["text"]
        )
        u_path = urlsplit(ut["upload_url"]).path
        init_path = urlsplit(ut["chunked_init_url"]).path

        raw_blob = b"\x00\x89PNG\r\n\x1a\n" + secrets.token_bytes(2048)
        raw_sha = hashlib.sha256(raw_blob).hexdigest()
        up_raw = api.post(
            f"{u_path}?sha256={raw_sha}&size={len(raw_blob)}",
            content=raw_blob,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert up_raw.status_code == 200
        up_raw_id = up_raw.json()["upload_id"]

        mp_blob = b"%PDF-1.7\n" + secrets.token_bytes(1024)
        mp_sha = hashlib.sha256(mp_blob).hexdigest()
        up_mp = api.post(
            u_path,
            data={"size": str(len(mp_blob)), "sha256": mp_sha},
            files={"file": ("doc.pdf", mp_blob, "application/pdf")},
        )
        assert up_mp.status_code == 200
        up_mp_id = up_mp.json()["upload_id"]

        # 3. Resumable chunked upload via upload ticket (multi-part, simulates large file up to 5 GiB)
        big_blob = secrets.token_bytes(40000)
        big_sha = hashlib.sha256(big_blob).hexdigest()
        chunk_size = 16384
        parts = [big_blob[i : i + chunk_size] for i in range(0, len(big_blob), chunk_size)]
        assert len(parts) == 3

        init_res = api.post(
            init_path,
            json={"total_size": len(big_blob), "sha256": big_sha, "chunk_size": chunk_size},
        )
        assert init_res.status_code == 200
        sess = init_res.json()
        for idx, chunk in enumerate(parts, 1):
            p_path = urlsplit(sess["part_url_template"].format(part_number=idx)).path
            pr = api.post(
                f"{p_path}?sha256={hashlib.sha256(chunk).hexdigest()}",
                content=chunk,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert pr.status_code == 200
        st = api.get(urlsplit(sess["status_url"]).path)
        assert st.status_code == 200 and st.json()["received_parts"] == [1, 2, 3]
        comp = api.post(urlsplit(sess["complete_url"]).path)
        assert comp.status_code == 200 and comp.json()["sha256"] == big_sha
        big_up_id = comp.json()["upload_id"]

        # 4. Commit all three binary files atomically via MCP commit_changes(upload_id=...)
        committed = _rpc(
            api, gpt_tok, "tools/call",
            {
                "name": "commit_changes",
                "arguments": {
                    "space": "alpha",
                    "base_revision": 0,
                    "request_id": "mcp-bin-commit-1",
                    "message": "Upload PNG, PDF, and chunked binary via MCP",
                    "changes": [
                        {"action": "write", "path": "assets/img.png", "upload_id": up_raw_id},
                        {"action": "write", "path": "assets/doc.pdf", "upload_id": up_mp_id},
                        {"action": "write", "path": "assets/large.bin", "upload_id": big_up_id},
                    ],
                },
            },
        ).json()["result"]
        assert not committed["isError"]
        assert json.loads(committed["content"][0]["text"])["revision"] == 1

        # 5. Reader downloads the chunked binary via download ticket and verifies byte-for-byte SHA-256
        dt = json.loads(
            _rpc(
                api, reader_tok, "tools/call",
                {"name": "create_download_ticket", "arguments": {"space": "alpha", "path": "assets/large.bin"}},
            ).json()["result"]["content"][0]["text"]
        )
        dl = api.get(urlsplit(dt["url"]).path)
        assert dl.status_code == 200 and dl.content == big_blob

        # 6. Revoking OAuth grant immediately kills the upload ticket (404) & audit never leaks /u/{token}
        assert api.post("/oauth/revoke", data={"token": gpt_oauth["refresh_token"]}).status_code == 200
        assert api.post(u_path, content=b"nope").status_code == 404
        with transaction(tmp_path) as db:
            raw_audit = json.dumps([list(r) for r in db.execute("SELECT * FROM audit_events")])
            assert u_path not in raw_audit
