"""OAuth 2.1 Authorization Server (PKCE + DCR + RFC 9728 + One-Time Admin Approval) for Remote MCP."""

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import audit
from .access import Identity, authenticate
from .db import transaction

ACCESS_TTL = 3600
REFRESH_TTL = 30 * 24 * 3600
CODE_TTL = 60
DEFAULT_APPROVAL_TTL = 300
MAX_APPROVAL_TTL = 3600
FORM_TTL = 600
_UNLINKED_CLIENT_TTL = 7 * 24 * 3600
_MAX_UNLINKED_CLIENTS = 500
_PKCE_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")


def mcp_enabled() -> bool:
    return os.getenv("BOT_TRANSFER_MCP_ENABLED", "0") == "1"


def require_mcp_enabled() -> None:
    if not mcp_enabled():
        raise HTTPException(404, "mcp disabled")


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def resource_url(origin: str) -> str:
    return origin.rstrip("/") + "/mcp"


def protected_resource_metadata_url(origin: str) -> str:
    return origin.rstrip("/") + "/.well-known/oauth-protected-resource/mcp"


def www_authenticate_header(origin: str, error: str | None = None) -> str:
    parts = [
        f'resource_metadata="{protected_resource_metadata_url(origin)}"',
        'scope="mcp"',
    ]
    if error:
        parts.append(f'error="{error}"')
    return "Bearer " + ", ".join(parts)


def protected_resource_metadata(origin: str) -> dict:
    base = origin.rstrip("/")
    return {
        "resource": resource_url(base),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp"],
    }


def authorization_server_metadata(origin: str) -> dict:
    base = origin.rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp"],
    }


def _normalize_resource(origin: str, raw: str | None) -> str:
    expected = resource_url(origin)
    if not raw:
        return expected
    cleaned = raw.strip().rstrip("/")
    if cleaned in (origin.rstrip("/"), expected):
        return expected
    raise HTTPException(400, "invalid resource indicator")


def _validate_redirect_uri(uri: str) -> str:
    if not isinstance(uri, str) or not (1 <= len(uri) <= 512):
        raise ValueError("invalid redirect_uri length")
    if any(ord(c) < 32 or ord(c) == 127 or c.isspace() for c in uri):
        raise ValueError("invalid characters in redirect_uri")
    parts = urlsplit(uri)
    if parts.fragment or not parts.hostname:
        raise ValueError("redirect_uri must have a host and no fragment")
    local = parts.hostname in {"localhost", "127.0.0.1", "::1"}
    if parts.scheme != "https" and not (local and parts.scheme == "http"):
        raise ValueError("redirect_uri must use https or loopback http")
    return uri


def _append_query(uri: str, params: dict[str, str]) -> str:
    parts = urlsplit(uri)
    existing = parse_qsl(parts.query, keep_blank_values=True)
    for k, v in params.items():
        if v:
            existing.append((k, v))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(existing), "")
    )


def _oauth_error(code: str, description: str, status: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": code, "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


class OAuthState:
    """In-memory form signing key & anti-abuse rate limiters (per API process)."""

    def __init__(self) -> None:
        self._secret = secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._reg_times: deque[float] = deque()
        self._fail_times: deque[float] = deque()

    def check_register_limit(self) -> None:
        with self._lock:
            now = time.monotonic()
            while self._reg_times and self._reg_times[0] <= now - 3600:
                self._reg_times.popleft()
            if len(self._reg_times) >= 30:
                raise HTTPException(
                    429,
                    "registration rate limit exceeded",
                    headers={"Retry-After": "60"},
                )
            self._reg_times.append(now)

    def check_approval_failures(self) -> None:
        with self._lock:
            now = time.monotonic()
            while self._fail_times and self._fail_times[0] <= now - 300:
                self._fail_times.popleft()
            if len(self._fail_times) >= 10:
                raise HTTPException(
                    429,
                    "too many invalid approval attempts",
                    headers={"Retry-After": "300"},
                )

    def record_approval_failure(self) -> None:
        with self._lock:
            self._fail_times.append(time.monotonic())

    def sign_form(self, payload: dict) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = hmac.new(self._secret, raw, hashlib.sha256).digest()
        b_raw = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        b_sig = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
        return f"{b_raw}.{b_sig}"

    def verify_form(self, token: str) -> dict:
        if not token or "." not in token:
            raise HTTPException(400, "invalid authorization form token")
        b_raw, b_sig = token.split(".", 1)
        try:
            raw = base64.urlsafe_b64decode(b_raw + "=" * (-len(b_raw) % 4))
            sig = base64.urlsafe_b64decode(b_sig + "=" * (-len(b_sig) % 4))
        except Exception as exc:
            raise HTTPException(400, "malformed authorization form token") from exc
        expected = hmac.new(self._secret, raw, hashlib.sha256).digest()
        if not secrets.compare_digest(sig, expected):
            raise HTTPException(400, "invalid authorization form signature")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise HTTPException(400, "invalid authorization form payload") from exc
        if int(payload.get("exp", 0)) <= int(time.time()):
            raise HTTPException(400, "authorization form expired; restart login")
        return payload


# --- Admin & CLI management helpers ---


def create_approval(
    db: sqlite3.Connection,
    client_id: str,
    *,
    label: str = "",
    ttl: int = DEFAULT_APPROVAL_TTL,
    now: int | None = None,
) -> dict:
    ts = int(time.time()) if now is None else now
    if not (30 <= ttl <= MAX_APPROVAL_TTL):
        raise ValueError(f"ttl must be between 30 and {MAX_APPROVAL_TTL} seconds")
    row = db.execute("SELECT enabled FROM clients WHERE id = ?", (client_id,)).fetchone()
    if row is None:
        raise ValueError("unknown client")
    if not row["enabled"]:
        raise ValueError("client disabled")
    clean_label = " ".join(label.split())[:80]
    db.execute(
        "DELETE FROM mcp_approvals WHERE expires_at <= ? OR used_at IS NOT NULL",
        (ts,),
    )
    approval_id = "ma_" + secrets.token_hex(8)
    code = "btm_" + secrets.token_urlsafe(24)
    expires_at = ts + ttl
    db.execute(
        """INSERT INTO mcp_approvals (id, code_hash, client_id, label, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (approval_id, _sha256(code), client_id, clean_label, ts, expires_at),
    )
    audit.record(
        db,
        action="admin.mcp_approve",
        status=200,
        actor="admin",
        target=client_id,
        detail=f"id={approval_id} ttl={ttl} label={clean_label}",
        now=ts,
    )
    return {
        "id": approval_id,
        "client": client_id,
        "label": clean_label,
        "code": code,
        "created_at": ts,
        "expires_at": expires_at,
    }


def list_approvals(db: sqlite3.Connection, now: int | None = None) -> list[dict]:
    ts = int(time.time()) if now is None else now
    rows = db.execute(
        """SELECT id, client_id, label, created_at, expires_at
           FROM mcp_approvals
           WHERE used_at IS NULL AND expires_at > ?
           ORDER BY created_at DESC""",
        (ts,),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "client": r["client_id"],
            "label": r["label"],
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
        }
        for r in rows
    ]


def list_grants(
    db: sqlite3.Connection, client_id: str | None = None
) -> list[dict]:
    if client_id is not None:
        rows = db.execute(
            """SELECT g.id, g.oauth_client_id, g.bt_client_id, g.client_name, g.label,
                      g.resource, g.scope, g.created_at, g.last_used_at, g.revoked_at,
                      c.enabled AS client_enabled
               FROM oauth_grants g JOIN clients c ON c.id = g.bt_client_id
               WHERE g.bt_client_id = ?
               ORDER BY g.created_at DESC""",
            (client_id,),
        ).fetchall()
    else:
        rows = db.execute(
            """SELECT g.id, g.oauth_client_id, g.bt_client_id, g.client_name, g.label,
                      g.resource, g.scope, g.created_at, g.last_used_at, g.revoked_at,
                      c.enabled AS client_enabled
               FROM oauth_grants g JOIN clients c ON c.id = g.bt_client_id
               ORDER BY g.created_at DESC"""
        ).fetchall()
    return [
        {
            "id": r["id"],
            "oauth_client_id": r["oauth_client_id"],
            "client": r["bt_client_id"],
            "client_name": r["client_name"],
            "label": r["label"],
            "resource": r["resource"],
            "scope": r["scope"],
            "created_at": r["created_at"],
            "last_used_at": r["last_used_at"],
            "revoked_at": r["revoked_at"],
            "status": (
                "revoked"
                if r["revoked_at"] is not None
                else ("active" if r["client_enabled"] else "disabled")
            ),
        }
        for r in rows
    ]


def revoke_grant(
    db: sqlite3.Connection,
    grant_id: str,
    *,
    actor: str = "admin",
    action: str = "admin.mcp_revoke",
    now: int | None = None,
) -> bool:
    ts = int(time.time()) if now is None else now
    row = db.execute(
        "SELECT bt_client_id FROM oauth_grants WHERE id = ?", (grant_id,)
    ).fetchone()
    if row is None:
        return False
    db.execute(
        "UPDATE oauth_grants SET revoked_at = coalesce(revoked_at, ?) WHERE id = ?",
        (ts, grant_id),
    )
    audit.record(
        db,
        action=action,
        status=200,
        actor=actor,
        key_id=grant_id,
        target=row["bt_client_id"],
        now=ts,
    )
    return True


def prune_expired(db: sqlite3.Connection, now: int) -> None:
    db.execute(
        "DELETE FROM mcp_approvals WHERE expires_at <= ? OR (used_at IS NOT NULL AND used_at <= ?)",
        (now, now - 86400),
    )
    db.execute("DELETE FROM oauth_codes WHERE expires_at <= ?", (now - 3600,))
    db.execute("DELETE FROM oauth_tokens WHERE expires_at <= ?", (now - 86400,))
    db.execute(
        """DELETE FROM oauth_clients
           WHERE created_at <= ?
             AND NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.oauth_client_id = oauth_clients.client_id)""",
        (now - _UNLINKED_CLIENT_TTL,),
    )


# --- OAuth 2.1 HTTP flows ---


def register_client(root: Path, state: OAuthState, payload: dict) -> JSONResponse:
    require_mcp_enabled()
    state.check_register_limit()
    if not isinstance(payload, dict):
        return _oauth_error("invalid_client_metadata", "expected JSON object")
    raw_uris = payload.get("redirect_uris")
    if not isinstance(raw_uris, list) or not (1 <= len(raw_uris) <= 10):
        return _oauth_error(
            "invalid_redirect_uri", "redirect_uris must be a list of 1..10 URIs"
        )
    try:
        uris = [_validate_redirect_uri(u) for u in raw_uris]
    except ValueError as exc:
        return _oauth_error("invalid_redirect_uri", str(exc))

    grant_types = payload.get("grant_types") or ["authorization_code", "refresh_token"]
    if not isinstance(grant_types, list) or "authorization_code" not in grant_types:
        return _oauth_error(
            "invalid_client_metadata", "grant_types must include authorization_code"
        )
    grant_types = [
        g for g in grant_types if g in ("authorization_code", "refresh_token")
    ]
    response_types = payload.get("response_types") or ["code"]
    if not isinstance(response_types, list) or "code" not in response_types:
        return _oauth_error(
            "invalid_client_metadata", "response_types must include code"
        )

    auth_method = payload.get("token_endpoint_auth_method", "none")
    if auth_method not in ("none", "client_secret_post"):
        return _oauth_error(
            "invalid_client_metadata",
            "token_endpoint_auth_method must be 'none' or 'client_secret_post'",
        )

    raw_name = payload.get("client_name", "")
    client_name = " ".join(str(raw_name).split())[:120] if raw_name else ""
    now = int(time.time())
    client_id = "mc_" + secrets.token_hex(12)
    client_secret = "mcs_" + secrets.token_urlsafe(32) if auth_method == "client_secret_post" else None
    secret_hash = _sha256(client_secret) if client_secret else None

    with transaction(root, write=True) as db:
        prune_expired(db, now)
        unlinked = db.execute(
            """SELECT count(*) FROM oauth_clients c
               WHERE NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.oauth_client_id = c.client_id)"""
        ).fetchone()[0]
        if unlinked >= _MAX_UNLINKED_CLIENTS:
            db.execute(
                """DELETE FROM oauth_clients WHERE client_id IN (
                       SELECT c.client_id FROM oauth_clients c
                       WHERE NOT EXISTS (SELECT 1 FROM oauth_grants g WHERE g.oauth_client_id = c.client_id)
                       ORDER BY c.created_at ASC LIMIT 50
                   )"""
            )
        db.execute(
            """INSERT INTO oauth_clients
               (client_id, client_name, redirect_uris, token_endpoint_auth_method, client_secret_hash, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (client_id, client_name, json.dumps(uris), auth_method, secret_hash, now),
        )
        audit.record(
            db,
            action="oauth.register",
            status=201,
            actor="oauth",
            target=client_id,
            detail=f"name={client_name} auth={auth_method}",
            now=now,
        )

    response = {
        "client_id": client_id,
        "client_id_issued_at": now,
        "client_name": client_name,
        "redirect_uris": uris,
        "grant_types": grant_types,
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
    }
    if client_secret is not None:
        response["client_secret"] = client_secret
        response["client_secret_expires_at"] = 0
    return JSONResponse(
        response,
        status_code=201,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _render_consent_page(
    *,
    client_name: str,
    client_id: str,
    redirect_uri: str,
    scope: str,
    form_token: str,
    error: str = "",
) -> HTMLResponse:
    host = urlsplit(redirect_uri).netloc
    display_name = html.escape(client_name or client_id)
    esc_cid = html.escape(client_id)
    esc_host = html.escape(host)
    esc_uri = html.escape(redirect_uri)
    esc_scope = html.escape(scope or "mcp")
    esc_token = html.escape(form_token)
    err_html = f'<p class="err">{html.escape(error)}</p>' if error else ""
    body = f"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bot Transfer · MCP 授权确认</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; display: flex; justify-content: center; align-items: center; min-height: 100vh; box-sizing: border-box; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; max-width: 460px; width: 100%; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,.35); }}
  h1 {{ margin: 0 0 8px; font-size: 20px; color: #f8fafc; }}
  p.sub {{ margin: 0 0 20px; font-size: 14px; color: #94a3b8; line-height: 1.5; }}
  .meta {{ background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: 14px; margin-bottom: 18px; font-size: 13px; line-height: 1.7; word-break: break-all; }}
  .meta b {{ color: #cbd5e1; }}
  label {{ display: block; font-size: 13px; font-weight: 600; margin-bottom: 6px; color: #f1f5f9; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 15px; font-family: ui-monospace, monospace; }}
  .hint {{ font-size: 12px; color: #94a3b8; margin: 8px 0 18px; line-height: 1.5; }}
  .err {{ background: #450a0a; border: 1px solid #b91c1c; color: #fecaca; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin: 0 0 16px; }}
  .actions {{ display: flex; gap: 10px; }}
  button {{ flex: 1; padding: 11px 16px; border-radius: 8px; border: none; font-size: 14px; font-weight: 600; cursor: pointer; }}
  .approve {{ background: #2563eb; color: #fff; }}
  .deny {{ background: #334155; color: #e2e8f0; }}
</style>
</head>
<body>
<main class="card">
  <h1>Bot Transfer · MCP 授权确认</h1>
  <p class="sub">外部 AI 客户端正在申请通过远程 MCP（OAuth 2.1）访问此服务。确认回调目标可信后，输入一次性管理员授权码完成绑定。</p>
  <div class="meta">
    <div><b>申请客户端：</b>{display_name}</div>
    <div><b>客户端 ID：</b><code>{esc_cid}</code></div>
    <div><b>回调域名：</b><code>{esc_host}</code></div>
    <div><b>完整回调：</b><code>{esc_uri}</code></div>
    <div><b>授权范围：</b><code>{esc_scope}</code></div>
  </div>
  {err_html}
  <form method="post" action="/oauth/authorize" autocomplete="off">
    <input type="hidden" name="form_token" value="{esc_token}">
    <label for="code">一次性管理员授权码（btm_...）</label>
    <input id="code" name="approval_code" type="password" placeholder="粘贴管理面板或 cli mcp-approve 生成的授权码" autocomplete="off">
    <p class="hint">授权码在 5 分钟内单次有效，已预先绑定到指定 Bot 身份及其权限范围。连接后可随时在管理面板或 CLI 撤销。</p>
    <div class="actions">
      <button class="approve" type="submit" name="decision" value="approve">批准授权</button>
      <button class="deny" type="submit" name="decision" value="deny" formnovalidate>拒绝</button>
    </div>
  </form>
</main>
</body>
</html>"""
    return HTMLResponse(
        body,
        headers={
            "Cache-Control": "no-store",
            "Pragma": "no-cache",
            "X-Frame-Options": "DENY",
            # Omit form-action so Chromium allows 302 redirects to registered cross-origin OAuth callbacks.
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        },
    )


def authorize_get(
    root: Path,
    origin: str,
    state: OAuthState,
    *,
    client_id: str,
    redirect_uri: str,
    response_type: str,
    code_challenge: str,
    code_challenge_method: str,
    scope: str = "",
    oauth_state: str = "",
    resource: str | None = None,
) -> HTMLResponse | RedirectResponse:
    require_mcp_enabled()
    with transaction(root) as db:
        client = db.execute(
            "SELECT client_id, client_name, redirect_uris FROM oauth_clients WHERE client_id = ?",
            (client_id,),
        ).fetchone()
    if not client:
        raise HTTPException(400, "unknown oauth client_id")
    allowed_uris = json.loads(client["redirect_uris"])
    if redirect_uri not in allowed_uris:
        raise HTTPException(400, "redirect_uri not registered for client")

    def redirect_err(err: str, desc: str) -> RedirectResponse:
        return RedirectResponse(
            _append_query(
                redirect_uri,
                {"error": err, "error_description": desc, "state": oauth_state},
            ),
            status_code=302,
        )

    if response_type != "code":
        return redirect_err("unsupported_response_type", "only response_type=code is supported")
    if code_challenge_method != "S256" or not _PKCE_RE.fullmatch(code_challenge or ""):
        return redirect_err("invalid_request", "PKCE S256 code_challenge is required")
    try:
        norm_resource = _normalize_resource(origin, resource)
    except HTTPException:
        return redirect_err("invalid_target", "unsupported resource indicator")

    clean_scope = " ".join(scope.split())[:120] or "mcp"
    form_payload = {
        "client_id": client_id,
        "client_name": client["client_name"],
        "redirect_uri": redirect_uri,
        "code_challenge": code_challenge,
        "resource": norm_resource,
        "scope": clean_scope,
        "state": oauth_state[:256],
        "exp": int(time.time()) + FORM_TTL,
    }
    return _render_consent_page(
        client_name=client["client_name"],
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=clean_scope,
        form_token=state.sign_form(form_payload),
    )


def authorize_post(
    root: Path,
    state: OAuthState,
    *,
    form_token: str,
    decision: str,
    approval_code: str = "",
) -> HTMLResponse | RedirectResponse:
    require_mcp_enabled()
    payload = state.verify_form(form_token)
    redirect_uri = payload["redirect_uri"]
    oauth_state = payload.get("state", "")
    if decision != "approve":
        return RedirectResponse(
            _append_query(
                redirect_uri,
                {
                    "error": "access_denied",
                    "error_description": "user denied authorization",
                    "state": oauth_state,
                },
            ),
            status_code=302,
        )

    state.check_approval_failures()
    cleaned = approval_code.strip()
    now = int(time.time())
    if not cleaned.startswith("btm_") or len(cleaned) < 20:
        state.record_approval_failure()
        audit.record_standalone(
            root,
            action="oauth.approve_denied",
            status=401,
            actor="unknown",
            target=payload["client_id"],
            detail="invalid approval code format",
        )
        return _render_consent_page(
            client_name=payload["client_name"],
            client_id=payload["client_id"],
            redirect_uri=redirect_uri,
            scope=payload["scope"],
            form_token=form_token,
            error="授权码无效或已过期，请在管理面板或 CLI 重新生成。",
        )

    code_hash = _sha256(cleaned)
    auth_code = "btc_" + secrets.token_urlsafe(32)
    with transaction(root, write=True) as db:
        row = db.execute(
            """SELECT a.id, a.client_id, a.label, c.enabled
               FROM mcp_approvals a JOIN clients c ON c.id = a.client_id
               WHERE a.code_hash = ? AND a.used_at IS NULL AND a.expires_at > ?""",
            (code_hash, now),
        ).fetchone()
        if row is None or not row["enabled"]:
            state.record_approval_failure()
            audit.record(
                db,
                action="oauth.approve_denied",
                status=401,
                actor="unknown",
                target=payload["client_id"],
                detail="unknown, expired, or used approval code",
                now=now,
            )
            return _render_consent_page(
                client_name=payload["client_name"],
                client_id=payload["client_id"],
                redirect_uri=redirect_uri,
                scope=payload["scope"],
                form_token=form_token,
                error="授权码无效、已使用或已过期，请在管理面板或 CLI 重新生成。",
            )
        db.execute(
            "UPDATE mcp_approvals SET used_at = ? WHERE id = ?",
            (now, row["id"]),
        )
        db.execute(
            """INSERT INTO oauth_codes
               (code_hash, oauth_client_id, bt_client_id, redirect_uri, code_challenge,
                resource, scope, label, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                _sha256(auth_code),
                payload["client_id"],
                row["client_id"],
                redirect_uri,
                payload["code_challenge"],
                payload["resource"],
                payload["scope"],
                row["label"],
                now,
                now + CODE_TTL,
            ),
        )
        audit.record(
            db,
            action="oauth.approve",
            status=200,
            actor=row["client_id"],
            target=payload["client_id"],
            detail=f"approval={row['id']} label={row['label']}",
            now=now,
        )

    return RedirectResponse(
        _append_query(redirect_uri, {"code": auth_code, "state": oauth_state}),
        status_code=302,
    )


def _check_oauth_client_auth(
    client_row: sqlite3.Row, client_secret: str | None
) -> bool:
    if client_row["token_endpoint_auth_method"] == "none":
        return True
    if not client_secret or not client_row["client_secret_hash"]:
        return False
    return secrets.compare_digest(
        _sha256(client_secret), client_row["client_secret_hash"]
    )


def _issue_token_pair(
    db: sqlite3.Connection, grant_id: str, now: int
) -> tuple[str, str]:
    access_token = "bto_" + secrets.token_urlsafe(32)
    refresh_token = "btr_" + secrets.token_urlsafe(32)
    db.execute(
        """INSERT INTO oauth_tokens (id, grant_id, token_type, token_hash, created_at, expires_at)
           VALUES (?, ?, 'access', ?, ?, ?)""",
        ("ota_" + secrets.token_hex(10), grant_id, _sha256(access_token), now, now + ACCESS_TTL),
    )
    db.execute(
        """INSERT INTO oauth_tokens (id, grant_id, token_type, token_hash, created_at, expires_at)
           VALUES (?, ?, 'refresh', ?, ?, ?)""",
        ("otr_" + secrets.token_hex(10), grant_id, _sha256(refresh_token), now, now + REFRESH_TTL),
    )
    return access_token, refresh_token


def exchange_token(root: Path, origin: str, params: dict[str, str]) -> JSONResponse:
    require_mcp_enabled()
    grant_type = params.get("grant_type", "")
    client_id = params.get("client_id", "")
    client_secret = params.get("client_secret")
    now = int(time.time())

    if grant_type == "authorization_code":
        code = params.get("code", "")
        redirect_uri = params.get("redirect_uri", "")
        code_verifier = params.get("code_verifier", "")
        resource = params.get("resource")
        if not code or not client_id or not redirect_uri or not _PKCE_RE.fullmatch(code_verifier):
            return _oauth_error("invalid_request", "missing required authorization_code parameters")
        code_hash = _sha256(code)
        with transaction(root, write=True) as db:
            row = db.execute(
                """SELECT oc.*, cl.client_name, cl.token_endpoint_auth_method, cl.client_secret_hash,
                          bc.enabled AS bt_enabled
                   FROM oauth_codes oc
                   JOIN oauth_clients cl ON cl.client_id = oc.oauth_client_id
                   JOIN clients bc ON bc.id = oc.bt_client_id
                   WHERE oc.code_hash = ?""",
                (code_hash,),
            ).fetchone()
            if row is None:
                return _oauth_error("invalid_grant", "unknown authorization code")
            if row["consumed_at"] is not None:
                # Authorization code replay: revoke the issued grant immediately.
                if row["grant_id"]:
                    revoke_grant(
                        db,
                        row["grant_id"],
                        actor=row["bt_client_id"],
                        action="oauth.code_replay_revoke",
                        now=now,
                    )
                return _oauth_error("invalid_grant", "authorization code already used")
            if (
                row["expires_at"] <= now
                or row["oauth_client_id"] != client_id
                or row["redirect_uri"] != redirect_uri
                or not row["bt_enabled"]
            ):
                return _oauth_error("invalid_grant", "authorization code invalid or expired")
            if not _check_oauth_client_auth(row, client_secret):
                return _oauth_error("invalid_client", "client authentication failed", status=401)
            if not secrets.compare_digest(_s256(code_verifier), row["code_challenge"]):
                return _oauth_error("invalid_grant", "PKCE verification failed")
            if resource:
                try:
                    if _normalize_resource(origin, resource) != row["resource"]:
                        return _oauth_error("invalid_target", "resource mismatch")
                except HTTPException:
                    return _oauth_error("invalid_target", "resource mismatch")

            grant_id = "og_" + secrets.token_hex(12)
            db.execute(
                """INSERT INTO oauth_grants
                   (id, oauth_client_id, bt_client_id, client_name, label, resource, scope, created_at, last_used_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    grant_id,
                    row["oauth_client_id"],
                    row["bt_client_id"],
                    row["client_name"],
                    row["label"],
                    row["resource"],
                    row["scope"],
                    now,
                    now,
                ),
            )
            db.execute(
                "UPDATE oauth_codes SET consumed_at = ?, grant_id = ? WHERE code_hash = ?",
                (now, grant_id, code_hash),
            )
            access_token, refresh_token = _issue_token_pair(db, grant_id, now)
            audit.record(
                db,
                action="oauth.token_issue",
                status=200,
                actor=row["bt_client_id"],
                key_id=grant_id,
                target=row["oauth_client_id"],
                now=now,
            )
            scope = row["scope"] or "mcp"
        return JSONResponse(
            {
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_in": ACCESS_TTL,
                "refresh_token": refresh_token,
                "scope": scope,
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    if grant_type == "refresh_token":
        refresh_token = params.get("refresh_token", "")
        resource = params.get("resource")
        if not refresh_token or not refresh_token.startswith("btr_"):
            return _oauth_error("invalid_request", "missing or invalid refresh_token")
        tok_hash = _sha256(refresh_token)
        with transaction(root, write=True) as db:
            row = db.execute(
                """SELECT t.id AS tok_id, t.grant_id, t.expires_at, t.revoked_at AS tok_revoked,
                          g.oauth_client_id, g.bt_client_id, g.resource, g.scope, g.revoked_at AS grant_revoked,
                          cl.token_endpoint_auth_method, cl.client_secret_hash,
                          bc.enabled AS bt_enabled
                   FROM oauth_tokens t
                   JOIN oauth_grants g ON g.id = t.grant_id
                   JOIN oauth_clients cl ON cl.client_id = g.oauth_client_id
                   JOIN clients bc ON bc.id = g.bt_client_id
                   WHERE t.token_hash = ? AND t.token_type = 'refresh'""",
                (tok_hash,),
            ).fetchone()
            if row is None:
                return _oauth_error("invalid_grant", "unknown refresh token")
            if client_id and row["oauth_client_id"] != client_id:
                return _oauth_error("invalid_grant", "client_id mismatch")
            if not _check_oauth_client_auth(row, client_secret):
                return _oauth_error("invalid_client", "client authentication failed", status=401)
            if row["tok_revoked"] is not None or row["grant_revoked"] is not None:
                # Refresh token reuse detection: revoke the entire grant family.
                revoke_grant(
                    db,
                    row["grant_id"],
                    actor=row["bt_client_id"],
                    action="oauth.refresh_reuse_revoke",
                    now=now,
                )
                return _oauth_error("invalid_grant", "refresh token revoked")
            if row["expires_at"] <= now or not row["bt_enabled"]:
                return _oauth_error("invalid_grant", "refresh token expired or client disabled")
            if resource:
                try:
                    if _normalize_resource(origin, resource) != row["resource"]:
                        return _oauth_error("invalid_target", "resource mismatch")
                except HTTPException:
                    return _oauth_error("invalid_target", "resource mismatch")

            db.execute(
                "UPDATE oauth_tokens SET revoked_at = ? WHERE id = ?",
                (now, row["tok_id"]),
            )
            db.execute(
                "UPDATE oauth_grants SET last_used_at = ? WHERE id = ?",
                (now, row["grant_id"]),
            )
            new_access, new_refresh = _issue_token_pair(db, row["grant_id"], now)
            audit.record(
                db,
                action="oauth.token_refresh",
                status=200,
                actor=row["bt_client_id"],
                key_id=row["grant_id"],
                target=row["oauth_client_id"],
                now=now,
            )
            scope = row["scope"] or "mcp"
        return JSONResponse(
            {
                "access_token": new_access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TTL,
                "refresh_token": new_refresh,
                "scope": scope,
            },
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    return _oauth_error("unsupported_grant_type", "supported: authorization_code, refresh_token")


def revoke_token(root: Path, token: str) -> JSONResponse:
    require_mcp_enabled()
    if token and token.startswith(("bto_", "btr_")):
        now = int(time.time())
        with transaction(root, write=True) as db:
            row = db.execute(
                "SELECT grant_id FROM oauth_tokens WHERE token_hash = ?",
                (_sha256(token),),
            ).fetchone()
            if row is not None:
                revoke_grant(
                    db,
                    row["grant_id"],
                    actor="oauth",
                    action="oauth.revoke",
                    now=now,
                )
    return JSONResponse({"ok": True}, status_code=200)


def authenticate_mcp_token(
    root: Path, origin: str, token: str
) -> Identity:
    require_mcp_enabled()
    expected = resource_url(origin)
    if token.startswith("bto_"):
        now = int(time.time())
        with transaction(root) as db:
            row = db.execute(
                """SELECT g.id AS grant_id, g.bt_client_id, g.last_used_at
                   FROM oauth_tokens t
                   JOIN oauth_grants g ON g.id = t.grant_id
                   JOIN clients c ON c.id = g.bt_client_id
                   WHERE t.token_hash = ?
                     AND t.token_type = 'access'
                     AND t.revoked_at IS NULL
                     AND t.expires_at > ?
                     AND g.revoked_at IS NULL
                     AND g.resource = ?
                     AND c.enabled = 1""",
                (_sha256(token), now, expected),
            ).fetchone()
        if row is None:
            raise HTTPException(
                401,
                "invalid or expired access token",
                headers={"WWW-Authenticate": www_authenticate_header(origin, "invalid_token")},
            )
        if row["last_used_at"] is None or now - row["last_used_at"] >= 60:
            with transaction(root, write=True) as db:
                db.execute(
                    "UPDATE oauth_grants SET last_used_at = ? WHERE id = ?",
                    (now, row["grant_id"]),
                )
        return Identity(row["bt_client_id"], row["grant_id"], row["grant_id"])

    if token.startswith("bt_"):
        with transaction(root) as db:
            try:
                return authenticate(db, token)
            except HTTPException as exc:
                raise HTTPException(
                    401,
                    "invalid credentials",
                    headers={"WWW-Authenticate": www_authenticate_header(origin, "invalid_token")},
                ) from exc

    raise HTTPException(
        401,
        "invalid credentials",
        headers={"WWW-Authenticate": www_authenticate_header(origin, "invalid_token")},
    )
