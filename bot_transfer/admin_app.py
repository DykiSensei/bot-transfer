"""Isolated Admin API & SPA host. Bind strictly to loopback or private network."""

import hashlib
import os
import secrets
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import Field

from . import audit, maintenance, oauth
from .admin_security import Sessions
from .commits import admin_restore_trash, rollback_space, run_gc
from .crypto import key_fingerprint, load_master_key
from .db import data_root, initialize, transaction
from .models import FilePath, Identifier, Input, Prefix, Revision, SpaceId
from .pressure import content_lock
from .quotas import compute_client_usage, compute_space_usage

_bearer = HTTPBearer(auto_error=False)
_STATIC_DIR = Path(__file__).parent / "static" / "admin"


def _load_admin_token(explicit: str | None) -> str:
    if explicit is not None:
        token = explicit.strip()
    elif path := os.getenv("BOT_TRANSFER_ADMIN_TOKEN_FILE"):
        token = Path(path).read_text(encoding="utf-8").strip()
    else:
        token = os.getenv("BOT_TRANSFER_ADMIN_TOKEN", "").strip()
    if len(token) < 16:
        raise RuntimeError(
            "BOT_TRANSFER_ADMIN_TOKEN (or _FILE) must be set to at least 16 characters"
        )
    return token


class CreateId(Input):
    id: Identifier


class QuotaUpdate(Input):
    quota_bytes: int | None = Field(None, ge=0)


class SpaceQuotaUpdate(Input):
    space: SpaceId
    quota_bytes: int | None = Field(None, ge=0)


class GrantInput(Input):
    client: Identifier
    space: SpaceId
    mode: Literal["read", "write"]
    prefix: Prefix = ""
    ttl_seconds: int | None = Field(None, ge=1)


class RevokeInput(Input):
    client: Identifier
    space: SpaceId
    prefix: Prefix = ""
    all: bool = False


class PinInput(Input):
    space: SpaceId
    revision: Revision
    pinned: bool


class RollbackInput(Input):
    space: SpaceId
    revision: Revision
    message: str | None = Field(None, min_length=1, max_length=500)


class TrashRestoreInput(Input):
    space: SpaceId
    trash_id: str = Field(min_length=1, max_length=128)
    target_path: FilePath | None = None
    overwrite: bool = False


class TrashPurgeInput(Input):
    space: SpaceId
    mode: Literal["id", "expired", "all"]
    trash_id: str | None = Field(None, min_length=1, max_length=128)


class McpApprovalInput(Input):
    client: Identifier
    label: str = Field("", max_length=80)
    ttl_seconds: int = Field(300, ge=30, le=3600)


def _issue_client_key(db: sqlite3.Connection, client: str, now: int) -> tuple[str, str]:
    secret = "bt_" + secrets.token_urlsafe(32)
    key_id = "key_" + secrets.token_hex(12)
    db.execute(
        "INSERT INTO api_keys (id, client_id, key_hash, created_at) VALUES (?, ?, ?, ?)",
        (key_id, client, hashlib.sha256(secret.encode()).hexdigest(), now),
    )
    return key_id, secret


def create_admin_app(
    root: Path | None = None, admin_token: str | None = None
) -> FastAPI:
    root = root or data_root()
    sessions = Sessions(lambda: _load_admin_token(admin_token))
    load_master_key()
    initialize(root)

    app = FastAPI(
        title="Bot Transfer Admin",
        version="5.0.0",
        docs_url=None,
        redoc_url=None,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
        )
        return response

    def denied(exc):
        audit.record_standalone(
            root,
            action="admin.auth_denied",
            status=exc.status_code,
            actor="unknown",
            detail="admin authentication or confirmation failed",
        )

    @app.post("/admin/api/session")
    def login(auth: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]):
        try:
            result = sessions.login(auth.credentials if auth else "")
        except HTTPException as exc:
            denied(exc)
            raise
        audit.record_standalone(root, action="admin.login", status=200, actor="admin")
        return result

    def require_admin(
        request: Request,
        auth: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> bytes:
        try:
            path = request.scope["route"].path.removeprefix("/admin/api")
            return sessions.verify(
                auth.credentials if auth else "",
                path,
                request.headers.get("X-Admin-Confirm", ""),
            )
        except HTTPException as exc:
            denied(exc)
            raise

    Admin = Annotated[bytes, Depends(require_admin)]

    @app.post("/admin/api/logout")
    def logout(sid: Admin):
        sessions.logout(sid)
        return {"ok": True}

    @app.post("/admin/api/confirm")
    def confirm(sid: Admin, path: str):
        return sessions.challenge(sid, path)

    @app.get("/admin/api/storage")
    def storage(_: Admin):
        return maintenance.status(root)

    @app.post("/admin/api/storage/preview")
    def preview(_: Admin):
        if maintenance.check(root, force_preview=True) is None:
            raise HTTPException(409, "maintenance in progress")
        return maintenance.status(root)

    @app.post("/admin/api/storage/policy")
    def change_policy(body: maintenance.Policy, _: Admin):
        with transaction(root, write=True) as db:
            maintenance.save(db, "policy", body.model_dump())
            maintenance.save(db, "due", int(time.time()) + body.minutes * 60)
            audit.record(
                db,
                action="admin.storage_policy",
                status=200,
                actor="admin",
                detail=body.model_dump_json(),
            )
        return maintenance.status(root)

    @app.get("/admin/api/overview")
    def overview(_: Admin):
        master = load_master_key()
        with transaction(root) as db:
            now = int(time.time())
            clients_total = db.execute("SELECT count(*) FROM clients").fetchone()[0]
            clients_enabled = db.execute(
                "SELECT count(*) FROM clients WHERE enabled = 1"
            ).fetchone()[0]
            keys_active = db.execute(
                "SELECT count(*) FROM api_keys k JOIN clients c ON c.id=k.client_id WHERE k.revoked_at IS NULL AND c.enabled = 1"
            ).fetchone()[0]
            spaces_total = db.execute("SELECT count(*) FROM spaces").fetchone()[0]
            obj_total = db.execute("SELECT count(*) FROM online_objects").fetchone()[0]
            obj_encrypted = db.execute(
                "SELECT count(*) FROM online_objects WHERE encrypted = 1"
            ).fetchone()[0]
            total_bytes = db.execute(
                "SELECT coalesce(sum(size), 0) FROM online_objects"
            ).fetchone()[0]
            active_trash = db.execute(
                "SELECT count(*) FROM trash WHERE restored_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()[0]
            recent_audit = audit.query_events(db, limit=12)
            alert_count = len(maintenance.active_alerts(db, now))
        return {
            "clients_total": clients_total,
            "clients_enabled": clients_enabled,
            "keys_active": keys_active,
            "spaces_total": spaces_total,
            "objects_total": obj_total,
            "objects_encrypted": obj_encrypted,
            "total_bytes": total_bytes,
            "active_trash": active_trash,
            "encryption_active": master is not None,
            "master_key_fingerprint": key_fingerprint(master) if master else None,
            "recent_audit": recent_audit,
            "alert_count": alert_count,
        }

    @app.get("/admin/api/clients")
    def list_clients(_: Admin):
        with transaction(root) as db:
            now = int(time.time())
            rows = db.execute(
                "SELECT id, enabled, quota_bytes FROM clients ORDER BY id"
            ).fetchall()
            result = []
            for r in rows:
                cid = r["id"]
                used, _ = compute_client_usage(db, cid, now)
                keys = [
                    {
                        "id": k["id"],
                        "created_at": k["created_at"],
                        "revoked_at": k["revoked_at"],
                        "status": (
                            "revoked"
                            if k["revoked_at"] is not None
                            else ("active" if r["enabled"] else "disabled")
                        ),
                    }
                    for k in db.execute(
                        "SELECT id, created_at, revoked_at FROM api_keys WHERE client_id = ? ORDER BY rowid",
                        (cid,),
                    ).fetchall()
                ]
                grants = [
                    {
                        "space": g["space_id"],
                        "prefix": g["prefix"],
                        "mode": "write" if g["can_write"] else "read",
                        "expires_at": g["expires_at"],
                        "active": g["expires_at"] is None or g["expires_at"] > now,
                    }
                    for g in db.execute(
                        "SELECT space_id, prefix, can_write, expires_at FROM grants WHERE client_id = ? ORDER BY space_id, prefix",
                        (cid,),
                    ).fetchall()
                ]
                result.append(
                    {
                        "id": cid,
                        "enabled": bool(r["enabled"]),
                        "quota_bytes": r["quota_bytes"],
                        "used_bytes": used,
                        "keys": keys,
                        "grants": grants,
                    }
                )
        return {"clients": result}

    @app.post("/admin/api/clients")
    def create_client(body: CreateId, _: Admin):
        now = int(time.time())
        try:
            with transaction(root, write=True) as db:
                db.execute("INSERT INTO clients (id) VALUES (?)", (body.id,))
                priv = f"private/{body.id}"
                db.execute(
                    "INSERT INTO spaces (id, kind, owner_client_id, head) VALUES (?, 'private', ?, 0)",
                    (priv, body.id),
                )
                db.execute(
                    "INSERT INTO revisions (space_id, revision, created_at) VALUES (?, 0, ?)",
                    (priv, now),
                )
                db.execute(
                    "INSERT INTO grants (client_id, space_id, prefix, can_write, expires_at) VALUES (?, ?, '', 1, NULL)",
                    (body.id, priv),
                )
                key_id, secret = _issue_client_key(db, body.id, now)
                audit.record(
                    db,
                    action="admin.client_add",
                    status=200,
                    actor="admin",
                    key_id=key_id,
                    target=body.id,
                    now=now,
                )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "client already exists") from exc
        return {"id": body.id, "key_id": key_id, "secret": secret}

    @app.post("/admin/api/clients/{client}/enable")
    def enable_client(client: Identifier, _: Admin):
        with transaction(root, write=True) as db:
            changed = db.execute(
                "UPDATE clients SET enabled = 1 WHERE id = ?", (client,)
            )
            if not changed.rowcount:
                raise HTTPException(404, "client not found")
            audit.record(
                db,
                action="admin.client_enable",
                status=200,
                actor="admin",
                target=client,
            )
        return {"id": client, "enabled": True}

    @app.post("/admin/api/clients/{client}/disable")
    def disable_client(client: Identifier, _: Admin):
        with transaction(root, write=True) as db:
            changed = db.execute(
                "UPDATE clients SET enabled = 0 WHERE id = ?", (client,)
            )
            if not changed.rowcount:
                raise HTTPException(404, "client not found")
            audit.record(
                db,
                action="admin.client_disable",
                status=200,
                actor="admin",
                target=client,
            )
        return {"id": client, "enabled": False}

    @app.post("/admin/api/clients/{client}/keys")
    def issue_key(client: Identifier, _: Admin):
        now = int(time.time())
        with transaction(root, write=True) as db:
            row = db.execute(
                "SELECT enabled FROM clients WHERE id = ?", (client,)
            ).fetchone()
            if not row:
                raise HTTPException(404, "client not found")
            if not row["enabled"]:
                raise HTTPException(409, "client disabled")
            key_id, secret = _issue_client_key(db, client, now)
            audit.record(
                db,
                action="admin.key_issue",
                status=200,
                actor="admin",
                key_id=key_id,
                target=client,
                now=now,
            )
        return {"client": client, "key_id": key_id, "secret": secret}

    @app.post("/admin/api/keys/{key_id}/revoke")
    def revoke_key(key_id: str, _: Admin):
        now = int(time.time())
        with transaction(root, write=True) as db:
            changed = db.execute(
                "UPDATE api_keys SET revoked_at = coalesce(revoked_at, ?) WHERE id = ?",
                (now, key_id),
            )
            if not changed.rowcount:
                raise HTTPException(404, "key not found")
            audit.record(
                db,
                action="admin.key_revoke",
                status=200,
                actor="admin",
                key_id=key_id,
                now=now,
            )
        return {"key_id": key_id, "revoked": True}

    @app.post("/admin/api/clients/{client}/quota")
    def set_client_quota(client: Identifier, body: QuotaUpdate, _: Admin):
        with transaction(root, write=True) as db:
            changed = db.execute(
                "UPDATE clients SET quota_bytes = ? WHERE id = ?",
                (body.quota_bytes, client),
            )
            if not changed.rowcount:
                raise HTTPException(404, "client not found")
            audit.record(
                db,
                action="admin.client_quota_set",
                status=200,
                actor="admin",
                target=client,
                detail=f"quota_bytes={body.quota_bytes}",
            )
        return {"client": client, "quota_bytes": body.quota_bytes}

    @app.get("/admin/api/spaces")
    def list_spaces(_: Admin):
        with transaction(root) as db:
            now = int(time.time())
            rows = db.execute(
                "SELECT id, kind, owner_client_id, head FROM spaces ORDER BY id"
            ).fetchall()
            items = []
            for r in rows:
                sid = r["id"]
                usage = asdict(compute_space_usage(db, sid, now))
                rev_count = db.execute(
                    "SELECT count(*) FROM revisions WHERE space_id = ?", (sid,)
                ).fetchone()[0]
                grants = [
                    {
                        "client": g["client_id"],
                        "prefix": g["prefix"],
                        "mode": "write" if g["can_write"] else "read",
                        "expires_at": g["expires_at"],
                        "active": g["expires_at"] is None or g["expires_at"] > now,
                    }
                    for g in db.execute(
                        "SELECT client_id, prefix, can_write, expires_at FROM grants WHERE space_id = ? ORDER BY client_id, prefix",
                        (sid,),
                    ).fetchall()
                ]
                items.append(
                    {
                        "id": sid,
                        "kind": r["kind"],
                        "owner": r["owner_client_id"],
                        "head": r["head"],
                        "revisions_count": rev_count,
                        "usage": usage,
                        "grants": grants,
                    }
                )
        return {"spaces": items}

    @app.post("/admin/api/projects")
    def create_project(body: CreateId, _: Admin):
        now = int(time.time())
        space_id = f"projects/{body.id}"
        try:
            with transaction(root, write=True) as db:
                db.execute(
                    "INSERT INTO spaces (id, kind, owner_client_id, head) VALUES (?, 'project', NULL, 0)",
                    (space_id,),
                )
                db.execute(
                    "INSERT INTO revisions (space_id, revision, created_at) VALUES (?, 0, ?)",
                    (space_id, now),
                )
                audit.record(
                    db,
                    action="admin.project_add",
                    status=200,
                    actor="admin",
                    space_id=space_id,
                    now=now,
                )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "project already exists") from exc
        return {"space": space_id, "revision": 0}

    @app.post("/admin/api/spaces/quota")
    def set_space_quota(body: SpaceQuotaUpdate, _: Admin):
        with transaction(root, write=True) as db:
            changed = db.execute(
                "UPDATE spaces SET quota_bytes = ? WHERE id = ?",
                (body.quota_bytes, body.space),
            )
            if not changed.rowcount:
                raise HTTPException(404, "space not found")
            audit.record(
                db,
                action="admin.quota_set",
                status=200,
                actor="admin",
                space_id=body.space,
                detail=f"quota_bytes={body.quota_bytes}",
            )
        return {"space": body.space, "quota_bytes": body.quota_bytes}

    @app.post("/admin/api/grants")
    def upsert_grant(body: GrantInput, _: Admin):
        now = int(time.time())
        expires_at = now + body.ttl_seconds if body.ttl_seconds is not None else None
        try:
            with transaction(root, write=True) as db:
                db.execute(
                    """INSERT INTO grants (client_id, space_id, prefix, can_write, expires_at)
                       VALUES (?, ?, ?, ?, ?)
                       ON CONFLICT(client_id, space_id, prefix) DO UPDATE
                       SET can_write = excluded.can_write, expires_at = excluded.expires_at""",
                    (
                        body.client,
                        body.space,
                        body.prefix,
                        1 if body.mode == "write" else 0,
                        expires_at,
                    ),
                )
                audit.record(
                    db,
                    action="admin.grant",
                    status=200,
                    actor="admin",
                    space_id=body.space,
                    target=body.client,
                    detail=f"prefix={body.prefix or '*'} mode={body.mode} exp={expires_at}",
                    now=now,
                )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(404, "unknown client or space") from exc
        return {"ok": True, "expires_at": expires_at}

    @app.post("/admin/api/grants/revoke")
    def revoke_grant(body: RevokeInput, _: Admin):
        with transaction(root, write=True) as db:
            if body.all:
                changed = db.execute(
                    "DELETE FROM grants WHERE client_id = ? AND space_id = ?",
                    (body.client, body.space),
                )
            else:
                changed = db.execute(
                    "DELETE FROM grants WHERE client_id = ? AND space_id = ? AND prefix = ?",
                    (body.client, body.space, body.prefix),
                )
            if not changed.rowcount:
                raise HTTPException(404, "grant not found")
            audit.record(
                db,
                action="admin.revoke",
                status=200,
                actor="admin",
                space_id=body.space,
                target=body.client,
                detail=f"prefix={'*' if body.all else (body.prefix or '*')}",
            )
        return {"ok": True}

    @app.get("/admin/api/spaces/revisions")
    def space_revisions(
        _: Admin,
        space: SpaceId,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ):
        with transaction(root) as db:
            sp = db.execute("SELECT head FROM spaces WHERE id = ?", (space,)).fetchone()
            if not sp:
                raise HTTPException(404, "space not found")
            rows = db.execute(
                """SELECT revision, author, message, created_at, pinned, base_revision
                   FROM revisions WHERE space_id = ? ORDER BY revision DESC LIMIT ?""",
                (space, limit),
            ).fetchall()
        return {
            "space": space,
            "head": sp["head"],
            "revisions": [
                {
                    "revision": r["revision"],
                    "author": r["author"],
                    "message": r["message"],
                    "created_at": r["created_at"],
                    "pinned": bool(r["pinned"]),
                    "base_revision": r["base_revision"],
                }
                for r in rows
            ],
        }

    @app.post("/admin/api/spaces/pin")
    def pin_revision(body: PinInput, _: Admin):
        with transaction(root, write=True) as db:
            changed = db.execute(
                "UPDATE revisions SET pinned = ? WHERE space_id = ? AND revision = ?",
                (1 if body.pinned else 0, body.space, body.revision),
            )
            if not changed.rowcount:
                raise HTTPException(404, "revision not found")
            audit.record(
                db,
                action="admin.revision_pin" if body.pinned else "admin.revision_unpin",
                status=200,
                actor="admin",
                space_id=body.space,
                revision=body.revision,
            )
        return {"ok": True}

    @app.post("/admin/api/spaces/rollback")
    def rollback(body: RollbackInput, _: Admin):
        with transaction(root, write=True) as db:
            try:
                new_rev = rollback_space(db, body.space, body.revision, body.message)
            except ValueError as exc:
                raise HTTPException(404, str(exc)) from exc
        return {"space": body.space, "revision": new_rev}

    @app.get("/admin/api/spaces/trash")
    def space_trash(_: Admin, space: SpaceId):
        with transaction(root) as db:
            if not db.execute("SELECT 1 FROM spaces WHERE id = ?", (space,)).fetchone():
                raise HTTPException(404, "space not found")
            now = int(time.time())
            rows = db.execute(
                """SELECT t.id, t.path, o.size, t.sha256, t.deleted_by,
                          t.source_revision, t.deleted_in_revision, t.deleted_at, t.expires_at
                   FROM trash t JOIN objects o USING(sha256)
                   WHERE t.space_id = ? AND t.restored_at IS NULL AND t.expires_at > ?
                   ORDER BY t.deleted_at DESC, t.id ASC""",
                (space, now),
            ).fetchall()
        return {"space": space, "items": [dict(r) for r in rows]}

    @app.post("/admin/api/spaces/trash/restore")
    def trash_restore(body: TrashRestoreInput, _: Admin):
        with transaction(root, write=True) as db:
            try:
                new_rev = admin_restore_trash(
                    db, body.space, body.trash_id, body.target_path, body.overwrite
                )
            except ValueError as exc:
                msg = str(exc)
                code = 409 if "exists" in msg or "blocks" in msg else 404
                raise HTTPException(code, msg) from exc
        return {"space": body.space, "revision": new_rev}

    @app.post("/admin/api/spaces/trash/purge")
    def trash_purge(body: TrashPurgeInput, _: Admin):
        now = int(time.time())
        with transaction(root, write=True) as db:
            if not db.execute(
                "SELECT 1 FROM spaces WHERE id = ?", (body.space,)
            ).fetchone():
                raise HTTPException(404, "space not found")
            if body.mode == "id":
                if not body.trash_id:
                    raise HTTPException(422, "trash_id required")
                changed = db.execute(
                    "DELETE FROM trash WHERE space_id = ? AND id = ?",
                    (body.space, body.trash_id),
                )
                if not changed.rowcount:
                    raise HTTPException(404, "trash item not found")
                target = body.trash_id
            elif body.mode == "expired":
                db.execute(
                    "DELETE FROM trash WHERE space_id = ? AND expires_at <= ?",
                    (body.space, now),
                )
                target = "expired"
            else:
                db.execute("DELETE FROM trash WHERE space_id = ?", (body.space,))
                target = "all"
            audit.record(
                db,
                action="admin.trash_purge",
                status=200,
                actor="admin",
                space_id=body.space,
                target=target,
                now=now,
            )
        return {"ok": True}

    @app.post("/admin/api/gc")
    def trigger_gc(_: Admin):
        try:
            with content_lock(root, exclusive=True):
                stats = run_gc(root)
        except RuntimeError as exc:
            raise HTTPException(409, "正在传输或备份，请稍后重试") from exc
        with transaction(root, write=True) as db:
            audit.record(
                db,
                action="admin.gc",
                status=200,
                actor="admin",
                detail=f"pruned_revs={stats.pruned_revisions} deleted_objs={stats.deleted_objects}",
            )
        return asdict(stats)

    @app.get("/admin/api/audit")
    def list_audit(
        _: Admin,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        actor: str | None = None,
        space: SpaceId | None = None,
        action: str | None = None,
    ):
        with transaction(root) as db:
            events = audit.query_events(
                db,
                limit=limit,
                actor=actor or None,
                space_id=space,
                action=action or None,
            )
        return {"events": events}

    @app.get("/admin/api/mcp")
    def mcp_status(_: Admin):
        with transaction(root) as db:
            now = int(time.time())
            return {
                "enabled": oauth.mcp_enabled(),
                "approvals": oauth.list_approvals(db, now),
                "grants": oauth.list_grants(db),
            }

    @app.post("/admin/api/mcp/approvals")
    def create_mcp_approval(body: McpApprovalInput, _: Admin):
        try:
            with transaction(root, write=True) as db:
                return oauth.create_approval(
                    db, body.client, label=body.label, ttl=body.ttl_seconds
                )
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/admin/api/mcp/grants/{grant_id}/revoke")
    def revoke_mcp_grant(grant_id: str, _: Admin):
        with transaction(root, write=True) as db:
            if not oauth.revoke_grant(db, grant_id):
                raise HTTPException(404, "unknown MCP grant ID")
        return {"ok": True}

    # Serve compiled Vue 3 + TypeScript SPA when present.
    if _STATIC_DIR.exists() and (_STATIC_DIR / "index.html").exists():
        assets_dir = _STATIC_DIR / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="admin-assets")

        @app.get("/")
        def spa_index():
            return FileResponse(_STATIC_DIR / "index.html", media_type="text/html")
    else:

        @app.get("/")
        def no_spa():
            return JSONResponse(
                {"service": "Bot Transfer Admin API", "ui_built": False}
            )

    return app
