"""Reject unauthorized posts before parsing uploads. Limit streamed bodies too."""

import asyncio
import hashlib
import time
from collections import Counter, deque
from contextlib import nullcontext
from pathlib import Path
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import archive, audit, oauth, uploads
from .access import Identity, authenticate
from .db import transaction
from .pressure import ContentBusy, content_lock
from .quotas import limit as configured
from .storage import MAX_CHUNK_SIZE, MAX_FILE, MIB

bearer = HTTPBearer(auto_error=False)


def credential(
    auth: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> str:
    if auth is None:
        raise HTTPException(
            401, "missing credentials", headers={"WWW-Authenticate": "Bearer"}
        )
    return auth.credentials


Key = Annotated[str, Depends(credential)]


def _verify(root: Path, path: str, key: str, origin: str = "") -> Identity:
    if path == "/mcp":
        return oauth.authenticate_mcp_token(root, origin, key)
    if path.startswith("/api/archive/"):
        archive.authorize(key)
        return Identity(archive.ACTOR, "archive")
    if path.startswith("/u/"):
        parts = path.split("/", 3)
        token = parts[2] if len(parts) > 2 else ""
        who, _ = uploads.resolve_upload_ticket(root, token)
        return who
    with transaction(root) as db:
        if path.startswith("/d/"):
            row = db.execute(
                """SELECT coalesce(k.client_id, og.bt_client_id) AS client_id,
                          coalesce(t.key_id, t.oauth_grant_id) AS key_id,
                          t.oauth_grant_id
                   FROM tickets t
                   LEFT JOIN api_keys k ON k.id=t.key_id AND k.revoked_at IS NULL
                   LEFT JOIN oauth_grants og ON og.id=t.oauth_grant_id AND og.revoked_at IS NULL
                   WHERE t.token_hash=? AND t.expires_at>?
                     AND ((t.key_id IS NOT NULL AND k.id IS NOT NULL)
                          OR (t.oauth_grant_id IS NOT NULL AND og.id IS NOT NULL))""",
                (hashlib.sha256(path[3:].encode()).hexdigest(), int(time.time())),
            ).fetchone()
            if not row:
                raise HTTPException(404, "ticket not found")
            return Identity(row["client_id"], row["key_id"], row["oauth_grant_id"])
        return authenticate(db, key)


class Budget:
    """Per API process. All counters mutate on the event loop before any await."""

    def __init__(self):
        self.rate = configured("REQUEST_RATE", 5)
        self.burst = configured("REQUEST_BURST", 60)
        self.tokens = {}
        self.next_bytes = {}
        self.server_bps = configured("DOWNLOAD_MIB_PER_SEC", 64) * MIB
        self.worker_bps = configured("ARCHIVE_MIB_PER_SEC", 64) * MIB
        self.histories = {}
        self.active = Counter()
        self.global_active = Counter()
        self.limits = {"upload": 2, "download": 3, "zip": 1, "bundle": 2, "archive": 2}

    def acquire(self, actor, kind):
        now = time.monotonic()
        tokens, last = self.tokens.get(actor, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)

        def busy(wait=1):
            raise HTTPException(
                429, "request budget exceeded", headers={"Retry-After": str(wait)}
            )

        if tokens < 1:
            busy()
        self.tokens[actor] = (tokens - 1, now)
        if kind == "history":
            recent = self.histories.setdefault(actor, deque())
            while recent and recent[0] <= now - 60:
                recent.popleft()
            if len(recent) >= 30:
                busy(int(recent[0] + 60 - now) + 1)
            recent.append(now)
        if self.active[actor, kind] >= self.limits.get(kind, 8):
            busy()
        if (
            kind in ("zip", "bundle")
            and self.global_active["zip"] + self.global_active["bundle"] >= 3
        ):
            busy()
        if kind in ("upload", "download") and self.global_active[kind] >= 8:
            busy()
        self.active[actor, kind] += 1
        self.global_active[kind] += 1

    async def pace(self, identity, size):
        now = time.monotonic()
        rate = self.worker_bps if identity[0] == "worker" else self.server_bps
        scheduled = max(now, self.next_bytes.get(identity, 0))
        self.next_bytes[identity] = scheduled + size / rate
        if scheduled > now:
            await asyncio.sleep(scheduled - now)

    def release(self, actor, kind):
        self.active[actor, kind] -= 1
        self.global_active[kind] -= 1


def category(path):
    if path.startswith("/api/archive/"):
        return "archive"
    if path.startswith(("/api/upload", "/u/")):
        return "upload"
    if "/files/" in path or path.startswith("/d/"):
        return "download"
    return {
        "archive.zip": "zip",
        "bundle.txt": "bundle",
        "history.json": "history",
    }.get(path.rsplit("/", 1)[-1], "ordinary")


_PUBLIC_GET_PATHS = {
    "/skill.md",
    "/openapi.json",
    "/",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/oauth/authorize",
}
_PUBLIC_POST_PATHS = {
    "/oauth/authorize",
    "/oauth/register",
    "/oauth/token",
    "/oauth/revoke",
}


class RequestGuard:
    def __init__(self, app: ASGIApp, root: Path, origin: str = ""):
        self.app = app
        self.root = root
        self.origin = origin
        self.budget = Budget()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope["path"]
        kind = category(path)
        actor = None
        acquired = False
        status = 500

        async def respond(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "private, no-store"
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
            if (
                acquired
                and message["type"] == "http.response.body"
                and message.get("body")
            ):
                await self.budget.pace(identity, len(message["body"]))
            await send(message)

        post = scope["method"] == "POST"
        if not post and path in _PUBLIC_GET_PATHS:
            await self.app(scope, receive, respond)
            return
        if post and path in _PUBLIC_POST_PATHS:
            remaining = 65536
            length = Headers(scope=scope).get("content-length")
            if length is not None:
                if not length.isascii() or not length.isdigit() or len(length) > 20:
                    await JSONResponse({"detail": "invalid length"}, status_code=400)(
                        scope, receive, respond
                    )
                    return
                if int(length) > remaining:
                    await JSONResponse({"detail": "body too large"}, status_code=413)(
                        scope, receive, respond
                    )
                    return

            async def limited_oauth() -> Message:
                nonlocal remaining
                message = await receive()
                remaining -= len(message.get("body", b""))
                if remaining < 0:
                    raise HTTPException(413, "body too large")
                return message

            await self.app(scope, limited_oauth, respond)
            return
        try:
            try:
                if path == "/mcp" and not oauth.mcp_enabled():
                    raise HTTPException(404, "mcp disabled")
                if path == "/mcp":
                    auth = await bearer(Request(scope))
                    if auth is None:
                        raise HTTPException(
                            401,
                            "missing credentials",
                            headers={
                                "WWW-Authenticate": oauth.www_authenticate_header(
                                    self.origin
                                )
                            },
                        )
                    key = auth.credentials
                else:
                    key = (
                        ""
                        if path.startswith(("/d/", "/u/"))
                        else credential(await bearer(Request(scope)))
                    )
                actor = await run_in_threadpool(
                    _verify, self.root, path, key, self.origin
                )
                if path == "/mcp":
                    scope.setdefault("state", {})["mcp_identity"] = actor
                identity = ("worker" if kind == "archive" else "bot", actor.client)
                self.budget.acquire(identity, kind)
                acquired = True
                remaining = MIB
                if post:
                    if path == "/api/upload" or (
                        path.startswith("/u/") and path.count("/") == 2
                    ):
                        remaining = MAX_FILE + MIB
                    elif (
                        path.startswith(("/api/uploads/", "/u/"))
                        and "/parts/" in path
                    ):
                        remaining = MAX_CHUNK_SIZE
                    length = Headers(scope=scope).get("content-length")
                    if length is not None:
                        if (
                            not length.isascii()
                            or not length.isdigit()
                            or len(length) > 20
                        ):
                            raise HTTPException(400, "invalid length")
                        if int(length) > remaining:
                            raise HTTPException(413, "body too large")
            except HTTPException as exc:
                await JSONResponse(
                    {"detail": exc.detail},
                    status_code=exc.status_code,
                    headers=exc.headers,
                )(scope, receive, respond)
                return

            async def limited() -> Message:
                nonlocal remaining
                message = await receive()
                remaining -= len(message.get("body", b""))
                if remaining < 0:
                    raise HTTPException(413, "body too large")
                return message

            locked = (
                kind in ("download", "zip", "bundle", "upload")
                or path == "/api/archive/object"
            )
            try:
                with content_lock(self.root, timeout=0) if locked else nullcontext():
                    await self.app(scope, limited if post else receive, respond)
            except ContentBusy:
                await JSONResponse(
                    {"detail": "storage maintenance in progress"},
                    status_code=503,
                    headers={"Retry-After": "5"},
                )(scope, receive, respond)
        finally:
            if acquired:
                self.budget.release(identity, kind)
            route = getattr(scope.get("route"), "path", None)
            if status >= 400 or (
                not post and kind not in ("download", "zip", "bundle")
            ):
                action = {
                    401: "auth.denied",
                    403: "access.denied",
                    429: "rate.denied",
                }.get(status, "request.failed" if status >= 400 else "metadata.read")
                await run_in_threadpool(
                    audit.record_standalone,
                    self.root,
                    action=action,
                    actor=actor.client if actor else None,
                    key_id=actor.key_id if actor else None,
                    status=status,
                    target=route or scope["method"],
                )
