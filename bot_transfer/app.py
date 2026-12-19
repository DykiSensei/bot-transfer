"""M3 HTTP adapter. Disable HTTP access logging to avoid exposing ticket paths."""

import json
import os
import tempfile
from pathlib import Path
from typing import Annotated
from urllib.parse import parse_qsl, urlsplit

from fastapi import FastAPI, Form, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool

from . import archive, bundles, commits, maintenance, mcp_server, oauth, reads, uploads
from .crypto import load_master_key
from .db import data_root, initialize
from .guard import Key, RequestGuard
from .models import (
    Commit,
    Committed,
    Diff,
    Digest,
    FilePath,
    History,
    Identifier,
    Index,
    Manifest,
    Prefix,
    Revision,
    SessionId,
    SpaceId,
    Ticket,
    TicketRequest,
    TrashList,
    TrashRestoreRequest,
    UploadAborted,
    Uploaded,
    UploadInitRequest,
    UploadPartResult,
    UploadSession,
    Usage,
    resolve_space,
)

BINARY_RESPONSE = {
    200: {
        "content": {
            "application/octet-stream": {
                "schema": {"type": "string", "format": "binary"}
            }
        }
    }
}

ZIP_RESPONSE = {
    200: {
        "content": {
            "application/zip": {"schema": {"type": "string", "format": "binary"}}
        }
    }
}

HistoryLimit = Annotated[int, Query(ge=1, le=200)]
MaxFileBytes = Annotated[int, Query(ge=1, le=2 * 1024 * 1024)]
MaxTotalBytes = Annotated[int, Query(ge=1, le=10 * 1024 * 1024)]


def external_origin(value: str) -> str:
    origin = urlsplit(value)
    local = origin.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        not origin.hostname
        or origin.username is not None
        or origin.path not in ("", "/")
        or origin.query
        or origin.fragment
        or (origin.scheme != "https" and not (local and origin.scheme == "http"))
        or "\\" in value
        or any(c.isspace() for c in value)
        or origin.port == 0
    ):
        raise ValueError(
            "BOT_TRANSFER_BASE_URL must be an HTTPS origin or loopback HTTP"
        )
    return f"{origin.scheme}://{origin.netloc}"


def create_app(root: Path | None = None, base_url: str | None = None) -> FastAPI:
    root = root or data_root()
    origin = external_origin(
        base_url or os.getenv("BOT_TRANSFER_BASE_URL", "http://127.0.0.1:8000")
    )
    load_master_key()
    initialize(root)
    app = FastAPI(
        title="Bot Transfer",
        lifespan=maintenance.lifespan(root),
        version="4.0.0",
        docs_url=None,
        redoc_url=None,
        redirect_slashes=False,
    )
    app.add_middleware(RequestGuard, root=root, origin=origin)
    oauth_state = oauth.OAuthState()

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            {"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Do not echo document contents or arbitrary binary data.
        errors = [
            {"loc": e["loc"], "msg": e["msg"], "type": e["type"]} for e in exc.errors()
        ]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.get("/skill.md", response_class=PlainTextResponse)
    def skill() -> PlainTextResponse:
        return bundles.skill_markdown(origin)

    @app.get("/index.json")
    def discovery(key: Key) -> Index:
        return reads.discover(root, origin, key)

    # --- Project space routes ---

    @app.get("/projects/{project}/index.json")
    def project_latest(
        project: Identifier, key: Key, prefix: Prefix = ""
    ) -> Manifest:
        return reads.manifest(root, origin, key, f"projects/{project}", None, prefix)

    @app.get("/projects/{project}/revisions/{revision}/index.json")
    def project_snapshot(
        project: Identifier, revision: Revision, key: Key, prefix: Prefix = ""
    ) -> Manifest:
        return reads.manifest(
            root, origin, key, f"projects/{project}", revision, prefix
        )

    @app.get(
        "/projects/{project}/revisions/{revision}/files/{path:path}",
        response_class=FileResponse,
        responses=BINARY_RESPONSE,
    )
    def project_file(
        project: Identifier,
        revision: Revision,
        path: FilePath,
        key: Key,
        request: Request,
    ):
        return reads.download(
            root, key, f"projects/{project}", revision, path, request.headers.get("range")
        )

    @app.get(
        "/projects/{project}/revisions/{revision}/archive.zip",
        response_class=FileResponse,
        responses=ZIP_RESPONSE,
    )
    def project_archive(
        project: Identifier, revision: Revision, key: Key, prefix: Prefix = ""
    ) -> FileResponse:
        return bundles.archive_zip(root, key, f"projects/{project}", revision, prefix)

    @app.get(
        "/projects/{project}/revisions/{revision}/bundle.txt",
        response_class=PlainTextResponse,
    )
    def project_bundle(
        project: Identifier,
        revision: Revision,
        key: Key,
        prefix: Prefix = "",
        ext: str = "",
        max_file_bytes: MaxFileBytes = 262144,
        max_total_bytes: MaxTotalBytes = 2 * 1024 * 1024,
    ) -> PlainTextResponse:
        return bundles.bundle_text(
            root,
            key,
            f"projects/{project}",
            revision,
            prefix,
            ext,
            max_file_bytes,
            max_total_bytes,
        )

    @app.get("/projects/{project}/history.json")
    def project_history(
        project: Identifier, key: Key, limit: HistoryLimit = 50
    ) -> History:
        return reads.history(root, key, f"projects/{project}", limit)

    @app.get("/projects/{project}/diff.json")
    def project_diff(
        project: Identifier,
        key: Key,
        from_rev: Annotated[Revision, Query(alias="from")],
        to_rev: Annotated[Revision, Query(alias="to")],
        prefix: Prefix = "",
    ) -> Diff:
        return reads.diff(
            root, origin, key, f"projects/{project}", from_rev, to_rev, prefix
        )

    @app.get("/projects/{project}/usage.json")
    def project_usage(project: Identifier, key: Key) -> Usage:
        return reads.usage(root, key, f"projects/{project}")

    @app.get("/projects/{project}/trash.json")
    def project_trash(
        project: Identifier, key: Key, prefix: Prefix = ""
    ) -> TrashList:
        return reads.list_trash(root, key, f"projects/{project}", prefix)

    # --- Shared space routes ---

    @app.get("/shared/index.json")
    def shared_latest(key: Key, prefix: Prefix = "") -> Manifest:
        return reads.manifest(root, origin, key, "shared", None, prefix)

    @app.get("/shared/revisions/{revision}/index.json")
    def shared_snapshot(
        revision: Revision, key: Key, prefix: Prefix = ""
    ) -> Manifest:
        return reads.manifest(root, origin, key, "shared", revision, prefix)

    @app.get(
        "/shared/revisions/{revision}/files/{path:path}",
        response_class=FileResponse,
        responses=BINARY_RESPONSE,
    )
    def shared_file(
        revision: Revision, path: FilePath, key: Key, request: Request
    ):
        return reads.download(
            root, key, "shared", revision, path, request.headers.get("range")
        )

    @app.get(
        "/shared/revisions/{revision}/archive.zip",
        response_class=FileResponse,
        responses=ZIP_RESPONSE,
    )
    def shared_archive(
        revision: Revision, key: Key, prefix: Prefix = ""
    ) -> FileResponse:
        return bundles.archive_zip(root, key, "shared", revision, prefix)

    @app.get(
        "/shared/revisions/{revision}/bundle.txt",
        response_class=PlainTextResponse,
    )
    def shared_bundle(
        revision: Revision,
        key: Key,
        prefix: Prefix = "",
        ext: str = "",
        max_file_bytes: MaxFileBytes = 262144,
        max_total_bytes: MaxTotalBytes = 2 * 1024 * 1024,
    ) -> PlainTextResponse:
        return bundles.bundle_text(
            root, key, "shared", revision, prefix, ext, max_file_bytes, max_total_bytes
        )

    @app.get("/shared/history.json")
    def shared_history(key: Key, limit: HistoryLimit = 50) -> History:
        return reads.history(root, key, "shared", limit)

    @app.get("/shared/diff.json")
    def shared_diff(
        key: Key,
        from_rev: Annotated[Revision, Query(alias="from")],
        to_rev: Annotated[Revision, Query(alias="to")],
        prefix: Prefix = "",
    ) -> Diff:
        return reads.diff(root, origin, key, "shared", from_rev, to_rev, prefix)

    @app.get("/shared/usage.json")
    def shared_usage(key: Key) -> Usage:
        return reads.usage(root, key, "shared")

    @app.get("/shared/trash.json")
    def shared_trash(key: Key, prefix: Prefix = "") -> TrashList:
        return reads.list_trash(root, key, "shared", prefix)

    # --- Private space routes ---

    @app.get("/private/{client}/index.json")
    def private_latest(
        client: Identifier, key: Key, prefix: Prefix = ""
    ) -> Manifest:
        return reads.manifest(root, origin, key, f"private/{client}", None, prefix)

    @app.get("/private/{client}/revisions/{revision}/index.json")
    def private_snapshot(
        client: Identifier, revision: Revision, key: Key, prefix: Prefix = ""
    ) -> Manifest:
        return reads.manifest(
            root, origin, key, f"private/{client}", revision, prefix
        )

    @app.get(
        "/private/{client}/revisions/{revision}/files/{path:path}",
        response_class=FileResponse,
        responses=BINARY_RESPONSE,
    )
    def private_file(
        client: Identifier,
        revision: Revision,
        path: FilePath,
        key: Key,
        request: Request,
    ):
        return reads.download(
            root, key, f"private/{client}", revision, path, request.headers.get("range")
        )

    @app.get(
        "/private/{client}/revisions/{revision}/archive.zip",
        response_class=FileResponse,
        responses=ZIP_RESPONSE,
    )
    def private_archive(
        client: Identifier, revision: Revision, key: Key, prefix: Prefix = ""
    ) -> FileResponse:
        return bundles.archive_zip(root, key, f"private/{client}", revision, prefix)

    @app.get(
        "/private/{client}/revisions/{revision}/bundle.txt",
        response_class=PlainTextResponse,
    )
    def private_bundle(
        client: Identifier,
        revision: Revision,
        key: Key,
        prefix: Prefix = "",
        ext: str = "",
        max_file_bytes: MaxFileBytes = 262144,
        max_total_bytes: MaxTotalBytes = 2 * 1024 * 1024,
    ) -> PlainTextResponse:
        return bundles.bundle_text(
            root,
            key,
            f"private/{client}",
            revision,
            prefix,
            ext,
            max_file_bytes,
            max_total_bytes,
        )

    @app.get("/private/{client}/history.json")
    def private_history(
        client: Identifier, key: Key, limit: HistoryLimit = 50
    ) -> History:
        return reads.history(root, key, f"private/{client}", limit)

    @app.get("/private/{client}/diff.json")
    def private_diff(
        client: Identifier,
        key: Key,
        from_rev: Annotated[Revision, Query(alias="from")],
        to_rev: Annotated[Revision, Query(alias="to")],
        prefix: Prefix = "",
    ) -> Diff:
        return reads.diff(
            root, origin, key, f"private/{client}", from_rev, to_rev, prefix
        )

    @app.get("/private/{client}/usage.json")
    def private_usage(client: Identifier, key: Key) -> Usage:
        return reads.usage(root, key, f"private/{client}")

    @app.get("/private/{client}/trash.json")
    def private_trash(
        client: Identifier, key: Key, prefix: Prefix = ""
    ) -> TrashList:
        return reads.list_trash(root, key, f"private/{client}", prefix)

    # --- Uploads (single-shot and resumable chunked), commit, restore, tickets ---

    @app.post("/api/upload")
    def upload(
        key: Key,
        file: UploadFile,
        project: Annotated[Identifier | None, Form()] = None,
        space: Annotated[SpaceId | None, Form()] = None,
        size: Annotated[int | None, Form(ge=0)] = None,
        sha256: Annotated[Digest | None, Form()] = None,
    ) -> Uploaded:
        try:
            space_id = resolve_space(project, space)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return commits.stage(root, key, space_id, file.file, size, sha256)

    @app.post("/api/uploads/init")
    def upload_init(body: UploadInitRequest, key: Key) -> UploadSession:
        return uploads.init_session(root, key, body)

    @app.get("/api/uploads/{session_id}")
    def upload_status(session_id: SessionId, key: Key) -> UploadSession:
        return uploads.get_session(root, key, session_id)

    @app.post("/api/uploads/{session_id}/parts/{part_number}")
    async def upload_part(
        session_id: SessionId,
        part_number: int,
        request: Request,
        key: Key,
        sha256: Digest | None = None,
    ) -> UploadPartResult:
        if part_number < 1 or part_number > 10000:
            raise HTTPException(422, "part_number out of range")
        data = await request.body()
        return await run_in_threadpool(
            uploads.put_part, root, key, session_id, part_number, data, sha256
        )

    @app.post("/api/uploads/{session_id}/complete")
    def upload_complete(session_id: SessionId, key: Key) -> Uploaded:
        return uploads.complete_session(root, key, session_id)

    @app.post("/api/uploads/{session_id}/abort")
    def upload_abort(session_id: SessionId, key: Key) -> UploadAborted:
        return uploads.abort_session(root, key, session_id)

    @app.post("/api/commit")
    def commit(body: Commit, key: Key) -> Committed:
        return commits.publish(root, key, body)

    @app.post("/api/trash/restore")
    def trash_restore(body: TrashRestoreRequest, key: Key) -> Committed:
        return commits.restore_trash(root, key, body)

    @app.post("/api/ticket")
    def ticket(body: TicketRequest, key: Key) -> Ticket:
        return reads.issue(root, origin, key, body)

    @app.get("/d/{token}", response_class=FileResponse, responses=BINARY_RESPONSE)
    def temporary_download(token: str, request: Request):
        return reads.redeem(root, token, request.headers.get("range"))

    # --- Short-lived pure-URL upload tickets (/u/{token}) for binary & large files (up to 5 GiB) ---

    @app.post("/u/{token}", include_in_schema=False)
    async def ticket_upload_single(
        token: str,
        request: Request,
        size: Annotated[int | None, Query(ge=0)] = None,
        sha256: Digest | None = None,
    ) -> Uploaded:
        who, space_id = await run_in_threadpool(uploads.resolve_upload_ticket, root, token)
        ctype = request.headers.get("content-type", "").lower()
        if "multipart/form-data" in ctype:
            form = await request.form()
            file_obj = form.get("file")
            if file_obj is None or not hasattr(file_obj, "file"):
                raise HTTPException(422, "missing multipart 'file' field")
            raw_size = form.get("size")
            if raw_size is not None and str(raw_size) != "":
                try:
                    size = int(str(raw_size))
                except ValueError as exc:
                    raise HTTPException(422, "invalid size") from exc
                if size < 0:
                    raise HTTPException(422, "size must be non-negative")
            raw_sha = form.get("sha256")
            if raw_sha is not None and str(raw_sha) != "":
                sha256 = str(raw_sha)
            return await run_in_threadpool(
                commits.stage, root, who, space_id, file_obj.file, size, sha256
            )

        with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as buf:
            async for chunk in request.stream():
                buf.write(chunk)
            buf.seek(0)
            return await run_in_threadpool(
                commits.stage, root, who, space_id, buf, size, sha256
            )

    @app.post("/u/{token}/init", include_in_schema=False)
    async def ticket_upload_init(token: str, request: Request):
        who, space_id = await run_in_threadpool(uploads.resolve_upload_ticket, root, token)
        try:
            raw = await request.json()
            if not isinstance(raw, dict):
                raise TypeError("expected JSON object")
            payload = {
                "space": space_id,
                "total_size": raw.get("total_size"),
                "sha256": raw.get("sha256"),
                **({"chunk_size": raw["chunk_size"]} if "chunk_size" in raw else {}),
            }
            body = UploadInitRequest.model_validate(payload)
        except Exception as exc:
            raise HTTPException(422, str(exc)) from exc
        sess = await run_in_threadpool(uploads.init_session, root, who, body)
        base = f"{origin}/u/{token}/sessions/{sess.session_id}"
        return {
            **sess.model_dump(),
            "status_url": base,
            "part_url_template": f"{base}/parts/{{part_number}}",
            "complete_url": f"{base}/complete",
            "abort_url": f"{base}/abort",
        }

    @app.get("/u/{token}/sessions/{session_id}", include_in_schema=False)
    def ticket_upload_status(token: str, session_id: SessionId) -> UploadSession:
        who, space_id = uploads.resolve_upload_ticket(root, token)
        uploads.check_session_space(root, session_id, who.client, space_id)
        return uploads.get_session(root, who, session_id)

    @app.post("/u/{token}/sessions/{session_id}/parts/{part_number}", include_in_schema=False)
    async def ticket_upload_part(
        token: str,
        session_id: SessionId,
        part_number: int,
        request: Request,
        sha256: Digest | None = None,
    ) -> UploadPartResult:
        if part_number < 1 or part_number > 10000:
            raise HTTPException(422, "part_number out of range")
        who, space_id = await run_in_threadpool(uploads.resolve_upload_ticket, root, token)
        await run_in_threadpool(uploads.check_session_space, root, session_id, who.client, space_id)
        data = await request.body()
        return await run_in_threadpool(
            uploads.put_part, root, who, session_id, part_number, data, sha256
        )

    @app.post("/u/{token}/sessions/{session_id}/complete", include_in_schema=False)
    def ticket_upload_complete(token: str, session_id: SessionId) -> Uploaded:
        who, space_id = uploads.resolve_upload_ticket(root, token)
        uploads.check_session_space(root, session_id, who.client, space_id)
        return uploads.complete_session(root, who, session_id)

    @app.post("/u/{token}/sessions/{session_id}/abort", include_in_schema=False)
    def ticket_upload_abort(token: str, session_id: SessionId) -> UploadAborted:
        who, space_id = uploads.resolve_upload_ticket(root, token)
        uploads.check_session_space(root, session_id, who.client, space_id)
        return uploads.abort_session(root, who, session_id)

    @app.get("/api/archive/pending")
    def archive_pending(key: Key):
        return archive.pending(root, key)

    @app.get("/api/archive/manifest")
    def archive_manifest(key: Key, space: SpaceId, revision: Revision):
        return archive.snapshot(root, key, space, revision)

    @app.get("/api/archive/object", response_class=FileResponse, responses=BINARY_RESPONSE)
    def archive_object(request: Request, key: Key, space: SpaceId, revision: Revision, sha256: Digest):
        return archive.download(root, key, space, revision, sha256, request.headers.get("range"))

    @app.post("/api/archive/heartbeat")
    def archive_heartbeat(key: Key, body: archive.Heartbeat):
        return archive.heartbeat(root, key, body)

    @app.post("/api/archive/confirm")
    def archive_confirm(key: Key, body: archive.Confirmation):
        return archive.confirm(root, key, body)

    # --- Optional Remote MCP (Streamable HTTP + OAuth 2.1) ---

    @app.get("/.well-known/oauth-protected-resource", include_in_schema=False)
    @app.get("/.well-known/oauth-protected-resource/mcp", include_in_schema=False)
    def oauth_protected_resource():
        oauth.require_mcp_enabled()
        return oauth.protected_resource_metadata(origin)

    @app.get("/.well-known/oauth-authorization-server", include_in_schema=False)
    @app.get("/.well-known/openid-configuration", include_in_schema=False)
    def oauth_auth_server():
        oauth.require_mcp_enabled()
        return oauth.authorization_server_metadata(origin)

    @app.post("/oauth/register", include_in_schema=False)
    async def oauth_register(request: Request):
        oauth.require_mcp_enabled()
        try:
            payload = await request.json()
        except Exception as exc:
            raise HTTPException(400, "invalid json body") from exc
        return await run_in_threadpool(oauth.register_client, root, oauth_state, payload)

    @app.get("/oauth/authorize", include_in_schema=False)
    def oauth_authorize_get(
        client_id: str = "",
        redirect_uri: str = "",
        response_type: str = "",
        code_challenge: str = "",
        code_challenge_method: str = "",
        scope: str = "",
        state: str = "",
        resource: str | None = None,
    ):
        return oauth.authorize_get(
            root,
            origin,
            oauth_state,
            client_id=client_id,
            redirect_uri=redirect_uri,
            response_type=response_type,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            oauth_state=state,
            resource=resource,
        )

    @app.post("/oauth/authorize", include_in_schema=False)
    async def oauth_authorize_post(request: Request):
        raw = (await request.body()).decode("utf-8", errors="replace")
        form = dict(parse_qsl(raw, keep_blank_values=True))
        return await run_in_threadpool(
            oauth.authorize_post,
            root,
            oauth_state,
            form_token=form.get("form_token", ""),
            decision=form.get("decision", ""),
            approval_code=form.get("approval_code", ""),
        )

    async def _oauth_params(request: Request) -> dict[str, str]:
        ctype = request.headers.get("content-type", "").lower()
        body = await request.body()
        if "application/json" in ctype:
            try:
                parsed = json.loads(body.decode("utf-8"))
                return {str(k): str(v) for k, v in parsed.items() if v is not None}
            except Exception as exc:
                raise HTTPException(400, "invalid json body") from exc
        return dict(parse_qsl(body.decode("utf-8", errors="replace"), keep_blank_values=True))

    @app.post("/oauth/token", include_in_schema=False)
    async def oauth_token(request: Request):
        oauth.require_mcp_enabled()
        params = await _oauth_params(request)
        return await run_in_threadpool(oauth.exchange_token, root, origin, params)

    @app.post("/oauth/revoke", include_in_schema=False)
    async def oauth_revoke(request: Request):
        oauth.require_mcp_enabled()
        params = await _oauth_params(request)
        return await run_in_threadpool(oauth.revoke_token, root, params.get("token", ""))

    @app.post("/mcp", include_in_schema=False)
    async def mcp_post(request: Request):
        oauth.require_mcp_enabled()
        who = getattr(request.state, "mcp_identity", None)
        if who is None:
            raise HTTPException(
                401,
                "missing credentials",
                headers={"WWW-Authenticate": oauth.www_authenticate_header(origin)},
            )
        body = await request.body()
        return await run_in_threadpool(
            mcp_server.handle_mcp_request, root, origin, who, body
        )

    @app.get("/mcp", include_in_schema=False)
    def mcp_get():
        oauth.require_mcp_enabled()
        return Response(status_code=405, headers={"Allow": "POST, DELETE"})

    @app.delete("/mcp", include_in_schema=False)
    def mcp_delete():
        oauth.require_mcp_enabled()
        return Response(status_code=204)

    return app
