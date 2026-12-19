"""Resumable chunked upload sessions (up to 5 GiB) with part verification and quota checks."""

import secrets
import time
from pathlib import Path

from fastapi import HTTPException

from . import audit
from .access import active_grants, authenticate, require_any_write
from .commits import UPLOAD_TTL_SECONDS, register
from .db import transaction
from .models import (
    UploadAborted,
    Uploaded,
    UploadInitRequest,
    UploadPartResult,
    UploadSession,
)
from .quotas import admit, enforce_quota, limit
from .storage import (
    assemble_parts,
    cleanup_session_dir,
    install,
    object_transaction,
    persist_part,
)

SESSION_TTL_SECONDS = 86400


def _expected_part_size(total_size: int, chunk_size: int, part_count: int, part_number: int) -> int:
    if total_size == 0:
        return 0
    if part_number < part_count:
        return chunk_size
    return total_size - (part_count - 1) * chunk_size


def init_session(root: Path, key: str, body: UploadInitRequest) -> UploadSession:
    space_id = body.space_id
    part_count = (
        1
        if body.total_size == 0
        else (body.total_size + body.chunk_size - 1) // body.chunk_size
    )
    with transaction(root, write=True) as db:
        now = int(time.time())
        who = authenticate(db, key)
        _, grants = active_grants(db, who, space_id, now)
        require_any_write(grants)

        # Clean expired sessions metadata before checking quota.
        expired = [
            r[0]
            for r in db.execute(
                "DELETE FROM upload_sessions WHERE expires_at <= ? RETURNING id",
                (now,),
            ).fetchall()
        ]
        active = db.execute(
            "SELECT count(*) FROM upload_sessions WHERE client_id=? AND completed_upload_id IS NULL",
            (who.client,),
        ).fetchone()[0]
        if active >= limit("MAX_SESSIONS", 3):
            raise HTTPException(429, "too many active uploads", headers={"Retry-After": "60"})
        admit(root, db, now, body.total_size, parts=part_count)
        enforce_quota(db, space_id, who.client, body.total_size, now)

        session_id = "us_" + secrets.token_urlsafe(24)
        expires = now + SESSION_TTL_SECONDS
        db.execute(
            """INSERT INTO upload_sessions
               (id, space_id, client_id, total_size, chunk_size, part_count,
                expected_sha256, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                session_id,
                space_id,
                who.client,
                body.total_size,
                body.chunk_size,
                part_count,
                body.sha256,
                now,
                expires,
            ),
        )
        audit.record(
            db,
            action="upload.init",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=space_id,
            detail=f"size={body.total_size} parts={part_count}",
            now=now,
        )

    for sid in expired:
        cleanup_session_dir(root, sid)

    return UploadSession(
        session_id=session_id,
        space=space_id,
        total_size=body.total_size,
        chunk_size=body.chunk_size,
        part_count=part_count,
        sha256=body.sha256,
        received_parts=[],
        expires_at=expires,
        completed_upload_id=None,
    )


def get_session(root: Path, key: str, session_id: str) -> UploadSession:
    with transaction(root) as db:
        now = int(time.time())
        who = authenticate(db, key)
        row = db.execute(
            """SELECT id, space_id, total_size, chunk_size, part_count,
                      expected_sha256, expires_at, completed_upload_id
               FROM upload_sessions
               WHERE id = ? AND client_id = ? AND expires_at > ?""",
            (session_id, who.client, now),
        ).fetchone()
        if not row:
            raise HTTPException(404, "upload session not found")
        _, grants = active_grants(db, who, row["space_id"], now)
        require_any_write(grants)
        parts = [
            r[0]
            for r in db.execute(
                "SELECT part_number FROM upload_parts WHERE session_id = ? ORDER BY part_number",
                (session_id,),
            ).fetchall()
        ]
        return UploadSession(
            session_id=row["id"],
            space=row["space_id"],
            total_size=row["total_size"],
            chunk_size=row["chunk_size"],
            part_count=row["part_count"],
            sha256=row["expected_sha256"],
            received_parts=parts,
            expires_at=row["expires_at"],
            completed_upload_id=row["completed_upload_id"],
        )


def put_part(
    root: Path,
    key: str,
    session_id: str,
    part_number: int,
    data: bytes,
    part_sha256: str | None = None,
) -> UploadPartResult:
    # Serialize part replacement with completion, abort and GC.
    with transaction(root, write=True) as db:
        now = int(time.time())
        who = authenticate(db, key)
        row = db.execute(
            """SELECT space_id, total_size, chunk_size, part_count, completed_upload_id
               FROM upload_sessions
               WHERE id = ? AND client_id = ? AND expires_at > ?""",
            (session_id, who.client, now),
        ).fetchone()
        if not row:
            raise HTTPException(404, "upload session not found")
        _, grants = active_grants(db, who, row["space_id"], now)
        require_any_write(grants)
        if row["completed_upload_id"] is not None:
            raise HTTPException(409, "upload session already completed")
        if part_number < 1 or part_number > row["part_count"]:
            raise HTTPException(422, "part_number out of range")
        expected_size = _expected_part_size(
            row["total_size"], row["chunk_size"], row["part_count"], part_number
        )

        admit(root, db, now, expected_size, reserved=True)
        digest, length = persist_part(
            root, session_id, part_number, data, expected_size, part_sha256
        )
        db.execute(
            """INSERT INTO upload_parts (session_id, part_number, size, sha256, uploaded_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(session_id, part_number) DO UPDATE
               SET size = excluded.size, sha256 = excluded.sha256, uploaded_at = excluded.uploaded_at""",
            (session_id, part_number, length, digest, now),
        )

    return UploadPartResult(
        session_id=session_id, part_number=part_number, size=length, sha256=digest
    )


def complete_session(root: Path, key: str, session_id: str) -> Uploaded:
    with transaction(root) as db:
        now = int(time.time())
        who = authenticate(db, key)
        row = db.execute(
            """SELECT id, space_id, total_size, part_count, expected_sha256, completed_upload_id
               FROM upload_sessions
               WHERE id = ? AND client_id = ? AND expires_at > ?""",
            (session_id, who.client, now),
        ).fetchone()
        if not row:
            raise HTTPException(404, "upload session not found")
        _, grants = active_grants(db, who, row["space_id"], now)
        require_any_write(grants)
        if row["completed_upload_id"] is not None:
            existing = db.execute(
                """SELECT id, sha256, expires_at FROM uploads
                   WHERE id = ? AND client_id = ? AND expires_at > ?""",
                (row["completed_upload_id"], who.client, now),
            ).fetchone()
            if not existing:
                raise HTTPException(409, "upload session already completed and consumed")
            return Uploaded(
                upload_id=existing["id"],
                size=row["total_size"],
                sha256=existing["sha256"],
                expires_at=existing["expires_at"],
            )
        received = {
            r[0]: r[1]
            for r in db.execute(
                "SELECT part_number, size FROM upload_parts WHERE session_id = ?",
                (session_id,),
            ).fetchall()
        }
        missing = [n for n in range(1, row["part_count"] + 1) if n not in received]
        if missing:
            raise HTTPException(
                409, "missing parts: " + ",".join(str(n) for n in missing[:20])
            )
        part_count = row["part_count"]
        total_size = row["total_size"]
        expected_sha256 = row["expected_sha256"]

        admit(root, db, now, total_size, reserved=True)

    # Only the final atomic rename needs the writer lock.
    sizes = [received[n] for n in range(1, part_count + 1)]
    actual_sha, actual_size = expected_sha256, total_size
    with (
        assemble_parts(root, session_id, sizes, total_size, expected_sha256) as temporary,
        object_transaction(root) as (db, created),
    ):
        now = int(time.time())
        who = authenticate(db, key)
        row = db.execute(
            """SELECT space_id, completed_upload_id FROM upload_sessions
               WHERE id = ? AND client_id = ? AND expires_at > ?""",
            (session_id, who.client, now),
        ).fetchone()
        if not row:
            cleanup_session_dir(root, session_id)
            raise HTTPException(404, "upload session not found")
        _, grants = active_grants(db, who, row["space_id"], now)
        require_any_write(grants)
        if row["completed_upload_id"] is not None:
            existing = db.execute(
                """SELECT id, sha256, expires_at FROM uploads
                   WHERE id = ? AND client_id = ? AND expires_at > ?""",
                (row["completed_upload_id"], who.client, now),
            ).fetchone()
            if not existing:
                raise HTTPException(409, "upload session already completed and consumed")
            return Uploaded(
                upload_id=existing["id"],
                size=actual_size,
                sha256=existing["sha256"],
                expires_at=existing["expires_at"],
            )

        enforce_quota(
            db,
            row["space_id"],
            who.client,
            actual_size,
            now,
            sha256=actual_sha,
            exclude_session_id=session_id,
        )
        encrypted = install(root, temporary, actual_sha, created)
        register(db, actual_sha, actual_size, now, encrypted=encrypted)
        upload_id = "up_" + secrets.token_urlsafe(24)
        expires = now + UPLOAD_TTL_SECONDS
        db.execute(
            """INSERT INTO uploads (id, space_id, client_id, sha256, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (upload_id, row["space_id"], who.client, actual_sha, expires),
        )
        db.execute(
            "UPDATE upload_sessions SET completed_upload_id = ? WHERE id = ?",
            (upload_id, session_id),
        )
        db.execute("DELETE FROM upload_parts WHERE session_id = ?", (session_id,))
        audit.record(
            db,
            action="upload.complete",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=row["space_id"],
            detail=f"size={actual_size} encrypted={int(encrypted)}",
            now=now,
        )

    cleanup_session_dir(root, session_id)
    return Uploaded(
        upload_id=upload_id, size=actual_size, sha256=actual_sha, expires_at=expires
    )


def abort_session(root: Path, key: str, session_id: str) -> UploadAborted:
    with transaction(root, write=True) as db:
        now = int(time.time())
        who = authenticate(db, key)
        row = db.execute(
            "SELECT space_id FROM upload_sessions WHERE id = ? AND client_id = ?",
            (session_id, who.client),
        ).fetchone()
        if not row:
            raise HTTPException(404, "upload session not found")
        _, grants = active_grants(db, who, row["space_id"], now)
        require_any_write(grants)
        db.execute("DELETE FROM upload_sessions WHERE id = ?", (session_id,))
        audit.record(
            db,
            action="upload.abort",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=row["space_id"],
            now=now,
        )

    cleanup_session_dir(root, session_id)
    return UploadAborted(session_id=session_id)
