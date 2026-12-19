"""Read-only snapshot export and durable receipts. No deletion endpoint."""

import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path

from fastapi import HTTPException

from . import audit
from .db import transaction
from .models import Digest, Input, Revision, SpaceId
from .reads import _attachment

ACTOR = "archive-worker"


class Confirmation(Input):
    space: SpaceId
    revision: Revision
    manifest_sha256: Digest


def authorize(key: str) -> None:
    filename = os.getenv("BOT_TRANSFER_ARCHIVE_TOKEN_FILE")
    if os.getenv("BOT_TRANSFER_ARCHIVE_ENABLED") != "1" or not filename:
        raise HTTPException(404, "archive disabled")
    try:
        expected = Path(filename).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise HTTPException(503, "archive credentials unavailable") from exc
    if (
        not expected.startswith("bta_")
        or len(expected) < 47
        or not key.isascii()
        or not secrets.compare_digest(expected, key)
    ):
        raise HTTPException(401, "invalid archive credentials")


class Heartbeat(Input):
    free_bytes: int | None = None
    failure: bool = False


def heartbeat(root: Path, key: str, body: Heartbeat):
    authorize(key)
    now = int(time.time())
    with transaction(root, write=True) as db:
        db.execute(
            "INSERT OR REPLACE INTO runtime_state(name,value) VALUES('worker',?)",
            (json.dumps({**body.model_dump(), "at": now}),),
        )
    return {"at": now}


def pending(root: Path, key: str) -> list[dict]:
    authorize(key)
    with transaction(root) as db:
        rows = db.execute(
            """SELECT r.space_id AS space,r.revision,r.created_at
               FROM revisions r JOIN archive_spaces a USING(space_id)
               LEFT JOIN archive_receipts c USING(space_id,revision)
               WHERE a.enabled=1 AND c.revision IS NULL
               AND NOT EXISTS (SELECT 1 FROM entries e JOIN objects o USING(sha256)
                   WHERE e.space_id=r.space_id AND e.revision=r.revision AND o.evicted_at IS NOT NULL)
               ORDER BY r.created_at,r.space_id,r.revision LIMIT 100"""
        )
        return [dict(r) for r in rows]


def _snapshot(db: sqlite3.Connection, space: str, revision: int) -> dict:
    rev = db.execute(
        """SELECT r.space_id AS space,r.revision,r.author,r.message,r.created_at,r.base_revision
           FROM revisions r JOIN archive_spaces a USING(space_id)
           WHERE r.space_id=? AND r.revision=? AND a.enabled=1""",
        (space, revision),
    ).fetchone()
    if not rev:
        raise HTTPException(404, "snapshot not found")
    files = db.execute(
        """SELECT path,sha256,size FROM entries JOIN objects USING(sha256)
           WHERE space_id=? AND revision=? ORDER BY path""",
        (space, revision),
    )
    dirs = db.execute(
        "SELECT path FROM directories WHERE space_id=? AND revision=? ORDER BY path",
        (space, revision),
    )
    # No mutable flags, access tokens or expiring URLs in the canonical record.
    manifest = {
        **dict(rev),
        "files": [dict(r) for r in files],
        "directories": [r[0] for r in dirs],
    }
    encoded = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    return {
        "manifest": manifest,
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def snapshot(root: Path, key: str, space: str, revision: int) -> dict:
    authorize(key)
    with transaction(root) as db:
        return _snapshot(db, space, revision)


def download(
    root: Path, key: str, space: str, revision: int, digest: str, byte_range: str | None
):
    authorize(key)
    with transaction(root) as db:
        row = db.execute(
            """SELECT size FROM entries JOIN online_objects USING(sha256)
               JOIN archive_spaces USING(space_id)
               WHERE space_id=? AND revision=? AND sha256=? AND enabled=1 LIMIT 1""",
            (space, revision, digest),
        ).fetchone()
        if not row:
            raise HTTPException(404, "object not found")
    response = _attachment(root, digest, digest, row[0], byte_range)
    audit.record_standalone(
        root,
        action="archive.pull",
        actor=ACTOR,
        status=response.status_code,
        space_id=space,
        revision=revision,
    )
    return response


def confirm(root: Path, key: str, body: Confirmation) -> dict:
    authorize(key)
    with transaction(root, write=True) as db:
        space, revision = body.space, body.revision
        expected = _snapshot(db, space, revision)["manifest_sha256"]
        if body.manifest_sha256 != expected:
            raise HTTPException(409, "manifest changed")
        existing = db.execute(
            "SELECT manifest_sha256,confirmed_at FROM archive_receipts WHERE space_id=? AND revision=?",
            (space, revision),
        ).fetchone()
        if existing:
            if existing[0] != expected:
                raise HTTPException(409, "inconsistent receipt")
            return {"confirmed_at": existing[1]}
        now = int(time.time())
        db.execute(
            """INSERT INTO archive_receipts(space_id,revision,manifest_sha256,confirmed_at,actor)
               VALUES (?,?,?,?,?)""",
            (space, revision, expected, now, ACTOR),
        )
        audit.record(
            db,
            action="archive.confirm",
            actor=ACTOR,
            status=200,
            space_id=space,
            revision=revision,
            detail=expected,
            now=now,
        )
        return {"confirmed_at": now}
