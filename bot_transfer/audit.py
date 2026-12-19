"""Sanitized audit trail. Never records API keys, ticket tokens, or file contents."""

import re
import time
from pathlib import Path
from sqlite3 import Connection

from .db import transaction

_SECRET_PATTERNS = (
    (re.compile(r"\bbt[asocmr]_[A-Za-z0-9_-]{8,}"), "bt_secret_[REDACTED]"),
    (re.compile(r"\bmcs_[A-Za-z0-9_-]{8,}"), "mcs_[REDACTED]"),
    (re.compile(r"Bearer\s+\S+", re.IGNORECASE), "Bearer [REDACTED]"),
    (re.compile(r"\bbt_[A-Za-z0-9_-]{8,}"), "bt_[REDACTED]"),
    (re.compile(r"/[du]/[A-Za-z0-9_-]{8,}"), "/[REDACTED_TICKET]"),
)


def sanitize(text: str | None) -> str:
    if not text:
        return ""
    cleaned = text
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    cleaned = " ".join(cleaned.split())
    return cleaned[:240]


def record(
    db: Connection,
    *,
    action: str,
    status: int,
    actor: str | None = None,
    key_id: str | None = None,
    space_id: str | None = None,
    target: str | None = None,
    revision: int | None = None,
    detail: str = "",
    now: int | None = None,
) -> None:
    ts = int(time.time()) if now is None else now
    db.execute(
        """INSERT INTO audit_events
           (created_at, actor, key_id, action, space_id, target, revision, status, detail)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            ts,
            actor,
            key_id,
            sanitize(action),
            space_id,
            sanitize(target) if target is not None else None,
            revision,
            status,
            sanitize(detail),
        ),
    )


def record_standalone(
    root: Path,
    *,
    action: str,
    status: int,
    actor: str | None = None,
    key_id: str | None = None,
    space_id: str | None = None,
    target: str | None = None,
    revision: int | None = None,
    detail: str = "",
) -> None:
    with transaction(root, write=True) as db:
        record(
            db,
            action=action,
            status=status,
            actor=actor,
            key_id=key_id,
            space_id=space_id,
            target=target,
            revision=revision,
            detail=detail,
        )


def query_events(
    db: Connection,
    *,
    limit: int = 50,
    actor: str | None = None,
    space_id: str | None = None,
    action: str | None = None,
) -> list[dict]:
    clauses: list[str] = []
    params: list[object] = []
    if actor is not None:
        clauses.append("actor = ?")
        params.append(actor)
    if space_id is not None:
        clauses.append("space_id = ?")
        params.append(space_id)
    if action is not None:
        clauses.append("action = ?")
        params.append(action)
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(limit)
    rows = db.execute(
        f"""SELECT id, created_at, actor, key_id, action, space_id, target, revision, status, detail
            FROM audit_events {where}
            ORDER BY id DESC
            LIMIT ?""",
        params,
    ).fetchall()
    return [dict(r) for r in rows]
