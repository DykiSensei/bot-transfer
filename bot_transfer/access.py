"""Resolve identity and directory/time-scoped space permissions inside the active transaction."""

import time
from dataclasses import dataclass
from hashlib import sha256
from sqlite3 import Connection

from fastapi import HTTPException


@dataclass(frozen=True)
class Identity:
    client: str
    key_id: str
    oauth_grant_id: str | None = None


@dataclass(frozen=True)
class Grant:
    prefix: str
    can_write: bool
    expires_at: int | None


def authenticate(db: Connection, key: str | Identity) -> Identity:
    if isinstance(key, Identity):
        if key.oauth_grant_id is not None:
            row = db.execute(
                """SELECT g.bt_client_id, g.id FROM oauth_grants g JOIN clients c ON c.id=g.bt_client_id
                   WHERE g.id=? AND g.revoked_at IS NULL AND c.enabled=1""",
                (key.oauth_grant_id,),
            ).fetchone()
            if not row:
                raise HTTPException(
                    401, "invalid credentials", headers={"WWW-Authenticate": "Bearer"}
                )
            return Identity(row["bt_client_id"], row["id"], row["id"])
        row = db.execute(
            """SELECT k.client_id, k.id FROM api_keys k JOIN clients c ON c.id=k.client_id
               WHERE k.id=? AND k.revoked_at IS NULL AND c.enabled=1""",
            (key.key_id,),
        ).fetchone()
        if not row:
            raise HTTPException(
                401, "invalid credentials", headers={"WWW-Authenticate": "Bearer"}
            )
        return Identity(row["client_id"], row["id"])
    row = db.execute(
        """SELECT k.client_id, k.id FROM api_keys k JOIN clients c ON c.id=k.client_id
           WHERE k.key_hash=? AND k.revoked_at IS NULL AND c.enabled=1""",
        (sha256(key.encode()).hexdigest(),),
    ).fetchone()
    if not row:
        raise HTTPException(
            401, "invalid credentials", headers={"WWW-Authenticate": "Bearer"}
        )
    return Identity(row["client_id"], row["id"])


def active_grants(
    db: Connection, who: Identity, space_id: str, now: int | None = None
) -> tuple[int, list[Grant]]:
    now = int(time.time()) if now is None else now
    rows = db.execute(
        """SELECT s.head, g.prefix, g.can_write, g.expires_at
           FROM grants g JOIN spaces s ON g.space_id = s.id
           WHERE g.client_id = ? AND g.space_id = ?
             AND (g.expires_at IS NULL OR g.expires_at > ?)
           ORDER BY g.prefix""",
        (who.client, space_id, now),
    ).fetchall()
    if not rows:
        raise HTTPException(404, "space not found")
    head = rows[0]["head"]
    grants = [
        Grant(r["prefix"], bool(r["can_write"]), r["expires_at"]) for r in rows
    ]
    return head, grants


def can_read(grants: list[Grant], path: str, *, is_dir: bool = False) -> bool:
    target = path + "/" if is_dir else path
    return any(g.prefix == "" or target.startswith(g.prefix) for g in grants)


def can_write(grants: list[Grant], path: str, *, is_dir: bool = False) -> bool:
    target = path + "/" if is_dir else path
    return any(
        g.can_write and (g.prefix == "" or target.startswith(g.prefix))
        for g in grants
    )


def require_any_write(grants: list[Grant]) -> None:
    if not any(g.can_write for g in grants):
        raise HTTPException(403, "write permission required")


def require_write(grants: list[Grant], path: str, *, is_dir: bool = False) -> None:
    if not can_write(grants, path, is_dir=is_dir):
        raise HTTPException(403, "write permission required")
