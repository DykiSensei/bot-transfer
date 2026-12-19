"""Deduplicated space and client storage usage accounting and quota enforcement."""

import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from sqlite3 import Connection

from fastapi import HTTPException


@dataclass(frozen=True)
class SpaceUsage:
    space_id: str
    unique_bytes: int
    snapshot_bytes: int
    trash_bytes: int
    staged_bytes: int
    quota_bytes: int | None
    remaining_bytes: int | None


def compute_space_usage(
    db: Connection,
    space_id: str,
    now: int | None = None,
    *,
    exclude_session_id: str | None = None,
) -> SpaceUsage:
    ts = int(time.time()) if now is None else now
    row = db.execute(
        "SELECT quota_bytes FROM spaces WHERE id = ?", (space_id,)
    ).fetchone()
    if row is None:
        raise ValueError("unknown space")
    quota_bytes = row["quota_bytes"]

    snapshot_bytes = db.execute(
        """SELECT coalesce(sum(size), 0) FROM online_objects
           WHERE sha256 IN (SELECT DISTINCT sha256 FROM entries WHERE space_id = ?)""",
        (space_id,),
    ).fetchone()[0]

    trash_bytes = db.execute(
        """SELECT coalesce(sum(size), 0) FROM online_objects
           WHERE sha256 IN (
               SELECT DISTINCT sha256 FROM trash
               WHERE space_id = ? AND restored_at IS NULL AND expires_at > ?
           )""",
        (space_id, ts),
    ).fetchone()[0]

    staged_uploads = db.execute(
        """SELECT coalesce(sum(size), 0) FROM online_objects
           WHERE sha256 IN (
               SELECT DISTINCT sha256 FROM uploads
               WHERE space_id = ? AND expires_at > ?
           )""",
        (space_id, ts),
    ).fetchone()[0]

    session_bytes = db.execute(
        """SELECT coalesce(sum(total_size), 0) FROM upload_sessions
           WHERE space_id = ?
             AND completed_upload_id IS NULL
             AND expires_at > ?
             AND (? IS NULL OR id != ?)""",
        (space_id, ts, exclude_session_id, exclude_session_id),
    ).fetchone()[0]

    distinct_obj_bytes = db.execute(
        """SELECT coalesce(sum(size), 0) FROM online_objects
           WHERE sha256 IN (
               SELECT sha256 FROM entries WHERE space_id = ?
               UNION
               SELECT sha256 FROM trash
               WHERE space_id = ? AND restored_at IS NULL AND expires_at > ?
               UNION
               SELECT sha256 FROM uploads
               WHERE space_id = ? AND expires_at > ?
           )""",
        (space_id, space_id, ts, space_id, ts),
    ).fetchone()[0]

    staged_bytes = staged_uploads + session_bytes
    unique_bytes = distinct_obj_bytes + session_bytes
    remaining = None if quota_bytes is None else max(0, quota_bytes - unique_bytes)
    return SpaceUsage(
        space_id=space_id,
        unique_bytes=unique_bytes,
        snapshot_bytes=snapshot_bytes,
        trash_bytes=trash_bytes,
        staged_bytes=staged_bytes,
        quota_bytes=quota_bytes,
        remaining_bytes=remaining,
    )


def compute_client_usage(
    db: Connection,
    client_id: str,
    now: int | None = None,
    *,
    exclude_session_id: str | None = None,
) -> tuple[int, int | None]:
    ts = int(time.time()) if now is None else now
    row = db.execute(
        "SELECT quota_bytes FROM clients WHERE id = ?", (client_id,)
    ).fetchone()
    if row is None:
        raise ValueError("unknown client")
    quota_bytes = row["quota_bytes"]
    private_space = f"private/{client_id}"

    obj_bytes = db.execute(
        """SELECT coalesce(sum(size), 0) FROM online_objects
           WHERE sha256 IN (
               SELECT sha256 FROM entries WHERE space_id = ?
               UNION
               SELECT sha256 FROM trash
               WHERE space_id = ? AND restored_at IS NULL AND expires_at > ?
               UNION
               SELECT sha256 FROM uploads
               WHERE client_id = ? AND expires_at > ?
               UNION
               SELECT sha256 FROM client_objects WHERE client_id = ?
           )""",
        (private_space, private_space, ts, client_id, ts, client_id),
    ).fetchone()[0]

    session_bytes = db.execute(
        """SELECT coalesce(sum(total_size), 0) FROM upload_sessions
           WHERE client_id = ?
             AND completed_upload_id IS NULL
             AND expires_at > ?
             AND (? IS NULL OR id != ?)""",
        (client_id, ts, exclude_session_id, exclude_session_id),
    ).fetchone()[0]

    return obj_bytes + session_bytes, quota_bytes


def _space_has_object(db: Connection, space_id: str, sha256: str, now: int) -> bool:
    row = db.execute(
        """SELECT 1 FROM entries WHERE space_id = ? AND sha256 = ?
           UNION ALL
           SELECT 1 FROM trash WHERE space_id = ? AND sha256 = ? AND restored_at IS NULL AND expires_at > ?
           UNION ALL
           SELECT 1 FROM uploads WHERE space_id = ? AND sha256 = ? AND expires_at > ?
           LIMIT 1""",
        (space_id, sha256, space_id, sha256, now, space_id, sha256, now),
    ).fetchone()
    return row is not None


def _client_has_object(db: Connection, client_id: str, sha256: str, now: int) -> bool:
    private_space = f"private/{client_id}"
    row = db.execute(
        """SELECT 1 FROM entries WHERE space_id = ? AND sha256 = ?
           UNION ALL
           SELECT 1 FROM trash WHERE space_id = ? AND sha256 = ? AND restored_at IS NULL AND expires_at > ?
           UNION ALL
           SELECT 1 FROM uploads WHERE client_id = ? AND sha256 = ? AND expires_at > ?
           UNION ALL
           SELECT 1 FROM client_objects WHERE client_id = ? AND sha256 = ?
           LIMIT 1""",
        (
            private_space,
            sha256,
            private_space,
            sha256,
            now,
            client_id,
            sha256,
            now,
            client_id,
            sha256,
        ),
    ).fetchone()
    return row is not None


def enforce_quota(
    db: Connection,
    space_id: str,
    client_id: str,
    additional_bytes: int,
    now: int,
    *,
    sha256: str | None = None,
    exclude_session_id: str | None = None,
    inline: dict[str, int] | None = None,
) -> None:
    # A reservation for an unfinished session is always charged at its declared
    # size. Only deduplicate hashes verified by this server.
    verified = (
        inline if inline is not None else ({sha256: additional_bytes} if sha256 else {})
    )
    if verified:
        # A historical reference without online content must be charged again.
        verified_offline = {
            sha
            for sha in verified
            if not db.execute(
                "SELECT 1 FROM online_objects WHERE sha256=?", (sha,)
            ).fetchone()
        }
    if not verified and additional_bytes <= 0:
        return
    usage = compute_space_usage(
        db, space_id, now, exclude_session_id=exclude_session_id
    )
    if usage.quota_bytes is not None:
        extra = (
            sum(
                size
                for sha, size in verified.items()
                if sha in verified_offline
                or not _space_has_object(db, space_id, sha, now)
            )
            if verified
            else additional_bytes
        )
        if usage.unique_bytes + extra > usage.quota_bytes:
            raise HTTPException(507, "space quota exceeded")
    used, quota = compute_client_usage(
        db, client_id, now, exclude_session_id=exclude_session_id
    )
    if quota is not None:
        extra = (
            sum(
                size
                for sha, size in verified.items()
                if sha in verified_offline
                or not _client_has_object(db, client_id, sha, now)
            )
            if verified
            else additional_bytes
        )
        if used + extra > quota:
            raise HTTPException(507, "client quota exceeded")


MIB = 1024 * 1024


def limit(name: str, default: int) -> int:
    value = int(os.getenv("BOT_TRANSFER_" + name, default))
    if value <= 0:
        raise ValueError(f"invalid {name}")
    return value


def disk_status(root: Path, db: Connection, now: int) -> dict:
    disk = shutil.disk_usage(root)
    # Remaining part bytes plus the future assembled copy. Count at least one
    # block per part, plus encryption and filesystem overhead.
    reserved = db.execute(
        """SELECT coalesce(sum(2*total_size + 8192*part_count + total_size/512 -
                  coalesce((SELECT sum(size) FROM upload_parts WHERE session_id=s.id),0)),0)
           FROM upload_sessions s WHERE completed_upload_id IS NULL AND expires_at>?""",
        (now,),
    ).fetchone()[0]
    pct = (disk.total - disk.free) * 100 // disk.total
    level = (
        "critical"
        if pct >= 90
        else "stop"
        if pct >= 85
        else "restricted"
        if pct >= 80
        else "warning"
        if pct >= 70
        else "normal"
    )
    return {
        "total_bytes": disk.total,
        "free_bytes": disk.free,
        "reserved_bytes": reserved,
        "used_percent": pct,
        "level": level,
        "min_free_bytes": limit("MIN_FREE_BYTES", 256 * MIB),
    }


def admit(
    root: Path,
    db: Connection,
    now: int,
    size: int,
    *,
    parts: int = 0,
    reserved: bool = False,
) -> None:
    status = disk_status(root, db, now)
    needed = (
        0
        if reserved
        else (size * (2 if parts else 1) + 8192 * max(parts, 1) + size // 512)
    )
    remaining = status["free_bytes"] - status["reserved_bytes"] - needed
    if (
        status["used_percent"] >= 85
        or (not reserved and status["used_percent"] >= 80 and size >= 16 * MIB)
        or remaining < max(status["min_free_bytes"], status["total_bytes"] * 15 // 100)
    ):
        raise HTTPException(507, "storage safety reserve reached")
