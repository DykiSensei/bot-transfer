"""Capacity-triggered retention. Preview by default. Never delete by age alone."""

import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from . import audit
from .db import transaction
from .quotas import disk_status, limit
from .storage import delete_object, object_path

MIN_AGE = 86400


class ContentBusy(RuntimeError):
    pass


@contextmanager
def content_lock(root: Path, *, exclusive: bool = False, timeout: float = 5):
    """Separate rollback-journal lock across API/CLI processes, including streamed reads."""
    with closing(
        sqlite3.connect(
            root / "content-lock.sqlite3", timeout=0 if exclusive else timeout
        )
    ) as gate:
        try:
            gate.execute("BEGIN EXCLUSIVE" if exclusive else "BEGIN")
            gate.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.OperationalError as exc:
            raise ContentBusy("file operations in progress; retry later") from exc
        yield


def _target(status: dict, high=None, low=None) -> int:
    high = high or limit("PRESSURE_HIGH", 80)
    low = low or limit("PRESSURE_LOW", 75)
    if not 0 < low < high <= 100:
        raise ValueError("expected 0 < PRESSURE_LOW < PRESSURE_HIGH <= 100")
    if (
        status["used_percent"] < high
        and status["free_bytes"] >= status["min_free_bytes"]
    ):
        return 0
    return max(
        status["min_free_bytes"], (status["total_bytes"] * (100 - low) + 99) // 100
    )


def _eligible(db, now):
    # All paths and spaces reference one physical copy. A fresh write anywhere
    # renews the minimum lifetime. Simply copying a snapshot does not.
    return db.execute(
        """SELECT o.sha256, o.published_at, o.size,
           NOT EXISTS (SELECT 1 FROM entries e LEFT JOIN archive_receipts a
                    USING(space_id,revision) WHERE e.sha256=o.sha256 AND a.revision IS NULL)
                    AS all_confirmed
           FROM online_objects o
           WHERE o.published_at>0 AND o.published_at<=?
             AND o.size>0
             AND EXISTS (SELECT 1 FROM entries WHERE sha256=o.sha256)
             AND NOT EXISTS (SELECT 1 FROM uploads WHERE sha256=o.sha256 AND expires_at>?)
           ORDER BY o.published_at,o.sha256""",
        (now - MIN_AGE, now),
    )


def _recover(root: Path, actor: str) -> None:
    """Resolve a stopped cleanup without deleting anything. Recheck disk on a new sweep."""
    with content_lock(root, exclusive=True), transaction(root, write=True) as db:
        for row in db.execute("SELECT sha256 FROM pending_evictions").fetchall():
            sha = row["sha256"]
            if object_path(root, sha).is_file():
                db.execute("UPDATE objects SET evicted_at=NULL WHERE sha256=?", (sha,))
                action = "storage.evict_cancelled"
            else:
                action = "storage.evict_recovered"
            db.execute("DELETE FROM pending_evictions WHERE sha256=?", (sha,))
            audit.record(db, action=action, status=200, actor=actor, target=sha)


def sweep(
    root: Path, *, apply: bool = False, high=None, low=None, allowed=None, actor="admin"
) -> dict:
    if apply:
        with transaction(root) as db:
            interrupted = db.execute(
                "SELECT 1 FROM pending_evictions LIMIT 1"
            ).fetchone()
        if interrupted:
            _recover(root, actor)
    now = int(time.time())
    with transaction(root) as db:
        status = disk_status(root, db, now)
        target = _target(status, high, low)
        needed = max(0, target - status["free_bytes"])
        items = []
        planned = 0
        if needed:
            for row in _eligible(db, now):
                path = object_path(root, row["sha256"])
                disk_bytes = path.stat().st_size
                if disk_bytes == 0:
                    continue
                items.append(
                    {
                        "sha256": row["sha256"],
                        "published_at": row["published_at"],
                        "disk_bytes": disk_bytes,
                        "all_confirmed": bool(row["all_confirmed"]),
                    }
                )
                planned += disk_bytes
                if planned >= needed or len(items) >= 1000:
                    break
    removed = 0
    if apply and items:
        # Release the read lock between objects. Recheck age, references and
        # actual disk usage under the writer lock before each irreversible step.
        for item in items:
            sha = item["sha256"]
            with content_lock(root, exclusive=True):
                with transaction(root, write=True) as db:
                    now = int(time.time())
                    if allowed is not None and not allowed(db):
                        break
                    if disk_status(root, db, now)["free_bytes"] >= target:
                        break
                    first = _eligible(db, now).fetchone()
                    if not first or first["sha256"] != sha:
                        break
                    db.execute(
                        """DELETE FROM tickets WHERE EXISTS (
                        SELECT 1 FROM entries e WHERE e.space_id=tickets.space_id
                        AND e.revision=tickets.revision AND e.path=tickets.path AND e.sha256=?)""",
                        (sha,),
                    )
                    db.execute(
                        "UPDATE objects SET evicted_at=? WHERE sha256=?", (now, sha)
                    )
                    db.execute("INSERT INTO pending_evictions VALUES(?)", (sha,))
                    audit.record(
                        db,
                        action="storage.evict_started",
                        actor=actor,
                        target=sha,
                        status=202,
                        detail=f"confirmed={first['all_confirmed']} bytes={first['size']}",
                        now=now,
                    )
                # A crash between transactions leaves a detectable surplus file,
                # never a database row advertising a missing object as online.
                with transaction(root, write=True) as db:
                    if db.execute(
                        "SELECT 1 FROM objects WHERE sha256=? AND evicted_at IS NOT NULL",
                        (sha,),
                    ).fetchone():
                        removed += int(delete_object(root, sha))
                        audit.record(
                            db,
                            action="storage.evict",
                            actor=actor,
                            status=200,
                            target=sha,
                            detail=f"confirmed={first['all_confirmed']} bytes={first['size']}",
                        )
                    db.execute("DELETE FROM pending_evictions WHERE sha256=?", (sha,))
    return {
        "mode": "apply" if apply else "preview",
        "used_percent": status["used_percent"],
        "needed_bytes": needed,
        "planned_bytes": planned,
        "shortfall_bytes": max(0, needed - planned),
        "deleted_objects": removed,
        "without_receipt": sum(not item["all_confirmed"] for item in items),
        "items": items,
    }
