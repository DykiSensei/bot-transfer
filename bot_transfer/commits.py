"""Publish snapshots with 3-way auto-merge, soft-delete trash, rollback, and safe GC."""

import hashlib
import io
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from sqlite3 import Connection
from typing import BinaryIO

from fastapi import HTTPException

from . import audit, oauth
from .access import (
    active_grants,
    authenticate,
    can_read,
    require_any_write,
    require_write,
)
from .db import transaction
from .models import (
    Commit,
    Committed,
    Delete,
    Mkdir,
    Move,
    TrashRestoreRequest,
    Uploaded,
    Write,
    project_name,
)
from .quotas import admit, enforce_quota, limit
from .storage import (
    cleanup_session_dir,
    delete_object,
    list_chunk_session_dirs,
    measure,
    object_transaction,
    persist,
)

RETENTION_SECONDS = 30 * 86400
TRASH_RETENTION_SECONDS = 30 * 86400
UPLOAD_TTL_SECONDS = 86400


@dataclass(frozen=True)
class GcStats:
    expired_tickets: int
    expired_uploads: int
    expired_sessions: int
    purged_trash: int
    pruned_revisions: int
    pruned_requests: int
    deleted_objects: int


def register(
    db: Connection,
    digest: str,
    size: int,
    now: int | None = None,
    *,
    encrypted: bool = False,
) -> None:
    ts = int(time.time()) if now is None else now
    db.execute(
        """INSERT INTO objects (sha256, size, created_at, encrypted) VALUES (?, ?, ?, ?)
           ON CONFLICT(sha256) DO UPDATE SET encrypted = excluded.encrypted,
           published_at = CASE WHEN objects.evicted_at IS NULL THEN objects.published_at
                               ELSE excluded.created_at END, evicted_at=NULL""",
        (digest, size, ts, 1 if encrypted else 0),
    )


def stage(
    root: Path,
    key: str,
    space_id: str,
    source: BinaryIO,
    size: int | None,
    sha256: str | None,
) -> Uploaded:
    with transaction(root) as db:
        _, grants = active_grants(db, authenticate(db, key), space_id)
        require_any_write(grants)
    digest, length = measure(source, size, sha256)
    with object_transaction(root) as (db, created):
        now = int(time.time())
        who = authenticate(db, key)
        _, grants = active_grants(db, who, space_id, now)
        require_any_write(grants)
        db.execute("DELETE FROM uploads WHERE expires_at <= ?", (now,))
        enforce_quota(db, space_id, who.client, length, now, sha256=digest)
        admit(root, db, now, length)
        encrypted = persist(root, source, digest, length, created)
        register(db, digest, length, now, encrypted=encrypted)
        upload_id = "up_" + secrets.token_urlsafe(24)
        expires = now + UPLOAD_TTL_SECONDS
        db.execute(
            """INSERT INTO uploads (id, space_id, client_id, sha256, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (upload_id, space_id, who.client, digest, expires),
        )
        audit.record(
            db,
            action="upload.stage",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=space_id,
            detail=f"size={length} encrypted={int(encrypted)}",
            now=now,
        )
    return Uploaded(upload_id=upload_id, size=length, sha256=digest, expires_at=expires)


def check_tree(files: set[str], dirs: set[str]) -> None:
    if files & dirs:
        raise HTTPException(409, "a file blocks a directory")
    for path in files | dirs:
        parent = path.rpartition("/")[0]
        while parent:
            if parent in files:
                raise HTTPException(409, "a file blocks a directory")
            parent = parent.rpartition("/")[0]


def _load_snapshot(
    db: Connection, space_id: str, revision: int
) -> tuple[dict[str, str], set[str]]:
    files = dict(
        db.execute(
            "SELECT path, sha256 FROM entries WHERE space_id = ? AND revision = ?",
            (space_id, revision),
        )
    )
    dirs = {
        row[0]
        for row in db.execute(
            "SELECT path FROM directories WHERE space_id = ? AND revision = ?",
            (space_id, revision),
        )
    }
    return files, dirs


def _has_children(prefix_slash: str, files: dict[str, str], dirs: set[str]) -> bool:
    return any(p.startswith(prefix_slash) for p in files) or any(
        d.startswith(prefix_slash) for d in dirs
    )


def check_counts(files: int, dirs: int) -> None:
    if files > limit("MAX_FILES", 50000) or dirs > limit("MAX_DIRS", 10000):
        raise HTTPException(507, "snapshot entry limit reached")


def _write_snapshot(
    db: Connection,
    space_id: str,
    revision: int,
    files: dict[str, str],
    dirs: set[str],
) -> None:
    check_counts(len(files), len(dirs))
    db.executemany(
        "INSERT INTO entries (space_id, revision, path, sha256) VALUES (?, ?, ?, ?)",
        ((space_id, revision, path, digest) for path, digest in files.items()),
    )
    db.executemany(
        "INSERT INTO directories (space_id, revision, path) VALUES (?, ?, ?)",
        ((space_id, revision, path) for path in dirs),
    )
    db.execute("UPDATE spaces SET head = ? WHERE id = ?", (revision, space_id))


def publish(root: Path, key: str, body: Commit) -> Committed:
    fingerprint = hashlib.sha256(body.model_dump_json().encode()).hexdigest()
    space_id = body.space_id
    proj = project_name(space_id)

    with object_transaction(root) as (db, created):
        now = int(time.time())
        who = authenticate(db, key)
        head, grants = active_grants(db, who, space_id, now)
        require_any_write(grants)

        # Verify write permission on every top-level target path before idempotency replay.
        for change in body.changes:
            if isinstance(change, Mkdir):
                require_write(grants, change.path, is_dir=True)
            elif isinstance(change, Move):
                # Re-checked for directory subtrees below once base snapshot is inspected.
                if not (
                    _can_write_any_kind(grants, change.from_path)
                    and _can_write_any_kind(grants, change.path)
                ):
                    raise HTTPException(403, "write permission required")
            elif isinstance(change, Delete):
                if not _can_write_any_kind(grants, change.path):
                    raise HTTPException(403, "write permission required")
            else:
                require_write(grants, change.path)

        previous = db.execute(
            """SELECT revision, request_hash FROM commit_requests
               WHERE space_id = ? AND client_id = ? AND request_id = ?""",
            (space_id, who.client, body.request_id),
        ).fetchone()
        if previous:
            if previous["request_hash"] != fingerprint:
                raise HTTPException(409, "request_id already used with different content")
            rev_row = db.execute(
                "SELECT base_revision FROM revisions WHERE space_id = ? AND revision = ?",
                (space_id, previous["revision"]),
            ).fetchone()
            was_merged = bool(
                rev_row
                and rev_row["base_revision"] is not None
                and rev_row["base_revision"] < previous["revision"] - 1
            )
            return Committed(
                project=proj,
                space=space_id,
                revision=previous["revision"],
                author=who.client,
                request_id=body.request_id,
                merged=was_merged,
            )

        if body.base_revision > head:
            raise HTTPException(409, "base_revision ahead of head")
        base_exists = db.execute(
            "SELECT 1 FROM revisions WHERE space_id = ? AND revision = ?",
            (space_id, body.base_revision),
        ).fetchone()
        if not base_exists:
            raise HTTPException(409, "base_revision no longer available")

        base_files, base_dirs = _load_snapshot(db, space_id, body.base_revision)

        # Inspect changes against base snapshot, check exact grants & plan operations.
        local_touched: set[str] = set()
        deleted_dirs: list[str] = []
        file_moves: list[tuple[str, str]] = []
        dir_moves: list[tuple[str, str, list[tuple[str, str]], list[tuple[str, str]]]] = []
        plan: list[tuple[str, object]] = []

        for change in body.changes:
            if isinstance(change, Write):
                require_write(grants, change.path)
                local_touched.add(change.path)
                plan.append(("write", change))
            elif isinstance(change, Mkdir):
                require_write(grants, change.path, is_dir=True)
                local_touched.add(change.path)
                plan.append(("mkdir", change))
            elif isinstance(change, Delete):
                if change.path in base_files:
                    require_write(grants, change.path)
                    local_touched.add(change.path)
                    plan.append(("delete_file", change.path))
                elif change.path in base_dirs or _has_children(
                    change.path + "/", base_files, base_dirs
                ):
                    require_write(grants, change.path, is_dir=True)
                    if _has_children(change.path + "/", base_files, base_dirs):
                        raise HTTPException(409, "directory not empty")
                    local_touched.add(change.path)
                    deleted_dirs.append(change.path)
                    plan.append(("delete_dir", change.path))
                else:
                    raise HTTPException(404, "path not found")
            elif isinstance(change, Move):
                src, dst = change.from_path, change.path
                if src in base_files:
                    require_write(grants, src)
                    require_write(grants, dst)
                    if (
                        dst in base_files
                        or dst in base_dirs
                        or _has_children(dst + "/", base_files, base_dirs)
                    ):
                        raise HTTPException(409, "move destination already exists")
                    local_touched.update((src, dst))
                    file_moves.append((src, dst))
                    plan.append(("move_file", (src, dst)))
                elif src in base_dirs or _has_children(src + "/", base_files, base_dirs):
                    require_write(grants, src, is_dir=True)
                    require_write(grants, dst, is_dir=True)
                    if (
                        dst in base_files
                        or dst in base_dirs
                        or _has_children(dst + "/", base_files, base_dirs)
                    ):
                        raise HTTPException(409, "move destination already exists")
                    src_prefix = src + "/"
                    moved_files = [
                        (p, dst + p[len(src) :])
                        for p in base_files
                        if p.startswith(src_prefix)
                    ]
                    moved_dirs = [
                        (d, dst + d[len(src) :])
                        for d in base_dirs
                        if d == src or d.startswith(src_prefix)
                    ]
                    for old_p, new_p in moved_files:
                        require_write(grants, old_p)
                        require_write(grants, new_p)
                        local_touched.update((old_p, new_p))
                    for old_d, new_d in moved_dirs:
                        require_write(grants, old_d, is_dir=True)
                        require_write(grants, new_d, is_dir=True)
                        local_touched.update((old_d, new_d))
                    local_touched.update((src, dst))
                    dir_moves.append((src, dst, moved_files, moved_dirs))
                    plan.append(("move_dir", (src, dst, moved_files, moved_dirs)))
                else:
                    raise HTTPException(404, "path not found")

        merged = body.base_revision < head
        if not merged:
            target_files = dict(base_files)
            target_dirs = set(base_dirs)
        else:
            head_files, head_dirs = _load_snapshot(db, space_id, head)
            upstream_files = {
                p
                for p in (set(base_files) | set(head_files))
                if base_files.get(p) != head_files.get(p)
            }
            upstream_dirs = base_dirs ^ head_dirs
            upstream_touched = upstream_files | upstream_dirs

            overlap = upstream_touched & local_touched
            if overlap:
                raise HTTPException(
                    409, "merge conflict: " + ", ".join(sorted(overlap))
                )
            for d in deleted_dirs:
                if _has_children(d + "/", head_files, head_dirs):
                    raise HTTPException(409, f"merge conflict: directory not empty: {d}")
            for src, dst in file_moves:
                if (
                    dst in head_files
                    or dst in head_dirs
                    or _has_children(dst + "/", head_files, head_dirs)
                ):
                    raise HTTPException(
                        409, f"merge conflict: destination exists: {dst}"
                    )
            for src, dst, _, _ in dir_moves:
                if any(
                    p.startswith((src + "/", dst + "/"))
                    for p in upstream_touched
                ):
                    raise HTTPException(
                        409, f"merge conflict: directory modified concurrently: {src}"
                    )
                if (
                    dst in head_files
                    or dst in head_dirs
                    or _has_children(dst + "/", head_files, head_dirs)
                ):
                    raise HTTPException(
                        409, f"merge conflict: destination exists: {dst}"
                    )
            target_files = dict(head_files)
            target_dirs = set(head_dirs)

        # Build projected file/dir sets first and validate tree before touching uploads/disk.
        projected_files = set(target_files)
        projected_dirs = set(target_dirs)
        for kind, payload in plan:
            if kind == "write":
                projected_files.add(payload.path)
            elif kind == "mkdir":
                projected_dirs.add(payload.path)
            elif kind == "delete_file":
                projected_files.remove(payload)
            elif kind == "delete_dir":
                projected_dirs.remove(payload)
            elif kind == "move_file":
                src, dst = payload
                projected_files.remove(src)
                projected_files.add(dst)
            elif kind == "move_dir":
                _, _, moved_files, moved_dirs = payload
                for old_p, new_p in moved_files:
                    projected_files.remove(old_p)
                    projected_files.add(new_p)
                for old_d, new_d in moved_dirs:
                    projected_dirs.remove(old_d)
                    projected_dirs.add(new_d)
        check_tree(projected_files, projected_dirs)

        check_counts(len(projected_files), len(projected_dirs))
        resolved_uploads: dict[str, str] = {}
        inline_entries: dict[str, bytes] = {}
        for change in body.changes:
            if isinstance(change, Write) and change.content is not None:
                raw = change.content.encode()
                sha = hashlib.sha256(raw).hexdigest()
                inline_entries[sha] = raw
                resolved_uploads[change.path] = sha

        # Include staged uploads in the budget until all new content is admitted.
        sizes = {sha: len(raw) for sha, raw in inline_entries.items()}
        admit(root, db, now, sum(sizes.values()) + 8192 * len(sizes))
        enforce_quota(db, space_id, who.client, 0, now, inline=sizes)
        for change in body.changes:
            if isinstance(change, Write) and change.upload_id is not None:
                row = db.execute(
                    """DELETE FROM uploads
                       WHERE id = ? AND client_id = ? AND space_id = ? AND expires_at > ?
                       RETURNING sha256""",
                    (change.upload_id, who.client, space_id, now),
                ).fetchone()
                if not row:
                    raise HTTPException(404, "upload not found")
                resolved_uploads[change.path] = row["sha256"]
        for digest, raw in inline_entries.items():
            encrypted = persist(root, io.BytesIO(raw), digest, len(raw), created)
            register(db, digest, len(raw), now, encrypted=encrypted)
        db.executemany(
            "INSERT OR IGNORE INTO client_objects(client_id,space_id,sha256) VALUES(?,?,?)",
            ((who.client, space_id, digest) for digest in set(resolved_uploads.values())),
        )

        # Apply changes to target_files / target_dirs and collect soft-delete records.
        new_revision = head + 1
        trash_rows: list[tuple] = []
        for kind, payload in plan:
            if kind == "write":
                target_files[payload.path] = resolved_uploads[payload.path]
            elif kind == "mkdir":
                target_dirs.add(payload.path)
            elif kind == "delete_file":
                old_sha = target_files.pop(payload)
                trash_rows.append(
                    (
                        "tr_" + secrets.token_hex(12),
                        space_id,
                        payload,
                        old_sha,
                        who.client,
                        head,
                        new_revision,
                        now,
                        now + TRASH_RETENTION_SECONDS,
                    )
                )
            elif kind == "delete_dir":
                target_dirs.discard(payload)
            elif kind == "move_file":
                src, dst = payload
                target_files[dst] = target_files.pop(src)
            elif kind == "move_dir":
                _, _, moved_files, moved_dirs = payload
                moved_file_data = [(new_p, target_files.pop(old_p)) for old_p, new_p in moved_files]
                for new_p, sha in moved_file_data:
                    target_files[new_p] = sha
                for old_d, _ in moved_dirs:
                    target_dirs.discard(old_d)
                for _, new_d in moved_dirs:
                    target_dirs.add(new_d)

        db.execute(
            """INSERT INTO revisions
               (space_id, revision, author, message, created_at, pinned, base_revision)
               VALUES (?, ?, ?, ?, ?, 0, ?)""",
            (space_id, new_revision, who.client, body.message, now, body.base_revision),
        )
        db.execute(
            """INSERT INTO commit_requests
               (space_id, client_id, request_id, request_hash, revision, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (space_id, who.client, body.request_id, fingerprint, new_revision, now),
        )
        _write_snapshot(db, space_id, new_revision, target_files, target_dirs)
        db.executemany("UPDATE objects SET published_at=max(published_at,?) WHERE sha256=?",
                       ((now, digest) for digest in set(resolved_uploads.values())))
        if trash_rows:
            db.executemany(
                """INSERT INTO trash
                   (id, space_id, path, sha256, deleted_by, source_revision,
                    deleted_in_revision, deleted_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                trash_rows,
            )

        audit.record(
            db,
            action="commit.publish",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=space_id,
            revision=new_revision,
            detail=f"changes={len(body.changes)} merged={int(merged)}",
            now=now,
        )

        return Committed(
            project=proj,
            space=space_id,
            revision=new_revision,
            author=who.client,
            request_id=body.request_id,
            merged=merged,
        )


def _can_write_any_kind(grants, path: str) -> bool:
    for g in grants:
        if not g.can_write:
            continue
        if g.prefix == "" or path.startswith(g.prefix) or (path + "/").startswith(g.prefix):
            return True
    return False


def restore_trash(root: Path, key: str, body: TrashRestoreRequest) -> Committed:
    fingerprint = hashlib.sha256(body.model_dump_json().encode()).hexdigest()
    space_id = body.space_id
    proj = project_name(space_id)

    with transaction(root, write=True) as db:
        now = int(time.time())
        who = authenticate(db, key)
        head, grants = active_grants(db, who, space_id, now)
        require_any_write(grants)

        previous = db.execute(
            """SELECT revision, request_hash FROM commit_requests
               WHERE space_id = ? AND client_id = ? AND request_id = ?""",
            (space_id, who.client, body.request_id),
        ).fetchone()
        if previous:
            if previous["request_hash"] != fingerprint:
                raise HTTPException(409, "request_id already used with different content")
            return Committed(
                project=proj,
                space=space_id,
                revision=previous["revision"],
                author=who.client,
                request_id=body.request_id,
                merged=False,
            )

        item = db.execute(
            """SELECT id, path, sha256 FROM trash
               WHERE id = ? AND space_id = ? AND restored_at IS NULL AND expires_at > ?""",
            (body.trash_id, space_id, now),
        ).fetchone()
        if not item or not can_read(grants, item["path"]):
            raise HTTPException(404, "trash item not found")

        if not db.execute("SELECT 1 FROM online_objects WHERE sha256=?", (item["sha256"],)).fetchone():
            raise HTTPException(410, "file no longer online")
        target_path = body.target_path or item["path"]
        require_write(grants, target_path)

        files, dirs = _load_snapshot(db, space_id, head)
        if target_path in dirs:
            raise HTTPException(409, "a directory blocks the restore path")
        if target_path in files and not body.overwrite:
            raise HTTPException(409, "target path already exists")

        files[target_path] = item["sha256"]
        check_tree(set(files), dirs)

        new_revision = head + 1
        message = body.message or f"restore {item['path']}"
        db.execute(
            """INSERT INTO revisions
               (space_id, revision, author, message, created_at, pinned, base_revision)
               VALUES (?, ?, ?, ?, ?, 0, ?)""",
            (space_id, new_revision, who.client, message, now, head),
        )
        db.execute(
            """INSERT INTO commit_requests
               (space_id, client_id, request_id, request_hash, revision, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (space_id, who.client, body.request_id, fingerprint, new_revision, now),
        )
        _write_snapshot(db, space_id, new_revision, files, dirs)
        db.execute(
            "UPDATE trash SET restored_at = ?, restored_in_revision = ? WHERE id = ?",
            (now, new_revision, item["id"]),
        )
        audit.record(
            db,
            action="trash.restore",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=space_id,
            target=target_path,
            revision=new_revision,
            now=now,
        )
        return Committed(
            project=proj,
            space=space_id,
            revision=new_revision,
            author=who.client,
            request_id=body.request_id,
            merged=False,
        )


def admin_restore_trash(
    db: Connection,
    space_id: str,
    trash_id: str,
    target_path: str | None = None,
    overwrite: bool = False,
    message: str | None = None,
    now: int | None = None,
) -> int:
    ts = int(time.time()) if now is None else now
    space = db.execute("SELECT head FROM spaces WHERE id = ?", (space_id,)).fetchone()
    if not space:
        raise ValueError("unknown space")
    head = space["head"]
    item = db.execute(
        """SELECT id, path, sha256 FROM trash
           WHERE id = ? AND space_id = ? AND restored_at IS NULL AND expires_at > ?""",
        (trash_id, space_id, ts),
    ).fetchone()
    if not item:
        raise ValueError("trash item not found or expired")
    if not db.execute("SELECT 1 FROM online_objects WHERE sha256=?", (item["sha256"],)).fetchone():
        raise ValueError("file no longer online")
    dest = target_path or item["path"]
    files, dirs = _load_snapshot(db, space_id, head)
    if dest in dirs:
        raise ValueError("a directory blocks the restore path")
    if dest in files and not overwrite:
        raise ValueError("target path already exists (use --overwrite)")
    files[dest] = item["sha256"]
    try:
        check_tree(set(files), dirs)
    except HTTPException as exc:
        raise ValueError(exc.detail) from exc
    new_revision = head + 1
    db.execute(
        """INSERT INTO revisions
           (space_id, revision, author, message, created_at, pinned, base_revision)
           VALUES (?, ?, NULL, ?, ?, 0, ?)""",
        (space_id, new_revision, message or f"restore {item['path']}", ts, head),
    )
    _write_snapshot(db, space_id, new_revision, files, dirs)
    db.execute(
        "UPDATE trash SET restored_at = ?, restored_in_revision = ? WHERE id = ?",
        (ts, new_revision, item["id"]),
    )
    audit.record(
        db,
        action="admin.trash_restore",
        status=200,
        actor="admin",
        space_id=space_id,
        target=dest,
        revision=new_revision,
        now=ts,
    )
    return new_revision


def rollback_space(
    db: Connection,
    space_id: str,
    target_revision: int,
    message: str | None = None,
    now: int | None = None,
) -> int:
    ts = int(time.time()) if now is None else now
    space = db.execute("SELECT head FROM spaces WHERE id = ?", (space_id,)).fetchone()
    if not space:
        raise ValueError("unknown space")
    head = space["head"]
    exists = db.execute(
        "SELECT 1 FROM revisions WHERE space_id = ? AND revision = ?",
        (space_id, target_revision),
    ).fetchone()
    if not exists:
        raise ValueError("target revision not found")
    if db.execute(
        """SELECT 1 FROM entries JOIN objects USING(sha256)
           WHERE space_id=? AND revision=? AND evicted_at IS NOT NULL LIMIT 1""",
        (space_id, target_revision),
    ).fetchone():
        raise ValueError("revision contains offline files")
    files, dirs = _load_snapshot(db, space_id, target_revision)
    new_revision = head + 1
    db.execute(
        """INSERT INTO revisions
           (space_id, revision, author, message, created_at, pinned, base_revision)
           VALUES (?, ?, NULL, ?, ?, 0, ?)""",
        (space_id, new_revision, message or f"rollback to r{target_revision}", ts, head),
    )
    _write_snapshot(db, space_id, new_revision, files, dirs)
    audit.record(
        db,
        action="admin.rollback",
        status=200,
        actor="admin",
        space_id=space_id,
        revision=new_revision,
        detail=f"from=r{target_revision}",
        now=ts,
    )
    return new_revision


def run_gc(
    root: Path, *, now: int | None = None, grace_seconds: int = 300
) -> GcStats:
    ts = int(time.time()) if now is None else now
    cutoff = ts - RETENTION_SECONDS
    obj_cutoff = ts - max(0, grace_seconds)
    orphans: list[str] = []

    with transaction(root, write=True) as db:
        expired_tickets = db.execute(
            "DELETE FROM tickets WHERE expires_at <= ?", (ts,)
        ).rowcount
        db.execute("DELETE FROM upload_tickets WHERE expires_at <= ?", (ts,))
        expired_uploads = db.execute(
            "DELETE FROM uploads WHERE expires_at <= ?", (ts,)
        ).rowcount
        expired_sessions = db.execute(
            "DELETE FROM upload_sessions WHERE expires_at <= ?", (ts,)
        ).rowcount
        oauth.prune_expired(db, ts)
        active_sessions = {
            r[0]
            for r in db.execute(
                "SELECT id FROM upload_sessions WHERE completed_upload_id IS NULL AND expires_at > ?",
                (ts,),
            ).fetchall()
        }
        purged_trash = db.execute(
            """DELETE FROM trash
               WHERE expires_at <= ?
                  OR (restored_at IS NOT NULL AND restored_at <= ?)""",
            (ts, cutoff),
        ).rowcount

        # M5 retains all version metadata. Only the pressure policy may
        # evict committed bytes, irrespective of enrollment or snapshot age.
        pruned_revisions = 0

        pruned_requests = db.execute(
            """DELETE FROM commit_requests
               WHERE created_at <= ?
                 AND NOT EXISTS (
                     SELECT 1 FROM revisions r
                     WHERE r.space_id = commit_requests.space_id
                       AND r.revision = commit_requests.revision
                 )""",
            (cutoff,),
        ).rowcount

        db.execute(
            """DELETE FROM client_objects AS c WHERE
               NOT EXISTS (SELECT 1 FROM entries e WHERE e.space_id=c.space_id AND e.sha256=c.sha256)
               AND NOT EXISTS (SELECT 1 FROM trash t WHERE t.space_id=c.space_id AND t.sha256=c.sha256
                               AND t.restored_at IS NULL AND t.expires_at>?)""", (ts,)
        )
        orphan_rows = db.execute(
            """SELECT o.sha256 FROM objects o
               WHERE o.created_at <= ?
                 AND NOT EXISTS (SELECT 1 FROM entries e WHERE e.sha256 = o.sha256)
                 AND NOT EXISTS (SELECT 1 FROM uploads u WHERE u.sha256 = o.sha256)
                 AND NOT EXISTS (
                     SELECT 1 FROM trash t
                     WHERE t.sha256 = o.sha256
                       AND t.restored_at IS NULL
                       AND t.expires_at > ?
                 )""",
            (obj_cutoff, ts),
        ).fetchall()
        orphans = [r["sha256"] for r in orphan_rows]
        if orphans:
            db.executemany(
                "DELETE FROM objects WHERE sha256 = ?", ((sha,) for sha in orphans)
            )

    # Unlink physical object files and orphaned chunk directories only after commit.
    # Recheck while holding the same writer lock used by object publishers.
    deleted = 0
    with transaction(root, write=True) as db:
        for sha in orphans:
            if not db.execute("SELECT 1 FROM objects WHERE sha256=?", (sha,)).fetchone():
                deleted += int(delete_object(root, sha))
        for sid in list_chunk_session_dirs(root):
            if sid not in active_sessions and not db.execute(
                "SELECT 1 FROM upload_sessions WHERE id=?", (sid,)
            ).fetchone():
                cleanup_session_dir(root, sid)

    return GcStats(
        expired_tickets=expired_tickets,
        expired_uploads=expired_uploads,
        expired_sessions=expired_sessions,
        purged_trash=purged_trash,
        pruned_revisions=pruned_revisions,
        pruned_requests=pruned_requests,
        deleted_objects=deleted,
    )
