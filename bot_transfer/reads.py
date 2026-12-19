"""Space discovery, scoped manifests, history, trash browsing, and downloads."""

import hashlib
import secrets
import time
from pathlib import Path
from sqlite3 import Connection
from urllib.parse import quote

from fastapi import HTTPException
from fastapi.responses import FileResponse, StreamingResponse

from . import audit
from .access import active_grants, authenticate, can_read
from .crypto import is_encrypted_file, load_master_key
from .db import transaction
from .models import (
    Diff,
    DiffAdded,
    DiffDeleted,
    DiffModified,
    FileEntry,
    GrantScope,
    History,
    Index,
    Manifest,
    Project,
    RevisionSummary,
    SpaceSummary,
    Ticket,
    TicketRequest,
    TrashItem,
    TrashList,
    Usage,
    project_name,
)
from .quotas import compute_space_usage
from .storage import iter_object_bytes, object_path


def discover(root: Path, origin: str, key: str) -> Index:
    with transaction(root) as db:
        now = int(time.time())
        who = authenticate(db, key)
        rows = db.execute(
            """SELECT s.id, s.kind, s.head, g.prefix, g.can_write, g.expires_at
               FROM spaces s
               JOIN grants g ON g.space_id = s.id
               WHERE g.client_id = ?
                 AND (g.expires_at IS NULL OR g.expires_at > ?)
               ORDER BY s.id, g.prefix""",
            (who.client, now),
        ).fetchall()

        grouped: dict[str, dict] = {}
        for r in rows:
            sid = r["id"]
            entry = grouped.get(sid)
            if entry is None:
                entry = {
                    "id": sid,
                    "kind": r["kind"],
                    "revision": r["head"],
                    "can_write": False,
                    "scopes": [],
                    "url": f"{origin}/{sid}/index.json",
                }
                grouped[sid] = entry
            write_flag = bool(r["can_write"])
            entry["can_write"] = entry["can_write"] or write_flag
            entry["scopes"].append(
                GrantScope(
                    prefix=r["prefix"],
                    can_write=write_flag,
                    expires_at=r["expires_at"],
                )
            )

        spaces = [SpaceSummary(**item) for item in grouped.values()]
        projects = [
            Project(
                id=item["id"].removeprefix("projects/"),
                revision=item["revision"],
                can_write=item["can_write"],
                url=item["url"],
            )
            for item in grouped.values()
            if item["kind"] == "project"
        ]
        return Index(projects=projects, spaces=spaces)


def manifest(
    root: Path,
    origin: str,
    key: str,
    space_id: str,
    revision: int | None,
    prefix: str,
) -> Manifest:
    with transaction(root) as db:
        now = int(time.time())
        head, grants = active_grants(db, authenticate(db, key), space_id, now)
        if revision is None:
            revision = head
        info = db.execute(
            """SELECT author, message, created_at, pinned FROM revisions
               WHERE space_id = ? AND revision = ?""",
            (space_id, revision),
        ).fetchone()
        if not info:
            raise HTTPException(404, "revision not found")
        file_rows = db.execute(
            """SELECT e.path, e.sha256, o.size, o.evicted_at
               FROM entries e JOIN objects o USING(sha256)
               WHERE e.space_id = ? AND e.revision = ? AND instr(e.path, ?) = 1
               ORDER BY e.path""",
            (space_id, revision, prefix),
        ).fetchall()
        dir_rows = db.execute(
            """SELECT path FROM directories
               WHERE space_id = ? AND revision = ?
               ORDER BY path""",
            (space_id, revision),
        ).fetchall()
        base = f"{origin}/{space_id}/revisions/{revision}/files/"
        files = [
            FileEntry(
                path=row["path"],
                size=row["size"],
                sha256=row["sha256"],
                url=base + quote(row["path"]),
                available=row["evicted_at"] is None,
            )
            for row in file_rows
            if can_read(grants, row["path"])
        ]
        dirs = [
            row["path"]
            for row in dir_rows
            if (not prefix or (row["path"] + "/").startswith(prefix))
            and can_read(grants, row["path"], is_dir=True)
        ]
        full = any(not g.prefix for g in grants)
        return Manifest(
            project=project_name(space_id),
            space=space_id,
            revision=revision,
            author=info["author"] if full else None,
            message=info["message"] if full else "",
            created_at=info["created_at"] if full else 0,
            pinned=full and bool(info["pinned"]),
            files=files,
            directories=dirs,
        )


def history(root: Path, key: str, space_id: str, limit: int = 50) -> History:
    with transaction(root) as db:
        now = int(time.time())
        head, grants = active_grants(db, authenticate(db, key), space_id, now)
        if not any(not g.prefix for g in grants):
            raise HTTPException(403, "full-space permission required")
        rows = db.execute(
            """SELECT revision, author, message, created_at, pinned, base_revision
               FROM revisions
               WHERE space_id = ?
               ORDER BY revision DESC
               LIMIT ?""",
            (space_id, limit),
        ).fetchall()
        return History(
            project=project_name(space_id),
            space=space_id,
            head=head,
            revisions=[
                RevisionSummary(
                    revision=r["revision"],
                    author=r["author"],
                    message=r["message"],
                    created_at=r["created_at"],
                    pinned=bool(r["pinned"]),
                    base_revision=r["base_revision"],
                )
                for r in rows
            ],
        )


def diff(
    root: Path,
    origin: str,
    key: str,
    space_id: str,
    from_rev: int,
    to_rev: int,
    prefix: str = "",
) -> Diff:
    with transaction(root) as db:
        now = int(time.time())
        _, grants = active_grants(db, authenticate(db, key), space_id, now)
        for rev in (from_rev, to_rev):
            if not db.execute(
                "SELECT 1 FROM revisions WHERE space_id = ? AND revision = ?",
                (space_id, rev),
            ).fetchone():
                raise HTTPException(404, f"revision {rev} not found")

        def load_visible(rev: int) -> tuple[dict[str, tuple[str, int]], set[str]]:
            f_rows = db.execute(
                """SELECT e.path, e.sha256, o.size
                   FROM entries e JOIN objects o USING(sha256)
                   WHERE e.space_id = ? AND e.revision = ? AND instr(e.path, ?) = 1""",
                (space_id, rev, prefix),
            ).fetchall()
            d_rows = db.execute(
                "SELECT path FROM directories WHERE space_id = ? AND revision = ?",
                (space_id, rev),
            ).fetchall()
            files = {
                r["path"]: (r["sha256"], r["size"])
                for r in f_rows
                if can_read(grants, r["path"])
            }
            dirs = {
                r["path"]
                for r in d_rows
                if (not prefix or (r["path"] + "/").startswith(prefix))
                and can_read(grants, r["path"], is_dir=True)
            }
            return files, dirs

        old_files, old_dirs = load_visible(from_rev)
        new_files, new_dirs = load_visible(to_rev)

        base = f"{origin}/{space_id}/revisions/{to_rev}/files/"
        added: list[DiffAdded] = []
        modified: list[DiffModified] = []
        deleted: list[DiffDeleted] = []

        for path in sorted(set(old_files) | set(new_files)):
            in_old = path in old_files
            in_new = path in new_files
            if in_new and not in_old:
                sha, size = new_files[path]
                added.append(
                    DiffAdded(path=path, size=size, sha256=sha, url=base + quote(path))
                )
            elif in_old and not in_new:
                old_sha, old_size = old_files[path]
                deleted.append(
                    DiffDeleted(path=path, old_size=old_size, old_sha256=old_sha)
                )
            else:
                old_sha, old_size = old_files[path]
                new_sha, new_size = new_files[path]
                if old_sha != new_sha:
                    modified.append(
                        DiffModified(
                            path=path,
                            size=new_size,
                            sha256=new_sha,
                            old_size=old_size,
                            old_sha256=old_sha,
                            url=base + quote(path),
                        )
                    )

        return Diff(
            project=project_name(space_id),
            space=space_id,
            from_revision=from_rev,
            to_revision=to_rev,
            added=added,
            modified=modified,
            deleted=deleted,
            directories_added=sorted(new_dirs - old_dirs),
            directories_deleted=sorted(old_dirs - new_dirs),
        )


def usage(root: Path, key: str, space_id: str) -> Usage:
    with transaction(root) as db:
        now = int(time.time())
        _, grants = active_grants(db, authenticate(db, key), space_id, now)
        if not any(not g.prefix for g in grants):
            raise HTTPException(403, "full-space permission required")
        stats = compute_space_usage(db, space_id, now)
        return Usage(
            project=project_name(space_id),
            space=space_id,
            unique_bytes=stats.unique_bytes,
            snapshot_bytes=stats.snapshot_bytes,
            trash_bytes=stats.trash_bytes,
            staged_bytes=stats.staged_bytes,
            quota_bytes=stats.quota_bytes,
            remaining_bytes=stats.remaining_bytes,
        )


def list_trash(
    root: Path, key: str, space_id: str, prefix: str = ""
) -> TrashList:
    with transaction(root) as db:
        now = int(time.time())
        _, grants = active_grants(db, authenticate(db, key), space_id, now)
        rows = db.execute(
            """SELECT t.id, t.path, o.size, t.sha256, t.deleted_by,
                      t.source_revision, t.deleted_in_revision, t.deleted_at, t.expires_at
               FROM trash t JOIN objects o USING(sha256)
               WHERE t.space_id = ?
                 AND t.restored_at IS NULL
                 AND t.expires_at > ?
                 AND instr(t.path, ?) = 1
               ORDER BY t.deleted_at DESC, t.id ASC""",
            (space_id, now, prefix),
        ).fetchall()
        items = [
            TrashItem(
                id=r["id"],
                path=r["path"],
                size=r["size"],
                sha256=r["sha256"],
                deleted_by=r["deleted_by"],
                source_revision=r["source_revision"],
                deleted_in_revision=r["deleted_in_revision"],
                deleted_at=r["deleted_at"],
                expires_at=r["expires_at"],
            )
            for r in rows
            if can_read(grants, r["path"])
        ]
        return TrashList(project=project_name(space_id), space=space_id, items=items)


def _lookup(db: Connection, space_id: str, revision: int, path: str) -> tuple[str, int]:
    row = db.execute(
        """SELECT e.sha256, o.size, o.evicted_at FROM entries e JOIN objects o USING(sha256)
           WHERE e.space_id = ? AND e.revision = ? AND e.path = ?""",
        (space_id, revision, path),
    ).fetchone()
    if not row:
        raise HTTPException(404, "file not found")
    if row["evicted_at"] is not None:
        raise HTTPException(410, "file no longer online")
    return row["sha256"], row["size"]


def issue(root: Path, origin: str, key: str | object, body: TicketRequest) -> Ticket:
    with transaction(root, write=True) as db:
        now = int(time.time())
        who = authenticate(db, key)
        _, grants = active_grants(db, who, body.space_id, now)
        if not can_read(grants, body.path):
            raise HTTPException(404, "file not found")
        _lookup(db, body.space_id, body.revision, body.path)
        db.execute("DELETE FROM tickets WHERE expires_at <= ?", (now,))
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        expires = now + 600
        db.execute(
            """INSERT INTO tickets (token_hash, key_id, oauth_grant_id, space_id, revision, path, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                digest,
                None if who.oauth_grant_id is not None else who.key_id,
                who.oauth_grant_id,
                body.space_id,
                body.revision,
                body.path,
                expires,
            ),
        )
        audit.record(
            db,
            action="ticket.issue",
            status=200,
            actor=who.client,
            key_id=who.key_id,
            space_id=body.space_id,
            target=body.path,
            revision=body.revision,
            now=now,
        )
    return Ticket(url=f"{origin}/d/{token}", expires_at=expires)


def _content_disposition(path: str) -> str:
    filename = path.rsplit("/", 1)[-1]
    ascii_name = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else "_" for c in filename) or "download"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{encoded}"


def _parse_single_range(header: str, size: int) -> tuple[int, int]:
    spec = header.strip()
    if not spec.lower().startswith("bytes=") or "," in spec:
        raise HTTPException(416, "range not satisfiable", headers={"Content-Range": f"bytes */{size}"})
    part = spec[6:].strip()
    start_s, sep, end_s = part.partition("-")
    if not sep or size == 0:
        raise HTTPException(416, "range not satisfiable", headers={"Content-Range": f"bytes */{size}"})
    try:
        if not start_s:
            suffix = int(end_s)
            if suffix <= 0:
                raise ValueError
            start = max(0, size - suffix)
            end = size - 1
        else:
            start = int(start_s)
            end = size - 1 if not end_s else min(int(end_s), size - 1)
    except ValueError as exc:
        raise HTTPException(416, "range not satisfiable", headers={"Content-Range": f"bytes */{size}"}) from exc
    if start < 0 or start >= size or start > end:
        raise HTTPException(416, "range not satisfiable", headers={"Content-Range": f"bytes */{size}"})
    return start, end


def _attachment(
    root: Path, digest: str, path: str, size: int, range_header: str | None = None
) -> FileResponse | StreamingResponse:
    obj_file = object_path(root, digest)
    if not is_encrypted_file(obj_file):
        return FileResponse(
            obj_file,
            filename=path.rsplit("/", 1)[-1],
            media_type="application/octet-stream",
        )
    master_key = load_master_key()
    if master_key is None:
        raise HTTPException(500, "master key required to read encrypted object")

    headers = {
        "Content-Disposition": _content_disposition(path),
        "Accept-Ranges": "bytes",
    }
    if range_header:
        start, end = _parse_single_range(range_header, size)
        length = end - start + 1
        headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        headers["Content-Length"] = str(length)
        return StreamingResponse(
            iter_object_bytes(root, digest, start=start, end=end, master_key=master_key),
            status_code=206,
            media_type="application/octet-stream",
            headers=headers,
        )
    headers["Content-Length"] = str(size)
    return StreamingResponse(
        iter_object_bytes(root, digest, start=0, end=None, master_key=master_key),
        status_code=200,
        media_type="application/octet-stream",
        headers=headers,
    )


def download(
    root: Path,
    key: str,
    space_id: str,
    revision: int,
    path: str,
    range_header: str | None = None,
) -> FileResponse | StreamingResponse:
    with transaction(root) as db:
        now = int(time.time())
        who = authenticate(db, key)
        _, grants = active_grants(db, who, space_id, now)
        if not can_read(grants, path):
            raise HTTPException(404, "file not found")
        digest, size = _lookup(db, space_id, revision, path)
    response = _attachment(root, digest, path, size, range_header)
    audit.record_standalone(
        root,
        action="file.download",
        status=response.status_code,
        actor=who.client,
        key_id=who.key_id,
        space_id=space_id,
        target=path,
        revision=revision,
    )
    return response


def redeem(
    root: Path, token: str, range_header: str | None = None
) -> FileResponse | StreamingResponse:
    with transaction(root) as db:
        now = int(time.time())
        row = db.execute(
            """SELECT t.space_id, t.revision, t.path, e.sha256, o.size,
                      c.id AS client_id, coalesce(t.key_id, t.oauth_grant_id) AS audit_key_id
               FROM tickets t
               JOIN entries e USING (space_id, revision, path)
               JOIN online_objects o USING (sha256)
               LEFT JOIN api_keys k ON t.key_id = k.id AND k.revoked_at IS NULL
               LEFT JOIN oauth_grants og ON t.oauth_grant_id = og.id AND og.revoked_at IS NULL
               JOIN clients c ON c.id = coalesce(k.client_id, og.bt_client_id)
               WHERE t.token_hash = ?
                 AND t.expires_at > ?
                 AND ((t.key_id IS NOT NULL AND k.id IS NOT NULL)
                      OR (t.oauth_grant_id IS NOT NULL AND og.id IS NOT NULL))
                 AND c.enabled = 1
                 AND EXISTS (
                     SELECT 1 FROM grants g
                     WHERE g.client_id = c.id
                       AND g.space_id = t.space_id
                       AND (g.expires_at IS NULL OR g.expires_at > ?)
                       AND (g.prefix = '' OR instr(t.path, g.prefix) = 1)
                 )""",
            (hashlib.sha256(token.encode()).hexdigest(), now, now),
        ).fetchone()
        if not row:
            raise HTTPException(404, "ticket not found")
    response = _attachment(root, row["sha256"], row["path"], row["size"], range_header)
    audit.record_standalone(
        root,
        action="ticket.redeem",
        status=response.status_code,
        actor=row["client_id"],
        key_id=row["audit_key_id"],
        space_id=row["space_id"],
        target=row["path"],
        revision=row["revision"],
    )
    return response


def read_text_file(
    root: Path,
    key: str | object,
    space_id: str,
    revision: int | None,
    path: str,
    max_bytes: int = 262144,
) -> dict:
    with transaction(root) as db:
        now = int(time.time())
        who = authenticate(db, key)
        head, grants = active_grants(db, who, space_id, now)
        rev = head if revision is None else revision
        if not db.execute(
            "SELECT 1 FROM revisions WHERE space_id = ? AND revision = ?",
            (space_id, rev),
        ).fetchone():
            raise HTTPException(404, "revision not found")
        if not can_read(grants, path):
            raise HTTPException(404, "file not found")
        digest, size = _lookup(db, space_id, rev, path)
    if size > max_bytes:
        raise HTTPException(
            413,
            f"file size {size} exceeds read_file limit {max_bytes}; use create_download_ticket for large/binary files",
        )
    obj_file = object_path(root, digest)
    master_key = load_master_key() if is_encrypted_file(obj_file) else None
    if is_encrypted_file(obj_file) and master_key is None:
        raise HTTPException(500, "master key required to read encrypted object")
    raw = b"".join(iter_object_bytes(root, digest, master_key=master_key))
    if b"\x00" in raw:
        raise HTTPException(
            415,
            "binary file cannot be returned as UTF-8 text; use create_download_ticket",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            415,
            "file is not valid UTF-8 text; use create_download_ticket",
        ) from exc
    audit.record_standalone(
        root,
        action="file.download",
        status=200,
        actor=who.client,
        key_id=who.key_id,
        space_id=space_id,
        target=path,
        revision=rev,
    )
    return {
        "space": space_id,
        "revision": rev,
        "path": path,
        "size": size,
        "sha256": digest,
        "content": text,
    }
