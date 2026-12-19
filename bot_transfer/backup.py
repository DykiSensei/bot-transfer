"""Consistent online SQLite + object backup and verified empty-directory restore."""

import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import tarfile
import tempfile
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import audit
from .crypto import (
    MAGIC,
    encryption_required,
    is_encrypted_file,
    key_fingerprint,
    load_master_key,
)
from .db import backup_database, transaction
from .storage import iter_object_bytes, object_path

BACKUP_FORMAT = "bot-transfer-backup-1"
BACKUP_AAD = b"bot-transfer-backup-v1"


@dataclass(frozen=True)
class BackupResult:
    archive: str
    schema_version: int
    objects_count: int
    encrypted_objects: int
    archive_encrypted: bool
    master_key_fingerprint: str | None


@dataclass(frozen=True)
class RestoreResult:
    target_root: str
    schema_version: int
    objects_restored: int
    encrypted_verified: int
    integrity: str


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


class _ArchiveWriter:
    """Write the original BTENC1 backup envelope incrementally."""

    def __init__(self, output, key):
        self.output = output
        self.encryptor = None
        if key is not None:
            nonce = os.urandom(12)
            output.write(MAGIC + nonce)
            self.encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
            self.encryptor.authenticate_additional_data(BACKUP_AAD)

    def write(self, data):
        self.output.write(self.encryptor.update(data) if self.encryptor else data)
        return len(data)

    def finish(self):
        if self.encryptor:
            self.output.write(self.encryptor.finalize())
            self.output.write(self.encryptor.tag)
        self.output.flush()
        os.fsync(self.output.fileno())


@contextmanager
def _archive_input(path, key, scratch):
    with path.open("rb") as source:
        if source.read(len(MAGIC)) != MAGIC:
            if encryption_required():
                raise RuntimeError("production restore requires an encrypted backup")
            source.seek(0)
            yield source
            return
        if not key:
            raise RuntimeError("backup key required")
        nonce = source.read(12)
        remaining = os.fstat(source.fileno()).st_size - source.tell() - 16
        if remaining < 1:
            raise ValueError("incomplete archive")
        source.seek(-16, os.SEEK_END)
        decoder = Cipher(
            algorithms.AES(key), modes.GCM(nonce, source.read(16))
        ).decryptor()
        decoder.authenticate_additional_data(BACKUP_AAD)
        source.seek(len(MAGIC) + 12)
        # Never parse any plaintext before the authentication tag is verified.
        with tempfile.TemporaryFile(dir=scratch) as verified:
            while remaining:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError("incomplete archive")
                verified.write(decoder.update(chunk))
                remaining -= len(chunk)
            try:
                verified.write(decoder.finalize())
            except InvalidTag as exc:
                raise ValueError("backup authentication failed") from exc
            verified.seek(0)
            yield verified


@contextmanager
def _output(destination, key):
    fd, name = tempfile.mkstemp(dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as output:
            writer = _ArchiveWriter(output, key)
            with tarfile.open(fileobj=writer, mode="w|gz") as tf:
                yield tf
            writer.finish()
        os.replace(name, destination)
    finally:
        Path(name).unlink(missing_ok=True)


def create_backup(
    root: Path,
    destination: Path,
    *,
    archive_key: bytes | None = None,
) -> BackupResult:
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    master_key = load_master_key()
    fp = key_fingerprint(master_key) if master_key is not None else None
    now = int(time.time())

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        snap_db = tmp_dir / "metadata.sqlite3"
        backup_database(root, snap_db)

        with closing(sqlite3.connect(snap_db)) as conn:
            conn.row_factory = sqlite3.Row
            schema_version = conn.execute("PRAGMA user_version").fetchone()[0]
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise RuntimeError(
                    f"source database failed integrity check: {integrity}"
                )
            obj_rows = conn.execute(
                "SELECT sha256, size, encrypted FROM online_objects ORDER BY sha256"
            ).fetchall()

        manifest_objects = []
        encrypted_count = 0
        for r in obj_rows:
            sha = r["sha256"]
            p = object_path(root, sha)
            if not p.exists():
                raise FileNotFoundError(f"missing object on disk: {sha}")
            on_disk_enc = is_encrypted_file(p)
            if on_disk_enc:
                encrypted_count += 1
            manifest_objects.append(
                {
                    "sha256": sha,
                    "size": r["size"],
                    "encrypted": on_disk_enc,
                    "disk_sha256": _file_sha256(p),
                }
            )

        manifest = {
            "format": BACKUP_FORMAT,
            "created_at": now,
            "schema_version": schema_version,
            "db_sha256": _file_sha256(snap_db),
            "master_key_fingerprint": fp,
            "objects": manifest_objects,
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")

        with _output(destination, archive_key) as tf:
            m_info = tarfile.TarInfo("manifest.json")
            m_info.size = len(manifest_bytes)
            m_info.mtime = now
            tf.addfile(m_info, io.BytesIO(manifest_bytes))
            tf.add(snap_db, arcname="metadata.sqlite3")
            for item in manifest_objects:
                sha = item["sha256"]
                tf.add(object_path(root, sha), arcname=f"objects/{sha[:2]}/{sha}")

    with transaction(root, write=True) as db:
        audit.record(
            db,
            action="admin.backup",
            status=200,
            actor="admin",
            target=destination.name,
            detail=f"objects={len(manifest_objects)} encrypted_archive={int(archive_key is not None)}",
            now=now,
        )

    return BackupResult(
        archive=str(destination),
        schema_version=schema_version,
        objects_count=len(manifest_objects),
        encrypted_objects=encrypted_count,
        archive_encrypted=archive_key is not None,
        master_key_fingerprint=fp,
    )


def restore_backup(
    archive_path: Path,
    target_root: Path,
    *,
    archive_key: bytes | None = None,
    verify_decrypt: bool = True,
) -> RestoreResult:
    if target_root.exists() and any(target_root.iterdir()):
        raise RuntimeError("target restore directory must be empty")
    target_root.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target_root.parent) as tmp:
        stage = Path(tmp) / "data"
        stage.mkdir(mode=0o700)
        with _archive_input(archive_path, archive_key, tmp) as raw:
            try:
                result = _restore_stream(raw, stage, target_root, verify_decrypt)
            except (
                tarfile.TarError,
                EOFError,
                KeyError,
                TypeError,
                AttributeError,
            ) as exc:
                raise ValueError("invalid backup archive") from exc
        if target_root.exists():
            target_root.rmdir()  # refuses directories populated during verification
        stage.rename(target_root)
        return result


def _restore_stream(raw, target_root, final, verify_decrypt):
    (target_root / "objects").mkdir(mode=0o700)
    (target_root / "chunks").mkdir(mode=0o700)
    with tarfile.open(fileobj=raw, mode="r|gz") as tf:

        def member(name):
            m = tf.next()
            if not m or not m.isfile() or m.name != name:
                raise ValueError("unexpected backup member")
            return tf.extractfile(m)

        def copy(name, dest, expected):
            with member(name) as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            if _file_sha256(dest) != expected:
                raise ValueError("archive member failed checksum")

        with member("manifest.json") as stream:
            manifest = json.load(stream)
        if manifest["format"] != BACKUP_FORMAT:
            raise ValueError("unsupported backup format")
        copy(
            "metadata.sqlite3", target_root / "metadata.sqlite3", manifest["db_sha256"]
        )
        expected_objects = manifest["objects"]
        for item in expected_objects:
            sha = item["sha256"]
            if not re.fullmatch("[a-f0-9]{64}", sha):
                raise ValueError("invalid archive object name")
            dest = object_path(target_root, sha)
            dest.parent.mkdir(mode=0o700, exist_ok=True)
            copy(f"objects/{sha[:2]}/{sha}", dest, item["disk_sha256"])
            if is_encrypted_file(dest) != item["encrypted"] or (
                not item["encrypted"]
                and (item["disk_sha256"] != sha or dest.stat().st_size != item["size"])
            ):
                raise ValueError("invalid object metadata")
        if tf.next() is not None:
            raise ValueError("unexpected extra archive member")

    with closing(sqlite3.connect(target_root / "metadata.sqlite3")) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        if conn.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
            raise RuntimeError("failed to enable WAL on restored database")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"restored database integrity check failed: {integrity}")
        fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
        if fk_errors:
            raise RuntimeError(f"restored database has {len(fk_errors)} FK errors")
        schema_version = conn.execute("PRAGMA user_version").fetchone()[0]
        if schema_version not in (4, 5, 6, 7) or schema_version != manifest["schema_version"]:
            raise ValueError("unsupported backup schema")
        table = "online_objects" if schema_version >= 5 else "objects"
        actual = dict(conn.execute(f"SELECT sha256,size FROM {table}"))
        if actual != {item["sha256"]: item["size"] for item in expected_objects}:
            raise ValueError("manifest disagrees with database")
        # Old snapshots are not authoritative for live credentials or scheduled deletion.
        with conn:
            conn.execute(
                "UPDATE api_keys SET revoked_at=? WHERE revoked_at IS NULL",
                (int(time.time()),),
            )
            conn.execute("DELETE FROM tickets")
            conn.execute("DELETE FROM upload_sessions")
            conn.execute("DELETE FROM uploads")
            conn.execute("DELETE FROM grants")
            conn.execute("UPDATE clients SET enabled=0")
            if schema_version >= 5:
                conn.execute("UPDATE archive_spaces SET enabled=0")
                conn.execute("DELETE FROM pending_evictions")
                if conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='runtime_state'"
                ).fetchone():
                    conn.execute("DELETE FROM runtime_state")
            if schema_version >= 6:
                conn.execute("DELETE FROM oauth_tokens")
                conn.execute("DELETE FROM oauth_codes")
                conn.execute("DELETE FROM mcp_approvals")
                conn.execute("DELETE FROM oauth_grants")
                conn.execute("DELETE FROM oauth_clients")
            if schema_version >= 7:
                conn.execute("DELETE FROM upload_tickets")
            audit.record(
                conn,
                action="admin.restore",
                status=200,
                actor="admin",
                detail="credentials reset",
            )

    master_key = load_master_key()
    verified_encrypted = 0
    if verify_decrypt:
        for item in expected_objects:
            sha = item["sha256"]
            if item["encrypted"]:
                if master_key is None:
                    raise RuntimeError(
                        "restored backup contains encrypted objects; set master key to verify decryption"
                    )
                h = hashlib.sha256()
                total = 0
                for chunk in iter_object_bytes(target_root, sha, master_key=master_key):
                    h.update(chunk)
                    total += len(chunk)
                if h.hexdigest() != sha or total != item["size"]:
                    raise RuntimeError(
                        f"decrypted object {sha} failed SHA-256 verification"
                    )
                verified_encrypted += 1

    return RestoreResult(
        target_root=str(final),
        schema_version=schema_version,
        objects_restored=len(expected_objects),
        encrypted_verified=verified_encrypted,
        integrity=integrity,
    )
