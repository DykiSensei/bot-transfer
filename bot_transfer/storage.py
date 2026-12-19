"""Immutable local objects (plaintext or AES-256-GCM encrypted) and chunk staging."""

import hashlib
import io
import os
import shutil
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from sqlite3 import Connection
from tempfile import mkstemp
from typing import BinaryIO

from fastapi import HTTPException

from .crypto import decrypt_range, encrypt_stream, is_encrypted_file, load_master_key
from .db import transaction

KIB = 1024
MIB = 1024 * KIB
GIB = 1024 * MIB
MAX_FILE = 32 * MIB
MAX_CHUNKED_FILE = 5 * GIB
MIN_CHUNK_SIZE = 4 * KIB
DEFAULT_CHUNK_SIZE = 8 * MIB
MAX_CHUNK_SIZE = 16 * MIB


def object_path(root: Path, digest: str) -> Path:
    return root / "objects" / digest[:2] / digest


def chunk_dir(root: Path, session_id: str) -> Path:
    return root / "chunks" / session_id


def part_path(root: Path, session_id: str, part_number: int) -> Path:
    return chunk_dir(root, session_id) / f"{part_number:06d}.part"


def delete_object(root: Path, digest: str) -> bool:
    path = object_path(root, digest)
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    try:
        path.parent.rmdir()
    except OSError:
        pass
    return True


def cleanup_session_dir(root: Path, session_id: str) -> None:
    shutil.rmtree(chunk_dir(root, session_id), ignore_errors=True)


def list_chunk_session_dirs(root: Path) -> list[str]:
    base = root / "chunks"
    if not base.exists():
        return []
    return [entry.name for entry in base.iterdir() if entry.is_dir()]


def inventory(root: Path, db: Connection) -> dict:
    """Non-destructive inventory. A live upload can appear as a temporary file."""
    known = {row[0] for row in db.execute("SELECT sha256 FROM online_objects")}
    files = set()
    other = 0
    total = 0
    for path in (root / "objects").rglob("*"):
        if path.is_file():
            try:
                total += path.stat().st_size
            except FileNotFoundError:
                continue
            if len(path.name) == 64 and path == object_path(root, path.name):
                files.add(path.name)
            else:
                other += 1
    chunks = sum(
        p.stat().st_size for p in (root / "chunks").rglob("*.part") if p.is_file()
    )
    return {
        "objects_bytes": total,
        "chunks_bytes": chunks,
        "temporary_files": other,
        "interrupted_evictions": db.execute(
            "SELECT count(*) FROM pending_evictions"
        ).fetchone()[0],
        "missing_objects": sorted(known - files),
        "unregistered_objects": sorted(files - known),
    }


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


@contextmanager
def object_transaction(root: Path) -> Iterator[tuple[Connection, set[str]]]:
    """Publish under SQLite's writer lock. Undo only our unregistered files on failure."""
    created: set[str] = set()
    try:
        with transaction(root, write=True) as db:
            yield db, created
    except BaseException:
        if created:
            with transaction(root, write=True) as db:
                for digest in created:
                    if not db.execute(
                        "SELECT 1 FROM online_objects WHERE sha256=?", (digest,)
                    ).fetchone():
                        delete_object(root, digest)
        raise


def install(root: Path, temporary: Path, digest: str, created: set[str]) -> bool:
    """All object publishers hold BEGIN IMMEDIATE through install and registration."""
    final = object_path(root, digest)
    final.parent.mkdir(mode=0o700, exist_ok=True)
    if not final.exists():
        os.replace(temporary, final)
        created.add(digest)
        _sync_directory(final.parent)
        _sync_directory(final.parent.parent)
    encrypted = is_encrypted_file(final)
    if load_master_key() is not None and not encrypted:
        raise HTTPException(
            503, "existing plaintext object requires encryption migration"
        )
    return encrypted


def measure(
    source: BinaryIO, size: int | None = None, sha256: str | None = None
) -> tuple[str, int]:
    """Multipart spools and inline BytesIO are seekable. Hash before reserving disk."""
    digest = hashlib.sha256()
    length = 0
    source.seek(0)
    while chunk := source.read(MIB):
        length += len(chunk)
        if length > MAX_FILE:
            raise HTTPException(413, "file exceeds size limit")
        digest.update(chunk)
    actual = digest.hexdigest()
    if (size is not None and size != length) or (
        sha256 is not None and sha256 != actual
    ):
        raise HTTPException(422, "file length or digest mismatch")
    source.seek(0)
    return actual, length


def persist(
    root: Path, source: BinaryIO, digest: str, length: int, created: set[str]
) -> bool:
    key = load_master_key()
    fd, name = mkstemp(dir=root / "objects", prefix="pending-")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as target:
            if key is not None:
                encrypt_stream(source, target, key, digest, length)
            else:
                shutil.copyfileobj(source, target, MIB)
            target.flush()
            os.fsync(target.fileno())
        return install(root, temporary, digest, created)
    finally:
        temporary.unlink(missing_ok=True)


def persist_part(
    root: Path,
    session_id: str,
    part_number: int,
    data: bytes,
    expected_size: int,
    expected_sha256: str | None = None,
) -> tuple[str, int]:
    length = len(data)
    if length > MAX_CHUNK_SIZE:
        raise HTTPException(413, "chunk exceeds size limit")
    if length != expected_size:
        raise HTTPException(
            422, f"part length mismatch: expected {expected_size}, got {length}"
        )
    actual = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and actual != expected_sha256:
        raise HTTPException(422, "part sha256 mismatch")

    session_folder = chunk_dir(root, session_id)
    session_folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, name = mkstemp(dir=session_folder)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as target:
            key = load_master_key()
            if key is None:
                target.write(data)
            else:
                encrypt_stream(
                    io.BytesIO(data), target, key, f"{session_id}/{part_number}", length
                )
            target.flush()
            os.fsync(target.fileno())
        final = part_path(root, session_id, part_number)
        os.replace(temporary, final)
        _sync_directory(session_folder)
        return actual, length
    finally:
        temporary.unlink(missing_ok=True)


class _PartReader:
    """Read across part boundaries without ever creating a merged plaintext file."""

    def __init__(self, chunks: Iterator[bytes]):
        self.chunks = chunks
        self.buffer = bytearray()
        self.digest = hashlib.sha256()
        self.length = 0

    def read(self, size: int) -> bytes:
        while len(self.buffer) < size:
            chunk = next(self.chunks, None)
            if chunk is None:
                break
            self.buffer.extend(chunk)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        self.length += len(data)
        self.digest.update(data)
        return data


def _part_chunks(
    root: Path, session_id: str, sizes: list[int], key: bytes | None
) -> Iterator[bytes]:
    for number, size in enumerate(sizes, 1):
        path = part_path(root, session_id, number)
        try:
            if path.stat().st_size == size:  # M4 or unencrypted development part
                with path.open("rb") as source:
                    while chunk := source.read(65536):
                        yield chunk
            elif key is not None:
                yield from decrypt_range(path, key, f"{session_id}/{number}")
            else:
                raise HTTPException(503, "encrypted part requires master key")
        except FileNotFoundError as exc:
            raise HTTPException(409, f"missing part {number}") from exc
        except ValueError as exc:
            raise HTTPException(422, "part integrity check failed") from exc


@contextmanager
def assemble_parts(
    root: Path,
    session_id: str,
    sizes: list[int],
    expected_size: int,
    expected_sha256: str,
) -> Iterator[Path]:
    key = load_master_key()
    reader = _PartReader(_part_chunks(root, session_id, sizes, key))
    fd, name = mkstemp(dir=root / "objects", prefix="pending-")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as target:
            if key is not None:
                encrypt_stream(reader, target, key, expected_sha256, expected_size)
            else:
                shutil.copyfileobj(reader, target, MIB)
            if (
                reader.length != expected_size
                or reader.digest.hexdigest() != expected_sha256
            ):
                raise HTTPException(422, "assembled file length or sha256 mismatch")
            target.flush()
            os.fsync(target.fileno())
        yield temporary
    finally:
        temporary.unlink(missing_ok=True)


def iter_object_bytes(
    root: Path,
    digest: str,
    *,
    start: int = 0,
    end: int | None = None,
    master_key: bytes | None = None,
) -> Iterator[bytes]:
    """Stream plaintext bytes for an object, transparently decrypting BTENC1 objects."""
    path = object_path(root, digest)
    if is_encrypted_file(path):
        key = master_key if master_key is not None else load_master_key()
        if key is None:
            raise HTTPException(500, "master key required to read encrypted object")
        yield from decrypt_range(path, key, digest, start=start, end=end)
        return

    with path.open("rb") as fh:
        file_size = os.fstat(fh.fileno()).st_size
        actual_end = file_size - 1 if end is None else min(end, file_size - 1)
        if start < 0 or start > actual_end:
            return
        fh.seek(start)
        remaining = actual_end - start + 1
        while remaining > 0:
            chunk = fh.read(min(MIB, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk


def read_object_prefix(
    root: Path, digest: str, max_bytes: int, *, master_key: bytes | None = None
) -> bytes:
    if max_bytes <= 0:
        return b""
    chunks = list(
        iter_object_bytes(
            root, digest, start=0, end=max_bytes - 1, master_key=master_key
        )
    )
    return b"".join(chunks)


def encrypt_object_inplace(
    root: Path, digest: str, expected_size: int, master_key: bytes
) -> bool:
    """Atomically encrypt a plaintext object on disk after verifying its SHA-256."""
    final = object_path(root, digest)
    if not final.exists():
        raise FileNotFoundError(f"missing object {digest}")
    if is_encrypted_file(final):
        return False

    h = hashlib.sha256()
    actual_size = 0
    with final.open("rb") as fh:
        while chunk := fh.read(MIB):
            h.update(chunk)
            actual_size += len(chunk)
    if h.hexdigest() != digest or actual_size != expected_size:
        raise ValueError(f"object {digest} failed integrity check before encryption")

    enc_fd, enc_name = mkstemp(dir=final.parent)
    temp_enc = Path(enc_name)
    try:
        with final.open("rb") as src, os.fdopen(enc_fd, "wb") as dst:
            encrypt_stream(src, dst, master_key, digest, expected_size)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(temp_enc, final)
        _sync_directory(final.parent)
        return True
    finally:
        temp_enc.unlink(missing_ok=True)
