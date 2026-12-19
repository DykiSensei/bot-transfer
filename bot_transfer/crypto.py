"""Chunked AES-256-GCM encryption at rest with O(1) random-access decryption."""

import base64
import hashlib
import os
import secrets
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"BTENC1\x00\x00"
HEADER_FMT = ">8sIQ12s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 32 bytes
DEFAULT_ENC_CHUNK = 64 * 1024
TAG_SIZE = 16


def generate_master_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def parse_master_key(raw: str) -> bytes:
    text = raw.strip()
    if len(text) == 64:
        try:
            key = bytes.fromhex(text)
            if len(key) == 32:
                return key
        except ValueError:
            pass
    try:
        padded = text + "=" * (-len(text) % 4)
        key = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("invalid master key encoding") from exc
    if len(key) != 32:
        raise ValueError("master key must decode to exactly 32 bytes")
    return key


def encryption_required() -> bool:
    setting = os.getenv("BOT_TRANSFER_REQUIRE_ENCRYPTION", "0")
    if setting not in ("0", "1"):
        raise ValueError("BOT_TRANSFER_REQUIRE_ENCRYPTION must be 0 or 1")
    return setting == "1"


def load_master_key() -> bytes | None:
    key = None
    if key_file := os.getenv("BOT_TRANSFER_MASTER_KEY_FILE"):
        content = Path(key_file).read_text(encoding="utf-8")
        key = parse_master_key(content)
    elif raw := os.getenv("BOT_TRANSFER_MASTER_KEY"):
        key = parse_master_key(raw)
    expected = os.getenv("BOT_TRANSFER_MASTER_KEY_FINGERPRINT")
    if encryption_required() and (key is None or not expected):
        raise RuntimeError("production requires a master key and its pinned fingerprint")
    if expected and (key is None or key_fingerprint(key) != expected):
        raise RuntimeError("master key fingerprint mismatch")
    return key


def key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(b"bt-master-fp:" + key).hexdigest()[:16]


def _chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    prefix = base_nonce[:4]
    tail = int.from_bytes(base_nonce[4:], "big") ^ index
    return prefix + tail.to_bytes(8, "big")


def _chunk_aad(object_id: str, index: int) -> bytes:
    return b"BTENC1:" + object_id.encode("ascii") + struct.pack(">Q", index)


def is_encrypted_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    master_key: bytes,
    object_id: str,
    plaintext_size: int,
    *,
    chunk_size: int = DEFAULT_ENC_CHUNK,
) -> None:
    aes = AESGCM(master_key)
    base_nonce = secrets.token_bytes(12)
    dst.write(struct.pack(HEADER_FMT, MAGIC, chunk_size, plaintext_size, base_nonce))
    index = 0
    written = 0
    if plaintext_size == 0:
        ct = aes.encrypt(_chunk_nonce(base_nonce, 0), b"", _chunk_aad(object_id, 0))
        dst.write(ct)
        return
    while True:
        chunk = src.read(chunk_size)
        if not chunk:
            break
        ct = aes.encrypt(
            _chunk_nonce(base_nonce, index), chunk, _chunk_aad(object_id, index)
        )
        dst.write(ct)
        written += len(chunk)
        index += 1
    if written != plaintext_size:
        raise ValueError("plaintext size mismatch during encryption")


def decrypt_range(
    path: Path,
    master_key: bytes,
    object_id: str,
    start: int = 0,
    end: int | None = None,
) -> Iterator[bytes]:
    """Stream decrypted bytes covering inclusive [start, end] in O(1) seek time."""
    aes = AESGCM(master_key)
    with path.open("rb") as fh:
        header = fh.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE:
            raise ValueError("corrupted encrypted object header")
        magic, chunk_size, plaintext_size, base_nonce = struct.unpack(
            HEADER_FMT, header
        )
        if magic != MAGIC or chunk_size <= 0:
            raise ValueError("invalid encrypted object header")
        if plaintext_size == 0:
            # Verify empty-file GCM tag for tamper detection.
            ct = fh.read(TAG_SIZE)
            try:
                aes.decrypt(_chunk_nonce(base_nonce, 0), ct, _chunk_aad(object_id, 0))
            except InvalidTag as exc:
                raise ValueError("object authentication failed (wrong key or tampered)") from exc
            return

        actual_end = plaintext_size - 1 if end is None else min(end, plaintext_size - 1)
        if start < 0 or start > actual_end:
            return

        first_chunk = start // chunk_size
        last_chunk = actual_end // chunk_size
        enc_stride = chunk_size + TAG_SIZE
        fh.seek(HEADER_SIZE + first_chunk * enc_stride)

        for idx in range(first_chunk, last_chunk + 1):
            expected_plain = (
                chunk_size
                if (idx + 1) * chunk_size <= plaintext_size
                else plaintext_size - idx * chunk_size
            )
            ct = fh.read(expected_plain + TAG_SIZE)
            if len(ct) != expected_plain + TAG_SIZE:
                raise ValueError("truncated encrypted chunk")
            try:
                plain = aes.decrypt(
                    _chunk_nonce(base_nonce, idx), ct, _chunk_aad(object_id, idx)
                )
            except InvalidTag as exc:
                raise ValueError("object authentication failed (wrong key or tampered)") from exc

            chunk_start = idx * chunk_size
            slice_lo = max(0, start - chunk_start)
            slice_hi = min(len(plain), actual_end - chunk_start + 1)
            yield plain[slice_lo:slice_hi]


def encrypt_bytes(data: bytes, master_key: bytes, aad: bytes = b"") -> bytes:
    nonce = secrets.token_bytes(12)
    return MAGIC + nonce + AESGCM(master_key).encrypt(nonce, data, aad)


def decrypt_bytes(blob: bytes, master_key: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < len(MAGIC) + 12 + TAG_SIZE or blob[: len(MAGIC)] != MAGIC:
        raise ValueError("invalid encrypted blob")
    nonce = blob[len(MAGIC) : len(MAGIC) + 12]
    ct = blob[len(MAGIC) + 12 :]
    try:
        return AESGCM(master_key).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise ValueError("decryption failed (wrong key or corrupted data)") from exc
