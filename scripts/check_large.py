"""Offline 5 GiB acceptance test. Requires 16 GiB free in the temporary filesystem."""

import hashlib
import io
import os
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace

from bot_transfer.archive_worker import _pull
from bot_transfer.backup import create_backup, restore_backup
from bot_transfer.db import initialize, transaction
from bot_transfer.storage import object_path

BLOCK = b"local M5 sample!" * 65536
SIZE = 5 * 1024**3


class Stream(io.RawIOBase):
    status = 206

    def __init__(self, offset):
        self.left = SIZE - offset
        self.headers = {"Content-Range": f"bytes {offset}-{SIZE - 1}/{SIZE}"}

    def read(self, size):
        assert size == len(BLOCK)
        if self.left:
            self.left -= size
            return BLOCK
        return b""


def main():
    with tempfile.TemporaryDirectory(prefix="bt-size-") as temp:
        folder = Path(temp)
        if shutil.disk_usage(temp).free < 16 * 1024**3:
            raise RuntimeError("insufficient space for the local test")
        for name in list(os.environ):
            if name.startswith("BOT_TRANSFER_"):
                del os.environ[name]
        source = folder / "synthetic"
        initialize(source)
        h = hashlib.sha256()
        for _ in range(SIZE // len(BLOCK)):
            h.update(BLOCK)
        digest = h.hexdigest()
        dest = object_path(source, digest)
        dest.parent.mkdir()
        dest.with_suffix(".part").write_bytes(BLOCK)
        remote = SimpleNamespace(request=lambda *args, offset, **kwargs: Stream(offset))
        _pull(remote, source, {}, {"sha256": digest, "size": SIZE})
        with transaction(source, write=True) as db:
            db.execute("INSERT INTO objects(sha256,size) VALUES(?,?)", (digest, SIZE))
            db.execute(
                "INSERT INTO entries(space_id,revision,path,sha256) VALUES('shared',0,'test.bin',?)",
                (digest,),
            )
        key = os.urandom(32)
        target = folder / "restored"
        create_backup(source, folder / "backup.enc", archive_key=key)
        result = restore_backup(folder / "backup.enc", target, archive_key=key)
        assert (
            result.objects_restored == 1
            and object_path(target, digest).stat().st_size == SIZE
        )
        with object_path(target, digest).open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
        print("5 GiB local resume, encrypted backup and restore passed")


if __name__ == "__main__":
    main()
