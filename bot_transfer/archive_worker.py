"""Optional one-shot filesystem archive client. Never interpret file contents."""

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import tempfile
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

_MIB = 1024**2
_SPACE = re.compile(r"(?:shared|(?:projects|private)/[a-z0-9][a-z0-9_-]{0,63})")


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Transport:
    def __init__(self, origin: str, token_file: Path):
        url = urlsplit(origin)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.path not in ("", "/")
            or url.query
            or url.fragment
            or "\\" in origin
            or any(c.isspace() for c in origin)
        ):
            raise ValueError("expected a fixed HTTPS origin")
        self.base = origin.rstrip("/") + "/api/archive/"
        self.token = token_file.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"bta_[a-zA-Z0-9_-]{43}", self.token):
            raise ValueError("expected a dedicated archive credential")
        self.opener = build_opener(ProxyHandler({}), _NoRedirects())

    def request(self, endpoint, *, params=None, body=None, offset=0):
        headers = {"Authorization": "Bearer " + self.token}
        if offset:
            headers["Range"] = f"bytes={offset}-"
        if body is not None:
            headers["Content-Type"] = "application/json"
        url = self.base + endpoint + ("?" + urlencode(params) if params else "")
        req = Request(url, data=body, headers=headers)
        return self.opener.open(req, timeout=60)


def _json(remote, endpoint, **kwargs):
    with remote.request(endpoint, **kwargs) as res:
        if res.status != 200:
            raise RuntimeError("unexpected archive response")
        data = res.read(96 * _MIB + 1)
        if len(data) > 96 * _MIB:
            raise ValueError("manifest size limit")
        return json.loads(data)


def _encoded(data):
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()


def _verify(path, digest, size):
    if path.is_symlink() or path.stat().st_size != size:
        raise ValueError("unexpected NAS object size or type")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("NAS digest mismatch")


def _sync(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _directory(parent, *parts):
    for part in parts:
        child = parent / part
        if child.is_symlink():
            raise ValueError("unsafe NAS directory")
        child.mkdir(mode=0o700, exist_ok=True)
        _sync(parent)
        parent = child
    return parent


def _store_manifest(path, data):
    if path.is_symlink():
        raise ValueError("unsafe NAS manifest")
    if not path.exists():
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            try:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException:
                stream.close()
                tmp.unlink(missing_ok=True)
                raise
        try:
            os.replace(tmp, path)
            _sync(path.parent)
        finally:
            tmp.unlink(missing_ok=True)
    if path.read_bytes() != data:
        raise ValueError("existing NAS manifest differs")


def _pull(remote, root, query, item):
    digest, size = item["sha256"], item["size"]
    if (
        not re.fullmatch("[a-f0-9]{64}", digest)
        or type(size) is not int
        or not 0 <= size <= 5 * 1024**3
    ):
        raise ValueError("invalid object metadata")
    # Only digest-based names ever reach the filesystem. Logical paths stay in JSON.
    dest = _directory(root, "objects", digest[:2]) / digest
    part = dest.with_suffix(".part")
    if part.is_symlink() or dest.is_symlink():
        raise ValueError("unsafe NAS object")
    if not dest.exists():
        offset = part.stat().st_size if part.exists() else 0
        if offset > size:
            raise ValueError("oversized partial object")
        if offset < size or not part.exists():
            with remote.request(
                "object", params={**query, "sha256": digest}, offset=offset
            ) as res:
                if res.status != (206 if offset else 200):
                    raise ValueError("unexpected range status")
                if (
                    offset
                    and res.headers.get("Content-Range")
                    != f"bytes {offset}-{size - 1}/{size}"
                ):
                    raise ValueError("unexpected range bounds")
                with part.open("ab") as out:
                    while chunk := res.read(_MIB):
                        offset += len(chunk)
                        if offset > size:
                            raise ValueError("unexpected extra data")
                        out.write(chunk)
                    out.flush()
                    os.fsync(out.fileno())
        if offset != size:
            raise OSError("incomplete object")
        try:
            _verify(part, digest, size)
        except ValueError:
            part.unlink(missing_ok=True)
            raise
        os.replace(part, dest)
        _sync(dest.parent)
    _verify(dest, digest, size)


def _sync_once(remote, mount: Path, volume_id: str, *, local: bool = False) -> int:
    def check_mount():
        marker = mount / ".bot-transfer-volume"
        if (
            not volume_id.strip()
            or mount.is_symlink()
            or (not local and not mount.is_mount())
            or marker.is_symlink()
            or marker.read_text(encoding="utf-8").strip() != volume_id
        ):
            raise RuntimeError("expected archive volume is not mounted")

    check_mount()
    _json(
        remote,
        "heartbeat",
        body=_encoded({"free_bytes": shutil.disk_usage(mount).free}),
    )
    root = _directory(mount, "BotTransfer")
    count = 0
    for row in _json(remote, "pending"):
        check_mount()
        space, revision = row["space"], row["revision"]
        if not _SPACE.fullmatch(space) or type(revision) is not int or revision < 0:
            raise ValueError("invalid archive identity")
        query = {"space": space, "revision": revision}
        snapshot = _json(remote, "manifest", params=query)
        manifest = snapshot["manifest"]
        encoded = _encoded(manifest)
        digest = hashlib.sha256(encoded).hexdigest()
        if (
            manifest["space"] != space
            or manifest["revision"] != revision
            or digest != snapshot["manifest_sha256"]
        ):
            raise ValueError("snapshot identity or digest mismatch")
        for item in manifest["files"]:
            _pull(remote, root, query, item)
        check_mount()
        folder = _directory(root, *space.split("/"), "revisions")
        _store_manifest(folder / f"r{revision:06d}.json", encoded)
        check_mount()
        _json(remote, "confirm", body=_encoded({**query, "manifest_sha256": digest}))
        count += 1
    return count


def sync_once(remote, mount: Path, volume_id: str, *, local: bool = False) -> int:
    try:
        return _sync_once(remote, mount, volume_id, local=local)
    except Exception:
        try:
            _json(remote, "heartbeat", body=_encoded({"failure": True}))
        except (OSError, RuntimeError, ValueError):
            logging.getLogger(__name__).warning("archive failure heartbeat unavailable")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pull-once", action="store_true", required=True)
    parser.add_argument(
        "--local", action="store_true", help="allow a marked local test directory"
    )
    parser.add_argument("--origin", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--mount", type=Path, required=True)
    parser.add_argument("--volume-id", required=True)
    args = parser.parse_args()
    if os.name == "posix":
        os.umask(0o077)
    remote = Transport(args.origin, args.token_file)
    print(
        json.dumps(
            {
                "confirmed": sync_once(
                    remote, args.mount, args.volume_id, local=args.local
                )
            }
        )
    )


if __name__ == "__main__":
    main()
