"""Offline working tree and staged-content check. Never print secret values."""

import json
import re
import subprocess
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CREDENTIAL = re.compile(
    rb"(?<![\w-])(?:(?:bt[asocr]?|mcs)_[A-Za-z0-9_-]{43}|btm_[A-Za-z0-9_-]{32})(?![\w-])"
    rb"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    rb"|(?im:^\s*(?:export\s+)?(?:BOT_TRANSFER_(?:MASTER_KEY|ADMIN_TOKEN|BACKUP_KEY)"
    rb"|RESTIC_PASSWORD)\s*[:=]\s*[\"']?[a-zA-Z0-9_+/=-]{16,})"
)
PRIVATE_NAME = re.compile(
    r"(^|/)(\.env(\..+)?|secrets/.*|compose\.override\.ya?ml|"
    r".+\.(key|pem|pfx|p12|token|sqlite3?|db|enc|btbackup|tar\.gz))$",
    re.IGNORECASE,
)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def inspect(name, data):
    if (name != ".env.example" and PRIVATE_NAME.search(name)) or CREDENTIAL.search(
        data
    ):
        raise SystemExit(f"Review possible secret or private file in {name}")


def main():
    names = git("ls-files", "-co", "--exclude-standard", "-z")
    for raw in names.split(b"\0"):
        if not raw:
            continue
        name = raw.decode()
        path = ROOT / name
        if path.is_symlink():
            raise SystemExit(f"Review symlink in {name}")
        if path.is_file():
            inspect(name, path.read_bytes())
    staged = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    for raw in staged.split(b"\0"):
        if raw:
            inspect(raw.decode(), git("show", ":" + raw.decode()))

    for req in ("requirements.txt", "requirements-dev.txt"):
        for line in (ROOT / req).read_text().splitlines():
            if not line or line.startswith(("#", "-r ")):
                continue
            name, pin = line.split("==")
            if version(name) != pin:
                raise SystemExit(f"Installed version differs for {name}")

    def frontend(name):
        return json.loads((ROOT / "admin-ui" / name).read_text(encoding="utf-8"))

    package = frontend("package.json")
    locked = frontend("package-lock.json")["packages"]
    for field in ("version", "dependencies", "devDependencies"):
        if package[field] != locked[""][field]:
            raise SystemExit(f"Frontend lock mismatch in {field}")
    for name in package["dependencies"] | package["devDependencies"]:
        path = "node_modules/" + name
        if frontend(path + "/package.json")["version"] != locked[path]["version"]:
            raise SystemExit(f"Frontend version mismatch for {name}")
    print("Offline credential patterns and direct dependency versions passed")


if __name__ == "__main__":
    main()
