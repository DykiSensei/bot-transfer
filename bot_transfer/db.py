"""Local SQLite access and sequential migrations. Never share a connection between requests."""

import os
import sqlite3
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

SCHEMA_VERSION = 7

MIGRATIONS: dict[int, tuple[int, str, bool]] = {
    # from_version: (to_version, filename, disable_fk_during_tx)
    1: (2, "002_m2.sql", True),
    2: (3, "003_m3.sql", False),
    3: (4, "004_m4.sql", False),
    4: (5, "005_m5.sql", False),
    5: (6, "006_m6.sql", False),
    6: (7, "007_m7.sql", False),
}


def data_root() -> Path:
    if path := os.getenv("BOT_TRANSFER_DATA"):
        return Path(path).expanduser().resolve()
    # A checkout may live in a synced folder (OneDrive, etc.). Keep data separate.
    base = os.getenv("LOCALAPPDATA" if os.name == "nt" else "XDG_DATA_HOME")
    return (Path(base) if base else Path.home() / ".local/share") / "bot-transfer"


def _connect(root: Path, *, foreign_keys: bool = True) -> sqlite3.Connection:
    conn = sqlite3.connect(root / "metadata.sqlite3", timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA foreign_keys = {'ON' if foreign_keys else 'OFF'}")
    return conn


def initialize(root: Path) -> None:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    (root / "objects").mkdir(mode=0o700, exist_ok=True)
    (root / "chunks").mkdir(mode=0o700, exist_ok=True)
    with closing(_connect(root)) as conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version in MIGRATIONS:
            raise RuntimeError(
                f"Database version {version} requires migration; run 'python -m bot_transfer.cli migrate'"
            )
        if version not in (0, SCHEMA_VERSION):
            raise RuntimeError(f"Unsupported database version {version}")
        if conn.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
            raise RuntimeError("SQLite WAL mode is required")
        if version == 0:
            schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
            conn.executescript(schema)
        # Optional operational state, also initialized for existing v5 prototypes.
        conn.execute("CREATE TABLE IF NOT EXISTS runtime_state(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT")


def backup_database(root: Path, destination: Path) -> Path:
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(_connect(root)) as src, closing(sqlite3.connect(destination)) as dst:
        src.backup(dst)
    return destination


def migrate_database(root: Path, backup_dir: Path | None = None) -> list[Path]:
    """Sequentially migrate a database to SCHEMA_VERSION with online pre-step backups."""
    db_file = root / "metadata.sqlite3"
    if not db_file.exists():
        raise RuntimeError("Database does not exist")
    (root / "objects").mkdir(mode=0o700, exist_ok=True)
    (root / "chunks").mkdir(mode=0o700, exist_ok=True)

    backups: list[Path] = []
    target_dir = backup_dir or (root / "backups")

    while True:
        with closing(_connect(root)) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version == SCHEMA_VERSION:
            return backups
        step = MIGRATIONS.get(version)
        if step is None:
            raise RuntimeError(f"Cannot migrate database from version {version}")

        next_version, filename, disable_fk = step
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        backup_path = (
            target_dir
            / f"metadata-v{version}-{stamp}-{int(time.time() * 1000) % 1000:03d}.sqlite3"
        )
        backup_database(root, backup_path)
        backups.append(backup_path)

        sql = (Path(__file__).parent / "migrations" / filename).read_text(
            encoding="utf-8"
        )
        with closing(_connect(root, foreign_keys=not disable_fk)) as conn:
            if conn.execute("PRAGMA journal_mode = WAL").fetchone()[0] != "wal":
                raise RuntimeError("SQLite WAL mode is required")
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in _split_sql(sql):
                    conn.execute(statement)
                fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_errors:
                    raise RuntimeError(
                        f"Foreign key check failed during v{version}->v{next_version}: {len(fk_errors)} errors"
                    )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        with closing(_connect(root, foreign_keys=True)) as conn:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise RuntimeError(
                    f"Integrity check failed after v{version}->v{next_version}: {integrity}"
                )
            fk_errors = conn.execute("PRAGMA foreign_key_check").fetchall()
            if fk_errors:
                raise RuntimeError(
                    f"Foreign key check failed after v{version}->v{next_version}: {len(fk_errors)}"
                )


def _split_sql(script: str) -> list[str]:
    statements: list[str] = []
    buffer = ""
    for line in script.splitlines(keepends=True):
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith("--")):
            continue
        buffer += line
        if sqlite3.complete_statement(buffer):
            stmt = buffer.strip()
            if stmt:
                statements.append(stmt)
            buffer = ""
    if buffer.strip():
        statements.append(buffer.strip())
    return statements


@contextmanager
def transaction(root: Path, *, write: bool = False) -> Iterator[sqlite3.Connection]:
    with closing(_connect(root)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield conn
