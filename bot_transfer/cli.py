"""Local administration. Only key issuance/generation writes credentials to stdout."""

import argparse
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path

from . import audit, maintenance, oauth
from .backup import create_backup, restore_backup
from .commits import admin_restore_trash, rollback_space, run_gc
from .crypto import (
    encryption_required,
    generate_master_key,
    load_master_key,
    parse_master_key,
)
from .db import SCHEMA_VERSION, data_root, initialize, migrate_database, transaction
from .models import ID_PATTERN, SPACE_PATTERN, check_path, check_prefix
from .pressure import content_lock, sweep
from .quotas import compute_client_usage, compute_space_usage, disk_status
from .storage import encrypt_object_inplace, inventory


def _identifier(value: str) -> str:
    if not re.fullmatch(ID_PATTERN, value):
        raise argparse.ArgumentTypeError("expected a valid client or project ID")
    return value


def _space_target(value: str) -> str:
    """Accept canonical space IDs ('projects/a', 'shared', 'private/bot') or bare project IDs."""
    if re.fullmatch(SPACE_PATTERN, value):
        return value
    if re.fullmatch(ID_PATTERN, value):
        return f"projects/{value}"
    raise argparse.ArgumentTypeError(
        "expected a project ID or space ('projects/<id>', 'shared', 'private/<client>')"
    )


def _prefix(value: str) -> str:
    try:
        return check_prefix(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _filepath(value: str) -> str:
    try:
        return check_path(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _nonneg_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("expected a non-negative integer")
    return parsed


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return parsed


def _quota_value(value: str) -> int | None:
    lower = value.strip().lower()
    if lower in ("unlimited", "none"):
        return None
    match = re.fullmatch(r"([0-9]+)([kmgt]?)", lower)
    if not match:
        raise argparse.ArgumentTypeError(
            "expected non-negative bytes (with optional K/M/G/T suffix) or 'unlimited'"
        )
    num = int(match.group(1))
    mult = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3, "t": 1024**4}[match.group(2)]
    return num * mult


def _load_backup_key() -> bytes | None:
    if key_file := os.getenv("BOT_TRANSFER_BACKUP_KEY_FILE"):
        return parse_master_key(Path(key_file).read_text(encoding="utf-8"))
    if raw := os.getenv("BOT_TRANSFER_BACKUP_KEY"):
        return parse_master_key(raw)
    return None if encryption_required() else load_master_key()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage a local Bot Transfer database")
    commands = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (
        ("client-add", "create a client, initialize its private space, and print its first secret"),
        ("client-disable", "disable a client and invalidate its tickets and uploads"),
        ("client-enable", "enable a client and its unrevoked keys"),
        ("key-issue", "print an additional secret once"),
        ("key-list", "list key IDs and status, oldest first"),
        ("grant-list", "list grants for a client"),
    ):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("client", type=_identifier)

    grant_cmd = commands.add_parser("grant", help="set space or directory access")
    grant_cmd.add_argument("client", type=_identifier)
    grant_cmd.add_argument("target", type=_space_target)
    grant_cmd.add_argument("mode", choices=["read", "write"])
    grant_cmd.add_argument("--prefix", type=_prefix, default="")
    expiry = grant_cmd.add_mutually_exclusive_group()
    expiry.add_argument("--ttl", type=_positive_int, help="grant lifetime in seconds")
    expiry.add_argument("--expires-at", type=_positive_int, help="UTC Unix timestamp expiry")

    revoke_cmd = commands.add_parser("revoke", help="remove space or directory access")
    revoke_cmd.add_argument("client", type=_identifier)
    revoke_cmd.add_argument("target", type=_space_target)
    revoke_scope = revoke_cmd.add_mutually_exclusive_group()
    revoke_scope.add_argument("--prefix", type=_prefix, default="")
    revoke_scope.add_argument("--all", action="store_true", help="remove all grants on this space")

    commands.add_parser("key-revoke", help="permanently revoke one key").add_argument(
        "key_id"
    )
    commands.add_parser("project-add", help="create a project at r0").add_argument(
        "project", type=_identifier
    )

    quota_cmd = commands.add_parser(
        "quota-set", help="set or clear storage quota for a space"
    )
    quota_cmd.add_argument("target", type=_space_target)
    quota_cmd.add_argument("limit", type=_quota_value)

    cquota_cmd = commands.add_parser(
        "client-quota-set", help="set or clear storage quota for a client"
    )
    cquota_cmd.add_argument("client", type=_identifier)
    cquota_cmd.add_argument("limit", type=_quota_value)

    usage_cmd = commands.add_parser(
        "usage", help="show deduplicated storage usage and quotas"
    )
    usage_cmd.add_argument("target", type=_space_target, nargs="?", default=None)
    pressure = commands.add_parser("storage-pressure", help="preview capacity-based reclamation")
    pressure.add_argument("--apply", action="store_true", help="permanently remove eligible bytes, even without backup")
    commands.add_parser("storage-check", help="read-only disk, reservation and object inventory")
    commands.add_parser("keygen-archive", help="generate a separate archive worker token")
    for op in ("archive-enable", "archive-suspend"):
        archive_cmd = commands.add_parser(op, help="change archive access without pruning any versions")
        archive_cmd.add_argument("target", type=_space_target)

    rollback_cmd = commands.add_parser(
        "rollback", help="restore a space to an older revision as a new head revision"
    )
    rollback_cmd.add_argument("target", type=_space_target)
    rollback_cmd.add_argument("revision", type=_nonneg_int)
    rollback_cmd.add_argument("--message", default=None)

    for name, help_text in (
        ("revision-pin", "mark a revision for long-term retention"),
        ("revision-unpin", "remove long-term retention pin from a revision"),
    ):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("target", type=_space_target)
        cmd.add_argument("revision", type=_nonneg_int)

    trash_list_cmd = commands.add_parser("trash-list", help="list active trash items in a space")
    trash_list_cmd.add_argument("target", type=_space_target)

    trash_restore_cmd = commands.add_parser(
        "trash-restore", help="restore a trash item into a new revision"
    )
    trash_restore_cmd.add_argument("target", type=_space_target)
    trash_restore_cmd.add_argument("trash_id")
    trash_restore_cmd.add_argument("--path", dest="target_path", type=_filepath, default=None)
    trash_restore_cmd.add_argument("--overwrite", action="store_true")
    trash_restore_cmd.add_argument("--message", default=None)

    trash_purge_cmd = commands.add_parser(
        "trash-purge", help="permanently remove trash records (run gc to free unreferenced objects)"
    )
    trash_purge_cmd.add_argument("target", type=_space_target)
    purge_mode = trash_purge_cmd.add_mutually_exclusive_group(required=True)
    purge_mode.add_argument("--id", dest="trash_id", help="specific trash item ID")
    purge_mode.add_argument("--expired", action="store_true", help="purge expired trash items")
    purge_mode.add_argument("--all", action="store_true", help="purge all trash items in space")

    gc_cmd = commands.add_parser(
        "gc", help="prune expired tickets/uploads/sessions/trash and unreferenced objects"
    )
    gc_cmd.add_argument("--now", type=_nonneg_int, default=None)
    gc_cmd.add_argument("--grace", type=_nonneg_int, default=300)

    migrate_cmd = commands.add_parser(
        "migrate", help=f"back up and sequentially migrate database to schema v{SCHEMA_VERSION}"
    )
    migrate_cmd.add_argument("--backup-dir", type=Path, default=None)

    commands.add_parser(
        "keygen-master", help="generate a 256-bit base64 master encryption key"
    )
    commands.add_parser(
        "encrypt-migrate", help="encrypt all existing plaintext objects using the configured master key"
    )

    audit_cmd = commands.add_parser("audit-list", help="query sanitized audit events")
    audit_cmd.add_argument("--limit", type=_positive_int, default=50)
    audit_cmd.add_argument("--actor", default=None)
    audit_cmd.add_argument("--space", type=_space_target, default=None)
    audit_cmd.add_argument("--action", default=None)

    mcp_approve_cmd = commands.add_parser(
        "mcp-approve",
        help="generate a 5-minute single-use OAuth approval code bound to a client",
    )
    mcp_approve_cmd.add_argument("client", type=_identifier)
    mcp_approve_cmd.add_argument("--label", default="", help="optional note (e.g. 'Claude Duet')")
    mcp_approve_cmd.add_argument("--ttl", type=_positive_int, default=300, help="lifetime in seconds (30-3600)")

    mcp_list_cmd = commands.add_parser("mcp-list", help="list MCP OAuth grants")
    mcp_list_cmd.add_argument("client", type=_identifier, nargs="?", default=None)

    commands.add_parser("mcp-revoke", help="permanently revoke an MCP OAuth grant").add_argument(
        "grant_id"
    )

    backup_cmd = commands.add_parser(
        "backup", help="create a consistent SQLite + objects backup archive"
    )
    backup_cmd.add_argument("output", type=Path)
    backup_cmd.add_argument(
        "--encrypt",
        action="store_true",
        help="encrypt archive with BOT_TRANSFER_BACKUP_KEY (or master key)",
    )

    restore_cmd = commands.add_parser(
        "restore", help="restore and verify a backup archive into an empty directory"
    )
    restore_cmd.add_argument("archive", type=Path)
    restore_cmd.add_argument("target_dir", type=Path)
    restore_cmd.add_argument(
        "--no-verify-decrypt",
        action="store_true",
        help="skip decrypting encrypted objects during verification",
    )

    return parser


def _issue_key(db: sqlite3.Connection, client: str) -> tuple[str, str]:
    secret = "bt_" + secrets.token_urlsafe(32)
    key_id = "key_" + secrets.token_hex(12)
    db.execute(
        "INSERT INTO api_keys (id, client_id, key_hash, created_at) VALUES (?, ?, ?, ?)",
        (
            key_id,
            client,
            hashlib.sha256(secret.encode()).hexdigest(),
            int(time.time()),
        ),
    )
    return key_id, secret


def _run(db: sqlite3.Connection, args: argparse.Namespace) -> str | None:
    action = args.command
    now = int(time.time())

    if action in ("archive-enable", "archive-suspend"):
        if not db.execute("SELECT 1 FROM spaces WHERE id=?", (args.target,)).fetchone():
            raise ValueError("unknown space")
        if action == "archive-enable":
            db.execute(
                """INSERT INTO archive_spaces(space_id,enrolled_at) VALUES(?,?)
                   ON CONFLICT(space_id) DO UPDATE SET enabled=1""", (args.target, now)
            )
        else:
            db.execute("UPDATE archive_spaces SET enabled=0 WHERE space_id=?", (args.target,))
        audit.record(db, action="admin." + action, status=200, actor="admin", space_id=args.target)
        return None

    if action == "audit-list":
        events = audit.query_events(
            db,
            limit=args.limit,
            actor=args.actor,
            space_id=args.space,
            action=args.action,
        )
        return json.dumps(events, sort_keys=True)

    if action == "mcp-approve":
        created = oauth.create_approval(
            db, args.client, label=args.label, ttl=args.ttl, now=now
        )
        return created["code"]

    if action == "mcp-list":
        grants = oauth.list_grants(db, args.client)
        return "\n".join(
            f"{g['id']} {g['client']} {g['status']} name={g['client_name'] or '-'} label={g['label'] or '-'} last={g['last_used_at'] or 0}"
            for g in grants
        )

    if action == "mcp-revoke":
        if not oauth.revoke_grant(db, args.grant_id, now=now):
            raise ValueError("unknown MCP grant ID")
        return None

    if action == "project-add":
        space_id = f"projects/{args.project}"
        db.execute(
            "INSERT INTO spaces (id, kind, owner_client_id, head) VALUES (?, 'project', NULL, 0)",
            (space_id,),
        )
        db.execute(
            "INSERT INTO revisions (space_id, revision, created_at) VALUES (?, 0, ?)",
            (space_id, now),
        )
        audit.record(db, action="admin.project_add", status=200, actor="admin", space_id=space_id, now=now)
        return None

    if action == "quota-set":
        changed = db.execute(
            "UPDATE spaces SET quota_bytes = ? WHERE id = ?",
            (args.limit, args.target),
        )
        if not changed.rowcount:
            raise ValueError("unknown space")
        audit.record(
            db,
            action="admin.quota_set",
            status=200,
            actor="admin",
            space_id=args.target,
            detail=f"quota_bytes={args.limit}",
            now=now,
        )
        return None

    if action == "client-quota-set":
        changed = db.execute(
            "UPDATE clients SET quota_bytes = ? WHERE id = ?",
            (args.limit, args.client),
        )
        if not changed.rowcount:
            raise ValueError("unknown client")
        audit.record(
            db,
            action="admin.client_quota_set",
            status=200,
            actor="admin",
            target=args.client,
            detail=f"quota_bytes={args.limit}",
            now=now,
        )
        return None

    if action == "usage":
        if args.target is not None:
            return json.dumps(asdict(compute_space_usage(db, args.target, now)), sort_keys=True)
        spaces = [
            asdict(compute_space_usage(db, r[0], now))
            for r in db.execute("SELECT id FROM spaces ORDER BY id").fetchall()
        ]
        clients = []
        for (cid,) in db.execute("SELECT id FROM clients ORDER BY id").fetchall():
            used, quota = compute_client_usage(db, cid, now)
            clients.append({"client_id": cid, "used_bytes": used, "quota_bytes": quota})
        return json.dumps({"spaces": spaces, "clients": clients}, sort_keys=True)

    if action == "key-revoke":
        changed = db.execute(
            "UPDATE api_keys SET revoked_at = coalesce(revoked_at, ?) WHERE id = ?",
            (now, args.key_id),
        )
        if not changed.rowcount:
            raise ValueError("unknown key ID")
        audit.record(db, action="admin.key_revoke", status=200, actor="admin", key_id=args.key_id, now=now)
        return None

    if action == "rollback":
        new_rev = rollback_space(db, args.target, args.revision, args.message, now)
        return f"{args.target} r{new_rev}"

    if action in ("revision-pin", "revision-unpin"):
        changed = db.execute(
            "UPDATE revisions SET pinned = ? WHERE space_id = ? AND revision = ?",
            (1 if action == "revision-pin" else 0, args.target, args.revision),
        )
        if not changed.rowcount:
            raise ValueError("revision not found")
        audit.record(
            db,
            action=f"admin.{action.replace('-', '_')}",
            status=200,
            actor="admin",
            space_id=args.target,
            revision=args.revision,
            now=now,
        )
        return None

    if action == "trash-list":
        if not db.execute("SELECT 1 FROM spaces WHERE id = ?", (args.target,)).fetchone():
            raise ValueError("unknown space")
        rows = db.execute(
            """SELECT id, path, deleted_by, source_revision, deleted_in_revision, expires_at
               FROM trash
               WHERE space_id = ? AND restored_at IS NULL AND expires_at > ?
               ORDER BY deleted_at DESC, id ASC""",
            (args.target, now),
        ).fetchall()
        return "\n".join(
            f"{r['id']} {r['path']} by={r['deleted_by']} src=r{r['source_revision']} exp={r['expires_at']}"
            for r in rows
        )

    if action == "trash-restore":
        new_rev = admin_restore_trash(
            db,
            args.target,
            args.trash_id,
            args.target_path,
            args.overwrite,
            args.message,
            now,
        )
        return f"{args.target} r{new_rev}"

    if action == "trash-purge":
        if not db.execute("SELECT 1 FROM spaces WHERE id = ?", (args.target,)).fetchone():
            raise ValueError("unknown space")
        if args.trash_id:
            changed = db.execute(
                "DELETE FROM trash WHERE space_id = ? AND id = ?",
                (args.target, args.trash_id),
            )
            if not changed.rowcount:
                raise ValueError("trash item not found")
            mode = args.trash_id
        elif args.expired:
            db.execute(
                "DELETE FROM trash WHERE space_id = ? AND expires_at <= ?",
                (args.target, now),
            )
            mode = "expired"
        else:
            db.execute("DELETE FROM trash WHERE space_id = ?", (args.target,))
            mode = "all"
        audit.record(
            db,
            action="admin.trash_purge",
            status=200,
            actor="admin",
            space_id=args.target,
            target=mode,
            now=now,
        )
        return None

    client = args.client
    if action == "client-add":
        db.execute("INSERT INTO clients (id) VALUES (?)", (client,))
        private_space = f"private/{client}"
        db.execute(
            "INSERT INTO spaces (id, kind, owner_client_id, head) VALUES (?, 'private', ?, 0)",
            (private_space, client),
        )
        db.execute(
            "INSERT INTO revisions (space_id, revision, created_at) VALUES (?, 0, ?)",
            (private_space, now),
        )
        db.execute(
            """INSERT INTO grants (client_id, space_id, prefix, can_write, expires_at)
               VALUES (?, ?, '', 1, NULL)""",
            (client, private_space),
        )
        key_id, secret = _issue_key(db, client)
        audit.record(
            db,
            action="admin.client_add",
            status=200,
            actor="admin",
            key_id=key_id,
            target=client,
            now=now,
        )
        return secret

    row = db.execute("SELECT enabled FROM clients WHERE id = ?", (client,)).fetchone()
    if row is None:
        raise ValueError("unknown client")

    if action == "key-issue":
        if not row["enabled"]:
            raise ValueError("client disabled")
        key_id, secret = _issue_key(db, client)
        audit.record(
            db,
            action="admin.key_issue",
            status=200,
            actor="admin",
            key_id=key_id,
            target=client,
            now=now,
        )
        return secret

    if action == "key-list":
        keys = db.execute(
            "SELECT id, revoked_at FROM api_keys WHERE client_id = ? ORDER BY rowid",
            (client,),
        )
        status = "active" if row["enabled"] else "disabled"
        return "\n".join(
            f"{key['id']} {'revoked' if key['revoked_at'] is not None else status}"
            for key in keys
        )

    if action == "grant-list":
        grants = db.execute(
            """SELECT space_id, prefix, can_write, expires_at
               FROM grants
               WHERE client_id = ?
               ORDER BY space_id, prefix""",
            (client,),
        ).fetchall()
        lines = []
        for g in grants:
            mode = "write" if g["can_write"] else "read"
            scope = g["prefix"] or "*"
            if g["expires_at"] is None:
                exp = "permanent"
                state = "active"
            else:
                exp = str(g["expires_at"])
                state = "active" if g["expires_at"] > now else "expired"
            lines.append(f"{g['space_id']} {scope} {mode} {exp} {state}")
        return "\n".join(lines)

    if action in ("client-disable", "client-enable"):
        db.execute(
            "UPDATE clients SET enabled = ? WHERE id = ?",
            (1 if action == "client-enable" else 0, client),
        )
        audit.record(
            db,
            action=f"admin.{action.replace('-', '_')}",
            status=200,
            actor="admin",
            target=client,
            now=now,
        )
    elif action == "grant":
        expires_at = (
            now + args.ttl
            if args.ttl is not None
            else args.expires_at
        )
        db.execute(
            """INSERT INTO grants (client_id, space_id, prefix, can_write, expires_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(client_id, space_id, prefix) DO UPDATE
               SET can_write = excluded.can_write,
                   expires_at = excluded.expires_at""",
            (client, args.target, args.prefix, 1 if args.mode == "write" else 0, expires_at),
        )
        audit.record(
            db,
            action="admin.grant",
            status=200,
            actor="admin",
            space_id=args.target,
            target=client,
            detail=f"prefix={args.prefix or '*'} mode={args.mode} exp={expires_at}",
            now=now,
        )
    elif action == "revoke":
        if args.all:
            changed = db.execute(
                "DELETE FROM grants WHERE client_id = ? AND space_id = ?",
                (client, args.target),
            )
        else:
            changed = db.execute(
                "DELETE FROM grants WHERE client_id = ? AND space_id = ? AND prefix = ?",
                (client, args.target, args.prefix),
            )
        if not changed.rowcount:
            raise ValueError("unknown grant")
        audit.record(
            db,
            action="admin.revoke",
            status=200,
            actor="admin",
            space_id=args.target,
            target=client,
            detail=f"prefix={'*' if args.all else (args.prefix or '*')}",
            now=now,
        )
    return None


def _encrypt_migrate(root: Path) -> dict:
    master_key = load_master_key()
    if master_key is None:
        raise RuntimeError(
            "BOT_TRANSFER_MASTER_KEY or BOT_TRANSFER_MASTER_KEY_FILE must be set"
        )
    with transaction(root) as db:
        rows = db.execute(
            "SELECT sha256, size, encrypted FROM online_objects ORDER BY sha256"
        ).fetchall()

    converted = 0
    already = 0
    for r in rows:
        did_encrypt = encrypt_object_inplace(root, r["sha256"], r["size"], master_key)
        if did_encrypt:
            converted += 1
        else:
            already += 1

    with transaction(root, write=True) as db:
        db.execute("UPDATE objects SET encrypted = 1 WHERE evicted_at IS NULL")
        audit.record(
            db,
            action="admin.encrypt_migrate",
            status=200,
            actor="admin",
            detail=f"converted={converted} already={already}",
        )
    return {"converted": converted, "already_encrypted": already}


def main(argv: list[str] | None = None) -> None:
    parser = _parser()
    args = parser.parse_args(argv)
    root = data_root()
    try:
        if args.command == "keygen-archive":
            print("bta_" + secrets.token_urlsafe(32))
            return
        if args.command == "keygen-master":
            print(generate_master_key())
            return
        if args.command == "migrate":
            backups = migrate_database(root, args.backup_dir)
            if not backups:
                print(f"already at version {SCHEMA_VERSION}")
            else:
                print(
                    f"migrated to version {SCHEMA_VERSION} (backups: {', '.join(str(b) for b in backups)})"
                )
            return
        if args.command == "restore":
            if encryption_required() and args.no_verify_decrypt:
                parser.error("production restore requires object verification")
            result = restore_backup(
                args.archive,
                args.target_dir,
                archive_key=_load_backup_key(),
                verify_decrypt=not args.no_verify_decrypt,
            )
            print(json.dumps(asdict(result), sort_keys=True))
            return

        initialize(root)
        if args.command == "storage-pressure":
            if args.apply:
                load_master_key()
            with transaction(root) as db:
                settings = maintenance.policy(db)
                if args.apply and inventory(root, db)["missing_objects"]:
                    raise RuntimeError("online objects missing; check storage before cleanup")
            print(json.dumps(sweep(root, apply=args.apply, high=settings.high, low=settings.low)))
            return
        if args.command == "storage-check":
            with transaction(root) as db:
                print(json.dumps({**disk_status(root, db, int(time.time())), **inventory(root, db)}))
            return

        if args.command == "gc":
            load_master_key()
            with content_lock(root,exclusive=True):
                stats = run_gc(root, now=args.now, grace_seconds=args.grace)
            with transaction(root, write=True) as db:
                audit.record(
                    db,
                    action="admin.gc",
                    status=200,
                    actor="admin",
                    detail=f"pruned_revs={stats.pruned_revisions} deleted_objs={stats.deleted_objects}",
                )
            print(json.dumps(asdict(stats), sort_keys=True))
            return
        if args.command == "encrypt-migrate":
            with content_lock(root, exclusive=True):
                print(json.dumps(_encrypt_migrate(root), sort_keys=True))
            return
        if args.command == "backup":
            try:
                archive_key = _load_backup_key() if args.encrypt else None
                if encryption_required() and (not archive_key or archive_key == load_master_key()):
                    raise RuntimeError("production backup requires --encrypt and a separate backup key")
                if args.encrypt and archive_key is None:
                    raise RuntimeError("--encrypt requires BOT_TRANSFER_BACKUP_KEY(_FILE) or master key")
                with content_lock(root):
                    result = create_backup(root, args.output, archive_key=archive_key)
            except Exception:
                audit.record_standalone(root,action="admin.backup",actor="admin",status=500)
                raise
            print(json.dumps(asdict(result), sort_keys=True))
            return

        readonly = args.command in ("key-list", "grant-list", "trash-list", "usage", "audit-list")
        with transaction(root, write=not readonly) as db:
            output = _run(db, args)
    except sqlite3.IntegrityError:
        parser.error("duplicate ID or missing space")
    except (ValueError, sqlite3.Error, OSError, RuntimeError) as exc:
        parser.error(str(exc))
    # Don't release a generated key until the database commit has succeeded.
    if output:
        print(output)


if __name__ == "__main__":
    main()
