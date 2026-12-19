"""Local scheduler, storage checks and persistent alerts. Never starts an archive worker."""

import asyncio
import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import asynccontextmanager, closing
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from . import audit
from .commits import run_gc
from .crypto import load_master_key
from .db import transaction
from .models import Input
from .pressure import content_lock, sweep
from .quotas import disk_status, limit
from .storage import inventory

log = logging.getLogger("bot_transfer.maintenance")
DAY = 86400
POLL_SECONDS = 10


class Policy(Input):
    mode: Literal["off", "preview", "apply"] = "preview"
    minutes: int = Field(default=10, ge=1, le=1440)
    warn: int = Field(default=70, ge=1, le=98)
    high: int = Field(default=80, ge=2, le=100)
    low: int = Field(default=75, ge=1, le=99)

    @model_validator(mode="after")
    def check_thresholds(self):
        if self.low >= self.high or self.warn >= self.high:
            raise ValueError("warning and stop thresholds must be below start")
        return self


def read(db, name, default=None):
    row = db.execute("SELECT value FROM runtime_state WHERE name=?", (name,)).fetchone()
    return json.loads(row[0]) if row else default


def save(db, name, value):
    db.execute(
        "INSERT OR REPLACE INTO runtime_state(name,value) VALUES(?,?)",
        (name, json.dumps(value, ensure_ascii=False)),
    )


def policy(db):
    saved = read(db, "policy")
    if saved is not None:
        return Policy.model_validate(saved)
    high = limit("PRESSURE_HIGH", 80)
    return Policy(high=high, low=limit("PRESSURE_LOW", 75), warn=min(70, high - 1))


def archive_info(db, now):
    enabled = os.getenv("BOT_TRANSFER_ARCHIVE_ENABLED") == "1"
    worker = read(db, "worker", {}) if enabled else {}
    last = db.execute("SELECT max(confirmed_at) FROM archive_receipts").fetchone()[0]
    totals = db.execute(
        """SELECT count(*),min(r.created_at),coalesce(sum(r.created_at<=?),0)
           FROM revisions r JOIN archive_spaces a USING(space_id)
           LEFT JOIN archive_receipts c USING(space_id,revision)
           WHERE a.enabled=1 AND c.revision IS NULL""",
        (now - DAY,),
    ).fetchone()
    queue = db.execute(
        """SELECT r.space_id,r.revision,r.created_at,
           EXISTS(SELECT 1 FROM entries e JOIN objects o USING(sha256) WHERE
             e.space_id=r.space_id AND e.revision=r.revision AND o.evicted_at IS NOT NULL) AS missing
           FROM revisions r JOIN archive_spaces a USING(space_id)
           LEFT JOIN archive_receipts c USING(space_id,revision)
           WHERE a.enabled=1 AND c.revision IS NULL ORDER BY r.created_at,r.space_id,r.revision LIMIT 30"""
    )
    return {
        "enabled": enabled,
        "heartbeat": worker.get("at"),
        "failure": worker.get("failure", False),
        "free_bytes": worker.get("free_bytes"),
        "last_confirmed": last,
        "pending": totals[0],
        "oldest": totals[1],
        "overdue": totals[2],
        "queue": [dict(r) for r in queue],
    }


def _conditions(db, now, settings, disk, report):
    result = {}

    def alert(code, message, level="warning"):
        result[code] = {"code": code, "message": message, "level": level}

    if (
        disk["used_percent"] >= min(settings.warn, 85)
        or disk["free_bytes"] < disk["min_free_bytes"]
    ):
        alert(
            "capacity",
            f"数据盘已用 {disk['used_percent']}%，请检查剩余空间及写入预留。",
            "critical"
            if disk["used_percent"] >= 85 or disk["free_bytes"] < disk["min_free_bytes"]
            else "warning",
        )
    if report.get("shortfall_bytes"):
        alert("shortfall", "满 24 小时的候选不足，无法释放目标容量。", "critical")
    if report.get("without_receipt"):
        alert("only_copy", "候选中包含未完整归档的文件，回收可能永久丢失数据。")
    if report.get("failure"):
        alert(
            "maintenance", "巡检或清理未完成，请核对存储、密钥与运行日志。", "critical"
        )
    if report.get("missing_objects"):
        alert("missing", "有在线对象缺失，已阻止本轮自动回收。", "critical")
    if report.get("unregistered_objects") or report.get("interrupted_evictions"):
        alert("orphans", "检测到未登记对象或中断的清理，请核对存储。")
    arc = archive_info(db, now)
    if arc["enabled"]:
        if not arc["heartbeat"] or now - arc["heartbeat"] >= 900:
            alert("worker", "归档端超过 15 分钟无心跳或尚未连接。")
        if arc["failure"]:
            alert("archive_error", "归档端报告校验或保存失败。", "critical")
        if arc["oldest"] is not None and now - arc["oldest"] >= 20 * 3600:
            alert(
                "overdue",
                f"存在待归档超过 20 小时的版本，已满一天 {arc['overdue']} 个。",
                "critical",
            )
    backup = db.execute(
        "SELECT status FROM audit_events WHERE action='admin.backup' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if backup and backup[0] >= 400:
        alert("backup", "最近一次备份失败，请检查备份任务。", "critical")
    return result


def _notify(db, now, current):
    previous = read(db, "alerts", {})
    for code, data in current.items():
        old = previous.get(code, {})
        data["since"] = old.get("since", now)
        data["notified"] = old.get("notified", 0)
        if not old or old["level"] != data["level"] or now - data["notified"] >= 3600:
            data["notified"] = now
            audit.record(
                db,
                action="alert." + code,
                actor="scheduler",
                status=503,
                detail=data["message"],
                now=now,
            )
            log.warning("storage_alert %s", json.dumps(data, ensure_ascii=False))
    for code in previous.keys() - current.keys():
        audit.record(
            db,
            action="alert.resolved",
            actor="scheduler",
            status=200,
            detail=code,
            now=now,
        )
        log.info("storage_alert_resolved %s", code)
    save(db, "alerts", current)


def _inspect(root, settings, execute):
    load_master_key()
    if execute:
        with content_lock(root, exclusive=True):
            run_gc(root)
            with transaction(root, write=True) as db:
                cutoff = time.time() - DAY
                for temp in (root / "objects").glob("pending-*"):
                    if (
                        temp.is_file()
                        and not temp.is_symlink()
                        and temp.stat().st_mtime < cutoff
                    ):
                        temp.unlink(missing_ok=True)
                        audit.record(
                            db,
                            action="storage.temporary_removed",
                            actor="scheduler",
                            status=200,
                        )
    with transaction(root) as db:
        inv = inventory(root, db)
    result = {k: len(v) if isinstance(v, list) else v for k, v in inv.items()}
    if result["missing_objects"]:
        return result
    plan = sweep(
        root,
        apply=execute,
        actor="scheduler",
        high=settings.high,
        low=settings.low,
        allowed=lambda db: policy(db) == settings,
    )
    plan["candidates"] = len(plan.pop("items"))
    return {**result, **plan}


def check(root: Path, *, force_preview=False):
    """One scheduler per volume, including when multiple API processes start."""
    with closing(sqlite3.connect(root / "maintenance-lock.sqlite3", timeout=0)) as gate:
        try:
            gate.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError:
            return None
        now = int(time.time())
        with transaction(root) as db:
            settings = policy(db)
            due = read(db, "due", 0)
            if not force_preview and (settings.mode == "off" or now < due):
                return None
        execute = not force_preview and settings.mode == "apply"
        try:
            report = _inspect(root, settings, execute)
        except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
            log.error("maintenance_failed %s", type(exc).__name__)
            report = {"failure": type(exc).__name__}
        report.update(at=now, mode="apply" if execute else "preview")
        with transaction(root, write=True) as db:
            disk = disk_status(root, db, now)
            _notify(db, now, _conditions(db, now, settings, disk, report))
            save(db, "last", report)
            if not force_preview:
                if policy(db) == settings:
                    save(db, "due", now + settings.minutes * 60)
                save(db, "scheduled", report)
            if execute:
                db.execute(
                    "DELETE FROM audit_events WHERE created_at<?", (now - 30 * DAY,)
                )
            audit.record(
                db,
                action="maintenance." + report["mode"],
                actor="admin" if force_preview else "scheduler",
                status=500 if report.get("failure") else 200,
                now=now,
                detail=f"candidates={report.get('candidates', 0)} deleted={report.get('deleted_objects', 0)}",
            )
        return report


def active_alerts(db, now):
    alerts = read(db, "alerts", {})
    if os.getenv("BOT_TRANSFER_ARCHIVE_ENABLED") != "1":
        for code in ("worker", "archive_error", "overdue"):
            alerts.pop(code, None)
    due = read(db, "due", 0)
    if policy(db).mode != "off" and due and now > due + 120:
        alerts["late"] = {
            "code": "late",
            "message": "定时巡检已逾期，请检查 API 进程。",
            "since": due,
            "level": "critical",
        }
    return list(alerts.values())


def status(root: Path):
    now = int(time.time())
    with transaction(root) as db:
        settings = policy(db)
        scheduled = read(db, "scheduled", {})
        current = active_alerts(db, now)
        due = read(db, "due", 0)
        history = db.execute("""SELECT created_at,action,status,detail,target,space_id,revision FROM audit_events
            WHERE action LIKE 'storage.%' OR action LIKE 'maintenance.%' OR action LIKE 'alert.%'
            OR action IN ('archive.confirm','admin.storage_policy','admin.backup')
            ORDER BY id DESC LIMIT 30""")
        data = {
            "policy": settings.model_dump(),
            "disk": disk_status(root, db, now),
            "last": read(db, "last", {}),
            "scheduled": scheduled,
            "due": due,
            "alerts": current,
            "archive": archive_info(db, now),
            "events": [dict(r) for r in history],
            "upcoming": [
                dict(row)
                for row in db.execute(
                    """SELECT sha256,published_at,size FROM online_objects WHERE published_at>? AND published_at<=? ORDER BY published_at LIMIT 10""",
                    (now - DAY, now - DAY + 3600),
                )
            ],
        }
    try:
        plan = sweep(root, high=settings.high, low=settings.low)
        plan["count"] = len(plan["items"])
        plan["items"] = plan["items"][:30]
        data["plan"] = plan
    except OSError:
        data["plan"] = None
    return data


def lifespan(root: Path):
    @asynccontextmanager
    async def run(app):
        stop = threading.Event()

        def loop():
            while not stop.wait(POLL_SECONDS):
                try:
                    check(root)
                except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
                    log.error("scheduler_error %s", type(exc).__name__)

        worker = threading.Thread(target=loop, name="storage-maintenance", daemon=True)
        worker.start()
        try:
            yield
        finally:
            stop.set()
            await asyncio.to_thread(worker.join)

    return run
