"""Short-lived admin sessions, local token rotation and single-use confirmations."""

import hashlib
import secrets
import threading
import time
from collections import deque

from fastapi import HTTPException

SENSITIVE = {
    "/gc",
    "/spaces/rollback",
    "/spaces/trash/purge",
    "/spaces/trash/restore",
    "/storage/policy",
}


def _digest(token):
    return hashlib.sha256(token.encode()).digest()


class Sessions:
    def __init__(self, load):
        self.load = load
        self.lock = threading.Lock()
        self.version = _digest(load())
        self.sessions = {}
        self.failures = deque()

    def _refresh(self):
        try:
            current = _digest(self.load())
        except (OSError, RuntimeError, UnicodeError) as exc:
            self.sessions.clear()
            raise HTTPException(503, "admin token unavailable") from exc
        if self.version != current:
            self.sessions.clear()
            self.version = current
        now = time.monotonic()
        self.sessions = {
            k: v for k, v in self.sessions.items() if now - v["seen"] < 900
        }
        return now

    def login(self, token):
        with self.lock:
            now = self._refresh()
            while self.failures and self.failures[0] <= now - 60:
                self.failures.popleft()
            if len(self.failures) >= 10:
                raise HTTPException(
                    429, "login temporarily limited", headers={"Retry-After": "60"}
                )
            if not secrets.compare_digest(_digest(token), self.version):
                self.failures.append(now)
                raise HTTPException(401, "invalid admin credentials")
            secret = "bts_" + secrets.token_urlsafe(32)
            if len(self.sessions) >= 32:
                self.sessions.pop(
                    min(self.sessions, key=lambda k: self.sessions[k]["seen"])
                )
            self.sessions[_digest(secret)] = {"seen": now}
            return {"session": secret, "idle_seconds": 900}

    def verify(self, token, path, confirmation):
        with self.lock:
            now = self._refresh()
            sid = _digest(token)
            session = self.sessions.get(sid)
            if session is None:
                raise HTTPException(401, "invalid admin credentials")
            session["seen"] = now
            if path in SENSITIVE:
                challenge = session.pop("challenge", None)
                if (
                    not challenge
                    or challenge[0] != path
                    or now >= challenge[1]
                    or not secrets.compare_digest(challenge[2], _digest(confirmation))
                ):
                    raise HTTPException(403, "confirmation required")
            return sid

    def challenge(self, sid, path):
        if path not in SENSITIVE:
            raise HTTPException(400, "unsupported action")
        with self.lock:
            now = self._refresh()
            if sid not in self.sessions:
                raise HTTPException(401, "invalid admin credentials")
            token = secrets.token_urlsafe(32)
            self.sessions[sid]["challenge"] = (path, now + 60, _digest(token))
            return {"confirmation": token}

    def logout(self, sid):
        with self.lock:
            self.sessions.pop(sid, None)
