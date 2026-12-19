-- Sequential migration from schema v3 (M3) to schema v4 (M4).
-- Adds object encryption state and immutable sanitized audit log table.

ALTER TABLE objects ADD COLUMN encrypted INTEGER NOT NULL DEFAULT 0 CHECK (encrypted IN (0, 1));

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    actor TEXT,
    key_id TEXT,
    action TEXT NOT NULL CHECK (length(action) > 0),
    space_id TEXT,
    target TEXT,
    revision INTEGER,
    status INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX audit_events_created ON audit_events(created_at DESC, id DESC);
CREATE INDEX audit_events_actor ON audit_events(actor, created_at DESC);
CREATE INDEX audit_events_space ON audit_events(space_id, created_at DESC);

PRAGMA user_version = 4;
