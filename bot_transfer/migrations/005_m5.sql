-- Preserve active M4 sessions.
-- Older, already-consumed M4 sessions with NULL markers cannot be identified safely.
-- A writer is charged only for content they publish, never for inherited snapshot entries.
CREATE TABLE client_objects (
    client_id TEXT NOT NULL REFERENCES clients(id),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    sha256 TEXT NOT NULL REFERENCES objects(sha256) ON DELETE CASCADE,
    PRIMARY KEY (client_id, space_id, sha256)
) STRICT;
CREATE INDEX client_objects_digest ON client_objects(sha256);

-- Enrollment also protects every retained revision against legacy pruning.
CREATE TABLE archive_spaces (
    space_id TEXT PRIMARY KEY REFERENCES spaces(id),
    enrolled_at INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))
) STRICT;
CREATE TABLE archive_receipts (
    space_id TEXT NOT NULL REFERENCES archive_spaces(space_id),
    revision INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL CHECK(length(manifest_sha256)=64),
    confirmed_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    PRIMARY KEY (space_id, revision),
    FOREIGN KEY (space_id, revision) REFERENCES revisions(space_id, revision)
) STRICT;

-- Remove the session before SET NULL can turn it into a second reservation.
CREATE TRIGGER consume_completed_session BEFORE DELETE ON uploads
BEGIN
    DELETE FROM upload_sessions WHERE completed_upload_id = OLD.id;
END;
CREATE INDEX completed_session ON upload_sessions(completed_upload_id);
ALTER TABLE objects ADD COLUMN published_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE objects ADD COLUMN evicted_at INTEGER;
-- For old snapshots, err on the side of retaining newer references.
UPDATE objects SET published_at=coalesce((
    SELECT max(r.created_at) FROM entries e JOIN revisions r USING(space_id,revision)
    WHERE e.sha256=objects.sha256
),0);
CREATE TABLE pending_evictions (
    sha256 TEXT PRIMARY KEY REFERENCES objects(sha256) ON DELETE CASCADE
) STRICT;
CREATE INDEX eviction_order ON objects(published_at,sha256) WHERE evicted_at IS NULL;
CREATE VIEW online_objects AS SELECT * FROM objects WHERE evicted_at IS NULL;

-- Ordinary snapshot copies must not refresh unrelated files' clocks.
CREATE TRIGGER touch_published_content AFTER INSERT ON entries
WHEN NOT EXISTS (
    SELECT 1 FROM entries WHERE space_id=NEW.space_id AND revision=NEW.revision-1
         AND path=NEW.path AND sha256=NEW.sha256
)
BEGIN
    UPDATE objects SET published_at=max(published_at, (
        SELECT created_at FROM revisions WHERE space_id=NEW.space_id AND revision=NEW.revision
    )) WHERE sha256=NEW.sha256;
END;
CREATE TABLE runtime_state (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
PRAGMA user_version = 5;
