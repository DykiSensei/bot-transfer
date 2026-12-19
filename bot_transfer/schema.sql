-- SQLite 3.37+. Open a fresh connection with foreign_keys=ON before running.
-- Schema version 5 (M5: quota ownership and private archive enrollment).
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    quota_bytes INTEGER CHECK (quota_bytes IS NULL OR quota_bytes >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id),
    key_hash TEXT NOT NULL UNIQUE
        CHECK (length(key_hash) = 64 AND key_hash NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS api_keys_client ON api_keys(client_id);

-- Insert a space and its empty revision 0 in one transaction.
CREATE TABLE IF NOT EXISTS spaces (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('project', 'shared', 'private')),
    owner_client_id TEXT REFERENCES clients(id),
    head INTEGER NOT NULL DEFAULT 0 CHECK (head >= 0),
    quota_bytes INTEGER CHECK (quota_bytes IS NULL OR quota_bytes >= 0),
    CHECK (
        (kind = 'project' AND owner_client_id IS NULL AND id GLOB 'projects/*')
        OR (kind = 'shared' AND owner_client_id IS NULL AND id = 'shared')
        OR (kind = 'private' AND owner_client_id IS NOT NULL AND id = 'private/' || owner_client_id)
    ),
    FOREIGN KEY (id, head) REFERENCES revisions(space_id, revision)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE IF NOT EXISTS grants (
    client_id TEXT NOT NULL REFERENCES clients(id),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    prefix TEXT NOT NULL DEFAULT ''
        CHECK (prefix = '' OR substr(prefix, length(prefix), 1) = '/'),
    can_write INTEGER NOT NULL CHECK (can_write IN (0, 1)),
    expires_at INTEGER,
    PRIMARY KEY (client_id, space_id, prefix)
) STRICT;
CREATE INDEX IF NOT EXISTS grants_space ON grants(space_id);
CREATE INDEX IF NOT EXISTS grants_expiry ON grants(expires_at) WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS revisions (
    space_id TEXT NOT NULL REFERENCES spaces(id),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    author TEXT REFERENCES clients(id),
    message TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    base_revision INTEGER CHECK (base_revision IS NULL OR base_revision >= 0),
    PRIMARY KEY (space_id, revision),
    CHECK (revision > 0 OR (revision = 0 AND author IS NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS revisions_space_created ON revisions(space_id, created_at);

CREATE TABLE IF NOT EXISTS commit_requests (
    space_id TEXT NOT NULL REFERENCES spaces(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    request_id TEXT NOT NULL CHECK (length(request_id) > 0),
    request_hash TEXT NOT NULL
        CHECK (length(request_hash) = 64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
    revision INTEGER NOT NULL CHECK (revision > 0),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (space_id, client_id, request_id)
) STRICT;
CREATE INDEX IF NOT EXISTS commit_requests_created ON commit_requests(created_at);

CREATE TABLE IF NOT EXISTS objects (
    sha256 TEXT PRIMARY KEY
        CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    size INTEGER NOT NULL CHECK (size >= 0),
    created_at INTEGER NOT NULL DEFAULT 0,
    published_at INTEGER NOT NULL DEFAULT 0,
    evicted_at INTEGER,
    encrypted INTEGER NOT NULL DEFAULT 0 CHECK (encrypted IN (0, 1))
) STRICT;

CREATE TABLE IF NOT EXISTS entries (
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL CHECK (length(path) > 0),
    sha256 TEXT NOT NULL REFERENCES objects(sha256),
    PRIMARY KEY (space_id, revision, path),
    FOREIGN KEY (space_id, revision) REFERENCES revisions(space_id, revision)
        ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS entries_object ON entries(sha256);

CREATE TABLE IF NOT EXISTS directories (
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL CHECK (length(path) > 0),
    PRIMARY KEY (space_id, revision, path),
    FOREIGN KEY (space_id, revision) REFERENCES revisions(space_id, revision)
        ON DELETE CASCADE
) STRICT;

CREATE TABLE IF NOT EXISTS uploads (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    sha256 TEXT NOT NULL REFERENCES objects(sha256),
    expires_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS uploads_owner ON uploads(client_id, space_id);
CREATE INDEX IF NOT EXISTS uploads_expiry ON uploads(expires_at);

CREATE TABLE IF NOT EXISTS upload_sessions (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    total_size INTEGER NOT NULL CHECK (total_size >= 0),
    chunk_size INTEGER NOT NULL CHECK (chunk_size > 0),
    part_count INTEGER NOT NULL CHECK (part_count >= 1),
    expected_sha256 TEXT NOT NULL
        CHECK (length(expected_sha256) = 64 AND expected_sha256 NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    completed_upload_id TEXT REFERENCES uploads(id) ON DELETE SET NULL
) STRICT;
CREATE INDEX IF NOT EXISTS upload_sessions_owner ON upload_sessions(client_id, space_id);
CREATE INDEX IF NOT EXISTS upload_sessions_expiry ON upload_sessions(expires_at);

CREATE TABLE IF NOT EXISTS upload_parts (
    session_id TEXT NOT NULL REFERENCES upload_sessions(id) ON DELETE CASCADE,
    part_number INTEGER NOT NULL CHECK (part_number >= 1),
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL
        CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    uploaded_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, part_number)
) STRICT;

CREATE TABLE IF NOT EXISTS tickets (
    token_hash TEXT PRIMARY KEY
        CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    key_id TEXT NOT NULL REFERENCES api_keys(id),
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (space_id, revision, path)
        REFERENCES entries(space_id, revision, path)
        ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS tickets_key_space ON tickets(key_id, space_id);
CREATE INDEX IF NOT EXISTS tickets_expiry ON tickets(expires_at);

CREATE TABLE IF NOT EXISTS trash (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id),
    path TEXT NOT NULL CHECK (length(path) > 0),
    sha256 TEXT NOT NULL REFERENCES objects(sha256),
    deleted_by TEXT NOT NULL REFERENCES clients(id),
    source_revision INTEGER NOT NULL CHECK (source_revision >= 0),
    deleted_in_revision INTEGER NOT NULL CHECK (deleted_in_revision > 0),
    deleted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    restored_at INTEGER,
    restored_in_revision INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS trash_space ON trash(space_id, expires_at);
CREATE INDEX IF NOT EXISTS trash_object ON trash(sha256);

CREATE TABLE IF NOT EXISTS audit_events (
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
CREATE INDEX IF NOT EXISTS audit_events_created ON audit_events(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS audit_events_actor ON audit_events(actor, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_events_space ON audit_events(space_id, created_at DESC);

-- Ensure the singleton shared space always exists at r0.
INSERT OR IGNORE INTO spaces (id, kind, owner_client_id, head) VALUES ('shared', 'shared', NULL, 0);
INSERT OR IGNORE INTO revisions (space_id, revision, created_at)
VALUES ('shared', 0, CAST(strftime('%s', 'now') AS INTEGER));

-- Invalidate capabilities durably, including across a future re-grant.
CREATE TRIGGER IF NOT EXISTS remove_space_grant_capabilities
AFTER DELETE ON grants
BEGIN
    DELETE FROM tickets
    WHERE space_id = OLD.space_id
      AND key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.client_id)
      AND (OLD.prefix = '' OR instr(path, OLD.prefix) = 1);
    DELETE FROM uploads
    WHERE client_id = OLD.client_id
      AND space_id = OLD.space_id
      AND OLD.can_write = 1;
    DELETE FROM upload_sessions
    WHERE client_id = OLD.client_id
      AND space_id = OLD.space_id
      AND OLD.can_write = 1;
END;

CREATE TRIGGER IF NOT EXISTS remove_readonly_uploads
AFTER UPDATE OF can_write ON grants WHEN NEW.can_write = 0 AND OLD.can_write = 1
BEGIN
    DELETE FROM uploads WHERE client_id = OLD.client_id AND space_id = OLD.space_id;
    DELETE FROM upload_sessions WHERE client_id = OLD.client_id AND space_id = OLD.space_id;
END;

CREATE TRIGGER IF NOT EXISTS remove_expired_grant_tickets_on_regrant
AFTER UPDATE OF expires_at ON grants
WHEN OLD.expires_at IS NOT NULL AND OLD.expires_at <= CAST(strftime('%s', 'now') AS INTEGER)
BEGIN
    DELETE FROM tickets
    WHERE space_id = OLD.space_id
      AND key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.client_id)
      AND (OLD.prefix = '' OR instr(path, OLD.prefix) = 1);
END;

CREATE TRIGGER IF NOT EXISTS remove_revoked_key_tickets
AFTER UPDATE OF revoked_at ON api_keys WHEN NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM tickets WHERE key_id = OLD.id;
END;

CREATE TRIGGER IF NOT EXISTS remove_disabled_client_capabilities
AFTER UPDATE OF enabled ON clients WHEN NEW.enabled = 0
BEGIN
    DELETE FROM tickets WHERE key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.id);
    DELETE FROM uploads WHERE client_id = OLD.id;
    DELETE FROM upload_sessions WHERE client_id = OLD.id;
END;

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
COMMIT;
