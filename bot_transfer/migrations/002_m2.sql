-- Sequential migration from schema v1 (M1) to schema v2 (M2).
-- Executed by db.migrate_v1_to_v2() after online backup, inside an explicit
-- transaction with PRAGMA foreign_keys=OFF and pre-commit PRAGMA foreign_key_check.

-- Drop M1 triggers first so migrating grants doesn't wipe valid tickets/uploads.
DROP TRIGGER IF EXISTS remove_project_tickets;
DROP TRIGGER IF EXISTS remove_readonly_uploads;
DROP TRIGGER IF EXISTS remove_revoked_key_tickets;
DROP TRIGGER IF EXISTS remove_disabled_client_capabilities;

-- Create new v2 tables under temporary names where names collide with v1.
CREATE TABLE spaces (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('project', 'shared', 'private')),
    owner_client_id TEXT REFERENCES clients(id),
    head INTEGER NOT NULL DEFAULT 0 CHECK (head >= 0),
    CHECK (
        (kind = 'project' AND owner_client_id IS NULL AND id GLOB 'projects/*')
        OR (kind = 'shared' AND owner_client_id IS NULL AND id = 'shared')
        OR (kind = 'private' AND owner_client_id IS NOT NULL AND id = 'private/' || owner_client_id)
    ),
    FOREIGN KEY (id, head) REFERENCES revisions_v2(space_id, revision)
        DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE revisions_v2 (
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

CREATE TABLE grants_v2 (
    client_id TEXT NOT NULL REFERENCES clients(id),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    prefix TEXT NOT NULL DEFAULT ''
        CHECK (prefix = '' OR substr(prefix, length(prefix), 1) = '/'),
    can_write INTEGER NOT NULL CHECK (can_write IN (0, 1)),
    expires_at INTEGER,
    PRIMARY KEY (client_id, space_id, prefix)
) STRICT;

CREATE TABLE commit_requests (
    space_id TEXT NOT NULL REFERENCES spaces(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    request_id TEXT NOT NULL CHECK (length(request_id) > 0),
    request_hash TEXT NOT NULL
        CHECK (length(request_hash) = 64 AND request_hash NOT GLOB '*[^0-9a-f]*'),
    revision INTEGER NOT NULL CHECK (revision > 0),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (space_id, client_id, request_id)
) STRICT;

CREATE TABLE objects_v2 (
    sha256 TEXT PRIMARY KEY
        CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    size INTEGER NOT NULL CHECK (size >= 0),
    created_at INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE entries_v2 (
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL CHECK (length(path) > 0),
    sha256 TEXT NOT NULL REFERENCES objects_v2(sha256),
    PRIMARY KEY (space_id, revision, path),
    FOREIGN KEY (space_id, revision) REFERENCES revisions_v2(space_id, revision)
        ON DELETE CASCADE
) STRICT;

CREATE TABLE directories (
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL CHECK (length(path) > 0),
    PRIMARY KEY (space_id, revision, path),
    FOREIGN KEY (space_id, revision) REFERENCES revisions_v2(space_id, revision)
        ON DELETE CASCADE
) STRICT;

CREATE TABLE uploads_v2 (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id),
    client_id TEXT NOT NULL REFERENCES clients(id),
    sha256 TEXT NOT NULL REFERENCES objects_v2(sha256),
    expires_at INTEGER NOT NULL
) STRICT;

CREATE TABLE tickets_v2 (
    token_hash TEXT PRIMARY KEY
        CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    key_id TEXT NOT NULL REFERENCES api_keys(id),
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (space_id, revision, path)
        REFERENCES entries_v2(space_id, revision, path)
        ON DELETE CASCADE
) STRICT;

CREATE TABLE trash (
    id TEXT PRIMARY KEY,
    space_id TEXT NOT NULL REFERENCES spaces(id),
    path TEXT NOT NULL CHECK (length(path) > 0),
    sha256 TEXT NOT NULL REFERENCES objects_v2(sha256),
    deleted_by TEXT NOT NULL REFERENCES clients(id),
    source_revision INTEGER NOT NULL CHECK (source_revision >= 0),
    deleted_in_revision INTEGER NOT NULL CHECK (deleted_in_revision > 0),
    deleted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    restored_at INTEGER,
    restored_in_revision INTEGER
) STRICT;

-- Copy objects.
INSERT INTO objects_v2 (sha256, size, created_at)
SELECT sha256, size, 0 FROM objects;

-- Migrate existing projects -> spaces + revisions.
INSERT INTO spaces (id, kind, owner_client_id, head)
SELECT 'projects/' || id, 'project', NULL, head FROM projects;

INSERT INTO revisions_v2 (space_id, revision, author, message, created_at, pinned, base_revision)
SELECT 'projects/' || project_id, revision, author, message, created_at, 0,
       CASE WHEN revision > 0 THEN revision - 1 ELSE NULL END
FROM revisions;

INSERT INTO commit_requests (space_id, client_id, request_id, request_hash, revision, created_at)
SELECT 'projects/' || project_id, author, request_id, request_hash, revision, created_at
FROM revisions
WHERE revision > 0 AND author IS NOT NULL AND request_id IS NOT NULL AND request_hash IS NOT NULL;

-- Initialize singleton shared space.
INSERT INTO spaces (id, kind, owner_client_id, head) VALUES ('shared', 'shared', NULL, 0);
INSERT INTO revisions_v2 (space_id, revision, created_at)
VALUES ('shared', 0, CAST(strftime('%s', 'now') AS INTEGER));

-- Initialize private spaces and default self-grants for every existing client.
INSERT INTO spaces (id, kind, owner_client_id, head)
SELECT 'private/' || id, 'private', id, 0 FROM clients;

INSERT INTO revisions_v2 (space_id, revision, created_at)
SELECT 'private/' || id, 0, CAST(strftime('%s', 'now') AS INTEGER) FROM clients;

INSERT INTO grants_v2 (client_id, space_id, prefix, can_write, expires_at)
SELECT id, 'private/' || id, '', 1, NULL FROM clients;

-- Migrate existing project grants.
INSERT INTO grants_v2 (client_id, space_id, prefix, can_write, expires_at)
SELECT client_id, 'projects/' || project_id, '', can_write, NULL FROM grants;

-- Migrate entries, uploads, tickets.
INSERT INTO entries_v2 (space_id, revision, path, sha256)
SELECT 'projects/' || project_id, revision, path, sha256 FROM entries;

INSERT INTO uploads_v2 (id, space_id, client_id, sha256, expires_at)
SELECT id, 'projects/' || project_id, client_id, sha256, expires_at FROM uploads;

INSERT INTO tickets_v2 (token_hash, key_id, space_id, revision, path, expires_at)
SELECT token_hash, key_id, 'projects/' || project_id, revision, path, expires_at FROM tickets;

-- Drop old v1 tables in dependency order.
DROP TABLE tickets;
DROP TABLE uploads;
DROP TABLE entries;
DROP TABLE grants;
DROP TABLE projects;
DROP TABLE revisions;
DROP TABLE objects;

-- Rename v2 tables to canonical names.
ALTER TABLE objects_v2 RENAME TO objects;
ALTER TABLE revisions_v2 RENAME TO revisions;
ALTER TABLE grants_v2 RENAME TO grants;
ALTER TABLE entries_v2 RENAME TO entries;
ALTER TABLE uploads_v2 RENAME TO uploads;
ALTER TABLE tickets_v2 RENAME TO tickets;

-- Recreate indexes.
CREATE INDEX grants_space ON grants(space_id);
CREATE INDEX grants_expiry ON grants(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX revisions_space_created ON revisions(space_id, created_at);
CREATE INDEX commit_requests_created ON commit_requests(created_at);
CREATE INDEX entries_object ON entries(sha256);
CREATE INDEX uploads_owner ON uploads(client_id, space_id);
CREATE INDEX uploads_expiry ON uploads(expires_at);
CREATE INDEX tickets_key_space ON tickets(key_id, space_id);
CREATE INDEX tickets_expiry ON tickets(expires_at);
CREATE INDEX trash_space ON trash(space_id, expires_at);
CREATE INDEX trash_object ON trash(sha256);

-- Recreate v2 revocation triggers.
CREATE TRIGGER remove_space_grant_capabilities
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
END;

CREATE TRIGGER remove_readonly_uploads
AFTER UPDATE OF can_write ON grants WHEN NEW.can_write = 0 AND OLD.can_write = 1
BEGIN
    DELETE FROM uploads WHERE client_id = OLD.client_id AND space_id = OLD.space_id;
END;

CREATE TRIGGER remove_expired_grant_tickets_on_regrant
AFTER UPDATE OF expires_at ON grants
WHEN OLD.expires_at IS NOT NULL AND OLD.expires_at <= CAST(strftime('%s', 'now') AS INTEGER)
BEGIN
    DELETE FROM tickets
    WHERE space_id = OLD.space_id
      AND key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.client_id)
      AND (OLD.prefix = '' OR instr(path, OLD.prefix) = 1);
END;

CREATE TRIGGER remove_revoked_key_tickets
AFTER UPDATE OF revoked_at ON api_keys WHEN NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM tickets WHERE key_id = OLD.id;
END;

CREATE TRIGGER remove_disabled_client_capabilities
AFTER UPDATE OF enabled ON clients WHEN NEW.enabled = 0
BEGIN
    DELETE FROM tickets WHERE key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.id);
    DELETE FROM uploads WHERE client_id = OLD.id;
END;

PRAGMA user_version = 2;
