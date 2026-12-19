-- Sequential migration from schema v2 (M2) to schema v3 (M3).
-- Executed by db.migrate_database() after online backup, inside an explicit
-- transaction with pre-commit PRAGMA foreign_key_check.

ALTER TABLE clients ADD COLUMN quota_bytes INTEGER CHECK (quota_bytes IS NULL OR quota_bytes >= 0);
ALTER TABLE spaces ADD COLUMN quota_bytes INTEGER CHECK (quota_bytes IS NULL OR quota_bytes >= 0);

CREATE TABLE upload_sessions (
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
CREATE INDEX upload_sessions_owner ON upload_sessions(client_id, space_id);
CREATE INDEX upload_sessions_expiry ON upload_sessions(expires_at);

CREATE TABLE upload_parts (
    session_id TEXT NOT NULL REFERENCES upload_sessions(id) ON DELETE CASCADE,
    part_number INTEGER NOT NULL CHECK (part_number >= 1),
    size INTEGER NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL
        CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    uploaded_at INTEGER NOT NULL,
    PRIMARY KEY (session_id, part_number)
) STRICT;

-- Upgrade revocation triggers to also clean up upload_sessions.
DROP TRIGGER IF EXISTS remove_space_grant_capabilities;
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
    DELETE FROM upload_sessions
    WHERE client_id = OLD.client_id
      AND space_id = OLD.space_id
      AND OLD.can_write = 1;
END;

DROP TRIGGER IF EXISTS remove_readonly_uploads;
CREATE TRIGGER remove_readonly_uploads
AFTER UPDATE OF can_write ON grants WHEN NEW.can_write = 0 AND OLD.can_write = 1
BEGIN
    DELETE FROM uploads WHERE client_id = OLD.client_id AND space_id = OLD.space_id;
    DELETE FROM upload_sessions WHERE client_id = OLD.client_id AND space_id = OLD.space_id;
END;

DROP TRIGGER IF EXISTS remove_disabled_client_capabilities;
CREATE TRIGGER remove_disabled_client_capabilities
AFTER UPDATE OF enabled ON clients WHEN NEW.enabled = 0
BEGIN
    DELETE FROM tickets WHERE key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.id);
    DELETE FROM uploads WHERE client_id = OLD.id;
    DELETE FROM upload_sessions WHERE client_id = OLD.id;
END;

PRAGMA user_version = 3;
