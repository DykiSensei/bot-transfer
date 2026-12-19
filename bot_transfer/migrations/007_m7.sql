-- Schema migration v6 -> v7: Short-lived space-scoped upload tickets (/u/{token}) for MCP binary & large file uploads.

CREATE TABLE IF NOT EXISTS upload_tickets (
    token_hash TEXT PRIMARY KEY
        CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    key_id TEXT REFERENCES api_keys(id),
    oauth_grant_id TEXT REFERENCES oauth_grants(id) ON DELETE CASCADE,
    client_id TEXT NOT NULL REFERENCES clients(id),
    space_id TEXT NOT NULL REFERENCES spaces(id),
    expires_at INTEGER NOT NULL,
    CHECK ((key_id IS NOT NULL AND oauth_grant_id IS NULL) OR (key_id IS NULL AND oauth_grant_id IS NOT NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS upload_tickets_expiry ON upload_tickets(expires_at);
CREATE INDEX IF NOT EXISTS upload_tickets_client_space ON upload_tickets(client_id, space_id);

-- Extend capability invalidation triggers to revoke upload_tickets immediately.
DROP TRIGGER IF EXISTS remove_space_grant_capabilities;
CREATE TRIGGER remove_space_grant_capabilities
AFTER DELETE ON grants
BEGIN
    DELETE FROM tickets
    WHERE space_id = OLD.space_id
      AND (
          key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.client_id)
          OR oauth_grant_id IN (SELECT id FROM oauth_grants WHERE bt_client_id = OLD.client_id)
      )
      AND (OLD.prefix = '' OR instr(path, OLD.prefix) = 1);
    DELETE FROM uploads
    WHERE client_id = OLD.client_id
      AND space_id = OLD.space_id
      AND OLD.can_write = 1;
    DELETE FROM upload_sessions
    WHERE client_id = OLD.client_id
      AND space_id = OLD.space_id
      AND OLD.can_write = 1;
    DELETE FROM upload_tickets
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
    DELETE FROM upload_tickets WHERE client_id = OLD.client_id AND space_id = OLD.space_id;
END;

DROP TRIGGER IF EXISTS remove_revoked_key_tickets;
CREATE TRIGGER remove_revoked_key_tickets
AFTER UPDATE OF revoked_at ON api_keys WHEN NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM tickets WHERE key_id = OLD.id;
    DELETE FROM upload_tickets WHERE key_id = OLD.id;
END;

DROP TRIGGER IF EXISTS remove_disabled_client_capabilities;
CREATE TRIGGER remove_disabled_client_capabilities
AFTER UPDATE OF enabled ON clients WHEN NEW.enabled = 0
BEGIN
    DELETE FROM tickets
    WHERE key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.id)
       OR oauth_grant_id IN (SELECT id FROM oauth_grants WHERE bt_client_id = OLD.id);
    DELETE FROM uploads WHERE client_id = OLD.id;
    DELETE FROM upload_sessions WHERE client_id = OLD.id;
    DELETE FROM upload_tickets WHERE client_id = OLD.id;
    DELETE FROM mcp_approvals WHERE client_id = OLD.id;
    DELETE FROM oauth_codes WHERE bt_client_id = OLD.id;
    UPDATE oauth_grants
    SET revoked_at = coalesce(revoked_at, CAST(strftime('%s', 'now') AS INTEGER))
    WHERE bt_client_id = OLD.id;
    UPDATE oauth_tokens
    SET revoked_at = coalesce(revoked_at, CAST(strftime('%s', 'now') AS INTEGER))
    WHERE grant_id IN (SELECT id FROM oauth_grants WHERE bt_client_id = OLD.id);
END;

DROP TRIGGER IF EXISTS remove_revoked_oauth_grant_capabilities;
CREATE TRIGGER remove_revoked_oauth_grant_capabilities
AFTER UPDATE OF revoked_at ON oauth_grants WHEN NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM tickets WHERE oauth_grant_id = OLD.id;
    DELETE FROM upload_tickets WHERE oauth_grant_id = OLD.id;
    UPDATE oauth_tokens
    SET revoked_at = coalesce(revoked_at, NEW.revoked_at)
    WHERE grant_id = OLD.id;
END;

PRAGMA user_version = 7;
