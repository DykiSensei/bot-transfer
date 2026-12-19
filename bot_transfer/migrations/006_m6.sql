-- Schema migration v5 -> v6: Remote MCP OAuth 2.1 tables, one-time approval codes, and OAuth-backed tickets.

CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY CHECK (length(client_id) BETWEEN 1 AND 512),
    client_name TEXT NOT NULL DEFAULT '',
    redirect_uris TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'
        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_post')),
    client_secret_hash TEXT
        CHECK (client_secret_hash IS NULL OR (length(client_secret_hash) = 64 AND client_secret_hash NOT GLOB '*[^0-9a-f]*')),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS oauth_clients_created ON oauth_clients(created_at);

CREATE TABLE IF NOT EXISTS mcp_approvals (
    id TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL UNIQUE
        CHECK (length(code_hash) = 64 AND code_hash NOT GLOB '*[^0-9a-f]*'),
    client_id TEXT NOT NULL REFERENCES clients(id),
    label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS mcp_approvals_client ON mcp_approvals(client_id, expires_at);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY
        CHECK (length(code_hash) = 64 AND code_hash NOT GLOB '*[^0-9a-f]*'),
    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    bt_client_id TEXT NOT NULL REFERENCES clients(id),
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    grant_id TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS oauth_codes_expiry ON oauth_codes(expires_at);

CREATE TABLE IF NOT EXISTS oauth_grants (
    id TEXT PRIMARY KEY,
    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    bt_client_id TEXT NOT NULL REFERENCES clients(id),
    client_name TEXT NOT NULL DEFAULT '',
    label TEXT NOT NULL DEFAULT '',
    resource TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS oauth_grants_bt_client ON oauth_grants(bt_client_id);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    id TEXT PRIMARY KEY,
    grant_id TEXT NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
    token_type TEXT NOT NULL CHECK (token_type IN ('access', 'refresh')),
    token_hash TEXT NOT NULL UNIQUE
        CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
CREATE INDEX IF NOT EXISTS oauth_tokens_grant ON oauth_tokens(grant_id, token_type);
CREATE INDEX IF NOT EXISTS oauth_tokens_expiry ON oauth_tokens(expires_at);

-- Rebuild tickets so either an API key OR an OAuth MCP grant can back a download ticket.
CREATE TABLE tickets_v6 (
    token_hash TEXT PRIMARY KEY
        CHECK (length(token_hash) = 64 AND token_hash NOT GLOB '*[^0-9a-f]*'),
    key_id TEXT REFERENCES api_keys(id),
    oauth_grant_id TEXT REFERENCES oauth_grants(id) ON DELETE CASCADE,
    space_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    path TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    CHECK ((key_id IS NOT NULL AND oauth_grant_id IS NULL) OR (key_id IS NULL AND oauth_grant_id IS NOT NULL)),
    FOREIGN KEY (space_id, revision, path)
        REFERENCES entries(space_id, revision, path)
        ON DELETE CASCADE
) STRICT;

INSERT INTO tickets_v6 (token_hash, key_id, oauth_grant_id, space_id, revision, path, expires_at)
SELECT token_hash, key_id, NULL, space_id, revision, path, expires_at FROM tickets;

-- Drop triggers referencing tickets before replacing the table so ALTER TABLE RENAME validates cleanly.
DROP TRIGGER IF EXISTS remove_space_grant_capabilities;
DROP TRIGGER IF EXISTS remove_expired_grant_tickets_on_regrant;
DROP TRIGGER IF EXISTS remove_revoked_key_tickets;
DROP TRIGGER IF EXISTS remove_disabled_client_capabilities;

DROP TABLE tickets;
ALTER TABLE tickets_v6 RENAME TO tickets;
CREATE INDEX tickets_key_space ON tickets(key_id, space_id);
CREATE INDEX tickets_oauth_space ON tickets(oauth_grant_id, space_id);
CREATE INDEX tickets_expiry ON tickets(expires_at);

-- Recreate capability invalidation triggers to cover both API keys and OAuth MCP grants.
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
END;

CREATE TRIGGER remove_expired_grant_tickets_on_regrant
AFTER UPDATE OF expires_at ON grants
WHEN OLD.expires_at IS NOT NULL AND OLD.expires_at <= CAST(strftime('%s', 'now') AS INTEGER)
BEGIN
    DELETE FROM tickets
    WHERE space_id = OLD.space_id
      AND (
          key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.client_id)
          OR oauth_grant_id IN (SELECT id FROM oauth_grants WHERE bt_client_id = OLD.client_id)
      )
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
    DELETE FROM tickets
    WHERE key_id IN (SELECT id FROM api_keys WHERE client_id = OLD.id)
       OR oauth_grant_id IN (SELECT id FROM oauth_grants WHERE bt_client_id = OLD.id);
    DELETE FROM uploads WHERE client_id = OLD.id;
    DELETE FROM upload_sessions WHERE client_id = OLD.id;
    DELETE FROM mcp_approvals WHERE client_id = OLD.id;
    DELETE FROM oauth_codes WHERE bt_client_id = OLD.id;
    UPDATE oauth_grants
    SET revoked_at = coalesce(revoked_at, CAST(strftime('%s', 'now') AS INTEGER))
    WHERE bt_client_id = OLD.id;
    UPDATE oauth_tokens
    SET revoked_at = coalesce(revoked_at, CAST(strftime('%s', 'now') AS INTEGER))
    WHERE grant_id IN (SELECT id FROM oauth_grants WHERE bt_client_id = OLD.id);
END;

CREATE TRIGGER IF NOT EXISTS remove_revoked_oauth_grant_capabilities
AFTER UPDATE OF revoked_at ON oauth_grants WHEN NEW.revoked_at IS NOT NULL
BEGIN
    DELETE FROM tickets WHERE oauth_grant_id = OLD.id;
    UPDATE oauth_tokens
    SET revoked_at = coalesce(revoked_at, NEW.revoked_at)
    WHERE grant_id = OLD.id;
END;

PRAGMA user_version = 6;
