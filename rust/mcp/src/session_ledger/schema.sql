-- SPDX-License-Identifier: AGPL-3.0-only
-- Release 312 checks the SQL text of every declaration, including whitespace.

CREATE TABLE enrollment (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    binding TEXT NOT NULL CHECK (length(binding) = 64)
  ) STRICT;
CREATE TABLE browser_authorization (
    state_hash TEXT PRIMARY KEY CHECK (length(state_hash) = 64),
    browser_hash TEXT NOT NULL CHECK (length(browser_hash) = 64),
    request BLOB,
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
  ) STRICT;
CREATE TABLE session (
    session_id TEXT PRIMARY KEY CHECK (length(session_id) = 43),
    grant_hash TEXT NOT NULL CHECK (length(grant_hash) = 64),
    scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
  ) STRICT;
CREATE TABLE authorization_code (
    code_hash TEXT PRIMARY KEY CHECK (length(code_hash) = 64),
    grant_hash TEXT NOT NULL CHECK (length(grant_hash) = 64),
    exchange_hash TEXT NOT NULL CHECK (length(exchange_hash) = 64),
    scope TEXT NOT NULL CHECK (length(scope) BETWEEN 1 AND 128),
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    session_id TEXT REFERENCES session (session_id) ON DELETE CASCADE
  ) STRICT;
CREATE TABLE access_token (
    jti_hash TEXT PRIMARY KEY CHECK (length(jti_hash) = 64),
    session_id TEXT NOT NULL REFERENCES session (session_id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL CHECK (expires_at > 0)
  ) STRICT;
CREATE TABLE refresh_token (
    token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    session_id TEXT NOT NULL REFERENCES session (session_id) ON DELETE CASCADE,
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1))
  ) STRICT;
CREATE INDEX code_by_session ON authorization_code (session_id);
CREATE INDEX access_by_session ON access_token (session_id);
CREATE INDEX refresh_by_session ON refresh_token (session_id);
CREATE UNIQUE INDEX unused_refresh_by_session ON refresh_token (session_id) WHERE used = 0;
CREATE TABLE task_authorization (
    code_hash TEXT PRIMARY KEY REFERENCES authorization_code (code_hash) ON DELETE CASCADE,
    grant_hash TEXT NOT NULL CHECK (length(grant_hash) = 64)
  ) STRICT;
CREATE TABLE task_session (
    session_id TEXT PRIMARY KEY REFERENCES session (session_id) ON DELETE CASCADE,
    grant_hash TEXT NOT NULL CHECK (length(grant_hash) = 64)
  ) STRICT;
CREATE TABLE mail_consent (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), record BLOB NOT NULL) STRICT;
PRAGMA application_id=0x50415331;
PRAGMA user_version=3;
