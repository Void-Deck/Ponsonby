-- SPDX-License-Identifier: AGPL-3.0-only
-- Applied only when creating an empty server-mode ledger.

DROP TABLE task_authorization;
DROP TABLE task_session;
DROP TABLE mail_consent;
DROP TABLE access_token;
DROP TABLE refresh_token;
CREATE TABLE access_token (
    jti_hash TEXT PRIMARY KEY CHECK (length(jti_hash) = 64),
    session_id TEXT NOT NULL REFERENCES session (session_id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL CHECK (expires_at > 0),
    authenticator BLOB NOT NULL CHECK (length(authenticator) = 32)
  ) STRICT;
CREATE TABLE refresh_token (
    token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
    session_id TEXT NOT NULL REFERENCES session (session_id) ON DELETE CASCADE,
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    authenticator BLOB NOT NULL CHECK (length(authenticator) = 32)
  ) STRICT;
CREATE INDEX access_by_session ON access_token (session_id);
CREATE INDEX refresh_by_session ON refresh_token (session_id);
CREATE UNIQUE INDEX unused_refresh_by_session ON refresh_token (session_id) WHERE used = 0;

CREATE TABLE account_installation (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    authenticator BLOB NOT NULL CHECK (length(authenticator) = 32)
  ) STRICT;
CREATE TABLE account (
    subject TEXT PRIMARY KEY CHECK (length(subject) = 43),
    mailbox_key BLOB UNIQUE NOT NULL CHECK (length(mailbox_key) = 32),
    credential BLOB NOT NULL CHECK (length(credential) BETWEEN 29 AND 8192)
  ) STRICT;
CREATE TABLE account_authorization (
    code_hash TEXT PRIMARY KEY REFERENCES authorization_code (code_hash) ON DELETE CASCADE,
    subject TEXT NOT NULL REFERENCES account (subject),
    approval BLOB NOT NULL CHECK (length(approval) BETWEEN 29 AND 128)
  ) STRICT;
CREATE TABLE account_session (
    session_id TEXT PRIMARY KEY REFERENCES session (session_id) ON DELETE CASCADE,
    subject TEXT NOT NULL REFERENCES account (subject),
    approval BLOB NOT NULL CHECK (length(approval) BETWEEN 29 AND 128)
  ) STRICT;
CREATE INDEX account_code_by_subject ON account_authorization (subject);
CREATE INDEX account_session_by_subject ON account_session (subject);

PRAGMA user_version=4;
