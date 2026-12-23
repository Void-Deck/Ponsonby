-- SPDX-License-Identifier: AGPL-3.0-only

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
