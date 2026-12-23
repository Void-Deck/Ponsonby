-- SPDX-License-Identifier: AGPL-3.0-only
-- Both child tables contain opaque authenticated ciphertext. Keep it verbatim.
DROP INDEX account_code_by_subject;
DROP INDEX account_session_by_subject;
ALTER TABLE account_authorization RENAME TO previous_account_authorization;
ALTER TABLE account_session RENAME TO previous_account_session;
CREATE TABLE account_authorization (
    code_hash TEXT PRIMARY KEY REFERENCES authorization_code (code_hash) ON DELETE CASCADE,
    subject TEXT NOT NULL REFERENCES account (subject),
    approval BLOB NOT NULL CHECK (length(approval) BETWEEN 29 AND 16384)
  ) STRICT;
CREATE TABLE account_session (
    session_id TEXT PRIMARY KEY REFERENCES session (session_id) ON DELETE CASCADE,
    subject TEXT NOT NULL REFERENCES account (subject),
    approval BLOB NOT NULL CHECK (length(approval) BETWEEN 29 AND 16384)
  ) STRICT;
CREATE INDEX account_code_by_subject ON account_authorization (subject);
CREATE INDEX account_session_by_subject ON account_session (subject);
INSERT INTO account_authorization SELECT * FROM previous_account_authorization;
INSERT INTO account_session SELECT * FROM previous_account_session;
DROP TABLE previous_account_authorization;
DROP TABLE previous_account_session;
