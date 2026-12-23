-- SPDX-License-Identifier: AGPL-3.0-only

ALTER TABLE browser_authorization ADD COLUMN account_review INTEGER CHECK (account_review = 1);
ALTER TABLE access_token ADD COLUMN authenticator BLOB CHECK (length(authenticator) = 32);
ALTER TABLE refresh_token ADD COLUMN authenticator BLOB CHECK (length(authenticator) = 32);
PRAGMA user_version=5;
