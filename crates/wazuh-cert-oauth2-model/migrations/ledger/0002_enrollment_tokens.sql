-- Enrollment token ledger support (Wazuh 5.x)
--
-- Extends the shared ledger with enrollment-token entries while keeping the
-- existing certificate rows backward compatible (default entry_type = 'cert').
--
-- Token entries use the case-sensitive manager token ID in `token_id` and a
-- namespaced `serial_hex` value (`token:<id>`) so the existing primary key
-- remains unique without colliding with certificate serials. Token entries
-- stay active in the ledger until revoked/replaced; the short token TTL is
-- stored in `token_expires_at_unix` for audit purposes only.

ALTER TABLE ledger_event
    ADD COLUMN IF NOT EXISTS entry_type TEXT NOT NULL DEFAULT 'cert',
    ADD COLUMN IF NOT EXISTS token_id TEXT,
    ADD COLUMN IF NOT EXISTS token_expires_at_unix BIGINT;

ALTER TABLE ledger_entry
    ADD COLUMN IF NOT EXISTS entry_type TEXT NOT NULL DEFAULT 'cert',
    ADD COLUMN IF NOT EXISTS token_id TEXT,
    ADD COLUMN IF NOT EXISTS token_expires_at_unix BIGINT;

CREATE INDEX IF NOT EXISTS idx_event_token_id
    ON ledger_event (token_id)
    WHERE token_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_entry_token_id
    ON ledger_entry (token_id)
    WHERE entry_type = 'enrollment_token' AND token_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_entry_type_subject
    ON ledger_entry (entry_type, subject);
