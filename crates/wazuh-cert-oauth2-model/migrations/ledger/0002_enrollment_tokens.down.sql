-- Enrollment token ledger rollback

DROP INDEX IF EXISTS idx_entry_type_subject;
DROP INDEX IF EXISTS idx_entry_token_id;
DROP INDEX IF EXISTS idx_event_token_id;

ALTER TABLE ledger_entry
    DROP COLUMN IF EXISTS token_expires_at_unix,
    DROP COLUMN IF EXISTS token_id,
    DROP COLUMN IF EXISTS entry_type;

ALTER TABLE ledger_event
    DROP COLUMN IF EXISTS token_expires_at_unix,
    DROP COLUMN IF EXISTS token_id,
    DROP COLUMN IF EXISTS entry_type;
