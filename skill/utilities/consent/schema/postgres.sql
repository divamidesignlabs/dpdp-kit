-- consentStore table for PostgreSQL (control 02). Append-only by grants AND by trigger (R10, R14).
-- Replace app_rw with the role your application connects as, and migrator with the role that runs migrations.

CREATE TABLE IF NOT EXISTS consent_records (
  id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject_id          TEXT        NOT NULL,
  purpose_id          TEXT        NOT NULL,
  channel             TEXT        NOT NULL,
  state               TEXT        NOT NULL CHECK (state IN ('granted', 'denied', 'withdrawn', 'expired')),
  notice_version      TEXT        NOT NULL,
  notice_hash         TEXT        NOT NULL,
  language            TEXT        NOT NULL,
  source              TEXT        NOT NULL CHECK (source IN ('direct', 'consentManager')),
  consent_manager_id  TEXT,
  proxy               BOOLEAN     NOT NULL,
  actor_id            TEXT        NOT NULL,
  actor_type          TEXT        NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  guardian_subject_id TEXT,
  verification_method TEXT,
  verification_ref    TEXT,
  verified_by         TEXT,
  at                  TEXT        NOT NULL,   -- ISO-8601 UTC string exactly as hashed; do not use timestamptz here
  prev_hash           TEXT        NOT NULL,
  row_hash            TEXT        NOT NULL UNIQUE,
  CHECK (source <> 'consentManager' OR consent_manager_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS consent_latest ON consent_records (subject_id, purpose_id, channel, id DESC);

-- 1. Grants: the application may only add and read (implementation step 3).
REVOKE ALL ON consent_records FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON consent_records FROM app_rw;
GRANT SELECT, INSERT ON consent_records TO app_rw;

-- 2. Trigger: also stops the table owner and migrations from editing rows by accident.
CREATE OR REPLACE FUNCTION consent_records_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'consent_records is append-only';
END $$;

DROP TRIGGER IF EXISTS consent_records_no_update ON consent_records;
CREATE TRIGGER consent_records_no_update BEFORE UPDATE OR DELETE ON consent_records
  FOR EACH ROW EXECUTE FUNCTION consent_records_append_only();

DROP TRIGGER IF EXISTS consent_records_no_truncate ON consent_records;
CREATE TRIGGER consent_records_no_truncate BEFORE TRUNCATE ON consent_records
  FOR EACH STATEMENT EXECUTE FUNCTION consent_records_append_only();

-- 3. Chain writers must be serialised. In the adapter's transaction(), take this lock first:
--      SELECT pg_advisory_xact_lock(hashtext('consent_records'));
--    It is released automatically at COMMIT or ROLLBACK.
