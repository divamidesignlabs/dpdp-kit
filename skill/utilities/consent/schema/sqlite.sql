-- consentStore table for SQLite (control 02). SQLite has no roles, so triggers enforce append-only (R10).
-- Run this on every start-up (it is idempotent), so a dropped trigger comes back.

CREATE TABLE IF NOT EXISTS consent_records (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_id          TEXT    NOT NULL,
  purpose_id          TEXT    NOT NULL,
  channel             TEXT    NOT NULL,
  state               TEXT    NOT NULL CHECK (state IN ('granted', 'denied', 'withdrawn', 'expired')),
  notice_version      TEXT    NOT NULL,
  notice_hash         TEXT    NOT NULL,
  language            TEXT    NOT NULL,
  source              TEXT    NOT NULL CHECK (source IN ('direct', 'consentManager')),
  consent_manager_id  TEXT,
  proxy               INTEGER NOT NULL CHECK (proxy IN (0, 1)),
  actor_id            TEXT    NOT NULL,
  actor_type          TEXT    NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  guardian_subject_id TEXT,
  verification_method TEXT,
  verification_ref    TEXT,
  verified_by         TEXT,
  at                  TEXT    NOT NULL,
  prev_hash           TEXT    NOT NULL,
  row_hash            TEXT    NOT NULL UNIQUE,
  CHECK (source <> 'consentManager' OR consent_manager_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS consent_latest ON consent_records (subject_id, purpose_id, channel, id);

CREATE TRIGGER IF NOT EXISTS consent_records_no_update BEFORE UPDATE ON consent_records
  BEGIN SELECT RAISE(ABORT, 'consent_records is append-only'); END;

CREATE TRIGGER IF NOT EXISTS consent_records_no_delete BEFORE DELETE ON consent_records
  BEGIN SELECT RAISE(ABORT, 'consent_records is append-only'); END;
