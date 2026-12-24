// ConsentAdapter for SQLite. Works with any synchronous driver that has
// db.exec(sql) and db.prepare(sql).run/get/all: node:sqlite (DatabaseSync) or better-sqlite3.
// Apply ../schema/sqlite.sql first (pass applySchema: true to do it here).

import { readFileSync } from "node:fs";

const SCHEMA = new URL("../schema/sqlite.sql", import.meta.url);
const COLS = [
  ["subjectId", "subject_id"], ["purposeId", "purpose_id"], ["channel", "channel"], ["state", "state"],
  ["noticeVersion", "notice_version"], ["noticeHash", "notice_hash"], ["language", "language"], ["source", "source"],
  ["consentManagerId", "consent_manager_id"], ["proxy", "proxy"], ["actorId", "actor_id"], ["actorType", "actor_type"],
  ["guardianSubjectId", "guardian_subject_id"], ["verificationMethod", "verification_method"],
  ["verificationRef", "verification_ref"], ["verifiedBy", "verified_by"], ["at", "at"],
  ["prevHash", "prev_hash"], ["rowHash", "row_hash"],
];

function fromRow(r) {
  if (!r) return null;
  const out = { id: Number(r.id) };
  for (const [js, col] of COLS) out[js] = r[col] ?? null;
  out.proxy = r.proxy === 1 || r.proxy === 1n || r.proxy === true;
  return out;
}

export function createSqliteAdapter(db, { applySchema = false } = {}) {
  if (applySchema) db.exec(readFileSync(SCHEMA, "utf8"));
  const insertSql = `INSERT INTO consent_records (${COLS.map(([, c]) => c).join(", ")}) VALUES (${COLS.map(() => "?").join(", ")})`;
  let queue = Promise.resolve();

  return {
    transaction(work) {
      const run = queue.then(async () => {
        db.exec("BEGIN IMMEDIATE");          // takes the write lock: serialises chain writers
        try {
          const result = await work(db);
          db.exec("COMMIT");
          return result;
        } catch (e) {
          db.exec("ROLLBACK");
          throw e;
        }
      });
      queue = run.catch(() => {});
      return run;
    },
    async lastRow() { return fromRow(db.prepare("SELECT * FROM consent_records ORDER BY id DESC LIMIT 1").get()); },
    async insert(_tx, row) {
      const values = COLS.map(([js]) => (js === "proxy" ? (row.proxy ? 1 : 0) : row[js] ?? null));
      const info = db.prepare(insertSql).run(...values);
      return { id: Number(info.lastInsertRowid), ...row };
    },
    async latest(subjectId, purposeId, channel) {
      return channel === undefined
        ? fromRow(db.prepare("SELECT * FROM consent_records WHERE subject_id = ? AND purpose_id = ? ORDER BY id DESC LIMIT 1").get(subjectId, purposeId))
        : fromRow(db.prepare("SELECT * FROM consent_records WHERE subject_id = ? AND purpose_id = ? AND channel = ? ORDER BY id DESC LIMIT 1").get(subjectId, purposeId, channel));
    },
    async history(subjectId) { return db.prepare("SELECT * FROM consent_records WHERE subject_id = ? ORDER BY id").all(subjectId).map(fromRow); },
    async allRows() { return db.prepare("SELECT * FROM consent_records ORDER BY id").all().map(fromRow); },
  };
}
