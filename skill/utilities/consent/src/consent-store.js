// consentStore (control 02): append-only, tamper-evident consent records over any storage adapter.
//
// Standard calls (reference/conventions.md): append(record), latest(subjectId, purposeId, channel?),
// hasConsent(subjectId, purposeId, channel?). Added here: appendAll(records), history(subjectId), verifyChain().

import { ConsentError } from "./errors.js";
import { GENESIS, computeRowHash, verifyChain as verifyRows } from "./ledger.js";
import {
  ACTOR_TYPES, CONSENT_MANAGER_FIELDS, GUARDIAN_FIELDS, HASHED_FIELDS, REQUIRED_FIELDS, SOURCES, STATES,
} from "./record-spec.js";

/**
 * Storage adapter contract. Implement it once per database; see adapters/README.md.
 * @typedef {Object} ConsentAdapter
 * @property {<T>(work: (tx: any) => Promise<T>) => Promise<T>} transaction
 *   Runs `work` in one database transaction that also serialises chain writers (row lock or advisory lock).
 *   Rolls back everything if `work` throws.
 * @property {(tx: any) => Promise<import("./record-spec.js").StoredConsent|null>} lastRow   newest row, inside tx
 * @property {(tx: any, row: object) => Promise<import("./record-spec.js").StoredConsent>} insert  INSERT only
 * @property {(subjectId: string, purposeId: string, channel?: string) => Promise<import("./record-spec.js").StoredConsent|null>} latest
 * @property {(subjectId: string) => Promise<import("./record-spec.js").StoredConsent[]>} history   oldest first
 * @property {() => Promise<import("./record-spec.js").StoredConsent[]>} allRows   every row, insertion order
 */

/** Check a record against the specification before it is hashed and stored. Throws ConsentError(400). */
export function validateRecord(r) {
  for (const f of REQUIRED_FIELDS)
    if (r[f] === undefined || r[f] === null || r[f] === "") throw new ConsentError(400, "record_incomplete", `missing ${f}`);
  if (!STATES.includes(r.state)) throw new ConsentError(400, "bad_state", `state must be one of ${STATES.join(", ")}`);
  if (!SOURCES.includes(r.source)) throw new ConsentError(400, "bad_source", `source must be one of ${SOURCES.join(", ")}`);
  if (!ACTOR_TYPES.includes(r.actorType)) throw new ConsentError(400, "bad_actor_type", "unknown actorType");
  if (typeof r.proxy !== "boolean") throw new ConsentError(400, "bad_proxy", "proxy must be true or false");
  if (Number.isNaN(Date.parse(r.at))) throw new ConsentError(400, "bad_time", "at must be an ISO-8601 time");
  if (r.source === "consentManager")
    for (const f of CONSENT_MANAGER_FIELDS) if (!r[f]) throw new ConsentError(400, "record_incomplete", `missing ${f}`);
  const guardianGiven = GUARDIAN_FIELDS.filter((f) => r[f]);
  if (guardianGiven.length > 0 && guardianGiven.length < GUARDIAN_FIELDS.length)
    throw new ConsentError(400, "record_incomplete", "guardian consent needs every guardian field");
}

/** Keep only specified fields, with null for absent optional ones. */
function normalise(r) {
  const out = {};
  for (const f of HASHED_FIELDS) out[f] = r[f] === undefined ? null : r[f];
  return out;
}

/**
 * @param {Object} deps
 * @param {ConsentAdapter} deps.adapter
 * @param {{ read(name: string): Promise<string|Buffer|null> | string | Buffer | null }} deps.secretStore
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ now(): Date }} deps.clockSource
 * @param {string} [deps.keyName]  secret name of the HMAC key (D2)
 */
export function createConsentStore({ adapter, secretStore, alertSink, clockSource, keyName = "consent-ledger-hmac-key" }) {
  if (!adapter || !secretStore || !alertSink || !clockSource) throw new Error("consentStore needs adapter, secretStore, alertSink and clockSource");

  async function key() {
    const k = await secretStore.read(keyName);
    if (!k) throw new Error(`secret ${keyName} is missing: the consent ledger cannot be written or checked`);
    return k;
  }

  /**
   * Append several records in one transaction: all are stored or none (R13).
   * `onAppended(tx, saved)` runs inside the same transaction, for audit events.
   */
  async function appendAll(records, { onAppended } = {}) {
    if (!Array.isArray(records) || records.length === 0) throw new ConsentError(400, "no_records", "nothing to store");
    records.forEach(validateRecord);
    const k = await key();
    return adapter.transaction(async (tx) => {
      let prev = (await adapter.lastRow(tx))?.rowHash ?? GENESIS;
      const saved = [];
      for (const r of records) {
        const row = { ...normalise(r), prevHash: prev };
        row.rowHash = computeRowHash(k, prev, row);
        saved.push(await adapter.insert(tx, row));
        prev = row.rowHash;
      }
      if (onAppended) await onAppended(tx, saved);
      return saved;
    });
  }

  return {
    appendAll,
    append: async (record, opts) => (await appendAll([record], opts))[0],
    latest: (subjectId, purposeId, channel) => adapter.latest(subjectId, purposeId, channel),
    /** The one check controls 03 and 04 call. No record, denied, withdrawn or expired: false (R15). */
    hasConsent: async (subjectId, purposeId, channel) =>
      (await adapter.latest(subjectId, purposeId, channel))?.state === "granted",
    history: (subjectId) => adapter.history(subjectId),
    /** Check the whole chain; raise an alert on the first broken link (R14). Run it from a scheduled job. */
    async verifyChain() {
      const result = verifyRows(await key(), await adapter.allRows());
      if (!result.ok)
        await alertSink.raise("consent-ledger-tampered", { rowId: result.brokenAt, reason: result.reason, at: clockSource.now().toISOString() });
      return result;
    },
  };
}
