// Reference utility for control 15 Retain Logs for 12 Months (skill/controls/15-retain-logs-12-months.md).
// Plain JavaScript, Node 18+, no dependencies. Every binding is passed in and named as in reference/conventions.md
// (auditRecorder, alertSink, clockSource, legalHoldRegister, authorizationGuard, secretStore, redactionFilter, ...).
// Comments cite the control's R-IDs. The tests in logretention.test.mjs are named by T-ID.

import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";

export const MINIMUM_DAYS = 365;                     // r.8(3): one year from the processing (R03)
export const CERT_IN_DAYS = 180;                     // CERT-In direction (iv): rolling 180 days in India (R07)
export const INDIA = "IN";
export const DAY_MS = 86_400_000;
export const TBD_PATTERN = /^TBD — \S/;
export const STORE_KINDS = Object.freeze(["live", "archive", "backup", "siem", "file", "processor"]);
export const LOG_KINDS = Object.freeze(["audit", "security", "access", "app", "processor"]);
export const DISPOSAL_METHODS = Object.freeze(["partition-drop", "lifecycle", "row-delete", "key-destroy"]);   // D6
export const INTEGRITY_METHODS = Object.freeze(["signed-digest", "object-lock", "both"]);                     // D5
export const READ_PERMISSION = "logs:read";
export const CONFIGURE_PERMISSION = "logs:configure";
export const HOLD_PERMISSION = "legal-hold:manage";
/** purposeRegister kinds that may never read retained logs (R06). */
export const REFUSED_PURPOSE_KINDS = Object.freeze(["analytics", "profiling", "marketing", "tracking", "advertising"]);
export const CAPACITY_THRESHOLD = 0.8;               // R16
export const PROVISIONAL_DRIFT_MS = 1000;            // used while maxDriftMs is "TBD — owner"
export const BATCH_FORMAT = "dpdp-log-batch/1";
export const RESOURCES = Object.freeze({ store: "log-store", record: "log-record", retention: "log-retention", hold: "legal-hold" });
export const DISPOSAL_STATUSES = Object.freeze(["erased", "kept-provisional", "blocked", "failed", "leftover"]);

const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const UTC_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);
const isText = (v) => typeof v === "string" && v.trim().length > 0;
const isDays = (v) => Number.isInteger(v) && v > 0;
const iso = (d) => d.toISOString();

export class LogRetentionError extends Error {
  constructor(status, code, message, problems = []) {
    super(message);
    this.name = "LogRetentionError";
    this.status = status;
    this.code = code;
    this.problems = problems;
  }
}

export function toHttp(error) {
  const status = Number.isInteger(error?.status) ? error.status : 500;
  const code = typeof error?.code === "string" ? error.code : "internal_error";
  return { status, body: { error: code, message: status >= 500 && !(error instanceof LogRetentionError) ? "Internal error" : String(error?.message ?? "") } };
}

/** True for an ISO-8601 UTC time with milliseconds, as 13's recorder writes from clockSource (R15). */
export function isUtcMillis(at) {
  return typeof at === "string" && UTC_MS.test(at) && !Number.isNaN(Date.parse(at));
}

// ---- 1. logInventory and the log rows of retentionSchedule (R01–R05, R07, R10) -----------------------------------

/**
 * Validate `logInventory` and the log-type rows of `retentionSchedule` (rows with `logType`; 17 owns the `classId`
 * rows of the same file, which are ignored here). The schedule is a flat array of both kinds, or
 * `{ classes: [...17's rows], logs: [...15's rows] }`; in that shape every `logs` row must carry `logType`. Throws 500 `bad_log_plan` with every problem; a `"TBD — owner"`
 * ceiling is not a problem: it is listed in `provisional` and the expiry job keeps that type (D1).
 */
export function loadLogPlan({ logInventory, retentionSchedule }, { certIn = true, jobIntervalDays = 1, recipientRegister, dataInventory } = {}) {
  const problems = [];
  const bad = (path, code, message) => problems.push({ path, code, message });
  if (typeof certIn !== "boolean") bad("certIn", "bad_value", "D2: certIn is true or false, with the reason recorded");
  if (!isDays(jobIntervalDays)) bad("jobIntervalDays", "bad_value", "jobIntervalDays is a whole number of days");
  const inv = Array.isArray(logInventory) ? { stores: logInventory } : (logInventory ?? {});
  const reviewedAt = inv.reviewedAt ? new Date(inv.reviewedAt) : null;
  if (reviewedAt && Number.isNaN(reviewedAt.getTime())) bad("logInventory.reviewedAt", "bad_value", "reviewedAt is a date");
  const stores = new Map();
  for (const [i, s] of (Array.isArray(inv.stores) ? inv.stores : []).entries()) {
    const at = `logInventory[${i}]`;
    if (!s || !isId(s.store)) { bad(at, "missing", "store must be an opaque store name"); continue; }
    if (stores.has(s.store)) bad(at, "duplicate", `duplicate store ${s.store}`);
    for (const f of ["content", "owner"]) if (!isText(s[f])) bad(`${at}.${f}`, "missing", `${s.store}: ${f} is required (R01)`);
    if (!isText(s.location?.country)) bad(`${at}.location`, "missing", `${s.store}: location.country is required (R01)`);
    if (!STORE_KINDS.includes(s.kind)) bad(`${at}.kind`, "bad_value", `${s.store}: kind is one of ${STORE_KINDS.join(", ")}`);
    if (!isDays(s.periodDays)) bad(`${at}.periodDays`, "missing", `${s.store}: periodDays (how long it keeps entries) is required (R01)`);
    if (!DISPOSAL_METHODS.includes(s.disposal)) bad(`${at}.disposal`, "bad_value", `${s.store}: disposal is one of ${DISPOSAL_METHODS.join(", ")} (D6)`);
    if (s.disposal === "key-destroy" && s.keyCopies !== "none")
      bad(`${at}.keyCopies`, "key_copies", `${s.store}: key destruction is erasure only with keyCopies "none" (no backup or escrow, D6)`);
    if (s.kind === "processor") {                                                                         // R04
      const r = recipientRegister?.get(s.processorId);
      if (!isId(s.processorId) || (recipientRegister && r?.role !== "processor"))
        bad(`${at}.processorId`, "unknown_processor", `${s.store}: processorId must be a processor in recipientRegister`);
      if (s.contractClause !== true) bad(`${at}.contractClause`, "processor_contract", `${s.store}: the contract must keep logs a year and erase after`);
    }
    stores.set(s.store, Object.freeze({ ...s, location: Object.freeze({ ...s.location }) }));
  }
  if (stores.size === 0) bad("logInventory", "missing", "logInventory lists no store (R01)");

  const types = new Map();
  const used = new Set();
  let rows;
  if (Array.isArray(retentionSchedule)) rows = retentionSchedule.filter((r) => r && r.logType !== undefined);
  else if (retentionSchedule && typeof retentionSchedule === "object" && Array.isArray(retentionSchedule.logs)) {
    if (retentionSchedule.classes !== undefined && !Array.isArray(retentionSchedule.classes)) bad("retentionSchedule.classes", "bad_value", "classes is a list of 17's rows");
    retentionSchedule.logs.forEach((r, i) => { if (!r || r.logType === undefined) bad(`retentionSchedule.logs[${i}]`, "missing", "a logs row needs logType"); });
    rows = retentionSchedule.logs.filter((r) => r && r.logType !== undefined);
  } else {
    rows = [];
    if (retentionSchedule !== undefined) bad("retentionSchedule", "bad_value", "retentionSchedule is a list of rows, or { classes: [...], logs: [...] }");
  }
  if (rows.length === 0) bad("retentionSchedule", "missing", "retentionSchedule has no logType row (R02)");
  for (const [i, r] of rows.entries()) {
    const at = `retentionSchedule[logType=${r.logType}]`;
    if (!isId(r.logType)) { bad(`retentionSchedule[${i}]`, "missing", "logType must be an opaque id"); continue; }
    if (types.has(r.logType)) bad(at, "duplicate", `duplicate logType ${r.logType}`);
    if (!LOG_KINDS.includes(r.kind)) bad(`${at}.kind`, "bad_value", `kind is one of ${LOG_KINDS.join(", ")}`);
    for (const f of ["basis", "owner"]) if (!isText(r[f])) bad(`${at}.${f}`, "missing", `${f} is required (R02)`);
    const minimumDays = r.minimumDays ?? MINIMUM_DAYS;
    if (!Number.isInteger(minimumDays) || minimumDays < MINIMUM_DAYS)
      bad(`${at}.minimumDays`, "below_minimum", `minimumDays is at least ${MINIMUM_DAYS} (r.8(3), R03)`);
    const tbd = typeof r.ceilingDays === "string" && TBD_PATTERN.test(r.ceilingDays);
    let ceilingDays = null;
    if (r.ceilingDays === null || r.ceilingDays === undefined) ceilingDays = minimumDays + jobIntervalDays;   // D1 default
    else if (isDays(r.ceilingDays)) ceilingDays = r.ceilingDays;
    else if (!tbd) bad(`${at}.ceilingDays`, "bad_value", 'ceilingDays is a number of days, null (the D1 default) or "TBD — owner"');
    if (ceilingDays !== null && ceilingDays < minimumDays) bad(`${at}.ceilingDays`, "below_minimum", "the ceiling is never before the minimum (R03)");
    if (ceilingDays !== null && ceilingDays > minimumDays + jobIntervalDays && !isText(r.ceilingBasis))
      bad(`${at}.ceilingBasis`, "ceiling_without_law", "a ceiling past the minimum plus the job interval names the law that needs it (D1)");
    if (!Array.isArray(r.readers) || r.readers.length === 0 || !r.readers.every(isId))
      bad(`${at}.readers`, "no_readers", "readers names at least one role (R13)");
    if (!INTEGRITY_METHODS.includes(r.integrity)) bad(`${at}.integrity`, "bad_value", `integrity is one of ${INTEGRITY_METHODS.join(", ")} (D5)`);
    if (!Array.isArray(r.holdClasses) || !r.holdClasses.every(isId))
      bad(`${at}.holdClasses`, "bad_value", "holdClasses lists the data classes whose holds keep these records (may be empty)");
    else if (dataInventory) for (const c of r.holdClasses) if (dataInventory.byClass(c).length === 0) bad(`${at}.holdClasses`, "unknown_class", `${c} is not in dataInventory`);
    const list = Array.isArray(r.stores) ? r.stores : [];
    if (list.length === 0) bad(`${at}.stores`, "missing", "stores lists every store holding this log type (R01)");
    let fullCopy = false, indiaCopy = false;
    for (const name of list) {
      used.add(name);
      const s = stores.get(name);
      if (!s) { bad(`${at}.stores`, "unknown_store", `${name} is not in logInventory (R01)`); continue; }
      if (!isDays(s.periodDays)) continue;
      if (s.periodDays >= minimumDays && s.tier !== "search") fullCopy = true;
      if (s.periodDays < minimumDays && s.tier !== "search")
        bad(`${at}.stores`, "store_under_minimum", `${name} keeps ${s.periodDays} days, under the ${minimumDays}-day minimum (R03)`);
      if (ceilingDays !== null && s.periodDays > ceilingDays)
        bad(`${at}.stores`, "store_over_ceiling", `${name} keeps ${s.periodDays} days, past the ${ceilingDays}-day ceiling (R05)`);
      if (s.location.country === INDIA && s.periodDays >= CERT_IN_DAYS) indiaCopy = true;
    }
    if (list.length && !fullCopy) bad(`${at}.stores`, "no_full_period_copy", "one store keeps the whole minimum (R03)");
    if (certIn === true && r.ictSystem !== false && !indiaCopy)
      bad(`${at}.stores`, "cert_in_india_copy", `CERT-In applies (D2): one store in India keeps ${CERT_IN_DAYS} days (R07)`);
    const readStore = r.readStore ?? list[0];
    if (readStore !== undefined && !list.includes(readStore)) bad(`${at}.readStore`, "unknown_store", "readStore is one of the type's stores");
    types.set(r.logType, Object.freeze({
      logType: r.logType, kind: r.kind, stores: Object.freeze([...list]), minimumDays, ceilingDays,
      ceiling: tbd ? r.ceilingDays : ceilingDays, ceilingBasis: r.ceilingBasis ?? null, basis: r.basis, owner: r.owner,
      readers: Object.freeze([...(r.readers ?? [])]), holdClasses: Object.freeze([...(r.holdClasses ?? [])]),
      integrity: r.integrity, searchableDays: r.searchableDays ?? null, ictSystem: r.ictSystem !== false, readStore,
    }));
  }
  for (const name of stores.keys()) if (!used.has(name)) bad(`logInventory[store=${name}]`, "store_without_period", `${name} has no retentionSchedule row (R02)`);
  if (problems.length) throw new LogRetentionError(500, "bad_log_plan", problems.map((p) => `${p.path}: ${p.message}`).join("; "), problems);

  const provisional = [...types.values()].filter((t) => t.ceilingDays === null).map((t) => Object.freeze({ logType: t.logType, ceiling: t.ceiling }));
  return Object.freeze({
    certIn, jobIntervalDays, reviewedAt: reviewedAt ? iso(reviewedAt) : null, provisional: Object.freeze(provisional),
    types: () => [...types.values()],
    type: (logType) => types.get(logType),
    stores: () => [...stores.values()],
    store: (name) => stores.get(name),
    /** Entries before this time are past the ceiling; null while the ceiling is TBD (keep, D1). */
    cutoff(logType, now) {
      const t = types.get(logType);
      if (!t || t.ceilingDays === null) return null;
      return new Date(now.getTime() - t.ceilingDays * DAY_MS);
    },
    /** R10: a review at least yearly and whenever a store is added. */
    reviewDue(now) {
      const reasons = [];
      if (!reviewedAt) reasons.push("never_reviewed");
      else {
        if (now.getTime() - reviewedAt.getTime() > MINIMUM_DAYS * DAY_MS) reasons.push("over_a_year");
        for (const s of stores.values()) if (s.addedAt && new Date(s.addedAt) > reviewedAt) reasons.push(`store_added:${s.store}`);
      }
      return { due: reasons.length > 0, reasons };
    },
  });
}

/**
 * R08, R01: compare the retention each store really has (exported from the cloud setting, rotation config, lifecycle
 * rule) with `logInventory`. A store with no setting is non-compliant; a store found that is not listed is too.
 */
export function checkAppliedSettings(logPlan, applied) {
  const findings = [];
  for (const s of logPlan.stores()) {
    const v = applied?.[s.store];
    if (v === undefined || v === null) findings.push({ store: s.store, code: "missing", expected: s.periodDays, applied: null });
    else if (v !== s.periodDays) findings.push({ store: s.store, code: "mismatch", expected: s.periodDays, applied: v });
  }
  for (const name of Object.keys(applied ?? {})) if (!logPlan.store(name)) findings.push({ store: name, code: "unlisted_store", expected: null, applied: applied[name] });
  return { ok: findings.length === 0, findings };
}

/** R03: in each full-period store, the oldest entry is a year old, unless the store itself is younger than that. */
export function checkOldestEntries(logPlan, oldest, now) {
  const findings = [];
  for (const t of logPlan.types()) for (const name of t.stores) {
    const s = logPlan.store(name);
    if (s.tier === "search" || s.periodDays < t.minimumDays) continue;
    const o = oldest?.[name];
    const need = now.getTime() - t.minimumDays * DAY_MS;
    if (!o?.oldestAt) { findings.push({ store: name, logType: t.logType, code: "unknown" }); continue; }
    const storeAge = o.createdAt ? new Date(o.createdAt).getTime() : -Infinity;
    if (new Date(o.oldestAt).getTime() > Math.max(need, storeAge)) findings.push({ store: name, logType: t.logType, code: "too_young" });
  }
  return { ok: findings.length === 0, findings };
}

// ---- 2. logIntegrity: hash-chained, signed batch manifests (R12, R09) ---------------------------------------------

/** JSON with keys sorted at every level: the same record always gives the same bytes. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.keys(value).sort().filter((k) => value[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  return JSON.stringify(value ?? null);
}
const sha256 = (s) => createHash("sha256").update(s, "utf8").digest("hex");
const digestOf = (records) => sha256(records.map(canonicalJson).join("\n"));

/**
 * The exported log batch (JSON lines of records from one log type and store) that 15 seals and archives and 16
 * forwards. Copies the records; every `at` must be UTC with milliseconds (R15).
 */
export function buildBatch({ logType, store, records }, { idFactory = randomUUID } = {}) {
  if (!isId(logType) || !isId(store)) throw new LogRetentionError(400, "bad_batch", "a batch names its logType and store");
  if (!Array.isArray(records) || records.length === 0) throw new LogRetentionError(400, "bad_batch", "a batch holds at least one record");
  for (const r of records) if (!isUtcMillis(r?.at)) throw new LogRetentionError(400, "bad_timestamp", "every record time is UTC with milliseconds (R15)");
  const times = records.map((r) => r.at).sort();
  return { format: BATCH_FORMAT, batchId: idFactory(), logType, store, from: times[0], to: times[times.length - 1],
    count: records.length, records: records.map((r) => structuredClone(r)) };
}

export function createLogIntegrity({ adapter, secretStore, alertSink, clockSource }, { keyName = "log-integrity-key", keyId = keyName } = {}) {
  if (!adapter || !secretStore || !alertSink || !clockSource) throw new Error("logIntegrity needs adapter, secretStore, alertSink and clockSource");
  const key = async () => {                                         // read before any transaction (Rule 9)
    const k = await secretStore.read(keyName);
    const buf = Buffer.isBuffer(k) ? k : Buffer.from(String(k ?? ""), "utf8");
    if (buf.length < 32) throw new LogRetentionError(500, "weak_key", `${keyName} must be at least 32 bytes`);
    return buf;
  };
  const sign = (k, hash) => createHmac("sha256", k).update(hash).digest("hex");
  const same = (a, b) => typeof a === "string" && typeof b === "string" && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
  const body = (m) => ({ format: m.format, batchId: m.batchId, logType: m.logType, store: m.store, from: m.from, to: m.to,
    count: m.count, digest: m.digest, seq: m.seq, prevManifestHash: m.prevManifestHash, keyId: m.keyId, sealedAt: m.sealedAt });
  const manifestProblems = (k, m) => {
    const p = [];
    if (sha256(canonicalJson(body(m))) !== m.manifestHash) p.push("manifest_changed");
    if (!same(sign(k, m.manifestHash), m.signature)) p.push("bad_signature");
    return p;
  };
  const alert = async (details) => { try { await alertSink.raise("log-integrity-failed", details); } catch { /* the result still says not ok */ } };
  return {
    /** Seal a batch from buildBatch: its digest, chained to the previous manifest of the same type and store, signed. */
    async seal(batch) {
      if (batch?.format !== BATCH_FORMAT || !Array.isArray(batch.records) || batch.count !== batch.records.length)
        throw new LogRetentionError(400, "bad_batch", "seal takes a batch from buildBatch");
      const k = await key();
      const digest = digestOf(batch.records);
      const sealedAt = iso(clockSource.now());
      return adapter.transaction(async (tx) => {
        const prev = await adapter.lastManifest(tx, batch.logType, batch.store);
        const m = { format: BATCH_FORMAT, batchId: batch.batchId, logType: batch.logType, store: batch.store, from: batch.from,
          to: batch.to, count: batch.count, digest, seq: (prev?.seq ?? 0) + 1, prevManifestHash: prev?.manifestHash ?? null, keyId, sealedAt };
        m.manifestHash = sha256(canonicalJson(body(m)));
        m.signature = sign(k, m.manifestHash);
        await adapter.insertManifest(tx, m);
        return m;
      });
    },
    /** A changed, added or removed record, or a changed manifest, is a problem; each failure alerts. */
    async verifyBatch(batch, manifest) {
      const k = await key();
      const problems = manifestProblems(k, manifest);
      if (!Array.isArray(batch?.records) || batch.records.length !== manifest.count) problems.push("count_mismatch");
      if (!Array.isArray(batch?.records) || digestOf(batch.records) !== manifest.digest) problems.push("digest_mismatch");
      if (batch?.batchId !== manifest.batchId || batch?.logType !== manifest.logType || batch?.store !== manifest.store) problems.push("wrong_batch");
      if (problems.length) await alert({ batchId: manifest.batchId, store: manifest.store, problems });
      return { ok: problems.length === 0, problems };
    },
    /** Manifests are never erased (no personal data), so the chain runs unbroken from seq 1: a removed batch shows. */
    async verifyChain({ logType, store }) {
      const k = await key();
      const list = [...(await adapter.manifests(logType, store))].sort((a, b) => a.seq - b.seq);
      const problems = [];
      list.forEach((m, i) => {
        const prev = list[i - 1];
        for (const p of manifestProblems(k, m)) problems.push({ batchId: m.batchId, problem: p });
        if (m.seq !== i + 1) problems.push({ batchId: m.batchId, problem: "gap" });
        if (m.prevManifestHash !== (prev ? prev.manifestHash : null)) problems.push({ batchId: m.batchId, problem: "broken_link" });
      });
      if (problems.length) await alert({ logType, store, problems: problems.map((p) => p.problem) });
      return { ok: problems.length === 0, problems, count: list.length };
    },
    /** R09: a rotated local file may be removed only once the central store holds a sealed batch with its digest. */
    async shipped({ logType, store, digest }) {
      return (await adapter.manifests(logType, store)).some((m) => m.digest === digest);
    },
    digestOf,
  };
}

// ---- 3. logExpiryJob (R05, R17, R18) ------------------------------------------------------------------------------

/**
 * The only path that erases retained logs. Per log type and store: entries older than the ceiling, minus those under
 * an active legal hold (17's legalHoldRegister) on the subject for one of the record's `dataClasses` or the type's
 * `holdClasses`, are erased; the store is searched again; one disposal record and one data.erase record per store.
 * A TBD ceiling, a failed hold check or a store with no eraser keeps the entries and alerts: never erase on doubt.
 */
export function createLogExpiryJob({ logPlan, logStores, legalHoldRegister, adapter, auditRecorder, alertSink, clockSource, purposeId },
  { serviceId = "svc-log-expiry", idFactory = randomUUID } = {}) {
  if (!logPlan || !logStores || !legalHoldRegister || !adapter || !auditRecorder || !alertSink || !clockSource)
    throw new Error("logExpiryJob needs logPlan, logStores, legalHoldRegister, adapter, auditRecorder, alertSink and clockSource");
  if (!isId(purposeId)) throw new Error("logExpiryJob needs the purposeId of retention duties (in purposeRegister)");
  if (!isId(serviceId)) throw new Error("serviceId must be an opaque id");
  const raise = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* alerting must not stop the run */ } };

  async function heldIds(candidates, type, now) {                                                           // R17
    const cache = new Map();
    const keep = new Set();
    let doubt = false;
    for (const c of candidates) {
      if (!c.subjectId) continue;
      for (const cls of new Set([...(c.dataClasses ?? []), ...type.holdClasses])) {
        const k = `${c.subjectId}|${cls}`;
        if (!cache.has(k)) {
          try { cache.set(k, Boolean(await legalHoldRegister.activeFor(c.subjectId, cls, now))); } catch { cache.set(k, true); doubt = true; }
        }
        if (cache.get(k)) { keep.add(c.id); break; }
      }
    }
    return { keep, doubt };
  }

  return {
    async run({ dryRun = false } = {}) {
      const now = clockSource.now();
      const runId = idFactory();
      const results = [];
      for (const type of logPlan.types()) {
        const cutoff = logPlan.cutoff(type.logType, now);
        if (cutoff === null) await raise("log-retention-provisional", { logType: type.logType });           // D1 TBD: keep
        else if (cutoff.getTime() > now.getTime() - type.minimumDays * DAY_MS)
          throw new LogRetentionError(500, "inside_minimum", `${type.logType}: refusing to erase inside the r.8(3) minimum`);
        for (const name of type.stores) {
          const s = logPlan.store(name);
          const base = { runId, logType: type.logType, store: name, method: s.disposal, cutoff: cutoff ? iso(cutoff) : null,
            from: null, to: null, count: 0, held: 0, at: iso(now), date: iso(now).slice(0, 10) };
          let rec;
          const eraser = logStores[name];
          if (cutoff === null) rec = { ...base, status: "kept-provisional" };
          else if (!eraser || typeof eraser.expired !== "function" || typeof eraser.erase !== "function" || typeof eraser.countBefore !== "function") {
            rec = { ...base, status: "blocked" };
            await raise("log-expiry-blocked", { store: name, logType: type.logType });
          } else {
            const before = iso(cutoff);
            let candidates = [];
            try {
              candidates = (await eraser.expired(before)).filter((c) => isUtcMillis(c?.at) && c.at < before);   // never inside the period
              const { keep, doubt } = await heldIds(candidates, type, now);
              if (doubt) await raise("log-expiry-hold-check-failed", { store: name, logType: type.logType });
              const gone = candidates.filter((c) => !keep.has(c.id)).map((c) => c.at).sort();
              rec = { ...base, held: keep.size, count: gone.length, from: gone[0] ?? null, to: gone[gone.length - 1] ?? null, status: "erased" };
              if (!dryRun) {
                const out = await eraser.erase(before, { keep: [...keep] });
                if (Number.isInteger(out?.count)) rec.count = out.count;
                const left = await eraser.countBefore(before, { exclude: [...keep] });
                if (left > 0) { rec.status = "leftover"; await raise("log-expiry-leftover", { store: name, logType: type.logType, left }); }
              }
            } catch {
              rec = { ...base, held: rec?.held ?? 0, status: "failed", count: 0, from: null, to: null };
              await raise("log-expiry-failed", { store: name, logType: type.logType });
            }
          }
          results.push(rec);
          if (dryRun) continue;
          const event = rec.status === "erased" || rec.status === "leftover" || rec.status === "failed" || rec.status === "blocked"
            ? { eventType: "data.erase", outcome: rec.status === "erased" ? "success" : "failure", actorId: serviceId, actorType: "service",
              subjectId: null, resourceType: RESOURCES.store, resourceId: name, purposeId, requestId: runId, sourceAddress: null,
              ...(rec.status === "erased" ? {} : { failureCategory: "write_failed" }) }
            : null;
          await adapter.transaction(async (tx) => {                                                         // R18; Rule 9
            await adapter.insertDisposal(tx, Object.freeze({ ...rec }));
            if (event) await auditRecorder.write(tx, event);
          });
        }
      }
      return { runId, dryRun, results };
    },
  };
}

// ---- 4. logReader: named roles, permitted purposes, every read recorded (R06, R13) ---------------------------------

const QUERY_FIELDS = ["from", "to", "subjectId", "actorId", "eventType", "limit"];

export function createLogReader({ logPlan, logStores, authorizationGuard, purposeRegister, auditRecorder, redactionFilter }, { allowedPurposeIds } = {}) {
  if (!logPlan || !logStores || !authorizationGuard || !purposeRegister || !auditRecorder || !redactionFilter)
    throw new Error("logReader needs logPlan, logStores, authorizationGuard, purposeRegister, auditRecorder and redactionFilter");
  if (!Array.isArray(allowedPurposeIds) || allowedPurposeIds.length === 0) throw new Error("allowedPurposeIds lists the security and Seventh Schedule purposes (R06)");
  for (const p of allowedPurposeIds) {
    const kind = purposeRegister.get(p)?.kind;
    if (!kind) throw new Error(`allowed purpose ${p} is not in purposeRegister`);
    if (REFUSED_PURPOSE_KINDS.includes(kind)) throw new Error(`purpose ${p} is ${kind}: retained logs are not read for it (R06)`);
  }
  return {
    /** `ctx`: auditContext output (actor from the session) plus the `purposeId` of the investigation. */
    async read(ctx, query = {}) {
      const actor = { id: ctx?.actorId, type: ctx?.actorType };
      const gctx = { requestId: ctx?.requestId, sourceAddress: ctx?.sourceAddress ?? null, purposeId: ctx?.purposeId };
      const type = logPlan.type(query.logType);
      if (!type) throw new LogRetentionError(404, "unknown_log_type", "no such log type");
      if (!isId(ctx?.purposeId)) throw new LogRetentionError(400, "purpose_required", "a log read names the purpose it serves");
      const kind = purposeRegister.get(ctx.purposeId)?.kind;
      if (!allowedPurposeIds.includes(ctx.purposeId) || !kind || REFUSED_PURPOSE_KINDS.includes(kind)) {          // R06
        await auditRecorder.write({ actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId ?? null,
          sourceAddress: ctx.sourceAddress ?? null, eventType: "purpose.denied", outcome: "denied", failureCategory: "reason_not_permitted",
          subjectId: null, resourceType: RESOURCES.record, resourceId: type.logType, purposeId: ctx.purposeId }).catch(() => {});
        throw new LogRetentionError(403, "log_purpose_refused", "retained logs are read only for security and the Seventh Schedule purposes");
      }
      const decision = await authorizationGuard.require(actor, READ_PERMISSION, null, gctx);                     // R13
      if (!decision.roles.some((r) => type.readers.includes(r))) {
        await authorizationGuard.recordDenial(actor, READ_PERMISSION, "no_permission", gctx);
        throw new LogRetentionError(403, "not_a_log_reader", "this role may not read these logs");
      }
      const filter = {};
      for (const f of QUERY_FIELDS) if (query[f] !== undefined) filter[f] = query[f];                         // allow-list
      for (const f of ["subjectId", "actorId", "eventType"]) if (filter[f] !== undefined && !isId(filter[f])) throw new LogRetentionError(400, "bad_query", `${f} must be an opaque id`);
      for (const f of ["from", "to"]) if (filter[f] !== undefined && !isUtcMillis(filter[f])) throw new LogRetentionError(400, "bad_query", `${f} must be UTC with milliseconds`);
      if (filter.limit !== undefined && !(Number.isInteger(filter.limit) && filter.limit > 0 && filter.limit <= 10_000)) throw new LogRetentionError(400, "bad_query", "limit is 1 to 10000");
      const store = logStores[type.readStore];
      if (!store?.search) throw new LogRetentionError(500, "no_reader", `${type.readStore} has no search`);
      const rows = await store.search(filter);
      await auditRecorder.write({ actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId ?? null,
        sourceAddress: ctx.sourceAddress ?? null, eventType: "data.list", outcome: "success", subjectId: null,
        resourceType: RESOURCES.record, resourceId: type.logType, purposeId: ctx.purposeId, filter: { logType: type.logType, ...filter },
        rowCount: rows.length, subjectIds: [...new Set(rows.map((r) => r.subjectId).filter(isId))] }, { onFailure: "closed" });
      const records = type.kind === "audit" ? rows.map((r) => structuredClone(r)) : rows.map((r) => redactionFilter.clean(structuredClone(r)));
      return { records, rowCount: rows.length, ownActions: rows.filter((r) => r.actorId === ctx.actorId).length };
    },
  };
}

/** R13: every log reader has a second reviewer for their own actions, who is not themselves. */
export function checkReviewRoster(roster, readerIds) {
  const by = new Map((Array.isArray(roster) ? roster : []).map((r) => [r.readerId, r.reviewerId]));
  const missing = [], selfReviewed = [];
  for (const id of readerIds ?? []) {
    const rev = by.get(id);
    if (!isId(rev)) missing.push(id);
    else if (rev === id) selfReviewed.push(id);
  }
  return { ok: missing.length === 0 && selfReviewed.length === 0, missing, selfReviewed };
}

// ---- 5. logAdmin: retention settings and holds by a named administrator, recorded (R08, R14) ----------------------

export function createLogAdmin({ logPlan, logStores, authorizationGuard, legalHoldRegister, auditRecorder, alertSink }, { purposeId } = {}) {
  if (!logPlan || !logStores || !authorizationGuard || !legalHoldRegister || !auditRecorder || !alertSink)
    throw new Error("logAdmin needs logPlan, logStores, authorizationGuard, legalHoldRegister, auditRecorder and alertSink");
  if (!isId(purposeId)) throw new Error("logAdmin needs the purposeId of retention duties");
  const actorOf = (ctx) => ({ id: ctx?.actorId, type: ctx?.actorType });
  const gctx = (ctx) => ({ requestId: ctx?.requestId, sourceAddress: ctx?.sourceAddress ?? null, purposeId });
  const record = (ctx, fields) => auditRecorder.write({ actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId ?? null,
    sourceAddress: ctx.sourceAddress ?? null, eventType: "config.change", outcome: "success", purposeId, subjectId: null, ...fields }, { onFailure: "closed" });
  return {
    /** Apply the inventory period to the store. The value comes from the register, never from the caller (R08). */
    async applySetting(ctx, storeName) {
      await authorizationGuard.require(actorOf(ctx), CONFIGURE_PERMISSION, null, gctx(ctx));
      const s = logPlan.store(storeName);
      if (!s) throw new LogRetentionError(404, "unknown_store", "no such log store");
      const target = logStores[storeName];
      if (typeof target?.applyRetention !== "function") throw new LogRetentionError(500, "no_setter", `${storeName} has no applyRetention`);
      await target.applyRetention(s.periodDays);
      await record(ctx, { resourceType: RESOURCES.retention, resourceId: storeName, changedFields: ["periodDays"] });
      try { await alertSink.raise("log-config-changed", { store: storeName }); } catch { /* recorded above */ }
      return { store: storeName, periodDays: s.periodDays };
    },
    async placeHold(ctx, input) {
      await authorizationGuard.require(actorOf(ctx), HOLD_PERMISSION, null, gctx(ctx));
      const { subjectId, classId, reason, endsAt } = input ?? {};                                          // copy allow-listed fields
      const hold = await legalHoldRegister.place({ subjectId, classId, reason, endsAt, placedBy: ctx.actorId });
      await record(ctx, { resourceType: RESOURCES.hold, resourceId: hold.id, subjectId, changedFields: ["placed"] });
      return hold;
    },
    async releaseHold(ctx, holdId) {
      await authorizationGuard.require(actorOf(ctx), HOLD_PERMISSION, null, gctx(ctx));
      const hold = await legalHoldRegister.release(holdId, { by: ctx.actorId });
      if (!hold) throw new LogRetentionError(404, "unknown_hold", "no such hold");
      await record(ctx, { resourceType: RESOURCES.hold, resourceId: hold.id, subjectId: hold.subjectId, changedFields: ["releasedAt"] });
      return hold;
    },
  };
}

// ---- 6. logMonitor: clock drift, capacity, yearly review (R10, R15, R16) -------------------------------------------

export function createLogMonitor({ alertSink, clockSource }, { maxDriftMs = "TBD — owner", capacityThreshold = CAPACITY_THRESHOLD } = {}) {
  if (!alertSink || !clockSource) throw new Error("logMonitor needs alertSink and clockSource");
  const tbd = typeof maxDriftMs === "string" && TBD_PATTERN.test(maxDriftMs);
  if (!tbd && !(Number.isInteger(maxDriftMs) && maxDriftMs > 0)) throw new Error('maxDriftMs is a number of milliseconds or "TBD — owner"');
  const drift = tbd ? PROVISIONAL_DRIFT_MS : maxDriftMs;
  const provisional = tbd ? [{ field: "maxDriftMs", value: PROVISIONAL_DRIFT_MS }] : [];
  const raise = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* best effort */ } };
  if (tbd) void raise("log-clock-drift-provisional", { value: PROVISIONAL_DRIFT_MS });
  return {
    provisional,
    /** `samples`: [{ host, now }] read from each host; compared with clockSource (NIC or NPL NTP where CERT-In applies). */
    async checkClocks(samples) {
      const ref = clockSource.now().getTime();
      const drifted = [];
      for (const { host, now } of samples ?? []) {
        const t = new Date(now).getTime();
        const d = Number.isNaN(t) ? Infinity : Math.abs(t - ref);
        if (d > drift) { drifted.push({ host, driftMs: d }); await raise("log-clock-drift", { host, driftMs: Number.isFinite(d) ? d : null }); }
      }
      return { ok: drifted.length === 0, drifted, maxDriftMs: drift };
    },
    /** `usage`: [{ store, usedBytes, capacityBytes }]. At or over the threshold, or unknown, raises an alert. */
    async checkCapacity(usage) {
      const high = [];
      for (const { store, usedBytes, capacityBytes } of usage ?? []) {
        const ratio = capacityBytes > 0 && usedBytes >= 0 ? usedBytes / capacityBytes : NaN;
        if (!(ratio < capacityThreshold)) {
          high.push({ store, ratio: Number.isNaN(ratio) ? null : ratio });
          await raise("log-storage-high", { store, percent: Number.isNaN(ratio) ? null : Math.round(ratio * 100) });
        }
      }
      return { ok: high.length === 0, high };
    },
    async checkReview(logPlan) {
      const r = logPlan.reviewDue(clockSource.now());
      if (r.due) await raise("log-review-due", { reasons: r.reasons });
      return r;
    },
  };
}

// ---- 7. In-memory references -----------------------------------------------------------------------------------------

/**
 * Disposal records and integrity manifests. Serialises transactions like one shared connection; every method that
 * takes `tx` refuses to run outside the open one. No update or delete: both are append-only.
 */
export function createMemoryLogAdapter() {
  let disposals = [], manifests = [];
  let open = null;
  let down = false;
  let queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated log adapter outage");
    if (!open || tx !== open) throw new Error("log adapter called outside the open transaction: pass tx");
  };
  const read = () => { if (down) throw new Error("simulated log adapter outage"); };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        read();
        const snap = [structuredClone(disposals), structuredClone(manifests)];
        open = {};
        try { return await work(open); } catch (e) { [disposals, manifests] = snap; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insertDisposal(tx, rec) { use(tx); disposals.push(structuredClone(rec)); },
    async disposals() { read(); return structuredClone(disposals); },
    async insertManifest(tx, m) { use(tx); manifests.push(structuredClone(m)); },
    async lastManifest(tx, logType, store) {
      use(tx);
      const list = manifests.filter((m) => m.logType === logType && m.store === store);
      return list.length ? structuredClone(list.reduce((a, m) => (m.seq > a.seq ? m : a))) : null;
    },
    async manifests(logType, store) { read(); return structuredClone(manifests.filter((m) => m.logType === logType && m.store === store)); },
    /** Test-only: change stored manifests to prove tampering is caught. */
    _editManifests(fn) { manifests = fn(manifests); },
    _setDown(value) { down = value; },
  };
}

/**
 * A log store: entries appended by the logger, searched by logReader, erased only by logExpiryJob. There is no
 * update or delete for the application (R11); `erase` is the expiry job's, run under the store's owner role.
 */
export function createMemoryLogStore() {
  let rows = [];
  let retentionDays = null;
  const match = (r, f) => (!f.from || r.at >= f.from) && (!f.to || r.at <= f.to) && (!f.subjectId || r.subjectId === f.subjectId)
    && (!f.actorId || r.actorId === f.actorId) && (!f.eventType || r.eventType === f.eventType);
  return {
    async append(record) {
      if (!isId(record?.eventId ?? record?.id) || !isUtcMillis(record?.at)) throw new Error("a log entry has an id and a UTC millisecond time");
      rows.push(Object.freeze(structuredClone(record)));
    },
    async search(f = {}) { return rows.filter((r) => match(r, f)).slice(0, f.limit ?? Infinity).map((r) => structuredClone(r)); },
    async expired(before) {
      return rows.filter((r) => r.at < before).map((r) => ({ id: r.eventId ?? r.id, at: r.at, subjectId: r.subjectId ?? null, dataClasses: r.dataClasses ?? [] }));
    },
    async erase(before, { keep = [] } = {}) {
      const k = new Set(keep);
      const n = rows.length;
      rows = rows.filter((r) => r.at >= before || k.has(r.eventId ?? r.id));
      return { count: n - rows.length };
    },
    async countBefore(before, { exclude = [] } = {}) {
      const x = new Set(exclude);
      return rows.filter((r) => r.at < before && !x.has(r.eventId ?? r.id)).length;
    },
    async applyRetention(days) { retentionDays = days; },
    appliedRetention: () => retentionDays,
    all: () => rows.map((r) => structuredClone(r)),
  };
}
