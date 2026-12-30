// Reference utility for DPDP control 17 Enable Delete Pipeline (../../controls/17-enable-delete-pipeline.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (dataInventory, recipientRegister, legalHoldRegister, retentionSchedule, processorNotifier, requestRegister,
// notifier, auditRecorder, alertSink, clockSource, erasureLedger). Comments cite the control's R-IDs.

// ---- 1. Values (control 17, section 6) ------------------------------------------------------------------------

/** What started the job: 03 withdrawal, 04 purpose end and objection, 05 field removed, 31 request, D7 inactivity. */
export const TRIGGERS = Object.freeze(["withdrawal", "purpose_end", "objection", "field_removed", "request", "inactivity"]);
/**
 * One job row per subject, data class and trigger. `restricted`: use stopped, erasure due at `notBefore` (R06).
 * `blocked`: kept because a fact is missing; a person decides (R07). `erased` and `cancelled` are final.
 */
export const STATUSES = Object.freeze(["pending", "restricted", "blocked", "erased", "cancelled"]);
export const OPEN_STATUSES = Object.freeze(["pending", "restricted", "blocked"]);
/** Why a class is still held: the r.8(3) minimum, a legal hold, a retentionSchedule entry, or the purpose itself. */
export const KEPT_REASONS = Object.freeze(["minimum", "hold", "retention", "purpose"]);
/** Kept for one of these makes a request `partly_fulfilled` (the r.8(3) minimum alone does not). */
export const PARTIAL_REASONS = Object.freeze(["hold", "retention", "purpose"]);
/** `reasonCode` of a `partly_fulfilled` close, per kept reason (31 needs a reason and basis). */
export const REQUEST_REASON_CODES = Object.freeze({ hold: "kept_under_hold", retention: "kept_for_law", purpose: "kept_for_purpose" });
/**
 * Never erase on doubt: each of these keeps the class and alerts (R07). The last two are doubts about *when* to erase:
 * the class is restricted at once all the same (R06). The first two mean the pipeline cannot act on a store at all.
 */
export const BLOCK_REASONS = Object.freeze(["unknown_class", "no_eraser", "processing_unknown", "retention_tbd"]);
/** Store order: database stores first; files, caches and indexes only after every database step succeeded (R15). */
export const STAGES = Object.freeze(["database", "after-database"]);
export const INACTIVITY_WARNING_HOURS = 48;                                                         // r.8(2)
export const DEFAULT_SAFETY_LIMIT = 1000;                                                           // D6 floor
/** resourceType of every data.restrict / data.erase record; resourceId is the data class. */
export const ERASURE_RESOURCE = "data-class";
export const TBD_PATTERN = /^TBD — \S/;
/**
 * Audit events that are not processing of a data class for the r.8(3) year (D8): this pipeline's own restrict and
 * erase (the retention itself), and the register's request events (recording a request is not using the data).
 * Every other successful event that names the class in `dataClasses` counts (conventions.md, "Processing events").
 */
export const NOT_PROCESSING_EVENTS = Object.freeze(["data.restrict", "data.erase", "request.open", "request.update", "request.close"]);

const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);
const iso = (d) => d.toISOString();
const later = (a, b) => (a.getTime() >= b.getTime() ? a : b);

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class ErasureError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "ErasureError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof ErasureError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The erasure step did not complete. It will be retried." } };
}

/** r.8(3): one calendar year from the date of processing, in UTC. 29 February moves to 1 March. */
export function addOneYear(date) {
  const d = new Date(date.getTime());
  d.setUTCFullYear(d.getUTCFullYear() + 1);
  return d;
}

function toDate(value) {
  if (value === null || value === undefined) return null;
  const d = value instanceof Date ? new Date(value.getTime()) : new Date(String(value));
  return Number.isNaN(d.getTime()) ? null : d;
}

/** Copy only the four job fields, checked (conventions: `erasureQueue.request`). Anything else is ignored. */
export function validateJob(job) {
  if (!job || typeof job !== "object") throw new ErasureError(400, "bad_job", "an erasure job is an object");
  const { subjectId, classIds, trigger, requestId } = job;
  if (!isId(subjectId)) throw new ErasureError(400, "bad_subject", "subjectId must be an opaque ID");
  if (!Array.isArray(classIds) || classIds.length === 0 || !classIds.every(isId))
    throw new ErasureError(400, "bad_classes", "classIds must be a non-empty list of data class ids");
  if (!TRIGGERS.includes(trigger)) throw new ErasureError(400, "bad_trigger", `trigger must be one of ${TRIGGERS.join(", ")}`);
  if (requestId !== undefined && requestId !== null && !isId(requestId)) throw new ErasureError(400, "bad_request_id", "requestId must be an opaque ID");
  return { subjectId, classIds: [...new Set(classIds)], trigger, requestId: requestId ?? null };
}

// ---- 3. retentionSchedule: data classes (owner 17; log types: 15) ----------------------------------------------

/**
 * Load the data-class rows of the retentionSchedule register (D3). Each row:
 * `{ classId, retainDays, basis, owner }`. `retainDays`: days after the last processing that another law or a
 * control's own period (for consent records, 02 D3) needs the class kept; `null` when none; `TBD — owner` when
 * unknown. A class with no row, or with TBD, is kept and reported, never erased (R07).
 * @param {Array<object>} entries
 * @param {{ purposeNeed?: (subjectId: string, classId: string, ctx: { trigger: string }) => Date|string|null|undefined|Promise<Date|string|null|undefined> }} [options]
 *        the host's answer to "is this class still needed for the specified purpose" (s.12(3)), e.g. an open order
 */
export function createRetentionSchedule(entries, { purposeNeed } = {}) {
  if (!Array.isArray(entries)) throw new ErasureError(500, "bad_schedule", "retentionSchedule entries must be a list");
  const rows = new Map();
  for (const [i, e] of entries.entries()) {
    const at = `retentionSchedule[${i}]`;
    if (!e || !isId(e.classId)) throw new ErasureError(500, "bad_schedule", `${at}: classId must be a data class id`);
    if (rows.has(e.classId)) throw new ErasureError(500, "bad_schedule", `${at}: duplicate classId ${e.classId}`);
    const tbd = typeof e.retainDays === "string" && TBD_PATTERN.test(e.retainDays);
    if (!(e.retainDays === null || tbd || (Number.isInteger(e.retainDays) && e.retainDays >= 0)))
      throw new ErasureError(500, "bad_schedule", `${at}: retainDays must be a whole number of days, null or "TBD — owner"`);
    if (Number.isInteger(e.retainDays) && (typeof e.basis !== "string" || !e.basis.trim()))
      throw new ErasureError(500, "bad_schedule", `${at}: a retention period needs its legal basis`);
    if (typeof e.owner !== "string" || !e.owner.trim()) throw new ErasureError(500, "bad_schedule", `${at}: owner is required`);
    rows.set(e.classId, Object.freeze({ classId: e.classId, retainDays: e.retainDays, basis: e.basis ?? null, owner: e.owner }));
  }
  return Object.freeze({
    get: (classId) => rows.get(classId),
    list: () => [...rows.values()],
    /**
     * `null`: nothing needs the class past the minimum. `{ until: null }`: unknown (no row, TBD, a bad purposeNeed
     * answer): keep. Otherwise the latest date a purpose or a law needs it, with the reason and basis.
     */
    async needFor(subjectId, classId, { trigger, lastProcessedAt }) {
      const e = rows.get(classId);
      if (!e) return { until: null, reason: "retention", basis: "no retentionSchedule row" };
      if (typeof e.retainDays === "string") return { until: null, reason: "retention", basis: e.retainDays };
      const needs = [];
      if (Number.isInteger(e.retainDays)) {
        const until = new Date(lastProcessedAt.getTime() + e.retainDays * 86_400_000);
        needs.push({ until, reason: "retention", basis: e.basis });
      }
      if (purposeNeed) {
        const raw = await purposeNeed(subjectId, classId, { trigger });
        if (raw !== null && raw !== undefined) {
          const until = toDate(raw);
          needs.push(until ? { until, reason: "purpose", basis: "specified purpose still served" } : { until: null, reason: "purpose", basis: "purposeNeed gave no date" });
        }
      }
      if (needs.some((n) => n.until === null)) return needs.find((n) => n.until === null);
      return needs.reduce((a, b) => (a && a.until >= b.until ? a : b), null);
    },
  });
}

/**
 * A reference `processingLog` read from 13's audit records: the latest `at` of a successful event whose
 * `dataClasses` names the class, other than NOT_PROCESSING_EVENTS. `recordsFor(subjectId)` returns the person's
 * records (in SQL: `SELECT event_type, outcome, at, data_classes FROM audit_records WHERE subject_id = $1`, or push
 * the whole rule into one `max(at)` query, see README.md). `fallback(subjectId, classId)` answers for a class no record
 * names (for example the account's creation date); without it the answer is null, and 17 restricts but does not erase.
 * @param {{ recordsFor: (subjectId: string) => any, fallback?: (subjectId: string, classId: string) => any }} deps
 */
export function processingLogFromAudit({ recordsFor, fallback } = {}) {
  if (typeof recordsFor !== "function") throw new Error("processingLogFromAudit needs recordsFor(subjectId): the person's audit records");
  return Object.freeze({
    async lastProcessedAt(subjectId, classId) {
      let latest = null;
      for (const r of (await recordsFor(subjectId)) ?? []) {
        if (r?.subjectId !== undefined && r.subjectId !== subjectId) continue;
        if (r?.outcome !== "success" || NOT_PROCESSING_EVENTS.includes(r.eventType)) continue;
        if (!Array.isArray(r.dataClasses) || !r.dataClasses.includes(classId)) continue;
        const at = toDate(r.at);
        if (at && (!latest || at > latest)) latest = at;
      }
      if (latest) return latest;
      return fallback ? toDate(await fallback(subjectId, classId)) : null;
    },
  });
}

// ---- 4. legalHoldRegister (R09) --------------------------------------------------------------------------------

/**
 * Holds per subject and ONE data class, with a reason and an end date. A hold never covers "all classes".
 * @param {{ adapter: object, dataInventory: { byClass(classId: string): readonly object[] }, clockSource: { now(): Date } }} deps
 */
export function createLegalHoldRegister({ adapter, dataInventory, clockSource }) {
  if (!adapter || !dataInventory || !clockSource) throw new Error("legalHoldRegister needs adapter, dataInventory and clockSource");
  return {
    /** `reason`: a short reference (case or notice number), no personal data. Returns the stored hold. */
    async place(input) {
      const { subjectId, classId, reason, endsAt, placedBy } = input ?? {};
      if (!isId(subjectId) || !isId(placedBy)) throw new ErasureError(400, "bad_hold", "subjectId and placedBy must be opaque IDs");
      if (!isId(classId) || dataInventory.byClass(classId).length === 0)
        throw new ErasureError(400, "bad_hold", "a hold names one data class listed in dataInventory");
      if (typeof reason !== "string" || !reason.trim() || Buffer.byteLength(reason, "utf8") > 200)
        throw new ErasureError(400, "bad_hold", "a hold needs a reason of at most 200 bytes");
      const end = toDate(endsAt);
      const now = clockSource.now();
      if (!end || end <= now) throw new ErasureError(400, "bad_hold", "a hold needs an end date in the future");
      return adapter.insert({ subjectId, classId, reason: reason.trim(), endsAt: iso(end), placedBy, placedAt: iso(now), releasedAt: null });
    },
    /** The active hold on this subject and class that ends last, or null. Other classes are never consulted. */
    async activeFor(subjectId, classId, at = clockSource.now()) {
      const live = (await adapter.list(subjectId, classId)).filter((h) => !h.releasedAt && new Date(h.endsAt) > at);
      return live.reduce((a, h) => (a && a.endsAt >= h.endsAt ? a : h), null);
    },
    async release(holdId, { by } = {}) {
      if (!isId(by)) throw new ErasureError(400, "bad_hold", "release needs the opaque ID of who released it");
      return adapter.update(holdId, { releasedAt: iso(clockSource.now()), releasedBy: by });
    },
  };
}

/** In-memory hold adapter: the readable reference for a real one (SQL in README.md). */
export function createMemoryHoldAdapter() {
  const rows = [];
  let next = 1;
  return {
    async insert(hold) { const h = { id: `hold-${next++}`, ...hold }; rows.push(h); return { ...h }; },
    async list(subjectId, classId) { return rows.filter((h) => h.subjectId === subjectId && h.classId === classId).map((h) => ({ ...h })); },
    async update(id, patch) { const h = rows.find((r) => r.id === id); if (!h) return null; Object.assign(h, patch); return { ...h }; },
  };
}

// ---- 5. erasureQueue and the job runner (R01–R18) --------------------------------------------------------------

/**
 * @param {Object} deps  bindings from .dpdp-kit/project-bindings.md
 * @param {object} deps.adapter  queue storage, see createMemoryQueueAdapter and README.md
 * @param {{ byClass(classId: string): readonly { store: { name: string } }[] }} deps.dataInventory  `loadRegisters(...)` (27)
 * @param {{ list(filter: { role: "processor", dataClasses: string }): readonly { id: string }[] }} deps.recipientRegister  (27)
 * @param {{ activeFor(subjectId: string, classId: string, at: Date): Promise<{ id: string, endsAt: string }|null> }} deps.legalHoldRegister
 * @param {{ needFor(subjectId: string, classId: string, ctx: object): Promise<{ until: Date|null, reason: string, basis: string|null }|null> }} deps.retentionSchedule
 * @param {{ lastProcessedAt(subjectId: string, classId: string): any }} deps.processingLog  last processing other than
 *        the r.8(3) retention itself (D8); null when unknown
 * @param {Record<string, { stage?: "database"|"after-database", restrict: Function, erase: Function, holds: Function }>} deps.storeErasers
 *        one per store name in dataInventory
 * @param {{ restrict: Function, erase: Function }} deps.processorNotifier  `restrict(recipientId, { subjectId, classId,
 *        eraseAfter, noticeId })` (eraseAfter null while the date is unknown), `erase(recipientId, { subjectId, classId,
 *        noticeId })`; each returns `{ confirmed, ref? }`
 * @param {{ update: Function, close: Function }} deps.requestRegister  31: `update(requestId, { status }, ctx)`,
 *        `close(requestId, outcome, { reasonCode?, basis? }, ctx)`
 * @param {{ send(subjectId: string, templateId: string, data: object, options?: object): any }} deps.notifier
 * @param {{ write(event: object, options?: object): any }} deps.auditRecorder  the 13 recorder, defaults
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ append(entry: object): any, since(sinceIso: string): any }} deps.erasureLedger  append-only record of
 *        completed erasures (ids only) kept OUTSIDE the backed-up database: the list `replay` reads after a restore (R12)
 * @param {string} deps.erasurePurposeId  purposeRegister id for retention and erasure duties: purposeId of every record
 * @param {{ get(purposeId: string): unknown }} [deps.purposeRegister]  start-up check that erasurePurposeId exists
 * @param {{ serviceId?: string, safetyLimit?: number|((ctx: { erasedLast30Days: number }) => number|Promise<number>) }} [options]
 */
export function createErasureQueue(deps, options = {}) {
  const { adapter, dataInventory, recipientRegister, legalHoldRegister, retentionSchedule, processingLog, storeErasers,
    processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource, erasurePurposeId, purposeRegister,
    erasureLedger } = deps;
  for (const [name, v] of Object.entries({ adapter, dataInventory, recipientRegister, legalHoldRegister, retentionSchedule,
    processingLog, storeErasers, processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource }))
    if (!v) throw new Error(`erasureQueue needs ${name}`);
  // R12: the replay list must survive a restore, so it never comes from the queue's own (backed-up) tables.
  if (typeof erasureLedger?.append !== "function" || typeof erasureLedger?.since !== "function")
    throw new Error("erasureQueue needs erasureLedger { append, since }: the record of completed erasures kept outside the backed-up database (README, \"Replay after a restore\")");
  if (!isId(erasurePurposeId)) throw new Error("erasureQueue needs erasurePurposeId: the purposeRegister id for retention and erasure");
  if (purposeRegister && !purposeRegister.get(erasurePurposeId)) throw new Error(`erasureQueue: purpose ${erasurePurposeId} is not in purposeRegister`);
  const { serviceId = "svc-erasure", safetyLimit } = options;
  if (!isId(serviceId)) throw new Error("serviceId must be an opaque ID (see 08)");

  const actor = Object.freeze({ actorId: serviceId, actorType: "service" });                       // 31's ctx
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* keep the original outcome */ } };
  const stepError = (category, store) => Object.assign(new Error(category), { category, store });

  async function audit(row, eventType, outcome, failureCategory) {                                   // R13
    await auditRecorder.write({
      eventType, outcome, actorId: serviceId, actorType: "service", subjectId: row.subjectId, purposeId: erasurePurposeId,
      resourceType: ERASURE_RESOURCE, resourceId: row.classId,
      ...(row.requestIds[0] ? { rightsRequestId: row.requestIds[0] } : {}),   // the 31 row; requestId is a trace ID, a job has none
      ...(failureCategory ? { failureCategory } : {}),
    });
  }

  /** Inventory rows of the class, database stores first (R15). */
  function storesFor(classId) {
    const rank = (r) => (storeErasers[r.store.name]?.stage === "after-database" ? 1 : 0);
    return [...dataInventory.byClass(classId)].sort((a, b) => rank(a) - rank(b));
  }

  async function block(row, reason) {                                                                // R07
    const changed = row.status !== "blocked" || row.blockedReason !== reason;
    const saved = await adapter.update(row.id, { status: "blocked", blockedReason: reason, updatedAt: iso(clockSource.now()) });
    if (changed) await alert("erasure-needs-decision", { jobId: row.id, classId: row.classId, reason });
    return saved;
  }

  async function tellProcessors(row, step, eraseAfter) {                                              // R10
    const confirmations = [];
    for (const p of recipientRegister.list({ role: "processor", dataClasses: row.classId })) {
      const notice = { subjectId: row.subjectId, classId: row.classId, noticeId: `${row.id}:${step}` };
      const receipt = step === "restrict"
        ? await processorNotifier.restrict(p.id, { ...notice, eraseAfter })
        : await processorNotifier.erase(p.id, notice);
      if (receipt?.confirmed !== true) throw stepError("processor_unconfirmed");
      confirmations.push({ recipientId: p.id, step, ref: receipt.ref ?? null, at: iso(clockSource.now()) });
    }
    return confirmations;
  }

  /** Decide and act for one open row. Never throws for a store or processor failure: the row stays open (R15). */
  async function runRow(row, warned) {
    const now = clockSource.now();
    const stores = storesFor(row.classId);
    if (stores.length === 0) return block(row, "unknown_class");
    if (stores.some((r) => !storeErasers[r.store.name])) return block(row, "no_eraser");

    if (row.trigger === "inactivity") {                                                              // R18
      if (!row.warnedAt) {
        if (!warned.has(row.subjectId)) {
          const eraseAfter = iso(new Date(now.getTime() + INACTIVITY_WARNING_HOURS * 3_600_000));
          await notifier.send(row.subjectId, "inactivity-erasure-warning", { eraseAfter });
          warned.set(row.subjectId, now);
        }
        const at = warned.get(row.subjectId);
        return adapter.update(row.id, { status: "pending", warnedAt: iso(at),
          notBefore: iso(new Date(at.getTime() + INACTIVITY_WARNING_HOURS * 3_600_000)), updatedAt: iso(now) });
      }
      if (now.getTime() < new Date(row.warnedAt).getTime() + INACTIVITY_WARNING_HOURS * 3_600_000) return row;
    }

    const last = toDate(await processingLog.lastProcessedAt(row.subjectId, row.classId));         // D8
    const hold = await legalHoldRegister.activeFor(row.subjectId, row.classId, now);                 // R09: this class only
    const need = last ? await retentionSchedule.needFor(row.subjectId, row.classId, { trigger: row.trigger, lastProcessedAt: last, now }) : null;
    // R07: a doubt (when was it last processed? how long must it be kept?) blocks the erase step only. R06: use
    // stops at once all the same, so a doubt never leaves the class in ordinary use.
    const doubt = !last ? "processing_unknown" : need && !toDate(need.until) ? "retention_tbd" : null;

    let keep = null;
    if (!doubt) {
      keep = { until: addOneYear(last), reason: "minimum", basis: "r.8(3)" };                        // R05
      const holdEnd = toDate(hold?.endsAt);
      if (holdEnd && later(holdEnd, keep.until) === holdEnd) keep = { until: holdEnd, reason: "hold", basis: hold.id };
      const needEnd = toDate(need?.until);
      if (needEnd && later(needEnd, keep.until) === needEnd) keep = { until: needEnd, reason: need.reason, basis: need.basis ?? null };
    }

    const restricting = doubt !== null || keep.until > now;
    try {
      if (restricting) {                                                                             // R06: restrict now
        let restricted = {};
        if (!row.restrictedAt) {
          for (const r of stores) await storeErasers[r.store.name].restrict(row.subjectId, row.classId, r);
          const confirmations = await tellProcessors(row, "restrict", doubt ? null : iso(keep.until));
          await audit(row, "data.restrict", "success");
          restricted = { restrictedAt: iso(now), confirmations: [...(row.confirmations ?? []), ...confirmations], lastError: null };
        }
        if (doubt) return block(await adapter.update(row.id, { ...restricted, keptReason: null, keptBasis: null, updatedAt: iso(now) }), doubt);
        return adapter.update(row.id, { ...restricted, keptReason: keep.reason, keptBasis: keep.basis, blockedReason: null,
          status: "restricted", notBefore: iso(keep.until), updatedAt: iso(now) });
      }
      const base = { blockedReason: null, updatedAt: iso(now) };
      for (const r of stores) {                                                                      // R11, R15
        try { await storeErasers[r.store.name].erase(row.subjectId, row.classId, r); } catch { throw stepError("store_failed", r.store.name); }
      }
      for (const r of stores)                                                                        // R15: search again
        if (await storeErasers[r.store.name].holds(row.subjectId, row.classId, r)) throw stepError("leftover", r.store.name);
      const confirmations = await tellProcessors(row, "erase");                                     // R10: only now
      try {                                                    // R12: the replay list, outside the backup; idempotent
        for (const r of stores)
          await erasureLedger.append({ jobId: row.id, subjectId: row.subjectId, classId: row.classId, store: r.store.name, erasedAt: iso(now) });
      } catch { throw stepError("ledger_failed"); }                                                  // not erased until recorded
      await audit(row, "data.erase", "success");
      return adapter.update(row.id, { ...base, status: "erased", notBefore: null, erasedAt: iso(now), keptReason: null, keptBasis: null,
        confirmations: [...(row.confirmations ?? []), ...confirmations], lastError: null });
    } catch (error) {
      const category = error.category ?? "step_failed";
      const attempts = (row.attempts ?? 0) + 1;
      await alert(category === "ledger_failed" ? "erasure-ledger-failed" : "erasure-step-failed",
        { jobId: row.id, classId: row.classId, category, store: error.store ?? null, attempts });
      try { await audit(row, restricting ? "data.restrict" : "data.erase", "failure", category); } catch { /* recorder alerts itself */ }
      return adapter.update(row.id, { attempts, lastError: category, updatedAt: iso(now) });           // stays open, retried
    }
  }

  /** A 31 call that fails (for example a refused transition) alerts; the row stays unclosed and is tried again later (R04). */
  async function toRegister(rid, call) {
    try { await call(); return true; } catch (error) {
      await alert("erasure-request-update-failed", { requestId: rid, code: typeof error?.code === "string" ? error.code : null });
      return false;
    }
  }

  /**
   * Close the 31 row once every class of the request is erased or restricted with a date (R04). A partial answer
   * states its reason and basis, as 31 requires (s.12(3)).
   */
  async function settle(requestIds) {
    for (const rid of new Set(requestIds)) {
      if (await adapter.isRequestClosed(rid)) continue;
      const rows = await adapter.forRequest(rid);
      if (rows.some((r) => r.status === "blocked")) { await toRegister(rid, () => requestRegister.update(rid, { status: "on_hold" }, actor)); continue; }
      if (!rows.every((r) => (r.status === "erased" || r.status === "restricted") && !r.lastError)) continue;
      const kept = PARTIAL_REASONS.find((reason) => rows.some((r) => r.keptReason === reason));
      const outcome = kept ? "partly_fulfilled" : "fulfilled";
      const details = kept ? { reasonCode: REQUEST_REASON_CODES[kept], basis: "s.12(3)" } : {};
      if (await toRegister(rid, () => requestRegister.close(rid, outcome, details, actor))) await adapter.markRequestClosed(rid, outcome);
    }
  }

  const summary = (r) => ({ jobId: r.id, classId: r.classId, trigger: r.trigger, status: r.status, notBefore: r.notBefore ?? null,
    restrictedAt: r.restrictedAt ?? null, keptReason: r.keptReason ?? null, keptBasis: r.keptBasis ?? null, blockedReason: r.blockedReason ?? null, lastError: r.lastError ?? null });

  async function request(job) {                                                                      // R01
    const j = validateJob(job);
    const now = iso(clockSource.now());
    const rows = [];
    let created = 0;
    for (const classId of j.classIds) {
      const res = await adapter.insertIfAbsent({
        subjectId: j.subjectId, classId, trigger: j.trigger, requestIds: j.requestId ? [j.requestId] : [], status: "pending",
        notBefore: null, keptReason: null, keptBasis: null, blockedReason: null, restrictedAt: null, warnedAt: null, erasedAt: null,
        attempts: 0, lastError: null, confirmations: [], createdAt: now, updatedAt: now,
      });
      let row = res.row;
      if (res.created) created += 1;
      else if (j.requestId && !row.requestIds.includes(j.requestId))
        row = await adapter.update(row.id, { requestIds: [...row.requestIds, j.requestId], updatedAt: now });
      rows.push(row);
    }
    if (j.requestId && created < rows.length) await settle([j.requestId]);   // joined rows that are already settled
    return { jobIds: rows.map((r) => r.id), created, rows };
  }

  async function limitNow(now) {                                                                     // D6
    const erasedLast30Days = await adapter.countErasedSince(iso(new Date(now.getTime() - 30 * 86_400_000)));
    if (typeof safetyLimit === "number") return safetyLimit;
    if (typeof safetyLimit === "function") return safetyLimit({ erasedLast30Days });
    return Math.max(DEFAULT_SAFETY_LIMIT, Math.ceil((2 * erasedLast30Days) / 30));
  }

  return {
    /** `erasureQueue.request({ subjectId, classIds, trigger, requestId? })` (conventions). Enqueues; idempotent. */
    request: async (job) => { const { jobIds, created } = await request(job); return { jobIds, created }; },
    /** Enqueue the job (idempotent) and run its classes now. Returns what was erased, kept and why. */
    async runErasure(job) {
      const { rows } = await request(job);
      const j = validateJob(job);
      if (j.requestId && !(await adapter.isRequestClosed(j.requestId)))
        await toRegister(j.requestId, () => requestRegister.update(j.requestId, { status: "in_progress" }, actor));
      const warned = new Map();
      const out = [];
      for (const row of rows) out.push(OPEN_STATUSES.includes(row.status) ? await runRow(row, warned) : row);
      await settle(out.flatMap((r) => r.requestIds));
      return { subjectId: j.subjectId, classes: out.map(summary) };
    },
    /** The scheduled run: due rows only, stops above the D6 limit, `dryRun` changes nothing (R14). */
    async runDue({ dryRun = false } = {}) {
      const now = clockSource.now();
      const due = await adapter.due(iso(now));
      const limit = await limitNow(now);
      if (due.length > limit) {
        await alert("erasure-abnormal-count", { count: due.length, limit });
        return { stopped: true, dryRun, count: due.length, limit, results: [] };
      }
      if (dryRun) return { stopped: false, dryRun, count: due.length, limit, results: due.map(summary) };
      const warned = new Map();
      const results = [];
      for (const row of due) results.push(await runRow(row, warned));
      await settle(results.flatMap((r) => r.requestIds));
      return { stopped: false, dryRun, count: due.length, limit, results: results.map(summary) };
    },
    statusFor: async (subjectId) => (await adapter.forSubject(subjectId)).map(summary),
    /** r.8(2): a login, contact or use of rights cancels a pending inactivity erasure. Returns how many were cancelled. */
    async cancelInactivity(subjectId) {
      let n = 0;
      for (const r of await adapter.forSubject(subjectId))
        if (r.trigger === "inactivity" && (r.status === "pending" || r.status === "blocked")) {
          await adapter.update(r.id, { status: "cancelled", updatedAt: iso(clockSource.now()) });
          n += 1;
        }
      return n;
    },
    /**
     * After a backup restore (D4): erase again every class erased since `since`, before the data is used (R12). The
     * list comes from `erasureLedger` only, never from the restored queue tables, which predate the erasures.
     */
    async replay({ since } = {}) {
      const from = toDate(since);
      if (!from) throw new ErasureError(400, "bad_since", "since must be the time the restored backup was taken");
      const jobs = new Map();                                                    // one replay (and record) per job
      for (const e of (await erasureLedger.since(iso(from))) ?? []) {
        const job = jobs.get(e.jobId) ?? { id: e.jobId, subjectId: e.subjectId, classId: e.classId, requestIds: [], stores: new Set() };
        job.stores.add(e.store);
        jobs.set(e.jobId, job);
      }
      const failed = [];
      let replayed = 0;
      for (const job of jobs.values()) {
        try {
          const stores = storesFor(job.classId);
          for (const name of job.stores)                       // a store erased then, with no row or eraser now
            if (!storeErasers[name] || !stores.some((r) => r.store.name === name)) throw stepError("unknown_store", name);
          for (const r of stores) await storeErasers[r.store.name].erase(job.subjectId, job.classId, r);
          for (const r of stores) if (await storeErasers[r.store.name].holds(job.subjectId, job.classId, r)) throw stepError("leftover", r.store.name);
          await audit(job, "data.erase", "success");
          replayed += 1;
        } catch (error) {
          failed.push(job.id);
          await alert("erasure-replay-failed", { jobId: job.id, classId: job.classId, category: error.category ?? "step_failed", store: error.store ?? null });
        }
      }
      return { replayed, failed };
    },
  };
}

/**
 * In-memory `erasureLedger`: for tests, and the readable reference for a real one, which lives OUTSIDE the backed-up
 * database (a separate SQLite file or database, or an object store; SQL in README.md). Append-only, ids only: one
 * entry per job and store, a repeated append of the same (jobId, store) is ignored.
 */
export function createMemoryErasureLedger() {
  const entries = [];
  return {
    async append({ jobId, subjectId, classId, store, erasedAt }) {
      for (const v of [jobId, subjectId, classId, store])
        if (typeof v !== "string" || !v || v.length > 128) throw new Error("erasureLedger entries hold ids only");
      if (!toDate(erasedAt)) throw new Error("erasureLedger entry needs erasedAt");
      if (entries.some((e) => e.jobId === jobId && e.store === store)) return;
      entries.push(Object.freeze({ jobId, subjectId, classId, store, erasedAt }));
    },
    async since(sinceIso) { return entries.filter((e) => e.erasedAt >= sinceIso).map((e) => ({ ...e })); },
    /** Test-only: every entry. */
    all: () => entries.map((e) => ({ ...e })),
  };
}

/** In-memory queue adapter: for tests and demos, and the readable reference for a real one (SQL in README.md). */
export function createMemoryQueueAdapter() {
  const rows = [];
  const closed = new Map();
  let next = 1;
  const copy = (r) => ({ ...r, requestIds: [...r.requestIds], confirmations: [...(r.confirmations ?? [])] });
  const open = (r) => OPEN_STATUSES.includes(r.status);
  return {
    /** One open row per subject, class and trigger: returns the open one if it exists (unique partial index). */
    async insertIfAbsent(row) {
      const found = rows.find((r) => open(r) && r.subjectId === row.subjectId && r.classId === row.classId && r.trigger === row.trigger);
      if (found) return { row: copy(found), created: false };
      const stored = { id: `ej-${next++}`, ...row };
      rows.push(stored);
      return { row: copy(stored), created: true };
    },
    async update(id, patch) {
      const r = rows.find((x) => x.id === id);
      if (!r) throw new Error(`no erasure job ${id}`);
      Object.assign(r, patch);
      return copy(r);
    },
    async due(nowIso) { return rows.filter((r) => open(r) && (!r.notBefore || r.notBefore <= nowIso)).map(copy); },
    async forSubject(subjectId) { return rows.filter((r) => r.subjectId === subjectId).map(copy); },
    async forRequest(requestId) { return rows.filter((r) => r.requestIds.includes(requestId)).map(copy); },
    async erasedSince(sinceIso) { return rows.filter((r) => r.status === "erased" && r.erasedAt >= sinceIso).map(copy); },
    async countErasedSince(sinceIso) { return rows.filter((r) => r.status === "erased" && r.erasedAt >= sinceIso).length; },
    async isRequestClosed(requestId) { return closed.has(requestId); },
    async markRequestClosed(requestId, outcome) { closed.set(requestId, outcome); },
    /** Test-only: every row. */
    all: () => rows.map(copy),
  };
}
