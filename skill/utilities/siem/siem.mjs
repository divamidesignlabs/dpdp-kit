// Reference utility for control 16 Forward Logs to a SIEM (../../controls/16-forward-logs-to-siem.md).
// Plain JavaScript, Node 18 or later, no dependencies. Every binding is passed in (names from conventions.md); nothing
// is imported from another utility at run time.
//
//  1. Constants and errors
//  2. Record format: toSiemRecord, one canonical JSON line per record, allow-listed and redacted   R03 R05 R06 R07
//  3. Batches: buildBatch / verifyBatch (sha256 and HMAC; the exported log batch shape 15 shares)    R09 R21
//  4. createSiemShipper: durable outbox, at-least-once, back-off, health alerts, gap record, D6 guard R10 R11 R12 R20
//  5. createAlertForwarder: the alert stream into the same outbox, never waiting on it               R01 R11
//  6. createHttpsSender: the siemStore transport over an injected fetch, https only                  R08
//  7. createCollector: listed senders, signature, redaction again, clock drift, silent sources       R04 R07 R09 R20
//  8. createDetector: the conventions "Detection alerts" defaults as rules with owners               R17 R18 R19
//  9. createMemoryOutbox: the readable reference adapter

import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";

// ---- 1. Constants and errors ----------------------------------------------------------------------------------------

export const SCHEMA = "dpdp-kit.siem/1";
/** The exported log batch format 15 seals and archives (logretention.mjs BATCH_FORMAT). */
export const BATCH_FORMAT = "dpdp-log-batch/1";
/** The closed event list of conventions.md (13 owns it); siem.test.mjs checks it equals audit.mjs's EVENT_TYPES. */
export const EVENT_TYPES = Object.freeze([
  "auth.signin", "auth.signout", "auth.mfa", "auth.stepup", "auth.password.change", "auth.recovery",
  "auth.factor.change", "auth.lock", "auth.unlock", "auth.link",
  "session.expire", "session.terminate", "token.refresh", "token.reuse", "token.refused", "token.revoke",
  "authz.denied",
  "data.create", "data.read", "data.list", "data.update", "data.delete", "data.export", "data.restrict",
  "data.erase", "data.disclose",
  "consent.grant", "consent.deny", "consent.withdraw", "notice.published", "notice.shown", "notice.sent",
  "purpose.denied", "objection.received",
  "request.open", "request.update", "request.close",
  "guardian.verify", "breach.notice.sent",
  "role.assign", "role.revoke", "config.change",
  "log.pipeline.gap",
]);
export const CANONICAL_FIELDS = Object.freeze(["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId",
  "resourceType", "resourceId", "purposeId", "requestId", "sourceAddress", "at"]);
export const OPTIONAL_FIELDS = Object.freeze(["changedFields", "failureCategory", "priorFailures", "userAgent",
  "identifierHash", "exportManifestId", "oldRoles", "newRoles", "requestedBy", "rightsRequestId", "dataClasses",
  "endReason", "filter", "rowCount", "subjectIds"]);
/** Kept as they are: set by the kit and checked by pattern. Every other value goes through redactionFilter (R07). */
const NOT_REDACTED = new Set(["schema", "kind", "source", "outboxId", "eventId", "eventType", "outcome", "actorType", "at",
  "identifierHash", "alertId", "name", "requestIdReplaced"]);
/** The control's request ID pattern (R05). A failing value is replaced, never forwarded. */
export const REQUEST_ID_PATTERN = /^[A-Za-z0-9-]{8,64}$/;
export const LOGGING_RESOURCES = Object.freeze(["logging", "audit-config"]);
export const LIMITS = Object.freeze({ valueBytes: 1024, alertValueBytes: 256, alertKeys: 30, listItems: 100, lineBytes: 65536 });
/** D8 default for always-busy sources, and the gap after which the shipper writes log.pipeline.gap. */
export const DEFAULT_GAP_SECONDS = 300;
/** 15 owns the drift limit (`maxDriftMs`): while it is "TBD — owner" the collector runs on 15's provisional 1000 ms, with an alert. */
export const PROVISIONAL_DRIFT_MS = 1000;
export const ALERTS = Object.freeze({
  bufferHigh: "siem-buffer-high", bufferFull: "siem-buffer-full", deliveryFailed: "siem-delivery-failed",
  dropped: "siem-record-dropped", deadLettered: "siem-record-dead-lettered", disabled: "siem-forwarding-disabled",
  senderRefused: "siem-sender-refused", forged: "siem-batch-forged", redactionHit: "siem-redaction-hit",
  drift: "siem-clock-drift", driftProvisional: "siem-drift-limit-provisional", silent: "siem-source-silent",
  detection: "siem-detection", ownerMissing: "siem-rule-owner-missing",
});

const OPAQUE = /^[A-Za-z0-9._:-]{1,128}$/;
const TOKEN = /^[a-z][a-z0-9_.-]{0,63}$/;
const ALERT_NAME = /^[a-z][a-z0-9-]{0,63}$/;
const KEY = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/;
const SPLITTERS = /[\u007f-\u009f\u2028\u2029]/g;

export class SiemError extends Error {
  constructor(status, code, message) { super(message); this.name = "SiemError"; this.status = status; this.code = code; }
}
/** Any error to `{ status, body }`. Unknown errors become 500 with no detail (no personal data in errors). */
export function toHttp(error) {
  if (error instanceof SiemError) return { status: error.status, body: { error: error.code, message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "Internal error" } };
}
const invalid = (message) => new SiemError(422, "record_invalid", message);
const iso = (d) => {
  if (!(d instanceof Date) || Number.isNaN(d.getTime())) throw new Error("clockSource.now() must return a valid Date");
  return d.toISOString();
};
const safeRaise = async (alertSink, name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the cause */ } };
const reasonOf = (e) => (typeof e?.code === "string" && TOKEN.test(e.code) ? e.code
  : Number.isInteger(e?.status) ? `status_${e.status}` : "send_failed");

/** Cut to `max` UTF-8 bytes on a character boundary (bytes, not characters). */
export function cutBytes(value, max) {
  const s = String(value);
  if (Buffer.byteLength(s, "utf8") <= max) return s;
  let out = "";
  let bytes = 0;
  for (const ch of s) {
    const b = Buffer.byteLength(ch, "utf8");
    if (bytes + b > max - 6) break;
    out += ch;
    bytes += b;
  }
  return `${out}[cut]`;
}

// ---- 2. Record format (R03, R05, R06, R07) --------------------------------------------------------------------------

/**
 * One JSON line. JSON escapes quotes, backslashes and C0 controls (line breaks included); DEL, C1 controls and
 * U+2028/U+2029 are escaped here too, so no value can start, split or hide a record (R06).
 */
export function toLine(record) {
  return JSON.stringify(record).replace(SPLITTERS, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

const redactFields = (record, redactionFilter) => {
  const keep = {};
  const rest = {};
  for (const [k, v] of Object.entries(record)) (NOT_REDACTED.has(k) ? keep : rest)[k] = v;
  const cleaned = redactionFilter.clean(rest);
  return { ...keep, ...cleaned };
};
/** Run redactionFilter over every value but the pattern-checked ones; `hit` says whether it changed anything. */
export function redactRecord(record, redactionFilter) {
  const out = redactFields(record, redactionFilter);
  const order = Object.keys(record);
  const ordered = Object.fromEntries(order.map((k) => [k, out[k]]));
  return { record: ordered, hit: JSON.stringify(ordered) !== JSON.stringify(record) };
}

const idOrNull = (v, f) => {
  if (v === undefined || v === null) return null;
  if (typeof v !== "string" || !OPAQUE.test(v)) throw invalid(`${f} must be an opaque ID`);
  return v;
};
const list = (v, f, test) => {
  if (!Array.isArray(v) || v.length > LIMITS.listItems || !v.every(test)) throw invalid(`${f} must be a short list`);
  return [...v];
};

function auditFields(p, requestIdPattern, newId) {
  if (!p || typeof p !== "object" || Array.isArray(p)) throw invalid("audit payload must be an object");
  if (!EVENT_TYPES.includes(p.eventType)) throw invalid("eventType is not in the closed list");
  if (typeof p.eventId !== "string" || !OPAQUE.test(p.eventId)) throw invalid("eventId must be an opaque ID");
  if (typeof p.at !== "string" || !ISO.test(p.at)) throw invalid("at must be ISO-8601 UTC with milliseconds");
  if (!["success", "failure", "denied"].includes(p.outcome)) throw invalid("outcome must be success, failure or denied");
  if (!["user", "staff", "service", "system"].includes(p.actorType)) throw invalid("actorType is not in the list");
  const r = {};
  for (const f of CANONICAL_FIELDS) r[f] = p[f] ?? null;
  for (const f of ["actorId", "subjectId", "resourceId", "purposeId", "exportManifestId", "rightsRequestId", "requestedBy"])
    if (f in r || p[f] != null) r[f] = idOrNull(p[f], f);
  if (r.actorId === null) throw invalid("actorId is required");
  if (typeof p.resourceType !== "string" || !TOKEN.test(p.resourceType)) throw invalid("resourceType must be a short name");
  if (r.sourceAddress !== null && (typeof r.sourceAddress !== "string" || !/^[0-9A-Fa-f:.]{2,45}$/.test(r.sourceAddress)))
    throw invalid("sourceAddress must be an IP address");
  if (r.requestId !== null && !(typeof r.requestId === "string" && requestIdPattern.test(r.requestId))) {   // R05
    r.requestId = newId();
    r.requestIdReplaced = true;
  }
  for (const f of OPTIONAL_FIELDS) {
    const v = p[f];
    if (v === undefined || v === null) continue;
    if (["changedFields", "dataClasses", "subjectIds", "oldRoles", "newRoles"].includes(f))
      r[f] = list(v, f, (x) => typeof x === "string" && OPAQUE.test(x));
    else if (f === "priorFailures" || f === "rowCount") {
      if (!Number.isInteger(v) || v < 0) throw invalid(`${f} must be a whole number`);
      r[f] = v;
    } else if (f === "filter") {
      if (typeof v !== "object" || Array.isArray(v)) throw invalid("filter must be an object");
      r.filter = Object.fromEntries(Object.entries(v).slice(0, 20).filter(([k]) => KEY.test(k))
        .map(([k, x]) => [k, typeof x === "string" ? cutBytes(x, LIMITS.alertValueBytes) : typeof x === "number" || typeof x === "boolean" ? x : null]));
    } else if (f === "identifierHash") {
      if (typeof v !== "string" || !/^[A-Za-z0-9+/=_-]{16,128}$/.test(v)) throw invalid("identifierHash must come from identifierHasher");
      r[f] = v;
    } else if (["exportManifestId", "rightsRequestId", "requestedBy"].includes(f)) continue;
    else r[f] = cutBytes(String(v), LIMITS.valueBytes);
  }
  return r;
}

function alertFields(p) {
  if (!p || typeof p !== "object" || Array.isArray(p)) throw invalid("alert payload must be an object");
  if (typeof p.name !== "string" || !ALERT_NAME.test(p.name)) throw invalid("alert name must be a short lowercase code");
  if (typeof p.alertId !== "string" || !OPAQUE.test(p.alertId)) throw invalid("alertId must be an opaque ID");
  if (typeof p.at !== "string" || !ISO.test(p.at)) throw invalid("at must be ISO-8601 UTC with milliseconds");
  const scalar = (x) => (typeof x === "string" ? cutBytes(x, LIMITS.alertValueBytes)
    : typeof x === "number" || typeof x === "boolean" || x === null ? x : undefined);
  const details = {};
  const src = p.details && typeof p.details === "object" && !Array.isArray(p.details) ? p.details : {};
  for (const [k, v] of Object.entries(src).slice(0, LIMITS.alertKeys)) {
    if (!KEY.test(k)) continue;                                  // a key that is not a field name could be a value
    const out = Array.isArray(v) ? v.slice(0, LIMITS.listItems).map(scalar).filter((x) => x !== undefined) : scalar(v);
    if (out !== undefined) details[k] = out;                     // nested objects are dropped: values could hide there
  }
  return { alertId: p.alertId, name: p.name, at: p.at, details };
}

/**
 * Turn one outbox entry into the record the SIEM receives and its JSON line. Audit records keep every canonical field
 * (null when empty) and the optional ones given; any other key is dropped. Throws 422 `record_invalid` for an entry
 * that cannot be forwarded safely (the shipper dead-letters it and alerts; it is never dropped silently).
 * @returns {{ record: object, line: string, redactionHit: boolean }}
 */
export function toSiemRecord(entry, { source, redactionFilter, requestIdPattern = REQUEST_ID_PATTERN, idFactory = randomUUID, outboxPrefix = "" }) {
  if (!entry || !["audit", "alert"].includes(entry.kind)) throw invalid("kind must be audit or alert");
  const head = { schema: SCHEMA, kind: entry.kind, source, outboxId: `${outboxPrefix}${entry.id}` };
  const body = entry.kind === "audit" ? auditFields(entry.payload, requestIdPattern, () => String(idFactory())) : alertFields(entry.payload);
  const { record, hit } = redactRecord({ ...head, ...body }, redactionFilter);                         // R07, at the source
  const line = toLine(record);
  if (Buffer.byteLength(line, "utf8") > LIMITS.lineBytes) throw invalid("record is over the line limit");
  return { record, line, redactionHit: hit };
}

// ---- 3. Batches (R09, R21) ------------------------------------------------------------------------------------------

const keyBytes = (key) => {
  const b = typeof key === "string" ? Buffer.from(key, "utf8") : Buffer.from(key ?? []);
  if (b.length < 32) throw new SiemError(500, "siem_key_invalid", "the batch signing key must be at least 32 bytes");
  return b;
};
/** JSON with keys sorted at every level (the same as 15's canonicalJson), so a record always hashes the same. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.keys(value).sort().filter((k) => value[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  return JSON.stringify(value ?? null);
}
/** 15's batch digest: sha256 of the records' canonical JSON, one per line. 15's `shipped({ digest })` matches it. */
export const batchDigest = (records) => createHash("sha256").update(records.map(canonicalJson).join("\n"), "utf8").digest("hex");
const HEADER = ["format", "batchId", "logType", "store", "source", "from", "to", "count", "digest", "createdAt"];
const signedText = (b) => canonicalJson(Object.fromEntries(HEADER.map((k) => [k, b[k] ?? null])));

/**
 * The exported log batch: 15's shape (`format`, `batchId`, `logType`, `store`, `from`, `to`, `count`, `records`), so
 * 15's logIntegrity can seal it as it is, plus what the transport needs: `source`, `createdAt` (clockSource), `digest`
 * and an HMAC over the header with the sender's key. One `logType` per batch: `audit` or `alert`.
 */
export function buildBatch({ logType, store, source, batchId, createdAt, records }, key, keyName) {
  if (!records.length) throw new SiemError(500, "empty_batch", "a batch holds at least one record");
  const times = records.map((r) => r.at).sort();
  const b = { format: BATCH_FORMAT, batchId, logType, store, from: times[0], to: times[times.length - 1], count: records.length,
    records: records.map((r) => structuredClone(r)), source, createdAt, digest: batchDigest(records) };
  const value = createHmac("sha256", keyBytes(key)).update(signedText(b)).digest("base64url");
  return { ...b, signature: { alg: "HMAC-SHA256", keyName, value } };
}

/** Check a batch against the sender's key (chosen by the receiver from its list, never named by the batch). */
export function verifyBatch(batch, key) {
  if (!batch || batch.format !== BATCH_FORMAT || !Array.isArray(batch.records) || !["audit", "alert"].includes(batch.logType))
    return { ok: false, reason: "bad_shape" };
  if (batch.count !== batch.records.length) return { ok: false, reason: "count_mismatch" };
  if (batch.digest !== batchDigest(batch.records)) return { ok: false, reason: "digest_mismatch" };
  const want = createHmac("sha256", keyBytes(key)).update(signedText(batch)).digest();
  const got = Buffer.from(String(batch.signature?.value ?? ""), "base64url");
  if (batch.signature?.alg !== "HMAC-SHA256" || got.length !== want.length || !timingSafeEqual(got, want))
    return { ok: false, reason: "bad_signature" };
  return { ok: true };
}

// ---- 4. Shipper (R10, R11, R12, R20) --------------------------------------------------------------------------------

/**
 * The library form of `logShipper`. Reads the durable outboxes (13's records arrive in one in the same transaction, by
 * a trigger; alerts in another by createAlertForwarder), sends signed batches through `siemStore.send`, and deletes
 * entries only once the SIEM acknowledged them: at least once, never dropped. `outboxes: [audit, alert]` ships several
 * in one shipper (each in its own order; with more than one, a record's `outboxId` is `<index>:<id>` so ids from
 * different outboxes never collide); `outbox` is the one-outbox form. Opens no transaction around another binding (rule 9).
 */
export function createSiemShipper(deps, options) {
  const { outbox, outboxes: many, siemStore, secretStore, redactionFilter, alertSink, clockSource, auditRecorder, idFactory = randomUUID } = deps ?? {};
  if (outbox && many) throw new Error("createSiemShipper takes outbox or outboxes, not both");
  const outboxes = many ?? (outbox ? [outbox] : []);
  if (!Array.isArray(outboxes) || !outboxes.length || !outboxes.every((o) => typeof o?.transaction === "function"))
    throw new Error("createSiemShipper needs outbox (or outboxes: a non-empty list)");
  if (new Set(outboxes).size !== outboxes.length) throw new Error("outboxes lists the same outbox twice");
  for (const [k, v] of Object.entries({ siemStore, secretStore, redactionFilter, alertSink, clockSource, auditRecorder }))
    if (!v) throw new Error(`createSiemShipper needs ${k}`);
  const prefixOf = (i) => (outboxes.length > 1 ? `${i}:` : "");
  const { source, keyName, capacity, securityPurposeId, batchSize = 500, serviceActorId = "siem-shipper",
    store = "siem", gapSeconds = DEFAULT_GAP_SECONDS, failAlertAfter = 3, leaseSeconds = 60, maxBackoffSeconds = 300,
    highWaterFraction = 0.8, failClosedActions = [], requestIdPattern = REQUEST_ID_PATTERN } = options ?? {};
  if (typeof source !== "string" || !TOKEN.test(source)) throw new Error("source must be a short lowercase name");
  if (typeof keyName !== "string" || !keyName) throw new Error("keyName names the batch signing key in secretStore");
  if (!Number.isInteger(capacity) || capacity < 1) throw new Error("capacity (D6: one day of peak volume, in records) is required");
  if (typeof securityPurposeId !== "string" || !OPAQUE.test(securityPurposeId)) throw new Error("securityPurposeId is required");
  for (const [k, v] of Object.entries({ batchSize, gapSeconds, failAlertAfter, leaseSeconds, maxBackoffSeconds }))
    if (!Number.isInteger(v) || v < 1) throw new Error(`${k} must be a positive whole number`);

  const state = { failures: 0, failingSince: null, gapRecorded: false, lastDeliveryAt: null, deadLetters: 0,
    stopped: false, high: false, full: false, stats: { pending: 0, dead: 0 } };
  const now = () => clockSource.now();

  async function recordGap(at) {                                              // R20: the outage leaves a local record
    try {
      await auditRecorder.write({ eventType: "log.pipeline.gap", outcome: "failure", failureCategory: "delivery_failed",
        actorId: serviceActorId, actorType: "service", subjectId: null, resourceType: "log-pipeline", resourceId: source,
        purposeId: securityPurposeId, requestId: null, sourceAddress: null });
      state.gapRecorded = true;
    } catch { /* 13 has already alerted audit-write-failed; try again on the next failure */ }
  }

  async function failed(ob, entries, error) {                                // R10: keep, back off, retry
    const t = now();
    await ob.transaction((t2) => ob.retry(t2, entries.map((e) => ({
      id: e.id, nextAttemptAt: iso(new Date(t.getTime() + 1000 * Math.min(maxBackoffSeconds, 2 ** Math.min(e.attempts ?? 0, 20)))),
    }))));
    state.failures += 1;
    state.failingSince ??= iso(t);
    const reason = reasonOf(error);
    if (state.failures >= failAlertAfter && (state.failures - failAlertAfter) % failAlertAfter === 0)
      await safeRaise(alertSink, ALERTS.deliveryFailed, { source, consecutiveFailures: state.failures, failingSince: state.failingSince, reason });
    if (!state.gapRecorded && t.getTime() - Date.parse(state.failingSince) >= gapSeconds * 1000) await recordGap(t);
    return { sent: 0, failed: entries.length, reason };
  }

  async function check() {                                                    // R20: buffer over its threshold
    const all = [];
    for (const ob of outboxes) all.push(await ob.transaction((t) => ob.stats(t)));
    state.stats = { pending: all.reduce((n, x) => n + x.pending, 0), dead: all.reduce((n, x) => n + x.dead, 0) };
    const fill = (state.stats.pending + state.stats.dead) / capacity;
    if (fill >= highWaterFraction && !state.high) await safeRaise(alertSink, ALERTS.bufferHigh, { source, fill: Math.round(fill * 100), capacity });
    if (fill >= 1 && !state.full) await safeRaise(alertSink, ALERTS.bufferFull, { source, capacity });
    state.high = fill >= highWaterFraction;
    state.full = fill >= 1;
    return health();
  }

  function health() {
    const t = now().getTime();
    const outage = state.failingSince !== null && t - Date.parse(state.failingSince) >= gapSeconds * 1000;
    return { source, pending: state.stats.pending, dead: state.stats.dead, capacity, high: state.high, full: state.full,
      consecutiveFailures: state.failures, failingSince: state.failingSince, outage, lastDeliveryAt: state.lastDeliveryAt,
      deadLetters: state.deadLetters, stopped: state.stopped };
  }

  async function ship() {
    if (state.stopped) return { sent: 0, stopped: true };
    const out = { sent: 0, batchIds: [], deadLettered: 0 };
    let delivered = false;
    for (let i = 0; i < outboxes.length; i += 1) {                            // each outbox in its own order, none skipped
      const r = await shipFrom(outboxes[i], prefixOf(i));
      out.sent += r.sent;
      out.batchIds.push(...(r.batchIds ?? []));
      out.deadLettered += r.deadLettered ?? 0;
      if (r.failed) { out.failed = (out.failed ?? 0) + r.failed; out.reason ??= r.reason; }
      delivered ||= r.delivered === true;
    }
    if (delivered && !out.failed) Object.assign(state, { failures: 0, failingSince: null, gapRecorded: false, lastDeliveryAt: iso(now()) });
    await check();
    return out;
  }

  async function shipFrom(ob, outboxPrefix) {
    const t = now();
    const tx = (work) => ob.transaction(work);
    const entries = await tx((t2) => ob.claim(t2, { limit: batchSize, now: iso(t), leaseUntil: iso(new Date(t.getTime() + leaseSeconds * 1000)) }));
    if (!entries.length) return { sent: 0 };
    const good = [];
    const bad = [];
    let hits = 0;
    for (const e of entries) {
      try {
        const out = toSiemRecord(e, { source, redactionFilter, requestIdPattern, idFactory, outboxPrefix });
        if (out.redactionHit) hits += 1;
        good.push({ e, record: out.record });
      } catch (err) { bad.push({ e, reason: err?.code === "record_invalid" ? "record_invalid" : "format_failed" }); }
    }
    if (hits) await safeRaise(alertSink, ALERTS.redactionHit, { source, side: "source", count: hits });
    if (bad.length) {                                                         // R11: kept and alerted, not dropped
      await tx((t2) => ob.deadLetter(t2, bad.map((b) => b.e.id), bad[0].reason));
      state.deadLetters += bad.length;
      await safeRaise(alertSink, ALERTS.deadLettered, { source, count: bad.length, reason: bad[0].reason });
    }
    if (!good.length) return { sent: 0, deadLettered: bad.length };
    const groups = new Map();
    for (const g of good) groups.set(g.e.kind, [...(groups.get(g.e.kind) ?? []), g]);
    let sent = 0;
    let failure = null;
    const batchIds = [];
    for (const [logType, items] of groups) {
      let batch;
      try {
        const key = await secretStore.read(keyName);                       // before any transaction (rule 9)
        batch = buildBatch({ logType, store, source, batchId: String(idFactory()), createdAt: iso(t), records: items.map((g) => g.record) }, key, keyName);
        const receipt = await siemStore.send(batch);
        if (!receipt || receipt.acknowledged !== true) throw new SiemError(502, "not_acknowledged", "the SIEM did not acknowledge the batch");
      } catch (error) {
        failure = await failed(ob, items.map((g) => g.e), error);
        continue;
      }
      await tx((t2) => ob.ack(t2, items.map((g) => g.e.id)));               // only now: at least once
      sent += items.length;
      batchIds.push(batch.batchId);
    }
    return { sent, batchIds, deadLettered: bad.length, delivered: !failure, ...(failure ? { failed: failure.failed, reason: failure.reason } : {}) };
  }

  /** D6: refuse a listed admin action while logs cannot leave (buffer full, outage past the D8 time, stopped). */
  async function guard(action) {
    if (!failClosedActions.includes(action)) return;
    const h = await check().catch(() => ({ full: true, outage: true, stopped: state.stopped }));
    if (h.full || h.outage || h.stopped)
      throw new SiemError(503, "logging_unavailable", "This action is paused until security logging is restored.");
  }

  const ctxFields = (ctx) => ({ actorId: ctx?.actorId, actorType: ctx?.actorType, requestId: ctx?.requestId ?? null,
    sourceAddress: ctx?.sourceAddress ?? null });                             // allow-listed: never spread the caller's object
  async function setRunning(ctx, running) {
    await auditRecorder.write({ ...ctxFields(ctx), eventType: "config.change", outcome: "success", subjectId: null,
      resourceType: "logging", resourceId: `siem-forwarding:${source}`, purposeId: securityPurposeId, changedFields: ["forwarding"] },
    { onFailure: "closed" });
    state.stopped = !running;
    if (!running) await safeRaise(alertSink, ALERTS.disabled, { source, actorId: ctx?.actorId ?? null });
  }

  return {
    ship,
    /** Ship until the outbox is empty, a send fails, or `maxBatches` were sent. */
    async drain({ maxBatches = 100 } = {}) {
      let sent = 0;
      for (let i = 0; i < maxBatches; i += 1) {
        const r = await ship();
        sent += r.sent;
        if (r.failed || (!r.sent && !r.deadLettered)) return { sent, ...(r.reason ? { reason: r.reason } : {}) };
      }
      return { sent };
    },
    check, health, guard,
    /** Logging disabled is itself a record (config.change on `logging`) and an alert (R20). */
    stop: (ctx) => setRunning(ctx, false),
    start: (ctx) => setRunning(ctx, true),
  };
}

// ---- 5. Alert forwarder (R01, R11) ----------------------------------------------------------------------------------

/**
 * Wrap the host's alertSink so every alert also goes to the SIEM. `raise` calls the host sink first and returns what
 * it returns; the outbox write is queued and never awaited, because 13 may raise from inside a transaction (rule 9):
 * give it an outbox on its own connection or file. A refused or failed outbox write is counted and alerted.
 */
export function createAlertForwarder({ alertSink, outbox, clockSource, idFactory = randomUUID }, { source } = {}) {
  if (!alertSink || !outbox || !clockSource) throw new Error("createAlertForwarder needs alertSink, outbox and clockSource");
  if (typeof source !== "string" || !TOKEN.test(source)) throw new Error("source must be a short lowercase name");
  let queue = Promise.resolve();
  let drops = 0;
  const drop = (reason) => {
    drops += 1;
    try { Promise.resolve(alertSink.raise(ALERTS.dropped, { source, kind: "alert", reason, drops })).catch(() => {}); } catch { /* */ }
  };
  return {
    raise(name, details) {
      let out;
      try { out = alertSink.raise(name, details); } catch (e) { out = Promise.reject(e); }
      let entry;
      try {
        entry = { kind: "alert", enqueuedAt: iso(clockSource.now()),
          payload: { alertId: String(idFactory()), name: String(name), at: iso(clockSource.now()), details: { ...(details ?? {}) } } };
      } catch { drop("unreadable"); return out; }
      queue = queue.then(() => outbox.transaction((tx) => outbox.enqueue(tx, [entry])))
        .then((accepted) => { if (accepted !== 1) drop("buffer_full"); }, () => drop("outbox_unavailable"));
      return out;
    },
    /** Resolves when every queued alert has reached the outbox (tests, shutdown). */
    flush: () => queue,
    drops: () => drops,
  };
}

// ---- 6. HTTPS sender (R08) ------------------------------------------------------------------------------------------

/**
 * A `siemStore` that POSTs each batch to the collector over HTTPS with the injected `fetch`. Refuses any other scheme
 * and every redirect. Certificate checks are fetch's (Node verifies by default); mutual TLS goes in the fetch you pass.
 */
export function createHttpsSender({ fetch }, { url, headers = {}, timeoutMs = 10000 } = {}) {
  if (typeof fetch !== "function") throw new Error("createHttpsSender needs fetch");
  const target = new URL(url);
  if (target.protocol !== "https:") throw new Error("the SIEM collector must be an https: URL (R08)");
  return {
    async send(batch) {
      const res = await fetch(target.href, { method: "POST", redirect: "error", body: JSON.stringify(batch),
        headers: { ...headers, "content-type": "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) throw new SiemError(502, `collector_${res.status}`, `the collector answered ${res.status}`);
      return { acknowledged: true };
    },
  };
}

// ---- 7. Collector (R04, R07, R09, R20) ------------------------------------------------------------------------------

/**
 * The receiving side's checks, before the host writes records to the SIEM store: listed senders only, each batch's
 * digest and signature, every record of a known shape, redactionFilter again, clock drift and silent sources. Returns
 * the records and their JSON lines for the SIEM store (dedupe on `outboxId` or `eventId`: delivery is at least once).
 */
export function createCollector({ secretStore, redactionFilter, alertSink, clockSource }, options = {}) {
  if (!secretStore || !redactionFilter || !alertSink || !clockSource) throw new Error("createCollector needs secretStore, redactionFilter, alertSink and clockSource");
  const { senders, maxDriftMs = "TBD — owner", defaultSilentSeconds = DEFAULT_GAP_SECONDS } = options;
  if (!senders || typeof senders !== "object" || !Object.keys(senders).length) throw new Error("senders lists every allowed source");
  for (const [id, s] of Object.entries(senders))
    if (!TOKEN.test(id) || typeof s?.keyName !== "string" || (s.maxGapSeconds !== undefined && !(Number.isInteger(s.maxGapSeconds) && s.maxGapSeconds > 0)))
      throw new Error(`sender ${id} needs keyName and an optional positive maxGapSeconds`);
  const provisional = typeof maxDriftMs === "string" && maxDriftMs.startsWith("TBD");
  if (!provisional && !(Number.isInteger(maxDriftMs) && maxDriftMs > 0)) throw new Error('maxDriftMs is a number of milliseconds or "TBD — owner" (see 15)');
  const driftMs = provisional ? PROVISIONAL_DRIFT_MS : maxDriftMs;
  if (provisional) void safeRaise(alertSink, ALERTS.driftProvisional, { value: PROVISIONAL_DRIFT_MS });
  const startedAt = clockSource.now().getTime();
  const lastSeen = new Map();
  const silent = new Set();
  const allowed = new Set(["schema", "kind", "source", "outboxId", "requestIdReplaced", ...CANONICAL_FIELDS, ...OPTIONAL_FIELDS]);
  const forged = async (source, reason) => {
    await safeRaise(alertSink, ALERTS.forged, { source, reason });
    return new SiemError(400, "batch_forged", "The batch was refused.");
  };

  const ALERT_KEYS = ["schema", "kind", "source", "outboxId", "alertId", "name", "at", "details"];
  /** One record of a known shape from this sender, of the batch's logType, with no extra keys. */
  function wellFormed(r, source, logType) {
    if (!r || typeof r !== "object" || Array.isArray(r) || r.schema !== SCHEMA || r.source !== source || r.kind !== logType) return false;
    if (typeof r.at !== "string" || !ISO.test(r.at)) return false;
    if (r.kind === "audit")
      return EVENT_TYPES.includes(r.eventType) && Object.keys(r).every((k) => allowed.has(k)) && CANONICAL_FIELDS.every((f) => f in r);
    return typeof r.name === "string" && ALERT_NAME.test(r.name) && Object.keys(r).every((k) => ALERT_KEYS.includes(k));
  }

  return {
    provisional,
    async accept(senderId, batch) {
      const id = String(senderId ?? "");
      if (!Object.hasOwn(senders, id)) {                                       // R09
        await safeRaise(alertSink, ALERTS.senderRefused, { sender: cutBytes(id, 64) });
        throw new SiemError(403, "sender_not_listed", "The sender is not on the collector's list.");
      }
      if (!batch || batch.source !== id) throw await forged(id, "source_mismatch");
      const v = verifyBatch(batch, await secretStore.read(senders[id].keyName));
      if (!v.ok) throw await forged(id, v.reason);
      const records = [];
      let hits = 0;
      for (const r of batch.records) {
        if (!wellFormed(r, id, batch.logType)) throw await forged(id, "bad_record");
        const red = redactRecord(r, redactionFilter);                          // R07, again at the collector
        if (red.hit) hits += 1;
        records.push(red.record);
      }
      if (hits) await safeRaise(alertSink, ALERTS.redactionHit, { source: id, side: "collector", count: hits });
      const now = clockSource.now().getTime();
      const drift = Math.abs(now - Date.parse(batch.createdAt));
      if (!(drift <= driftMs)) await safeRaise(alertSink, ALERTS.drift, { source: id, driftMs: Number.isFinite(drift) ? drift : null, limitMs: driftMs });
      lastSeen.set(id, now);
      silent.delete(id);
      return { accepted: records.length, records, lines: records.map(toLine) };   // one JSON line per record (R03, R06)
    },
    /** D8: a source silent for twice its normal maximum gap, or 5 minutes, raises one alert per silence. */
    async checkSilence() {
      const now = clockSource.now().getTime();
      const out = [];
      for (const [id, s] of Object.entries(senders)) {
        const limit = 1000 * (s.maxGapSeconds ? 2 * s.maxGapSeconds : defaultSilentSeconds);
        const quiet = now - (lastSeen.get(id) ?? startedAt);
        if (quiet < limit) continue;
        out.push(id);
        if (!silent.has(id)) await safeRaise(alertSink, ALERTS.silent, { source: id, silentSeconds: Math.floor(quiet / 1000) });
        silent.add(id);
      }
      return out;
    },
  };
}

// ---- 8. Detection rules (R17, R18, R19) -----------------------------------------------------------------------------

const SIGNIN_FAILURE = { eventType: "auth.signin", outcome: "failure" };
/** The conventions "Detection alerts" defaults (owner 16), plus D7's repeated sign-in failures. */
export const DEFAULT_RULES = Object.freeze([
  { id: "access-denials", when: { eventType: "authz.denied" }, groupBy: ["actorId"], count: 20, windowMinutes: 10 },
  { id: "refresh-token-reuse", when: { eventType: "token.reuse" }, groupBy: [], count: 1, windowMinutes: 10 },
  { id: "staff-lock", when: { eventType: "auth.lock" }, staffSubject: true, groupBy: ["subjectId"], count: 1, windowMinutes: 10 },
  { id: "bulk-export", when: { eventType: ["data.export", "data.list"] }, groupBy: ["actorId"], overBaseline: 3, windowMinutes: 1440 },
  { id: "logging-config-change", when: { eventType: "config.change", resourceType: [...LOGGING_RESOURCES] }, groupBy: [], count: 1, windowMinutes: 10 },
  { id: "pipeline-gap", when: { eventType: "log.pipeline.gap" }, groupBy: ["resourceId"], count: 1, windowMinutes: 10 },
  { id: "stuffing-by-address", when: SIGNIN_FAILURE, groupBy: ["sourceAddress"], distinct: "identifierHash", count: 50, windowMinutes: 15 },
  { id: "stuffing-by-identifier", when: SIGNIN_FAILURE, groupBy: ["identifierHash"], distinct: "sourceAddress", count: 10, windowMinutes: 15 },
  { id: "signin-failures-burst", when: SIGNIN_FAILURE, groupBy: ["identifierHash", "sourceAddress"], count: 10, windowMinutes: 15 },
].map((r) => Object.freeze(r)));

const matches = (rule, r) => Object.entries(rule.when).every(([k, v]) => (Array.isArray(v) ? v.includes(r[k]) : r[k] === v));

/**
 * Every default rule is always loaded (thresholds may be changed through `overrides`, never removed). A rule with no
 * owner and response (D7) is marked provisional and alerted. `evaluate` raises `siem-detection` per firing.
 */
export function createDetector({ alertSink }, { owners = {}, overrides = {}, rules: extra = [] } = {}) {
  if (!alertSink) throw new Error("createDetector needs alertSink");
  const ids = new Set([...DEFAULT_RULES, ...extra].map((r) => r.id));
  for (const k of [...Object.keys(owners), ...Object.keys(overrides)]) if (!ids.has(k)) throw new Error(`no rule ${k}`);
  const rules = [...DEFAULT_RULES, ...extra].map((r) => {
    const o = overrides[r.id] ?? {};
    for (const k of ["count", "windowMinutes", "overBaseline"])
      if (o[k] !== undefined && !(typeof o[k] === "number" && o[k] > 0)) throw new Error(`override ${r.id}.${k} must be positive`);
    const owner = owners[r.id];
    return Object.freeze({ ...r, ...o, owner: owner?.owner ?? null, response: owner?.response ?? null });
  });
  if (new Set(rules.map((r) => r.id)).size !== rules.length) throw new Error("rule ids must be unique");
  const missing = rules.filter((r) => !r.owner || !r.response).map((r) => r.id);
  if (missing.length) void safeRaise(alertSink, ALERTS.ownerMissing, { ruleIds: missing });

  return {
    rules,
    provisional: missing.length > 0,
    /**
     * @param {object[]} records  SIEM records (kind "audit"); others are ignored
     * @param {{ now: Date, baselines?: Record<string, number>, isStaffAccount?: (subjectId: string) => boolean }} ctx
     */
    async evaluate(records, { now, baselines = {}, isStaffAccount = () => false }) {
      const t = now.getTime();
      const firings = [];
      for (const rule of rules) {
        const from = t - rule.windowMinutes * 60000;
        const groups = new Map();
        for (const r of records) {
          if (r.kind !== undefined && r.kind !== "audit") continue;
          const at = Date.parse(r.at);
          if (!(at > from && at <= t) || !matches(rule, r)) continue;
          if (rule.staffSubject && !(r.subjectId && isStaffAccount(r.subjectId))) continue;
          const keys = rule.groupBy.map((k) => r[k]);
          if (keys.some((k) => k === null || k === undefined)) continue;
          const key = keys.join("|");
          const g = groups.get(key) ?? { n: 0, rows: 0, distinct: new Set() };
          g.n += 1;
          g.rows += Number.isInteger(r.rowCount) ? r.rowCount : 0;
          if (rule.distinct && r[rule.distinct] != null) g.distinct.add(r[rule.distinct]);
          groups.set(key, g);
        }
        for (const [key, g] of groups) {
          let fire;
          if (rule.overBaseline) {
            const base = baselines[key.split("|")[0]];
            fire = typeof base === "number" && base > 0 && g.rows > rule.overBaseline * base;
          } else fire = (rule.distinct ? g.distinct.size : g.n) >= rule.count;
          if (fire) firings.push({ ruleId: rule.id, owner: rule.owner, group: rule.groupBy.length ? key : null, count: rule.distinct ? g.distinct.size : g.n });
        }
      }
      for (const f of firings) await safeRaise(alertSink, ALERTS.detection, f);
      return firings;
    },
  };
}

// ---- 9. In-memory outbox (reference adapter) ------------------------------------------------------------------------

/**
 * Every method but `transaction` takes its `tx` and refuses to run outside it, like one shared connection. `capacity`
 * bounds the queue: `enqueue` returns how many entries it accepted (the D6 "drop and count" path counts the rest).
 */
export function createMemoryOutbox({ capacity = Infinity } = {}) {
  let rows = new Map();
  let next = 1;
  let open = null;
  let down = false;
  let queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated outbox outage");
    if (!open || tx !== open) throw new Error("outbox called outside the open transaction: pass tx");
  };
  const copy = (r) => ({ ...r, payload: structuredClone(r.payload) });
  return {
    transaction(work) {
      const run = queue.then(async () => {
        if (down) throw new Error("simulated outbox outage");
        const snapshot = new Map([...rows].map(([k, v]) => [k, { ...v }]));
        open = {};
        try { return await work(open); } catch (e) { rows = snapshot; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async enqueue(tx, entries) {
      use(tx);
      let accepted = 0;
      for (const e of entries) {
        if (rows.size >= capacity) break;
        const id = next++;
        rows.set(id, { id, kind: e.kind, payload: structuredClone(e.payload), enqueuedAt: e.enqueuedAt ?? null, attempts: 0,
          nextAttemptAt: null, leasedUntil: null, deadReason: null });
        accepted += 1;
      }
      return accepted;
    },
    async claim(tx, { limit, now, leaseUntil }) {
      use(tx);
      const due = [...rows.values()].filter((r) => r.deadReason === null && (r.nextAttemptAt === null || r.nextAttemptAt <= now)
        && (r.leasedUntil === null || r.leasedUntil <= now)).sort((a, b) => a.id - b.id).slice(0, limit);
      for (const r of due) r.leasedUntil = leaseUntil;
      return due.map(copy);
    },
    async ack(tx, ids) { use(tx); for (const id of ids) rows.delete(id); },
    async retry(tx, items) {
      use(tx);
      for (const { id, nextAttemptAt } of items) {
        const r = rows.get(id);
        if (r) Object.assign(r, { attempts: r.attempts + 1, nextAttemptAt, leasedUntil: null });
      }
    },
    async deadLetter(tx, ids, reason) {
      use(tx);
      for (const id of ids) { const r = rows.get(id); if (r) Object.assign(r, { deadReason: reason, leasedUntil: null }); }
    },
    async stats(tx) {
      use(tx);
      const all = [...rows.values()];
      return { pending: all.filter((r) => r.deadReason === null).length, dead: all.filter((r) => r.deadReason !== null).length };
    },
    /** Test-only. */
    _rows: () => [...rows.values()].map(copy),
    _setDown(value) { down = Boolean(value); },
  };
}
