// Reference utility for DPDP control 13 Enable CRUD Logs (../../controls/13-enable-crud-logs.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its
// conventions name (clockSource, alertSink, redactionFilter, clientAddressResolver). Comments cite the control's R-IDs.

import { randomUUID } from "node:crypto";

// ---- 1. Canonical fields and closed lists (../../reference/conventions.md, owner 13) ------------------------------

/**
 * The closed eventType list, copied verbatim from conventions.md "Event types". Keep the two in sync: a new type is
 * added to conventions.md first, then here (R10).
 */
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
  "guardian.verify",
  "breach.notice.sent",
  "role.assign", "role.revoke", "config.change",
  "log.pipeline.gap",
]);
export const OUTCOMES = Object.freeze(["success", "failure", "denied"]);
export const ACTOR_TYPES = Object.freeze(["user", "staff", "service", "system"]);
/** The only actorId allowed with actorType "system": a write nobody could be named for (R14). */
export const UNATTRIBUTED = "unattributed";
/**
 * actorId for a request with no session on a public route (07's D3 list): a failed sign-in, recovery or token refresh,
 * a refused sign-up, and a rate-limit or CSRF refusal. Always actorType "user", never a success, never alerted. A real
 * unattributable write stays system.
 */
export const ANONYMOUS = "anonymous";
/** The events an anonymous actor may have with outcome failure or denied (data.create: the sign-up resource only). */
export const ANONYMOUS_EVENT_TYPES = Object.freeze(["auth.signin", "auth.recovery", "token.refresh", "data.create"]);
/** Any event may also be an anonymous `denied` with one of these failureCategory values (12, 10): a public refusal. */
export const ANONYMOUS_DENIAL_CATEGORIES = Object.freeze(["rate_limited", "csrf_*"]);
/** Default resourceType of the account record: the only one an anonymous data.create (a refused sign-up) may carry. */
export const ANONYMOUS_SIGNUP_RESOURCE = "account";

/** Every stored record has all twelve keys (R07). `eventId` and `at` are set by the recorder, never by the caller. */
export const CANONICAL_FIELDS = Object.freeze([
  "eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId",
  "purposeId", "requestId", "sourceAddress", "at",
]);
export const SERVER_FIELDS = Object.freeze(["eventId", "at"]);
/** Optional fields from conventions.md, none holding personal data. */
export const OPTIONAL_FIELDS = Object.freeze([
  "changedFields", "failureCategory", "priorFailures", "userAgent", "identifierHash", "exportManifestId",
  "oldRoles", "newRoles", "requestedBy", "rightsRequestId", "dataClasses", "endReason",
]);
/** Events that may carry endReason: why a session ended (09). */
export const SESSION_END_EVENT_TYPES = Object.freeze(["session.expire", "session.terminate", "auth.signout"]);
/** Events that may carry oldRoles, newRoles and requestedBy (07). */
export const ROLE_EVENT_TYPES = Object.freeze(["role.assign", "role.revoke"]);
/** List, search and export fields for D1: the filter (keys only by default), the row count and who was returned. */
export const LIST_FIELDS = Object.freeze(["filter", "rowCount", "subjectIds"]);
/** Events that return many records: they must carry LIST_FIELDS and subjectIds or an exportManifestId (R02, D1). */
export const LIST_EVENT_TYPES = Object.freeze(["data.list", "data.export"]);
/** resourceType of a change to audit settings: such a config.change raises an alert as well (R06). */
export const AUDIT_CONFIG_RESOURCE = "audit-config";
/** D2 default: single reads fail open (buffer and alert); every other event fails closed. */
export const FAIL_OPEN_EVENT_TYPES = Object.freeze(["data.read"]);

/** Free-text limits, in UTF-8 bytes (R11). */
export const LIMITS = Object.freeze({ userAgent: 256, filterValue: 128, filterKeys: 20, changedFields: 100, inlineSubjectIds: 100, roles: 50, dataClasses: 50 });

const CALLER_FIELDS = new Set([...CANONICAL_FIELDS.filter((f) => !SERVER_FIELDS.includes(f)), ...OPTIONAL_FIELDS, ...LIST_FIELDS]);
// Keys that carry a value rather than a reference. Named so the error says why, not just "unknown key" (R08, R09).
// Checked only after the allow-list, so the allowed oldRoles / newRoles pass and oldValue or newEmail do not.
const VALUE_KEY = /^(old|new|before|after|prev|previous|value|values|diff|changes|patch|data|payload|body|fields|email|phone|mobile|name|password|token|otp|secret)/i;
const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;                 // no spaces, no "@", no line breaks: opaque IDs only (see 08)
const FIELD_NAME = /^[A-Za-z_][A-Za-z0-9_.]{0,63}$/;
const TOKEN = /^[a-z][a-z0-9_.-]{0,63}$/;
const ROLE_ID = /^[a-z][a-z0-9_-]{0,63}$/;                    // the role id pattern of 07's catalogue
const ADDRESS = /^[0-9A-Fa-f:.]{2,45}$/;                       // IPv4 or IPv6 text, nothing else
const HASH = /^[A-Za-z0-9+/=_-]{16,128}$/;

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class AuditError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "AuditError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof AuditError && error.status < 500)
    return { status: error.status, body: { error: error.code, message: error.message } };
  if (error instanceof AuditError && error.code === "audit_unavailable")
    return { status: 503, body: { error: error.code, message: "The action was not carried out. Please try again." } };
  if (!(error instanceof AuditError) && Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The action was not carried out. Please try again." } };
}

const invalid = (message) => new AuditError(500, "invalid_audit_event", message);

// ---- 3. Free text (R11) ---------------------------------------------------------------------------------------

/**
 * Encode every control character (line breaks included, and U+2028/U+2029) as `\uXXXX`, so a value can never start
 * a new line in a log file or SIEM, then cut to `maxBytes` UTF-8 bytes on a character boundary.
 */
export function encodeText(value, maxBytes) {
  const encoded = String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\\]/g,
    (c) => (c === "\\" ? "\\\\" : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`));
  if (Buffer.byteLength(encoded, "utf8") <= maxBytes) return encoded;
  const mark = "...[cut]";
  let out = "";
  let bytes = 0;
  const room = maxBytes - mark.length;
  for (const ch of encoded) {
    const b = Buffer.byteLength(ch, "utf8");
    if (bytes + b > room) break;
    out += ch;
    bytes += b;
  }
  return out + mark;
}

// ---- 4. Validation (R07–R11, R14) -----------------------------------------------------------------------------

const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);
const nullableId = (event, f) => {
  const v = event[f];
  if (v === undefined || v === null) return null;
  if (!isId(v)) throw invalid(`${f} must be an opaque ID (letters, digits, . _ : -), not a name, email or free text`);
  return v;
};

/** The anonymous rule (R12): user, never a success, and an event a request with no session may have. */
function anonymousAllowed(event, signupResourceType) {
  if (event.actorType !== "user" || event.outcome === "success") return false;
  const c = event.failureCategory;
  if (event.outcome === "denied" && typeof c === "string"
      && ANONYMOUS_DENIAL_CATEGORIES.some((x) => (x.endsWith("*") ? c.startsWith(x.slice(0, -1)) && c.length > x.length - 1 : c === x)))
    return true;
  if (!ANONYMOUS_EVENT_TYPES.includes(event.eventType)) return false;
  return event.eventType !== "data.create" || event.resourceType === signupResourceType;
}

/**
 * Build the record from allow-listed keys only, so a spread request body cannot add fields or replace server-set
 * ones. Throws `invalid_audit_event` (500) for anything outside the canonical and optional fields.
 * @param {object} event  @param {{ requirePurposeId: boolean, redact: (s: string) => string, nonPersonalFilterKeys: Set<string> }} o
 */
export function buildRecord(event, { requirePurposeId = true, redact = (s) => s, nonPersonalFilterKeys = new Set(),
  signupResourceType = ANONYMOUS_SIGNUP_RESOURCE } = {}) {
  if (!event || typeof event !== "object" || Array.isArray(event)) throw invalid("event must be an object");
  for (const key of Object.keys(event)) {
    if (SERVER_FIELDS.includes(key)) throw invalid(`${key} is set by auditRecorder, never by the caller`);
    if (CALLER_FIELDS.has(key)) continue;
    if (VALUE_KEY.test(key)) throw invalid(`${key} looks like a field value: records hold field names and IDs only`);
    throw invalid(`unknown field ${key}: only the canonical and optional fields from conventions.md are allowed`);
  }
  const r = {};
  if (!EVENT_TYPES.includes(event.eventType)) throw invalid(`eventType ${String(event.eventType).slice(0, 40)} is not in the closed list`);
  r.eventType = event.eventType;
  if (!OUTCOMES.includes(event.outcome)) throw invalid("outcome must be success, failure or denied");
  r.outcome = event.outcome;
  if (!ACTOR_TYPES.includes(event.actorType)) throw invalid("actorType must be user, staff, service or system");
  if (!isId(event.actorId)) throw invalid("actorId must be an opaque ID from the server session or service credential");
  if ((event.actorType === "system") !== (event.actorId === UNATTRIBUTED))
    throw invalid(`actorType system is only for actorId "${UNATTRIBUTED}", and "${UNATTRIBUTED}" only for system`);
  if (event.actorId === ANONYMOUS && !anonymousAllowed(event, signupResourceType))
    throw invalid(`actorId "${ANONYMOUS}" is only for a failed or denied auth.signin, auth.recovery, token.refresh, or data.create of resourceType "${signupResourceType}" (sign-up), or a denied event with failureCategory rate_limited or csrf_*, by actorType user on a public route`);
  r.actorId = event.actorId;
  r.actorType = event.actorType;
  r.subjectId = nullableId(event, "subjectId");
  if (typeof event.resourceType !== "string" || !TOKEN.test(event.resourceType)) throw invalid("resourceType must be a short lowercase name");
  r.resourceType = event.resourceType;
  r.resourceId = nullableId(event, "resourceId");
  r.purposeId = nullableId(event, "purposeId");
  if (requirePurposeId && r.purposeId === null) throw invalid("purposeId is required on every record (D6)");
  r.requestId = nullableId(event, "requestId");
  const addr = event.sourceAddress ?? null;
  if (addr !== null && (typeof addr !== "string" || !ADDRESS.test(addr))) throw invalid("sourceAddress must be an IP address from clientAddressResolver");
  r.sourceAddress = addr;

  if (event.changedFields !== undefined) {                                                              // R08
    const cf = event.changedFields;
    if (!Array.isArray(cf) || cf.length > LIMITS.changedFields || !cf.every((f) => typeof f === "string" && FIELD_NAME.test(f)))
      throw invalid("changedFields must be a list of field names, never values");
    r.changedFields = [...new Set(cf)];
  }
  if (r.eventType === "data.update" && r.outcome === "success" && !r.changedFields?.length)
    throw invalid("a data.update record lists the names of the changed fields");
  if (event.failureCategory !== undefined && (typeof event.failureCategory !== "string" || !TOKEN.test(event.failureCategory)))
    throw invalid("failureCategory must be a short lowercase code (see 14)");
  if (r.outcome === "failure" && !event.failureCategory) throw invalid("an outcome of failure needs a failureCategory (see 14)");
  if (event.failureCategory !== undefined) r.failureCategory = event.failureCategory;
  if (event.priorFailures !== undefined) {
    if (!Number.isInteger(event.priorFailures) || event.priorFailures < 0) throw invalid("priorFailures must be a whole number");
    r.priorFailures = event.priorFailures;
  }
  if (event.userAgent !== undefined) r.userAgent = encodeText(redact(String(event.userAgent)), LIMITS.userAgent);   // R11
  if (event.identifierHash !== undefined) {
    if (typeof event.identifierHash !== "string" || !HASH.test(event.identifierHash)) throw invalid("identifierHash must come from identifierHasher");
    r.identifierHash = event.identifierHash;
  }
  if (event.exportManifestId !== undefined) r.exportManifestId = nullableId(event, "exportManifestId");
  // The 31 register id an action serves (17, 18, 19, 03). `requestId` stays the server's HTTP/trace request ID.
  if (event.rightsRequestId !== undefined) r.rightsRequestId = nullableId(event, "rightsRequestId");
  // The data classes (dataInventory ids) the action touched. 17 derives "last processed" per class from these
  // (processingLogFromAudit in ../erasure/); conventions.md lists which events count as processing.
  if (event.endReason !== undefined) {                                                                  // 09 R19
    if (!SESSION_END_EVENT_TYPES.includes(r.eventType)) throw invalid("endReason belongs on session.expire, session.terminate and auth.signout only");
    if (typeof event.endReason !== "string" || !TOKEN.test(event.endReason)) throw invalid("endReason must be a short lowercase code (see 09)");
    r.endReason = event.endReason;
  }
  if (event.dataClasses !== undefined) {
    const dc = event.dataClasses;
    if (!Array.isArray(dc) || dc.length > LIMITS.dataClasses || !dc.every(isId))
      throw invalid(`dataClasses must be a list of at most ${LIMITS.dataClasses} data class ids`);
    r.dataClasses = [...new Set(dc)];
  }
  for (const f of ["oldRoles", "newRoles"]) {                                                           // 07 R19
    if (event[f] === undefined) continue;
    const v = event[f];
    if (!ROLE_EVENT_TYPES.includes(r.eventType)) throw invalid(`${f} belongs on role.assign and role.revoke only`);
    if (!Array.isArray(v) || v.length > LIMITS.roles || !v.every((x) => typeof x === "string" && ROLE_ID.test(x)))
      throw invalid(`${f} must be a list of at most ${LIMITS.roles} role ids`);
    r[f] = [...new Set(v)];
  }
  if (event.requestedBy !== undefined) {
    if (!ROLE_EVENT_TYPES.includes(r.eventType)) throw invalid("requestedBy belongs on role.assign and role.revoke only");
    r.requestedBy = nullableId(event, "requestedBy");
  }

  const isList = LIST_EVENT_TYPES.includes(r.eventType) && r.outcome === "success";
  if (isList || event.filter !== undefined || event.rowCount !== undefined || event.subjectIds !== undefined) {  // R02, D1
    if (!LIST_EVENT_TYPES.includes(r.eventType)) throw invalid("filter, rowCount and subjectIds belong on data.list and data.export only");
    r.filter = buildFilter(event.filter, redact, nonPersonalFilterKeys);
    if (!Number.isInteger(event.rowCount) || event.rowCount < 0) throw invalid("a list or export carries rowCount");
    r.rowCount = event.rowCount;
    if (event.subjectIds !== undefined) {
      if (!Array.isArray(event.subjectIds) || !event.subjectIds.every(isId)) throw invalid("subjectIds must be opaque IDs");
      r.subjectIds = [...new Set(event.subjectIds)];
    }
    if (isList && r.subjectIds === undefined && !r.exportManifestId)
      throw invalid("a list or export carries the returned subjectIds or an exportManifestId (D1)");
  }
  return r;
}

/**
 * Filter keys are kept; values only for keys the team has listed as non-personal (status, courseId, a date range).
 * Any other value, such as a typed name or email in a search box, is a field value and is withheld (R09).
 */
function buildFilter(filter, redact, nonPersonal) {
  if (filter === undefined || filter === null) return {};
  if (typeof filter !== "object" || Array.isArray(filter)) throw invalid("filter must be an object of field name to value");
  const keys = Object.keys(filter);
  if (keys.length > LIMITS.filterKeys) throw invalid(`a filter holds at most ${LIMITS.filterKeys} fields`);
  const out = {};
  for (const k of keys) {
    if (!FIELD_NAME.test(k)) throw invalid("filter keys must be field names");
    const v = filter[k];
    if (!nonPersonal.has(k)) out[k] = "[withheld]";
    else if (v === null || typeof v === "boolean" || typeof v === "number") out[k] = v;
    else out[k] = encodeText(redact(String(v)), LIMITS.filterValue);
  }
  return out;
}

// ---- 5. auditRecorder (R07–R11, R14, R16) ---------------------------------------------------------------------

/**
 * Storage adapter: append-only. It has no update or delete method, on purpose (R15).
 * @typedef {Object} AuditAdapter
 * @property {(tx: any, record: object) => Promise<object>|object} insert  INSERT only. `tx` is the caller's
 *           transaction for write(tx, event), or undefined for write(event)
 * @property {(tx: any, manifest: { exportManifestId: string, subjectIds: string[], at: string }) => any} [insertManifest]
 * @property {(exportManifestId: string) => Promise<{ subjectIds: string[] }|null>|object|null} [manifest]
 */

/**
 * @param {{ adapter: AuditAdapter, clockSource: { now(): Date }, alertSink: { raise(name: string, details?: object): any },
 *           redactionFilter?: { text(s: string): string }, idFactory?: () => string, failurePolicy?: "mixed"|"closed"|"open",
 *           requirePurposeId?: boolean, nonPersonalFilterKeys?: string[], maxBuffer?: number }} deps
 */
export function createAuditRecorder({
  adapter, clockSource, alertSink, redactionFilter, idFactory = randomUUID,
  failurePolicy = "mixed", requirePurposeId = true, nonPersonalFilterKeys = [], maxBuffer = 1000,
  signupResourceType = ANONYMOUS_SIGNUP_RESOURCE,
}) {
  if (!adapter?.insert || !clockSource || !alertSink) throw new Error("auditRecorder needs adapter, clockSource and alertSink");
  if (!["mixed", "closed", "open"].includes(failurePolicy)) throw new Error("failurePolicy must be mixed, closed or open (D2)");
  const opts = {
    requirePurposeId,
    signupResourceType,
    redact: redactionFilter ? (s) => String(redactionFilter.text(s)) : (s) => s,
    nonPersonalFilterKeys: new Set(nonPersonalFilterKeys),
  };
  const buffer = [];
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* the alert path must not hide the original failure */ } };

  /** D2: "closed" refuses the action, "open" buffers the record and lets the action go on. */
  function modeFor(eventType, inTx, onFailure) {
    if (inTx || onFailure === "closed") return "closed";        // inside a transaction a failed insert aborts it anyway
    if (failurePolicy !== "mixed") return failurePolicy;
    return FAIL_OPEN_EVENT_TYPES.includes(eventType) ? "open" : "closed";
  }

  function now() {
    const d = clockSource.now();
    if (!(d instanceof Date) || Number.isNaN(d.getTime())) throw invalid("clockSource.now() must return a valid Date");
    return d.toISOString();                                     // UTC with milliseconds
  }

  /** `write(event, options?)` or `write(tx, event, options?)`. Returns `{ status: "written" | "buffered", record }`. */
  async function write(a, b, c) {
    const inTx = b !== null && typeof b === "object" && "eventType" in b;
    const [tx, event, options] = inTx ? [a, b, c ?? {}] : [undefined, a, b ?? {}];
    let record;
    try {
      const fields = buildRecord(event, opts);
      record = { eventId: String(idFactory()), ...fields, at: now() };
      if (!isId(record.eventId)) throw invalid("idFactory must return an opaque ID");
    } catch (error) {
      await alert("audit-write-failed", { reason: "invalid_event", eventType: EVENT_TYPES.includes(event?.eventType) ? event.eventType : null });
      throw error;                                              // a bad event is a bug: never silently dropped
    }
    const ordered = Object.freeze(Object.fromEntries([...CANONICAL_FIELDS, ...OPTIONAL_FIELDS, ...LIST_FIELDS]
      .filter((f) => f in record).map((f) => [f, record[f]])));
    if (ordered.actorType === "system")                                                                  // R14
      await alert("audit-unattributed-write", { eventId: ordered.eventId, eventType: ordered.eventType, requestId: ordered.requestId });
    if (ordered.eventType === "config.change" && ordered.resourceType === AUDIT_CONFIG_RESOURCE)        // R06
      await alert("audit-config-changed", { eventId: ordered.eventId, actorId: ordered.actorId, requestId: ordered.requestId });

    let toStore = ordered;
    try {
      if (ordered.subjectIds && ordered.subjectIds.length > LIMITS.inlineSubjectIds) {                   // D1 manifest
        if (!adapter.insertManifest) throw invalid(`more than ${LIMITS.inlineSubjectIds} subjectIds needs adapter.insertManifest`);
        const exportManifestId = String(idFactory());
        await adapter.insertManifest(tx, { exportManifestId, subjectIds: ordered.subjectIds, at: ordered.at });
        const { subjectIds, ...rest } = ordered;
        toStore = Object.freeze({ ...rest, exportManifestId });
      }
      await adapter.insert(tx, toStore);
      return { status: "written", record: toStore };
    } catch (error) {
      const mode = modeFor(ordered.eventType, inTx, options.onFailure);                                  // R16
      const base = { eventId: ordered.eventId, eventType: ordered.eventType, requestId: ordered.requestId, mode };
      if (mode === "closed") {
        await alert("audit-write-failed", { ...base, reason: "store_unavailable" });
        throw new AuditError(503, "audit_unavailable", "the audit record could not be written, so the action was refused");
      }
      if (buffer.length >= maxBuffer) {
        await alert("audit-record-lost", { ...base, reason: "buffer_full" });
        return { status: "lost", record: toStore };
      }
      buffer.push(toStore);
      await alert("audit-write-failed", { ...base, reason: "store_unavailable", buffered: buffer.length });
      return { status: "buffered", record: toStore };
    }
  }

  return {
    write,
    /** Retry buffered records in order (run on a timer and at shutdown). Stops at the first failure. */
    async flush() {
      let written = 0;
      while (buffer.length) {
        try { await adapter.insert(undefined, buffer[0]); } catch { break; }
        buffer.shift();
        written += 1;
      }
      return { written, pending: buffer.length };
    },
    pending: () => buffer.length,
    /** The subjectIds behind an exportManifestId (for 30's affected-set query). */
    async resolveManifest(exportManifestId) {
      if (!adapter.manifest) throw new Error("adapter.manifest is not implemented");
      return (await adapter.manifest(exportManifestId))?.subjectIds ?? null;
    },
  };
}

// ---- 6. auditContext (R12–R14, D4) ----------------------------------------------------------------------------

const SESSION_ACTOR_TYPES = ["user", "staff", "service"];
const CONTEXT_FIELDS = ["actorId", "actorType", "requestId", "sourceAddress"];

/**
 * Builds the actor part of every record from server-side facts only: the session the server holds, the address from
 * clientAddressResolver and the request ID the server assigned. Never reads the request body or headers.
 * @param {{ clientAddressResolver: { resolve(req: any): string|null|undefined }, sessionOf?: (req: any) => any,
 *           requestIdOf?: (req: any) => string|undefined, idFactory?: () => string }} deps
 */
export function createAuditContext({
  clientAddressResolver, sessionOf = (req) => req?.session, requestIdOf = (req) => req?.requestId, idFactory = randomUUID,
}) {
  if (!clientAddressResolver?.resolve) throw new Error("auditContext needs clientAddressResolver");
  const freeze = (c) => Object.freeze(Object.fromEntries(CONTEXT_FIELDS.map((f) => [f, c[f] ?? null])));

  return {
    /**
     * No session, or a session with no actor: system / unattributed, which auditRecorder alerts on (R14). With
     * `{ publicRoute: true }`, for a route on 07's D3 list (sign-in, recovery, sign-up), no session gives user /
     * anonymous instead, which is not alerted.
     */
    fromRequest(req, { publicRoute = false } = {}) {
      const session = sessionOf(req);
      const ok = session && isId(session.actorId) && session.actorId !== ANONYMOUS && SESSION_ACTOR_TYPES.includes(session.actorType);
      const requestId = requestIdOf(req);
      return freeze({
        actorId: ok ? session.actorId : publicRoute ? ANONYMOUS : UNATTRIBUTED,                          // R12
        actorType: ok ? session.actorType : publicRoute ? "user" : "system",
        requestId: isId(requestId) ? requestId : String(idFactory()),
        sourceAddress: clientAddressResolver.resolve(req) ?? null,                                       // R13
      });
    },
    /** A scheduled job, import or script: actorType service under its own ID, linked to the originating request (D4). */
    forJob(serviceId, origin = {}) {
      if (!isId(serviceId)) throw invalid("a job needs its own service ID (see 08)");
      return freeze({ actorId: serviceId, actorType: "service", requestId: isId(origin.requestId) ? origin.requestId : String(idFactory()), sourceAddress: null });
    },
    /** Plain object to put on a queue message, so a later step keeps the originating actorId and requestId. */
    carry: (ctx) => ({ ...freeze(ctx) }),
    /** Read a carried context back, re-checking every field. Use only on messages your own server enqueued. */
    resume(carried) {
      const c = freeze(carried ?? {});
      if (!isId(c.actorId) || !ACTOR_TYPES.includes(c.actorType) || !isId(c.requestId)) throw invalid("carried audit context is incomplete");
      if ((c.actorType === "system") !== (c.actorId === UNATTRIBUTED)) throw invalid("carried audit context has a bad actor");
      return c;
    },
  };
}

// ---- 7. In-memory adapter -------------------------------------------------------------------------------------

/** In-memory adapter: for tests and demos, and the readable reference for a real one. Insert only. */
export function createMemoryAdapter() {
  const rows = [];
  const manifests = new Map();
  let down = false;
  const check = () => { if (down) throw new Error("simulated audit store outage"); };
  return {
    async insert(_tx, record) { check(); rows.push(Object.freeze({ ...record })); return { ...record }; },
    async insertManifest(_tx, m) { check(); manifests.set(m.exportManifestId, Object.freeze({ ...m, subjectIds: [...m.subjectIds] })); },
    async manifest(id) { return manifests.get(id) ?? null; },
    /** Test-only: every stored record, oldest first. */
    records: () => rows.map((r) => ({ ...r })),
    /** Test-only: simulate the store being down or back. */
    _setDown(value) { down = value; },
  };
}
