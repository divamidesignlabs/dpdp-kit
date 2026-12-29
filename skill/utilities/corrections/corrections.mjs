// Reference utility for DPDP control 18 Allow User Corrections (../../controls/18-allow-user-corrections.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (authorizationGuard, auditRecorder, requestRegister, notifier, ...). Comments cite the control's R-IDs.

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, randomUUID } from "node:crypto";

// ---- 1. Constants (control 18, sections 4 and 6) ----------------------------------------------------------------

/** D1: "direct" is applied at once; "review" becomes a request a reviewer decides. */
export const ROUTES = Object.freeze(["direct", "review"]);
/** What a history entry records. "complete" is set by the server when the field was empty (s.12(2)). */
export const KINDS = Object.freeze(["correct", "complete", "update"]);
/** The only reasons to decline (R03): review found the data already accurate, complete or current. */
export const DECLINE_REASONS = Object.freeze(["data_accurate", "data_complete", "data_current"]);
export const PENDING_STATES = Object.freeze(["pending", "applied", "partly_applied", "declined"]);
/** Catalogue permissions (07). `request` is self-service; `review` and `history` belong to the reviewer role. */
export const PERMISSIONS = Object.freeze({ request: "correction:request", review: "correction:review", history: "correction:history" });
/**
 * identityVerifier `strength` values this control uses: D3 sign-in details (`verify({ subjectId, strength:
 * "contact-change", proof })`, called here) and D7 staff acting for a person (`assisted`, run by 31's
 * `requestRegister.verify` on a row opened on the assisted channel, never here).
 */
export const VERIFY_METHODS = Object.freeze({ contactChange: "contact-change", assisted: "assisted" });
/** 31's channel for a request staff file for a person: the register checks it at the `assisted` strength. */
export const ASSISTED_CHANNEL = "assisted";
/** erasureQueue trigger for D5 evidence uploads once the request is decided: their purpose has ended (17). */
export const EVIDENCE_TRIGGER = "purpose_end";
export const TEMPLATES = Object.freeze({
  received: "correction.received", done: "correction.done", partly: "correction.partly", declined: "correction.declined",
});
export const ALERTS = Object.freeze({ undecryptable: "correction-history-undecryptable", propagation: "correction-propagation-failed" });
/** Size limits, in UTF-8 bytes where they apply to text. */
export const LIMITS = Object.freeze({ changes: 20, valueBytes: 1024, textBytes: 500, evidenceRefs: 10 });
/** Shown in place of a history value that cannot be decrypted: never an empty value (R11). */
export const UNREADABLE = Object.freeze({ unreadable: true });

const FIELD = /^[A-Za-z_][A-Za-z0-9_.]{0,63}$/;       // the audit recorder's changedFields pattern
const OPAQUE = /^[A-Za-z0-9._:-]{1,128}$/;           // the audit recorder's opaque ID pattern
const TOKEN = /^[a-z][a-z0-9_-]{0,31}$/;
const RULE_KEYS = ["classId", "route", "validate", "keyId", "reviewersNeeded", "editable", "signIn", "evidence", "sourceOwner", "maxBytes"];
const isPlain = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const isEmpty = (v) => v === null || v === undefined || v === "";
const unique = (xs) => [...new Set(xs)];

// ---- 2. Errors --------------------------------------------------------------------------------------------------

export class CorrectionError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "CorrectionError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof CorrectionError && error.status < 500) return { status: error.status, body: { error: error.code, message: error.message } };
  if (!(error instanceof CorrectionError) && Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  if (error?.status === 503)          // the audit store is down (13 D2): nothing was changed, the person may retry
    return { status: 503, body: { error: "unavailable", message: "The change was not saved. Please try again." } };
  return { status: 500, body: { error: "internal_error", message: "The change was not saved. Please try again." } };
}

const refuse = (status, code, message) => new CorrectionError(status, code, message);

// ---- 3. Field rules (correctionFieldRules: D1, D2, D4, D5, D6) ------------------------------------------------

/**
 * Validate and freeze `correctionFieldRules` against `dataInventory` (27). Every field of a correctable class must have
 * a rule. Every other inventory field gets an automatic rule: review, not editable here, corrected by its source owner,
 * so no personal data can be refused for lack of a route (R04). A rule for a field the inventory does not list is
 * refused, so the allow-list stays the inventory's (R09).
 * @param options `correctableClasses`: the classes whose every field needs a written rule (default: the classes the
 *   rules name). `defaultKeyId`: the secretStore key for automatic rules (default: the rules' key, when they use one).
 *   `sourceOwners`: `{ [classId]: owner }` for automatic rules. A field name that is not an identifier (a log line, a
 *   free-text description) is allowed in a class that is not correctable; it gets no rule and cannot be requested by name.
 */
export function loadFieldRules(rules, dataInventory, options = {}) {
  const bad = (msg) => { throw new Error(`correctionFieldRules: ${msg}`); };
  if (!isPlain(rules)) bad("must be an object of field name to rule");
  if (!isPlain(options)) bad("options must be an object");
  const classes = new Set(dataInventory.classes());
  const out = new Map();
  for (const [field, r] of Object.entries(rules)) {
    if (!FIELD.test(field)) bad(`bad field name "${field}"`);
    if (!isPlain(r)) bad(`${field}: rule must be an object`);
    for (const k of Object.keys(r)) if (!RULE_KEYS.includes(k)) bad(`${field}: unknown key ${k}`);
    if (!classes.has(r.classId)) bad(`${field}: classId ${r.classId} is not in dataInventory`);
    const stores = unique(dataInventory.byClass(r.classId).filter((row) => row.fields.includes(field)).map((row) => row.store.name));
    if (!stores.length) bad(`${field}: dataInventory lists no store holding it under ${r.classId}`);
    if (!ROUTES.includes(r.route)) bad(`${field}: route must be direct or review (D1)`);
    if (typeof r.validate !== "function") bad(`${field}: validate(value) must be a function returning the clean value`);
    if (typeof r.keyId !== "string" || !OPAQUE.test(r.keyId)) bad(`${field}: keyId must name a secretStore key (D6, see 26)`);
    const reviewersNeeded = r.reviewersNeeded ?? 1;
    if (![1, 2].includes(reviewersNeeded)) bad(`${field}: reviewersNeeded must be 1 or 2 (D4)`);
    const editable = r.editable !== false;
    if (r.route === "direct" && (!editable || reviewersNeeded > 1 || r.evidence))
      bad(`${field}: a field the app cannot edit, or one needing two reviewers or evidence, goes by review (D2, D4, D5)`);
    const maxBytes = r.maxBytes ?? LIMITS.valueBytes;
    if (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > LIMITS.valueBytes) bad(`${field}: maxBytes must be 1..${LIMITS.valueBytes}`);
    out.set(field, Object.freeze({
      field, classId: r.classId, route: r.route, validate: r.validate, keyId: r.keyId, reviewersNeeded, editable,
      signIn: r.signIn === true, evidence: r.evidence === true, sourceOwner: r.sourceOwner ?? null, maxBytes, stores: Object.freeze(stores),
    }));
  }
  const named = new Set([...out.values()].map((r) => r.classId));
  const correctable = new Set(options.correctableClasses ?? named);
  for (const c of correctable) if (!classes.has(c)) bad(`correctableClasses: ${c} is not in dataInventory`);
  const missing = unique(dataInventory.list().filter((row) => correctable.has(row.class))
    .flatMap((row) => row.fields.filter((f) => out.get(f)?.classId !== row.class).map((f) => `${row.class}/${f}`)));
  if (missing.length) bad(`dataInventory fields with no rule (route them to review, D2): ${missing.join(", ")}`);
  // Automatic rules for every other class: review, editable false, so the reviewer records a correction made at the source.
  const auto = dataInventory.list().filter((row) => !correctable.has(row.class))
    .flatMap((row) => row.fields.filter((f) => FIELD.test(f) && !out.has(f)).map((f) => [f, row.class]));
  if (auto.length) {
    const ruleKeys = unique([...out.values()].map((r) => r.keyId));
    const keyId = options.defaultKeyId ?? (ruleKeys.length === 1 ? ruleKeys[0] : undefined);
    if (typeof keyId !== "string" || !OPAQUE.test(keyId)) bad("options.defaultKeyId must name a secretStore key for the automatic rules (D6)");
    const owners = options.sourceOwners ?? {};
    for (const [field, classId] of auto) {
      if (out.has(field)) continue;                     // the same name in two classes: the first class routes it
      const stores = unique(dataInventory.byClass(classId).filter((row) => row.fields.includes(field)).map((row) => row.store.name));
      out.set(field, Object.freeze({
        field, classId, route: "review", validate: (v) => v, keyId, reviewersNeeded: 1, editable: false, signIn: false, evidence: false,
        sourceOwner: typeof owners[classId] === "string" ? owners[classId] : null, maxBytes: LIMITS.valueBytes, stores: Object.freeze(stores),
        automatic: true,
      }));
    }
  }
  return Object.freeze({ get: (field) => out.get(field) ?? null, fields: () => [...out.keys()] });
}

// ---- 4. Encrypted values (D6) -----------------------------------------------------------------------------------
// AES-256-GCM. The key is derived with HKDF from the secret named by the rule's keyId (26); it never enters the
// database. The additional data binds a value to its person, field, request and time, so a stored value cannot be
// moved to another row without failing to decrypt.

/** Strength of a secret in bytes: a Buffer's length, a hex string's decoded length, otherwise the UTF-8 length. */
export function keyBytes(key) {
  if (Buffer.isBuffer(key) || key instanceof Uint8Array) return key.length;
  if (typeof key !== "string") return 0;
  return /^(?:[0-9a-fA-F]{2})+$/.test(key) ? key.length / 2 : Buffer.byteLength(key, "utf8");
}

function deriveKey(raw, keyId) {
  if (keyBytes(raw) < 32) throw new Error(`secret ${keyId} must be at least 32 bytes (64 hex characters)`);
  const material = typeof raw === "string" ? Buffer.from(raw, /^(?:[0-9a-fA-F]{2})+$/.test(raw) ? "hex" : "utf8") : Buffer.from(raw);
  return Buffer.from(hkdfSync("sha256", material, Buffer.alloc(0), "dpdp-kit corrections v1", 32));
}

function seal(key, value, aad) {
  if (isEmpty(value)) return null;
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv).setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
  return `v1:${Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url")}`;
}

function open(key, sealed, aad) {
  if (typeof sealed !== "string" || !sealed.startsWith("v1:")) throw new Error("not a sealed value");
  const b = Buffer.from(sealed.slice(3), "base64url");
  const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12)).setAAD(Buffer.from(aad, "utf8"));
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8"));
}

const aadOf = (...parts) => parts.map((p) => String(p ?? "")).join("\n");

// ---- 5. Request parsing (R05, R09, R17) -------------------------------------------------------------------------

/** Copy only `field`, `value` and `kind` of each change, after the allow-list and the rule's validation (R09). */
export function parseChanges(body, fieldRules) {
  const raw = body?.changes;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > LIMITS.changes)
    throw refuse(400, "no_changes", `send between 1 and ${LIMITS.changes} changes`);
  const seen = new Set();
  return raw.map((c) => {
    const rule = typeof c?.field === "string" ? fieldRules.get(c.field) : null;
    if (!rule) throw refuse(400, "unknown_field", "one of the fields cannot be changed here");    // never echo client input
    if (seen.has(rule.field)) throw refuse(400, "duplicate_field", "each field may appear once");
    seen.add(rule.field);
    if (isEmpty(c.value)) throw refuse(400, "empty_value", "to remove data, make an erasure request (see 17)");
    if (!["string", "number", "boolean"].includes(typeof c.value) || Buffer.byteLength(String(c.value), "utf8") > rule.maxBytes)
      throw refuse(400, "invalid_value", `the value for ${rule.field} is not valid`);
    let value;
    try { value = rule.validate(c.value); } catch { value = undefined; }
    if (isEmpty(value)) throw refuse(400, "invalid_value", `the value for ${rule.field} is not valid`);
    return { field: rule.field, value, kind: c.kind === "update" ? "update" : "correct" };
  });
}

function text(value, name) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || Buffer.byteLength(value, "utf8") > LIMITS.textBytes)
    throw refuse(400, `bad_${name}`, `${name} must be text of at most ${LIMITS.textBytes} bytes`);
  return value;
}

function evidenceRefs(value) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.length > LIMITS.evidenceRefs || !value.every((v) => typeof v === "string" && OPAQUE.test(v)))
    throw refuse(400, "bad_evidence", "evidence must be a list of upload IDs");
  return unique(value);
}

/** A reviewer's decision: approve (optionally declining some fields) or decline, always with a reason code (R03). */
export function parseDecision(body) {
  const code = (c) => { if (!DECLINE_REASONS.includes(c)) throw refuse(400, "bad_reason_code", `a decline needs one of ${DECLINE_REASONS.join(", ")}`); return c; };
  const note = text(body?.note, "note");
  if (body?.decision === "decline") return { approve: false, reasonCode: code(body.reasonCode), note, declineFields: {} };
  if (body?.decision !== "approve") throw refuse(400, "bad_decision", "decision must be approve or decline");
  const declineFields = {};
  if (body.declineFields !== undefined) {
    if (!isPlain(body.declineFields)) throw refuse(400, "bad_decision", "declineFields maps a field to a reason code");
    for (const [f, c] of Object.entries(body.declineFields)) declineFields[f] = code(c);
  }
  return { approve: true, reasonCode: null, note, declineFields };
}

// ---- 6. Corrections service (R01–R17) ---------------------------------------------------------------------------

/**
 * @param {object} deps  bindings from .dpdp-kit/project-bindings.md; see corrections.d.mts `CorrectionDeps`
 * @param {object} options  `purposeId` (required), `allowAssisted` (D7), `historyValues` (D6), `propagateTo` (D8),
 *                          `evidenceClassId` (D5)
 */
export function createCorrections(deps, options = {}) {
  const {
    correctionFieldRules: rules, correctionStore: store, authorizationGuard: guard, auditRecorder, requestRegister, notifier,
    contactSource, clockSource, secretStore, alertSink, rateLimiter, recipientRegister, disclosureLog, processorNotifier,
    identityVerifier, erasureQueue, fieldCipher,
  } = deps ?? {};
  const { purposeId, allowAssisted = true, historyValues = "encrypted", propagateTo = "all", evidenceClassId,
    channel: defaultChannel = "in-app", resourceType = "correction" } = options;
  const directPurposeId = options.directPurposeId ?? purposeId;
  const required = { correctionFieldRules: rules, correctionStore: store, authorizationGuard: guard, auditRecorder, requestRegister,
    notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter };
  for (const [name, v] of Object.entries(required)) if (!v) throw new Error(`corrections needs ${name}`);
  if (typeof purposeId !== "string" || !OPAQUE.test(purposeId)) throw new Error("corrections needs options.purposeId: the purposeRegister id rights requests are handled under");
  if (typeof directPurposeId !== "string" || !OPAQUE.test(directPurposeId)) throw new Error("options.directPurposeId must be a purposeRegister id");
  if (typeof resourceType !== "string" || !TOKEN.test(resourceType)) throw new Error("options.resourceType must be a short lowercase token");
  if (typeof defaultChannel !== "string" || !TOKEN.test(defaultChannel)) throw new Error("options.channel must be one of 31's D3 intake channels");
  if (!["encrypted", "none"].includes(historyValues)) throw new Error("historyValues must be encrypted or none (D6)");
  if (!["all", "internal"].includes(propagateTo)) throw new Error("propagateTo must be all or internal (D8)");
  if (propagateTo === "all" && (!recipientRegister || !processorNotifier)) throw new Error("D8 'all' needs recipientRegister and processorNotifier");
  const ruleList = rules.fields().map((f) => rules.get(f));
  if (ruleList.some((r) => r.signIn) && !identityVerifier) throw new Error("D3 needs identityVerifier");
  if (allowAssisted && typeof requestRegister.verify !== "function")
    throw new Error("D7 needs requestRegister.verify: 31 checks the person at the assisted strength");
  if (ruleList.some((r) => r.evidence) && (!erasureQueue || !evidenceClassId)) throw new Error("D5 evidence needs erasureQueue and options.evidenceClassId");
  if (fieldCipher && (typeof fieldCipher.seal !== "function" || typeof fieldCipher.isHighRisk !== "function"))
    throw new Error("fieldCipher must be 05's createFieldCipher(...) (seal, isHighRisk)");

  const now = () => clockSource.now().toISOString();
  const traceOf = (s) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => s[f] != null).map((f) => [f, s[f]]));
  const actorOf = (s) => ({ id: s.actorId, type: s.actorType });
  const keys = async (keyIds) => {
    const out = new Map();
    for (const id of unique(keyIds)) {
      const raw = await secretStore.read(id);
      if (!raw) throw new Error(`secret ${id} is missing: corrections cannot be stored or read`);
      out.set(id, deriveKey(raw, id));
    }
    return out;
  };
  const requireSession = (s, needSubject) => {
    if (!s?.actorId || (needSubject && !s.subjectId)) throw refuse(401, "unauthenticated", "sign in first");
  };
  /**
   * D3: identityVerifier.verify at `contact-change`; it must confirm this person. `proof` is `{ field, value, codes,
   * requestId?, sourceAddress? }`: `codes` is the body's `proof` (the codes sent to the current and the new contact),
   * passed on as given and never stored.
   */
  const verifyContactChange = async (subjectId, proof) => {
    const res = await identityVerifier.verify({ subjectId, strength: VERIFY_METHODS.contactChange, proof });
    if (res?.verified !== true || (res.subjectId ?? subjectId) !== subjectId) throw refuse(403, "verification_required", "confirm identity first");
  };
  const audit = (tx, e) => auditRecorder.write(tx, { purposeId, ...e });

  /** History keys for `fields`, read from secretStore BEFORE a transaction opens (never inside it: rule 9). */
  const historyKeys = (fields) => (historyValues === "encrypted" ? keys(fields.map((f) => rules.get(f).keyId)) : null);

  /**
   * 05: a new value for a high-risk field is sealed with `fieldCipher` BEFORE the transaction opens (it reads
   * secretStore: rule 9). Returns `store \0 field` -> the sealed value that `writeValue` stores in that copy.
   */
  const copyKey = (name, field) => `${name}\u0000${field}`;
  const sealHighRisk = async (subjectId, items) => {
    const out = new Map();
    if (!fieldCipher) return out;
    for (const it of items)
      for (const name of rules.get(it.field).stores)
        if (fieldCipher.isHighRisk(name, it.field))
          out.set(copyKey(name, it.field), (await fieldCipher.seal({ store: name, subjectId }, { [it.field]: it.value }))[it.field]);
    return out;
  };

  /**
   * Value, every inventory copy, history and the data.update event in the caller's transaction (R11, R12, R13). A field
   * the app cannot edit (D2, `editable: false`) is corrected at the source by its owner: it gets a history entry, and
   * no write and no data.update field here. Returns the fields corrected at the source. `k`: the history keys,
   * already read (`historyKeys`), so nothing but the store and the recorder runs inside the transaction.
   */
  async function writeChanges(tx, { subjectId, requestId, items, requesterId, requesterType, reviewerIds, reason, actorId, actorType, trace, k, sealed }) {
    const at = now();
    if (historyValues === "encrypted" && items.some((i) => !k?.has(rules.get(i.field).keyId))) throw new Error("history keys must be read before the transaction");
    const atSource = [];
    for (const it of items) {
      const rule = rules.get(it.field);
      const old = await store.readValue(tx, subjectId, it.field);
      if (rule.editable) for (const name of rule.stores) {
        const sealedValue = sealed?.get(copyKey(name, it.field));
        if (fieldCipher?.isHighRisk(name, it.field) && sealedValue === undefined) throw new Error("05 high-risk values must be sealed before the transaction");
        await store.writeValue(tx, { store: name, subjectId, field: it.field, value: sealedValue === undefined ? it.value : sealedValue });
      } else atSource.push(it.field);
      const aad = aadOf(subjectId, it.field, requestId, at);
      await store.appendHistory(tx, {
        requestId, subjectId, field: it.field, kind: isEmpty(old) ? "complete" : it.kind,
        oldValue: k ? seal(k.get(rule.keyId), old, aad) : null, newValue: k ? seal(k.get(rule.keyId), it.value, aad) : null,
        keyId: k ? rule.keyId : null, reason, requesterId, requesterType, reviewerIds, at,
      });
    }
    const written = items.map((i) => i.field).filter((f) => !atSource.includes(f));
    if (written.length)
      await audit(tx, { eventType: "data.update", outcome: "success", actorId, actorType, subjectId, resourceType,
        purposeId: requestId ? purposeId : directPurposeId,                                               // a plain edit: its own purpose
        ...(requestId ? { resourceId: requestId, rightsRequestId: requestId } : {}),                      // the 31 row it serves
        changedFields: written, ...trace });                                                              // names, never values
    return atSource;
  }

  /**
   * Pass a correction to every recipient that received the field's data class (R13, D8): from `disclosureLog` when
   * bound, otherwise every recipient registered for the class. `processorNotifier.correct` gets field names and class
   * ids; the host sends the current values. Each result is recorded with its `noticeId`; a failure alerts, and the
   * host's retry job calls `propagate` again with the recorded fields and `batchId`, so the recipient sees the same
   * `noticeId` and can ignore a repeat (`retryPropagations` does this for every failed row, one recipient at a time).
   */
  async function propagate(subjectId, fields, { requestId = null, batchId = requestId ?? randomUUID(), recipientIds: only } = {}) {
    if (propagateTo !== "all") return [];
    const classIds = unique(fields.map((f) => rules.get(f).classId));
    const found = disclosureLog
      ? unique((await disclosureLog.forSubject(subjectId)).filter((r) => (r.dataClasses ?? []).some((c) => classIds.includes(c))).map((r) => r.recipientId))
      : unique(classIds.flatMap((c) => recipientRegister.list({ dataClasses: c }).map((r) => r.id)));
    const recipientIds = only ? found.filter((r) => only.includes(r)) : found;
    const results = [];
    for (const recipientId of recipientIds) {
      const recipient = recipientRegister.get(recipientId);
      const noticeId = `${batchId}:${recipientId}`;
      let status = "failed";
      let reason = recipient ? "not_confirmed" : "unknown_recipient";
      let ref = null;
      if (recipient) {
        try {
          const receipt = await processorNotifier.correct(recipientId, {
            subjectId, classIds: classIds.filter((c) => recipient.dataClasses.includes(c)), fields, requestId, noticeId });
          if (receipt?.confirmed === true) {                                                             // { confirmed, ref? }
            status = "confirmed";
            ref = typeof receipt.ref === "string" ? receipt.ref : null;
          }
        } catch { reason = "send_failed"; }                                                              // transport error
      }
      if (status === "failed") await alertSink.raise(ALERTS.propagation, { requestId, recipientId, noticeId, reason });
      await store.recordPropagation({ requestId, batchId, noticeId, subjectId, recipientId, fields, status, ref, at: now() });
      results.push({ recipientId, status });
    }
    return results;
  }

  async function openRequest(session, registerCtx, channel) {
    const limit = await rateLimiter.consume("rights-request", session.subjectId);                        // R08: numbers from 12
    if (limit?.allowed === false) throw refuse(429, "too_many_requests", "too many requests; try again later");   // a thrown 429 also refuses
    return requestRegister.open({ type: "correction", subjectId: session.subjectId, channel }, registerCtx);   // R16: once; 31 audits it
  }

  /**
   * A person (or staff for them, D7) asks to correct, complete or update fields. Direct fields are applied now;
   * review fields become one pending request (R04: never refused at intake).
   * @param session the server-side session; `subjectId` is the person whose data changes, never from the body
   * @param body `{ changes: [{ field, value, kind? }], reason?, evidenceRefs?, proof? }`; nothing else is read. `proof`:
   *             the D3 codes for a sign-in detail, passed to identityVerifier and never stored
   * `ctx.channel` must be one of 31's D3 intake channels (default `options.channel`, "in-app").
   * @param ctx `{ rightsRequestId?, channel?, proof? }`: the requestId when 31 already opened the row; for staff acting
   *            for the person (D7), the identity proof they collected, which 31's requestRegister.verify checks at the
   *            `assisted` strength and never stores
   */
  async function submit(session, body, ctx = {}) {
    requireSession(session, true);
    const { subjectId, actorId } = session;
    const trace = traceOf(session);
    const decision = await guard.require(actorOf(session), PERMISSIONS.request, subjectId, { ...trace, purposeId });   // R05
    const actorType = decision?.actorType ?? session.actorType;
    const registerCtx = { actorId, actorType, ...trace };                                                // 31 writes request.* events
    const reason = text(body?.reason, "reason");
    const assisted = actorId !== subjectId;
    if (assisted) {                                                                                       // R06, D7
      if (!allowAssisted || actorType !== "staff") throw refuse(403, "assist_not_allowed", "only the person, or staff after an identity check, may ask");
      if (!reason) throw refuse(400, "reason_required", "staff acting for a person must record a reason");
    }
    const changes = parseChanges(body, rules);                                                            // R09
    for (const c of changes)                                                                              // R07, D3
      if (rules.get(c.field).signIn) await verifyContactChange(subjectId, { field: c.field, value: c.value, codes: body?.proof ?? null, ...trace });
    const evidence = evidenceRefs(body?.evidenceRefs);
    if (changes.some((c) => rules.get(c.field).evidence) && !evidence.length) throw refuse(400, "evidence_required", "this change needs a supporting document");
    const given = ctx.rightsRequestId ?? null;
    if (given !== null && (typeof given !== "string" || !OPAQUE.test(given))) throw refuse(400, "bad_request_id", "unknown request reference");
    const channel = assisted ? ASSISTED_CHANNEL : typeof ctx.channel === "string" && TOKEN.test(ctx.channel) ? ctx.channel : defaultChannel;

    const direct = changes.filter((c) => rules.get(c.field).route === "direct");
    const review = changes.filter((c) => rules.get(c.field).route === "review");
    // D7: a staff-assisted correction is always a 31 row, and 31 checks the person (strength `assisted`) on that row
    // before anything changes, so the row is verified when it is closed. A failed check leaves the row open, unverified:
    // staff retry with ctx.rightsRequestId.
    const requestId = given ?? (review.length || assisted ? await openRequest(session, registerCtx, channel) : null);
    if (assisted) await requestRegister.verify(requestId, ctx.proof, registerCtx);
    const who = { subjectId, requestId, requesterId: actorId, requesterType: actorType, reason, actorId, actorType, trace };
    const contact = await contactSource.current();

    if (direct.length) {
      const k = await historyKeys(direct.map((c) => c.field));
      const sealed = await sealHighRisk(subjectId, direct);                                              // 05, before BEGIN
      await store.transaction((tx) => writeChanges(tx, { ...who, items: direct, reviewerIds: [], k, sealed }));
    }
    if (review.length) {
      const k = await keys(review.map((c) => rules.get(c.field).keyId));
      await store.transaction((tx) => store.insertPending(tx, {
        requestId, subjectId, requesterId: actorId, requesterType: actorType, reason, evidenceRefs: evidence, status: "pending", reviews: [],
        reviewersNeeded: Math.max(...review.map((c) => rules.get(c.field).reviewersNeeded)), at: now(),
        changes: review.map((c) => ({ field: c.field, kind: c.kind, keyId: rules.get(c.field).keyId,
          value: seal(k.get(rules.get(c.field).keyId), c.value, aadOf(subjectId, c.field, requestId)) })),
      }));
      await notifier.send(subjectId, TEMPLATES.received, { reference: requestId, fields: review.map((c) => c.field), contact });   // R14, R15
    } else if (requestId) {
      await requestRegister.close(requestId, "fulfilled", {}, registerCtx);                              // R16
    }
    let propagation = [];
    if (direct.length) {
      propagation = await propagate(subjectId, direct.map((c) => c.field), { requestId });
      await notifier.send(subjectId, TEMPLATES.done, { reference: requestId, fields: direct.map((c) => c.field), contact });
    }
    return { status: review.length ? 202 : 200,
      body: { reference: requestId, applied: direct.map((c) => c.field), pending: review.map((c) => c.field), propagation } };
  }

  /**
   * A reviewer approves or declines a pending request. Never the requester or the person; D4 fields need two distinct
   * reviewers. Approved values, history, the pending status and the data.update event commit together.
   */
  async function review(session, requestId, body) {
    requireSession(session, false);
    const trace = traceOf(session);
    const decision = await guard.require(actorOf(session), PERMISSIONS.review, undefined, { ...trace, purposeId });   // a role, not ownership
    const actorType = decision?.actorType ?? session.actorType;
    const choice = parseDecision(body);
    const reviewerId = session.actorId;

    // Keys come from secretStore, another binding: read them before the transaction (rule 9). A pending row's changes
    // never change after it is stored, so the keys read here are the ones needed inside.
    const seen = typeof requestId === "string" ? await store.getPending(requestId) : null;
    if (!seen) throw refuse(404, "not_found", "no such correction request");
    const sealedKeys = choice.approve ? await keys(seen.changes.map((c) => c.keyId)) : new Map();   // a decline opens nothing
    const histKeys = choice.approve ? await historyKeys(seen.changes.map((c) => c.field)) : null;
    const sealed = choice.approve && fieldCipher                                                         // 05, before BEGIN
      ? await sealHighRisk(seen.subjectId, seen.changes.map((c) => ({ field: c.field,
        value: open(sealedKeys.get(c.keyId), c.value, aadOf(seen.subjectId, c.field, requestId)) })))
      : null;
    const result = await store.transaction(async (tx) => {
      const p = await store.getPending(requestId, tx);
      if (!p) throw refuse(404, "not_found", "no such correction request");
      if (p.status !== "pending") throw refuse(409, "already_decided", "this request has already been decided");
      if (reviewerId === p.requesterId || reviewerId === p.subjectId) throw refuse(403, "self_review", "a reviewer cannot decide their own request");   // R10
      if (p.reviews.some((r) => r.reviewerId === reviewerId)) throw refuse(403, "already_reviewed", "a second reviewer must be a different person");
      const fields = p.changes.map((c) => c.field);
      if (Object.keys(choice.declineFields).some((f) => !fields.includes(f))) throw refuse(400, "bad_decision", "declineFields names a field not in this request");
      const declineFields = choice.approve ? choice.declineFields : Object.fromEntries(fields.map((f) => [f, choice.reasonCode]));
      const reviews = [...p.reviews, { reviewerId, approve: choice.approve, declineFields, note: choice.note, at: now() }];
      const approvers = reviews.filter((r) => r.approve).map((r) => r.reviewerId);
      if (choice.approve && approvers.length < p.reviewersNeeded) {                                        // R10: waits for a second reviewer
        await store.updatePending(tx, requestId, { reviews });
        return { waiting: true, p };
      }
      const declined = {};
      for (const r of reviews) for (const [f, c] of Object.entries(r.declineFields)) declined[f] ??= c;    // applied only if every reviewer approved it
      const toApply = p.changes.filter((c) => !declined[c.field]);
      let atSource = [];
      if (toApply.length) {
        if (toApply.some((c) => !sealedKeys.has(c.keyId))) throw new Error("the pending row changed its keys");
        const items = toApply.map((c) => ({ field: c.field, kind: c.kind, value: open(sealedKeys.get(c.keyId), c.value, aadOf(p.subjectId, c.field, requestId)) }));
        atSource = await writeChanges(tx, { k: histKeys, sealed, subjectId: p.subjectId, requestId, items, requesterId: p.requesterId, requesterType: p.requesterType,
          reviewerIds: approvers, reason: p.reason, actorId: reviewerId, actorType, trace });
      }
      const status = !toApply.length ? "declined" : toApply.length < fields.length ? "partly_applied" : "applied";
      await store.updatePending(tx, requestId, { reviews, status, decidedAt: now() });
      const notes = reviews.map((r) => r.note).filter(Boolean);
      return { waiting: false, p, status, applied: toApply.map((c) => c.field).filter((f) => !atSource.includes(f)), atSource,
        declined: Object.entries(declined).map(([field, reasonCode]) => ({ field, reasonCode, note: notes.at(-1) ?? null })) };
    });

    const registerCtx = { actorId: reviewerId, actorType, ...trace };                                    // 31 writes request.* events
    if (result.waiting) {
      await requestRegister.update(requestId, { status: "in_progress" }, registerCtx);
      return { status: 202, body: { reference: requestId, state: "awaiting_second_review" } };
    }
    const outcome = { applied: "fulfilled", partly_applied: "partly_fulfilled", declined: "refused" }[result.status];
    const details = result.declined.length ? { reasonCode: result.declined[0].reasonCode, basis: "s.12(2)" } : {};   // 31 R15
    await requestRegister.close(requestId, outcome, details, registerCtx);                                // R16
    const propagation = result.applied.length ? await propagate(result.p.subjectId, result.applied, { requestId }) : [];
    const template = { applied: TEMPLATES.done, partly_applied: TEMPLATES.partly, declined: TEMPLATES.declined }[result.status];
    await notifier.send(result.p.subjectId, template, {                                                  // R14, R15
      reference: requestId, outcome, fields: result.applied, atSource: result.atSource, declined: result.declined, contact: await contactSource.current() });
    if (result.p.evidenceRefs.length)            // R17, D5: 17 erases uploads. No requestId: this request is closed, 17 must not close it again
      await erasureQueue.request({ subjectId: result.p.subjectId, classIds: [evidenceClassId], trigger: EVIDENCE_TRIGGER });
    // atSource: approved fields the source owner corrects (D2); the app recorded the decision and wrote nothing.
    return { status: 200, body: { reference: requestId, outcome, applied: result.applied, atSource: result.atSource, declined: result.declined, propagation } };
  }

  /**
   * History for a person, values decrypted, for the reviewer role only (R11). A value that cannot be decrypted is
   * returned as UNREADABLE and raises an alert: it is never shown as empty.
   */
  async function history(session, subjectId) {
    requireSession(session, false);
    await guard.require(actorOf(session), PERMISSIONS.history, subjectId, { ...traceOf(session), purposeId });   // the guard audits the read
    const out = [];
    for (const row of await store.history(subjectId)) {
      if (row.keyId === null) { out.push({ ...row }); continue; }                                       // D6: names only
      let key = null;
      try { key = (await keys([row.keyId])).get(row.keyId); } catch { key = null; }
      const aad = aadOf(row.subjectId, row.field, row.requestId, row.at);
      let failed = false;
      const read = (v) => {
        if (v === null) return null;
        try { if (key) return open(key, v, aad); } catch { /* falls through */ }
        failed = true;
        return UNREADABLE;
      };
      const entry = { ...row, oldValue: read(row.oldValue), newValue: read(row.newValue) };
      if (failed) await alertSink.raise(ALERTS.undecryptable, { entryId: row.id, keyId: row.keyId, requestId: row.requestId });
      out.push(entry);
    }
    return out;
  }

  /**
   * The review queue (18-k): pending requests, oldest first, for the reviewer role. Field names, requester, reason and
   * reviews so far; never the proposed values, which stay sealed until `review` applies them.
   */
  async function pendingReviews(session) {
    requireSession(session, false);
    await guard.require(actorOf(session), PERMISSIONS.review, undefined, { ...traceOf(session), purposeId });
    return (await store.listPending()).map((p) => ({
      requestId: p.requestId, subjectId: p.subjectId, requesterId: p.requesterId, requesterType: p.requesterType, reason: p.reason,
      evidenceRefs: p.evidenceRefs, reviewersNeeded: p.reviewersNeeded, reviewerIds: p.reviews.map((r) => r.reviewerId), at: p.at,
      fields: p.changes.map((c) => ({ field: c.field, kind: c.kind, sourceOwner: rules.get(c.field)?.sourceOwner ?? null })),
    }));
  }

  /**
   * The retry job (R13): sends each still-failed propagation again, to that recipient only, with its recorded
   * `batchId`, so the recipient sees the same `noticeId`. Run it on a schedule; each attempt is recorded again.
   */
  async function retryPropagations() {
    const out = [];
    for (const row of await store.failedPropagations()) {
      const [r] = await propagate(row.subjectId, row.fields, { requestId: row.requestId, batchId: row.batchId, recipientIds: [row.recipientId] });
      out.push({ noticeId: row.noticeId, recipientId: row.recipientId, status: r?.status ?? "failed" });
    }
    return out;
  }

  return { submit, review, history, propagate, pendingReviews, retryPropagations };
}

// ---- 7. In-memory correctionStore -------------------------------------------------------------------------------

/**
 * In-memory correctionStore: for tests and demos, and the readable reference for a real one (SQL in README.md).
 * `values` holds each inventory store's copy: `{ [store]: { [subjectId]: { [field]: value } } }`; `primary` is the
 * store `readValue` reads the current value from. `fail: "appendHistory"` simulates a database failure.
 */
export function createMemoryCorrectionStore({ primary = "main", values = {}, fail } = {}) {
  let state = { values: JSON.parse(JSON.stringify(values)), pending: new Map(), history: [], nextId: 1 };
  const propagations = [];
  let queue = Promise.resolve();
  const copy = (o) => JSON.parse(JSON.stringify(o));
  const freeze = (o) => Object.freeze(copy(o));
  return {
    transaction(work) {
      const run = queue.then(async () => {
        const snapshot = { values: copy(state.values), pending: new Map(state.pending), history: state.history.slice(), nextId: state.nextId };
        try { return await work({}); } catch (e) { state = snapshot; throw e; }
      });
      queue = run.catch(() => {});
      return run;
    },
    readValue: async (_tx, subjectId, field) => state.values[primary]?.[subjectId]?.[field] ?? null,
    async writeValue(_tx, { store, subjectId, field, value }) {
      ((state.values[store] ??= {})[subjectId] ??= {})[field] = value;
    },
    async insertPending(_tx, row) {
      if (state.pending.has(row.requestId)) throw new Error("a pending correction already exists for this request");
      state.pending.set(row.requestId, freeze(row));
    },
    getPending: async (requestId) => (state.pending.has(requestId) ? copy(state.pending.get(requestId)) : null),
    async updatePending(_tx, requestId, changes) {
      if (Object.keys(changes).some((k) => !["reviews", "status", "decidedAt"].includes(k))) throw new Error("only reviews, status and decidedAt change");
      state.pending.set(requestId, freeze({ ...state.pending.get(requestId), ...changes }));
    },
    async appendHistory(_tx, entry) {
      if (fail === "appendHistory") throw new Error("simulated database failure");
      state.history.push(freeze({ id: state.nextId++, ...entry }));
    },
    history: async (subjectId) => state.history.filter((h) => h.subjectId === subjectId).map(copy),
    /** Status "pending", oldest first. */
    listPending: async () => [...state.pending.values()].filter((p) => p.status === "pending").sort((a, b) => a.at.localeCompare(b.at)).map(copy),
    async recordPropagation(row) { propagations.push(freeze(row)); },
    /** The latest record of each noticeId, where that record failed. */
    failedPropagations: async () => {
      const latest = new Map();
      for (const p of propagations) latest.set(p.noticeId, p);
      return [...latest.values()].filter((p) => p.status === "failed").map(copy);
    },
    /** Test helpers. */
    value: (store, subjectId, field) => state.values[store]?.[subjectId]?.[field] ?? null,
    propagations: () => propagations.map(copy),
    _tamperHistory(id, changes) { state.history = state.history.map((h) => (h.id === id ? Object.freeze({ ...h, ...changes }) : h)); },
  };
}
