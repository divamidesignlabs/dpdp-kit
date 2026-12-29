// Reference utility for DPDP control 05 Remove Unnecessary Fields (../../controls/05-remove-unnecessary-fields.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (dataInventory, purposeRegister, recipientRegister, retentionSchedule, secretStore, auditRecorder, erasureQueue,
// alertSink). Comments cite the control's R-IDs. It stores nothing and opens no transaction.

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

// ---- 1. Constants (control 05, sections 4 and 6) ----------------------------------------------------------------

/** What a field list is for: a write it binds (R07), a response (R08), a payload that leaves (R09), a stored copy (R15). */
export const LIST_KINDS = Object.freeze(["write", "response", "outbound", "snapshot"]);
export const ALERTS = Object.freeze({
  /** D3 has no high-risk class yet: nothing is encrypted (provisional). */
  noHighRisk: "field-cipher-no-high-risk",
  /** A sealed value failed to decrypt with every key of its class. */
  undecryptable: "field-cipher-undecryptable",
  /** A high-risk field still holds plaintext: the backfill (8.1 step 5) is not finished. */
  plaintext: "field-cipher-plaintext",
});
/** 17's trigger for a data class that is no longer used (R16). */
export const FIELD_REMOVED_TRIGGER = "field_removed";
/** Minimum key size, in bytes after decoding (26). */
export const MIN_KEY_BYTES = 32;
/** At most this many unknown field names are echoed in a 400; the rest are only counted. */
export const MAX_ECHOED_FIELDS = 20;

const FIELD = /^[A-Za-z_][A-Za-z0-9_.]{0,63}$/;            // the audit recorder's field-name pattern
const OPAQUE = /^[A-Za-z0-9._:-]{1,128}$/;                // the audit recorder's opaque ID pattern
const TOKEN = /^[a-z][a-z0-9_.-]{0,63}$/;                 // the audit recorder's resourceType pattern
const RESERVED = new Set(["__proto__", "constructor", "prototype"]);
const SPEC_KEYS = new Set(["kind", "store", "purposeId", "fields", "required", "nonPersonal", "recipientId", "partial"]);
const HKDF_INFO = "dpdp-kit field v1";
const isPlain = (o) => o !== null && typeof o === "object" && !Array.isArray(o) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(o));
const unique = (xs) => [...new Set(xs)];
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

// ---- 2. Errors --------------------------------------------------------------------------------------------------

export class MinimiseError extends Error {
  /**
   * @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show
   * @param {string[]} [fields] field NAMES only, never values (R12)
   */
  constructor(status, code, message, fields = []) {
    super(message);
    this.name = "MinimiseError";
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}
const fail = (status, code, message, fields) => new MinimiseError(status, code, message, fields);

/** Map any error to `{ status, body }` for any web framework. 5xx carry no details. */
export function toHttp(error) {
  if (error instanceof MinimiseError && error.status < 500) {
    const body = { error: error.code, message: error.message };
    if (error.fields.length) body.fields = error.fields;
    return { status: error.status, body };
  }
  if (!(error instanceof MinimiseError) && Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  if (error?.status === 503) return { status: 503, body: { error: "unavailable", message: "Please try again." } };
  return { status: 500, body: { error: "internal_error", message: "Something went wrong." } };
}

// ---- 3. Field lists (R01, R02, R05, R07–R09, R15) ---------------------------------------------------------------

/**
 * Load and check the field lists (`fieldAllowList`). Every list names its store and purpose; every personal field must
 * be in `dataInventory` for that store with that purpose (R01, R02, R05). Outbound lists name a recipient whose
 * register entry allows the purpose and every class sent (R09, 27). Snapshot lists need a retention for every class
 * (R15). Any problem stops start-up: a list is never half-loaded.
 * A field entry is an inventory field name, or `{ field, as }` to give it an API name: `bind` reads API names and
 * returns inventory names, `shape` returns API names, `check`, `required` and `partial` use API names.
 * `spec` is checked at run time, so `JSON.parse(text)` goes in as it is.
 */
export function loadFieldLists(spec, { dataInventory, purposeRegister, recipientRegister, retentionSchedule }) {
  if (!isPlain(spec)) throw fail(500, "bad_field_list", "field lists must be an object of named lists");
  if (typeof dataInventory?.field !== "function" || typeof purposeRegister?.get !== "function")
    throw new Error("loadFieldLists needs dataInventory and purposeRegister (loadRegisters, 27)");
  const problems = [];
  const lists = new Map();
  for (const [name, s] of Object.entries(spec)) {
    const bad = (why) => problems.push(`${name}: ${why}`);
    if (!OPAQUE.test(name)) { bad("list name must be an opaque id"); continue; }
    if (!isPlain(s)) { bad("must be an object"); continue; }
    for (const k of Object.keys(s)) if (!SPEC_KEYS.has(k)) bad(`unknown key ${k}`);
    if (!LIST_KINDS.includes(s.kind)) bad(`kind must be one of ${LIST_KINDS.join(", ")}`);
    if (typeof s.store !== "string" || dataInventory.byStore(s.store).length === 0) bad("store is not in dataInventory");
    const purpose = typeof s.purposeId === "string" ? purposeRegister.get(s.purposeId) : undefined;
    if (!purpose) bad("purposeId is not in purposeRegister");
    const entry = (e) => (isPlain(e) && Object.keys(e).every((k) => k === "field" || k === "as")
      ? { field: e.field, as: e.as ?? e.field } : { field: e, as: e });
    const entries = (v, key) => (v === undefined && key === "nonPersonal" ? [] : Array.isArray(v) ? v.map(entry) : (bad(`${key} must be a list`), []));
    const fieldEntries = entries(s.fields, "fields");
    const nonPersonalEntries = entries(s.nonPersonal, "nonPersonal");
    const fields = fieldEntries.map((e) => e.field), nonPersonal = nonPersonalEntries.map((e) => e.field);
    const all = [...fieldEntries, ...nonPersonalEntries];
    const names = all.map((e) => e.as);                                            // API names
    for (const e of all) for (const f of [e.field, e.as])
      if (typeof f !== "string" || !FIELD.test(f) || RESERVED.has(f)) bad(`bad field name ${String(f).slice(0, 64)}`);
    if (unique(names).length !== names.length || unique(all.map((e) => e.field)).length !== all.length) bad("a field is listed twice");
    const classes = new Map();                                                     // field -> class
    for (const f of fields) {
      const row = typeof f === "string" ? dataInventory.field(s.store, f) : undefined;
      if (!row) { bad(`${f} is not in dataInventory for ${s.store} (R01)`); continue; }
      if (purpose && (!row.purposeIds.includes(purpose.id) || !purpose.dataClasses.includes(row.class)))
        bad(`${f} (${row.class}) is not needed by purpose ${purpose.id} (R02)`);
      classes.set(f, row.class);
    }
    for (const f of nonPersonal) if (typeof f === "string" && dataInventory.field(s.store, f))
      bad(`${f} is personal data in dataInventory: list it in fields`);
    const required = s.required ?? [];
    if (!Array.isArray(required) || required.some((f) => !names.includes(f))) bad("required must be listed fields");
    if (required.length && s.kind !== "write") bad("only a write list has required fields");
    const partial = s.partial ?? {};
    if (!isPlain(partial)) bad("partial must be an object");
    for (const [f, p] of Object.entries(isPlain(partial) ? partial : {})) {
      if (!fieldEntries.some((e) => e.as === f)) bad(`partial ${f} is not in fields`);
      if (!isPlain(p) || !Number.isInteger(p.keepLast) || p.keepLast < 1 || Object.keys(p).length !== 1) bad(`partial ${f} must be { keepLast: n }`);
    }
    if (Object.keys(partial).length && !["response", "outbound"].includes(s.kind)) bad("partial is for response and outbound lists");
    if (s.kind === "outbound") {                                                      // R09: agreed, and listed in 27
      const recipient = typeof s.recipientId === "string" ? recipientRegister?.get(s.recipientId) : undefined;
      if (!recipient) bad("recipientId is not in recipientRegister");
      else {
        if (purpose && !recipientRegister.allowed(recipient.id, purpose.id)) bad(`recipient ${recipient.id} is not allowed for ${purpose.id}`);
        for (const [f, c] of classes) if (!recipient.dataClasses.includes(c)) bad(`${f} (${c}) is not agreed with ${recipient.id}`);
      }
    } else if (s.recipientId !== undefined) bad("recipientId is for outbound lists");
    if (s.kind === "snapshot") {                                                      // R15: D5 reduced, with a retention
      if (typeof retentionSchedule?.get !== "function") bad("a snapshot list needs retentionSchedule (17)");
      else for (const c of unique([...classes.values()])) if (!retentionSchedule.get(c)) bad(`class ${c} has no retention in retentionSchedule`);
    }
    lists.set(name, Object.freeze({
      name, kind: s.kind, store: s.store, purposeId: s.purposeId, recipientId: s.recipientId ?? null,
      fields: Object.freeze([...fields]), nonPersonal: Object.freeze([...nonPersonal]), required: Object.freeze([...required]),
      partial: Object.freeze({ ...partial }), classIds: Object.freeze(unique([...classes.values()])),
      apiNames: Object.freeze(Object.fromEntries(all.map((e) => [e.field, e.as]))),
    }));
  }
  if (problems.length) throw fail(500, "bad_field_list", `field lists refused: ${problems.join("; ")}`);

  const get = (name, kinds) => {
    const list = lists.get(name);
    if (!list) throw fail(500, "unknown_field_list", `no field list named ${String(name).slice(0, 128)}`);
    if (kinds && !kinds.includes(list.kind)) throw fail(500, "wrong_list_kind", `${name} is a ${list.kind} list`);
    return list;
  };
  /** API name -> inventory name, in list order. */
  const allowed = (list) => new Map(Object.entries(list.apiNames).map(([field, as]) => [as, field]));

  return Object.freeze({
    get: (name) => get(name),
    names: (kind) => [...lists.values()].filter((l) => !kind || l.kind === kind).map((l) => l.name),
    /** The data classes a list carries: `dataClasses` for audit events, `classIds` for a snapshot row (R15). */
    classesOf: (name) => get(name).classIds,
    /** The API names of a list, in order: build 10's `validateInput` schema from these, not from a second list. */
    schemaKeys: (name) => [...allowed(get(name)).keys()],
    /**
     * Compare a 10 schema (or any object keyed by API name) with the list: `missing` are listed fields the schema
     * lacks (10 would refuse them before 05 sees them), `extra` are schema keys the list lacks (05 refuses them).
     */
    checkSchema(name, schema) {
      const keys = allowed(get(name));
      const schemaKeys = isPlain(schema) ? Object.keys(schema) : [];
      const missing = [...keys.keys()].filter((k) => !schemaKeys.includes(k));
      const extra = schemaKeys.filter((k) => !keys.has(k));
      return { ok: missing.length === 0 && extra.length === 0, missing, extra };
    },

    /**
     * R07, D6: copy ONLY the listed fields of a request body. Any other key is a 400 and nothing is returned, so the
     * caller changes nothing. Field names are echoed only when they look like field names; values never (R12).
     * Missing required fields are a 400; optional fields may be absent (R06).
     */
    bind(name, body) {
      const list = get(name, ["write"]);
      if (!isPlain(body)) throw fail(400, "bad_body", "send a JSON object");
      const ok = allowed(list);
      const unknown = Object.keys(body).filter((k) => !ok.has(k));
      if (unknown.length) {
        const echoed = unknown.filter((k) => FIELD.test(k)).slice(0, MAX_ECHOED_FIELDS);
        throw fail(400, "unknown_fields", `${unknown.length} field(s) not accepted here`, echoed);
      }
      const missing = list.required.filter((f) => !own(body, f) || body[f] === null || body[f] === undefined || body[f] === "");
      if (missing.length) throw fail(400, "missing_fields", "required fields are missing", missing);
      const out = {};
      for (const [as, field] of ok) if (own(body, as) && body[as] !== undefined) out[field] = body[as];   // inventory names
      return out;
    },

    /**
     * R08–R10: build a response, payload or snapshot from the list, never from the stored record. Other keys of the
     * record are dropped, so a new column changes nothing. `partial` fields carry only their last n characters.
     * A sealed `v1:` value is refused: decrypt it with fieldCipher.open (audited) or leave the field out.
     */
    shape(name, record) {
      const list = get(name, ["response", "outbound", "snapshot"]);
      if (!isPlain(record)) throw fail(500, "bad_record", `${name}: the record must be a plain object`);
      const out = {};
      for (const [as, f] of allowed(list)) {                                         // read inventory names, return API names
        if (!own(record, f) || record[f] === undefined) continue;
        let v = record[f];
        if (isSealedValue(v)) throw fail(500, "sealed_value", `${name}.${as} is sealed: open it with fieldCipher first`, [as]);
        const p = list.partial[as];
        if (p && v !== null) v = [...String(v)].slice(-p.keepLast).join("");        // R10: only the part shown
        out[as] = v;
      }
      return out;
    },

    /** R19: the CI check. `extra` lists keys the payload has but the list does not; `ok` is false when any. */
    check(name, payload) {
      const list = get(name, ["response", "outbound", "snapshot"]);
      const ok = allowed(list);
      const extra = isPlain(payload) ? Object.keys(payload).filter((k) => !ok.has(k)) : ["<not an object>"];
      return { ok: extra.length === 0, extra };
    },
  });
}

/**
 * R01, R18: columns that hold data but are neither in `dataInventory` nor declared non-personal. `columns` is what the
 * schema has (`{ store, field }`, read by the host from its migrations); `nonPersonal` the reviewed exceptions. A
 * non-empty result fails the release review.
 */
export function inventoryGaps(dataInventory, columns, nonPersonal = []) {
  const skip = new Set(nonPersonal.map((c) => `${c.store}\u0000${c.field}`));
  return columns.filter((c) => !skip.has(`${c.store}\u0000${c.field}`) && !dataInventory.field(c.store, c.field))
    .map((c) => ({ store: c.store, field: c.field }));
}

// ---- 4. Field encryption: the kit's sealed format (R13, R14, D3, D4) -------------------------------------------
// `v1:<base64url(iv 12 bytes | GCM tag 16 bytes | ciphertext)>`, AES-256-GCM over JSON.stringify(value): the format
// 18 writes and 19 recognises (isSealedValue). The key is HKDF-SHA256 of the secretStore value (26) with info
// "dpdp-kit field v1". The additional data binds a value to its store, field and person, so a value copied to
// another row or column does not decrypt.

/** The kit's sealed format, as 19's `isSealedValue` tests it. */
export function isSealedValue(value) {
  return typeof value === "string" && /^v1:[A-Za-z0-9_-]{16,}$/.test(value);
}

/** Strength of a secret in bytes: a Uint8Array's length, a hex string's decoded length, otherwise UTF-8 bytes. */
export function keyBytes(key) {
  if (key instanceof Uint8Array) return key.length;
  if (typeof key !== "string") return 0;
  return /^(?:[0-9a-fA-F]{2})+$/.test(key) ? key.length / 2 : Buffer.byteLength(key, "utf8");
}

function deriveKey(raw, keyId) {
  if (keyBytes(raw) < MIN_KEY_BYTES) throw fail(500, "weak_key", `secret ${keyId} must be at least ${MIN_KEY_BYTES} bytes`);
  const material = typeof raw === "string" ? Buffer.from(raw, /^(?:[0-9a-fA-F]{2})+$/.test(raw) ? "hex" : "utf8") : Buffer.from(raw);
  return Buffer.from(hkdfSync("sha256", material, Buffer.alloc(0), HKDF_INFO, 32));
}
const aadOf = (store, field, subjectId) => Buffer.from([HKDF_INFO, store, field, subjectId].join("\n"), "utf8");

function seal(key, value, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv).setAAD(aad);
  const ct = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
  return `v1:${Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url")}`;
}

function open(key, sealed, aad) {
  const b = Buffer.from(sealed.slice(3), "base64url");
  const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12)).setAAD(aad);
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8"));
}

/**
 * `fieldCipher`: seals the D3 classes' fields with keys from secretStore and opens them only for a named purpose,
 * with a `data.read` audit event written before any plaintext is returned (R13, R14).
 * `highRiskClasses`: `{ <classId>: "<keyId>" | { keyId, previousKeyIds? } }`; every class must be in dataInventory.
 * `rightsPurposeIds`: purposes that may open any high-risk class besides the ones listed on its inventory row: the
 * rights-desk purpose 19's store readers and 18 read under (s.11, s.12). Each such open needs a `rightsRequestId`.
 * Never call it inside a database transaction: it reads secretStore and writes the audit trail (utilities rule 9).
 */
export function createFieldCipher({ dataInventory, secretStore, auditRecorder, alertSink }, { highRiskClasses, rightsPurposeIds = [] } = {}) {
  if (typeof dataInventory?.field !== "function") throw new Error("fieldCipher needs dataInventory (27)");
  if (typeof secretStore?.read !== "function") throw new Error("fieldCipher needs secretStore (26)");
  if (typeof auditRecorder?.write !== "function") throw new Error("fieldCipher needs auditRecorder (13)");
  if (typeof alertSink?.raise !== "function") throw new Error("fieldCipher needs alertSink");
  if (!isPlain(highRiskClasses)) throw new Error("options.highRiskClasses must map D3 classes to secretStore key ids");
  if (!Array.isArray(rightsPurposeIds) || rightsPurposeIds.some((p) => typeof p !== "string" || !OPAQUE.test(p)))
    throw new Error("options.rightsPurposeIds must be a list of purpose ids");
  const known = new Set(dataInventory.classes());
  const keysOf = new Map();                                                         // classId -> [current, ...previous]
  for (const [classId, v] of Object.entries(highRiskClasses)) {
    const ids = typeof v === "string" ? [v] : isPlain(v) ? [v.keyId, ...(v.previousKeyIds ?? [])] : [];
    if (!known.has(classId)) throw new Error(`highRiskClasses: ${classId} is not a dataInventory class (a typo leaves it unencrypted)`);
    if (!ids.length || ids.some((id) => typeof id !== "string" || !OPAQUE.test(id))) throw new Error(`highRiskClasses: ${classId} needs a keyId`);
    keysOf.set(classId, ids);
  }
  const provisional = keysOf.size === 0;
  if (provisional) alertSink.raise(ALERTS.noHighRisk, { reason: "D3 lists no high-risk class: no field is encrypted" });

  const classOf = (store, field) => dataInventory.field(store, field)?.class;
  const highRisk = (store, field) => keysOf.has(classOf(store, field));
  const readKeys = async (classIds) => {
    const out = new Map();
    for (const id of unique(classIds.flatMap((c) => keysOf.get(c)))) {
      const raw = await secretStore.read(id);
      if (raw === null || raw === undefined || raw === "") throw fail(500, "key_missing", `secret ${id} is missing`);
      out.set(id, deriveKey(raw, id));
    }
    return out;
  };
  const refOk = (ref) => {
    if (!isPlain(ref) || typeof ref.store !== "string" || typeof ref.subjectId !== "string" || !OPAQUE.test(ref.subjectId))
      throw fail(500, "bad_ref", "pass { store, subjectId } with an opaque subjectId");
  };

  return Object.freeze({
    provisional,
    isHighRisk: highRisk,
    /** Fields of a store that are high-risk (for the backfill and the 27 review). */
    highRiskFields: (store) => dataInventory.byStore(store).filter((r) => keysOf.has(r.class)).flatMap((r) => r.fields),

    /**
     * R13: a copy of `record` with every high-risk field sealed under its class's current key. Other fields pass
     * unchanged. Call it on bind()'s output, BEFORE the transaction that stores the row opens.
     */
    async seal(ref, record) {
      refOk(ref);
      if (!isPlain(record)) throw fail(500, "bad_record", "the record must be a plain object");
      const targets = Object.keys(record).filter((f) => record[f] !== null && record[f] !== undefined && highRisk(ref.store, f));
      if (!targets.length) return { ...record };
      const keys = await readKeys(targets.map((f) => classOf(ref.store, f)));
      const out = { ...record };
      for (const f of targets) out[f] = seal(keys.get(keysOf.get(classOf(ref.store, f))[0]), record[f], aadOf(ref.store, f, ref.subjectId));
      return out;
    },

    /**
     * R13, R14: open only the named high-risk `fields`, for a purpose that uses their class. One `data.read` event
     * (with `dataClasses`) is written with `onFailure: "closed"` BEFORE the values are returned: no audit, no
     * plaintext. A value that does not decrypt raises an alert and throws; it never comes back empty.
     * `ctx` is auditContext output (the actor from the server session); `ref` is `{ store, subjectId, purposeId,
     * resourceType?, resourceId?, rightsRequestId? }`.
     */
    async open(ctx, ref, record, fields) {
      refOk(ref);
      if (typeof ctx?.actorId !== "string" || typeof ctx?.actorType !== "string") throw fail(401, "unauthenticated", "no actor");
      if (!isPlain(record) || !Array.isArray(fields) || fields.length === 0) throw fail(500, "bad_open", "name the fields to open");
      const rights = rightsPurposeIds.includes(ref.purposeId);
      if (rights && (typeof ref.rightsRequestId !== "string" || !OPAQUE.test(ref.rightsRequestId)))
        throw fail(403, "purpose_mismatch", "a rights-desk read names its rightsRequestId");
      for (const f of fields) {
        if (!highRisk(ref.store, f)) throw fail(500, "not_high_risk", `${ref.store}.${f} is not a high-risk field`, [f]);
        if (!rights && !dataInventory.field(ref.store, f).purposeIds.includes(ref.purposeId))
          throw fail(403, "purpose_mismatch", `${ref.store}.${f} is not used by this purpose`, [f]);
      }
      const present = fields.filter((f) => record[f] !== null && record[f] !== undefined);
      const plain = present.filter((f) => !isSealedValue(record[f]));
      if (plain.length) {
        await alertSink.raise(ALERTS.plaintext, { store: ref.store, fields: plain });
        throw fail(500, "plaintext_high_risk", `${ref.store}: high-risk fields hold plaintext; finish the backfill`, plain);
      }
      if (!present.length) return { ...record };
      const keys = await readKeys(present.map((f) => classOf(ref.store, f)));       // before any write (rule 9)
      const opened = {};
      for (const f of present) {
        const aad = aadOf(ref.store, f, ref.subjectId);
        const ids = keysOf.get(classOf(ref.store, f));
        let done = false;
        for (const id of ids) {
          try { opened[f] = open(keys.get(id), record[f], aad); done = true; break; } catch { /* next key */ }
        }
        if (!done) {
          await alertSink.raise(ALERTS.undecryptable, { store: ref.store, field: f, keyIds: ids });
          throw fail(500, "undecryptable", `${ref.store}.${f} does not decrypt`, [f]);
        }
      }
      const resourceType = ref.resourceType ?? "high-risk-field";
      if (!TOKEN.test(resourceType)) throw fail(500, "bad_ref", "resourceType must be a short lowercase name");
      const event = {
        actorId: ctx.actorId, actorType: ctx.actorType, eventType: "data.read", outcome: "success",
        subjectId: ref.subjectId, resourceType, resourceId: ref.resourceId ?? null, purposeId: ref.purposeId,
        dataClasses: unique(present.map((f) => classOf(ref.store, f))),
      };
      if (ctx.requestId != null) event.requestId = ctx.requestId;
      if (ctx.sourceAddress != null) event.sourceAddress = ctx.sourceAddress;
      if (ref.rightsRequestId != null) event.rightsRequestId = ref.rightsRequestId;
      await auditRecorder.write(event, { onFailure: "closed" });                      // R14: throws 503 when not recorded
      return { ...record, ...opened };
    },

    /** T13 and the backfill: `{ index, field }` for every high-risk value in `rows` that is not sealed. Names only. */
    findPlaintext(store, rows) {
      const out = [];
      rows.forEach((row, index) => {
        for (const [f, v] of Object.entries(row ?? {}))
          if (v !== null && v !== undefined && highRisk(store, f) && !isSealedValue(v)) out.push({ index, field: f });
      });
      return out;
    },

    /** Start-up check: every current and previous key exists and has at least 32 bytes. */
    async checkKeys() {
      await readKeys([...keysOf.keys()]);
      return { checked: unique([...keysOf.values()].flat()).length };
    },
  });
}

// ---- 5. A data class removed from use (R16) ---------------------------------------------------------------------

/**
 * R16: hand a class that is no longer used to 17, one `erasureQueue.request` per person with trigger `field_removed`.
 * Refused (409) while any field list still carries a field of the class: collection must stop first. 17 applies the
 * r.8(3) minimum and holds. Split the class in dataInventory first if some of its fields stay in use.
 */
export async function queueRemovedClass({ fieldAllowList, erasureQueue }, classId, subjectIds, { requestId } = {}) {
  if (typeof erasureQueue?.request !== "function") throw new Error("queueRemovedClass needs erasureQueue (17)");
  const still = fieldAllowList.names().filter((n) => fieldAllowList.classesOf(n).includes(classId));
  if (still.length) throw fail(409, "still_collected", `class ${classId} is still in field lists: ${still.join(", ")}`);
  const jobIds = [];
  for (const subjectId of unique(subjectIds)) {
    const job = { subjectId, classIds: [classId], trigger: FIELD_REMOVED_TRIGGER };
    if (requestId) job.requestId = requestId;
    const res = await erasureQueue.request(job);
    jobIds.push(...(res?.jobIds ?? []));
  }
  return { queued: unique(subjectIds).length, jobIds };
}
