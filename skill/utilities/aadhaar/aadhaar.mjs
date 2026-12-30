// Reference utility for control 39 Aadhaar Handling (../../controls/39-aadhaar-handling.md).
// Plain JavaScript, Node 18+, no dependencies. Bindings are passed in and named as in ../../reference/conventions.md
// (fieldCipher, authorizationGuard, auditRecorder, purposeRegister, dataInventory, redactionFilter, alertSink,
// clockSource). Comments cite the control's R-IDs.
//
//  1. Numbers: verhoeffValid, isAadhaarNumber, last4, maskAadhaar (R05, R12)
//  2. Finding and masking: findAadhaar, assertNoAadhaar, redactAadhaar, withAadhaarRedaction, checkDocument (R03, R06, R07)
//  3. createAadhaarHandling: D1-D4 checked at start-up, collect, acceptOffline, reveal, the vault eraser (R01-R04, R08, R09, R11)
//  4. In-memory vault adapter
//
// What the law and the control leave open stays open: the D1 legal basis per purpose (`TBD — legal owner`) and whether
// the vault key meets the HSM rule (`TBD — counsel`) start provisional with an alert, and the call that needs them is
// refused until they are decided. Nothing here decides who may lawfully collect Aadhaar.

import { randomUUID } from "node:crypto";

/** D1-D4 options, in the control's order. The first value of each is the control's default. */
export const NEEDS = Object.freeze(["none", "offline", "number"]);
export const STORAGE = Object.freeze(["none", "vault"]);
export const DOCUMENTS = Object.freeze(["masked", "none"]);
export const REVEAL = Object.freeze(["nobody", "service-role"]);
/** D1 offline verification: masked e-KYC XML, QR code or DigiLocker. */
export const OFFLINE_METHODS = Object.freeze(["masked-xml", "qr", "digilocker"]);
/** R04: the only key protection the control accepts for the vault key. */
export const HSM_PROTECTION = "hsm-fips-140-2-level-3";
export const KEY_PROTECTIONS = Object.freeze([HSM_PROTECTION, "software"]);
export const DEFAULTS = Object.freeze({
  aadhaarClass: "identity.aadhaar", vaultStore: "aadhaar-vault", vaultField: "aadhaarNumber",
  revealPermission: "aadhaar:reveal", resourceType: "aadhaar",
});
/** R03: field names that mean biometric data, compared lowercased without "_", "-" and spaces. */
export const BIOMETRIC_FIELDS = Object.freeze(["biometric", "biometrics", "fingerprint", "fingerprints", "finger", "fmr",
  "fir", "iris", "irisscan", "face", "faceimage", "facedata", "facetemplate", "pid", "piddata", "pidblock", "bio", "biodata"]);
export const ALERTS = Object.freeze({
  basisUndecided: "aadhaar-basis-undecided",
  keyUnconfirmed: "aadhaar-vault-key-unconfirmed",
  unrecorded: "aadhaar-vault-row-unrecorded",
});
export const MASK = "XXXX XXXX ";
export const REDACTED = "[aadhaar]";

const TBD = /^TBD — \S/;
const OPAQUE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
// The same shape 28's scanner uses: 12 digits, the first 2-9, optional single space or hyphen between groups of 4.
const SHAPE = /(?<!\d)([2-9]\d{3})[ -]?(\d{4})[ -]?(\d{4})(?!\d)/g;
const norm = (k) => String(k).toLowerCase().replace(/[\s_-]/g, "");
const BIO = new Set(BIOMETRIC_FIELDS);

// ---- Errors -----------------------------------------------------------------------------------------------------

export class AadhaarError extends Error {
  constructor(status, code, message) { super(message); this.name = "AadhaarError"; this.status = status; this.code = code; }
}
/** Map any error to an HTTP answer. Messages never carry a number (rule 7); unknown errors become 500 with no detail. */
export function toHttp(error) {
  if (error && Number.isInteger(error.status) && typeof error.code === "string")
    return { status: error.status, body: { error: error.code, message: redactAadhaar(String(error.message ?? "")) } };
  return { status: 500, body: { error: "internal", message: "Internal error" } };
}
const fail = (status, code, message) => new AadhaarError(status, code, message);

// ---- 1. Numbers -------------------------------------------------------------------------------------------------

// Verhoeff check: every issued Aadhaar number passes it. Same tables as 28's scanner (masking.mjs).
const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
export function verhoeffValid(digits) {
  const s = String(digits);
  if (!/^\d+$/.test(s)) return false;
  let c = 0;
  const d = s.split("").reverse();
  for (let i = 0; i < d.length; i++) c = VD[c][VP[i % 8][Number(d[i])]];
  return c === 0;
}

/** The 12 digits of a typed number (spaces or hyphens between groups of 4 allowed), or null when it is not one. */
function digitsOf(value) {
  if (typeof value !== "string") return null;
  const m = /^\s*([2-9]\d{3})[ -]?(\d{4})[ -]?(\d{4})\s*$/.exec(value);
  return m ? m[1] + m[2] + m[3] : null;
}
/** R12: 12 digits, first digit 2-9, Verhoeff check digit valid. */
export function isAadhaarNumber(value) {
  const d = digitsOf(value);
  return d !== null && verhoeffValid(d);
}
/** The last 4 digits of a valid number. 400 `invalid_aadhaar` otherwise. */
export function last4(value) {
  const d = digitsOf(value);
  if (d === null || !verhoeffValid(d)) throw fail(400, "invalid_aadhaar", "Not a valid Aadhaar number");
  return d.slice(-4);
}
/** R05: the only display form, `XXXX XXXX 1234`, from a valid number or its last 4 digits. */
export function maskAadhaar(value) {
  if (typeof value === "string" && /^\d{4}$/.test(value)) return MASK + value;
  return MASK + last4(value);
}

// ---- 2. Finding and masking -------------------------------------------------------------------------------------

/**
 * R03, R06: Aadhaar numbers and biometric fields in a string, number or object (a log line, URL, analytics event,
 * outbound payload). Hits name the kind and a JSON path, never the value. `checksum: true` (default) counts only
 * Verhoeff-valid numbers, as 28's scanner does; `false` counts every Aadhaar-shaped number.
 */
export function findAadhaar(value, { checksum = true } = {}) {
  const hits = [];
  const inText = (s, where) => {
    for (const m of String(s).matchAll(SHAPE)) if (!checksum || verhoeffValid(m[1] + m[2] + m[3])) hits.push({ kind: "aadhaar", where });
  };
  const walk = (v, path, depth) => {
    if (depth > 20 || v === null || v === undefined) return;
    if (typeof v === "string" || typeof v === "number" || typeof v === "bigint") { inText(v, path); return; }
    if (typeof v !== "object") return;
    for (const [k, x] of Object.entries(v)) {
      const p = Array.isArray(v) ? `${path}[${k}]` : `${path}.${k}`;
      if (!Array.isArray(v) && BIO.has(norm(k))) hits.push({ kind: "biometric", where: p });
      inText(k, `${p}(key)`);
      walk(x, p, depth + 1);
    }
  };
  walk(value, "$", 0);
  return hits;
}
/** 422 `biometric_refused` or `aadhaar_in_payload` (paths only) when `findAadhaar` finds anything. */
export function assertNoAadhaar(value, options) {
  const hits = findAadhaar(value, options);
  const bio = hits.filter((h) => h.kind === "biometric");
  if (bio.length) throw fail(422, "biometric_refused", `Biometric data is never accepted or stored: ${bio.map((h) => h.where).join(", ")}`);
  if (hits.length) throw fail(422, "aadhaar_in_payload", `A full Aadhaar number is not allowed here: ${hits.map((h) => h.where).join(", ")}`);
}

/** R06: every Aadhaar-shaped number in a text replaced by `[aadhaar]`, checksum or not (masking more is safe). */
export function redactAadhaar(text) { return String(text).replace(SHAPE, REDACTED); }

/**
 * R06: wraps the project's `redactionFilter`. 08's `createRedactionFilter` already masks Aadhaar numbers, keys starting
 * "aadhaar" and number leaves; this adds biometric keys, and the same masking for a filter that is not 08's:
 * `text` masks numbers before the base filter runs; `clean` replaces keys starting "aadhaar" and biometric keys, and
 * masks numbers in every string and number leaf, then hands the copy to the base `clean`.
 */
export function withAadhaarRedaction(redactionFilter) {
  if (typeof redactionFilter?.text !== "function" || typeof redactionFilter?.clean !== "function")
    throw new Error("withAadhaarRedaction needs a redactionFilter with text() and clean()");
  const text = (s) => redactionFilter.text(redactAadhaar(s));
  const mask = (v, depth) => {
    if (typeof v === "string") return redactAadhaar(v);
    if ((typeof v === "number" || typeof v === "bigint") && redactAadhaar(String(v)) !== String(v)) return REDACTED;
    if (v === null || typeof v !== "object" || depth > 20) return v;
    if (Array.isArray(v)) return v.map((x) => mask(x, depth + 1));
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      const n = norm(k);
      out[redactAadhaar(k)] = n.startsWith("aadhaar") || BIO.has(n) ? "[redacted]" : mask(x, depth + 1);
    }
    return out;
  };
  return Object.freeze({ text, clean: (obj) => redactionFilter.clean(mask(obj, 0)) });
}

/**
 * R07 (D3): before an uploaded Aadhaar image is kept. `ocrText` is the host's OCR of the stored (masked) image: it
 * must show no full number, checksum or not (an OCR misread must not let one through). D3 "none": nothing is kept.
 */
export function checkDocument({ ocrText } = {}, { documents = DOCUMENTS[0] } = {}) {
  if (!DOCUMENTS.includes(documents)) throw new Error(`documents must be one of ${DOCUMENTS.join(", ")}`);
  if (documents === "none") throw fail(403, "aadhaar_document_not_kept", "D3: Aadhaar images are not kept");
  if (typeof ocrText !== "string") throw fail(400, "ocr_text_required", "Pass the OCR text of the masked image");
  if (findAadhaar(ocrText, { checksum: false }).length)
    throw fail(422, "document_not_masked", "The image shows a full Aadhaar number: black out the first 8 digits before it is kept");
  return { ok: true };
}

// ---- 3. createAadhaarHandling -----------------------------------------------------------------------------------

function requireCtx(ctx) {
  if (typeof ctx?.actorId !== "string" || !ctx.actorId || typeof ctx?.actorType !== "string")
    throw fail(401, "unauthenticated", "No actor");
  return { actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null };
}
const opaque = (v, name) => {
  if (typeof v !== "string" || !OPAQUE.test(v)) throw fail(400, `invalid_${name}`, `${name} must be an opaque id`);
  return v;
};
/** Copy only the allow-listed keys of a client object; biometric keys are 422, any other key 400 (rule: never spread). */
function pickInput(input, allowed) {
  if (input === null || typeof input !== "object" || Array.isArray(input)) throw fail(400, "bad_body", "Expected an object");
  const keys = Object.keys(input);
  if (keys.some((k) => BIO.has(norm(k)))) throw fail(422, "biometric_refused", "Biometric data is never accepted or stored");
  const extra = keys.filter((k) => !allowed.includes(k));
  if (extra.length) throw fail(400, "unknown_fields", `${extra.length} unexpected field(s)`);
  return Object.fromEntries(allowed.map((k) => [k, input[k]]));
}

/**
 * The control in one object. D1-D4 and the registers are checked here, before anything runs; a bad combination
 * throws (500-class configuration error). `TBD — <owner>` values make it `provisional` with an alert instead.
 */
export function createAadhaarHandling(deps, options = {}) {
  const { adapter, fieldCipher, authorizationGuard, auditRecorder, purposeRegister, dataInventory, alertSink, clockSource } = deps ?? {};
  for (const [name, b, m] of [["purposeRegister", purposeRegister, "get"], ["dataInventory", dataInventory, "byClass"],
    ["alertSink", alertSink, "raise"], ["clockSource", clockSource, "now"]])
    if (typeof b?.[m] !== "function") throw new Error(`aadhaar handling needs ${name}`);
  const o = { ...DEFAULTS, need: NEEDS[0], storage: STORAGE[0], documents: DOCUMENTS[0], reveal: REVEAL[0], ...options };
  const { need, storage, reveal, aadhaarClass, vaultStore, vaultField, revealPermission, resourceType } = o;
  if (!NEEDS.includes(need)) throw new Error(`D1 need must be one of ${NEEDS.join(", ")}`);
  if (!STORAGE.includes(storage)) throw new Error(`D2 storage must be one of ${STORAGE.join(", ")}`);
  if (!DOCUMENTS.includes(o.documents)) throw new Error(`D3 documents must be one of ${DOCUMENTS.join(", ")}`);
  if (!REVEAL.includes(reveal)) throw new Error(`D4 reveal must be one of ${REVEAL.join(", ")}`);
  if (storage === "vault" && need !== "number") throw new Error("D2 vault needs D1 'number': only a number kept under a law is vaulted");
  if (reveal === "service-role" && storage !== "vault") throw new Error("D4 service-role needs D2 vault: there is nothing to reveal");

  // R02: another proof of identity, unless a law (a citation, not TBD) makes Aadhaar mandatory.
  const identityDocuments = Object.freeze([...(o.identityDocuments ?? [])]);
  if (need !== "none") {
    const mandatory = typeof o.aadhaarMandatoryBy === "string" && o.aadhaarMandatoryBy.trim() && !TBD.test(o.aadhaarMandatoryBy);
    if (!identityDocuments.includes("aadhaar")) throw new Error("identityDocuments must list \"aadhaar\" when D1 collects it");
    if (!mandatory && !identityDocuments.some((d) => d !== "aadhaar"))
      throw new Error("R02: offer another proof of identity, or name the law that makes Aadhaar mandatory in aadhaarMandatoryBy");
  }

  // R01 (D1): a legal basis per purpose. Every purpose that uses the class needs one, and each one uses the class.
  const legalBasis = Object.freeze({ ...(o.legalBasis ?? {}) });
  const users = (purposeRegister.list ? purposeRegister.list() : []).filter((p) => p.dataClasses?.includes(aadhaarClass)).map((p) => p.id);
  if (need === "none") {
    if (Object.keys(legalBasis).length || users.length || dataInventory.byClass(aadhaarClass).length)
      throw new Error(`D1 is "no Aadhaar" but ${aadhaarClass} is in the registers or legalBasis: remove it (see 17)`);
  } else {
    for (const [pid, basis] of Object.entries(legalBasis)) {
      if (!purposeRegister.get(pid)?.dataClasses?.includes(aadhaarClass)) throw new Error(`legalBasis: purpose ${pid} does not list ${aadhaarClass} in purposeRegister`);
      if (typeof basis !== "string" || !basis.trim()) throw new Error(`legalBasis: ${pid} needs the law relied on, or "TBD — legal owner"`);
    }
    const missing = users.filter((pid) => !(pid in legalBasis));
    if (missing.length) throw new Error(`purposes using ${aadhaarClass} with no D1 legal basis: ${missing.join(", ")}`);
    if (!Object.keys(legalBasis).length) throw new Error("D1 collects Aadhaar: name each purpose and its legal basis in legalBasis");
  }
  const undecided = Object.keys(legalBasis).filter((pid) => TBD.test(legalBasis[pid]));

  // R04, R09 (D2): the vault is its own store holding only the class, sealed by 05, with an HSM-held key.
  let keyUnconfirmed = false;
  if (storage === "vault") {
    if (typeof adapter?.transaction !== "function") throw new Error("D2 vault needs the vault adapter");
    if (typeof fieldCipher?.seal !== "function" || typeof fieldCipher?.open !== "function") throw new Error("D2 vault needs fieldCipher (05)");
    if (typeof auditRecorder?.write !== "function") throw new Error("D2 vault needs auditRecorder (13)");
    const rows = dataInventory.byClass(aadhaarClass);
    if (!rows.length || rows.some((r) => r.store?.name !== vaultStore))
      throw new Error(`R09: dataInventory must list ${aadhaarClass} in the ${vaultStore} store only`);
    if (!rows.some((r) => r.fields.includes(vaultField))) throw new Error(`R09: dataInventory has no ${vaultStore}.${vaultField} field`);
    if (dataInventory.byStore && dataInventory.byStore(vaultStore).some((r) => r.class !== aadhaarClass))
      throw new Error(`R09: the ${vaultStore} store holds only ${aadhaarClass}`);
    if (!fieldCipher.isHighRisk(vaultStore, vaultField)) throw new Error(`R04: list ${aadhaarClass} in fieldCipher's highRiskClasses (05 D3)`);
    const kp = o.keyProtection;
    if (typeof kp !== "string" || (kp !== HSM_PROTECTION && !TBD.test(kp)))           // "software" and anything else
      throw new Error(`R04: the vault key must be held in an HSM (keyProtection "${HSM_PROTECTION}"), or "TBD — counsel" while unconfirmed`);
    keyUnconfirmed = TBD.test(kp);
  }
  if (reveal === "service-role" && typeof authorizationGuard?.require !== "function") throw new Error("D4 service-role needs authorizationGuard (07)");

  const provisional = undecided.length > 0 || keyUnconfirmed;
  if (undecided.length) alertSink.raise(ALERTS.basisUndecided, { purposeIds: undecided, reason: "D1 legal basis TBD: Aadhaar collection refused for these purposes" });
  if (keyUnconfirmed) alertSink.raise(ALERTS.keyUnconfirmed, { reason: "vault key protection TBD: no number is stored" });

  const allowedPurpose = (purposeId) => {
    opaque(purposeId, "purposeId");
    if (!(purposeId in legalBasis)) throw fail(403, "aadhaar_purpose_not_allowed", "No purpose with a recorded legal basis allows Aadhaar here");
    if (TBD.test(legalBasis[purposeId])) throw fail(403, "aadhaar_basis_undecided", "The legal basis for Aadhaar under this purpose is not decided (D1)");
  };                     // each legalBasis purpose was checked to list the class at start-up; the registers are frozen
  const at = () => clockSource.now().toISOString();

  return Object.freeze({
    provisional,
    provisionalReasons: Object.freeze([...undecided.map((p) => `legal-basis:${p}`), ...(keyUnconfirmed ? ["vault-key"] : [])]),
    decisions: Object.freeze({ need, storage, documents: o.documents, reveal }),
    /** R02: the identity documents the identity step offers. */
    identityDocuments: () => identityDocuments,

    /**
     * R01, R04, R11, R12: a full number for a purpose whose legal basis allows it. D2 "none": checked and dropped; the
     * host may keep `last4`. D2 "vault": sealed by 05 BEFORE the vault transaction, stored, then the `data.create`
     * record written with `onFailure: "closed"` after it commits (the vault is its own database, so 13's table is not
     * in its transaction); no record, the row is deleted again and 503. The host keeps only `referenceKey` and `last4`.
     */
    async collect(ctx, input) {
      const actor = requireCtx(ctx);
      const { subjectId, purposeId, number } = pickInput(input, ["subjectId", "purposeId", "number"]);
      if (need === "none") throw fail(403, "aadhaar_not_collected", "This product does not collect Aadhaar (D1)");
      if (need === "offline") throw fail(403, "aadhaar_number_refused", "Only offline verification is accepted; the number is not taken (D1)");
      opaque(subjectId, "subjectId");
      allowedPurpose(purposeId);
      const digits = digitsOf(number);
      if (digits === null || !verhoeffValid(digits)) throw fail(400, "invalid_aadhaar", "Not a valid Aadhaar number");
      const out = { referenceKey: null, last4: digits.slice(-4), masked: MASK + digits.slice(-4) };
      if (storage === "none") return out;
      if (keyUnconfirmed) throw fail(503, "vault_key_unconfirmed", "The vault key protection is not confirmed (TBD — counsel): nothing is stored");
      const referenceKey = randomUUID();
      const sealed = (await fieldCipher.seal({ store: vaultStore, subjectId }, { [vaultField]: digits }))[vaultField];
      if (typeof sealed !== "string" || !sealed.startsWith("v1:")) throw fail(500, "not_sealed", "fieldCipher did not seal the number");
      const createdAt = at();
      await adapter.transaction((tx) => adapter.insert(tx, { referenceKey, subjectId, purposeId, sealed, createdAt, restricted: false }));
      try {
        await auditRecorder.write({ ...actor, eventType: "data.create", outcome: "success", subjectId, resourceType,
          resourceId: referenceKey, purposeId, dataClasses: [aadhaarClass] }, { onFailure: "closed" });
      } catch {
        try { await adapter.transaction((tx) => adapter.deleteRef(tx, referenceKey)); }
        catch { await alertSink.raise(ALERTS.unrecorded, { resourceId: referenceKey }); }
        throw fail(503, "audit_unavailable", "The audit trail is unavailable: the number was not kept");
      }
      return { ...out, referenceKey };
    },

    /**
     * R01, R03, R11 (D1 offline): the result of an offline check (masked XML, QR, DigiLocker), for the host to keep.
     * Only the method, the verifier's reference and at most the last 4 digits; a full number or biometric data is 422.
     */
    acceptOffline(ctx, input) {
      requireCtx(ctx);
      const v = pickInput(input, ["subjectId", "purposeId", "method", "verificationRef", "last4"]);
      if (need === "none") throw fail(403, "aadhaar_not_collected", "This product does not collect Aadhaar (D1)");
      opaque(v.subjectId, "subjectId");
      allowedPurpose(v.purposeId);
      if (!OFFLINE_METHODS.includes(v.method)) throw fail(400, "invalid_method", `method must be one of ${OFFLINE_METHODS.join(", ")}`);
      assertNoAadhaar({ verificationRef: v.verificationRef }, { checksum: false });
      opaque(v.verificationRef, "verificationRef");
      if (v.last4 !== undefined && v.last4 !== null && !(typeof v.last4 === "string" && /^\d{4}$/.test(v.last4)))
        throw fail(400, "invalid_last4", "last4 must be exactly 4 digits");
      return { subjectId: v.subjectId, purposeId: v.purposeId, method: v.method, verificationRef: v.verificationRef,
        last4: v.last4 ?? null, verifiedAt: at() };
    },

    /**
     * R08 (D4): the full number, for the named service role only. Order (rule 9): the guard first, then the vault
     * row in its own transaction, then 05's `open` after it, which writes the `data.read` with the purpose and
     * `onFailure: "closed"` before any value comes back. Missing and restricted references are the same 404.
     */
    async reveal(ctx, input) {
      const actor = requireCtx(ctx);
      const { referenceKey, purposeId } = pickInput(input, ["referenceKey", "purposeId"]);
      if (reveal === "nobody") throw fail(403, "aadhaar_reveal_disabled", "Nobody may reveal a full Aadhaar number (D4)");
      if (actor.actorType !== "service") throw fail(403, "aadhaar_reveal_service_only", "Only the D4 service role may reveal a full number; screens show the last 4 digits");
      opaque(referenceKey, "referenceKey");
      allowedPurpose(purposeId);
      await authorizationGuard.require({ id: actor.actorId, type: "service" }, revealPermission, null,
        { requestId: actor.requestId ?? undefined, sourceAddress: actor.sourceAddress, purposeId, resourceId: referenceKey });
      const row = await adapter.transaction((tx) => adapter.get(tx, referenceKey));
      if (!row || row.restricted) throw fail(404, "not_found", "No such reference");
      const opened = await fieldCipher.open(actor, { store: vaultStore, subjectId: row.subjectId, purposeId, resourceType, resourceId: referenceKey },
        { [vaultField]: row.sealed }, [vaultField]);
      return { number: String(opened[vaultField]), subjectId: row.subjectId };
    },

    /** 17's store eraser for the vault (`storeErasers` entry): restrict and erase a person's vaulted numbers. */
    storeEraser: Object.freeze({
      stage: "database",
      async restrict(subjectId, classId) { if (classId === aadhaarClass && adapter) await adapter.transaction((tx) => adapter.restrictSubject(tx, subjectId)); },
      async erase(subjectId, classId) { if (classId === aadhaarClass && adapter) await adapter.transaction((tx) => adapter.deleteSubject(tx, subjectId)); },
      async holds(subjectId, classId) {
        return classId === aadhaarClass && !!adapter && (await adapter.transaction((tx) => adapter.countSubject(tx, subjectId))) > 0;
      },
    }),

    /** R07 with this handler's D3. */
    checkDocument: (upload) => checkDocument(upload, { documents: o.documents }),
  });
}

// ---- 4. In-memory vault adapter ---------------------------------------------------------------------------------

/**
 * The readable reference for the vault store. Transactions run one at a time, like one shared connection; every
 * method refuses to run outside an open transaction, so a call made from the wrong place fails in tests.
 */
export function createMemoryVaultAdapter() {
  const rows = new Map();
  let open = null;
  let queue = Promise.resolve();
  let down = false;
  const inTx = (tx) => {
    if (down) throw new Error("vault store unavailable");
    if (!tx || tx !== open) throw new Error("vault adapter used outside its open transaction");
  };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        const tx = Object.freeze({ id: randomUUID() });
        open = tx;
        const snapshot = new Map([...rows].map(([k, v]) => [k, { ...v }]));
        try { return await work(tx); } catch (e) { rows.clear(); for (const [k, v] of snapshot) rows.set(k, v); throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insert(tx, row) { inTx(tx); if (rows.has(row.referenceKey)) throw new Error("duplicate reference"); rows.set(row.referenceKey, { ...row }); },
    async get(tx, referenceKey) { inTx(tx); const r = rows.get(referenceKey); return r ? { ...r } : null; },
    async deleteRef(tx, referenceKey) { inTx(tx); rows.delete(referenceKey); },
    async restrictSubject(tx, subjectId) { inTx(tx); for (const r of rows.values()) if (r.subjectId === subjectId) r.restricted = true; },
    async deleteSubject(tx, subjectId) { inTx(tx); for (const [k, r] of rows) if (r.subjectId === subjectId) rows.delete(k); },
    async countSubject(tx, subjectId) { inTx(tx); return [...rows.values()].filter((r) => r.subjectId === subjectId).length; },
    /** Test-only. */
    _rows: () => [...rows.values()].map((r) => ({ ...r })),
    _setDown(v) { down = v; },
  };
}
