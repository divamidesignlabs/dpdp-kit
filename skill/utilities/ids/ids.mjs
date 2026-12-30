// Reference utility for control 08 Unique IDs Only (../../controls/08-unique-ids-only.md).
// Plain JavaScript, Node 18+, no dependencies. Bindings are passed in and named as in ../../reference/conventions.md
// (identifierHasher, auditRecorder, authorizationGuard, recipientRegister, sessionStore, secretStore, clockSource,
// alertSink). Comments cite the control's R-IDs.
//
//  1. Opaque IDs: newPublicId, isPublicId, requireActor, checkIdSample (R06, R09, R14)
//  2. Checkers: findPersonalData, checkUrl (R15, R16) and createRedactionFilter (R16, R17)
//  3. actorRegistry and identifierIssuer: createActorRegistry (R01-R11, R13)
//  4. identityMappingStore: createIdentityMap (public IDs for internal keys, per-recipient IDs, guarded lookup) (R14, R18, R19)
//  5. createIdentityEraser: 17's store eraser for the mapping and identifier claims (R21, R22)
//  6. In-memory adapter

import { randomUUID } from "node:crypto";

export const ACTOR_TYPES = Object.freeze(["user", "staff", "service"]);
/** D3: a service actor names what it is. Jobs and integrations are actorType "service", each under its own ID. */
export const SERVICE_KINDS = Object.freeze(["service", "job", "integration"]);
export const IDENTIFIER_KINDS = Object.freeze(["loginName", "contact", "businessCode"]);
export const ACTOR_STATUSES = Object.freeze(["active", "disabled", "deleted", "restricted", "erased"]);
/** D2 for login names, contact details and business codes. Actor IDs are never reused under any option. */
export const REUSE = Object.freeze(["never", "after-erasure", "immediately"]);
/** D6. */
export const RECIPIENT_IDS = Object.freeze(["per-recipient", "same"]);
/** D7. "owning-service": no person may look up who is behind an ID. */
export const LOOKUP = Object.freeze(["role", "owning-service"]);
/** Values that must never stand for an actor (R06). Compared trimmed and lowercased; any integer <= 0 too. */
export const SPECIAL_ACTOR_IDS = Object.freeze(["system", "root", "admin", "anonymous", "unattributed", "null", "undefined",
  "nobody", "guest", "default", "none", "unknown"]);
/** Words that make a person's login name a shared or generic account when every part of the name is one (R03, R04). */
export const GENERIC_NAME_PARTS = Object.freeze(["admin", "administrator", "root", "sysadmin", "superuser", "test", "tester",
  "testing", "qa", "demo", "guest", "default", "sample", "temp", "shared", "common", "group", "team", "all", "support",
  "helpdesk", "desk", "service", "ops", "operations", "info", "contact", "hello", "office", "user", "users", "noreply", "reply", "vendor"]);
/** Field names createRedactionFilter().clean() replaces, compared lowercased without "_" and "-". */
export const PERSONAL_FIELDS = Object.freeze(["name", "firstname", "lastname", "fullname", "displayname", "email", "emailaddress",
  "phone", "phonenumber", "mobile", "loginname", "username", "login", "password", "otp", "code", "token", "accesstoken",
  "refreshtoken", "idtoken", "secret", "aadhaar", "pan", "address", "dob", "dateofbirth", "ip"]);
export const DEFAULT_INACTIVE_DAYS = 90;
/** What `displayIdFor` shows for a person 17 restricted. */
export const RESTRICTED_DISPLAY_ID = "restricted";
export const LIMITS = Object.freeze({ keyBytes: 200, sample: 100, knownValueMinLength: 3 });

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const UUID_ANY = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const UUID_SPLIT = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
const PHONE = /(?<![\d])(?:\+?91[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\d)/g;
/** Any E.164 number (`+` country code, 8 to 15 digits; single spaces or hyphens allowed): `phones: "e164"`. */
const PHONE_E164 = /(?<![\w+])\+[1-9](?:[ -]?\d){7,14}(?!\d)/g;
/**
 * Key formats a process may log without having loaded them (26 §8 step 8): a PEM private key, a payment-provider
 * secret key, an AWS access key ID. Run before every other rule, so no part of a key is left behind.
 */
export const KEY_FORMATS = Object.freeze([
  Object.freeze({ name: "private-key", pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g }),
  Object.freeze({ name: "secret-key", pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b/g }),
  Object.freeze({ name: "aws-key", pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g }),
]);
/** createRedactionFilter's `phones` option. */
export const PHONE_MODES = Object.freeze(["india", "e164"]);
const PATTERN_NAME = /^[a-z][a-z0-9-]{0,39}$/;
/** 12 digits, first 2-9, optional space or hyphen between groups of four: 39's shape, checksum or not (masking more is safe). */
const AADHAAR = /(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)/g;
const NAMESPACE = /^(?:recipient:)?[A-Za-z][A-Za-z0-9._-]{0,63}$/;
const REASON = /^[a-z][a-z-]{0,39}$/;

// ---- Errors -----------------------------------------------------------------------------------------------------

export class IdError extends Error {
  constructor(status, code, message) { super(message); this.name = "IdError"; this.status = status; this.code = code; }
}
/** Map any error to an HTTP answer. Unknown errors become 500 with no detail (no personal data in errors, rule 7). */
export function toHttp(error) {
  if (error instanceof IdError && error.status === 404) return { status: 404, body: { ...NOT_FOUND_BODY } };
  if (error instanceof IdError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (error && Number.isInteger(error.status) && typeof error.code === "string")
    return { status: error.status, body: { error: error.code, message: String(error.message ?? "") } };
  return { status: 500, body: { error: "internal", message: "Internal error" } };
}
const bad = (code, message) => new IdError(400, code, message);
/**
 * 07's out-of-scope answer, exactly (access.mjs `NOT_FOUND_BODY`): an unknown, malformed or restricted ID gets the same
 * status and body as a record outside the caller's scope (07 R11, 08 R20). Utilities import nothing at run time, so
 * the shared `NotFoundBody` type (shared-bindings.d.mts) pins both constants to the one literal, and the tests compare
 * the bodies byte for byte.
 */
export const NOT_FOUND_BODY = Object.freeze({ error: "not_found", message: "Not found." });
const NOT_FOUND = () => new IdError(404, NOT_FOUND_BODY.error, NOT_FOUND_BODY.message);

// ---- 1. Opaque IDs ----------------------------------------------------------------------------------------------

/** R14: a random UUIDv4 from the platform's secure generator: 122 random bits, no name, role, host or time. */
export function newPublicId() { return randomUUID(); }
export function isPublicId(value) { return typeof value === "string" && UUID_V4.test(value); }

export function isSpecialActorId(id) {
  if (typeof id !== "string") return true;
  const v = id.trim().toLowerCase();
  return !v || SPECIAL_ACTOR_IDS.includes(v) || (/^[-+]?\d+$/.test(v) && Number(v) <= 0);
}

/**
 * R06, R12: the verified actor of a request, from the server session (09) or auditContext (13), never from a header or
 * body. 401 when there is none, or when it is a special value (0, -1, "system", "anonymous", ...).
 */
export function requireActor(session) {
  const actorId = session?.actorId;
  const actorType = session?.actorType;
  if (isSpecialActorId(actorId) || !ACTOR_TYPES.includes(actorType))
    throw new IdError(401, "no_actor", "A verified actor from the server session is required");
  return Object.freeze({ actorId, actorType });
}

/**
 * T10: check a sample of external IDs (at least 100; 1 000 recommended). Problems: too-small, not-uuid-v4, duplicate,
 * ordered (sorted like a counter or a time-based ID), skewed (hex digits far from uniform). It cannot prove the
 * generator is cryptographic: examine the code for Math.random or counters too.
 */
export function checkIdSample(ids, { minSample = LIMITS.sample } = {}) {
  const list = Array.from(ids ?? [], String);
  const problems = [];
  if (list.length < minSample) problems.push({ code: "too-small", count: list.length });
  const notV4 = list.filter((x) => !UUID_V4.test(x)).length;
  if (notV4) problems.push({ code: "not-uuid-v4", count: notV4 });
  const dupes = list.length - new Set(list).size;
  if (dupes) problems.push({ code: "duplicate", count: dupes });
  if (list.length >= 20) {
    let up = 0;
    for (let i = 1; i < list.length; i++) if (list[i] > list[i - 1]) up++;
    const ratio = up / (list.length - 1);
    if (ratio > 0.65 || ratio < 0.35) problems.push({ code: "ordered", count: up });
  }
  const v4 = list.filter((x) => UUID_V4.test(x));
  if (v4.length >= 20) {
    const counts = new Array(16).fill(0);
    for (const id of v4) {
      const hex = id.replace(/-/g, "");
      for (let i = 0; i < 32; i++) if (i !== 12 && i !== 16) counts[parseInt(hex[i], 16)]++;   // skip version and variant
    }
    const expected = (v4.length * 30) / 16;
    const chi = counts.reduce((s, c) => s + ((c - expected) ** 2) / expected, 0);
    if (chi > 50) problems.push({ code: "skewed", count: Math.round(chi) });                    // 15 df: p << 0.0001
  }
  return { ok: problems.length === 0, problems };
}

// ---- 2. Checkers and the redaction filter -----------------------------------------------------------------------

function decoded(s) {
  let out = s.replace(/\+/g, " ");
  for (let i = 0; i < 2; i++) { try { out = decodeURIComponent(out); } catch { break; } }
  return out;
}
const digits = (s) => s.replace(/\D/g, "");

function textHits(text, where, known, scanText) {
  const hits = [];
  const plain = decoded(String(text)).replace(UUID_ANY, " ");                // opaque IDs are not phone numbers
  if (plain.match(EMAIL)) hits.push({ kind: "email", where });
  if (plain.match(PHONE)) hits.push({ kind: "phone", where });
  const lower = plain.toLowerCase();
  known.forEach((k, index) => {
    const d = digits(k);
    const tail = d.length > 10 ? d.slice(-10) : d;                            // a phone without its country code
    if (lower.includes(k.toLowerCase()) || (tail.length >= 8 && digits(plain).includes(tail))) hits.push({ kind: "known-value", where, index });
  });
  if (scanText) for (const h of scanText(plain)) hits.push({ kind: h.kind, where });
  return hits;
}

/**
 * R15, R16 (T11, T12): find personal data in a string (a log line, file name, cache key) or an object or array (a queue
 * message, an export row). Hits carry the kind and where it was (a JSON path), never the value. `knownValues`: the test
 * run's email, phone and name; a hit names its index. `scanText`: 28's `scanText` for Aadhaar and PAN.
 */
export function findPersonalData(value, { knownValues = [], scanText } = {}) {
  const known = knownValues.map(String).filter((k) => k.trim().length >= LIMITS.knownValueMinLength);
  const hits = [];
  const walk = (v, path, depth) => {
    if (depth > 20 || v === null || v === undefined) return;
    if (typeof v === "string" || typeof v === "number") { hits.push(...textHits(String(v), path, known, scanText)); return; }
    if (typeof v !== "object") return;
    for (const [k, x] of Object.entries(v)) {
      const p = Array.isArray(v) ? `${path}[${k}]` : `${path}.${k}`;
      hits.push(...textHits(k, `${p}(key)`, known, scanText));                 // a key can be an email too
      walk(x, p, depth + 1);
    }
  };
  walk(value, "$", 0);
  return hits;
}

/**
 * R14, R15 (T10, T11): a URL's path and query. Adds `sequential-id` for an all-digit path segment or a digit value of a
 * query key ending in "id" (/users/1042, ?userId=7). Relative URLs are read against a dummy base.
 */
export function checkUrl(url, options = {}) {
  let u;
  try { u = new URL(String(url), "http://relative.invalid"); } catch { throw bad("invalid_url", "Not a URL"); }
  const hits = [];
  u.pathname.split("/").filter(Boolean).forEach((seg, i) => {
    const s = decoded(seg);
    if (/^\d+$/.test(s)) hits.push({ kind: "sequential-id", where: `path[${i}]` });
    hits.push(...findPersonalData(s, options).map((h) => ({ ...h, where: `path[${i}]` })));
  });
  for (const [key, val] of u.searchParams) {
    if (/id$/i.test(key) && /^\d+$/.test(val)) hits.push({ kind: "sequential-id", where: `query.${key}` });
    hits.push(...findPersonalData({ [key]: val }, options).map((h) => ({ ...h, where: `query.${key}` })));
  }
  if (u.hash) hits.push(...findPersonalData(u.hash.slice(1), options).map((h) => ({ ...h, where: "hash" })));
  return hits;
}

function extraRules(extraPatterns) {
  if (!Array.isArray(extraPatterns)) throw new Error("extraPatterns must be an array of { name, pattern }");
  const builtIn = new Set(["email", "aadhaar", "phone", "redacted", ...KEY_FORMATS.map((k) => k.name)]);
  return extraPatterns.map((p) => {
    if (!PATTERN_NAME.test(p?.name ?? "") || builtIn.has(p.name))
      throw new Error("extraPatterns: each name is a short lowercase word (a-z, 0-9, -) that is not a built-in name");
    if (!(p.pattern instanceof RegExp)) throw new Error(`extraPatterns ${p.name}: pattern must be a RegExp`);
    const flags = p.pattern.flags.includes("g") ? p.pattern.flags : `${p.pattern.flags}g`;
    return { mask: `[${p.name}]`, pattern: new RegExp(p.pattern.source, flags) };
  });
}

/**
 * R16, R17: the `redactionFilter` binding (the kit's one filter; 13, 14, 15 and 16 take it). `text` replaces, in this
 * order: 26's loaded secrets (with `secretStore`), KEY_FORMATS (`[private-key]`, `[secret-key]`, `[aws-key]`), emails,
 * Aadhaar-shaped numbers (39 R06; before the phone rule, so any 12-digit Aadhaar shape reads `[aadhaar]`), Indian
 * mobile numbers (and, with `phones: "e164"`, any E.164 number) as `[phone]`, then each of `extraPatterns` as
 * `[<name>]`. `clean` returns a copy with PERSONAL_FIELDS and keys starting "aadhaar" replaced, Aadhaar-shaped number
 * leaves replaced, and every string passed through `text`.
 */
export function createRedactionFilter({ secretStore } = {}, { fields = PERSONAL_FIELDS, extraPatterns = [], phones = "india" } = {}) {
  const deny = new Set(fields.map((f) => String(f).toLowerCase().replace(/[_-]/g, "")));
  if (!PHONE_MODES.includes(phones)) throw new Error(`phones must be one of ${PHONE_MODES.join(", ")}`);
  const extras = extraRules(extraPatterns);
  const maskPart = (part) => {
    let out = part.replace(EMAIL, "[email]").replace(AADHAAR, "[aadhaar]").replace(PHONE, "[phone]");
    if (phones === "e164") out = out.replace(PHONE_E164, "[phone]");
    for (const x of extras) out = out.replace(x.pattern, x.mask);
    return out;
  };
  const text = (s) => {
    let out = String(s);
    if (secretStore?.redact) out = String(secretStore.redact(out));
    for (const k of KEY_FORMATS) out = out.replace(k.pattern, `[${k.name}]`);
    return out.split(UUID_SPLIT)                                                // odd parts are opaque IDs: kept as they are
      .map((part, i) => (i % 2 ? part : maskPart(part))).join("");
  };
  const clean = (obj, depth = 0) => {
    if (typeof obj === "string") return text(obj);
    if ((typeof obj === "number" || typeof obj === "bigint") && String(obj).replace(AADHAAR, "") !== String(obj)) return "[aadhaar]";
    if (obj === null || typeof obj !== "object" || depth > 20) return obj;
    if (Array.isArray(obj)) return obj.map((x) => clean(x, depth + 1));
    const out = {};
    for (const [k, v] of Object.entries(obj)) {
      const n = k.toLowerCase().replace(/[_-]/g, "");
      out[k] = deny.has(n) || n.startsWith("aadhaar") ? "[redacted]" : clean(v, depth + 1);
    }
    return out;
  };
  return Object.freeze({ text, clean: (obj) => clean(obj) });
}

// ---- 3. actorRegistry and identifierIssuer ----------------------------------------------------------------------

export function isGenericName(loginName) {
  const local = String(loginName).normalize("NFKC").trim().toLowerCase().split("@")[0];
  const parts = local.split(/[._\-+\s]+/).map((p) => p.replace(/\d+$/, "")).filter(Boolean);
  return parts.length > 0 && parts.every((p) => GENERIC_NAME_PARTS.includes(p));
}

function context(ctx) {
  const { actorId, actorType } = requireActor(ctx);
  return { actorId, actorType, requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null };
}

function transactor(adapter, alertSink) {
  return async (work, tx) => {
    if (tx) return work(tx);                                                   // the host's open transaction, same adapter
    try { return await adapter.transaction(work); } catch (e) {
      if (e instanceof IdError) throw e;
      await alertSink.raise("ids-store-unavailable", { error: e?.name ?? "Error" });
      throw new IdError(503, "store_unavailable", "The identity store is unavailable; nothing was changed");
    }
  };
}

const REGISTER_FIELDS = ["actorType", "kind", "owner", "loginName", "contacts", "businessCodes", "breakGlass"];

/**
 * `actorRegistry` and `identifierIssuer` in one object (R01-R11). Identifiers (login names, contact details, business
 * codes) are kept only as 14's keyed hash, so the registry holds no personal data; the person's details stay in the
 * host's own store, keyed by the issued actorId. Who may create, disable or remove accounts is 07's: call the guard first.
 */
export function createActorRegistry(deps, options = {}) {
  const { adapter, identifierHasher, auditRecorder, clockSource, alertSink, sessionStore, purposeRegister } = deps ?? {};
  if (!adapter?.transaction || !identifierHasher?.hash || !auditRecorder?.write || !clockSource?.now || !alertSink?.raise)
    throw new Error("createActorRegistry needs adapter, identifierHasher, auditRecorder, clockSource and alertSink");
  const { purposeId, reuse = "after-erasure", inactiveDays = DEFAULT_INACTIVE_DAYS } = options;
  if (typeof purposeId !== "string" || !purposeId) throw new Error("purposeId (the account-administration purpose) is required");
  if (purposeRegister && !purposeRegister.get(purposeId)) throw new Error(`purposeId ${purposeId} is not in purposeRegister`);
  if (!REUSE.includes(reuse)) throw new Error(`reuse (D2) must be one of ${REUSE.join(", ")}`);
  if (!Number.isInteger(inactiveDays) || inactiveDays < 1) throw new Error("inactiveDays (D8) must be a positive whole number of days");
  const run = transactor(adapter, alertSink);
  const now = () => clockSource.now().toISOString();

  async function hashAll(entries) {
    const out = new Map();
    for (const [kind, typed] of entries) {
      if (typeof typed !== "string" || !typed.trim()) throw bad("invalid_identifier", `${kind} must be a non-empty string`);
      const hash = await identifierHasher.hash(typed);                         // before the transaction (rule 9)
      if (!out.has(hash)) out.set(hash, kind);
    }
    return out;
  }
  const event = (c, eventType, actor, changedFields) => ({
    eventType, outcome: "success", actorId: c.actorId, actorType: c.actorType,
    subjectId: actor.actorType === "service" ? null : actor.actorId, resourceType: "account", resourceId: actor.actorId,
    purposeId, requestId: c.requestId, sourceAddress: c.sourceAddress, ...(changedFields ? { changedFields } : {}),
  });
  const endSessions = async (actorId, c) => {                                   // after commit (rule 9)
    if (!sessionStore) return;
    try { await sessionStore.terminateAllFor(actorId, { reason: "account-change", ctx: c }); }
    catch { await alertSink.raise("ids-session-end-failed", { actorId }); }
  };

  /** R09: the ID is issued here; a caller-supplied id is refused. R10: identifiers in use or retired are refused. */
  async function register(ctx, input) {
    if (!input || typeof input !== "object") throw bad("invalid_input", "An account description is required");
    for (const k of Object.keys(input)) {
      if (/^(id|actorid|publicid|accountid|userid)$/i.test(k)) throw bad("caller_id_refused", "IDs are issued by the server, never supplied");
      if (!REGISTER_FIELDS.includes(k)) throw bad("unknown_field", `Unknown field ${k}`);
    }
    const { actorType, kind = null, owner = null, loginName = null, contacts = [], businessCodes = [], breakGlass = false } = input;
    if (!ACTOR_TYPES.includes(actorType)) throw bad("invalid_actor_type", `actorType must be one of ${ACTOR_TYPES.join(", ")}`);
    const selfSignUp = ctx?.actorId === "anonymous" && ctx?.actorType === "user";
    if (selfSignUp && actorType !== "user") throw new IdError(403, "not_allowed", "Only a user account can be created without a session");
    const c = selfSignUp ? null : context(ctx);
    if (actorType === "service") {
      if (!SERVICE_KINDS.includes(kind)) throw bad("invalid_kind", `A service actor needs kind: ${SERVICE_KINDS.join(", ")} (D3)`);
      if (typeof owner !== "string" || !owner.trim()) throw bad("owner_required", "A service actor needs an owner role");
    } else {
      if (kind !== null) throw bad("invalid_kind", "kind is only for service actors");
      if (typeof loginName !== "string" || !loginName.trim()) throw bad("login_required", "A person's account needs a login name");
      if (isGenericName(loginName)) throw bad("generic_account", "Shared, generic, default and test accounts are not allowed (R03, R04)");
    }
    if (breakGlass !== false && (breakGlass !== true || actorType !== "staff")) throw bad("invalid_break_glass", "Only a staff account can be break-glass");
    if (!Array.isArray(contacts) || !Array.isArray(businessCodes)) throw bad("invalid_identifier", "contacts and businessCodes are lists");
    const claims = await hashAll([...(loginName ? [["loginName", loginName]] : []), ...contacts.map((v) => ["contact", v]),
      ...businessCodes.map((v) => ["businessCode", v])]);
    const actor = { actorId: newPublicId(), actorType, kind, owner, status: "active", statusReason: null, breakGlass, heldBy: null,
      heldSince: null, createdAt: now(), lastUsedAt: null };
    await run(async (tx) => {
      for (const hash of claims.keys())
        if (await adapter.claim(tx, hash)) throw new IdError(409, "identifier_unavailable", "That login name, contact or code cannot be used");
      await adapter.insertActor(tx, actor);
      for (const [hash, k] of claims) await adapter.insertClaim(tx, { hash, kind: k, actorId: actor.actorId, retiredAt: null });
      const by = c ?? { actorId: actor.actorId, actorType: "user", requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null };
      await auditRecorder.write(tx, event(by, "data.create", actor));                // R08: no account without its record
    });
    return { actorId: actor.actorId };
  }

  async function isAvailable(typed) {
    const [hash] = (await hashAll([["identifier", typed]])).keys();
    return run(async (tx) => !(await adapter.claim(tx, hash)));
  }

  /** R11: the account keeps its ID; the old value stays claimed by it for the D2 period and no longer signs in. */
  async function changeIdentifier(ctx, actorId, { kind, from = null, to = null } = {}) {
    const c = context(ctx);
    if (!IDENTIFIER_KINDS.includes(kind)) throw bad("invalid_kind", `kind must be one of ${IDENTIFIER_KINDS.join(", ")}`);
    if (!from && !to) throw bad("invalid_identifier", "Give from, to or both");
    if (kind === "loginName" && !to) throw bad("login_required", "A login name can be changed, not removed");
    if (kind === "loginName" && isGenericName(to)) throw bad("generic_account", "Shared, generic, default and test accounts are not allowed");
    const fromHash = from ? [...(await hashAll([[kind, from]])).keys()][0] : null;
    const toHash = to ? [...(await hashAll([[kind, to]])).keys()][0] : null;
    await run(async (tx) => {
      const actor = await adapter.actor(tx, actorId);
      if (!actor || actor.status !== "active") throw NOT_FOUND();
      if (fromHash) {
        const old = await adapter.claim(tx, fromHash);
        if (!old || old.actorId !== actorId || old.retiredAt) throw NOT_FOUND();
      }
      if (toHash && await adapter.claim(tx, toHash)) throw new IdError(409, "identifier_unavailable", "That login name, contact or code cannot be used");
      if (fromHash) {
        if (reuse === "immediately") await adapter.deleteClaim(tx, fromHash);
        else await adapter.retireClaim(tx, fromHash, now());
      }
      if (toHash) await adapter.insertClaim(tx, { hash: toHash, kind, actorId, retiredAt: null });
      await auditRecorder.write(tx, event(c, "data.update", actor, [kind]));
    });
    if (kind === "loginName") await endSessions(actorId, c);
    return { actorId };
  }

  async function setStatus(ctx, actorId, status, reason, eventType) {
    const c = context(ctx);
    if (!REASON.test(String(reason))) throw bad("invalid_reason", "reason must be a short lowercase code");
    const changed = await run(async (tx) => {
      const actor = await adapter.actor(tx, actorId);
      if (!actor || !["active", "disabled"].includes(actor.status) || actor.status === status) return false;
      await adapter.updateActor(tx, actorId, { status, statusReason: reason, heldBy: null, heldSince: null });
      if (status === "deleted" && reuse === "immediately") await adapter.deleteClaimsOf(tx, actorId);
      await auditRecorder.write(tx, event(c, eventType, actor, eventType === "data.update" ? ["status"] : undefined));
      return true;
    });
    if (changed) await endSessions(actorId, c);
    return { changed };
  }
  /** R07, R08. */
  const disable = (ctx, actorId, { reason }) => setStatus(ctx, actorId, "disabled", reason, "data.update");
  /** Soft delete: the row and its identifier claims stay, so nothing is reissued within D2 (R10). */
  const remove = (ctx, actorId, { reason = "removed" } = {}) => setStatus(ctx, actorId, "deleted", reason, "data.delete");

  async function markUsed(actorId) {
    await run(async (tx) => { await adapter.updateActor(tx, actorId, { lastUsedAt: now() }); });
  }

  /** R07 (D8): disable staff and service accounts unused for inactiveDays. Run from a job: ctx = auditContext.forJob(id). */
  async function disableInactive(ctx) {
    const c = context(ctx);
    const cutoff = clockSource.now().getTime() - inactiveDays * 86_400_000;
    const ids = await run(async (tx) => {
      const out = [];
      for (const a of await adapter.actors(tx, { status: "active" })) {
        if (a.actorType === "user") continue;                                // end-user accounts follow 17
        if (Date.parse(a.lastUsedAt ?? a.createdAt) > cutoff) continue;
        await adapter.updateActor(tx, a.actorId, { status: "disabled", statusReason: "inactive", heldBy: null, heldSince: null });
        await auditRecorder.write(tx, event(c, "data.update", a, ["status"]));
        out.push(a.actorId);
      }
      return out;
    });
    for (const id of ids) await endSessions(id, c);
    return { disabled: ids };
  }

  /**
   * R05, R03 (D4): may this typed login name sign in interactively? Matched through the keyed hash, so letter case and
   * spacing do not matter. Service identities are refused and alerted; a break-glass account only while checked out.
   */
  async function actorForSignIn(typedLoginName) {
    const [hash] = (await hashAll([["loginName", typedLoginName]])).keys();
    const out = await run(async (tx) => {
      const claim = await adapter.claim(tx, hash);
      if (!claim || claim.retiredAt || claim.kind !== "loginName") return { allowed: false, reason: "unknown" };
      const a = await adapter.actor(tx, claim.actorId);
      if (!a) return { allowed: false, reason: "unknown" };
      if (a.status !== "active") return { allowed: false, reason: "disabled" };
      if (a.actorType === "service") return { allowed: false, reason: "service-identity", actorId: a.actorId };
      if (a.breakGlass && !a.heldBy) return { allowed: false, reason: "not-checked-out", actorId: a.actorId };
      return { allowed: true, actorId: a.actorId, actorType: a.actorType, ...(a.breakGlass ? { heldBy: a.heldBy } : {}) };
    });
    if (out.reason === "service-identity") await alertSink.raise("service-identity-interactive-signin", { actorId: out.actorId });
    if (out.allowed && out.heldBy) await alertSink.raise("break-glass-signin", { actorId: out.actorId, heldBy: out.heldBy });
    const { actorId, ...rest } = out;
    return out.allowed ? out : rest;                                            // a refusal names no account
  }

  /** D4: one named person holds a break-glass account at a time; every check-out is alerted and recorded. */
  async function checkOut(ctx, accountId) {
    const c = context(ctx);
    if (c.actorType !== "staff") throw new IdError(403, "not_allowed", "Only staff can check out a break-glass account");
    const at = now();
    await run(async (tx) => {
      const a = await adapter.actor(tx, accountId);
      if (!a || !a.breakGlass || a.status !== "active") throw NOT_FOUND();
      if (a.heldBy && a.heldBy !== c.actorId) throw new IdError(409, "checked_out", "Checked out by another person");
      await adapter.updateActor(tx, accountId, { heldBy: c.actorId, heldSince: at });
      await auditRecorder.write(tx, event(c, "data.update", a, ["heldBy"]));
    });
    await alertSink.raise("break-glass-checkout", { actorId: accountId, heldBy: c.actorId });
    return { accountId, heldBy: c.actorId, heldSince: at };
  }
  async function checkIn(ctx, accountId) {
    const c = context(ctx);
    await run(async (tx) => {
      const a = await adapter.actor(tx, accountId);
      if (!a || !a.breakGlass || a.heldBy !== c.actorId) throw NOT_FOUND();
      await adapter.updateActor(tx, accountId, { heldBy: null, heldSince: null });
      await auditRecorder.write(tx, event(c, "data.update", a, ["heldBy"]));
    });
    await endSessions(accountId, c);
    return { accountId };
  }

  const get = (actorId) => run((tx) => adapter.actor(tx, actorId));
  /** R01, R07: the registry export for the access review. Rows hold IDs, types, owners and status only. */
  const list = (filter = {}) => run((tx) => adapter.actors(tx, filter));

  return Object.freeze({ register, isAvailable, changeIdentifier, disable, remove, markUsed, disableInactive, actorForSignIn,
    checkOut, checkIn, get, list });
}

// ---- 4. identityMappingStore ------------------------------------------------------------------------------------

function keyOf(internalKey) {
  if (typeof internalKey === "number" && Number.isSafeInteger(internalKey)) return String(internalKey);
  if (typeof internalKey === "string" && internalKey && Buffer.byteLength(internalKey, "utf8") <= LIMITS.keyBytes) return internalKey;
  throw bad("invalid_key", `internalKey must be a safe integer or a string of at most ${LIMITS.keyBytes} bytes`);
}
function namespaceOf(ns) {
  if (typeof ns !== "string" || !NAMESPACE.test(ns)) throw bad("invalid_namespace", "namespace must be a short name such as order or account");
  return ns;
}

/**
 * The ID-to-person mapping (R14, R18, R19). `publicIdFor` gives an existing internal key (a sequential integer is fine,
 * D1) its random public ID, created on first use and stored; `internalKeyFor` reverses it for the owning service.
 * `recipientIdFor` gives each recipient its own ID for a person (D6). `whoIs` lets the D7 role look up the person
 * behind any of them, through 07's guard, with every lookup recorded.
 */
export function createIdentityMap(deps, options = {}) {
  const { adapter, authorizationGuard, auditRecorder, recipientRegister, clockSource, alertSink } = deps ?? {};
  if (!adapter?.transaction || !auditRecorder?.write || !clockSource?.now || !alertSink?.raise)
    throw new Error("createIdentityMap needs adapter, auditRecorder, clockSource and alertSink");
  const { purposeId, recipientIds = "per-recipient", lookup = "role", lookupPermission = "identity:lookup" } = options;
  if (typeof purposeId !== "string" || !purposeId) throw new Error("purposeId (the purpose of identity lookups) is required");
  if (!RECIPIENT_IDS.includes(recipientIds)) throw new Error(`recipientIds (D6) must be one of ${RECIPIENT_IDS.join(", ")}`);
  if (!LOOKUP.includes(lookup)) throw new Error(`lookup (D7) must be one of ${LOOKUP.join(", ")}`);
  if (lookup === "role" && !authorizationGuard?.require) throw new Error("D7 \"role\" needs authorizationGuard");
  const run = transactor(adapter, alertSink);

  async function publicIdFor(namespace, internalKey, { subjectId = null, tx } = {}) {
    const ns = namespaceOf(namespace);
    const key = keyOf(internalKey);
    if (subjectId !== null && (typeof subjectId !== "string" || !subjectId)) throw bad("invalid_subject", "subjectId must be an opaque ID");
    return run(async (t) => {
      const row = await adapter.byKey(t, ns, key);
      if (row?.restricted) throw new IdError(409, "restricted", "This record is restricted pending erasure");
      if (row) return row.publicId;
      const created = { namespace: ns, internalKey: key, publicId: newPublicId(), subjectId, restricted: false };
      await adapter.insertMapping(t, created);
      return created.publicId;
    }, tx);
  }

  /**
   * For output (a CSV, a list, a history): the person's public ID, or the literal "restricted" once 17 restricted the
   * person, never the internal key. Decisions use `publicIdFor`, which throws 409 for a restricted person. Any other
   * error (a bad key, the store down) still throws.
   */
  async function displayIdFor(namespace, internalKey, options = {}) {
    try { return await publicIdFor(namespace, internalKey, options); } catch (e) {
      if (e instanceof IdError && e.status === 409 && e.code === "restricted") return RESTRICTED_DISPLAY_ID;
      throw e;
    }
  }

  /** The owning service's reverse step. Same 404 for a malformed, unknown or restricted ID (R20: an ID is no permission). */
  async function internalKeyFor(namespace, publicId, { tx } = {}) {
    const ns = namespaceOf(namespace);
    if (!isPublicId(publicId)) throw NOT_FOUND();
    const row = await run((t) => adapter.byPublicId(t, ns, publicId), tx);
    if (!row || row.restricted) throw NOT_FOUND();
    return row.internalKey;
  }

  function recipientNamespace(recipientId) {
    if (typeof recipientId !== "string" || !recipientRegister?.get?.(recipientId))   // before the transaction (rule 9)
      throw bad("unknown_recipient", "The recipient is not in recipientRegister");
    return recipientIds === "same" ? "subject" : `recipient:${recipientId}`;
  }
  /** R18 (D6): the ID one recipient sees for a person; another recipient sees a different one. */
  const recipientIdFor = async (recipientId, subjectId) =>
    publicIdFor(recipientNamespace(recipientId), subjectId, { subjectId });
  /** A recipient's ID back to the person, for the owning service (a processor's callback). */
  const subjectForRecipientId = async (recipientId, id) => internalKeyFor(recipientNamespace(recipientId), id);

  /** R19 (D7): who is behind an ID. 07's guard first; the lookup and its data.read record commit together, or neither. */
  async function whoIs(ctx, namespace, publicId) {
    const c = context(ctx);
    const ns = namespaceOf(namespace);
    if (lookup !== "role") throw new IdError(403, "lookup_disabled", "No person may look up who is behind an ID (D7)");
    await authorizationGuard.require({ id: c.actorId, type: c.actorType }, lookupPermission, null,
      { requestId: c.requestId ?? undefined, sourceAddress: c.sourceAddress, purposeId: ctx.purposeId ?? purposeId });   // before BEGIN
    if (!isPublicId(publicId)) throw NOT_FOUND();
    return run(async (tx) => {
      const row = await adapter.byPublicId(tx, ns, publicId);
      if (!row) throw NOT_FOUND();
      await auditRecorder.write(tx, {
        eventType: "data.read", outcome: "success", actorId: c.actorId, actorType: c.actorType, subjectId: row.subjectId,
        resourceType: "identity-mapping", resourceId: publicId, purposeId: ctx.purposeId ?? purposeId,
        requestId: c.requestId, sourceAddress: c.sourceAddress,
      });
      return { subjectId: row.subjectId, internalKey: row.internalKey, restricted: row.restricted };
    });
  }

  return Object.freeze({ publicIdFor, displayIdFor, internalKeyFor, recipientIdFor, subjectForRecipientId, whoIs });
}

// ---- 5. Store eraser for 17 -------------------------------------------------------------------------------------

/**
 * One `storeErasers` entry for 17 (R21, R22). `restrict` stops ordinary resolution of the person's IDs and their sign-in;
 * `erase` deletes their mapping rows and (unless D2 is "never") their identifier claims, and marks the actor row erased.
 * The actor row keeps only its opaque ID and type, so the audit trail, which 08 never touches, still points to one ID.
 */
export function createIdentityEraser({ adapter } = {}, { classIds, reuse = "after-erasure" } = {}) {
  if (!adapter?.transaction) throw new Error("createIdentityEraser needs adapter");
  if (!Array.isArray(classIds) || !classIds.length) throw new Error("classIds: the dataInventory classes this store holds");
  if (!REUSE.includes(reuse)) throw new Error(`reuse (D2) must be one of ${REUSE.join(", ")}`);
  const mine = (classId) => classIds.includes(classId);
  const setActor = async (tx, subjectId, status) => {
    const a = await adapter.actor(tx, subjectId);
    if (a && a.status !== "erased") await adapter.updateActor(tx, subjectId, { status, heldBy: null, heldSince: null });
  };
  return Object.freeze({
    stage: "database",
    restrict: (subjectId, classId) => (mine(classId) ? adapter.transaction(async (tx) => {
      await adapter.restrictMappings(tx, subjectId);
      await setActor(tx, subjectId, "restricted");
    }) : undefined),
    erase: (subjectId, classId) => (mine(classId) ? adapter.transaction(async (tx) => {
      await adapter.deleteMappings(tx, subjectId);
      if (reuse !== "never") await adapter.deleteClaimsOf(tx, subjectId);
      await setActor(tx, subjectId, "erased");
    }) : undefined),
    holds: async (subjectId, classId) => (mine(classId) ? adapter.transaction(async (tx) =>
      (await adapter.countMappings(tx, subjectId)) > 0 || (reuse !== "never" && (await adapter.countClaims(tx, subjectId)) > 0)) : false),
  });
}

// ---- 6. In-memory adapter ---------------------------------------------------------------------------------------

/**
 * The readable reference for the SQL in README.md. Transactions run one at a time, like one shared connection; every
 * method except `transaction` needs the open transaction's `tx` and throws outside it.
 */
export function createMemoryAdapter() {
  let state = { actors: new Map(), claims: new Map(), mappings: [] };
  let open = null;
  let down = false;
  let queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated identity store outage");
    if (!open || tx !== open) throw new Error("ids adapter called outside the open transaction: pass tx");
  };
  const clone = (s) => ({ actors: new Map([...s.actors].map(([k, v]) => [k, { ...v }])),
    claims: new Map([...s.claims].map(([k, v]) => [k, { ...v }])), mappings: s.mappings.map((m) => ({ ...m })) });
  const copy = (r) => (r ? { ...r } : null);
  return {
    transaction(work) {
      const run = queue.then(async () => {
        if (down) throw new Error("simulated identity store outage");
        const snapshot = clone(state);
        open = {};
        try { return await work(open); } catch (e) { state = snapshot; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insertActor(tx, row) {
      use(tx);
      if (state.actors.has(row.actorId)) throw new Error("duplicate actor_id");   // PRIMARY KEY
      state.actors.set(row.actorId, { ...row });
    },
    async actor(tx, actorId) { use(tx); return copy(state.actors.get(actorId)); },
    async updateActor(tx, actorId, changes) {
      use(tx);
      const a = state.actors.get(actorId);
      if (!a) return false;
      Object.assign(a, changes);
      return true;
    },
    async actors(tx, filter = {}) {
      use(tx);
      return [...state.actors.values()].filter((a) => Object.entries(filter).every(([k, v]) => a[k] === v)).map(copy);
    },
    async claim(tx, hash) { use(tx); return copy(state.claims.get(hash)); },
    async insertClaim(tx, row) {
      use(tx);
      if (state.claims.has(row.hash)) throw new Error("duplicate claim hash");     // PRIMARY KEY
      state.claims.set(row.hash, { ...row });
    },
    async retireClaim(tx, hash, at) { use(tx); const c = state.claims.get(hash); if (c) c.retiredAt = at; },
    async deleteClaim(tx, hash) { use(tx); state.claims.delete(hash); },
    async deleteClaimsOf(tx, actorId) {
      use(tx);
      for (const [h, c] of state.claims) if (c.actorId === actorId) state.claims.delete(h);
    },
    async countClaims(tx, actorId) { use(tx); return [...state.claims.values()].filter((c) => c.actorId === actorId).length; },
    async byKey(tx, namespace, internalKey) {
      use(tx);
      return copy(state.mappings.find((m) => m.namespace === namespace && m.internalKey === internalKey));
    },
    async byPublicId(tx, namespace, publicId) {
      use(tx);
      return copy(state.mappings.find((m) => m.namespace === namespace && m.publicId === publicId));
    },
    async insertMapping(tx, row) {
      use(tx);
      if (state.mappings.some((m) => m.publicId === row.publicId || (m.namespace === row.namespace && m.internalKey === row.internalKey)))
        throw new Error("duplicate mapping");                                    // UNIQUE (public_id), (namespace, internal_key)
      state.mappings.push({ ...row });
    },
    async restrictMappings(tx, subjectId) { use(tx); for (const m of state.mappings) if (m.subjectId === subjectId) m.restricted = true; },
    async deleteMappings(tx, subjectId) { use(tx); state.mappings = state.mappings.filter((m) => m.subjectId !== subjectId); },
    async countMappings(tx, subjectId) { use(tx); return state.mappings.filter((m) => m.subjectId === subjectId).length; },
    /** Test-only. */
    _state: () => clone(state),
    _setDown(value) { down = value; },
  };
}
