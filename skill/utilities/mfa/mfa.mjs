// Reference utility for DPDP control 06 Integrate SSO/MFA (../../controls/06-integrate-sso-mfa.md).
// Plain JavaScript, no dependencies, Node 18+ (node:crypto only). Every external helper is a binding passed in by its
// conventions name (adapter, authPolicy, sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard,
// roleStore, secretStore, notifier, alertSink, clockSource, credentialStore, identityVerifier, webauthnVerifier,
// identityProviderClient). Comments cite the control's R-IDs. Numbers for attempts and code lifetimes are 12's;
// session lifetimes are 09's; failed-attempt records are 14's (`attempts.record`); records go through 13.

import {
  constants, createCipheriv, createDecipheriv, createHash, createHmac, createPublicKey, hkdfSync, randomBytes, randomInt,
  randomUUID, scrypt as scryptCb, timingSafeEqual, verify as verifySignature,
} from "node:crypto";

// ---- 1. Fixed values ---------------------------------------------------------------------------------------------

/** R15: the one answer for an unknown account, a wrong password and a wrong code: the same body as 12's sign-in. */
export const SIGN_IN_FAILED = Object.freeze({ error: "sign_in_failed", message: "Sign-in failed. Check your details and try again.", captchaRequired: false });
/** Second factors this utility runs (D2). Email codes, PINs and security questions are never a factor (R04, R06). */
export const FACTOR_KINDS = Object.freeze(["passkey", "totp", "sms", "recovery"]);
export const REFUSED_FACTORS = Object.freeze(["email", "pin", "security-question"]);
/** What each sign-in route kind is (R01). */
export const ROUTE_KINDS = Object.freeze(["password", "second-factor", "step-up", "sso", "recovery", "enrol"]);
export const ROUTE_FACTORS = Object.freeze(["password", "passkey", "totp", "sms", "recovery", "sso", "reset-link", "identity-check"]);
/** R08 (NIST SP 800-63B-4): characters are Unicode code points after NFKC. */
export const PASSWORD_RULES = Object.freeze({ soleFactorMin: 15, withMfaMin: 8, max: 256 });
/** R10: scrypt (OWASP Password Storage: N=2^17, r=8, p=1) with a 16-byte salt per password. */
export const SCRYPT = Object.freeze({ N: 2 ** 17, r: 8, p: 1, keyLength: 32, saltBytes: 16 });
/** RFC 6238 TOTP: HMAC-SHA1, 6 digits, 30 s, one step either side; 160-bit seed (RFC 4226). */
export const TOTP = Object.freeze({ digits: 6, periodSeconds: 30, window: 1, secretBytes: 20 });
/** D6 recovery codes: 10 codes of 80 random bits, stored as SHA-256 hashes, each usable once. */
export const RECOVERY = Object.freeze({ count: 10, bytes: 10 });
/** Challenge, reset and step-up tokens: 256 random bits, stored only as a SHA-256 hash (R07, R12). */
export const TOKEN_BYTES = 32;
/** D7 default (policy): actions that need a second factor within the last 15 minutes. */
export const DEFAULT_STEP_UP = Object.freeze({ actions: Object.freeze(["factor.change", "password.change", "contact.change", "role.grant", "export.bulk"]), minutes: 15 });
/** ID-token signature algorithms accepted (R16). `none` and HMAC algorithms are never accepted. */
export const ID_TOKEN_ALGORITHMS = Object.freeze(["RS256", "PS256", "ES256", "EdDSA"]);
export const ALERTS = Object.freeze({ provisional: "mfa-provisional", noticeFailed: "mfa-notice-failed", auditFailed: "mfa-audit-failed", stepUpUnrecorded: "mfa-step-up-unrecorded" });
export const TEMPLATES = Object.freeze({ code: "mfa-code", factorChanged: "mfa-factor-changed", passwordChanged: "password-changed", reset: "password-reset", linked: "identity-linked" });
export const PERMISSIONS = Object.freeze({ revoke: "mfa:revoke", reset: "mfa:reset", link: "mfa:link" });

const OPAQUE = /^[A-Za-z0-9._:-]{1,128}$/;
const HASH43 = /^[A-Za-z0-9_-]{43}$/;
const isId = (v) => typeof v === "string" && OPAQUE.test(v);
const isTbd = (v) => typeof v === "string" && /^TBD\b/.test(v);
const sha = (s) => createHash("sha256").update(String(s), "utf8").digest("base64url");
const newToken = () => randomBytes(TOKEN_BYTES).toString("base64url");
const sameText = (a, b) => typeof a === "string" && typeof b === "string" && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

// ---- 2. Errors -----------------------------------------------------------------------------------------------------

export class MfaError extends Error {
  /** @param {number} status @param {string} code @param {string} message safe to show */
  constructor(status, code, message) { super(message); this.name = "MfaError"; this.status = status; this.code = code; }
}
const signInFailed = () => new MfaError(401, "sign_in_failed", SIGN_IN_FAILED.message);
const bug = (m) => new MfaError(500, "mfa_misuse", m);

/** Any error to `{ status, headers, body }`; 401 sign_in_failed is exactly SIGN_IN_FAILED (R15). */
export function toHttp(error) {
  const headers = { "Cache-Control": "no-store" };
  const status = Number.isInteger(error?.status) ? error.status : 500;
  if (error?.code === "sign_in_failed") return { status: 401, headers, body: { ...SIGN_IN_FAILED } };
  if (status >= 400 && status < 500) return { status, headers, body: { error: error.code ?? "refused", message: error.message } };
  if (status === 503) return { status, headers, body: { error: error.code ?? "unavailable", message: "Please try again shortly." } };
  return { status: 500, headers, body: { error: "internal_error", message: "Please try again shortly." } };
}

// ---- 3. Passwords (R08-R10) ------------------------------------------------------------------------------------------

const scrypt = (pw, salt, len, o) => new Promise((ok, no) => scryptCb(pw, salt, len, o, (e, k) => (e ? no(e) : ok(k))));
const normalisePassword = (pw) => String(pw ?? "").normalize("NFKC");

/** R08, R09: length only, never composition. `mfa`: the account has or needs a second factor. */
export function checkPassword(password, { mfa = false } = {}) {
  if (typeof password !== "string") return { ok: false, reason: "too_short" };
  const length = [...normalisePassword(password)].length;
  if (length < (mfa ? PASSWORD_RULES.withMfaMin : PASSWORD_RULES.soleFactorMin)) return { ok: false, reason: "too_short" };
  if (length > PASSWORD_RULES.max) return { ok: false, reason: "too_long" };
  return { ok: true };
}

/** R10: `$scrypt$ln=17,r=8,p=1$<salt>$<hash>`, base64url, salt per password. */
export async function hashPassword(password, params = SCRYPT) {
  const salt = randomBytes(params.saltBytes ?? SCRYPT.saltBytes);
  const key = await scrypt(normalisePassword(password), salt, params.keyLength, { N: params.N, r: params.r, p: params.p, maxmem: 256 * params.N * params.r + 1024 });
  return `$scrypt$ln=${Math.log2(params.N)},r=${params.r},p=${params.p}$${salt.toString("base64url")}$${key.toString("base64url")}`;
}

const DUMMY = { salt: Buffer.alloc(16), N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, key: Buffer.alloc(32) };
/** Constant-time check. `stored` null (unknown account) still runs one scrypt so timing does not tell (R15). */
export async function verifyPassword(stored, password) {
  const m = typeof stored === "string" && /^\$scrypt\$ln=(\d{1,2}),r=(\d{1,2}),p=(\d{1,2})\$([A-Za-z0-9_-]+)\$([A-Za-z0-9_-]+)$/.exec(stored);
  const p = m ? { N: 2 ** Number(m[1]), r: Number(m[2]), p: Number(m[3]), salt: Buffer.from(m[4], "base64url"), key: Buffer.from(m[5], "base64url") } : DUMMY;
  const key = await scrypt(normalisePassword(password), p.salt, p.key.length, { N: p.N, r: p.r, p: p.p, maxmem: 256 * p.N * p.r + 1024 });
  return Boolean(m) && timingSafeEqual(key, p.key);
}

// ---- 4. TOTP (RFC 6238), base32, sealed seeds (R07) ------------------------------------------------------------------

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export function base32Encode(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) { value = (value << 8) | b; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  return bits > 0 ? out + B32[(value << (5 - bits)) & 31] : out;
}
export function base32Decode(text) {
  let bits = 0, value = 0; const out = [];
  for (const ch of String(text).toUpperCase().replace(/[\s=-]/g, "")) {
    const i = B32.indexOf(ch); if (i < 0) throw new Error("not base32");
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}
/** The RFC 6238 code for a seed at a time-step counter. */
export function totpCode(secret, step, digits = TOTP.digits) {
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", secret).update(counter).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 10 ** digits).padStart(digits, "0");
}
const stepAt = (ms) => Math.floor(ms / 1000 / TOTP.periodSeconds);
function matchStep(secret, code, atMs) {
  const c = String(code ?? "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(c)) return null;
  const now = stepAt(atMs);
  for (let s = now - TOTP.window; s <= now + TOTP.window; s++) if (sameText(totpCode(secret, s), c)) return s;
  return null;
}

// The kit's sealed format `v1:<base64url(iv 12 | GCM tag 16 | ciphertext)>` (05, 18, 19), AES-256-GCM over the JSON value,
// key = HKDF-SHA256(secretStore value, info "dpdp-kit mfa v1"); the additional data binds a seed to its account and factor.
const HKDF_INFO = "dpdp-kit mfa v1";
function keyBytes(raw) {
  if (raw instanceof Uint8Array) return raw.length;
  return typeof raw !== "string" ? 0 : /^(?:[0-9a-fA-F]{2})+$/.test(raw) ? raw.length / 2 : Buffer.byteLength(raw, "utf8");
}
function deriveKey(raw, name) {
  if (keyBytes(raw) < 32) throw new MfaError(500, "weak_key", `secret ${name} must be at least 32 bytes`);
  const material = typeof raw === "string" ? Buffer.from(raw, /^(?:[0-9a-fA-F]{2})+$/.test(raw) ? "hex" : "utf8") : Buffer.from(raw);
  return Buffer.from(hkdfSync("sha256", material, Buffer.alloc(0), HKDF_INFO, 32));
}
const aadOf = (accountId, factorId) => Buffer.from([HKDF_INFO, accountId, factorId].join("\n"), "utf8");
function seal(key, value, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv).setAAD(aad);
  const ct = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
  return `v1:${Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url")}`;
}
function open(key, sealed, aad) {
  const b = Buffer.from(String(sealed).slice(3), "base64url");
  const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12)).setAAD(aad);
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8"));
}

/** R04: MFA means at least two different kinds (knowledge, possession, inherence); two of one kind are one factor. */
export function isMultiFactor(kinds) { return new Set(kinds).size >= 2; }
/** R05: a passkey with user verification is possession plus inherence or PIN; without it, possession only. */
export function kindsOf(method, { userVerified = false } = {}) {
  if (method === "passkey") return userVerified ? ["possession", "inherence"] : ["possession"];
  if (["totp", "sms", "recovery"].includes(method)) return ["possession"];
  if (["password", "pin", "security-question"].includes(method)) return ["knowledge"];
  throw bug(`unknown method ${method}`);
}

// ---- 5. ID tokens (R16) --------------------------------------------------------------------------------------------

const b64json = (part) => JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
/**
 * Verify an OIDC ID token before any claim is used: algorithm in the allow list, signature with the issuer's JWKS,
 * `iss`, `aud` (and `azp` with several audiences), `exp`, `iat`, `nonce`. Throws on any failure. Replay is checked
 * by the caller (one use per token). `jwks` is `{ keys: JsonWebKey[] }` from `identityProviderClient.jwks(issuer)`.
 */
export function verifyIdToken(idToken, { issuer, clientId, nonce, jwks, nowMs, algorithms = ID_TOKEN_ALGORITHMS, skewSeconds = 60 }) {
  const fail = (why) => { throw new MfaError(401, "sso_failed", `ID token refused: ${why}`); };
  const parts = typeof idToken === "string" ? idToken.split(".") : [];
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]*$/.test(p))) fail("malformed");
  let header, claims;
  try { header = b64json(parts[0]); claims = b64json(parts[1]); } catch { fail("malformed"); }
  if (!algorithms.includes(header.alg) || !ID_TOKEN_ALGORITHMS.includes(header.alg)) fail("algorithm");
  const keys = (jwks?.keys ?? []).filter((k) => (header.kid ? k.kid === header.kid : true) && (!k.use || k.use === "sig"));
  if (keys.length !== 1) fail("key");
  let ok = false;
  try {
    const key = createPublicKey({ key: keys[0], format: "jwk" });
    const data = Buffer.from(`${parts[0]}.${parts[1]}`), sig = Buffer.from(parts[2], "base64url");
    if (header.alg === "RS256") ok = verifySignature("sha256", data, key, sig);
    else if (header.alg === "PS256") ok = verifySignature("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, sig);
    else if (header.alg === "ES256") ok = verifySignature("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
    else ok = verifySignature(null, data, key, sig);
  } catch { ok = false; }
  if (!ok) fail("signature");
  const now = nowMs / 1000;
  if (claims.iss !== issuer) fail("issuer");
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(clientId) || (aud.length > 1 && claims.azp !== clientId)) fail("audience");
  if (typeof claims.exp !== "number" || claims.exp <= now - skewSeconds) fail("expired");
  if (typeof claims.iat === "number" && claims.iat > now + skewSeconds) fail("issued in the future");
  if (typeof nonce !== "string" || !nonce || !sameText(claims.nonce, nonce)) fail("nonce");
  if (typeof claims.sub !== "string" || !claims.sub || claims.sub.length > 255) fail("subject");
  return Object.freeze({ ...claims });
}

// ---- 6. authPolicy (R01, R02, D1-D8) ---------------------------------------------------------------------------------

const normPath = (p) => { let s = String(p ?? ""); try { s = decodeURIComponent(s); } catch { /* keep */ } return (s.toLowerCase().replace(/\/{2,}/g, "/").replace(/(.)\/$/, "$1")); };
const routeKey = (r) => (typeof r === "string" ? r.trim().replace(/^(\S+)\s+(\S+)$/, (_, m, p) => `${m.toUpperCase()} ${normPath(p)}`) : `${String(r?.method ?? "").toUpperCase()} ${normPath(r?.path)}`);
const oneOf = (v, list, name) => { if (!list.includes(v)) throw new Error(`${name} must be one of ${list.join(", ")}`); return v; };

/**
 * Validate the route inventory and the D1-D8 answers. Unknown or refused values stop start-up. `identityProviders`:
 * `{ [issuer]: { clientId, enforced?, mfaValues?, phishingResistantValues?, algorithms? } }` (D4 per provider).
 */
export function loadAuthPolicy(def = {}) {
  const { routes, mfaScope = "data-readers", secondFactors = ["passkey", "totp", "sms"], adminFactor = "required", sso = "enforced",
    firstSsoSignIn = "link-only", recovery = "both", stepUp = {}, rememberDevice = "never", identityProviders = {} } = def;
  oneOf(mfaScope, ["staff", "data-readers", "all"], "mfaScope (D1)");
  if (!Array.isArray(secondFactors) || !secondFactors.length) throw new Error("secondFactors (D2) must list at least one factor");
  for (const f of secondFactors) {
    if (REFUSED_FACTORS.includes(f)) throw new Error(`${f} is never a second factor (R04, R06)`);
    oneOf(f, ["passkey", "totp", "sms"], "secondFactors (D2)");
  }
  if (!secondFactors.some((f) => f !== "sms")) throw new Error("SMS is offered only beside a stronger factor (R06)");
  oneOf(adminFactor, ["required", "offered"], "adminFactor (D3)");
  if (adminFactor === "required" && !secondFactors.includes("passkey")) throw new Error("adminFactor required needs passkey in secondFactors (D3)");
  oneOf(sso, ["optional", "enforced", "sso-only"], "sso (D4)");
  oneOf(firstSsoSignIn, ["link-only"], "firstSsoSignIn (D5): the utility links only to pre-created accounts");
  oneOf(recovery, ["codes", "support", "both"], "recovery (D6)");
  oneOf(rememberDevice, ["never"], "rememberDevice (D8): the utility offers no remembered device");
  const actions = stepUp.actions ?? DEFAULT_STEP_UP.actions, minutes = stepUp.minutes ?? DEFAULT_STEP_UP.minutes;
  if (!Array.isArray(actions) || !actions.every((a) => typeof a === "string" && a)) throw new Error("stepUp.actions (D7) must be a list");
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) throw new Error("stepUp.minutes (D7) must be 1 to 60");
  if (!Array.isArray(routes) || !routes.length) throw new Error("routes: list every sign-in route with its factors (R01)");
  const table = new Map();
  for (const r of routes) {
    const key = routeKey(r);
    if (!/^[A-Z]+ \/\S*$/.test(key)) throw new Error(`route ${key}: method and path required`);
    oneOf(r.kind, ROUTE_KINDS, `route ${key} kind`);
    if (!Array.isArray(r.factors) || !r.factors.length) throw new Error(`route ${key}: list its factors (R01)`);
    for (const f of r.factors) { if (REFUSED_FACTORS.includes(f)) throw new Error(`route ${key}: ${f} is never a factor`); oneOf(f, ROUTE_FACTORS, `route ${key} factor`); }
    if (table.has(key)) throw new Error(`route ${key} listed twice`);
    table.set(key, Object.freeze({ key, kind: r.kind, factors: Object.freeze([...r.factors]) }));
  }
  const providers = new Map();
  for (const [issuer, p] of Object.entries(identityProviders)) {
    if (!/^https:\/\/\S+$/.test(issuer) || typeof p?.clientId !== "string" || !p.clientId) throw new Error(`identity provider ${issuer}: https issuer and clientId required`);
    providers.set(issuer, Object.freeze({ issuer, clientId: p.clientId, enforced: p.enforced ?? sso !== "optional",
      mfaValues: Object.freeze([...(p.mfaValues ?? ["mfa"])]), phishingResistantValues: Object.freeze([...(p.phishingResistantValues ?? ["phr", "phrh"])]),
      algorithms: Object.freeze([...(p.algorithms ?? ID_TOKEN_ALGORITHMS)]) }));
  }
  return Object.freeze({
    mfaScope, secondFactors: Object.freeze([...secondFactors]), adminFactor, sso, firstSsoSignIn, recovery, rememberDevice,
    stepUp: Object.freeze({ actions: Object.freeze([...actions]), minutes }),
    routes: Object.freeze([...table.values()]),
    route: (r) => table.get(routeKey(r)) ?? null,
    provider: (issuer) => providers.get(issuer) ?? null,
    /** R01: the routes a code search found that the inventory does not list. */
    checkRoutes: (found) => ({ unlisted: [...new Set((found ?? []).map(routeKey))].filter((k) => !table.has(k)) }),
  });
}

// ---- 7. In-memory adapter ------------------------------------------------------------------------------------------

/**
 * In-memory adapter: the readable reference (SQL in README.md). Like one database connection it runs one transaction
 * at a time, and every call must pass the open transaction's `tx`; a call outside it throws.
 */
export function createMemoryAdapter() {
  let factors = [], tokens = new Map(), links = [];
  let open = null, queue = Promise.resolve(), down = false;
  const use = (tx) => { if (down) throw new Error("simulated mfa store outage"); if (!open || tx !== open) throw new Error("mfa adapter called outside the open transaction: pass tx"); };
  const clone = (x) => (x ? structuredClone(x) : null);
  return {
    transaction(work) {
      const run = queue.then(async () => {
        if (down) throw new Error("simulated mfa store outage");
        const snap = [structuredClone(factors), new Map(structuredClone([...tokens])), structuredClone(links)];
        open = {};
        try { return await work(open); } catch (e) { [factors, tokens, links] = snap; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async factorsFor(tx, accountId) { use(tx); return factors.filter((f) => f.accountId === accountId).map(clone); },
    async putFactor(tx, row) { use(tx); const i = factors.findIndex((f) => f.factorId === row.factorId); if (i < 0) factors.push(clone(row)); else factors[i] = clone(row); },
    async token(tx, key) { use(tx); return clone(tokens.get(key)); },
    async putToken(tx, row) { use(tx); tokens.set(row.key, clone(row)); },
    async deleteExpired(tx, nowMs) { use(tx); let n = 0; for (const [k, r] of tokens) if (r.expiresAt <= nowMs) { tokens.delete(k); n += 1; } return n; },
    async link(tx, issuer, subject) { use(tx); return clone(links.find((l) => l.issuer === issuer && l.subject === subject)); },
    async linksFor(tx, accountId) { use(tx); return links.filter((l) => l.accountId === accountId).map(clone); },
    async putLink(tx, row) { use(tx); if (links.some((l) => l.issuer === row.issuer && l.subject === row.subject)) return false; links.push(clone(row)); return true; },
    /** Test-only. */
    _factors: () => factors.map(clone), _tokens: () => [...tokens.values()].map(clone), _links: () => links.map(clone),
    _setDown(v) { down = v; },
  };
}

// ---- 8. The MFA service ----------------------------------------------------------------------------------------------

/**
 * @param {object} deps see README "Bindings". `identityVerifier`, `webauthnVerifier` and `identityProviderClient` are
 *   needed only for support reset, passkeys and SSO.
 * @param {object} options `securityPurposeId` (required), `origin` and `rpId` (passkeys), `totpIssuer`, `sealKeyName`,
 *   `resetLinkMinutes` ("TBD — owner": provisional), `enrolAtSignIn`, `channels`, `idFactory`
 */
export function createMfa(deps, options = {}) {
  const { adapter, authPolicy, sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard, roleStore, secretStore,
    notifier, alertSink, clockSource, credentialStore, identityVerifier, webauthnVerifier, identityProviderClient } = deps ?? {};
  for (const n of ["adapter", "authPolicy", "sessionStore", "rateLimiter", "attempts", "auditRecorder", "authorizationGuard", "roleStore",
    "secretStore", "notifier", "alertSink", "clockSource", "credentialStore"]) if (!deps?.[n]) throw new Error(`mfa needs ${n}`);
  const { securityPurposeId, origin = null, rpId = null, totpIssuer = "App", sealKeyName = "mfa-seal-key", resetLinkMinutes = "TBD — owner",
    enrolAtSignIn = true, idFactory = () => randomUUID() } = options;
  if (!isId(securityPurposeId)) throw new Error("options.securityPurposeId is required: the purposeRegister id for security monitoring");
  if (authPolicy.secondFactors.includes("passkey") && (!/^https:\/\/[^/]+$/.test(origin ?? "") || !rpId || !new URL(origin).hostname.endsWith(rpId)))
    throw new Error("passkeys need options.origin (https://host) and options.rpId (that host or a parent domain)");
  const provisional = [];
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hides the cause */ } };
  let resetMs;
  if (isTbd(resetLinkMinutes)) { resetMs = 15 * 60_000; provisional.push("resetLinkMinutes"); void alert(ALERTS.provisional, { provisional: ["resetLinkMinutes"], runningAt: 15 }); }
  else if (Number.isInteger(resetLinkMinutes) && resetLinkMinutes >= 1 && resetLinkMinutes <= 60) resetMs = resetLinkMinutes * 60_000;
  else throw new Error("resetLinkMinutes must be 1 to 60, or \"TBD — owner\"");
  let codeSeconds = 300;                                                       // 12's otp-verify code lifetime
  try { codeSeconds = rateLimiter.policy?.("otp-verify")?.codeLifetimeSeconds ?? 300; } catch { /* 12 default */ }
  const challengeMs = codeSeconds * 1000;
  const now = () => clockSource.now().getTime();
  const tx = (work) => adapter.transaction(work);

  const ctxOf = (ctx) => {
    if (!ctx || !isId(ctx.actorId) || typeof ctx.actorType !== "string") throw bug("pass auditContext.fromRequest(req, { publicRoute }) as ctx");
    return { actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null,
      ...(typeof ctx.userAgent === "string" ? { userAgent: ctx.userAgent } : {}) };   // 13 encodes and cuts it (14 R09)
  };
  const sessionOf = (s) => {
    if (!s || !isId(s.sessionRef) || !isId(s.actorId) || !["user", "staff"].includes(s.actorType)) throw new MfaError(401, "session_required", "Please sign in.");
    return { sessionRef: s.sessionRef, actorId: s.actorId, actorType: s.actorType };
  };
  const guardCtx = (c) => ({ requestId: c.requestId ?? undefined, sourceAddress: c.sourceAddress });
  const event = (eventType, c, subjectId, resourceType, resourceId, extra = {}) => ({ eventType, outcome: "success", actorId: c.actorId,
    actorType: c.actorType, subjectId, resourceType, resourceId, purposeId: securityPurposeId, requestId: c.requestId, sourceAddress: c.sourceAddress, ...extra });
  const notify = async (accountId, templateId, data) => {
    try { const r = await notifier.send(accountId, templateId, data); if (r?.ok === false || r?.status === "failed") throw new Error("failed"); }
    catch { await alert(ALERTS.noticeFailed, { templateId }); }
  };
  /** 14 records every attempt (R19); its 503 under D4 "closed" reaches the caller. */
  const record = (c, a, t) => attempts.record(c, { channel: "web", ...a, ...(c.userAgent === undefined ? {} : { userAgent: c.userAgent }) },
    t === undefined ? {} : { tx: t });
  const outcomeOf = (category) => (["rate_limited", "account_locked", "captcha_required"].includes(category) ? "denied" : "failure");
  const sealKey = async () => deriveKey(await secretStore.read(sealKeyName), sealKeyName);

  /** R02: from stored roles, never the request. An unknown role counts as privileged (strictest); store down: 503. */
  async function requirementFor(accountId) {
    let who;
    try { who = await roleStore.rolesFor(accountId); } catch { throw new MfaError(503, "policy_unavailable", "Please try again shortly."); }
    if (!who || !["user", "staff"].includes(who.actorType)) return null;
    const roles = (who.roles ?? []).map((id) => authorizationGuard.catalogue.role(id));
    const privileged = roles.some((r) => !r || r.privileged);
    const mfa = authPolicy.mfaScope === "all" || who.actorType === "staff" || privileged || (authPolicy.mfaScope === "data-readers" && roles.length > 0);
    const phr = authPolicy.adminFactor === "required" && privileged;
    return { actorType: who.actorType, mfa: mfa || phr, phr };
  }
  const usable = (f) => f.status === "active" && (f.kind === "recovery" ? authPolicy.recovery !== "support" : authPolicy.secondFactors.includes(f.kind));
  const methodsFor = (active, phr) => FACTOR_KINDS.filter((k) => active.some((f) => f.kind === k && usable(f)) && (!phr || k === "passkey"));

  /** A challenge row: random token, stored hashed, bound to the account, single-use, 12's code lifetime (R07, R11). */
  async function openChallenge(purpose, accountId, req, base, { firstKinds, sessionRef = null, onOpened } = {}) {
    const token = newToken(), at = now(), webauthnChallenge = newToken();
    const out = await tx(async (t) => {
      const active = (await adapter.factorsFor(t, accountId)).filter((f) => f.status === "active");
      const methods = methodsFor(active, req.phr);
      const enrolRequired = purpose === "signin" && active.length === 0;
      if (!methods.length && !(enrolRequired && enrolAtSignIn)) return null;
      await adapter.putToken(t, { key: `ch:${sha(token)}`, kind: "challenge", accountId, expiresAt: at + challengeMs, usedAt: null,
        data: { purpose, actorType: req.actorType, kinds: firstKinds, mfa: req.mfa, phr: req.phr, sessionRef, webauthnChallenge, codeHash: null,
          codeExpiresAt: null, ref: String(idFactory()), channel: base.channel, identifierHash: base.identifierHash ?? null, priorFailures: base.priorFailures ?? null } });
      if (onOpened) await onOpened(t);                                          // 14's record, in the same transaction
      return { methods, enrolRequired };
    });
    if (!out) return null;
    return { status: 202, challenge: token, methods: out.methods, enrolRequired: out.enrolRequired, webauthnChallenge, expiresAt: new Date(at + challengeMs).toISOString() };
  }
  async function loadChallenge(token, purpose) {
    if (typeof token !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
    return tx(async (t) => {
      const row = await adapter.token(t, `ch:${sha(token)}`);
      if (!row || row.kind !== "challenge" || row.usedAt !== null || row.data.purpose !== purpose) return null;
      return { ...row, factors: (await adapter.factorsFor(t, row.accountId)).filter((f) => f.status === "active") };
    });
  }

  /**
   * Check one proof against a challenge. Counts the check with 12 first (`otp-verify` on `mfa:<accountId>`, across
   * codes: a new code never resets it). Returns `{ kinds, update }` or the failure category. Runs outside any transaction.
   */
  async function checkProof(ch, input) {
    const { method, code, credentialId, assertion } = input ?? {};
    if (!methodsFor(ch.factors, ch.data.phr).includes(method)) return { category: "bad_second_factor" };
    if (!(await rateLimiter.consume("otp-verify", `mfa:${ch.accountId}`)).allowed) return { category: "rate_limited" };
    if (method === "totp") {
      const key = await sealKey();
      for (const f of ch.factors.filter((x) => x.kind === "totp")) {
        const step = matchStep(base32Decode(open(key, f.data.secret, aadOf(f.accountId, f.factorId))), code, now());
        if (step === null) continue;
        if (step <= (f.data.lastStep ?? -1)) return { category: "bad_otp" };   // R07: a TOTP code is never accepted twice
        return { kinds: kindsOf("totp"), update: { factorId: f.factorId, lastStep: step } };
      }
      return { category: "bad_otp" };
    }
    if (method === "sms") {
      if (!ch.data.codeHash || ch.data.codeExpiresAt <= now()) return { category: "expired_otp" };
      return sameText(sha(String(code ?? "").replace(/\s/g, "")), ch.data.codeHash) ? { kinds: kindsOf("sms") } : { category: "bad_otp" };
    }
    if (method === "recovery") {
      const h = sha(String(code ?? "").toUpperCase().replace(/[\s-]/g, ""));
      const f = ch.factors.find((x) => x.kind === "recovery" && x.data.codes.includes(h));
      return f ? { kinds: kindsOf("recovery"), update: { factorId: f.factorId, usedCode: h } } : { category: "bad_second_factor" };
    }
    const f = ch.factors.find((x) => x.kind === "passkey" && x.data.credentialId === credentialId);   // passkey
    if (!f || !webauthnVerifier) return { category: "bad_second_factor" };
    const r = await webauthnVerifier.verifyAssertion({ response: assertion, expectedChallenge: ch.data.webauthnChallenge, expectedOrigin: origin,
      expectedRpId: rpId, credential: { id: f.data.credentialId, publicKey: f.data.publicKey, counter: f.data.counter } });
    // R05: origin and RP ID checked here too, whatever the library did; a counter that went back is a cloned key.
    if (r?.verified !== true || r.origin !== origin || r.rpId !== rpId) return { category: "bad_second_factor" };
    if (f.data.counter > 0 && !(r.counter > f.data.counter)) return { category: "bad_second_factor" };
    return { kinds: kindsOf("passkey", { userVerified: r.userVerified === true }), phishingResistant: true,
      update: { factorId: f.factorId, counter: r.counter ?? 0 } };
  }
  /** Apply a proof's change to its factor inside the transaction; false when it lost a race (used code, older step). */
  async function applyUpdate(t, accountId, update) {
    if (!update) return true;
    const f = (await adapter.factorsFor(t, accountId)).find((x) => x.factorId === update.factorId && x.status === "active");
    if (!f) return false;
    if (update.lastStep !== undefined) { if ((f.data.lastStep ?? -1) >= update.lastStep) return false; f.data.lastStep = update.lastStep; }
    if (update.usedCode !== undefined) { const i = f.data.codes.indexOf(update.usedCode); if (i < 0) return false; f.data.codes[i] = null; }
    if (update.counter !== undefined) f.data.counter = update.counter;
    f.updatedAt = now();
    await adapter.putFactor(t, f);
    return true;
  }

  /** The session after a second factor: a new ID from 09, 14's success record inside its transaction (R11, R19). */
  async function finishSignIn(c, ch, kinds, flow) {
    const actor = { actorId: ch.accountId, actorType: ch.data.actorType };
    const session = await sessionStore.create(actor, c, { onCreated: (t) => record(c, { flow, outcome: "success", accountId: ch.accountId,
      actorType: ch.data.actorType, channel: ch.data.channel, ...(ch.data.identifierHash ? { identifierHash: ch.data.identifierHash } : {}),
      ...(Number.isInteger(ch.data.priorFailures) ? { priorFailures: ch.data.priorFailures } : {}) }, t) });
    if (isMultiFactor(kinds)) {                                                  // a second factor now: fresh for D7
      try { await tx((t) => adapter.putToken(t, { key: `su:${session.sessionRef}`, kind: "step-up", accountId: ch.accountId, expiresAt: now() + authPolicy.stepUp.minutes * 60_000, usedAt: null, data: { at: now() } })); }
      catch { await alert(ALERTS.stepUpUnrecorded, { requestId: c.requestId }); }   // no freshness: the next D7 action asks again
    }
    return { status: 200, session, strength: { kinds: [...new Set(kinds)], multiFactor: isMultiFactor(kinds), phishingResistant: kinds.includes("inherence") || ch.data.phishingResistant === true } };
  }

  /** Verify a proof and consume the challenge. Returns `{ ch, kinds }` or throws 401 sign_in_failed after 14's record. */
  async function prove(c, token, purpose, input, { sessionRef, onConsumed } = {}) {
    const ch = await loadChallenge(token, purpose);
    if (!ch || (sessionRef !== undefined && ch.data.sessionRef !== sessionRef)) throw signInFailed();   // no account to name
    const actor = { ...c, actorId: ch.accountId, actorType: ch.data.actorType };   // the password (or session) named the account
    const flow = purpose === "stepup" ? "stepup" : input?.method === "recovery" ? "recovery" : "mfa";
    const fail = async (category) => {
      await record(actor, { flow, outcome: outcomeOf(category), category, accountId: ch.accountId, channel: ch.data.channel,
        ...(ch.data.identifierHash ? { identifierHash: ch.data.identifierHash } : {}) });
      throw signInFailed();
    };
    if (ch.expiresAt <= now()) return fail("expired_otp");
    const p = await checkProof(ch, input);
    if (p.category) return fail(p.category);
    const kinds = [...ch.data.kinds, ...p.kinds];
    if ((ch.data.mfa && !isMultiFactor(kinds)) || (ch.data.phr && !p.phishingResistant)) return fail("bad_second_factor");   // R04, R05
    const ok = await tx(async (t) => {
      const row = await adapter.token(t, ch.key);
      if (!row || row.usedAt !== null) return false;
      if (!(await applyUpdate(t, ch.accountId, p.update))) return false;
      await adapter.putToken(t, { ...row, usedAt: now() });
      if (onConsumed) await onConsumed(t, ch, actor);
      return true;
    });
    if (!ok) return fail("bad_otp");
    ch.data.phishingResistant = p.phishingResistant === true;
    return { ch, kinds, flow };
  }

  /** Who may change factors: a signed-in person with a fresh step-up (or no factor yet), or a first enrolment at sign-in. */
  async function authorityOf(auth) {
    if (auth?.session) {
      const s = sessionOf(auth.session);
      const active = await tx(async (t) => (await adapter.factorsFor(t, s.actorId)).filter((f) => f.status === "active"));
      if (active.length) await api.requireStepUp(s, "factor.change");          // R14
      return { accountId: s.actorId, actorType: s.actorType, session: s, active };
    }
    const ch = await loadChallenge(auth?.challenge, "signin");
    if (!ch || ch.expiresAt <= now() || ch.factors.length || !enrolAtSignIn) throw new MfaError(401, "step_up_required", "Confirm it is you first.");
    return { accountId: ch.accountId, actorType: ch.data.actorType, challenge: ch, active: [] };
  }
  async function afterFactorChange(c, who, factorId, change, kind) {
    await notify(who.accountId, TEMPLATES.factorChanged, { kind, change });     // R14: every factor change is told
    // 09 R15: a factor change ends the account's other sessions.
    await sessionStore.terminateAllFor(who.accountId, { ctx: c, ...(who.session && who.session.actorId === who.accountId ? { exceptSessionRef: who.session.sessionRef } : {}) });
  }
  async function preparePassword(accountId, password) {
    const req = await requirementFor(accountId);
    if (!req) throw new MfaError(404, "not_found", "Not found.");
    const active = await tx(async (t) => (await adapter.factorsFor(t, accountId)).filter((f) => f.status === "active"));
    const chk = checkPassword(password, { mfa: req.mfa || active.length > 0 });   // R08
    if (!chk.ok) throw new MfaError(400, "password_rejected", chk.reason === "too_short" ? "Choose a longer password." : "That password is too long.");
    let breached;
    try { breached = await credentialStore.isBreached(normalisePassword(password)); }
    catch { throw new MfaError(503, "breach_check_unavailable", "Please try again shortly."); }   // fail closed (R09)
    if (breached !== false) throw new MfaError(400, "password_rejected", "That password appears in a list of breached passwords. Choose another.");
    return hashPassword(password);
  }
  /**
   * Step-up for an account with no second factor whose role D1 does not require one for (R14 on single-factor
   * accounts): the current password again, counted on 12's `otp-verify` and recorded by 14 as `stepup`. An account
   * that holds a factor must use it; an account whose role requires one and holds none is refused (fail closed).
   * Returns `{ ok: true, ref }` or `{ ok: false, error }` (an MfaError for the caller to throw or map).
   */
  async function passwordStepUp(c, accountId, password) {
    const req = await requirementFor(accountId);
    if (!req) return { ok: false, error: new MfaError(401, "session_required", "Please sign in.") };
    const active = await tx(async (t) => (await adapter.factorsFor(t, accountId)).filter((f) => f.status === "active"));
    if (active.length) return { ok: false, error: new MfaError(401, "step_up_required", "Confirm it is you to continue.") };
    if (req.mfa) return { ok: false, error: new MfaError(409, "no_second_factor", "Add a second factor first.") };
    if (typeof credentialStore.passwordHash !== "function") return { ok: false, error: new MfaError(409, "password_check_unavailable", "Confirm it is you another way.") };
    const actor = { ...c, actorId: accountId, actorType: req.actorType };
    if (typeof password !== "string" || !password) return { ok: false, error: new MfaError(401, "reauth_failed", "Your current password is needed.") };
    if (!(await rateLimiter.consume("otp-verify", `mfa:${accountId}`)).allowed) {
      await record(actor, { flow: "stepup", outcome: "denied", category: "rate_limited", accountId });
      return { ok: false, error: new MfaError(429, "rate_limited", "Too many tries. Try again later.") };
    }
    let stored;
    try { stored = await credentialStore.passwordHash(accountId); } catch { throw new MfaError(503, "credential_store_unavailable", "Please try again shortly."); }
    if (!(await verifyPassword(stored ?? null, password))) {
      await record(actor, { flow: "stepup", outcome: "failure", category: "bad_credential", accountId });
      return { ok: false, error: new MfaError(401, "reauth_failed", "That password is not right.") };
    }
    const ref = String(idFactory());
    await record(actor, { flow: "stepup", outcome: "success", accountId, actorType: req.actorType });
    return { ok: true, ref };
  }

  async function verifiedClaims(issuer, idToken, nonce) {
    const p = authPolicy.provider(issuer);
    if (!p || !identityProviderClient) throw new MfaError(401, "sso_failed", "ID token refused: issuer");
    let jwks;
    try { jwks = await identityProviderClient.jwks(issuer); } catch { throw new MfaError(503, "idp_unavailable", "Please try again shortly."); }
    const claims = verifyIdToken(idToken, { issuer, clientId: p.clientId, nonce, jwks, nowMs: now(), algorithms: p.algorithms });
    const seen = `it:${sha(idToken)}`;                                           // R16: one use per token
    const fresh = await tx(async (t) => {
      if (await adapter.token(t, seen)) return false;
      await adapter.putToken(t, { key: seen, kind: "id-token", accountId: null, expiresAt: claims.exp * 1000 + 60_000, usedAt: now(), data: {} });
      return true;
    });
    if (!fresh) throw new MfaError(401, "sso_failed", "ID token refused: replayed");
    return { p, claims };
  }

  const api = {
    provisional: Object.freeze(provisional),

    /**
     * After 12's sign-in returned 200 (password correct). `input` keys read: route, accountId, channel, identifierHash,
     * priorFailures (12's result). A client field cannot switch the second step off (R02, R03).
     */
    async afterPassword(ctx, input) {
      const c = ctxOf(ctx);
      const { route, accountId, channel = "web", identifierHash, priorFailures } = input ?? {};
      const r = authPolicy.route(route);
      if (!r || r.kind !== "password") throw bug(`route ${routeKey(route)} is not a password route in authPolicy (R01)`);
      if (!isId(accountId)) throw bug("accountId from 12's result");
      if (identifierHash !== undefined && !HASH43.test(identifierHash)) throw bug("identifierHash from 12's result");
      const req = await requirementFor(accountId);
      if (!req) throw signInFailed();
      const base = { channel, identifierHash, priorFailures };
      const links = await tx((t) => adapter.linksFor(t, accountId));
      if (authPolicy.sso === "sso-only" || links.some((l) => authPolicy.provider(l.issuer)?.enforced)) {   // R18, D4
        await record(c, { flow: "signin", outcome: "failure", category: "forbidden", accountId, channel, ...(identifierHash ? { identifierHash } : {}) });
        throw signInFailed();
      }
      const success = (t) => record(c, { flow: "signin", outcome: "success", accountId, actorType: req.actorType, channel,
        ...(identifierHash ? { identifierHash } : {}), ...(Number.isInteger(priorFailures) ? { priorFailures } : {}) }, t);
      const active = await tx(async (t) => (await adapter.factorsFor(t, accountId)).filter((f) => f.status === "active"));
      if (!req.mfa && !active.length) {
        const session = await sessionStore.create({ actorId: accountId, actorType: req.actorType }, c, { onCreated: (t) => success(t) });
        return { status: 200, session, strength: { kinds: ["knowledge"], multiFactor: false, phishingResistant: false } };
      }
      const out = await openChallenge("signin", accountId, req, base, { firstKinds: ["knowledge"], onOpened: success });
      if (!out) {                                                                // factors exist but none the policy accepts
        await record({ ...c, actorId: accountId, actorType: req.actorType }, { flow: "mfa", outcome: "failure", category: "bad_second_factor", accountId, channel });
        throw signInFailed();
      }
      return out;
    },

    /** Send an SMS code for a challenge (D2 fallback). Counted on 12's `otp-send`; a new code keeps the check count. */
    async sendCode(ctx, { challenge } = {}) {
      ctxOf(ctx);
      const ch = await loadChallenge(challenge, "signin") ?? await loadChallenge(challenge, "stepup");
      if (!ch || ch.expiresAt <= now() || !methodsFor(ch.factors, ch.data.phr).includes("sms")) throw signInFailed();
      if (!(await rateLimiter.consume("otp-send", `mfa:${ch.accountId}`)).allowed) throw new MfaError(429, "rate_limited", "Too many codes. Try again later.");
      const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
      await tx(async (t) => { const row = await adapter.token(t, ch.key); if (row && row.usedAt === null) await adapter.putToken(t, { ...row, data: { ...row.data, codeHash: sha(code), codeExpiresAt: Math.min(row.expiresAt, now() + challengeMs) } }); });
      try { const r = await notifier.send(ch.accountId, TEMPLATES.code, { code }, { channels: ["sms"] }); if (r?.ok === false || r?.status === "failed") throw new Error("failed"); }
      catch { throw new MfaError(503, "code_not_sent", "The code could not be sent. Use another method."); }
      return { sent: true };
    },

    /** The second step of sign-in. Every failure is the same 401 (R15); success is a new 09 session (R11). */
    async complete(ctx, input) {
      const c = ctxOf(ctx);
      const { ch, kinds, flow } = await prove(c, input?.challenge, "signin", input);
      return finishSignIn(c, ch, kinds, flow);
    },

    /** D7 step-up: a challenge bound to this session. */
    async beginStepUp(session, ctx) {
      const s = sessionOf(session); ctxOf(ctx);
      const req = await requirementFor(s.actorId);
      if (!req) throw new MfaError(401, "session_required", "Please sign in.");
      const out = await openChallenge("stepup", s.actorId, { ...req, mfa: false }, { channel: "web" }, { firstKinds: [], sessionRef: s.sessionRef });
      if (!out) throw new MfaError(409, "no_second_factor", "Add a second factor first.");
      return out;
    },
    /** Complete a step-up: the freshness mark and 14's `auth.stepup` are written in one transaction. */
    async completeStepUp(session, ctx, input) {
      const s = sessionOf(session), c = ctxOf(ctx);
      const until = now() + authPolicy.stepUp.minutes * 60_000;
      await prove(c, input?.challenge, "stepup", input, { sessionRef: s.sessionRef, onConsumed: async (t, ch, actor) => {
        await adapter.putToken(t, { key: `su:${s.sessionRef}`, kind: "step-up", accountId: s.actorId, expiresAt: until, usedAt: null, data: { at: now() } });
        await record(actor, { flow: "stepup", outcome: "success", accountId: ch.accountId, actorType: ch.data.actorType }, t);
      } });
      return { fresh: true, until: new Date(until).toISOString() };
    },
    /** R14: throws 401 step_up_required unless this session proved a second factor within D7's minutes. */
    async requireStepUp(session, action) {
      const s = sessionOf(session);
      if (typeof action !== "string" || !action) throw bug("name the action");
      const row = await tx((t) => adapter.token(t, `su:${s.sessionRef}`));
      if (!row || row.accountId !== s.actorId || row.data.at < now() - authPolicy.stepUp.minutes * 60_000)
        throw new MfaError(401, "step_up_required", "Confirm it is you to continue.");
      return { at: new Date(row.data.at).toISOString() };
    },
    /** True when `action` is in D7's list. */
    needsStepUp: (action) => authPolicy.stepUp.actions.includes(action),

    /**
     * The `identityVerifier` 18, 19 and 31 call: `strength: "step-up"` checks a step-up proof (`{ challenge, method, code? ... }`
     * from `beginStepUp`) for `subjectId` (`assurance: "multi"`). An account with no second factor whose role D1 does
     * not require one proves step-up with `{ method: "password", password }` (`method: "password"`, `assurance:
     * "single"`); an account whose role requires a factor and holds none is refused. Every other strength goes to the
     * host's identityVerifier.
     */
    identityVerifier: Object.freeze({
      async verify({ subjectId, strength, proof, session } = {}) {
        if (strength !== "step-up") return identityVerifier ? identityVerifier.verify({ subjectId, strength, proof, session }) : { verified: false };
        if (!isId(subjectId) || (session?.actorId !== undefined && session.actorId !== subjectId)) return { verified: false };
        if (proof?.method === "password") {
          const who = await requirementFor(subjectId);
          if (!who) return { verified: false };
          const r = await passwordStepUp({ actorId: subjectId, actorType: who.actorType, requestId: null, sourceAddress: null }, subjectId, proof.password);
          return r.ok ? { verified: true, subjectId, method: "password", assurance: "single", ref: r.ref } : { verified: false };
        }
        const pending = await loadChallenge(proof?.challenge, "stepup");
        if (!pending || pending.accountId !== subjectId) return { verified: false };
        try {
          const { ch } = await prove({ actorId: subjectId, actorType: pending.data.actorType, requestId: null, sourceAddress: null }, proof.challenge, "stepup", proof,
            { onConsumed: (t, row, actor) => record(actor, { flow: "stepup", outcome: "success", accountId: row.accountId, actorType: row.data.actorType }, t) });
          return { verified: true, subjectId, method: "step-up", assurance: "multi", ref: ch.data.ref };
        } catch (e) { if (e?.code === "sign_in_failed") return { verified: false }; throw e; }
      },
    }),

    /** Start adding a factor. TOTP seeds are sealed (`v1:`) before they are stored (R07); email is never offered (R06). */
    async startEnrolment(auth, ctx, { kind, label } = {}) {
      const c = ctxOf(ctx), who = await authorityOf(auth);
      if (REFUSED_FACTORS.includes(kind) || !FACTOR_KINDS.includes(kind)) throw new MfaError(400, "factor_not_allowed", "That kind of factor is not offered.");
      if (kind === "recovery" ? authPolicy.recovery === "support" || who.challenge : !authPolicy.secondFactors.includes(kind))
        throw new MfaError(400, "factor_not_allowed", "That kind of factor is not offered.");
      if (who.challenge?.data.phr && kind !== "passkey") throw new MfaError(400, "factor_not_allowed", "This account needs a passkey or security key.");
      if (kind === "sms" && !who.active.some((f) => f.kind === "totp" || f.kind === "passkey"))
        throw new MfaError(409, "stronger_factor_first", "Add an authenticator app or passkey first.");   // R06
      const factorId = String(idFactory()), at = now();
      const row = { factorId, accountId: who.accountId, kind, status: "pending", data: {}, createdAt: at, updatedAt: at };
      let reply = { factorId, kind };
      if (kind === "totp") {
        const secret = base32Encode(randomBytes(TOTP.secretBytes));
        row.data.secret = seal(await sealKey(), secret, aadOf(who.accountId, factorId));
        const name = encodeURIComponent(`${totpIssuer}:${label ?? who.accountId}`);
        reply = { ...reply, secret, otpauthUri: `otpauth://totp/${name}?secret=${secret}&issuer=${encodeURIComponent(totpIssuer)}&algorithm=SHA1&digits=6&period=30` };
      } else if (kind === "passkey") {
        row.data.webauthnChallenge = newToken();
        reply = { ...reply, webauthnChallenge: row.data.webauthnChallenge, rpId, origin };
      } else if (kind === "sms") {
        if (!(await rateLimiter.consume("otp-send", `mfa:${who.accountId}`)).allowed) throw new MfaError(429, "rate_limited", "Too many codes. Try again later.");
        const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
        row.data = { codeHash: sha(code), codeExpiresAt: at + challengeMs };
        await tx((t) => adapter.putFactor(t, row));
        try { const r = await notifier.send(who.accountId, TEMPLATES.code, { code }, { channels: ["sms"] }); if (r?.ok === false || r?.status === "failed") throw new Error("failed"); }
        catch { throw new MfaError(503, "code_not_sent", "The code could not be sent."); }
        return reply;
      } else {                                                                   // recovery codes: active at once, old set revoked
        const codes = Array.from({ length: RECOVERY.count }, () => base32Encode(randomBytes(RECOVERY.bytes)));
        Object.assign(row, { status: "active", data: { codes: codes.map((x) => sha(x)) } });
        await tx(async (t) => {
          for (const old of (await adapter.factorsFor(t, who.accountId)).filter((f) => f.kind === "recovery" && f.status === "active"))
            await adapter.putFactor(t, { ...old, status: "revoked", updatedAt: at });
          await adapter.putFactor(t, row);
          await auditRecorder.write(t, event("auth.factor.change", c, who.accountId, "mfa-factor", factorId));
        });
        await afterFactorChange(c, who, factorId, "added", kind);
        return { ...reply, codes: codes.map((x) => x.match(/.{4}/g).join("-")) };   // shown once, never stored in clear
      }
      await tx((t) => adapter.putFactor(t, row));
      return reply;
    },

    /** Confirm a pending factor with a code or a passkey registration. At sign-in, it also finishes the sign-in. */
    async confirmEnrolment(auth, ctx, { factorId, code, response } = {}) {
      const c = ctxOf(ctx), who = await authorityOf(auth);
      const f = await tx(async (t) => (await adapter.factorsFor(t, who.accountId)).find((x) => x.factorId === factorId && x.status === "pending"));
      if (!f) throw new MfaError(404, "not_found", "Not found.");
      if (!(await rateLimiter.consume("otp-verify", `mfa:${who.accountId}`)).allowed) throw new MfaError(400, "code_invalid", "The code is wrong or has expired.");
      let data, kinds = f.kind === "passkey" ? [] : kindsOf(f.kind);
      if (f.kind === "totp") {
        const step = matchStep(base32Decode(open(await sealKey(), f.data.secret, aadOf(f.accountId, f.factorId))), code, now());
        if (step === null) throw new MfaError(400, "code_invalid", "The code is wrong or has expired.");
        data = { secret: f.data.secret, lastStep: step };
      } else if (f.kind === "sms") {
        if (f.data.codeExpiresAt <= now() || !sameText(sha(String(code ?? "").trim()), f.data.codeHash)) throw new MfaError(400, "code_invalid", "The code is wrong or has expired.");
        data = {};
      } else {
        const r = webauthnVerifier ? await webauthnVerifier.verifyRegistration({ response, expectedChallenge: f.data.webauthnChallenge, expectedOrigin: origin, expectedRpId: rpId }) : null;
        if (r?.verified !== true || r.origin !== origin || r.rpId !== rpId || !isId(r.credentialId)) throw new MfaError(400, "passkey_refused", "The passkey could not be registered.");
        data = { credentialId: r.credentialId, publicKey: r.publicKey, counter: r.counter ?? 0, userVerified: r.userVerified === true };
        kinds = kindsOf("passkey", { userVerified: data.userVerified });
      }
      const ok = await tx(async (t) => {
        const cur = (await adapter.factorsFor(t, who.accountId)).find((x) => x.factorId === factorId && x.status === "pending");
        if (!cur) return false;
        if (who.challenge) { const row = await adapter.token(t, who.challenge.key); if (!row || row.usedAt !== null) return false; await adapter.putToken(t, { ...row, usedAt: now() }); }
        await adapter.putFactor(t, { ...cur, status: "active", data, updatedAt: now() });
        await auditRecorder.write(t, event("auth.factor.change", who.challenge ? { ...c, actorId: who.accountId, actorType: who.actorType } : c, who.accountId, "mfa-factor", factorId));
        return true;
      });
      if (!ok) throw new MfaError(409, "already_confirmed", "This factor was already confirmed.");
      await afterFactorChange(c, who, factorId, "added", f.kind);
      if (!who.challenge) return { factorId, active: true };
      who.challenge.data.phishingResistant = f.kind === "passkey";
      return { factorId, active: true, ...(await finishSignIn(c, who.challenge, [...who.challenge.data.kinds, ...kinds], "mfa")) };
    },

    /** Revoke a factor: the person (self) or staff with `mfa:revoke`, after a fresh step-up (R12, R14). */
    async revokeFactor(session, ctx, { accountId, factorId } = {}) {
      const s = sessionOf(session), c = ctxOf(ctx);
      await authorizationGuard.require({ id: s.actorId, type: s.actorType }, PERMISSIONS.revoke, accountId, guardCtx(c));
      await api.requireStepUp(s, "factor.change");
      const kind = await tx(async (t) => {
        const f = (await adapter.factorsFor(t, accountId)).find((x) => x.factorId === factorId && x.status !== "revoked");
        if (!f) return null;
        await adapter.putFactor(t, { ...f, status: "revoked", updatedAt: now() });
        await auditRecorder.write(t, event("auth.factor.change", c, accountId, "mfa-factor", factorId));
        return f.kind;
      });
      if (!kind) throw new MfaError(404, "not_found", "Not found.");
      await afterFactorChange(c, { accountId, session: s }, factorId, "removed", kind);
      return { revoked: true };
    },

    /** D6 support reset: staff with `mfa:reset`, the person checked by identityVerifier ("assisted"); never a session. */
    async supportReset(session, ctx, { accountId, proof } = {}) {
      const s = sessionOf(session), c = ctxOf(ctx);
      if (authPolicy.recovery === "codes") throw new MfaError(400, "not_offered", "Support reset is not offered (D6).");
      if (!identityVerifier) throw bug("supportReset needs identityVerifier");
      await authorizationGuard.require({ id: s.actorId, type: s.actorType }, PERMISSIONS.reset, accountId, guardCtx(c));
      await api.requireStepUp(s, "factor.change");
      const v = await identityVerifier.verify({ subjectId: accountId, strength: "assisted", proof });
      if (v?.verified !== true || (v.subjectId !== undefined && v.subjectId !== accountId)) {
        await auditRecorder.write(event("auth.recovery", c, accountId, "mfa-factor", null, { outcome: "failure", failureCategory: "identity_unverified" }));
        throw new MfaError(403, "identity_unverified", "The person's identity could not be confirmed.");
      }
      const n = await tx(async (t) => {
        const active = (await adapter.factorsFor(t, accountId)).filter((f) => f.status !== "revoked");
        for (const f of active) await adapter.putFactor(t, { ...f, status: "revoked", updatedAt: now() });
        await auditRecorder.write(t, event("auth.recovery", c, accountId, "mfa-factor", null));
        return active.length;
      });
      await sessionStore.terminateAllFor(accountId, { reason: "admin", ctx: c });
      await notify(accountId, TEMPLATES.factorChanged, { kind: "all", change: "reset" });
      return { revoked: n };
    },

    /**
     * Signed-in password change: fresh step-up (an account with a factor) or the current password again (an account
     * with none whose role D1 does not require one; refused when D1 requires one), length and breached checks, other
     * sessions ended, a notice (R08-R10, R14).
     */
    async changePassword(session, ctx, { newPassword, currentPassword } = {}) {
      const s = sessionOf(session), c = ctxOf(ctx);
      const active = await tx(async (t) => (await adapter.factorsFor(t, s.actorId)).filter((f) => f.status === "active"));
      if (active.length) await api.requireStepUp(s, "password.change");
      else {
        const r = await passwordStepUp(c, s.actorId, currentPassword);
        if (!r.ok) throw r.error;
      }
      await credentialStore.setPasswordHash(s.actorId, await preparePassword(s.actorId, newPassword));
      try { await auditRecorder.write(event("auth.password.change", c, s.actorId, "account", s.actorId)); }
      catch { await alert(ALERTS.auditFailed, { eventType: "auth.password.change", requestId: c.requestId }); }
      await sessionStore.terminateAllFor(s.actorId, { ctx: c, exceptSessionRef: s.sessionRef });
      await notify(s.actorId, TEMPLATES.passwordChanged, {});
      return { changed: true };
    },

    /** Send a reset link. The same answer whether or not the account exists; the token is 256 random bits (R12, R15). */
    async requestReset(ctx, { accountId } = {}) {
      ctxOf(ctx);
      if (!isId(accountId)) return { status: 202 };
      const token = newToken(), expiresAt = now() + resetMs;
      await tx((t) => adapter.putToken(t, { key: `rs:${sha(token)}`, kind: "reset", accountId, expiresAt, usedAt: null, data: {} }));
      await notify(accountId, TEMPLATES.reset, { resetToken: token, expiresAt: new Date(expiresAt).toISOString() });
      return { status: 202 };
    },
    /** Redeem a reset link once: sets the password, ends every session, and never signs the person in (R12). */
    async redeemReset(ctx, { token, newPassword, channel = "web" } = {}) {
      const c = ctxOf(ctx);
      const key = `rs:${sha(token)}`;
      const row = typeof token === "string" ? await tx((t) => adapter.token(t, key)) : null;
      const refuse = async () => {
        await record(c, { flow: "recovery", outcome: "failure", category: "reset_refused", accountId: row?.accountId ?? null, channel });
        throw new MfaError(400, "reset_refused", "This link is invalid or has expired.");
      };
      if (!row || row.kind !== "reset" || row.usedAt !== null || row.expiresAt <= now()) return refuse();
      const hash = await preparePassword(row.accountId, newPassword);          // a rejected password keeps the link
      const ok = await tx(async (t) => { const r = await adapter.token(t, key); if (!r || r.usedAt !== null) return false; await adapter.putToken(t, { ...r, usedAt: now() }); return true; });
      if (!ok) return refuse();
      await credentialStore.setPasswordHash(row.accountId, hash);
      await sessionStore.terminateAllFor(row.accountId, { ctx: c });
      await record(c, { flow: "recovery", outcome: "success", accountId: row.accountId, channel });
      await notify(row.accountId, TEMPLATES.passwordChanged, {});
      return { status: 200, signInRequired: true };
    },

    /** SSO callback: verified token, link by issuer+subject only (D5), own second step when amr/acr shows none (R16-R18). */
    async federatedSignIn(ctx, { issuer, idToken, nonce } = {}) {
      const c = ctxOf(ctx);
      const fail = async (accountId = null) => { await record(c, { flow: "sso", outcome: "failure", category: "sso_failed", accountId, channel: "sso" }); throw signInFailed(); };
      let p, claims;
      try { ({ p, claims } = await verifiedClaims(issuer, idToken, nonce)); } catch (e) { if (e?.status === 503) throw e; return fail(); }
      const link = await tx((t) => adapter.link(t, claims.iss, claims.sub));   // never by email (R17)
      if (!link) return fail();
      const req = await requirementFor(link.accountId);
      if (!req) return fail(link.accountId);
      const amr = Array.isArray(claims.amr) ? claims.amr : [];
      const has = (vals) => amr.some((v) => vals.includes(v)) || vals.includes(claims.acr);
      const idpKinds = has(p.mfaValues) || has(p.phishingResistantValues) ? ["knowledge", "possession"] : ["knowledge"];
      const active = await tx(async (t) => (await adapter.factorsFor(t, link.accountId)).filter((f) => f.status === "active"));
      const success = (t) => record(c, { flow: "sso", outcome: "success", accountId: link.accountId, actorType: req.actorType, channel: "sso" }, t);
      const enough = isMultiFactor(idpKinds) ? (!req.phr || has(p.phishingResistantValues)) : (!req.mfa && !active.length);
      if (enough) {
        const session = await sessionStore.create({ actorId: link.accountId, actorType: req.actorType }, c, { onCreated: (t) => success(t) });
        return { status: 200, session, strength: { kinds: idpKinds, multiFactor: isMultiFactor(idpKinds), phishingResistant: has(p.phishingResistantValues) } };
      }
      const out = await openChallenge("signin", link.accountId, req, { channel: "sso" }, { firstKinds: idpKinds.slice(0, 1), onOpened: success });
      return out ?? fail(link.accountId);
    },
    /** The signed-in person links an external identity (fresh step-up), by issuer+subject (R17). */
    async link(session, ctx, { issuer, idToken, nonce } = {}) {
      const s = sessionOf(session), c = ctxOf(ctx);
      await api.requireStepUp(s, "factor.change");
      const { claims } = await verifiedClaims(issuer, idToken, nonce);
      return linkAs(c, s.actorId, claims.iss, claims.sub);
    },
    /** Staff with `mfa:link` link a pre-created account to an issuer+subject (D5). */
    async preLink(session, ctx, { accountId, issuer, subject } = {}) {
      const s = sessionOf(session), c = ctxOf(ctx);
      await authorizationGuard.require({ id: s.actorId, type: s.actorType }, PERMISSIONS.link, accountId, guardCtx(c));
      await api.requireStepUp(s, "factor.change");
      if (!authPolicy.provider(issuer) || typeof subject !== "string" || !subject || subject.length > 255) throw new MfaError(400, "bad_link", "Unknown issuer or subject.");
      return linkAs(c, accountId, issuer, subject);
    },
    /** Remove expired challenges, reset links, step-up marks and seen ID tokens. Run on a schedule. */
    purgeExpired: () => tx((t) => adapter.deleteExpired(t, now())),
  };

  async function linkAs(c, accountId, issuer, subject) {
    const r = await tx(async (t) => {
      const existing = await adapter.link(t, issuer, subject);
      if (existing) return existing.accountId === accountId ? "same" : "taken";
      await adapter.putLink(t, { issuer, subject, accountId, createdAt: now() });
      await auditRecorder.write(t, event("auth.link", c, accountId, "identity-link", sha(`${issuer}\n${subject}`).slice(0, 32)));
      return "linked";
    });
    if (r === "taken") throw new MfaError(409, "already_linked", "That identity is linked to another account.");
    if (r === "linked") await notify(accountId, TEMPLATES.linked, { issuer });
    return { linked: true };
  }
  return Object.freeze(api);
}
