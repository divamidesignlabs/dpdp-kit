// Control 06 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/mfa/mfa.test.mjs
// Wired to the REAL neighbours with their default options: 13 auditRecorder, 07 guard and role store, 09 sessionStore,
// 12 rateLimiter and authThrottle, 14 attempt recorder and identifierHasher, 26 secretStore. Fakes only for host
// bindings: the passkey library (webauthnVerifier), the IdP key fetch, the breached-password list, notifier, and the
// host identityVerifier.
// host-tested: T10 (contact change: the code goes to a contact not yet registered, which notifier cannot reach; the
// host's profile flow, with this utility's requireStepUp("contact.change")); the code-search half of T01, the timing
// half of T12, the browser cookie half of T08 and the passkey library's own signature check (T05) are end to end.

import assert from "node:assert/strict";
import { generateKeyPairSync, sign as signData } from "node:crypto";
import { test } from "node:test";
import {
  SIGN_IN_FAILED, base32Decode, checkPassword, createMemoryAdapter, createMfa, hashPassword, isMultiFactor, kindsOf, loadAuthPolicy,
  toHttp, totpCode, verifyPassword,
} from "./mfa.mjs";
import { createAuditContext, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { createMemoryAdapter as createSessionAdapter, createSessions } from "../session/session.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter } from "../ratelimit/ratelimit.mjs";
import { createAttemptRecorder, createIdentifierHasher } from "../attempts/attempts.mjs";
import { createMemoryProvider, createSecretStore } from "../secrets/secrets.mjs";
import { createRedactionFilter } from "../ids/ids.mjs";

const SECURITY = "security-monitoring";
const ORIGIN = "https://app.example.in";
const ISSUER = "https://idp.example.in";
const ISSUER2 = "https://other-idp.example.net";
const LOGIN = { method: "POST", path: "/api/login" };
const ROUTES = [
  { ...LOGIN, kind: "password", factors: ["password"] },
  { method: "POST", path: "/api/mobile/login", kind: "password", factors: ["password"] },
  { method: "POST", path: "/api/login/second", kind: "second-factor", factors: ["passkey", "totp", "sms", "recovery"] },
  { method: "GET", path: "/api/sso/callback", kind: "sso", factors: ["sso"] },
  { method: "POST", path: "/api/reset", kind: "recovery", factors: ["reset-link"] },
];
const CATALOGUE = {
  version: "2026-12-29",
  permissions: { "mfa:revoke": { self: true, event: null }, "mfa:reset": { event: null }, "mfa:link": { event: null }, "note:read": { purposeId: SECURITY } },
  roles: { "support-agent": { permissions: ["mfa:revoke", "mfa:reset", "mfa:link", "note:read"] }, admin: { permissions: ["mfa:revoke"], privileged: true } },
};
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const JWKS = { keys: [{ ...rsa.publicKey.export({ format: "jwk" }), kid: "r1", use: "sig" }, { ...ec.publicKey.export({ format: "jwk" }), kid: "e1", use: "sig" }] };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
function idToken(claims, { alg = "RS256", kid = alg === "ES256" ? "e1" : "r1" } = {}) {
  const head = `${b64({ alg, kid, typ: "JWT" })}.${b64(claims)}`;
  if (alg === "none") return `${head}.`;
  const sig = alg === "ES256" ? signData("sha256", Buffer.from(head), { key: ec.privateKey, dsaEncoding: "ieee-p1363" }) : signData("sha256", Buffer.from(head), rsa.privateKey);
  return `${head}.${sig.toString("base64url")}`;
}

function app({ policy = {}, mfaOptions = {}, bindingsOpenTx = false, breachDown = false, jwksDown = false } = {}) {
  const alerts = [], sent = [], hashes = new Map(), verifierCalls = [];
  let now = new Date("2026-12-29T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });            // 13 defaults
  const clientAddressResolver = createClientAddressResolver();
  const auditContext = createAuditContext({ clientAddressResolver });
  const adapter = createMemoryAdapter();
  // With bindingsOpenTx, every host binding first opens a transaction on the mfa adapter, as a binding on the same
  // single database connection would: one called inside an mfa transaction would then hang (utilities rule 9).
  const touch = async () => { if (bindingsOpenTx) await adapter.transaction(async () => {}); };
  const secretStore = createSecretStore({
    provider: (() => { const p = createMemoryProvider({ "identifier-hmac-key": "b2".repeat(32), "mfa-seal-key": "c3".repeat(32) }); return { kind: "memory", get: async (n) => { await touch(); return p.get(n); } }; })(),
    clockSource, alertSink,
    inventory: [
      { name: "identifier-hmac-key", purpose: "identifier hashes", owner: "security-lead", kind: "hmac-key", minBytes: 32, encoding: "hex", rotationDays: null, noRotationReason: "resets counters" },
      { name: "mfa-seal-key", purpose: "TOTP seed sealing", owner: "security-lead", kind: "encryption-key", minBytes: 32, encoding: "hex", rotationDays: null, noRotationReason: "re-seal job" },
    ],
  });
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", u2: "user", s1: "staff", s2: "staff", a1: "staff", st0: "staff", x1: "user" },
    assignments: [["s1", "support-agent"], ["s2", "support-agent"], ["a1", "admin"], ["x1", "retired-role"]] });
  const rolesFor = roleStore.rolesFor;
  roleStore.rolesFor = async (id, t) => { await touch(); return rolesFor(id, t); };
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY });
  const { sessionStore, sessionGuard } = createSessions({ adapter: createSessionAdapter(), clockSource, alertSink, auditRecorder, authorizationGuard, securityPurposeId: SECURITY });
  const rateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource, alertSink });
  const identifierHasher = createIdentifierHasher({ secretStore });
  const notifier = { send: async (subjectId, templateId, data, opts) => { await touch(); sent.push({ subjectId, templateId, data, opts }); return { ok: true }; } };
  const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier: { verify: async (t) => t === "human" },
    notifier, auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: SECURITY });
  const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, redactionFilter: createRedactionFilter() }, { purposeId: SECURITY });
  const authPolicy = loadAuthPolicy({ routes: ROUTES, identityProviders: { [ISSUER]: { clientId: "app-client" }, [ISSUER2]: { clientId: "app-client", enforced: false } }, ...policy });
  const credentialStore = {
    isBreached: async (pw) => { await touch(); if (breachDown) throw new Error("list down"); return ["correcthorsebatterystaple", "password1234"].includes(pw); },
    setPasswordHash: async (id, h) => { await touch(); hashes.set(id, h); },
    passwordHash: async (id) => { await touch(); return hashes.get(id) ?? null; },
  };
  const identityVerifier = { verify: async (input) => { await touch(); verifierCalls.push(input); return input.proof?.document === "checked" ? { verified: true, subjectId: input.subjectId, method: "assisted", ref: "id-1" } : { verified: false }; } };
  const webauthnVerifier = {
    async verifyAssertion({ response, expectedChallenge, credential }) {
      await touch();
      return { verified: response?.challenge === expectedChallenge && response.credentialId === credential.id, origin: response?.origin, rpId: response?.rpId,
        userVerified: response?.uv === true, counter: response?.counter ?? 0 };
    },
    async verifyRegistration({ response, expectedChallenge }) {
      await touch();
      return { verified: response?.challenge === expectedChallenge, origin: response?.origin, rpId: response?.rpId, credentialId: response?.credentialId, publicKey: "pk", counter: 0, userVerified: true };
    },
  };
  const identityProviderClient = { jwks: async () => { await touch(); if (jwksDown) throw new Error("idp down"); return JWKS; } };
  const mfa = createMfa({ adapter, authPolicy, sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard, roleStore, secretStore, notifier,
    alertSink, clockSource, credentialStore, identityVerifier, webauthnVerifier, identityProviderClient },
  { securityPurposeId: SECURITY, origin: ORIGIN, rpId: "example.in", ...mfaOptions });
  const req = (session, extra = {}) => ({ session, requestId: "req-1", socket: { remoteAddress: "203.0.113.9" }, headers: {}, ...extra });
  const anon = (extra) => auditContext.fromRequest(req(undefined, extra), { publicRoute: true });
  const ctxOf = (s) => auditContext.fromRequest(req({ actorId: s.actorId, actorType: s.actorType }));
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  const lastCode = () => sent.filter((x) => x.templateId === "mfa-code").at(-1).data.code;
  const code = (secret, offset = 0) => totpCode(base32Decode(secret), Math.floor(now.getTime() / 30000) + offset);
  const advance = (ms) => { now = new Date(now.getTime() + ms); };
  const hashOf = (id) => identifierHasher.hash(id);

  /** Password accepted by 12 -> afterPassword. */
  const password = async (accountId, route = LOGIN, extra = {}) => mfa.afterPassword(anon(extra), { route, accountId, identifierHash: await hashOf(`${accountId}@example.in`), priorFailures: 0 });
  /** First sign-in of an MFA account: enrol a TOTP at sign-in and get a session. */
  async function enrolTotp(accountId) {
    const ch = await password(accountId);
    // An MFA account enrols inside its sign-in challenge; an end user opts in from a password-only session.
    const auth = ch.status === 202 ? { challenge: ch.challenge } : { session: ch.session };
    const c = ch.status === 202 ? anon() : ctxOf(ch.session);
    const start = await mfa.startEnrolment(auth, c, { kind: "totp" });
    const done = await mfa.confirmEnrolment(auth, c, { factorId: start.factorId, code: code(start.secret) });
    advance(31_000);                                                       // the next code is a new time step
    if (ch.status === 202) return { secret: start.secret, factorId: start.factorId, session: done.session };
    return { secret: start.secret, factorId: start.factorId, session: await signInTotp(accountId, start.secret) };
  }
  async function signInTotp(accountId, secret) {
    const ch = await password(accountId);
    const out = await mfa.complete(anon(), { challenge: ch.challenge, method: "totp", code: code(secret) });
    advance(31_000);
    return out.session;
  }
  return { mfa, alerts, sent, hashes, verifierCalls, records, adapter, auditAdapter, sessionStore, sessionGuard, authThrottle, rateLimiter, authPolicy, roleStore,
    anon, ctxOf, req, lastCode, code, advance, password, enrolTotp, signInTotp, hashOf };
}
const rejectsWith = (p, status, codeName) => assert.rejects(p, (e) => e.status === status && (!codeName || e.code === codeName));
const failed = (p) => rejectsWith(p, 401, "sign_in_failed");

test("T01 every sign-in route is in authPolicy: an unlisted route found by the code search is reported and refused", async () => {
  const a = app();
  assert.deepEqual(a.authPolicy.checkRoutes(["POST /api/login", "post //API/Login/", "POST /api/admin/login"]).unlisted, ["POST /api/admin/login"]);
  await rejectsWith(a.mfa.afterPassword(a.anon(), { route: { method: "POST", path: "/api/admin/login" }, accountId: "u1" }), 500, "mfa_misuse");
  await rejectsWith(a.mfa.afterPassword(a.anon(), { route: { method: "GET", path: "/api/sso/callback" }, accountId: "u1" }), 500);   // not a password route
  assert.throws(() => loadAuthPolicy({ routes: [{ ...LOGIN, kind: "password", factors: [] }] }), /factors/);
  assert.throws(() => loadAuthPolicy({}), /routes/);
});

test("T02 the second step is decided from stored roles: a removed, empty or altered method field gives no session", async () => {
  const a = app();
  const hash = await a.hashOf("s1@example.in");
  for (const extra of [{}, { loginMethod: "" }, { loginMethod: "sso", secondFactorRequired: false, mfa: false }]) {
    const out = await a.mfa.afterPassword(a.anon(), { route: LOGIN, accountId: "s1", identifierHash: hash, ...extra });
    assert.equal(out.status, 202);
    assert.equal(out.session, undefined);
  }
  assert.equal((await a.password("u1")).status, 200);                    // an end user with no factor: one factor is enough (D1)
  assert.equal((await a.password("st0")).status, 202);                   // staff with no role: still MFA (D1)
  const ghost = await a.password("x1");                                   // a role missing from the catalogue: strictest (D3)
  assert.equal(ghost.status, 202);
  await rejectsWith(a.mfa.startEnrolment({ challenge: ghost.challenge }, a.anon(), { kind: "totp" }), 400, "factor_not_allowed");
  a.roleStore.failNext = true;                                            // roles cannot be read: no decision, no session
  await rejectsWith(a.password("u1"), 503, "policy_unavailable");
});

test("T03 the second step cannot be skipped: direct completion, another route or a trusted-address header", async () => {
  const a = app();
  await failed(a.mfa.complete(a.anon(), { challenge: "A".repeat(43), method: "totp", code: "123456" }));
  await failed(a.mfa.complete(a.anon(), { method: "totp", code: "123456" }));
  assert.equal((await a.password("s1", { method: "POST", path: "/api/mobile/login" })).status, 202);
  const spoofed = await a.password("s1", LOGIN, { socket: { remoteAddress: "127.0.0.1" }, headers: { "x-forwarded-for": "127.0.0.1" } });
  assert.equal(spoofed.status, 202);
  const { session } = await a.enrolTotp("u2");                            // a step-up challenge does not finish a sign-in
  const su = await a.mfa.beginStepUp(session, a.ctxOf(session));
  await failed(a.mfa.complete(a.anon(), { challenge: su.challenge, method: "totp", code: "000000" }));
});

test("T04 D1 accounts cannot finish without a second factor; password+PIN or a security question is not MFA", async () => {
  const a = app();
  const ch = await a.password("s1");
  assert.deepEqual([ch.status, ch.enrolRequired, ch.methods], [202, true, []]);
  for (const method of ["password", "pin", "security-question", "email"]) await failed(a.mfa.complete(a.anon(), { challenge: ch.challenge, method, code: "123456" }));
  assert.equal(isMultiFactor([...kindsOf("password"), ...kindsOf("pin")]), false);
  assert.equal(isMultiFactor([...kindsOf("password"), ...kindsOf("security-question")]), false);
  assert.equal(isMultiFactor([...kindsOf("password"), ...kindsOf("totp")]), true);
  assert.throws(() => loadAuthPolicy({ routes: ROUTES, secondFactors: ["pin"] }), /never a second factor/);
  const b = app({ mfaOptions: { enrolAtSignIn: false } });               // no enrolment at sign-in: refused outright
  await failed(b.password("s1"));
  const { session } = await a.enrolTotp("s1");
  assert.equal(session.actorId, "s1");
});

test("T05 admins need a passkey; origin and RP ID are checked; UV=0 counts as one factor; no email factor; SMS only beside a stronger one", async () => {
  const a = app();
  const ch = await a.password("a1");
  await rejectsWith(a.mfa.startEnrolment({ challenge: ch.challenge }, a.anon(), { kind: "totp" }), 400, "factor_not_allowed");
  const reg = await a.mfa.startEnrolment({ challenge: ch.challenge }, a.anon(), { kind: "passkey" });
  const done = await a.mfa.confirmEnrolment({ challenge: ch.challenge }, a.anon(), { factorId: reg.factorId,
    response: { challenge: reg.webauthnChallenge, origin: ORIGIN, rpId: "example.in", credentialId: "cred-a1" } });
  assert.equal(done.strength.phishingResistant, true);
  const assertion = (c, over = {}) => ({ challenge: c.webauthnChallenge, credentialId: "cred-a1", origin: ORIGIN, rpId: "example.in", uv: true, counter: 0, ...over });
  for (const bad of [{ origin: "https://evil.example" }, { rpId: "evil.example" }]) {
    const c = await a.password("a1");
    await failed(a.mfa.complete(a.anon(), { challenge: c.challenge, method: "passkey", credentialId: "cred-a1", assertion: assertion(c, bad) }));
  }
  let c = await a.password("a1");
  const uv0 = await a.mfa.complete(a.anon(), { challenge: c.challenge, method: "passkey", credentialId: "cred-a1", assertion: assertion(c, { uv: false }) });
  assert.deepEqual(uv0.strength.kinds, ["knowledge", "possession"]);      // the passkey is one factor (possession)
  a.advance(16 * 60_000);
  c = await a.password("a1");
  const uv1 = await a.mfa.complete(a.anon(), { challenge: c.challenge, method: "passkey", credentialId: "cred-a1", assertion: assertion(c) });
  assert.deepEqual(uv1.strength.kinds, ["knowledge", "possession", "inherence"]);
  // A TOTP the admin adds later (signed in, fresh step-up) is never offered or accepted at sign-in (D3).
  const tot = await a.mfa.startEnrolment({ session: uv1.session }, a.ctxOf(uv1.session), { kind: "totp" });
  await a.mfa.confirmEnrolment({ session: uv1.session }, a.ctxOf(uv1.session), { factorId: tot.factorId, code: a.code(tot.secret) });
  a.advance(31_000);
  c = await a.password("a1");
  assert.deepEqual(c.methods, ["passkey"]);
  await failed(a.mfa.complete(a.anon(), { challenge: c.challenge, method: "totp", code: a.code(tot.secret) }));
  assert.throws(() => loadAuthPolicy({ routes: ROUTES, secondFactors: ["totp", "email"] }), /never a second factor/);
  assert.throws(() => loadAuthPolicy({ routes: ROUTES, secondFactors: ["sms"], adminFactor: "offered" }), /beside a stronger/);
  const u = app();
  const uc = await u.password("s1");
  await rejectsWith(u.mfa.startEnrolment({ challenge: uc.challenge }, u.anon(), { kind: "email" }), 400, "factor_not_allowed");
  await rejectsWith(u.mfa.startEnrolment({ challenge: uc.challenge }, u.anon(), { kind: "sms" }), 409, "stronger_factor_first");
});

test("T06 codes: once only, bound to their challenge, expire, a new code keeps the count; TOTP replay refused; seed sealed", async () => {
  const a = app();
  const { secret, factorId } = await a.enrolTotp("s1");
  const stored = a.adapter._factors().find((f) => f.factorId === factorId);
  assert.match(stored.data.secret, /^v1:[A-Za-z0-9_-]+$/);
  assert.equal(JSON.stringify(a.adapter._factors()).includes(secret), false);
  const c1 = await a.password("s1");
  const good = a.code(secret);
  await a.mfa.complete(a.anon(), { challenge: c1.challenge, method: "totp", code: good });
  await failed(a.mfa.complete(a.anon(), { challenge: c1.challenge, method: "totp", code: good }));   // challenge used
  const c2 = await a.password("s1");
  await failed(a.mfa.complete(a.anon(), { challenge: c2.challenge, method: "totp", code: good }));   // replayed TOTP
  await failed(a.mfa.complete(a.anon(), { challenge: c2.challenge, method: "totp", code: a.code(secret, -3) }));   // outside the window
  a.advance(16 * 60_000);
  // SMS (a fallback beside the TOTP): bound to its challenge, expires, and a new code keeps 12's count.
  const { session } = { session: await a.signInTotp("s1", secret) };
  const sms = await a.mfa.startEnrolment({ session }, a.ctxOf(session), { kind: "sms" });
  await a.mfa.confirmEnrolment({ session }, a.ctxOf(session), { factorId: sms.factorId, code: a.lastCode() });
  a.advance(16 * 60_000);
  const s1 = await a.password("s1"), s2 = await a.password("s1");
  await a.mfa.sendCode(a.anon(), { challenge: s1.challenge });
  const codeA = a.lastCode();
  await failed(a.mfa.complete(a.anon(), { challenge: s2.challenge, method: "sms", code: codeA }));   // another challenge
  a.advance(301_000);
  await failed(a.mfa.complete(a.anon(), { challenge: s1.challenge, method: "sms", code: codeA }));   // expired
  a.advance(16 * 60_000);
  const s3 = await a.password("s1");
  await a.mfa.sendCode(a.anon(), { challenge: s3.challenge });
  for (let i = 0; i < 4; i++) await failed(a.mfa.complete(a.anon(), { challenge: s3.challenge, method: "sms", code: "000000" }));
  await a.mfa.sendCode(a.anon(), { challenge: s3.challenge });           // a new code
  await failed(a.mfa.complete(a.anon(), { challenge: s3.challenge, method: "sms", code: "111111" }));
  await failed(a.mfa.complete(a.anon(), { challenge: s3.challenge, method: "sms", code: a.lastCode() }));   // 6th check: void
  assert.equal(a.records("auth.mfa").at(-1).failureCategory, "rate_limited");
});

test("T07 passwords: 15 alone, 8 with MFA, 64 allowed, breached refused, no composition rule, salted scrypt", async () => {
  assert.equal(checkPassword("a".repeat(14)).ok, false);
  assert.equal(checkPassword("a".repeat(15)).ok, true);
  assert.equal(checkPassword("abcdefgh", { mfa: true }).ok, true);
  assert.equal(checkPassword("abcdefg", { mfa: true }).ok, false);
  assert.equal(checkPassword("x".repeat(64)).ok, true);
  assert.equal(checkPassword("all lower case words only").ok, true);    // no composition rule
  assert.equal(checkPassword("é".repeat(15)).ok, true);                 // characters, not bytes
  const h1 = await hashPassword("a long pass phrase"), h2 = await hashPassword("a long pass phrase");
  assert.match(h1, /^\$scrypt\$ln=17,r=8,p=1\$/);
  assert.notEqual(h1, h2);
  assert.equal(await verifyPassword(h1, "a long pass phrase"), true);
  assert.equal(await verifyPassword(h1, "a long pass phrasE"), false);
  assert.equal(await verifyPassword(null, "anything"), false);
  const a = app();
  await a.mfa.requestReset(a.anon(), { accountId: "u1" });
  const token = a.sent.at(-1).data.resetToken;
  await rejectsWith(a.mfa.redeemReset(a.anon(), { token, newPassword: "correcthorsebatterystaple" }), 400, "password_rejected");
  await rejectsWith(a.mfa.redeemReset(a.anon(), { token, newPassword: "short password" }), 400, "password_rejected");   // 14 < 15, sole factor
  await a.mfa.redeemReset(a.anon(), { token, newPassword: "x".repeat(64) });
  assert.match(a.hashes.get("u1"), /^\$scrypt\$/);
});

test("T08 the session value changes after the password and again after the second factor; old values are refused", async () => {
  const a = app();
  const { secret } = await a.enrolTotp("s1");
  const ch = await a.password("s1");
  const out = await a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "totp", code: a.code(secret) });
  assert.notEqual(ch.challenge, out.session.sessionId);
  assert.equal(out.session.sessionId.length >= 43, true);
  await failed(a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "totp", code: a.code(secret) }));
  assert.equal((await a.sessionGuard.check(out.session.sessionId)).actorId, "s1");
});

test("T09 reset and recovery give no session without a second factor; links are single-use 256-bit; revoked factors stop working", async () => {
  const a = app();
  assert.deepEqual(await a.mfa.requestReset(a.anon(), { accountId: null }), await a.mfa.requestReset(a.anon(), { accountId: "u1" }));
  const token = a.sent.at(-1).data.resetToken;
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);                            // 32 random bytes, no account ID or email
  assert.equal(token.includes("u1"), false);
  const out = await a.mfa.redeemReset(a.anon(), { token, newPassword: "a brand new pass phrase" });
  assert.deepEqual(out, { status: 200, signInRequired: true });
  await rejectsWith(a.mfa.redeemReset(a.anon(), { token, newPassword: "a brand new pass phrase" }), 400, "reset_refused");
  await a.mfa.requestReset(a.anon(), { accountId: "u1" });
  const late = a.sent.at(-1).data.resetToken;
  a.advance(16 * 60_000);
  await rejectsWith(a.mfa.redeemReset(a.anon(), { token: late, newPassword: "a brand new pass phrase" }), 400, "reset_refused");
  // Self-service recovery code: a second factor, recorded as auth.recovery, used once.
  const { session } = await a.enrolTotp("u2");
  const rec = await a.mfa.startEnrolment({ session }, a.ctxOf(session), { kind: "recovery" });
  assert.equal(rec.codes.length, 10);
  assert.equal(a.adapter._factors().some((f) => JSON.stringify(f).includes(rec.codes[0].replace(/-/g, ""))), false);   // hashed
  let ch = await a.password("u2");
  await a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "recovery", code: rec.codes[0] });
  await failed(a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "recovery", code: rec.codes[1] }));   // a used challenge, a fresh code
  ch = await a.password("u2");
  await failed(a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "recovery", code: rec.codes[0] }));
  assert.equal(a.records("auth.recovery").filter((r) => r.outcome === "success").length, 2);
  // Support reset: identityVerifier at "assisted", factors revoked, sessions ended, no session for the person.
  const { secret: staffSecret } = await a.enrolTotp("s1");
  const staff = await a.signInTotp("s1", staffSecret);
  const { secret: userSecret, session: userSession } = await a.enrolTotp("u1");
  await rejectsWith(a.mfa.supportReset(staff, a.ctxOf(staff), { accountId: "u1", proof: { document: "none" } }), 403, "identity_unverified");
  const r = await a.mfa.supportReset(staff, a.ctxOf(staff), { accountId: "u1", proof: { document: "checked" } });
  assert.deepEqual([r.revoked, r.session], [1, undefined]);
  assert.deepEqual(a.verifierCalls.at(-1), { subjectId: "u1", strength: "assisted", proof: { document: "checked" } });
  await rejectsWith(a.sessionGuard.check(userSession.sessionId), 401);
  ch = await a.password("u1");
  assert.equal(ch.status, 200);                                           // an end user with no factor left: password only
  // A revoked factor no longer completes sign-in (self revoke, after a step-up).
  const s2 = await a.enrolTotp("s2");
  await a.mfa.revokeFactor(s2.session, a.ctxOf(s2.session), { accountId: "s2", factorId: s2.factorId });
  const c2 = await a.password("s2");
  await failed(a.mfa.complete(a.anon(), { challenge: c2.challenge, method: "totp", code: a.code(s2.secret) }));
  void userSecret;
});

test("T11 factor, password and D7 actions need a fresh second factor; factor changes send a notice", async () => {
  const a = app();
  const { secret, session } = await a.enrolTotp("u2");
  await a.mfa.requireStepUp(session, "export.bulk");                     // the MFA sign-in itself is fresh
  a.advance(16 * 60_000);
  await rejectsWith(a.mfa.requireStepUp(session, "export.bulk"), 401, "step_up_required");
  await rejectsWith(a.mfa.startEnrolment({ session }, a.ctxOf(session), { kind: "recovery" }), 401, "step_up_required");
  await rejectsWith(a.mfa.changePassword(session, a.ctxOf(session), { newPassword: "another long phrase" }), 401, "step_up_required");
  assert.equal(a.mfa.needsStepUp("role.grant"), true);
  const su = await a.mfa.beginStepUp(session, a.ctxOf(session));
  await a.mfa.completeStepUp(session, a.ctxOf(session), { challenge: su.challenge, method: "totp", code: a.code(secret) });
  a.advance(31_000);
  const before = a.sent.length;
  await a.mfa.startEnrolment({ session }, a.ctxOf(session), { kind: "recovery" });
  assert.deepEqual(a.sent.slice(before).map((x) => [x.subjectId, x.templateId, x.data.change]), [["u2", "mfa-factor-changed", "added"]]);
  await a.mfa.changePassword(session, a.ctxOf(session), { newPassword: "another long phrase" });
  assert.equal(a.sent.at(-1).templateId, "password-changed");
  // 19 and 31 call identityVerifier.verify({ strength: "step-up" }): a real second factor, once.
  const su2 = await a.mfa.beginStepUp(session, a.ctxOf(session));
  const proof = { challenge: su2.challenge, method: "totp", code: a.code(secret) };
  assert.deepEqual(await a.mfa.identityVerifier.verify({ subjectId: "u1", strength: "step-up", proof }), { verified: false });
  const v = await a.mfa.identityVerifier.verify({ subjectId: "u2", strength: "step-up", proof });
  assert.deepEqual([v.verified, v.subjectId, v.method, v.assurance], [true, "u2", "step-up", "multi"]);
  assert.equal((await a.mfa.identityVerifier.verify({ subjectId: "u2", strength: "step-up", proof })).verified, false);
  assert.equal((await a.mfa.identityVerifier.verify({ subjectId: "u2", strength: "assisted", proof: { document: "checked" } })).verified, true);   // host's
});

test("T11 step-up without a second factor: the password again where D1 needs none (single assurance); refused where D1 needs one", async () => {
  const a = app();
  const PW = "learner pass phrase one";
  for (const id of ["u1", "s1", "u2"]) a.hashes.set(id, await hashPassword(PW));
  const verify = (subjectId, password) => a.mfa.identityVerifier.verify({ subjectId, strength: "step-up", proof: { method: "password", password } });
  assert.deepEqual(await verify("u1", "wrong pass phrase here"), { verified: false });
  const v = await verify("u1", PW);
  assert.deepEqual([v.verified, v.subjectId, v.method, v.assurance, typeof v.ref], [true, "u1", "password", "single", "string"]);
  const stepups = a.records("auth.stepup").filter((r) => r.subjectId === "u1");
  assert.deepEqual(stepups.map((r) => [r.outcome, r.failureCategory ?? null]), [["failure", "bad_credential"], ["success", null]]);
  assert.deepEqual(await verify("s1", PW), { verified: false });            // staff: D1 requires a factor, holds none (fail closed)
  await a.enrolTotp("u2");
  assert.deepEqual(await verify("u2", PW), { verified: false });            // holds a factor: must use it
  assert.deepEqual(await a.mfa.identityVerifier.verify({ subjectId: "u1", strength: "step-up", proof: { method: "password", password: PW },
    session: { actorId: "u2" } }), { verified: false });                    // another person's session
  for (let i = 0; i < 5; i++) await verify("u1", "wrong pass phrase here");
  assert.deepEqual(await verify("u1", PW), { verified: false });            // 12's otp-verify count: locked out for the window
  assert.equal(a.records("auth.stepup").at(-1).failureCategory, "rate_limited");
});

test("T11 password change: the current password for an account with no factor; step-up for one with a factor; refused where D1 needs one", async () => {
  const a = app();
  const PW = "learner pass phrase one", NEW = "another long pass phrase";
  a.hashes.set("u1", await hashPassword(PW));
  a.hashes.set("s1", await hashPassword(PW));
  const { session } = await a.password("u1");
  assert.ok(session);
  const before = a.hashes.get("u1");
  await rejectsWith(a.mfa.changePassword(session, a.ctxOf(session), { newPassword: NEW }), 401, "reauth_failed");
  await rejectsWith(a.mfa.changePassword(session, a.ctxOf(session), { newPassword: NEW, currentPassword: "wrong pass phrase here" }), 401, "reauth_failed");
  assert.equal(a.hashes.get("u1"), before);
  assert.deepEqual(await a.mfa.changePassword(session, a.ctxOf(session), { newPassword: NEW, currentPassword: PW }), { changed: true });
  assert.ok(await verifyPassword(a.hashes.get("u1"), NEW));
  assert.equal(a.records("auth.password.change").length, 1);
  const staff = await a.sessionStore.create({ actorId: "s1", actorType: "staff" }, a.anon());   // D1 requires a factor; none held
  await rejectsWith(a.mfa.changePassword(staff, a.ctxOf(staff), { newPassword: NEW, currentPassword: PW }), 409, "no_second_factor");
  const { session: s2 } = await a.enrolTotp("u2");
  a.hashes.set("u2", await hashPassword(PW));
  a.advance(16 * 60_000);
  await rejectsWith(a.mfa.changePassword(s2, a.ctxOf(s2), { newPassword: NEW, currentPassword: PW }), 401, "step_up_required");   // the factor, not the password
});

test("T16 the User-Agent from ctx reaches 14's sign-in records, on success and on failure", async () => {
  const a = app();
  const UA = "Mozilla/5.0 (X11; Linux x86_64) TestBrowser/1.0";
  const ok = await a.mfa.afterPassword({ ...a.anon(), userAgent: UA }, { route: LOGIN, accountId: "u1", identifierHash: await a.hashOf("u1@example.in"), priorFailures: 0 });
  assert.equal(ok.status, 200);
  assert.equal(a.records("auth.signin").at(-1).userAgent, UA);
  const ch = await a.password("s1");                                       // staff: a challenge
  await failed(a.mfa.complete({ ...a.anon(), userAgent: UA }, { challenge: ch.challenge, method: "totp", code: "000000" }));
  const fail = a.records().filter((r) => r.outcome !== "success").at(-1);
  assert.deepEqual([fail.eventType, fail.userAgent], ["auth.mfa", UA]);
  await a.password("u1");                                                  // no userAgent in ctx: none recorded
  assert.equal(a.records("auth.signin").at(-1).userAgent, undefined);
});

test("T12 unknown account, wrong password and wrong code give the same status and body", async () => {
  const a = app();
  const { secret } = await a.enrolTotp("s1");
  const httpReq = { method: "POST", path: "/api/login", socket: { remoteAddress: "203.0.113.9" }, headers: {}, requestId: "r" };
  const unknown = await a.authThrottle.signin(httpReq, { identifier: "nobody@example.in" }, async () => ({ ok: false, accountId: null }), a.anon());
  const wrongPw = await a.authThrottle.signin(httpReq, { identifier: "s1@example.in" }, async () => ({ ok: false, accountId: "s1" }), a.anon());
  const ch = await a.password("s1");
  const wrongCode = await a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "totp", code: "000000" }).catch(toHttp);
  assert.deepEqual([unknown.status, unknown.body], [401, SIGN_IN_FAILED]);
  assert.deepEqual([wrongPw.status, wrongPw.body], [401, SIGN_IN_FAILED]);
  assert.deepEqual([wrongCode.status, wrongCode.body], [401, SIGN_IN_FAILED]);
  void secret;
});

async function linked(a, accountId = "u1", subject = "sub-1") {
  const { secret } = await a.enrolTotp("s1");
  const staff = await a.signInTotp("s1", secret);
  await a.mfa.preLink(staff, a.ctxOf(staff), { accountId, issuer: ISSUER, subject });
}
const claims = (over = {}) => ({ iss: ISSUER, aud: "app-client", sub: "sub-1", email: "asha@example.in", nonce: "n-1",
  iat: Date.parse("2026-12-29T10:00:00Z") / 1000, exp: Date.parse("2026-12-29T11:00:00Z") / 1000, amr: ["pwd", "mfa"], ...over });

test("T13 an unsigned, altered, wrong-audience, expired, replayed or wrong-nonce ID token is refused", async () => {
  const a = app();
  await linked(a);
  const sso = (idTok, nonce = "n-1") => a.mfa.federatedSignIn(a.anon(), { issuer: ISSUER, idToken: idTok, nonce });
  const good = idToken(claims());
  const [h, , s] = good.split(".");
  const cases = [idToken(claims(), { alg: "none" }), `${h}.${b64(claims({ sub: "sub-2" }))}.${s}`, idToken(claims({ aud: "other" })),
    idToken(claims({ exp: Date.parse("2026-12-29T09:00:00Z") / 1000 })), idToken(claims(), { kid: "unknown" }), `${b64({ alg: "HS256", kid: "r1" })}.${b64(claims())}.abc`];
  for (const t of cases) await failed(sso(t));
  await failed(sso(idToken(claims({ nonce: "n-other" }))));
  await failed(sso(`${h}.${b64(claims({ email: "attacker@example.in", amr: ["mfa"], iat: claims().iat + 9 }))}.${s}`));   // altered, still linked
  assert.equal((await sso(good)).status, 200);
  await failed(sso(good));                                                // replayed
  assert.equal((await sso(idToken(claims({ iat: claims().iat + 1 }), { alg: "ES256" }))).status, 200);
  assert.ok(a.records("auth.signin").filter((r) => r.failureCategory === "sso_failed").length >= 8);
});

test("T14 linking is by issuer+subject: a changed email reaches the same account, the same email from another issuer does not", async () => {
  const a = app();
  await linked(a);
  const out = await a.mfa.federatedSignIn(a.anon(), { issuer: ISSUER, idToken: idToken(claims({ email: "changed@example.in" })), nonce: "n-1" });
  assert.equal(out.session.actorId, "u1");
  const other = idToken(claims({ iss: ISSUER2, sub: "x-9", iat: claims().iat + 2 }));
  await failed(a.mfa.federatedSignIn(a.anon(), { issuer: ISSUER2, idToken: other, nonce: "n-1" }));
  assert.equal(a.records("auth.link").length, 1);
});

test("T15 SSO with no MFA amr/acr gets the app's own second step; password sign-in is off for an SSO-enforced account", async () => {
  const a = app();
  await linked(a, "s2", "sub-s2");
  const noMfa = await a.mfa.federatedSignIn(a.anon(), { issuer: ISSUER, idToken: idToken(claims({ sub: "sub-s2", amr: ["pwd"] })), nonce: "n-1" });
  assert.equal(noMfa.status, 202);
  assert.equal(noMfa.session, undefined);
  const withMfa = await a.mfa.federatedSignIn(a.anon(), { issuer: ISSUER, idToken: idToken(claims({ sub: "sub-s2", iat: claims().iat + 3 })), nonce: "n-1" });
  assert.equal(withMfa.status, 200);
  await failed(a.password("s2"));                                         // D4 enforced: the password route is off
  assert.equal(a.records("auth.signin").at(-1).failureCategory, "forbidden");
});

test("T16 every event type is logged with canonical fields, failures carry a category, and no secret is in any record", async () => {
  const a = app();
  const { secret, session } = await a.enrolTotp("u2");
  const ch = await a.password("u2");
  await failed(a.mfa.complete(a.anon(), { challenge: ch.challenge, method: "totp", code: "000000" }));
  // 13's actor rule: a second-factor failure after a correct password names the account the password proved, never anonymous.
  const mfaFail = a.records("auth.mfa").find((r) => r.outcome === "failure");
  assert.deepEqual([mfaFail.actorId, mfaFail.actorType, mfaFail.subjectId, mfaFail.failureCategory], ["u2", "user", "u2", "bad_otp"]);
  a.advance(16 * 60_000);
  const su = await a.mfa.beginStepUp(session, a.ctxOf(session));
  await a.mfa.completeStepUp(session, a.ctxOf(session), { challenge: su.challenge, method: "totp", code: a.code(secret) });
  await a.mfa.requestReset(a.anon(), { accountId: "u2" });
  const token = a.sent.at(-1).data.resetToken;
  await rejectsWith(a.mfa.redeemReset(a.anon(), { token: "B".repeat(43), newPassword: "x".repeat(20) }), 400);
  await linked(a);
  const all = a.records();
  for (const type of ["auth.signin", "auth.mfa", "auth.stepup", "auth.recovery", "auth.link", "auth.factor.change"])
    assert.ok(all.some((r) => r.eventType === type), type);
  for (const r of all.filter((x) => x.eventType.startsWith("auth."))) {
    for (const f of ["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId", "purposeId", "requestId", "sourceAddress", "at"])
      assert.ok(f in r, `${r.eventType} ${f}`);
    if (r.outcome !== "success") assert.ok(r.failureCategory, r.eventType);
  }
  const text = JSON.stringify(all);
  for (const s of [secret, token, "000000", "x".repeat(20), "sub-1"]) assert.equal(text.includes(s), false, s);
  assert.deepEqual(a.alerts.filter((x) => x.name.startsWith("audit")), []);
});

test("T06 T09 no deadlock: every host binding opens a transaction on the mfa adapter and every flow still completes", { timeout: 20_000 }, async () => {
  const a = app({ bindingsOpenTx: true });
  const { secret, session } = await a.enrolTotp("s1");
  const su = await a.mfa.beginStepUp(session, a.ctxOf(session));
  await a.mfa.completeStepUp(session, a.ctxOf(session), { challenge: su.challenge, method: "totp", code: a.code(secret) });
  a.advance(31_000);
  await a.mfa.startEnrolment({ session }, a.ctxOf(session), { kind: "recovery" });
  await a.mfa.supportReset(session, a.ctxOf(session), { accountId: "u1", proof: { document: "checked" } });
  await a.mfa.changePassword(session, a.ctxOf(session), { newPassword: "a fine long phrase" });
  await a.mfa.requestReset(a.anon(), { accountId: "u1" });
  await a.mfa.redeemReset(a.anon(), { token: a.sent.at(-1).data.resetToken, newPassword: "x".repeat(20) });
  await a.mfa.preLink(session, a.ctxOf(session), { accountId: "u1", issuer: ISSUER, subject: "sub-1" });
  assert.equal((await a.mfa.federatedSignIn(a.anon(), { issuer: ISSUER, idToken: idToken(claims()), nonce: "n-1" })).status, 200);
});

test("T07 T09 restrict on doubt: breached-list outage refuses and keeps the link; adapter refuses use outside a transaction; TBD reset life is provisional", async () => {
  const a = app({ breachDown: true });
  assert.deepEqual(a.mfa.provisional, ["resetLinkMinutes"]);
  assert.ok(a.alerts.some((x) => x.name === "mfa-provisional"));
  assert.deepEqual(app({ mfaOptions: { resetLinkMinutes: 20 } }).mfa.provisional, []);
  await a.mfa.requestReset(a.anon(), { accountId: "u1" });
  const token = a.sent.at(-1).data.resetToken;
  await rejectsWith(a.mfa.redeemReset(a.anon(), { token, newPassword: "x".repeat(20) }), 503, "breach_check_unavailable");
  assert.equal(a.adapter._tokens().find((t) => t.kind === "reset").usedAt, null);
  await assert.rejects(createMemoryAdapter().factorsFor({}, "u1"), /outside the open transaction/);
  const idp = app({ jwksDown: true });
  await rejectsWith(idp.mfa.federatedSignIn(idp.anon(), { issuer: ISSUER, idToken: idToken(claims()), nonce: "n-1" }), 503, "idp_unavailable");
});
