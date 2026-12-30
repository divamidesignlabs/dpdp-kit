// Control 14 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/attempts/attempts.test.mjs
// Every test writes through the REAL auditRecorder (13) with its default options (D2 mixed, purposeId required) and,
// for T02 and T10, the real authorizationGuard (07) and auditContext (13). T03, T04, T13 and T14 run sign-ins through
// 12's REAL rateLimiter and authThrottle, with this file's identifierHasher passed to both, as the README wires them.
// Host-tested: T05's grep for default-off flags and T06's end-to-end run through each real route, the log-store grep
// of T09, and end-to-end versions of T01, T02, T10 and T12 on the real routes.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter } from "../ratelimit/ratelimit.mjs";
import {
  AttemptError, DEFAULT_CHANNELS, FAILURE_CATEGORIES, FLOWS, LIMITS, createAttemptRecorder, createIdentifierHasher,
  createMemoryEventBuffer, normaliseIdentifier, outcomeFor, toHttp,
} from "./attempts.mjs";
import { createMemoryAdapter as createSessionAdapter, createSessions } from "../session/session.mjs";
import { validateInput } from "../webguard/webguard.mjs";

const KEY = "a1".repeat(32);                                   // 32 bytes, hex
const SECURITY = "security-monitoring";
const PASSWORD = "Tr0ub4dor&3-correct-horse";
const EMAIL = "Priya.Sharma@example.in";
const CANONICAL = ["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId",
  "purposeId", "requestId", "sourceAddress", "at"];

/** Stands in for the README's SQLite spool: one object outlives a "restart", as a spool file does. */
const durableSpool = () => ({ ...createMemoryEventBuffer(), durable: true });

function setup({ options = {}, deps = {}, keyValue = KEY } = {}) {
  const alerts = [];
  const auditAdapter = createMemoryAdapter();
  const clockSource = { now: () => new Date("2026-12-29T10:00:00.000Z") };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });       // defaults
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.peer ?? null } });
  const secretStore = { read: async () => keyValue };
  const identifierHasher = createIdentifierHasher({ secretStore });
  const all = { auditRecorder, identifierHasher, alertSink, eventBuffer: durableSpool(), ...deps };
  const attempts = createAttemptRecorder(all, { purposeId: SECURITY, ...options });
  const req = (extra = {}) => ({ requestId: "req-1", peer: "203.0.113.7", headers: {}, ...extra });
  const anon = (extra) => auditContext.fromRequest(req(extra), { publicRoute: true });
  const signedIn = (actorId, actorType = "user", extra) => auditContext.fromRequest(req({ session: { actorId, actorType }, ...extra }));
  return { attempts, alerts, auditAdapter, auditRecorder, auditContext, identifierHasher, clockSource, alertSink,
    anon, signedIn, records: () => auditAdapter.records() };
}

/**
 * 12's real sign-in flow beside 14's recorder, wired as the README shows: ONE identifierHasher for both; 12 counts,
 * locks and writes auth.lock / auth.unlock; 14 records each attempt from 12's result.
 */
function withThrottle(s) {
  const ACCOUNTS = { [normaliseIdentifier(EMAIL)]: { id: "u1", password: "right" } };
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", st1: "staff" }, assignments: [["st1", "support"]] });
  const authorizationGuard = createAuthorizationGuard({
    catalogue: loadCatalogue({ version: "1", permissions: { "account:unlock": { event: null } }, roles: { support: { permissions: ["account:unlock"] } } }),
    roleStore, auditRecorder: s.auditRecorder, alertSink: s.alertSink, clockSource: s.clockSource, securityPurposeId: SECURITY,
  });
  const rateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource: s.clockSource, alertSink: s.alertSink });
  const throttle = createAuthThrottle({ rateLimiter, clientAddressResolver: createClientAddressResolver(), identifierHasher: s.identifierHasher,
    captchaVerifier: { verify: async (token) => token === "human" }, notifier: { send: async () => {} }, auditRecorder: s.auditRecorder,
    alertSink: s.alertSink, clockSource: s.clockSource, authorizationGuard }, { securityPurposeId: SECURITY });
  /** One sign-in: 12 decides, 14 records 12's result (never the reply). */
  async function signin(identifier, password) {
    const req = { requestId: "req-1", peer: "203.0.113.7", socket: { remoteAddress: "203.0.113.7" }, headers: {} };
    const ctx = s.auditContext.fromRequest(req, { publicRoute: true });
    const out = await throttle.signin(req, { identifier, captchaToken: "human" }, async () => {
      const a = ACCOUNTS[normaliseIdentifier(identifier)];
      return { ok: a?.password === password, accountId: a?.id ?? null };
    }, ctx);
    const base = { flow: "signin", channel: "web", identifierHash: out.identifierHash };   // 12 hashed it: no second hash
    await s.attempts.record(ctx, out.status === 200
      ? { ...base, outcome: "success", accountId: out.accountId, priorFailures: out.priorFailures }
      : { ...base, outcome: outcomeFor(out.failureCategory), category: out.failureCategory, accountId: out.accountId });
    return out;
  }
  const count = async (identifier) => (await rateLimiter.peek("signin", `id:${await s.identifierHasher.hash(identifier)}`)).count;
  return { rateLimiter, throttle, signin, count };
}

test("T01 each identity proof that fails produces exactly one event", async () => {
  const s = setup();
  const cases = [
    [s.anon(), { flow: "signin", category: "bad_credential", identifier: EMAIL, accountId: "u1" }, "auth.signin"],
    [s.anon(), { flow: "signin", category: "bad_otp", identifier: EMAIL, accountId: "u1" }, "auth.signin"],
    [s.signedIn("u1"), { flow: "mfa", category: "bad_second_factor", accountId: "u1" }, "auth.mfa"],
    [s.anon(), { flow: "recovery", category: "reset_refused", identifier: EMAIL, accountId: "u1" }, "auth.recovery"],
    [s.signedIn("u1"), { flow: "refresh", category: "token_refused", accountId: "u1" }, "token.refresh"],
    [s.anon(), { flow: "sso", category: "sso_failed", channel: "sso" }, "auth.signin"],
  ];
  for (const [ctx, a, type] of cases) {
    const before = s.records().length;
    const r = await s.attempts.record(ctx, { outcome: "failure", channel: "web", ...a });
    assert.equal(r.status, "written");
    const added = s.records().slice(before);
    assert.equal(added.length, 1, `${a.category}: one event`);
    assert.equal(added[0].eventType, type);
    assert.equal(added[0].failureCategory, a.category);
  }
  // A refresh token sent with no session on a public route: 13 accepts anonymous there, not alerted.
  await s.attempts.record(s.anon(), { flow: "refresh", outcome: "failure", category: "token_refused", channel: "mobile-api" });
  assert.deepEqual([s.records().at(-1).actorId, s.records().at(-1).actorType], ["anonymous", "user"]);
  // A step-up with no session is not a public failure: system / unattributed, which 13 alerts on.
  await s.attempts.record(s.anon(), { flow: "stepup", outcome: "failure", category: "bad_otp", channel: "web" });
  assert.deepEqual([s.records().at(-1).actorId, s.records().at(-1).actorType], ["unattributed", "system"]);
  assert.deepEqual(s.alerts.map((x) => x.name), ["audit-unattributed-write"]);
});

test("T01 a signed-out identity check (31) that fails in 12's otpVerify, or in the verifier, is one identity-check event", async () => {
  const s = setup();
  const t = withThrottle(s);
  const req = { requestId: "req-9", peer: "203.0.113.7", socket: { remoteAddress: "203.0.113.7" }, headers: {} };
  const ctx = s.auditContext.fromRequest(req, { publicRoute: true });
  // 12 counts the check (31's identityVerifier compares the code); after 5, the 6th is void before the verifier runs
  for (let i = 0; i < 5; i += 1) assert.equal((await t.throttle.otpVerify(req, { identifier: EMAIL, codeRef: "RQ-1" })).ok, true);
  const v = await t.throttle.otpVerify(req, { identifier: EMAIL, codeRef: "RQ-1" });
  assert.equal(v.failureCategory, "bad_otp");
  const base = { flow: "identity-check", channel: "web", identifierHash: v.identifierHash, rightsRequestId: "RQ-1" };
  await s.attempts.record(ctx, { ...base, outcome: outcomeFor(v.failureCategory), category: v.failureCategory });
  await s.attempts.record(ctx, { ...base, outcome: outcomeFor("expired_otp"), category: "expired_otp" });
  await s.attempts.record(ctx, { ...base, outcome: outcomeFor("identity_unverified"), category: "identity_unverified" });
  assert.deepEqual(s.records().map((r) => [r.eventType, r.outcome, r.failureCategory, r.actorId, r.actorType, r.rightsRequestId]), [
    ["request.update", "failure", "bad_otp", "rights-desk", "service", "RQ-1"],
    ["request.update", "failure", "expired_otp", "rights-desk", "service", "RQ-1"],
    ["request.update", "failure", "identity_unverified", "rights-desk", "service", "RQ-1"],
  ]);                                                                                   // 31's own convention for a signed-out check
  assert.ok(s.records().every((r) => r.identifierHash === v.identifierHash && r.sourceAddress === "203.0.113.7"));
  assert.ok(!s.alerts.some((a) => a.name === "audit-unattributed-write"));              // no unattributed write
  // signed in: the person stays the actor
  await s.attempts.record(s.signedIn("u1"), { ...base, outcome: "failure", category: "identity_unverified", accountId: "u1" });
  assert.deepEqual([s.records().at(-1).actorId, s.records().at(-1).actorType], ["u1", "user"]);
});

test("T02 a forbidden request and a rate-limited request produce events when D1 includes them", async () => {
  const s = setup();
  const guard = createAuthorizationGuard({
    catalogue: loadCatalogue({ version: "1", permissions: { "order:read": {} }, roles: { clerk: { permissions: [] } } }),
    roleStore: createMemoryRoleStore({ actors: { u1: "user" } }), auditRecorder: s.auditRecorder, alertSink: s.alertSink,
    clockSource: s.clockSource, securityPurposeId: SECURITY,
  });
  const ctx = s.signedIn("u1");
  await assert.rejects(guard.require({ id: ctx.actorId, type: ctx.actorType }, "order:read", undefined,
    { requestId: ctx.requestId, sourceAddress: ctx.sourceAddress }));
  const denied = s.records().filter((r) => r.eventType === "authz.denied");
  assert.equal(denied.length, 1, "07's guard records the authorisation refusal once");
  assert.equal(denied[0].sourceAddress, "203.0.113.7");

  const r = await s.attempts.recordRefusal(ctx, { eventType: "data.export", resourceType: "export", subjectId: "u1", category: "rate_limited" });
  assert.equal(r.status, "written");
  assert.deepEqual([s.records().at(-1).outcome, s.records().at(-1).failureCategory], ["denied", "rate_limited"]);
  assert.equal((await s.attempts.recordRefusal(ctx, { eventType: "data.update", resourceType: "profile", category: "invalid_input" })).status,
    "skipped", "validation rejections only with D1 all");
  // A signed-out refusal on a public route (12's limit on a 31 intake): anonymous, which 13 accepts and does not alert.
  await s.attempts.recordRefusal(s.anon(), { eventType: "request.open", resourceType: "request", category: "rate_limited" });
  assert.deepEqual([s.records().at(-1).actorId, s.records().at(-1).outcome], ["anonymous", "denied"]);
  assert.ok(!s.alerts.some((a) => a.name === "audit-unattributed-write"));

  const narrow = setup({ options: { scope: "identity" } });
  const n = await narrow.attempts.recordRefusal(narrow.signedIn("u1"), { eventType: "data.export", resourceType: "export", category: "rate_limited" });
  assert.equal(n.status, "skipped");
  assert.equal(narrow.records().length, 0);
  const wide = setup({ options: { scope: "all" } });
  await wide.attempts.recordRefusal(wide.signedIn("u1"), { eventType: "data.update", resourceType: "profile", category: "invalid_input" });
  assert.equal(wide.records().length, 1);
});

test("T03 three failures then a success record the success with priorFailures 3", async () => {
  const s = setup();
  const t = withThrottle(s);
  for (let i = 0; i < 3; i += 1) await t.signin(EMAIL, "wrong");                  // 12 counts, 14 records
  await t.signin(" priya.sharma@EXAMPLE.in", "right");
  const ok = s.records().filter((r) => r.eventType === "auth.signin").at(-1);
  assert.deepEqual([ok.outcome, ok.priorFailures, ok.actorId, ok.subjectId], ["success", 3, "u1", "u1"]);
  assert.equal(ok.failureCategory, undefined);

  // D2 "after-failures": a clean success is not recorded; one after failures still is (R03 holds either way).
  const d2 = setup({ options: { successes: "after-failures" } });
  const t2 = withThrottle(d2);
  await t2.signin(EMAIL, "right");
  assert.equal(d2.records().length, 0, "a clean success is skipped");
  await t2.signin(EMAIL, "wrong");
  await t2.signin(EMAIL, "right");
  assert.deepEqual(d2.records().map((r) => [r.outcome, r.priorFailures ?? null]), [["failure", null], ["success", 1]]);
  // No count from 12 (another flow): the success is recorded, without priorFailures.
  assert.equal((await d2.attempts.record(d2.anon(), { flow: "mfa", outcome: "success", accountId: "u1", channel: "web" })).status, "written");
  await assert.rejects(d2.attempts.record(d2.anon(), { flow: "signin", outcome: "success", accountId: "u1", channel: "web", priorFailures: -1 }), { code: "invalid_attempt" });
});

test("T04 a lock and a staff unlock each produce one event with the cause, written by 12's flow", async () => {
  const s = setup();
  const t = withThrottle(s);
  for (let i = 0; i < 10; i += 1) await t.signin(EMAIL, "wrong");                 // 12 locks at 10 (its numbers)
  await t.throttle.unlock({ id: "st1", type: "staff" }, EMAIL, "u1", { requestId: "req-2" });
  const locks = s.records().filter((r) => r.eventType === "auth.lock" || r.eventType === "auth.unlock");
  assert.deepEqual(locks.map((r) => [r.eventType, r.actorId, r.actorType, r.subjectId]),
    [["auth.lock", "rate-limiter", "service", "u1"], ["auth.unlock", "st1", "staff", "u1"]]);   // one each: 14 writes none
  assert.equal(locks[0].identifierHash, await s.identifierHasher.hash(EMAIL));
  await assert.rejects(t.throttle.unlock({ id: "u1", type: "user" }, EMAIL, "u1"), { status: 403 });
  assert.equal(s.attempts.recordLock, undefined);
  assert.equal(s.attempts.recordUnlock, undefined);
});

test("T05 with lockout disabled and any flag unset, failures are still recorded", async () => {
  const off = setup({ options: { enabled: false, trackFailures: false, lockout: false } });     // unknown flags change nothing
  await off.attempts.record(off.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.equal(off.records().length, 1);
  // The recorder takes no rateLimiter, so a counter outage (12) cannot stop a record: one passed in is never called.
  const broken = setup({ deps: { rateLimiter: { consume: async () => { throw new Error("redis down"); } } } });
  const r = await broken.attempts.record(broken.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.deepEqual([r.status, broken.records().length, broken.alerts], ["written", 1, []]);
});

test("T06 the same failure through every channel has the same shape and category", async () => {
  const s = setup();
  for (const channel of DEFAULT_CHANNELS)
    await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, accountId: "u1", channel });
  const shape = (r) => ({ ...r, eventId: 0, resourceId: 0 });
  const recs = s.records();
  assert.equal(recs.length, DEFAULT_CHANNELS.length);
  assert.deepEqual(recs.map((r) => r.resourceId), [...DEFAULT_CHANNELS]);
  for (const r of recs) assert.deepEqual(shape(r), shape(recs[0]));
  await assert.rejects(s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", channel: "kiosk" }), AttemptError);
});

test("T07 every event carries the canonical fields, the base type and a category on failure", async () => {
  const s = setup();
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "unknown_account", identifier: "nobody@example.in", channel: "web" });
  await s.attempts.record(s.signedIn("u1"), { flow: "stepup", outcome: "denied", category: "account_locked", accountId: "u1", channel: "web" });
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "denied", category: "captcha_required", identifier: EMAIL, channel: "web" });   // 12's
  for (const r of s.records()) {
    for (const f of CANONICAL) assert.ok(f in r, `${f} present`);
    assert.equal(r.purposeId, SECURITY);
    assert.ok(Object.values(FLOWS).includes(r.eventType));
  }
  assert.equal(s.records()[0].subjectId, null, "subjectId only when the account exists");
  assert.deepEqual([s.records()[1].actorId, s.records()[1].subjectId], ["u1", "u1"], "after a correct password the proved account is the actor (06)");
  await assert.rejects(s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", channel: "web" }), { code: "invalid_attempt" });
  await assert.rejects(s.attempts.record(s.anon(), { flow: "login", outcome: "failure", category: "bad_credential", channel: "web" }), { code: "invalid_attempt" });
});

test("T07 outcomeFor is the one mapping: refusals before any proof are denied, everything else failure; record refuses another", async () => {
  assert.deepEqual(["account_locked", "rate_limited", "captcha_required"].map(outcomeFor), ["denied", "denied", "denied"]);
  for (const c of FAILURE_CATEGORIES.filter((x) => !["account_locked", "rate_limited", "captcha_required"].includes(x)))
    assert.equal(outcomeFor(c), "failure", c);
  assert.throws(() => outcomeFor("Invalid password"), { code: "invalid_attempt" });
  const s = setup();
  for (const [outcome, category] of [["failure", "account_locked"], ["denied", "bad_credential"], ["failure", "captcha_required"]])
    await assert.rejects(s.attempts.record(s.anon(), { flow: "signin", outcome, category, channel: "web" }), { code: "invalid_attempt" }, `${outcome}/${category}`);
  // 12's sign-in result recorded with outcomeFor: a lock is denied, a wrong password a failure
  const t = withThrottle(s);
  for (let i = 0; i < 11; i += 1) await t.signin(EMAIL, "wrong");
  assert.deepEqual(s.records().filter((r) => r.eventType === "auth.signin").slice(-2).map((r) => [r.failureCategory, r.outcome]),
    [["bad_credential", "failure"], ["account_locked", "denied"]]);
});

test("T08 the category is chosen in code: error text never becomes or changes it", async () => {
  const s = setup();
  for (const message of ["Invalid password", "Those credentials did not match"]) {
    const err = new Error(message);
    await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web", error: err });
  }
  assert.deepEqual(s.records().map((r) => r.failureCategory), ["bad_credential", "bad_credential"]);
  for (const category of ["Invalid password", new Error("bad_credential"), "other"])
    await assert.rejects(s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category, channel: "web" }), { code: "invalid_attempt" });
  assert.ok(FAILURE_CATEGORIES.every((c) => /^[a-z_]+$/.test(c)));
});

test("T09 a password typed into the identifier field, the OTP and the email appear nowhere", async () => {
  const s = setup();
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "unknown_account", identifier: PASSWORD, channel: "web",
    userAgent: `Mozilla/5.0 otp=493817 ${EMAIL}`, password: PASSWORD, otp: "493817" });
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, accountId: "u1", channel: "web" });
  const dump = JSON.stringify([s.records(), s.alerts]);
  for (const secret of [PASSWORD, EMAIL, EMAIL.toLowerCase(), "Priya"]) assert.ok(!dump.includes(secret), `${secret} not stored`);
  assert.match(s.records()[1].identifierHash, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(s.records()[0].userAgent, undefined, "no redactionFilter bound: no user agent");
  // With redactionFilter bound, the user agent is recorded, cleaned.
  const r = setup({ deps: { redactionFilter: { text: (t) => t.replace(/otp=\d+/g, "otp=[x]").replace(/\S+@\S+/g, "[email]") } } });
  await r.attempts.record(r.anon(), { flow: "signin", outcome: "failure", category: "bad_otp", identifier: EMAIL, channel: "web", userAgent: `UA otp=493817 ${EMAIL}` });
  assert.ok(!JSON.stringify(r.records()).includes("493817"));
  assert.ok(!JSON.stringify(r.records()).includes(EMAIL));
  assert.match(r.records()[0].userAgent, /^UA otp=\[x\]/);
  // D3 "none": not even the hash is recorded; it is still returned, the key 12 counts on.
  const none = setup({ options: { identifiers: "none" } });
  const n = await none.attempts.record(none.anon(), { flow: "signin", outcome: "failure", category: "unknown_account", identifier: EMAIL, channel: "web" });
  assert.equal(none.records()[0].identifierHash, undefined);
  assert.equal(n.identifierHash, await none.identifierHasher.hash(EMAIL));
  assert.throws(() => setup({ options: { identifiers: "clear" } }), /clear is refused|in clear/);
});

test("T10 a forged X-Forwarded-For does not change sourceAddress", async () => {
  const s = setup();
  const ctx = s.anon({ headers: { "x-forwarded-for": "198.51.100.66" } });
  await s.attempts.record(ctx, { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web", sourceAddress: "198.51.100.66" });
  assert.equal(s.records()[0].sourceAddress, "203.0.113.7");
});

test("T11 on a schema-bound route 10 refuses an over-long identifier (400) first; recorded as invalid_input only when D1 is all", async () => {
  const schema = { identifier: { type: "string", maxBytes: LIMITS.identifier, required: true }, password: { type: "string", maxBytes: 1024 } };
  const body = { identifier: "a".repeat(5000), password: "x" };
  const error = (() => { try { validateInput(body, schema); return null; } catch (e) { return e; } })();
  assert.deepEqual([error?.status, error?.details.problems], [400, [{ field: "identifier", reason: "too_long" }]]);   // 12 and 14 never see it
  for (const [scope, expected] of [["identity+refusals", 0], ["all", 1]]) {
    const s = setup({ options: { scope } });
    const r = await s.attempts.recordRefusal(s.anon(), { eventType: "auth.signin", resourceType: "auth", category: "invalid_input" });
    assert.equal(s.records().length, expected, scope);
    assert.equal(r.status, expected ? "written" : "skipped");
  }
});

test("T11 without a schema: a 5 000-character identifier and one with line breaks are cut and encoded; one event each", async () => {
  const s = setup({ deps: { redactionFilter: { text: (t) => t } } });
  const long = "a".repeat(5000);
  const r1 = await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "unknown_account", identifier: long, channel: "web", userAgent: "U".repeat(5000) });
  const r2 = await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "unknown_account", identifier: "x@example.in\nauth.signin success", channel: "web", userAgent: "UA\r\nforged: yes" });
  assert.equal(r1.status, "written");
  assert.equal(r2.status, "written");
  assert.equal(s.records().length, 2);
  assert.ok(Buffer.byteLength(s.records()[0].userAgent) <= 256);
  assert.ok(!/[\r\n]/.test(JSON.stringify(s.records().map((r) => r.userAgent)).replace(/\\[rn]/g, "")));
  assert.ok(!s.records()[1].userAgent.includes("\n"));
  // The identifier is cut to LIMITS.identifier bytes before hashing: longer inputs with the same prefix share a key.
  assert.equal(Buffer.byteLength(normaliseIdentifier("é".repeat(400))), LIMITS.identifier);
  assert.equal(await s.identifierHasher.hash(long), await s.identifierHasher.hash("a".repeat(LIMITS.identifier + 1)));
});

test("T12 with the event store down: D4 open lets the sign-in go on, alerts, and replays each event once", async () => {
  const s = setup({ options: { maxBuffer: 2 } });
  s.auditAdapter._setDown(true);
  const r = await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.equal(r.status, "buffered");
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "success", identifier: EMAIL, accountId: "u1", channel: "web", priorFailures: 1 });
  assert.equal(await s.attempts.pending(), 2);
  assert.ok(s.alerts.some((a) => a.name === "attempt-event-buffered"));
  const lost = await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", channel: "web" });
  assert.equal(lost.status, "lost");
  assert.ok(s.alerts.some((a) => a.name === "attempt-event-lost"));
  assert.deepEqual(await s.attempts.replay(), { written: 0, pending: 2 }, "still down: nothing lost");
  s.auditAdapter._setDown(false);
  assert.deepEqual(await s.attempts.replay(), { written: 2, pending: 0 });
  assert.deepEqual(await s.attempts.replay(), { written: 0, pending: 0 });
  assert.deepEqual(s.records().map((x) => x.outcome), ["failure", "success"], "once each, in order");
  assert.equal(s.records()[1].priorFailures, 1);

  const closed = setup({ options: { onWriteFailure: "closed" } });
  closed.auditAdapter._setDown(true);
  const err = await closed.attempts.record(closed.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", channel: "web" })
    .then(() => null, (e) => e);
  assert.equal(toHttp(err).status, 503);
  assert.ok(closed.alerts.some((a) => a.name === "audit-write-failed"));
  assert.equal(await closed.attempts.pending(), 0);
  // A buffer of your own (durable spool) plugs in through the same four methods.
  const own = durableSpool();
  const spool = setup({ deps: { eventBuffer: own } });
  spool.auditAdapter._setDown(true);
  await spool.attempts.record(spool.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", channel: "web" });
  assert.equal(own.size(), 1);
});

test("T12 R13 without loss: the in-memory buffer is provisional and alerted at start; a durable spool replays after a restart", async () => {
  const mem = setup({ deps: { eventBuffer: undefined } });                 // the default: in memory
  await Promise.resolve();
  assert.equal(mem.attempts.provisional, true);
  assert.deepEqual(mem.alerts.filter((a) => a.name === "attempt-buffer-not-durable"), [{ name: "attempt-buffer-not-durable", durable: false }]);
  const declaredFalse = setup({ deps: { eventBuffer: { ...durableSpool(), durable: false } } });
  await Promise.resolve();
  assert.equal(declaredFalse.attempts.provisional, true);
  assert.ok(declaredFalse.alerts.some((a) => a.name === "attempt-buffer-not-durable"));
  const { durable: _unsaid, ...undeclared } = durableSpool();             // a spool that does not say it is durable
  assert.equal(setup({ deps: { eventBuffer: undeclared } }).attempts.provisional, true);

  const spool = durableSpool();
  const before = setup({ deps: { eventBuffer: spool } });
  await Promise.resolve();
  assert.equal(before.attempts.provisional, false);
  assert.deepEqual(before.alerts, []);
  before.auditAdapter._setDown(true);
  await before.attempts.record(before.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.doesNotMatch(JSON.stringify(spool.peek()), /priya|example\.in/i, "the spool holds the hash, never the typed identifier");
  // Restart: a new process, a new recorder on the same spool and audit store, which is back.
  const after = createAttemptRecorder({ auditRecorder: before.auditRecorder, identifierHasher: before.identifierHasher,
    alertSink: before.alertSink, eventBuffer: spool }, { purposeId: SECURITY });
  before.auditAdapter._setDown(false);
  assert.deepEqual(await after.replay(), { written: 1, pending: 0 });
  assert.deepEqual(before.records().map((r) => [r.eventType, r.failureCategory]), [["auth.signin", "bad_credential"]]);
});

test("T12 a success written inside 09's session transaction (tx) follows 13 D2: no record, no session; one auth.signin per sign-in", async () => {
  const s = setup();
  const t = withThrottle(s);
  const sessionAdapter = createSessionAdapter();
  const { sessionStore } = createSessions({ adapter: sessionAdapter, clockSource: s.clockSource, alertSink: s.alertSink,
    auditRecorder: s.auditRecorder, securityPurposeId: SECURITY });
  const req = { requestId: "req-5", peer: "203.0.113.7", socket: { remoteAddress: "203.0.113.7" }, headers: {} };
  const ctx = s.auditContext.fromRequest(req, { publicRoute: true });
  const signin = async () => {
    const out = await t.throttle.signin(req, { identifier: EMAIL, captchaToken: "human" }, async () => ({ ok: true, accountId: "u1" }), ctx);
    return sessionStore.create({ actorId: out.accountId, actorType: "user" }, ctx, { onCreated: (tx) => s.attempts.record(ctx,
      { flow: "signin", channel: "web", outcome: "success", accountId: out.accountId, priorFailures: out.priorFailures, identifierHash: out.identifierHash }, { tx }) });
  };
  await signin();
  assert.equal(s.records().filter((r) => r.eventType === "auth.signin").length, 1, "one sign-in, one auth.signin");
  assert.equal(sessionAdapter._rows().length, 1);
  s.auditAdapter._setDown(true);
  await assert.rejects(signin(), (e) => toHttp(e).status === 503);
  assert.equal(sessionAdapter._rows().length, 1, "no record, no session");
  assert.equal(await s.attempts.pending(), 0, "not buffered: inside the transaction 13 D2 applies, not 14 D4");
  // with tx, the typed identifier is refused (hashing reads secretStore, which must not run inside a transaction)
  await assert.rejects(s.attempts.record(ctx, { flow: "signin", channel: "web", outcome: "success", accountId: "u1", identifier: EMAIL }, { tx: {} }),
    { code: "invalid_attempt" });
});

test("T13 identifierHasher normalises (NFKC, trim, lowercase) and keys the HMAC from secretStore", async () => {
  const s = setup();
  const h = s.identifierHasher;
  assert.equal(await h.hash("  Ｐriya.Sharma@Example.IN \t"), await h.hash("priya.sharma@example.in"));
  assert.notEqual(await h.hash("priya.sharma@example.in"), await h.hash("priya.sharma@example.com"));
  const other = createIdentifierHasher({ secretStore: { read: async () => "b2".repeat(32) } });
  assert.notEqual(await other.hash(EMAIL), await h.hash(EMAIL), "the key matters");
  const weak = createIdentifierHasher({ secretStore: { read: async () => "a1".repeat(16) } });
  await assert.rejects(weak.hash(EMAIL), { code: "weak_key" });
  // The recorder's events and 12's counter use the same hash: one hasher object passed to both.
  const t = withThrottle(s);
  await t.signin("  ＰRIYA.sharma@example.in", "wrong");
  assert.equal(s.records().at(-1).identifierHash, await h.hash(EMAIL));
  assert.equal(await t.count(EMAIL), 1, "12 counts on id:<the same hash>");
});

test("T14 14 keeps no counter: 12 counts each failure once on the shared hash; a hashing failure is still recorded", async () => {
  const s = setup();
  const t = withThrottle(s);
  for (let i = 0; i < 3; i += 1) await t.signin(EMAIL, "wrong");
  assert.equal(await t.count(EMAIL), 3, "one count per failure, not two");
  assert.equal(s.records().filter((r) => r.eventType === "auth.signin").length, 3);
  // Recording a failure without 12 (another flow) changes no count.
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.equal(await t.count(EMAIL), 3);
  for (const k of ["consume", "peek", "lock", "recordLock", "recordUnlock"]) assert.equal(s.attempts[k], undefined);
  // Hashing fails (secret store down): the event is still recorded, without a hash, and an alert fires.
  const u = setup({ deps: { identifierHasher: { hash: async () => { throw new Error("vault down"); } } } });
  const r = await u.attempts.record(u.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, accountId: "u1", channel: "web" });
  assert.deepEqual([r.status, r.identifierHash, u.records().length, u.records()[0].identifierHash], ["written", undefined, 1, undefined]);
  assert.ok(u.alerts.some((a) => a.name === "attempt-identifier-unhashed"));
});
