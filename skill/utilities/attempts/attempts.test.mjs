// Control 14 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/attempts/attempts.test.mjs
// Every test writes through the REAL auditRecorder (13) with its default options (D2 mixed, purposeId required) and,
// for T02 and T10, the real authorizationGuard (07) and auditContext (13). rateLimiter (12) is a stand-in for its
// contract: consume(policy, key) -> { allowed, retryAfterSeconds? }, plus the proposed failures(policy, key).
// Host-tested: T05's grep for default-off flags and T06's end-to-end run through each real route, the log-store grep
// of T09, and end-to-end versions of T01, T02, T10 and T12 on the real routes.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import {
  AttemptError, DEFAULT_CHANNELS, FAILURE_CATEGORIES, FLOWS, LIMITS, createAttemptRecorder, createIdentifierHasher,
  createMemoryEventBuffer, normaliseIdentifier, toHttp,
} from "./attempts.mjs";

const KEY = "a1".repeat(32);                                   // 32 bytes, hex
const SECURITY = "security-monitoring";
const PASSWORD = "Tr0ub4dor&3-correct-horse";
const EMAIL = "Priya.Sharma@example.in";
const CANONICAL = ["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId",
  "purposeId", "requestId", "sourceAddress", "at"];

/** A stand-in for 12's rateLimiter: one counter per policy and key, limit per policy. */
function fakeLimiter(limit = 10) {
  const counts = new Map();
  const calls = [];
  return {
    calls, counts,
    async consume(policy, key) {
      calls.push([policy, key]);
      const n = (counts.get(`${policy}|${key}`) ?? 0) + 1;
      counts.set(`${policy}|${key}`, n);
      return n > limit ? { allowed: false, retryAfterSeconds: 900 } : { allowed: true };
    },
    async failures(policy, key) { return counts.get(`${policy}|${key}`) ?? 0; },
  };
}

function setup({ options = {}, deps = {}, keyValue = KEY } = {}) {
  const alerts = [];
  const auditAdapter = createMemoryAdapter();
  const clockSource = { now: () => new Date("2026-12-29T10:00:00.000Z") };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });       // defaults
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.peer ?? null } });
  const secretStore = { read: async () => keyValue };
  const identifierHasher = createIdentifierHasher({ secretStore });
  const rateLimiter = fakeLimiter();
  const all = { auditRecorder, identifierHasher, alertSink, rateLimiter, ...deps };
  const attempts = createAttemptRecorder(all, { purposeId: SECURITY, ...options });
  const req = (extra = {}) => ({ requestId: "req-1", peer: "203.0.113.7", headers: {}, ...extra });
  const anon = (extra) => auditContext.fromRequest(req(extra), { publicRoute: true });
  const signedIn = (actorId, actorType = "user", extra) => auditContext.fromRequest(req({ session: { actorId, actorType }, ...extra }));
  return { attempts, alerts, auditAdapter, auditRecorder, auditContext, rateLimiter, identifierHasher, clockSource, alertSink,
    anon, signedIn, records: () => auditAdapter.records() };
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
  // A refresh with no session: no anonymous actor is allowed there (13), so it is system / unattributed and alerted.
  await s.attempts.record(s.anon(), { flow: "refresh", outcome: "failure", category: "token_refused", channel: "mobile-api" });
  assert.deepEqual([s.records().at(-1).actorId, s.records().at(-1).actorType], ["unattributed", "system"]);
  assert.ok(s.alerts.some((x) => x.name === "audit-unattributed-write"));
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
  for (let i = 0; i < 3; i += 1)
    await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, accountId: "u1", channel: "web" });
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "success", identifier: " priya.sharma@EXAMPLE.in", accountId: "u1", channel: "web" });
  const ok = s.records().at(-1);
  assert.deepEqual([ok.outcome, ok.priorFailures, ok.actorId, ok.subjectId], ["success", 3, "u1", "u1"]);
  assert.equal(ok.failureCategory, undefined);

  // D2 "after-failures": a clean success is not recorded; one after failures still is (R03 holds either way).
  const d2 = setup({ options: { successes: "after-failures" } });
  const clean = await d2.attempts.record(d2.anon(), { flow: "signin", outcome: "success", identifier: "x@example.in", accountId: "u2", channel: "web" });
  assert.equal(clean.status, "skipped");
  await d2.attempts.record(d2.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  await d2.attempts.record(d2.anon(), { flow: "signin", outcome: "success", identifier: EMAIL, accountId: "u1", channel: "web" });
  assert.equal(d2.records().at(-1).priorFailures, 1);
});

test("T04 a lock and a staff unlock each produce an event with the cause", async () => {
  const s = setup();
  await s.attempts.recordLock(s.anon(), { accountId: "u1", by: "automatic" });
  await s.attempts.recordUnlock(s.signedIn("s1", "staff"), { accountId: "u1", by: "staff" });
  const [lock, unlock] = s.records();
  assert.deepEqual([lock.eventType, lock.actorId, lock.actorType, lock.subjectId], ["auth.lock", "account-lockout", "service", "u1"]);
  assert.deepEqual([unlock.eventType, unlock.actorId, unlock.actorType, unlock.subjectId], ["auth.unlock", "s1", "staff", "u1"]);
  await assert.rejects(s.attempts.recordUnlock(s.signedIn("u1"), { accountId: "u1", by: "staff" }), { status: 403 });
});

test("T05 with lockout disabled and any flag unset, failures are still recorded", async () => {
  const off = setup({ options: { policies: {}, enabled: false, trackFailures: false }, deps: { rateLimiter: undefined } });
  await off.attempts.record(off.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.equal(off.records().length, 1);
  // A limiter that throws does not stop the record either; the verdict fails closed (R14).
  const broken = setup({ deps: { rateLimiter: { consume: async () => { throw new Error("redis down"); } } } });
  const r = await broken.attempts.record(broken.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.equal(broken.records().length, 1);
  assert.equal(r.limited, true);
  assert.ok(broken.alerts.some((a) => a.name === "attempt-counter-unavailable"));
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
  await s.attempts.recordLock(s.anon(), { accountId: "u1", by: "automatic" });
  for (const r of s.records()) {
    for (const f of CANONICAL) assert.ok(f in r, `${f} present`);
    assert.equal(r.purposeId, SECURITY);
    assert.ok(Object.values(FLOWS).includes(r.eventType) || ["auth.lock"].includes(r.eventType));
  }
  assert.equal(s.records()[0].subjectId, null, "subjectId only when the account exists");
  await assert.rejects(s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", channel: "web" }), { code: "invalid_attempt" });
  await assert.rejects(s.attempts.record(s.anon(), { flow: "login", outcome: "failure", category: "bad_credential", channel: "web" }), { code: "invalid_attempt" });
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
  // D3 "none": not even the hash is recorded, but 12's counter is still keyed on it.
  const none = setup({ options: { identifiers: "none" } });
  await none.attempts.record(none.anon(), { flow: "signin", outcome: "failure", category: "unknown_account", identifier: EMAIL, channel: "web" });
  assert.equal(none.records()[0].identifierHash, undefined);
  assert.match(none.rateLimiter.calls[0][1], /^[A-Za-z0-9_-]{43}$/);
  assert.throws(() => setup({ options: { identifiers: "clear" } }), /clear is refused|in clear/);
});

test("T10 a forged X-Forwarded-For does not change sourceAddress", async () => {
  const s = setup();
  const ctx = s.anon({ headers: { "x-forwarded-for": "198.51.100.66" } });
  await s.attempts.record(ctx, { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web", sourceAddress: "198.51.100.66" });
  assert.equal(s.records()[0].sourceAddress, "203.0.113.7");
});

test("T11 a 5 000-character identifier and one with line breaks are cut and encoded; one event each", async () => {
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
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "success", identifier: EMAIL, accountId: "u1", channel: "web" });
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
  const own = createMemoryEventBuffer();
  const spool = setup({ deps: { eventBuffer: own } });
  spool.auditAdapter._setDown(true);
  await spool.attempts.record(spool.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", channel: "web" });
  assert.equal(own.size(), 1);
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
  // The recorder's events and 12's counters use the same hash.
  await s.attempts.record(s.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.equal(s.records()[0].identifierHash, await h.hash(EMAIL));
  assert.deepEqual(s.rateLimiter.calls[0], ["signin", await h.hash(EMAIL)]);
});

test("T14 failures feed 12's counter keyed on the hash; a refusal or unknown counter means limited", async () => {
  const s = setup();
  s.rateLimiter.consume = async (policy, key) => ({ allowed: false, retryAfterSeconds: 900, policy, key });
  const r = await s.attempts.record(s.anon(), { flow: "recovery", outcome: "failure", category: "reset_refused", identifier: EMAIL, channel: "web" });
  assert.deepEqual([r.limited, r.retryAfterSeconds], [true, 900]);
  const t = setup({ deps: { rateLimiter: { consume: async () => { throw Object.assign(new Error("slow"), { status: 429, retryAfterSeconds: 60 }); } } } });
  const r2 = await t.attempts.record(t.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, channel: "web" });
  assert.deepEqual([r2.limited, r2.retryAfterSeconds], [true, 60]);
  // Hashing fails (secret store down): event still recorded, counter key unknown, so limited.
  const u = setup({ deps: { identifierHasher: { hash: async () => { throw new Error("vault down"); } } } });
  const r3 = await u.attempts.record(u.anon(), { flow: "signin", outcome: "failure", category: "bad_credential", identifier: EMAIL, accountId: "u1", channel: "web" });
  assert.equal(u.records().length, 1);
  assert.equal(r3.limited, true);
  assert.equal(u.rateLimiter.calls.length, 0);
  assert.ok(u.alerts.some((a) => a.name === "attempt-identifier-unhashed"));
  // Successes and denials do not count as failures; flows with no 12 policy are not fed.
  const v = setup();
  await v.attempts.record(v.anon(), { flow: "signin", outcome: "denied", category: "account_locked", identifier: EMAIL, channel: "web" });
  await v.attempts.record(v.anon(), { flow: "sso", outcome: "failure", category: "sso_failed", identifier: EMAIL, channel: "sso" });
  assert.equal(v.rateLimiter.calls.length, 0);
  assert.throws(() => setup({ deps: { rateLimiter: undefined } }), /rateLimiter/);
});
