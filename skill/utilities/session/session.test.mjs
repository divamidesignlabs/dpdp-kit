// Control 09 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/session/session.test.mjs
// Every test writes through the REAL auditRecorder (../audit/) with its default options (D2 mixed, purposeId
// required), and T13/T14 wire the REAL authorizationGuard and roleAdmin (../access/), so a contract mismatch fails here.
// Host-tested: T07 (storage inspector and URLs: no session ID in localStorage, sessionStorage or a URL), T12 (a
// visible logout control on every authenticated page), the back-button part of T11, the provider side of T15
// (verifying the back-channel logout token, 06/11), and the rendering, keyboard and screen-reader part of T16.
// The host also proves T01 and T09 end to end: a direct API call and a real token refresh against its own routes.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, loadCatalogue } from "../access/access.mjs";
import {
  DEFAULT_TIMEOUTS, END_HEADERS, MIN_WARNING_SECONDS, SESSION_COOKIE, createMemoryAdapter, createSessions, loadTimeoutConfig,
  newSessionId, sessionCookie, toHttp,
} from "./session.mjs";

const SECURITY = "security-monitoring";
const T0 = Date.parse("2026-12-29T09:00:00.000Z");
const MIN = 60_000;
const CATALOGUE = {
  version: "2026-12-29",
  permissions: { "session:terminate": { event: null }, "role:assign": { event: null }, "role:approve": { event: null }, "report:read": { event: null } },
  roles: {
    "session-admin": { permissions: ["session:terminate"] },
    "role-admin": { permissions: ["role:assign"], privileged: true },
    "access-approver": { permissions: ["role:approve"], privileged: true },
    reporter: { permissions: ["report:read"] },
  },
};

function setup({ timeoutConfig, options, withGuard = true, wrapGuard } = {}) {
  let t = T0;
  const alerts = [];
  const clockSource = { now: () => new Date(t) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });   // defaults
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", s1: "staff", s2: "staff", sa1: "staff", a1: "staff" },
    assignments: [["sa1", "session-admin"], ["a1", "role-admin"], ["s2", "reporter"]],
  });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink,
    clockSource, securityPurposeId: SECURITY });
  const adapter = createMemoryAdapter();
  const guard = wrapGuard ? wrapGuard(authorizationGuard, adapter) : authorizationGuard;
  const { sessionStore, sessionGuard } = createSessions({ adapter, clockSource, alertSink, auditRecorder, securityPurposeId: SECURITY,
    timeoutConfig, ...(withGuard ? { authorizationGuard: guard } : {}) }, options);
  const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore, clockSource,
    securityPurposeId: SECURITY });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { sessionStore, sessionGuard, roleAdmin, adapter, auditAdapter, alerts, records, advance: (ms) => { t += ms; }, at: () => t };
}

const user = { actorId: "u1", actorType: "user" };
const staff = { actorId: "s1", actorType: "staff" };
const ctx = (actorId, actorType = "user") => ({ actorId, actorType, requestId: `req-${actorId}`, sourceAddress: "203.0.113.7" });
const refused = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));
/** A deadlock fails the test instead of hanging it. */
const within = (p, ms = 2000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`no answer within ${ms} ms: deadlock?`)), ms).unref())]);

test("T01 a request after the idle timeout is refused with 401 and the clearing headers; just before, it passes", async () => {
  const d = setup();
  const { sessionId } = await d.sessionStore.create(user);
  d.advance(15 * MIN - 1);
  const v = await d.sessionGuard.check(sessionId, { userInitiated: false });
  assert.equal(v.actorId, "u1");
  d.advance(1);
  const error = await d.sessionGuard.check(sessionId, { userInitiated: true }).catch((e) => e);
  assert.equal(error.status, 401);
  assert.equal(error.code, "session_expired");
  assert.deepEqual(toHttp(error).headers, END_HEADERS);
  // the session ended in the store: winding the clock back does not revive it
  assert.equal(d.adapter._rows()[0].endReason, "idle");
  await refused(d.sessionGuard.check(sessionId), 401, "no_session");
  // unknown, malformed and missing IDs are 401 too
  await refused(d.sessionGuard.check(newSessionId()), 401, "no_session");
  await refused(d.sessionGuard.check("x"), 401, "no_session");
  await refused(d.sessionGuard.check(undefined), 401, "no_session");
});

test("T01 staff sessions use the staff timeouts", async () => {
  const d = setup();
  const { sessionId } = await d.sessionStore.create(staff);
  d.advance(5 * MIN);
  await refused(d.sessionGuard.check(sessionId), 401, "session_expired");
});

test("T02 zero, negative, blank, fractional, non-numeric and unknown settings stop start-up; effective values match D1", () => {
  for (const bad of [0, -1, "", " ", "abc", "0", "-1", 1.5, "15m", null, NaN])
    assert.throws(() => loadTimeoutConfig({ user: { idleMinutes: bad } }), /whole number above zero/, `value ${String(bad)}`);
  assert.throws(() => loadTimeoutConfig({ user: { idleMinutes: 30, absoluteMinutes: 30 } }), /greater than idleMinutes/);
  assert.throws(() => loadTimeoutConfig({ user: { idleMinute: 10 } }), /not a known setting/);
  assert.throws(() => loadTimeoutConfig({ users: {} }), /not a known setting/);
  assert.throws(() => loadTimeoutConfig({ warnBeforeSeconds: MIN_WARNING_SECONDS - 1 }), /at least 20/);
  assert.throws(() => setup({ timeoutConfig: { staff: { idleMinutes: "abc" } } }), /whole number above zero/);
  const t = loadTimeoutConfig();
  assert.deepEqual([t.user.idleMs, t.user.absoluteMs, t.staff.idleMs, t.staff.absoluteMs],
    [15 * MIN, 480 * MIN, 5 * MIN, 240 * MIN]);
  assert.deepEqual(DEFAULT_TIMEOUTS.user, { idleMinutes: 15, absoluteMinutes: 480 });
  assert.equal(loadTimeoutConfig({ user: { idleMinutes: "10" } }).user.idleMs, 10 * MIN);           // from the environment
  assert.deepEqual(t.provisional, []);
});

test("T02 a TBD value starts on the D1 default, marked provisional, with an alert", async () => {
  const d = setup({ timeoutConfig: { staff: { absoluteMinutes: "TBD — security lead" } } });
  assert.deepEqual(d.sessionStore.provisional, ["staff.absoluteMinutes"]);
  assert.equal(d.sessionStore.timeouts.staff.absoluteMs, 240 * MIN);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(d.alerts.map((a) => a.name), ["session-timeout-provisional"]);
});

test("T03 continuous activity and the warning's extend still end the session at the absolute timeout", async () => {
  const d = setup();
  const s = await d.sessionStore.create(user);
  const absolute = s.absoluteExpiresAt;
  for (let i = 0; i < 47; i += 1) {                                     // every 10 minutes for 7 h 50 min
    d.advance(10 * MIN);
    const v = i % 2 ? await d.sessionGuard.extend(s.sessionId) : await d.sessionGuard.check(s.sessionId, { userInitiated: true });
    assert.equal(v.absoluteExpiresAt, absolute);
  }
  d.advance(10 * MIN);                                                  // 8 h
  await refused(d.sessionGuard.extend(s.sessionId), 401, "session_expired");
  assert.equal(d.adapter._rows()[0].endReason, "absolute");
});

test("T04 polling every 10 s for longer than the idle timeout does not keep the session alive", async () => {
  const d = setup();
  const { sessionId } = await d.sessionStore.create(user);
  for (let elapsed = 10_000; elapsed < 15 * MIN; elapsed += 10_000) {
    d.advance(10_000);
    await d.sessionGuard.check(sessionId);                              // background: userInitiated defaults to false
    await d.sessionGuard.check(sessionId, { userInitiated: false });
  }
  d.advance(10_000);
  await refused(d.sessionGuard.check(sessionId), 401, "session_expired");
  // a refresh check does not reset the idle timer either
  const s2 = await d.sessionStore.create({ actorId: "u2", actorType: "user" });
  d.advance(14 * MIN);
  await d.sessionStore.forRefresh(s2.sessionId, { lifetimeSeconds: 300 });
  d.advance(MIN);
  await refused(d.sessionStore.forRefresh(s2.sessionId, { lifetimeSeconds: 300 }), 401, "session_expired");
});

test("T05 with the session store down every operation is refused with 503 and an alert fires", async () => {
  const d = setup();
  const { sessionId } = await d.sessionStore.create(user);
  d.adapter._setDown(true);
  await refused(d.sessionGuard.check(sessionId, { userInitiated: true }), 503, "session_check_failed");
  await refused(d.sessionGuard.extend(sessionId), 503, "session_check_failed");
  await refused(d.sessionStore.forRefresh(sessionId, { lifetimeSeconds: 300 }), 503);
  await refused(d.sessionStore.create(user), 503);
  await refused(d.sessionStore.terminateAllFor("u1"), 503);
  const logout = await d.sessionStore.logout(sessionId).catch((e) => e);
  assert.equal(logout.status, 503);
  assert.deepEqual(toHttp(logout).headers, END_HEADERS);                // the browser is still cleaned
  assert.ok(d.alerts.filter((a) => a.name === "session-store-unavailable").length >= 6);
  assert.ok(!JSON.stringify(d.alerts).includes(sessionId));
  d.adapter._setDown(false);
  assert.equal((await d.sessionGuard.check(sessionId)).actorId, "u1");
});

test("T06 the cookie has the __Host- prefix, HttpOnly, Secure, SameSite=Lax, Path=/ and no Max-Age or Expires", async () => {
  const d = setup();
  const { cookie, sessionId } = await d.sessionStore.create(user);
  assert.equal(cookie, `${SESSION_COOKIE}=${sessionId}; Path=/; Secure; HttpOnly; SameSite=Lax`);
  assert.match(cookie, /^__Host-/);
  assert.doesNotMatch(cookie, /Max-Age|Expires|Domain/i);
  assert.throws(() => sessionCookie("short"), /not a session ID/);
  // the clearing cookie keeps the same name and flags
  assert.equal(END_HEADERS["Set-Cookie"], "__Host-sid=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
});

test("T08 session IDs from 1,000 sign-ins are unique and at least 128 bits; only their hash is stored", async () => {
  const d = setup();
  const ids = new Set();
  for (let i = 0; i < 1000; i += 1) ids.add((await d.sessionStore.create({ actorId: `u${i}`, actorType: "user" })).sessionId);
  assert.equal(ids.size, 1000);
  for (const id of ids) assert.ok(Buffer.from(id, "base64url").length * 8 >= 128);
  const stored = JSON.stringify(d.adapter._rows());
  for (const id of [...ids].slice(0, 50)) assert.ok(!stored.includes(id));
});

test("T09 a refresh after idle, absolute or logout is refused; no token outlives absoluteExpiresAt", async () => {
  const d = setup();
  const a = await d.sessionStore.create(user);
  const r1 = await d.sessionStore.forRefresh(a.sessionId, { lifetimeSeconds: 300 });
  assert.equal(r1.expiresAt, new Date(d.at() + 300_000).toISOString());
  for (let i = 0; i < 47; i += 1) { d.advance(10 * MIN); await d.sessionGuard.check(a.sessionId, { userInitiated: true }); }
  d.advance(8 * MIN);                                                   // 2 minutes before the absolute limit
  const r2 = await d.sessionStore.forRefresh(a.sessionId, { lifetimeSeconds: 300 });
  assert.equal(r2.expiresAt, a.absoluteExpiresAt);
  d.advance(2 * MIN);
  await refused(d.sessionStore.forRefresh(a.sessionId, { lifetimeSeconds: 300 }), 401, "session_expired");
  const b = await d.sessionStore.create(user);
  d.advance(15 * MIN);
  await refused(d.sessionStore.forRefresh(b.sessionId, { lifetimeSeconds: 300 }), 401, "session_expired");
  const c = await d.sessionStore.create(user);
  await d.sessionStore.logout(c.sessionId);
  await refused(d.sessionStore.forRefresh(c.sessionId, { lifetimeSeconds: 300 }), 401, "no_session");
  await assert.rejects(d.sessionStore.forRefresh(c.sessionId, { lifetimeSeconds: 0 }), /whole number above zero/);
});

test("T10 after logout the saved cookie is refused; logout ends only the presented session; the redirect is fixed", async () => {
  const d = setup({ options: { logoutRedirect: "/signed-out" } });
  const mine = await d.sessionStore.create(user);
  const theirs = await d.sessionStore.create({ actorId: "u2", actorType: "user" });
  // the request names another user in a header and an evil next URL: neither is an input to logout
  const req = { cookies: { [SESSION_COOKIE]: mine.sessionId }, headers: { "x-user-id": "u2" }, query: { next: "https://evil.example" } };
  const out = await d.sessionStore.logout(req.cookies[SESSION_COOKIE], ctx("u2"));
  assert.deepEqual(out, { ended: true, headers: END_HEADERS, redirectTo: "/signed-out" });
  await refused(d.sessionGuard.check(mine.sessionId), 401, "no_session");
  assert.equal((await d.sessionGuard.check(theirs.sessionId)).actorId, "u2");
  // a second logout with the saved cookie is harmless and still clears the browser
  assert.deepEqual(await d.sessionStore.logout(mine.sessionId), { ended: false, headers: END_HEADERS, redirectTo: "/signed-out" });
  for (const bad of ["https://evil.example", "//evil.example", "/\\evil.example", "evil", "/a b"])
    assert.throws(() => setup({ options: { logoutRedirect: bad } }), /fixed same-site path/);
  // the signout record names the session's own actor, not whoever the request claimed to be
  const [r] = d.records("auth.signout");
  assert.deepEqual([r.actorId, r.subjectId, r.requestId], ["u1", "u1", "req-u2"]);
});

test("T11 logout and timeout responses carry Clear-Site-Data and clear the cookie; authenticated responses are no-store", async () => {
  const d = setup();
  const s = await d.sessionStore.create(user);
  assert.deepEqual(s.headers, { "Cache-Control": "no-store" });
  assert.deepEqual((await d.sessionGuard.check(s.sessionId)).headers, { "Cache-Control": "no-store" });
  assert.equal(END_HEADERS["Clear-Site-Data"], '"cache", "cookies", "storage"');
  assert.equal(END_HEADERS["Cache-Control"], "no-store");
  assert.deepEqual((await d.sessionStore.logout(s.sessionId)).headers, END_HEADERS);
  const t = await d.sessionStore.create(user);
  d.advance(16 * MIN);
  const e = await d.sessionGuard.check(t.sessionId).catch((x) => x);
  assert.deepEqual(toHttp(e), { status: 401, body: { error: "session_expired", message: e.message }, headers: END_HEADERS });
});

test("T13 removing a role through the real roleAdmin, or an account change, ends every session of the person", async () => {
  const d = setup();
  const a = await d.sessionStore.create({ actorId: "s2", actorType: "staff" });
  assert.deepEqual(await d.roleAdmin.revoke("a1", "s2", "reporter", ctx("a1", "staff")), { revoked: true });
  await refused(d.sessionGuard.check(a.sessionId), 401, "no_session");
  assert.equal(d.adapter._rows().find((r) => r.actorId === "s2").endReason, "account-change");
  const [t] = d.records("session.terminate");                                // 07 passes the admin as ctx: the record names a1
  assert.deepEqual([t.actorId, t.actorType, t.subjectId, t.purposeId, t.endReason], ["a1", "staff", "s2", SECURITY, "account-change"]);
  // password change: every one of the user's sessions ends, other people's do not
  const u1a = await d.sessionStore.create(user);
  const u1b = await d.sessionStore.create(user);
  const u2 = await d.sessionStore.create({ actorId: "u2", actorType: "user" });
  assert.deepEqual(await d.sessionStore.terminateAllFor("u1", { ctx: ctx("u1") }), { ended: 2 });
  await refused(d.sessionGuard.check(u1a.sessionId), 401);
  await refused(d.sessionGuard.check(u1b.sessionId), 401);
  assert.equal((await d.sessionGuard.check(u2.sessionId)).actorId, "u2");
  assert.equal(d.records("session.terminate").filter((r) => r.actorId === "u1").length, 2);
  await refused(d.sessionStore.terminateAllFor("u1", { reason: "whatever" }), 400, "bad_reason");
});

test("T14 the sessions list shows the person's live sessions; ending one makes it fail; a second staff sign-in follows D4", async () => {
  const d = setup();
  const a = await d.sessionStore.create(user);
  d.advance(MIN);
  const b = await d.sessionStore.create(user);
  await d.sessionStore.create({ actorId: "u2", actorType: "user" });
  const list = await d.sessionStore.list("u1", { currentSessionId: b.sessionId });
  assert.deepEqual(list.map((s) => [s.sessionRef, s.current]), [[a.sessionRef, false], [b.sessionRef, true]]);
  assert.ok(!JSON.stringify(list).includes(a.sessionId));
  await d.sessionStore.endSession(ctx("u1"), a.sessionRef);
  await refused(d.sessionGuard.check(a.sessionId), 401, "no_session");
  assert.equal((await d.sessionGuard.check(b.sessionId)).actorId, "u1");
  // another person's session: 403 from the guard for a user without session:terminate, 404 with no guard, allowed for staff holding it
  await refused(d.sessionStore.endSession(ctx("u2"), b.sessionRef), 403);
  const n = setup({ withGuard: false });
  const nb = await n.sessionStore.create(user);
  await refused(n.sessionStore.endSession(ctx("sa1", "staff"), nb.sessionRef), 404, "not_found");
  assert.equal((await n.sessionGuard.check(nb.sessionId)).actorId, "u1");
  await refused(d.sessionStore.endSession(ctx("u1"), "no-such-ref"), 404, "not_found");
  await d.sessionStore.endSession(ctx("sa1", "staff"), b.sessionRef);
  await refused(d.sessionGuard.check(b.sessionId), 401);
  assert.deepEqual(d.records("session.terminate").map((r) => [r.actorId, r.subjectId]), [["u1", "u1"], ["sa1", "u1"]]);
  // D4: one active staff session; the second sign-in ends the first
  const s1 = await d.sessionStore.create(staff);
  const s2 = await d.sessionStore.create(staff);
  await refused(d.sessionGuard.check(s1.sessionId), 401, "no_session");
  assert.equal((await d.sessionGuard.check(s2.sessionId)).actorId, "s1");
  assert.deepEqual((await d.sessionStore.list("s1")).map((s) => s.sessionRef), [s2.sessionRef]);
  // expired sessions are not listed
  d.advance(16 * MIN);
  assert.deepEqual(await d.sessionStore.list("u2"), []);
  assert.throws(() => setup({ options: { maxSessions: { staff: 0 } } }), /D4/);
});

test("T14 staff ending another person's session: the guard is asked outside the session transaction (single connection, no deadlock)", async () => {
  // A guard whose own work uses the same single connection (a SQLite role lookup, an audit write through the shared
  // queue) opens a transaction there. Asked inside the session transaction, it would wait for that one forever.
  let guardCalls = 0;
  const d = setup({ wrapGuard: (real, adapter) => ({ require: async (...args) => {
    guardCalls += 1;
    await adapter.transaction(async (tx) => adapter.byRef(tx, "no-such-ref"));
    return real.require(...args);
  } }) });
  const s = await d.sessionStore.create(user);
  assert.deepEqual(await within(d.sessionStore.endSession(ctx("sa1", "staff"), s.sessionRef)), { ended: true });
  assert.equal(guardCalls, 1);
  await refused(d.sessionGuard.check(s.sessionId), 401, "no_session");
  await refused(within(d.sessionStore.endSession(ctx("u2"), (await d.sessionStore.create(user)).sessionRef)), 403);   // refused, still no deadlock
  assert.deepEqual(d.records("session.terminate").map((r) => [r.actorId, r.endReason]), [["sa1", "admin"]]);
});

test("T14 log out everywhere else: every other session of the person ends with endReason user; the current one stays", async () => {
  const d = setup();
  const a = await d.sessionStore.create(user);
  const b = await d.sessionStore.create(user);
  const current = await d.sessionStore.create(user);
  const theirs = await d.sessionStore.create({ actorId: "u2", actorType: "user" });
  const v = await d.sessionGuard.check(current.sessionId, { userInitiated: true });
  assert.deepEqual(await d.sessionStore.terminateAllFor("u1", { reason: "user", exceptSessionRef: v.sessionRef, ctx: ctx("u1") }), { ended: 2 });
  await refused(d.sessionGuard.check(a.sessionId), 401, "no_session");
  await refused(d.sessionGuard.check(b.sessionId), 401, "no_session");
  assert.equal((await d.sessionGuard.check(current.sessionId)).actorId, "u1");
  assert.equal((await d.sessionGuard.check(theirs.sessionId)).actorId, "u2");
  assert.deepEqual(d.records("session.terminate").map((r) => [r.actorId, r.subjectId, r.endReason]), [["u1", "u1", "user"], ["u1", "u1", "user"]]);
  assert.deepEqual(d.adapter._rows().filter((r) => r.endReason).map((r) => r.endReason), ["user", "user"]);
  // "user" is only for the person's own sessions
  await refused(d.sessionStore.terminateAllFor("u2", { reason: "user", ctx: ctx("u1") }), 403, "not_own_sessions");
  await refused(d.sessionStore.terminateAllFor("u1", { reason: "user", exceptSessionRef: "bad ref!", ctx: ctx("u1") }), 400);
});

test("T15 a back-channel logout from the identity provider ends the person's local sessions", async () => {
  const d = setup();
  const s = await d.sessionStore.create(staff);
  assert.deepEqual(await d.sessionStore.terminateAllFor("s1", { reason: "idp-logout" }), { ended: 1 });
  await refused(d.sessionGuard.check(s.sessionId), 401, "no_session");
  assert.equal(d.adapter._rows()[0].endReason, "idp-logout");
});

test("T16 the warning comes at least 20 s before idle expiry; continue extends idle only; continue after expiry is refused", async () => {
  const d = setup();
  const s = await d.sessionStore.create(user);
  assert.equal(Date.parse(s.idleExpiresAt) - Date.parse(s.warnAt), DEFAULT_TIMEOUTS.warnBeforeSeconds * 1000);
  assert.ok(Date.parse(s.idleExpiresAt) - Date.parse(s.warnAt) >= MIN_WARNING_SECONDS * 1000);
  d.advance(14 * MIN);
  const v = await d.sessionGuard.extend(s.sessionId);
  assert.equal(v.idleExpiresAt, new Date(d.at() + 15 * MIN).toISOString());
  assert.equal(v.absoluteExpiresAt, s.absoluteExpiresAt);
  d.advance(15 * MIN);
  await refused(d.sessionGuard.extend(s.sessionId), 401, "session_expired");
});

test("T17 logout, timeout and termination write auth.signout, session.expire and session.terminate with canonical fields and no raw IDs", async () => {
  const d = setup();
  const a = await d.sessionStore.create(user, ctx("u1"));
  await d.sessionStore.logout(a.sessionId, ctx("u1"));
  const b = await d.sessionStore.create(user);
  d.advance(15 * MIN);
  await refused(d.sessionGuard.check(b.sessionId, {}, ctx("u1")), 401);
  await refused(d.sessionGuard.check(b.sessionId, {}, ctx("u1")), 401);   // already ended: no second record
  const c = await d.sessionStore.create(user);
  await d.sessionStore.endSession(ctx("u1"), c.sessionRef);
  assert.deepEqual(d.records().map((r) => r.eventType), ["auth.signout", "session.expire", "session.terminate"]);
  assert.deepEqual(d.records().map((r) => r.endReason), ["logout", "idle", "user"]);       // why each one ended
  for (const r of d.records()) {
    assert.equal(r.purposeId, SECURITY);
    assert.equal(r.resourceType, "session");
    assert.equal(r.subjectId, "u1");
    assert.equal(r.outcome, "success");
    assert.ok(r.eventId && r.at && r.requestId === "req-u1");
  }
  assert.deepEqual(d.records().map((r) => r.resourceId), [a.sessionRef, b.sessionRef, c.sessionRef]);
  assert.equal(d.records("session.expire")[0].actorType, "service");
  const all = JSON.stringify(d.auditAdapter.records()) + JSON.stringify(d.alerts);
  for (const id of [a.sessionId, b.sessionId, c.sessionId]) assert.ok(!all.includes(id));
  assert.deepEqual(d.alerts, []);
});

test("T17 an audit store outage never keeps a session open: the end stands and the recorder alerts", async () => {
  const d = setup();
  const s = await d.sessionStore.create(user);
  d.auditAdapter._setDown(true);
  assert.equal((await d.sessionStore.logout(s.sessionId)).ended, true);
  await refused(d.sessionGuard.check(s.sessionId), 401, "no_session");
  assert.ok(d.alerts.some((a) => a.name === "audit-write-failed"));
});

test("T18 the session keeps 10's CSRF token: setCsrfToken stores it on a live session and check returns it", async () => {
  const d = setup();
  const s = await d.sessionStore.create(user);
  assert.equal(s.csrfToken, null);                                        // a new session (every sign-in) starts with none
  assert.equal((await d.sessionGuard.check(s.sessionId)).csrfToken, null);
  const token = "Q".repeat(43);
  assert.deepEqual(await d.sessionStore.setCsrfToken(s.sessionId, token), { stored: true });
  assert.equal((await d.sessionGuard.check(s.sessionId)).csrfToken, token);
  const other = await d.sessionStore.create(user);
  assert.equal((await d.sessionGuard.check(other.sessionId)).csrfToken, null, "per session, never shared");
  await refused(d.sessionStore.setCsrfToken(s.sessionId, "short"), 400, "bad_csrf_token");
  await d.sessionStore.logout(s.sessionId);
  await refused(d.sessionStore.setCsrfToken(s.sessionId, token), 401, "no_session");
  assert.ok(!JSON.stringify(d.auditAdapter.records()).includes(token));
});

test("T17 the adapter is only used inside a transaction (single-connection SQLite safe)", async () => {
  const adapter = createMemoryAdapter();
  await assert.rejects(adapter.byKey(undefined, "k"), /outside the open transaction/);
  await assert.rejects(adapter.transaction(async () => adapter.byKey({}, "k")), /outside the open transaction/);
  assert.equal(await adapter.transaction(async (tx) => adapter.byKey(tx, "k")), null);
});

test("T17 a session start writes no auth.signin; onCreated runs inside the session transaction and its failure leaves no session", async () => {
  const d = setup();
  let seenTx = null;
  const s = await d.sessionStore.create(user, ctx("u1"), { onCreated: async (tx, created) => {
    seenTx = tx;
    assert.equal(await d.adapter.byRef(tx, created.sessionRef).then((r) => r.actorId), "u1");   // the open transaction's tx
  } });
  assert.ok(seenTx);
  assert.equal((await d.sessionGuard.check(s.sessionId)).actorId, "u1");
  assert.deepEqual(d.records("auth.signin"), []);                         // 14 writes the one sign-in record
  const before = d.adapter._rows().length;
  await assert.rejects(d.sessionStore.create(user, ctx("u1"), { onCreated: async () => { throw new Error("audit store down"); } }));
  assert.equal(d.adapter._rows().length, before, "no record, no session");
});

test("T17 a session needs a real actor; sessions are only for users and staff", async () => {
  const d = setup();
  await refused(d.sessionStore.create({ actorId: "svc", actorType: "service" }), 400, "bad_actor");
  await refused(d.sessionStore.create({ actorId: "a@b.c", actorType: "user" }), 400, "bad_actor");
  await refused(d.sessionStore.endSession({}, "x"), 401);
});
