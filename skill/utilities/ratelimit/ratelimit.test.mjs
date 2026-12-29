// Control 12 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/ratelimit/ratelimit.test.mjs
// Every test wires the REAL auditRecorder (13) and authorizationGuard (07) with their default options; T11 wires the
// real requestRegister (31) and registers (27) to this rateLimiter as requests/README.md does.
// Host-tested: T04's timing (median over 100 tries, end to end), T07's direct call that bypasses the gateway, T17's
// request-time cap, T18 (provider spend caps), T20's refusal lines (14 writes them), T23 (the alerts 16 owns), and the
// route inventory's completeness in T01 (every route of the app is listed).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import { createIdentifierHasher } from "../attempts/attempts.mjs";
import {
  POLICY_NAMES, RateLimitError, addressBucket, eventTypeFor, clampPageSize, createAuthThrottle, createClientAddressResolver, createMemoryStore,
  createRateLimiter, createRouteTable, inspectGraphql, normalisePath, resolvePolicies, toHttp, tooManyRequests,
} from "./ratelimit.mjs";

const SECURITY = "security-monitoring";
const KEY = "test-only-identifier-key-0123456789abcdef";
const CATALOGUE = {
  version: "1",
  permissions: { "account:unlock": { event: null }, "rate-limit:configure": { event: null } },
  roles: { support: { permissions: ["account:unlock"] }, "limits-admin": { permissions: ["rate-limit:configure"], privileged: true } },
};
const ACCOUNTS = { "asha@example.in": { id: "u1", password: "right" }, "user@example.com": { id: "u2", password: "right" } };
const norm = (s) => String(s).normalize("NFKC").trim().toLowerCase();

function setup({ policies, storeFailure, storeTimeoutMs, captchaDown, store = createMemoryStore(), unbound = false, policyStore } = {}) {
  let now = new Date("2026-12-29T10:00:00.000Z");
  const clockSource = { now: () => now };
  const alerts = [];
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });          // defaults
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", u2: "user", st1: "staff", adm: "staff" },
    assignments: [["st1", "support"], ["adm", "limits-admin"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY });
  const rateLimiter = createRateLimiter({ store, clockSource, alertSink, authorizationGuard, auditRecorder, ...(policyStore ? { policyStore } : {}) },
    { policies, storeFailure, storeTimeoutMs, securityPurposeId: SECURITY });
  const clientAddressResolver = createClientAddressResolver({ trustedProxies: ["10.0.0.0/8"] });
  // 14's real identifierHasher (NFKC, trim, lowercase, keyed HMAC): the one object 12 counts on and 14 records.
  const identifierHasher = createIdentifierHasher({ secretStore: { read: async () => KEY } });
  const captcha = { mode: "check", calls: [] };
  const captchaVerifier = { verify: async (token, action) => {
    captcha.calls.push(action);
    if (captcha.mode === "down") throw new Error("provider unreachable");
    return captcha.mode === "off" || token === "human";
  } };
  const notices = [];
  const notifier = { send: async (subjectId, templateId, data) => { notices.push({ subjectId, templateId, data }); } };
  const throttle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier: unbound ? null : captchaVerifier,
    notifier, auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: SECURITY, captchaDown, ...(unbound ? { captcha: "none" } : {}) });
  const req = (ip = "203.0.113.9", extra = {}) => ({ method: "POST", path: "/login", socket: { remoteAddress: ip }, headers: {}, ...extra });
  const verifyCalls = [];
  const verifyFor = (identifier, password) => async () => {
    verifyCalls.push(norm(identifier));
    const a = ACCOUNTS[norm(identifier)];
    return a && a.password === password ? { ok: true, accountId: a.id } : { ok: false, accountId: a?.id ?? null };
  };
  const signin = (identifier, password, { ip, captchaToken = "human", request } = {}) =>
    throttle.signin(request ?? req(ip), { identifier, captchaToken }, verifyFor(identifier, password), { requestId: "req-1", sourceAddress: ip ?? "203.0.113.9" });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { rateLimiter, throttle, clientAddressResolver, identifierHasher, captcha, notices, alerts, verifyCalls, auditAdapter, auditRecorder, authorizationGuard,
    clockSource, alertSink, store, req, signin, records, advance: (ms) => { now = new Date(now.getTime() + ms); } };
}
const MIN = 60_000;
const answer = (r) => ({ status: r.status, body: r.body });
const fail = async (s, identifier, n, opts) => { for (let i = 0; i < n; i++) await s.signin(identifier, "wrong", opts); };

// ---- T01 R01 ----------------------------------------------------------------------------------------------------

test("T01 every route maps to a named policy; an unlisted route falls under api-user or api-anon; TBD numbers start provisional", async () => {
  const s = setup();
  const routes = createRouteTable([
    { method: "POST", path: "/login", policy: "signin" }, { method: "POST", path: "/otp", policy: "otp-send" },
    { method: "POST", path: "/requests/:type", policy: "rights-request" },
  ], { clientAddressResolver: s.clientAddressResolver, policies: s.rateLimiter.policies() });
  const refusal = { eventType: "data.update", resourceType: "endpoint" };
  assert.deepEqual(routes.match(s.req("203.0.113.9", { path: "/requests/erasure" }), { subjectId: "u1" }), { policy: "rights-request", key: "subject:u1", inFlow: true, ...refusal });
  assert.deepEqual(routes.match(s.req("203.0.113.9", { method: "GET", path: "/courses" }), { subjectId: "u1" }), { policy: "api-user", key: "subject:u1", inFlow: false, eventType: "data.read", resourceType: "endpoint" });
  assert.deepEqual(routes.match(s.req("203.0.113.9", { method: "GET", path: "/courses" })), { policy: "api-anon", key: "addr:203.0.113.9", inFlow: false, eventType: "data.read", resourceType: "endpoint" });
  assert.equal(routes.match(s.req()).inFlow, true);                                       // /login: counted by authThrottle, not twice
  assert.throws(() => createRouteTable([{ method: "GET", path: "/x", policy: "lenient" }], { clientAddressResolver: s.clientAddressResolver }), /unknown policy/);
  const table = s.rateLimiter.policies();
  for (const name of POLICY_NAMES)                                                         // documented key, limit, window, algorithm
    assert.ok(table[name].key && Number.isInteger(table[name].limit) && table[name].windowSeconds && table[name].algorithm, name);
  assert.deepEqual(s.rateLimiter.provisional.map((p) => `${p.policy}.${p.field}`),
    ["otp-send.addressLimit", "signup.limit", "password-reset.limit", "public-form.limit", "export.limit"]);
  assert.deepEqual(s.alerts.map((a) => a.name), ["rate-limit-provisional"]);
  assert.equal(table.signup.limit, table["api-anon"].limit);                              // provisional: the api-anon numbers
  const decided = setup({ policies: { "otp-send": { addressLimit: 10 }, signup: { limit: 20 }, "password-reset": { limit: 5 },
    "public-form": { limit: 30 }, export: { limit: 10, windowSeconds: 3600 } } });
  assert.deepEqual([decided.rateLimiter.provisional, decided.alerts], [[], []]);
});

test("T01 a route may name one policy for signed-in and another for signed-out callers; both stay in the inventory", async () => {
  const s = setup({ policies: { "public-form": { limit: 2 } } });
  const routes = createRouteTable([
    { method: "POST", path: "/contact", policy: { signedIn: "api-user", signedOut: "public-form" }, eventType: "request.open", resourceType: "request" },
    { method: "GET", path: "/courses/:id", policy: "api-anon" },
  ], { clientAddressResolver: s.clientAddressResolver, policies: s.rateLimiter.policies() });
  const req = s.req("203.0.113.9", { path: "/contact" });
  assert.deepEqual(routes.match(req, { subjectId: "u1" }), { policy: "api-user", key: "subject:u1", inFlow: false, eventType: "request.open", resourceType: "request" });
  assert.deepEqual(routes.match(req), { policy: "public-form", key: "addr:203.0.113.9", inFlow: true, eventType: "request.open", resourceType: "request" });
  assert.deepEqual(routes.policies().sort(), ["api-anon", "api-user", "public-form"]);   // T01: every policy a route can use is listed
  // the route's refusal event (14's recordRefusal); without one, eventTypeFor(method)
  assert.deepEqual([eventTypeFor("GET"), eventTypeFor("head"), eventTypeFor("POST"), eventTypeFor("DELETE")], ["data.read", "data.read", "data.update", "data.update"]);
  assert.equal(routes.match(s.req("203.0.113.9", { method: "GET", path: "/courses/7" })).eventType, "data.read");
  assert.throws(() => createRouteTable([{ method: "POST", path: "/x", policy: { signedIn: "api-user", signedOut: "lenient" } }],
    { clientAddressResolver: s.clientAddressResolver }), /unknown policy lenient/);
  assert.throws(() => createRouteTable([{ method: "POST", path: "/x", policy: { signedIn: "api-user" } }],
    { clientAddressResolver: s.clientAddressResolver }), /unknown policy undefined/);
  assert.throws(() => createRouteTable([{ method: "POST", path: "/x", policy: "api-user", eventType: "Data Update" }],
    { clientAddressResolver: s.clientAddressResolver }), /eventType/);
});

// ---- Sign-in: T02-T06, T12, T14 -----------------------------------------------------------------------------------

test("T02 three wrong passwords for an existing and a non-existing identifier lead to the same CAPTCHA-required answer", async () => {
  const s = setup();
  const third = [];
  for (const id of ["asha@example.in", "nobody@example.in"]) {
    await fail(s, id, 2);
    third.push(await s.signin(id, "wrong"));
  }
  assert.deepEqual(answer(third[0]), answer(third[1]));
  assert.deepEqual(answer(third[0]), { status: 401, body: { error: "sign_in_failed", message: third[0].body.message, captchaRequired: true } });
  const noToken = await Promise.all(["asha@example.in", "nobody@example.in"].map((id) => s.signin(id, "right", { captchaToken: "" })));
  assert.deepEqual(answer(noToken[0]), answer(noToken[1]));                                // no CAPTCHA: refused alike, even with the right password
  assert.equal(noToken[0].failureCategory, "captcha_required");
});

test("T03 ten failures lock the identifier for 15 minutes; the right password is refused during the lock and accepted after it", async () => {
  const s = setup();
  await fail(s, "asha@example.in", 10);
  assert.equal((await s.signin("asha@example.in", "right")).status, 401);
  s.advance(14 * MIN + 59_000);
  const during = await s.signin("asha@example.in", "right");
  assert.deepEqual([during.status, during.failureCategory], [401, "account_locked"]);
  s.advance(2_000);                                                                        // no admin action
  assert.deepEqual(await s.signin("asha@example.in", "right"), { status: 200, headers: {}, accountId: "u1", priorFailures: 0,
    identifierHash: await s.identifierHasher.hash("asha@example.in") });                  // the window has passed
});

test("T04 wrong password, unknown identifier and locked identifier get the same status and body", async () => {
  const s = setup();
  const first = [await s.signin("asha@example.in", "wrong"), await s.signin("nobody@example.in", "wrong")];
  assert.deepEqual(answer(first[0]), answer(first[1]));
  await fail(s, "asha@example.in", 2);
  await fail(s, "nobody@example.in", 2);
  const wrong = await s.signin("asha@example.in", "wrong");
  const unknown = await s.signin("nobody@example.in", "wrong");
  await fail(s, "asha@example.in", 6);
  await fail(s, "nobody@example.in", 6);
  const locked = await s.signin("asha@example.in", "right");
  const lockedUnknown = await s.signin("nobody@example.in", "right");
  for (const r of [unknown, locked, lockedUnknown]) assert.deepEqual(answer(r), answer(wrong));
  assert.deepEqual([wrong, unknown, locked].map((r) => r.failureCategory), ["bad_credential", "unknown_account", "account_locked"]);   // for 14 only
  assert.deepEqual([wrong, unknown, locked].map((r) => r.accountId), ["u1", null, null]);          // for 14's subjectId; never in the body
  assert.ok(!("failureCategory" in wrong.body));
});

test("T04 every sign-in that reaches the credential step runs verify() once, refused ones too, so refusals cost one password check", async () => {
  const s = setup();
  const calls = async (fn) => { const before = s.verifyCalls.length; const r = await fn(); return [r.failureCategory ?? r.status, s.verifyCalls.length - before]; };
  assert.deepEqual(await calls(() => s.signin("asha@example.in", "wrong")), ["bad_credential", 1]);
  assert.deepEqual(await calls(() => s.signin("nobody@example.in", "wrong")), ["unknown_account", 1]);
  await fail(s, "asha@example.in", 2);                                                     // 3 failures: CAPTCHA from now on
  assert.deepEqual(await calls(() => s.signin("asha@example.in", "right", { captchaToken: "" })), ["captcha_required", 1]);
  await fail(s, "asha@example.in", 7);                                                     // 10: locked
  assert.deepEqual(await calls(() => s.signin("asha@example.in", "right")), ["account_locked", 1]);
  // its result is ignored: the right password during a lock or without CAPTCHA is still refused, and counts nothing
  assert.equal((await s.rateLimiter.peek("signin", `id:${await s.identifierHasher.hash("asha@example.in")}`)).count, 10);
  // the address refusal (a different answer, 429) may stay early
  const busy = setup({ policies: { signin: { addressLimit: 3 } } });
  await fail(busy, "x@example.in", 3);
  const before = busy.verifyCalls.length;
  assert.equal((await busy.signin("y@example.in", "wrong")).status, 429);
  assert.equal(busy.verifyCalls.length, before);
});

test("T05 differently typed forms of one identifier share one counter; successes do not add to it", async () => {
  const s = setup();
  for (const typed of ["User@Example.com ", "user@example.com", "ｕｓｅｒ＠ｅｘａｍｐｌｅ．ｃｏｍ"]) await s.signin(typed, "wrong");
  const key = `id:${await s.identifierHasher.hash("user@example.com")}`;
  assert.equal((await s.rateLimiter.peek("signin", key)).count, 3);
  assert.equal((await s.signin("USER@example.com", "wrong", { captchaToken: "" })).failureCategory, "captcha_required");
  const ok = await s.signin("user@example.com", "right");
  assert.deepEqual([ok.status, ok.priorFailures], [200, 3]);                                // 14 records the success with priorFailures 3
  for (let i = 0; i < 5; i++) await s.signin("user@example.com", "right");
  assert.equal((await s.rateLimiter.peek("signin", key)).count, 0);                       // a success resets; successes never count
});

test("T06 101 failures from one address, or from addresses in one IPv6 /64, get 429 with the true Retry-After and no-store", async () => {
  const s = setup();
  for (let i = 0; i < 100; i++) await s.signin(`p${i}@example.in`, "wrong", { ip: "198.51.100.7" });
  const refused = await s.signin("p100@example.in", "wrong", { ip: "198.51.100.7" });
  assert.equal(refused.status, 429);
  assert.deepEqual(refused.headers, { "Retry-After": "900", "Cache-Control": "no-store" });
  s.advance(5 * MIN);
  assert.equal((await s.signin("p100@example.in", "wrong", { ip: "198.51.100.7" })).headers["Retry-After"], "600");   // the true remaining wait
  const v6 = setup();
  for (let i = 0; i < 100; i++) await v6.signin(`p${i}@example.in`, "wrong", { ip: `2001:db8:1:2::${(i + 1).toString(16)}` });
  assert.equal((await v6.signin("x@example.in", "wrong", { ip: "2001:db8:1:2:ffff:1:2:3" })).status, 429);
  assert.equal((await v6.signin("x@example.in", "wrong", { ip: "2001:db8:1:3::1" })).status, 401);   // another /64
  assert.equal(addressBucket("2001:DB8:1:2:0:0:0:1"), "2001:db8:1:2::/64");
});

test("T06 a thrown 429 maps to the same reply as tooManyRequests, with retryAt when toHttp gets the time", () => {
  const now = new Date("2026-12-29T10:00:00.000Z");
  const r = toHttp(new RateLimitError(429, "too_many_requests", "Too many requests.", 90), now);
  assert.deepEqual(r, tooManyRequests(90, now));
  assert.deepEqual([r.status, r.headers["Retry-After"], r.body.retryAt], [429, "90", "2026-12-29T10:01:30.000Z"]);
  const other = Object.assign(new Error("limited"), { status: 429, retryAfterSeconds: 30 });   // any utility's 429
  assert.equal(toHttp(other, now).body.retryAt, "2026-12-29T10:00:30.000Z");
  assert.equal(toHttp(other).body.retryAt, undefined);
});

test("T12 a lock and a staff unlock each tell the owner; a lock on a non-existing identifier sends nothing and looks the same", async () => {
  const s = setup();
  await fail(s, "asha@example.in", 9);
  await fail(s, "nobody@example.in", 9);
  const real = await s.signin("asha@example.in", "wrong");
  const ghost = await s.signin("nobody@example.in", "wrong");
  assert.deepEqual(answer(real), answer(ghost));
  assert.deepEqual(s.notices, [{ subjectId: "u1", templateId: "account-locked", data: { lockedUntil: "2026-12-29T10:15:00.000Z" } }]);
  await assert.rejects(s.throttle.unlock("u2", "asha@example.in", "u1", { requestId: "req-2" }), (e) => e.status === 403);
  await s.throttle.unlock("st1", "asha@example.in", "u1", { requestId: "req-3", sourceAddress: "10.1.2.3" });
  assert.deepEqual(s.notices.map((n) => [n.subjectId, n.templateId]), [["u1", "account-locked"], ["u1", "account-unlocked"]]);
  assert.equal((await s.signin("asha@example.in", "right")).status, 200);
  const broken = setup();
  const notifier = { send: async () => { throw new Error("mail down"); } };
  const t = createAuthThrottle({ ...broken, notifier, captchaVerifier: { verify: async () => true } }, { securityPurposeId: SECURITY });
  const verify = async () => ({ ok: false, accountId: "u1" });
  let last;
  for (let i = 0; i < 10; i++) last = await t.signin(broken.req(), { identifier: "asha@example.in", captchaToken: "x" }, verify);
  assert.deepEqual([last.status, last.body.captchaRequired], [401, true]);                 // the reply does not change
  assert.ok(broken.alerts.some((a) => a.name === "account-notice-failed" && a.templateId === "account-locked"));
});

test("T14 50 identifiers failing from one address make every further sign-in from it need CAPTCHA, and raise one alert", async () => {
  const s = setup();
  for (let i = 0; i < 49; i++) await s.signin(`p${i}@example.in`, "wrong", { ip: "198.51.100.7", captchaToken: "" });
  assert.equal((await s.signin("fresh@example.in", "wrong", { ip: "198.51.100.7", captchaToken: "" })).body.captchaRequired, true);   // the 50th
  const next = await s.signin("asha@example.in", "right", { ip: "198.51.100.7", captchaToken: "" });
  assert.deepEqual([next.status, next.failureCategory], [401, "captcha_required"]);       // even a first try with the right password
  assert.equal((await s.signin("asha@example.in", "right", { ip: "198.51.100.7" })).status, 200);
  assert.equal((await s.signin("asha@example.in", "right", { ip: "198.51.100.8", captchaToken: "" })).status, 200);   // other addresses unaffected
  assert.deepEqual(s.alerts.filter((a) => a.name === "credential-stuffing").map((a) => [a.bucket, a.identifiers]), [["198.51.100.7", 50]]);
});

// ---- T07, T08 addresses, keys and routes --------------------------------------------------------------------------

test("T07 a forged X-Forwarded-For gets no fresh allowance; no usable address is refused, never pooled; no header switches limits off", async () => {
  const s = setup({ policies: { signin: { addressLimit: 5 } } });
  s.captcha.mode = "off";                                                                  // the limit holds with CAPTCHA off
  const viaProxy = (forged) => s.req("10.0.0.1", { headers: { "x-forwarded-for": `${forged}, 198.51.100.7`, "x-ratelimit-bypass": "1", "x-debug": "true" } });
  for (let i = 0; i < 5; i++) await s.signin(`p${i}@example.in`, "wrong", { request: viaProxy(`192.0.2.${i}`) });
  assert.equal((await s.signin("p9@example.in", "wrong", { request: viaProxy("192.0.2.200") })).status, 429);
  const direct = s.req("198.51.100.7", { headers: { "x-forwarded-for": "192.0.2.77" } });  // not from a trusted proxy: header ignored
  assert.equal(s.clientAddressResolver.resolve(direct), "198.51.100.7");
  assert.equal((await s.signin("p10@example.in", "wrong", { request: direct })).status, 429);
  for (const r of [{ headers: {} }, s.req("10.0.0.1"), s.req("10.0.0.1", { headers: { "x-forwarded-for": "not-an-ip" } })]) {
    assert.equal(s.clientAddressResolver.resolve(r), null);
    await assert.rejects(s.signin("q@example.in", "wrong", { request: r }), (e) => e.status === 400 && e.code === "client_address_unknown");
  }
  await assert.rejects(s.rateLimiter.consume("rights-request", null), (e) => e.status === 400);   // a missing key is not one shared bucket
});

test("T08 a new unvalidated API key per request gets no fresh allowance; /LOGIN, //login/ and /log%69n share one counter", async () => {
  const s = setup({ policies: { "api-anon": { limit: 2 } } });
  const routes = createRouteTable([{ method: "POST", path: "/login", policy: "signin" }, { method: "GET", path: "/catalogue", policy: "api-anon" }],
    { clientAddressResolver: s.clientAddressResolver, policies: s.rateLimiter.policies() });
  const results = [];
  for (const apiKey of ["k-1", "k-2", "k-3"]) {
    const r = s.req("203.0.113.9", { method: "GET", path: "/catalogue", headers: { "x-api-key": apiKey } });
    const { policy, key } = routes.match(r);                                               // unvalidated: never passed as clientId
    results.push((await s.rateLimiter.consume(policy, key)).allowed);
  }
  assert.deepEqual(results, [true, true, false]);
  assert.equal(routes.match(s.req(), { clientId: "partner-7" }).key, "client:partner-7");  // only after the key was validated
  const keys = ["/LOGIN", "//login/", "/log%69n", "/a/../login"].map((path) => routes.match(s.req("203.0.113.9", { path })));
  assert.ok(keys.every((k) => k.policy === "signin" && k.key === keys[0].key));
  assert.equal(normalisePath("/Users/%7Eme/%2F"), "/users/~me/%2f");                       // reserved encodings stay encoded
});

// ---- T09 GraphQL ----------------------------------------------------------------------------------------------

const field = (name, alias, selections) => ({ kind: "Field", name: { value: name }, ...(alias ? { alias: { value: alias } } : {}),
  ...(selections ? { selectionSet: { selections } } : {}) });
const doc = (selections, operation = "mutation") => ({ kind: "Document", definitions: [{ kind: "OperationDefinition", operation, selectionSet: { selections } }] });

test("T09 a GraphQL request with 20 aliased login mutations counts as 20 attempts; a query deeper than the cap is refused", async () => {
  const s = setup({ policies: { "api-anon": { limit: 10 } } });
  const opts = { guardedFields: { login: "signin" }, maxDepth: 5, maxFields: 100 };
  const aliased = doc(Array.from({ length: 20 }, (_, i) => field("login", `a${i}`, [field("token")])));
  const { attempts } = inspectGraphql(aliased, opts);
  assert.equal(attempts.length, 20);
  assert.equal(inspectGraphql([doc([field("login")]), doc([field("login")])], opts).attempts.length, 2);   // a batch: one each
  assert.equal((await s.rateLimiter.consume("api-anon", "addr:203.0.113.9", { cost: attempts.length })).allowed, false);
  let deep = [field("leaf")];
  for (let i = 0; i < 6; i++) deep = [field(`f${i}`, null, deep)];
  assert.throws(() => inspectGraphql(doc(deep, "query"), opts), (e) => e.status === 400 && e.code === "query_too_complex");
  assert.throws(() => inspectGraphql(aliased, { ...opts, maxFields: 30 }), (e) => e.code === "query_too_complex");
});

// ---- T10, T13, T15, T16 OTP and CAPTCHA ---------------------------------------------------------------------------

test("T10 an OTP fails after 5 wrong checks even when the 6th is right; a 4th send is refused; a new code does not reset failures", async () => {
  const s = setup({ policies: { "otp-send": { addressLimit: 4 } } });
  const send = (id, ip) => s.throttle.otpSend(s.req(ip), { identifier: id, captchaToken: "human" });
  for (let i = 0; i < 3; i++) assert.equal((await send("asha@example.in")).allowed, true);
  const fourth = await send("asha@example.in", "203.0.113.10");
  assert.deepEqual([fourth.allowed, fourth.status, fourth.headers["Cache-Control"]], [false, 429, "no-store"]);
  const issuedAt = s.clockSource.now().toISOString();
  const check = (ok, at = issuedAt) => s.throttle.otpVerify(s.req(), { identifier: "asha@example.in", issuedAt: at }, async () => ok);
  for (let i = 0; i < 5; i++) assert.equal((await check(false)).ok, false);
  assert.deepEqual([(await check(true)).ok, (await check(true)).failureCategory], [false, "bad_otp"]);
  s.advance(MIN);
  assert.equal((await check(true, s.clockSource.now().toISOString())).ok, false);         // a new code: still void
  const other = setup();
  const otherIssued = other.clockSource.now().toISOString();
  other.advance(5 * MIN + 1000);
  const expired = await other.throttle.otpVerify(other.req(), { identifier: "asha@example.in", issuedAt: otherIssued }, async () => true);
  assert.deepEqual([expired.ok, expired.failureCategory], [false, "expired_otp"]);
  const perAddress = [];
  for (let i = 0; i < 5; i++) perAddress.push((await send(`n${i}@example.in`, "198.51.100.20")).allowed);
  assert.deepEqual(perAddress, [true, true, true, true, false]);                         // the documented per-address limit
});

test("T10 without check (31's identityVerifier checks the code): 12 counts per identifier across codes and per code, and voids after 5", async () => {
  const s = setup();
  const attempt = (identifier, codeRef) => s.throttle.otpVerify(s.req(), { identifier, codeRef });
  const first = await attempt("asha@example.in", "RQ-1");
  assert.deepEqual([first.ok, first.checked, first.headers], [true, false, {}]);         // counted; now run 31's verify
  for (let i = 0; i < 4; i++) assert.equal((await attempt("asha@example.in", "RQ-1")).ok, true);
  const sixth = await attempt("asha@example.in", "RQ-2");                                 // a new code: the identifier's count stays
  assert.deepEqual([sixth.ok, sixth.status, sixth.failureCategory, sixth.headers], [false, 401, "bad_otp", {}]);
  // per code: 5 checks of one code from different identifiers also void it
  const t = setup();
  for (let i = 0; i < 5; i++) assert.equal((await t.throttle.otpVerify(t.req(), { identifier: `p${i}@example.in`, codeRef: "RQ-9" })).ok, true);
  assert.equal((await t.throttle.otpVerify(t.req(), { identifier: "p9@example.in", codeRef: "RQ-9" })).failureCategory, "bad_otp");
  // an issuedAt past the lifetime is expired before anything is counted
  const old = new Date(t.clockSource.now().getTime() - 6 * MIN).toISOString();
  assert.equal((await t.throttle.otpVerify(t.req(), { identifier: "q@example.in", issuedAt: old })).failureCategory, "expired_otp");
  await assert.rejects(t.throttle.otpVerify(t.req(), { identifier: "q@example.in", codeRef: "bad ref" }), (e) => e.status === 400);
});

test("T13 forgotten-password requests never lock the account or add to the sign-in counter", async () => {
  const s = setup();
  for (let i = 0; i < 20; i++) await s.throttle.gate(s.req(), "password-reset", { captchaToken: "human" });
  const key = `id:${await s.identifierHasher.hash("asha@example.in")}`;
  assert.deepEqual(await s.rateLimiter.peek("signin", key), { count: 0, distinct: 0, retryAfterSeconds: 0, lockedForSeconds: 0 });
  assert.equal((await s.signin("asha@example.in", "right", { captchaToken: "" })).status, 200);
});

test("T15 signup, OTP send, password reset and a public form need CAPTCHA on the first try; OTP verification never does", async () => {
  const s = setup();
  for (const policy of ["signup", "password-reset", "public-form"]) {
    const r = await s.throttle.gate(s.req(), policy, { captchaToken: "", failureStatus: 422 });
    assert.deepEqual([r.allowed, r.status, r.body.captchaRequired], [false, 422, true], policy);   // the endpoint's normal failure status
    assert.equal((await s.throttle.gate(s.req(), policy, { captchaToken: "human" })).allowed, true);
  }
  const otp = await s.throttle.otpSend(s.req(), { identifier: "asha@example.in" });
  assert.deepEqual([otp.allowed, otp.status, otp.body.captchaRequired], [false, 400, true]);
  const before = s.captcha.calls.length;
  await s.throttle.otpVerify(s.req(), { identifier: "asha@example.in", issuedAt: s.clockSource.now().toISOString() }, async () => true);
  assert.equal(s.captcha.calls.length, before);
});

test("T16 with the CAPTCHA provider down, guarded requests are refused; in D7 degraded mode the limits halve and an alert fires", async () => {
  const closed = setup();
  closed.captcha.mode = "down";
  await assert.rejects(closed.throttle.gate(closed.req(), "signup", { captchaToken: "human" }), (e) => e.status === 503 && e.code === "captcha_unavailable");
  await fail(closed, "asha@example.in", 3);
  await assert.rejects(closed.signin("asha@example.in", "right"), (e) => e.status === 503);
  const degraded = setup({ captchaDown: "degraded" });
  degraded.captcha.mode = "down";
  await fail(degraded, "asha@example.in", 5);                                              // lock at 5, not 10
  assert.equal((await degraded.signin("asha@example.in", "right")).failureCategory, "account_locked");
  const sends = [];
  for (let i = 0; i < 2; i++) sends.push((await degraded.throttle.otpSend(degraded.req(), { identifier: "ravi@example.in" })).allowed);
  assert.deepEqual(sends, [true, false]);                                                  // 3 sends become 1
  assert.ok(degraded.alerts.some((a) => a.name === "captcha-degraded"));
  const perAddress = setup({ captchaDown: "degraded", policies: { signin: { addressLimit: 4, stuffingIdentifiers: 1 }, "otp-send": { addressLimit: 4 } } });
  perAddress.captcha.mode = "down";
  const got = [];
  for (let i = 0; i < 3; i++) got.push((await perAddress.signin(`p${i}@example.in`, "wrong")).status);
  assert.deepEqual(got, [401, 401, 429]);                                                  // per address: 4 becomes 2
  const otp = [];
  for (let i = 0; i < 3; i++) otp.push((await perAddress.throttle.otpSend(perAddress.req("198.51.100.30"), { identifier: `o${i}@example.in` })).allowed);
  assert.deepEqual(otp, [true, true, false]);
});

test("T16 with no CAPTCHA provider bound (captcha: none): provisional, alerted at start, and the D7 degraded limits apply", async () => {
  const s = setup({ unbound: true });
  await new Promise((r) => setImmediate(r));
  assert.equal(s.throttle.provisional, true);
  assert.deepEqual(s.alerts.filter((a) => a.name === "captcha-not-bound").length, 1);
  assert.equal(setup().throttle.provisional, false);
  assert.equal((await s.throttle.gate(s.req(), "signup", { captchaToken: "" })).allowed, true);    // the step is skipped
  await fail(s, "asha@example.in", 5);                                                     // sign-in locks at 5, not 10
  assert.equal((await s.signin("asha@example.in", "right")).failureCategory, "account_locked");
  const sends = [];
  for (let i = 0; i < 2; i++) sends.push((await s.throttle.otpSend(s.req("198.51.100.40"), { identifier: "ravi@example.in" })).allowed);
  assert.deepEqual(sends, [true, false]);                                                  // 3 OTP sends become 1
  assert.equal(s.captcha.calls.length, 0);
  // "none" is explicit: no verifier and no option still refuses to start, and a verifier with "none" is a contradiction
  const base = { rateLimiter: s.rateLimiter, clientAddressResolver: s.clientAddressResolver, identifierHasher: s.identifierHasher,
    notifier: { send: async () => {} }, auditRecorder: s.auditRecorder, alertSink: s.alertSink, clockSource: s.clockSource };
  assert.throws(() => createAuthThrottle({ ...base, captchaVerifier: null }, { securityPurposeId: SECURITY }), /captchaVerifier/);
  assert.throws(() => createAuthThrottle({ ...base, captchaVerifier: { verify: () => true } }, { securityPurposeId: SECURITY, captcha: "none" }), /none/);
});

// ---- T11 rights requests through the real 31 register ---------------------------------------------------------

test("T11 a 6th rights request from one person in a day is refused with the next allowed time (real requestRegister, default options)", async () => {
  const s = setup();
  const registers = loadRegisters({
    dataInventory: [{ class: "contact.email", principal: "learner", child: false, collectedAt: "signup", services: ["api"],
      store: { name: "pg", country: "IN", region: "ap-south-1", encrypted: true }, fields: ["email"], purposeIds: ["rights-requests"],
      retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db.ts" }],
    purposeRegister: [{ id: "rights-requests", description: "rights", ground: "s.7(d)", kind: "legal", dataClasses: ["contact.email"],
      recipients: [], exemption: null, owner: "dpo", groundBasis: "DPDP Act s.11 to s.14" }],
    recipientRegister: [],
  });
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource: s.clockSource, auditRecorder: s.auditRecorder,
    alertSink: s.alertSink, identityVerifier: { verify: async () => ({ verified: false }) },
    contactSource: { current: async () => ({ role: "DPO", name: "DPO", email: "dpo@example.in", isDpo: true }) },
    purposeRegister: registers.purposeRegister, purposeId: "rights-requests", serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
  const { rateLimiter } = s;
  // The intake route of requests/README.md, with this rateLimiter bound as it is.
  async function intake(ctx, type) {
    const subjectId = ctx.actorId === "anonymous" ? null : ctx.actorId;
    const limit = await rateLimiter.consume("rights-request", subjectId ?? ctx.sourceAddress);
    if (limit.allowed === false) return tooManyRequests(limit.retryAfterSeconds, s.clockSource.now());
    const requestId = await requestRegister.open({ type, subjectId, channel: subjectId ? "in-app" : "web-form" }, ctx);
    return { status: 201, body: await requestRegister.acknowledgement(requestId) };
  }
  const ctx = { actorId: "u1", actorType: "user", requestId: "req-9", sourceAddress: "203.0.113.9" };
  for (let i = 0; i < 5; i++) { s.advance(MIN); assert.equal((await intake(ctx, "grievance")).status, 201); }
  const sixth = await intake(ctx, "grievance");
  assert.equal(sixth.status, 429);
  assert.equal(sixth.body.retryAfterSeconds, 86400 - 4 * 60);                              // the first request ages out
  assert.equal(sixth.body.retryAt, "2026-12-30T10:01:00.000Z");
  assert.equal((await requestRegister.listForSubject("u1")).length, 5);
  const anon = (ip) => ({ actorId: "anonymous", actorType: "user", requestId: "req-a", sourceAddress: ip });
  for (let i = 0; i < 5; i++) await intake(anon(`2001:db8:9:9::${i + 1}`), "grievance");
  assert.equal((await intake(anon("2001:db8:9:9::ff"), "grievance")).status, 429);        // signed out: by /64
});

// ---- T17, T19 resources and the store ---------------------------------------------------------------------------

test("T17 page size above the cap is clamped; a second concurrent export is refused until the first ends", async () => {
  const s = setup();
  assert.deepEqual([clampPageSize(500, 100), clampPageSize(undefined, 100), clampPageSize("20", 100)], [100, 100, 20]);
  const first = await s.rateLimiter.acquire("export", "u1");
  const second = await s.rateLimiter.acquire("export", "u1");
  assert.deepEqual([first.acquired, second.acquired, (await s.rateLimiter.acquire("export", "u2")).acquired], [true, false, true]);
  await first.release();
  const third = await s.rateLimiter.acquire("export", "u1");
  assert.equal(third.acquired, true);
  s.advance(61 * MIN);                                                                     // a crashed export's lease ends by itself
  assert.equal((await s.rateLimiter.acquire("export", "u1")).acquired, true);
});

test("T19 with the counter store down, guarded policies fail closed and others open, with one alert; instances share counters; waits are bounded", async () => {
  const store = createMemoryStore();
  const a = setup({ store, policies: { "api-anon": { limit: 2 } } });
  const b = setup({ store, policies: { "api-anon": { limit: 2 } } });
  await a.rateLimiter.consume("api-anon", "addr:203.0.113.9");
  await b.rateLimiter.consume("api-anon", "addr:203.0.113.9");
  assert.equal((await a.rateLimiter.consume("api-anon", "addr:203.0.113.9")).allowed, false);   // one shared store
  store._setDown(true);
  await assert.rejects(a.signin("asha@example.in", "right"), (e) => e.status === 503 && e.code === "limiter_unavailable");
  for (const p of ["otp-send", "otp-verify", "password-reset", "export"]) await assert.rejects(a.rateLimiter.consume(p, "addr:1.2.3.4"), (e) => e.status === 503, p);
  assert.deepEqual(await a.rateLimiter.consume("api-user", "subject:u1"), { allowed: true });
  assert.deepEqual(a.alerts.filter((x) => x.name === "rate-limit-store-down").map((x) => x.mode), ["closed"]);
  store._setDown(false);
  store._setDelay(300);
  const slow = setup({ store, storeTimeoutMs: 50 });
  const t0 = Date.now();
  await assert.rejects(slow.rateLimiter.consume("password-reset", "addr:1.2.3.4"), (e) => e.status === 503);
  assert.ok(Date.now() - t0 < 250);
  const closedAll = setup({ store: createMemoryStore(), storeFailure: "closed" });
  closedAll.store._setDown(true);
  await assert.rejects(closedAll.rateLimiter.consume("api-user", "subject:u1"), (e) => e.status === 503);
  assert.throws(() => createRateLimiter({ store, clockSource: a.clockSource, alertSink: a.alertSink }, { storeFailure: "maybe" }), /D4/);
  const outside = createMemoryStore();
  assert.throws(() => outside.get(undefined, "k"), /outside its open transaction/);       // every read takes the open tx
  assert.deepEqual(toHttp(new RateLimitError(503, "limiter_unavailable", "busy")).headers, { "Cache-Control": "no-store", "Retry-After": "30" });
  // Another utility's outage (14 D4 "closed") stays a 503 with a generic message, never a 500 or the raw text.
  const other = Object.assign(new Error("audit store down: host db-7"), { status: 503, code: "audit_unavailable" });
  assert.deepEqual([toHttp(other).status, toHttp(other).body.error], [503, "audit_unavailable"]);
  assert.ok(!JSON.stringify(toHttp(other)).includes("db-7"));
});

// ---- T20-T22 records, configuration, exemptions -----------------------------------------------------------------

test("T20 a lock and an unlock write auth.lock and auth.unlock through the real auditRecorder, with no identifier in clear", async () => {
  const s = setup();
  await fail(s, "asha@example.in", 10);
  await s.throttle.unlock("st1", "asha@example.in", "u1", { requestId: "req-3", sourceAddress: "10.1.2.3" });
  const [lock] = s.records("auth.lock");
  const [unlock] = s.records("auth.unlock");
  assert.deepEqual([lock.actorId, lock.actorType, lock.subjectId, lock.purposeId, lock.priorFailures, lock.at],
    ["rate-limiter", "service", "u1", SECURITY, 10, "2026-12-29T10:00:00.000Z"]);
  assert.equal(lock.identifierHash, await s.identifierHasher.hash("asha@example.in"));
  assert.deepEqual([unlock.actorId, unlock.actorType, unlock.subjectId, unlock.requestId], ["st1", "staff", "u1", "req-3"]);
  assert.ok(!JSON.stringify(s.auditAdapter.records()).includes("asha"));
  const down = setup();
  down.auditAdapter._setDown(true);
  await fail(down, "asha@example.in", 10);
  assert.equal((await down.signin("asha@example.in", "right")).failureCategory, "account_locked");   // the lock holds
  assert.ok(down.alerts.some((a) => a.name === "rate-limit-audit-failed" && a.eventType === "auth.lock"));
});

test("T21 a non-admin cannot change a limit; an admin change outside min/max is refused; a valid one logs config.change", async () => {
  const s = setup();
  await assert.rejects(s.rateLimiter.configure("u1", "api-anon", { limit: 120 }), (e) => e.status === 403);
  assert.equal(s.records("authz.denied").length, 1);
  await assert.rejects(s.rateLimiter.configure("adm", "signin", { limit: 500 }), (e) => e.status === 400 && e.code === "limit_out_of_bounds");
  await assert.rejects(s.rateLimiter.configure("adm", "api-anon", { limit: 0 }), (e) => e.code === "limit_out_of_bounds");
  await assert.rejects(s.rateLimiter.configure("adm", "api-anon", { limit: 120, exemption: { caller: "me", reason: "x" } }), (e) => e.code === "bad_change");
  await s.rateLimiter.configure("adm", "signup", { limit: 20 }, { requestId: "req-7", sourceAddress: "10.1.2.3" });
  assert.equal(s.rateLimiter.policy("signup").limit, 20);
  assert.ok(!s.rateLimiter.provisional.some((p) => p.policy === "signup"));
  const [change] = s.records("config.change");
  assert.deepEqual([change.actorId, change.resourceType, change.resourceId, change.changedFields, change.purposeId, change.requestId],
    ["adm", "rate-limit", "signup", ["limit"], SECURITY, "req-7"]);
  assert.throws(() => resolvePolicies({ signin: { limit: 101 } }), /between 3 and 100/);  // start-up check too
});

test("T21 with a policyStore a change is saved after its config.change record and loaded at start; without one it is this instance's only", async () => {
  const saved = {};
  const order = [];
  const policyStore = { load: async () => structuredClone(saved), save: async (name, policy) => { order.push("save"); saved[name] = policy; } };
  const a = setup({ policyStore });
  await a.rateLimiter.ready;
  const write = a.auditRecorder.write;
  a.auditRecorder.write = async (...args) => { order.push("record"); return write(...args); };
  await a.rateLimiter.configure("adm", "api-anon", { limit: 120 });
  assert.deepEqual(order, ["record", "save"]);
  assert.equal(saved["api-anon"].limit, 120);
  const b = setup({ policyStore });                                                        // another instance, or a restart
  await b.rateLimiter.ready;
  assert.equal(b.rateLimiter.policy("api-anon").limit, 120);
  // a stored value outside BOUNDS keeps the configured value and alerts; a store that cannot be read too
  saved.signin = { limit: 500 };
  const c = setup({ policyStore });
  assert.equal((await c.rateLimiter.consume("api-anon", "addr:203.0.113.9")).allowed, true);   // calls wait for the load
  assert.deepEqual([c.rateLimiter.policy("signin").limit, c.rateLimiter.policy("api-anon").limit], [10, 120]);
  assert.ok(c.alerts.some((x) => x.name === "rate-limit-policy-store-failed" && x.policy === "signin"));
  const d = setup({ policyStore: { load: async () => { throw new Error("down"); }, save: async () => { throw new Error("down"); } } });
  await d.rateLimiter.ready;
  assert.equal(d.rateLimiter.policy("api-anon").limit, 60);
  await assert.rejects(d.rateLimiter.configure("adm", "api-anon", { limit: 120 }), (e) => e.status === 503 && e.code === "policy_store_unavailable");
  assert.equal(d.rateLimiter.policy("api-anon").limit, 60, "not saved, not applied");
  // without a policyStore: the change applies to this instance only, and a new instance starts from the configuration
  const e = setup();
  await e.rateLimiter.configure("adm", "api-anon", { limit: 120 });
  assert.deepEqual([e.rateLimiter.policy("api-anon").limit, setup().rateLimiter.policy("api-anon").limit], [120, 60]);
  assert.throws(() => createRateLimiter({ store: createMemoryStore(), clockSource: e.clockSource, alertSink: e.alertSink, policyStore: {} }), /policyStore/);
});

test("T22 an exemption names its caller and reason and keeps its own limit", async () => {
  assert.throws(() => resolvePolicies({ health: { limit: 600 } }), /exemption needs exemption.caller and exemption.reason/);
  assert.throws(() => resolvePolicies({ health: { exemption: { caller: "lb", reason: "health checks" } } }), /keeps its own limit/);
  const s = setup({ policies: { health: { limit: 2, exemption: { caller: "load-balancer", reason: "health checks" } } } });
  const routes = createRouteTable([{ method: "GET", path: "/healthz", policy: "health" }], { clientAddressResolver: s.clientAddressResolver,
    policies: s.rateLimiter.policies() });
  const { policy, key } = routes.match(s.req("10.0.0.5", { method: "GET", path: "/healthz" }));
  assert.deepEqual([policy, key], ["health", "exempt:load-balancer"]);
  const got = [];
  for (let i = 0; i < 3; i++) got.push((await s.rateLimiter.consume(policy, key)).allowed);
  assert.deepEqual(got, [true, true, false]);
});
