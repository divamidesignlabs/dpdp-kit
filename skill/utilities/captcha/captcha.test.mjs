// Control 29 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/captcha/captcha.test.mjs
// Every test wires the REAL auditRecorder (13, default options) and real registers (27); T01, T04, T05, T07, T10 and
// T13 pass this verifier into the REAL createAuthThrottle (12, default options) with 14's real identifierHasher.
// The provider is a fake `fetch` that mints tokens and answers in the siteverify shape.
// Host-tested: T01's curl against each in-scope endpoint (end to end), T06 (grep: no numbers of 12's in the CAPTCHA
// code), T08's grep of the frontend build, T09's production config, T11 (keyboard and screen reader, rendered UI),
// T12's notice check against 01 D3.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter } from "../ratelimit/ratelimit.mjs";
import { createIdentifierHasher } from "../attempts/attempts.mjs";
import { ALERTS, CaptchaError, PROVIDERS, createCaptchaVerifier, createMemoryAdapter, toHttp } from "./captcha.mjs";

const SECURITY = "security-monitoring";
const SECRET = "0x4AAAAAAA-test-secret-value";
const SITE_KEY = "0x4AAAAAAA-site-key";
const HOST = "app.example.in";
const IP = "203.0.113.9";
const NOW = new Date("2026-12-29T10:00:00.000Z");

const row = (cls, purposeIds) => ({
  class: cls, principal: "learner", child: false, collectedAt: "every request", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass: "security", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const PROVIDER_ROW = {
  id: "captcha-provider", name: "Example CAPTCHA Inc", role: "processor", dataClasses: ["network.ip"], purposeIds: [SECURITY],
  ground: "s.7(a)", country: "US", region: "global", codeRef: "src/dpdp/captcha.ts",
  contract: { ref: "DPA-CAPTCHA-1", date: "2026-11-01", securityClauses: true, eraseOnInstruction: true },
  transferCheck: { date: "2026-11-01", s16_1: "clear", s16_2: "none", r15: "none" },
};
const purpose = (id, recipients) => ({ id, description: id, ground: "s.7(a)", kind: "service", dataClasses: ["network.ip"], recipients,
  exemption: null, owner: "security lead" });
/** `inPurpose: false`: the provider is listed, but for another purpose than security monitoring. */
const registerFiles = ({ listed = true, inPurpose = true } = {}) => ({
  dataInventory: [row("network.ip", [SECURITY, "fraud-review"])],
  purposeRegister: [purpose(SECURITY, listed && inPurpose ? ["captcha-provider"] : []), purpose("fraud-review", listed && !inPurpose ? ["captcha-provider"] : [])],
  recipientRegister: listed ? [{ ...PROVIDER_ROW, purposeIds: [inPurpose ? SECURITY : "fraud-review"] }] : [],
});

function setup({ provider = "turnstile", options = {}, registers = registerFiles(), deps = {} } = {}) {
  let now = NOW;
  const clockSource = { now: () => now };
  const alerts = [];
  const logs = [];
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const eventLogger = { warn: (message, fields) => { logs.push({ message, ...fields }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });          // defaults
  const { recipientRegister } = loadRegisters(registers);
  const secret = { value: SECRET };
  const secretStore = { read: async (name) => { assert.equal(name, "captcha-secret"); return secret.value; } };
  const fake = { tokens: new Map(), used: new Set(), calls: [], mode: "ok", allowReplay: false };
  const ok = (json) => ({ ok: true, status: 200, json: async () => json });
  const fetch = async (url, init) => {
    fake.calls.push({ url, init, body: Object.fromEntries(new URLSearchParams(init.body)) });
    if (fake.mode === "down") throw new TypeError("fetch failed");
    if (fake.mode === "hang") return new Promise((_, reject) => {                 // AbortSignal.timeout's timer is unref'd:
      const keepAlive = setTimeout(() => {}, 5000);                                // hold the loop open until it fires
      init.signal.addEventListener("abort", () => { clearTimeout(keepAlive); reject(init.signal.reason); });
    });
    if (fake.mode === "500") return { ok: false, status: 500, json: async () => ({}) };
    if (fake.mode === "html") return { ok: true, status: 200, json: async () => { throw new SyntaxError("Unexpected token <"); } };
    if (fake.mode === "shape") return ok({ result: "yes" });
    const form = new URLSearchParams(init.body);
    if (form.get("secret") !== secret.value) return ok({ success: false, "error-codes": ["invalid-input-secret"] });
    const t = form.get("response");
    const m = fake.tokens.get(t);
    if (!m) return ok({ success: false, "error-codes": ["invalid-input-response"] });
    if (fake.used.has(t) && !fake.allowReplay) return ok({ success: false, "error-codes": ["timeout-or-duplicate"] });
    fake.used.add(t);
    return ok({ success: true, ...m });
  };
  const mint = (token, { ageSeconds = 10, ...fields } = {}) => {                  // fields: hostname, action, score (undefined drops it)
    fake.tokens.set(token, { hostname: HOST, action: "signup", ...fields, challenge_ts: new Date(now.getTime() - ageSeconds * 1000).toISOString() });
    return token;
  };
  const adapter = createMemoryAdapter();
  const all = { fetch, secretStore, adapter, clockSource, alertSink, eventLogger, auditRecorder, recipientRegister, ...deps };
  const make = (o = {}) => createCaptchaVerifier(all, { provider, siteKey: SITE_KEY, hostnames: [HOST], recipientId: "captcha-provider",
    securityPurposeId: SECURITY, ...options, ...o });
  const verifier = make();
  return { verifier, make, all, fake, mint, secret, alerts, logs, auditAdapter, auditRecorder, adapter, clockSource, alertSink,
    advance: (ms) => { now = new Date(now.getTime() + ms); } };
}

/** 12's real sign-in flows with DEFAULT options and 14's real hasher, taking this verifier as captchaVerifier. */
function throttleWith(s, captchaVerifier, options = {}) {
  const rateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource: s.clockSource, alertSink: s.alertSink });
  const identifierHasher = createIdentifierHasher({ secretStore: { read: async () => "b2".repeat(32) } });
  const throttle = createAuthThrottle({ rateLimiter, clientAddressResolver: createClientAddressResolver(), identifierHasher, captchaVerifier,
    notifier: { send: async () => {} }, auditRecorder: s.auditRecorder, alertSink: s.alertSink, clockSource: s.clockSource },
  { securityPurposeId: SECURITY, ...options });
  const req = (extra = {}) => ({ method: "POST", path: "/signup", socket: { remoteAddress: IP }, headers: {}, ...extra });
  return { throttle, req };
}
const leaks = (s, ...values) => JSON.stringify([s.logs, s.alerts]).match(new RegExp(values.map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")));

// ---- T01 R01, R05 -----------------------------------------------------------------------------------------------

test("T01 a request without a token fails on the server without calling the provider; 12's gate answers captchaRequired", async () => {
  const s = setup();
  for (const t of [undefined, null, "", " ", "tok en"]) assert.equal(await s.verifier.verify(t, "signup", IP), false);
  assert.equal(s.fake.calls.length, 0);
  const { throttle, req } = throttleWith(s, s.verifier);
  const out = await throttle.gate(req(), "signup", {});                                    // no captchaToken at all
  assert.equal(out.allowed, false);
  assert.equal(out.allowed === false && "status" in out && out.status, 400);
  assert.deepEqual(out.allowed === false && out.body && out.body.captchaRequired, true);
  const pass = await throttle.gate(req(), "signup", { captchaToken: s.mint("good-1") });
  assert.equal(pass.allowed, true);
});

// ---- T02 R02 ----------------------------------------------------------------------------------------------------

test("T02 the server posts the token with the secret to the provider and checks success, hostname and action", async () => {
  const s = setup();
  assert.equal(await s.verifier.verify(s.mint("t-ok", { hostname: "APP.example.in" }), "signup"), true);
  assert.equal(s.fake.calls[0].url, PROVIDERS.turnstile.verifyUrl);
  assert.equal(s.fake.calls[0].init.method, "POST");
  assert.equal(s.fake.calls[0].body.secret, SECRET);
  assert.equal(await s.verifier.verify(s.mint("t-host", { hostname: "evil.example.com" }), "signup"), false);
  assert.equal(await s.verifier.verify(s.mint("t-nohost", { hostname: undefined }), "signup"), false);
  s.fake.tokens.set("t-nohost2", { action: "signup", challenge_ts: NOW.toISOString() });
  assert.equal(await s.verifier.verify("t-nohost2", "signup"), false);
  assert.equal(await s.verifier.verify(s.mint("t-act", { action: "public-form" }), "signin"), false);   // minted for another action
  assert.equal(await s.verifier.verify(s.mint("t-noact", { action: undefined }), "signin"), false);
  assert.deepEqual(s.logs.map((l) => l.reason), ["hostname", "hostname", "hostname", "action", "action"]);

  const r = setup({ provider: "recaptcha-v3", options: { minScore: 0.5 } });             // reCAPTCHA: "-" becomes "_"
  assert.equal(await r.verifier.verify(r.mint("r-ok", { action: "password_reset", score: 0.9 }), "password-reset"), true);
  assert.equal(await r.verifier.verify(r.mint("r-bad", { action: "password-reset", score: 0.9 }), "password-reset"), false);

  const h = setup({ provider: "hcaptcha" });                                               // no action returned: not checked
  assert.equal(await h.verifier.verify(h.mint("h-ok", { action: undefined }), "signin"), true);
  assert.equal(await h.verifier.verify(h.mint("h-host", { hostname: "evil.example.com" }), "signin"), false);
});

// ---- T03 R03 ----------------------------------------------------------------------------------------------------

test("T03 missing, expired and reused tokens are rejected, even when the provider would accept a replay", async () => {
  const s = setup();
  s.fake.allowReplay = true;                                                               // the kit's own record must catch it
  const t = s.mint("once");
  assert.equal(await s.verifier.verify(t, "signup"), true);
  assert.equal(await s.verifier.verify(t, "signup"), false);
  assert.equal(s.fake.calls.length, 1, "a replay is refused before the provider is asked");
  const c = s.mint("concurrent");
  const both = await Promise.all([s.verifier.verify(c, "signup"), s.verifier.verify(c, "signup")]);
  assert.deepEqual(both.sort(), [false, true]);
  assert.ok(s.logs.some((l) => l.reason === "replay"));

  const p = setup();                                                                       // provider says timeout-or-duplicate
  const d = p.mint("dup");
  p.fake.used.add(d);
  assert.equal(await p.verifier.verify(d, "signup"), false);
  assert.equal(await p.verifier.verify(p.mint("old", { ageSeconds: 301 }), "signup"), false);     // past Turnstile's 300 s
  assert.equal(await p.verifier.verify(p.mint("edge", { ageSeconds: 300 }), "signup"), true);
  p.fake.tokens.set("nots", { hostname: HOST, action: "signup" });
  assert.equal(await p.verifier.verify("nots", "signup"), false);
  assert.equal(await p.verifier.verify("never-minted", "signup"), false);
  const calls = p.fake.calls.length;
  assert.equal(await p.verifier.verify("a".repeat(2049), "signup"), false);                // over 2048 bytes
  assert.equal(await p.verifier.verify("é".repeat(1000), "signup"), false);                // non-ASCII: not a provider token
  assert.equal(p.fake.calls.length, calls);

  s.advance(301_000);                                                                      // records expire with the token
  assert.equal(await s.verifier.purgeExpired(), 2);
  assert.equal(s.adapter.size(), 0);
});

// ---- T04 R04 ----------------------------------------------------------------------------------------------------

test("T04 a provider error throws 503 with one warning and one alert; it is never a pass; 12 then refuses (D7 closed)", async () => {
  const cases = [["down", ALERTS.unreachable, "unreachable"], ["hang", ALERTS.unreachable, "unreachable"], ["500", ALERTS.unreachable, "http_status"],
    ["html", ALERTS.unreachable, "bad_response"], ["shape", ALERTS.unreachable, "bad_response"]];
  for (const [mode, alertName, reason] of cases) {
    const s = setup({ options: { timeoutMs: 20 } });
    s.fake.mode = mode;
    const token = s.mint(`tok-${mode}`);
    await assert.rejects(s.verifier.verify(token, "signup", IP), (e) => e instanceof CaptchaError && e.status === 503);
    assert.deepEqual(s.alerts.map((a) => [a.name, a.reason]), [[alertName, reason]], mode);
    assert.deepEqual(s.logs.map((l) => l.reason), [reason], mode);
    assert.equal(leaks(s, token, IP, SECRET), null, mode);
  }
  const bad = setup();                                                                     // wrong secret: our fault, an outage
  bad.secret.value = "rotated-elsewhere";
  bad.all.secretStore.read = async () => "stale";
  await assert.rejects(bad.verifier.verify(bad.mint("tok-sec"), "signup"), { status: 503 });
  assert.equal(bad.alerts[0].code, "invalid-input-secret");
  const nostore = setup({ deps: { secretStore: { read: async () => { throw new Error("vault down"); } } } });
  await assert.rejects(nostore.verifier.verify(nostore.mint("tok-v"), "signup"), { status: 503 });
  assert.equal(nostore.alerts[0].reason, "secret_unavailable");
  const noledger = setup({ deps: { adapter: { claim: async () => { throw new Error("db down"); }, purge: async () => 0 } } });
  await assert.rejects(noledger.verifier.verify(noledger.mint("tok-l"), "signup"), { status: 503 });
  assert.equal(noledger.alerts[0].name, ALERTS.storeDown);
  const http = toHttp(new CaptchaError(503, "captcha_unavailable", "x"));
  assert.equal(http.status, 503);
  assert.doesNotMatch(JSON.stringify(http), /turnstile|secret/i);

  const s = setup();                                                                       // through 12, default captchaDown "closed"
  s.fake.mode = "down";
  const { throttle, req } = throttleWith(s, s.verifier);
  await assert.rejects(throttle.gate(req(), "signup", { captchaToken: s.mint("t12") }), { status: 503 });
  const d = setup();
  d.fake.mode = "down";
  const degraded = throttleWith(d, d.verifier, { captchaDown: "degraded" });
  const out = await degraded.throttle.gate(degraded.req(), "otp-send", { captchaToken: d.mint("t12d") });
  assert.equal(out.allowed && out.degraded, true);
  assert.ok(d.alerts.some((a) => a.name === "captcha-degraded") && d.alerts.some((a) => a.name === ALERTS.unreachable));
});

// ---- T05 R05 ----------------------------------------------------------------------------------------------------

test("T05 a skip header or captchaRequired: false from the client has no effect", async () => {
  const s = setup();
  const { throttle, req } = throttleWith(s, s.verifier);
  const forged = req({ headers: { "x-skip-captcha": "true" }, body: { captchaRequired: false, captchaToken: "" } });
  const out = await throttle.gate(forged, "public-form", { captchaToken: forged.body.captchaToken });
  assert.equal(out.allowed, false);
  assert.equal(out.allowed === false && "body" in out && out.body.captchaRequired, true);
  assert.equal(s.verifier.verify.length, 3, "verify(token, action, ip): nothing from the request decides");
});

// ---- T07 R07 ----------------------------------------------------------------------------------------------------

test("T07 with CAPTCHA switched off in a test environment, 12's limits still refuse excess attempts", async () => {
  const s = setup({ options: { disabled: true, environment: "test" } });
  await s.verifier.ready;
  const { throttle, req } = throttleWith(s, s.verifier);
  const verify = (ok) => async () => ({ ok, accountId: "u1" });
  for (let i = 0; i < 10; i++) await throttle.signin(req({ path: "/login" }), { identifier: "asha@example.in" }, verify(false), {});
  const locked = await throttle.signin(req({ path: "/login" }), { identifier: "asha@example.in" }, verify(true), {});
  assert.equal(locked.status, 401);
  assert.equal(locked.status === 401 && locked.failureCategory, "account_locked");
  assert.equal(s.fake.calls.length, 0);
});

// ---- T08 R08 ----------------------------------------------------------------------------------------------------

test("T08 the frontend gets the site key and action only; the secret is read from secretStore on every check", async () => {
  const s = setup();
  const w = s.verifier.widget("signup");
  assert.deepEqual({ ...w }, { provider: "turnstile", siteKey: SITE_KEY, scriptSrc: PROVIDERS.turnstile.scriptSrc, action: "signup" });
  assert.doesNotMatch(JSON.stringify(w), new RegExp(SECRET));
  assert.equal(setup({ provider: "recaptcha-v3", options: { minScore: 0.5 } }).verifier.widget("otp-send").action, "otp_send");
  assert.equal(setup({ provider: "hcaptcha" }).verifier.widget("signup").action, null);
  assert.throws(() => s.verifier.widget("bad action!"), { status: 400 });
  await s.verifier.verify(s.mint("r1"), "signup");
  s.secret.value = "rotated-secret";                                                       // rotation needs no restart (26)
  assert.equal(await s.verifier.verify(s.mint("r2"), "signup"), true);
  assert.deepEqual(s.fake.calls.map((c) => c.body.secret), [SECRET, "rotated-secret"]);
});

// ---- T09 R09 ----------------------------------------------------------------------------------------------------

test("T09 the kill switch is refused in production, and when on elsewhere it is audited and alerted", async () => {
  const s = setup();
  for (const environment of ["production", "Prod", "", undefined])
    assert.throws(() => s.make({ disabled: true, environment }), /kill switch/);
  const off = s.make({ disabled: true, environment: "ci" });
  await off.ready;
  assert.equal(off.disabled, true);
  assert.equal(await off.verify(undefined, "signup"), true);
  assert.equal(s.fake.calls.length, 0);
  const rec = s.auditAdapter.records().filter((r) => r.eventType === "config.change");
  assert.equal(rec.length, 1);
  assert.deepEqual([rec[0].actorType, rec[0].actorId, rec[0].resourceId, rec[0].purposeId, rec[0].changedFields],
    ["service", "captcha-verifier", "captcha", SECURITY, ["disabled"]]);
  assert.deepEqual(s.alerts.find((a) => a.name === ALERTS.disabled), { name: ALERTS.disabled, environment: "ci", audited: true });
  assert.equal(s.verifier.disabled, false);                                                // the default is on

  const failing = setup({ deps: { auditRecorder: { write: async () => { throw new Error("audit down"); } } } });
  const v = failing.make({ disabled: true, environment: "staging" });
  await v.ready;
  assert.equal(failing.alerts.find((a) => a.name === ALERTS.disabled)?.audited, false);
});

// ---- T10 R10 ----------------------------------------------------------------------------------------------------

test("T10 a CAPTCHA failure gives the same status and body for an existing and an unknown account", async () => {
  const s = setup();
  const { throttle, req } = throttleWith(s, s.verifier);
  const answers = [];
  for (const [identifier, accountId] of [["asha@example.in", "u1"], ["nobody@example.in", null]]) {
    const verify = async () => ({ ok: false, accountId });
    for (let i = 0; i < 3; i++) await throttle.signin(req({ path: "/login" }), { identifier }, verify, {});
    const out = await throttle.signin(req({ path: "/login" }), { identifier, captchaToken: "not-a-real-token" }, verify, {});
    answers.push({ status: out.status, body: out.body, category: out.status === 401 ? out.failureCategory : null });
  }
  assert.deepEqual(answers[0], answers[1]);
  assert.equal(answers[0].category, "captcha_required");
});

// ---- T12 R12 ----------------------------------------------------------------------------------------------------

test("T12 the verifier refuses to start unless the provider is a recipient of the security purpose", () => {
  assert.throws(() => setup({ registers: registerFiles({ listed: false }) }), /not in recipientRegister/);
  assert.throws(() => setup({ registers: registerFiles({ inPurpose: false }) }), /not a recipient of purpose/);
  assert.equal(setup().verifier.provider, "turnstile");
});

test("T12 a self-hosted provider needs no register entry, but only on your hostnames, loopback or in process; a stub is refused in production", async () => {
  const s = setup();
  const empty = loadRegisters(registerFiles({ listed: false })).recipientRegister;   // no recipient: a third-party provider is refused
  const own = (extra) => ({ name: "own-captcha", tokenLifetimeSeconds: 300, returnsAction: true, selfHosted: true, ...extra });
  const make = (provider, o = {}, hostnames = [HOST]) => createCaptchaVerifier({ ...s.all, recipientRegister: empty },
    { provider, siteKey: SITE_KEY, hostnames, securityPurposeId: SECURITY, environment: "staging", ...o });
  assert.throws(() => make({ ...own(), selfHosted: false, verifyUrl: `https://${HOST}/siteverify` }, { recipientId: "captcha-provider" }), /not in recipientRegister/);
  // In process: the verify form goes to `siteverify`, never to fetch.
  const forms = [];
  const stub = own({ siteverify: async (form) => { forms.push(Object.fromEntries(form)); return { success: true, hostname: HOST, action: "signup",
    challenge_ts: NOW.toISOString() }; } });
  const v = createCaptchaVerifier({ ...s.all, fetch: undefined, recipientRegister: undefined }, { provider: stub, siteKey: SITE_KEY, hostnames: [HOST],
    securityPurposeId: SECURITY, environment: "staging" });
  assert.equal(v.selfHosted, true);
  assert.equal(await v.verify("tok-in-process-1", "signup"), true);
  assert.deepEqual(forms, [{ secret: SECRET, response: "tok-in-process-1" }]);
  assert.equal(s.fake.calls.length, 0);
  assert.throws(() => make(stub, { environment: "production" }), /stub and is refused in production/);
  assert.throws(() => make(stub, { environment: undefined }), /needs options.environment/);
  // A URL: one of your hostnames or loopback (http only there); a third-party host is refused.
  assert.equal(make(own({ verifyUrl: `https://${HOST}/captcha/siteverify` })).selfHosted, true);
  assert.equal(make(own({ verifyUrl: "http://127.0.0.1:8080/siteverify" })).selfHosted, true);
  assert.throws(() => make(own({ verifyUrl: "https://captcha.vendor.example.net/siteverify" })), /hostnames or loopback/);
  assert.throws(() => make(own({ verifyUrl: "http://captcha.internal/siteverify" })), /https verifyUrl/);
  // Production: a real host and the software that runs there.
  assert.equal(make(own({ verifyUrl: "http://127.0.0.1:8080/siteverify", software: "mCaptcha 0.1" }), { environment: "production" }).selfHosted, true);
  assert.throws(() => make(own({ verifyUrl: `https://${HOST}/siteverify` }), { environment: "production" }), /provider.software/);
  assert.throws(() => make(own({ verifyUrl: "https://captcha.app.invalid/siteverify", software: "mCaptcha" }), { environment: "production" },
    ["captcha.app.invalid"]), /real host/);
  // The self-hosted provider still answers through the same checks: a reply for another host fails.
  const bad = createCaptchaVerifier({ ...s.all, recipientRegister: undefined }, { provider: own({ siteverify: async () => ({ success: true,
    hostname: "evil.example", action: "signup", challenge_ts: NOW.toISOString() }) }), siteKey: SITE_KEY, hostnames: [HOST], securityPurposeId: SECURITY,
    environment: "test" });
  assert.equal(await bad.verify("tok-in-process-2", "signup"), false);
  const down = createCaptchaVerifier({ ...s.all, recipientRegister: undefined }, { provider: own({ siteverify: async () => { throw new Error("down"); } }),
    siteKey: SITE_KEY, hostnames: [HOST], securityPurposeId: SECURITY, environment: "test" });
  await assert.rejects(down.verify("tok-in-process-3", "signup"), (e) => e.status === 503);
});

// ---- T13 R13 ----------------------------------------------------------------------------------------------------

test("T13 the provider receives the secret and token only; the IP only when D4 says so; logs and alerts hold neither", async () => {
  const s = setup();
  const { throttle, req } = throttleWith(s, s.verifier);
  await throttle.gate(req({ body: { email: "asha@example.in" } }), "signup", { captchaToken: s.mint("p1") });   // 12 passes the IP
  assert.deepEqual(Object.keys(s.fake.calls[0].body).sort(), ["response", "secret"]);
  const h = setup({ provider: "hcaptcha" });
  await h.verifier.verify(h.mint("p2"), "signup", IP);
  assert.deepEqual(Object.keys(h.fake.calls[0].body).sort(), ["response", "secret", "sitekey"]);
  const ip = setup({ options: { sendRemoteIp: true } });
  await ip.verifier.verify(ip.mint("p3"), "signup", IP);
  await ip.verifier.verify(ip.mint("p4"), "signup", "1.2.3.4, evil");
  assert.equal(ip.fake.calls[0].body.remoteip, IP);
  assert.equal(ip.fake.calls[1].body.remoteip, undefined);
  await ip.verifier.verify(ip.mint("p5", { hostname: "evil.example.com" }), "signup", IP);
  await ip.verifier.verify("p3", "signup", IP);
  assert.ok(ip.logs.length >= 2);
  assert.equal(leaks(ip, "p3", "p5", IP, SECRET), null);
});

// ---- T14 R02, R14 -----------------------------------------------------------------------------------------------

test("T14 a score provider checks the D3 threshold; with no answer it runs provisional on the provider default, alerted", async () => {
  const s = setup({ provider: "recaptcha-v3" });
  await s.verifier.ready;
  assert.equal(s.verifier.provisional, true);
  assert.deepEqual(s.alerts.filter((a) => a.name === ALERTS.provisional).map((a) => a.minScore), [0.5]);
  assert.equal(await s.verifier.verify(s.mint("lo", { action: "signup", score: 0.4 }), "signup"), false);
  assert.equal(await s.verifier.verify(s.mint("eq", { action: "signup", score: 0.5 }), "signup"), true);
  assert.equal(await s.verifier.verify(s.mint("none", { action: "signup" }), "signup"), false);
  const d = setup({ provider: "recaptcha-v3", options: { minScore: 0.7 } });
  await d.verifier.ready;
  assert.equal(d.verifier.provisional, false);
  assert.equal(d.alerts.length, 0);
  assert.equal(await d.verifier.verify(d.mint("mid", { action: "signup", score: 0.6 }), "signup"), false);
  const t = setup();
  await t.verifier.ready;
  assert.equal(t.verifier.provisional, false);
  assert.throws(() => t.make({ provider: { name: "pow", verifyUrl: "https://pow.example.in/siteverify", tokenLifetimeSeconds: 120, scores: true } }), /minScore/);
  assert.throws(() => t.make({ provider: { name: "pow", verifyUrl: "http://pow.example.in/siteverify", tokenLifetimeSeconds: 120 } }), /https/);
  assert.throws(() => t.make({ minScore: 5 }), /minScore/);
});
