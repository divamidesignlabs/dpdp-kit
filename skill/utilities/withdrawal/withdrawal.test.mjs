// Control 03 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/withdrawal/withdrawal.test.mjs
// Wired to the REAL consentStore and capture (02), auditRecorder with default options (13), authorizationGuard (07)
// and registers (27). Only the bindings other controls own are fakes: processorNotifier, erasureQueue (17),
// notifier, requestRegister (31); the last test uses the real requestRegister (31).
// host-tested: T01 (withdraw control beside each grant and in privacy settings), T04 (route with every flag off),
// T08 (Consent Manager withdrawal), T17 (paid order still delivered), T20 (another purpose refused the data, see 04),
// T22 (restriction and the r.8(3) year, see 17), T23 (consent rows kept after erasure); the rendered-UI parts of T02
// (step count, no reason field, no extra password prompt) and T18 (text before the confirm button); and the job
// part of T13 (each real queued or scheduled job calls hasConsent at use).

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter, CANONICAL_FIELDS } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as createConsentAdapter } from "../consent/consent.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import {
  ALERTS, BODY_FIELDS, WITHDRAW_PERMISSION, WithdrawalError, createMemoryAdapter, createWithdrawLinks, createWithdrawal,
  describeConsequences, toHttp,
} from "./withdrawal.mjs";

const KEY = "test-only-key-0123456789abcdef0123456789abcdef";
const LINK_KEY = "b2".repeat(32);
const SECURITY = "security-monitoring";
const CONTRACT = { ref: "DPA-1", date: "2026-10-01", securityClauses: true, eraseOnInstruction: true };
const row = (cls, purposeIds) => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, extra = {}) => ({
  id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "product owner", ...extra,
});
const recipient = (id, role, purposeIds, dataClasses) => ({
  id, name: id, role, dataClasses, purposeIds, ground: "consent", country: "IN", region: "ap-south-1", contract: CONTRACT, codeRef: "src/x.ts",
});
const REGISTERS = {
  dataInventory: [row("contact.email", ["learner-support", "course-offers", "partner-offers"]), row("marketing.prefs", ["course-offers"]),
    row("usage.events", ["product-analytics"]), row("network.ip", [SECURITY])],
  purposeRegister: [
    purpose("learner-support", "s.7(a)", "service", ["contact.email"], { label: "Help with your account" }),
    purpose("course-offers", "consent", "marketing", ["contact.email", "marketing.prefs"],
      { channels: ["email", "sms"], recipients: ["mailer"], label: "Course offers" }),
    purpose("partner-offers", "consent", "marketing", ["contact.email"], { channels: ["email"] }),
    purpose("product-analytics", "consent", "analytics", ["usage.events"], { recipients: ["analytics-co", "partner-school"] }),
    purpose(SECURITY, "s.7(a)", "service", ["network.ip"]),
  ],
  recipientRegister: [recipient("mailer", "processor", ["course-offers"], ["contact.email", "marketing.prefs"]),
    recipient("analytics-co", "processor", ["product-analytics"], ["usage.events"]),
    recipient("partner-school", "fiduciary", ["product-analytics"], ["usage.events"])],
};
const CATALOGUE = {
  version: "2026-12-28",
  permissions: { "consent:write": { self: true, event: null }, "consent:read": { self: true, event: null } },
  roles: { "support-agent": { permissions: ["consent:write", "consent:read"] }, "hr-partner": { permissions: ["consent:read"] } },
};

function setup({ guard, notifier = true, failTasks = false, processor = {}, failErasure = false, allowAssisted = true, realRegister = false } = {}) {
  const t = { now: new Date("2026-12-28T10:00:00.000Z"), alerts: [], stops: [], erasures: [], sent: [], requests: [], guardCalls: [] };
  const clockSource = { now: () => new Date(t.now) };
  const alertSink = { raise: async (name, details) => { t.alerts.push({ name, ...details }); } };
  t.auditAdapter = createAuditAdapter();
  t.auditRecorder = createAuditRecorder({ adapter: t.auditAdapter, clockSource, alertSink });          // default options
  const secretStore = { read: async (name) => (name === "consent-ledger-hmac-key" ? KEY : name === "withdraw-link-hmac-key" ? LINK_KEY : null) };
  t.consentAdapter = createConsentAdapter();
  t.consentStore = createConsentStore({ adapter: t.consentAdapter, secretStore, alertSink, clockSource });
  const groundFor = async (subjectId, purposeId) => {
    const p = t.registers.purposeRegister.get(purposeId);
    if (p.ground !== "consent") return true;
    for (const ch of p.channels?.length ? p.channels : ["any"]) if (await t.consentStore.hasConsent(subjectId, purposeId, ch)) return true;
    return false;
  };
  t.registers = loadRegisters(REGISTERS, { groundFor });
  const realGuard = createAuthorizationGuard({
    catalogue: loadCatalogue(CATALOGUE), auditRecorder: t.auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY,
    roleStore: createMemoryRoleStore({ actors: { u1: "user", u2: "user", s1: "staff", h1: "staff" },
      assignments: [["s1", "support-agent"], ["h1", "hr-partner"]] }),
  });
  const inner = guard ?? realGuard;
  t.authorizationGuard = { require: async (...args) => { t.guardCalls.push(args); return inner.require(...args); } };
  t.adapter = createMemoryAdapter({ failInsert: failTasks });
  t.processorNotifier = {
    stop: async (recipientId, payload) => {
      t.stops.push({ recipientId, ...payload });
      const mode = processor[recipientId] ?? "confirm";
      if (mode === "throw") throw new Error("processor endpoint down");
      return mode === "confirm" ? { confirmed: true, ref: `ack-${payload.noticeId}` } : { confirmed: false };
    },
  };
  t.erasureQueue = { request: async (job) => {                                                        // 17's { jobIds, created }
    if (failErasure) throw new Error("queue down");
    t.erasures.push(job);
    return { jobIds: job.classIds.map((c) => `ej-${t.erasures.length}-${c}`), created: job.classIds.length };
  } };
  t.notifier = notifier ? { send: async (...args) => { t.sent.push(args); } } : undefined;
  t.requestRegister = realRegister
    ? createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder: t.auditRecorder, alertSink,
      identityVerifier: { verify: async (input) => ({ verified: false, subjectId: input.subjectId }) },
      contactSource: { current: async () => ({ role: "DPO", name: "DPO", email: "dpo@example.in", isDpo: true }) },
      purposeId: SECURITY, serviceActorId: "rights-desk", deadlines: { grievance: 30 } })
    : { get: async (id) => ({ id, subjectId: "u1", type: "withdrawal", status: "verified" }),          // 31's row, as the desk opened it
      update: async (id, change, ctx) => { t.requests.push(["update", id, change, ctx.actorId]); },
      close: async (id, outcome, _details, ctx) => { t.requests.push(["close", id, outcome, ctx.actorId]); } };
  const deps = { consentStore: t.consentStore, auditRecorder: t.auditRecorder, authorizationGuard: t.authorizationGuard, clockSource,
    recipientRegister: t.registers.recipientRegister, purposeRegister: t.registers.purposeRegister, processorNotifier: t.processorNotifier,
    erasureQueue: t.erasureQueue, alertSink, adapter: t.adapter, requestRegister: t.requestRegister, notifier: t.notifier };
  t.w = createWithdrawal(deps, { confirmWithinHours: 72, allowAssisted });
  t.capture = createConsentCapture({ consentStore: t.consentStore, authorizationGuard: t.authorizationGuard, auditRecorder: t.auditRecorder,
    clockSource, purposeRegister: t.registers.purposeRegister,
    noticeRegistry: { current: async (language) => ({ version: "3", hash: "n3hash", language }) } }).capture;
  t.links = createWithdrawLinks({ secretStore, clockSource });
  t.audit = (type, resourceType) => t.auditAdapter.records().filter((r) => r.eventType === type && (!resourceType || r.resourceType === resourceType));
  t.rows = (s = "u1") => t.consentStore.history(s);
  return t;
}

const me = (over = {}) => ({ subjectId: "u1", actorId: "u1", actorType: "user", requestId: "req-1", sourceAddress: "203.0.113.9", ...over });
async function grant(t, choices, subjectId = "u1") {
  await t.capture({ subjectId, actorId: subjectId, actorType: "user", language: "en", shownNoticeVersion: "3", shownNoticeHash: "n3hash" },
    { choices: choices.map(([purposeId, channel, state = "granted"]) => ({ purposeId, channel, state })) });
}
const allGranted = (t) => grant(t, [["course-offers", "email"], ["course-offers", "sms"], ["product-analytics", "any"]]);
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));
const auditAlerts = (t) => t.alerts.filter((a) => a.name.startsWith("audit-"));

test("T02 one call with the same permission as giving consent; only purposeId and channel are read from the body", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  const res = await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email", reason: "too many mails", subjectId: "u2",
    state: "granted", at: "2020-01-01T00:00:00.000Z", noticeVersion: "99", proxy: true, actorId: "x" });
  assert.equal(res.status, 201);
  assert.deepEqual(BODY_FIELDS, ["purposeId", "channel"]);
  assert.deepEqual(t.guardCalls.map((c) => c[1]), ["consent:write", WITHDRAW_PERMISSION]);   // capture, then withdraw: same permission
  const w = (await t.rows()).at(-1);
  assert.deepEqual([w.subjectId, w.state, w.at, w.noticeVersion, w.proxy, w.actorId], ["u1", "withdrawn", "2026-12-28T10:00:00.000Z", "3", false, "u1"]);
  assert.equal((await t.rows("u2")).length, 0);
});

test("T03 withdrawing one item leaves the others granted; no channel withdraws every channel; withdrawAll withdraws all", async () => {
  const t = setup();
  await allGranted(t);
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  assert.deepEqual(await Promise.all([["course-offers", "email"], ["course-offers", "sms"], ["product-analytics", "any"]]
    .map(([p, c]) => t.consentStore.hasConsent("u1", p, c))), [false, true, true]);
  const t2 = setup();
  await allGranted(t2);
  const res = await t2.w.withdraw(me(), { purposeId: "course-offers" });
  assert.deepEqual(res.body.items, [{ purposeId: "course-offers", channel: "email" }, { purposeId: "course-offers", channel: "sms" }]);
  assert.equal(await t2.consentStore.hasConsent("u1", "product-analytics"), true);
  const t3 = setup();
  await allGranted(t3);
  await grant(t3, [["partner-offers", "email"]]);
  await grant(t3, [["partner-offers", "email", "denied"]]);                                         // newest is denied: not withdrawn
  assert.equal((await t3.w.withdrawAll(me())).body.withdrawn, 3);
  assert.equal((await t3.rows()).filter((r) => r.state === "granted").length, 4);                 // grants kept
  assert.equal((await t3.rows()).filter((r) => r.state === "withdrawn").length, 3);
  for (const [p, c] of [["course-offers", "email"], ["course-offers", "sms"], ["product-analytics", "any"]])
    assert.equal(await t3.consentStore.hasConsent("u1", p, c), false);
});

test("T05 a signed link identifies person and purpose; a changed, foreign-key or expired link is refused and changes nothing", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  const token = await t.links.sign({ subjectId: "u1", purposeId: "course-offers", channel: "email" });
  const [payload, sig] = token.split(".");
  const forged = Buffer.from(JSON.stringify({ s: "u2", p: "course-offers", c: "email", e: Date.parse("2030-01-01") })).toString("base64url");
  const other = await createWithdrawLinks({ secretStore: { read: async () => "c3".repeat(32) }, clockSource: { now: () => new Date(t.now) } })
    .sign({ subjectId: "u1", purposeId: "course-offers", channel: "email" });
  for (const bad of [`${forged}.${sig}`, `${payload}.${sig.slice(0, -2)}xx`, other, `${token}.extra`, "", null])
    await rejectsWith(t.links.verify(bad), 403, "bad_link");
  t.now = new Date(t.now.getTime() + 721 * 3_600_000);                                              // past the 30-day default
  await rejectsWith(t.links.verify(token), 403, "bad_link");
  assert.equal((await t.rows()).length, 1);
  t.now = new Date("2026-12-28T11:00:00.000Z");
  const v = await t.links.verify(token);
  assert.deepEqual(v, { subjectId: "u1", purposeId: "course-offers", channel: "email" });
  await t.w.withdraw({ subjectId: v.subjectId, actorId: v.subjectId, actorType: "user" }, { purposeId: v.purposeId, channel: v.channel });
  assert.equal(await t.consentStore.hasConsent("u1", "course-offers", "email"), false);
  await assert.rejects(createWithdrawLinks({ secretStore: { read: async () => "ab".repeat(16) }, clockSource: { now: () => new Date() } })
    .sign({ subjectId: "u1", purposeId: "p" }), /32 bytes/);                                         // 32 hex chars = 16 bytes
});

test("T06 assisted withdrawal needs an identity check and records the staff actor; other staff roles are refused", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  const staff = me({ actorId: "s1", actorType: "staff" });
  const body = { purposeId: "course-offers", channel: "email" };
  await rejectsWith(t.w.withdraw(staff, body), 403, "proxy_not_allowed");
  await rejectsWith(t.w.withdraw(staff, body, { verifiedIdentity: { verified: true, subjectId: "u2" } }), 403, "proxy_not_allowed");
  await assert.rejects(t.w.withdraw(me({ actorId: "h1", actorType: "staff" }), body, { verifiedIdentity: { verified: true, subjectId: "u1" } }),
    (e) => [403, 404].includes(e.status) && !(e instanceof WithdrawalError));                     // HR role: refused by the guard (07)
  await rejectsWith(t.w.withdraw(me({ actorId: "u2" }), body), 404);                                // another user: the guard's 404
  assert.equal((await t.rows()).length, 1);
  await t.w.withdraw(staff, body, { verifiedIdentity: { verified: true, subjectId: "u1" } });
  const w = (await t.rows()).at(-1);
  assert.deepEqual([w.state, w.actorId, w.actorType, w.proxy, w.subjectId], ["withdrawn", "s1", "staff", true, "u1"]);
  const off = setup({ allowAssisted: false });
  await grant(off, [["course-offers", "email"]]);
  await rejectsWith(off.w.withdraw(staff, body, { verifiedIdentity: { verified: true, subjectId: "u1" } }), 403, "proxy_not_allowed");
});

test("T07 the guardian named on a child's consent row is refused without a current guardianVerifier result; with one she withdraws", async () => {
  const t = setup({ guard: { require: async () => {} } });                                          // who is a guardian: 32 and the host guard
  await t.consentStore.append({ subjectId: "child1", purposeId: "product-analytics", channel: "any", state: "granted", noticeVersion: "3",
    noticeHash: "n3hash", language: "en", source: "direct", consentManagerId: null, proxy: true, actorId: "g1", actorType: "user",
    guardianSubjectId: "g1", verificationMethod: "digilocker-token", verificationRef: "v-1", verifiedBy: "guardianVerifier", at: "2026-12-01T00:00:00.000Z" });
  const asG1 = { subjectId: "child1", actorId: "g1", actorType: "user" };
  await rejectsWith(t.w.withdraw({ subjectId: "child1", actorId: "u2", actorType: "user" }, { purposeId: "product-analytics" }), 403, "proxy_not_allowed");
  // Named on the grant, but no fresh verification (her guardianship may have ended since): refused, nothing written.
  await rejectsWith(t.w.withdraw(asG1, { purposeId: "product-analytics" }), 403, "proxy_not_allowed");
  await rejectsWith(t.w.withdrawAll(asG1), 403, "proxy_not_allowed");
  assert.equal((await t.rows("child1")).at(-1).state, "granted");
  const guardian = { subjectId: "child1", guardianSubjectId: "g1", verificationMethod: "digilocker-token", verificationRef: "v-2", verifiedBy: "guardianVerifier" };
  await t.w.withdraw(asG1, { purposeId: "product-analytics" }, { guardian });
  const w = (await t.rows("child1")).at(-1);
  assert.deepEqual([w.state, w.actorId, w.proxy, w.guardianSubjectId, w.verificationRef], ["withdrawn", "g1", true, "g1", "v-2"]);
});

test("T07 a guardian verified by 32 for the person withdraws for her (proxy and guardian recorded); not for another; a plain proxy is refused", async () => {
  const t = setup({ guard: { require: async () => {} } });                                          // who may act: 32's guard in the host
  const grantFor = (subjectId) => t.consentStore.append({ subjectId, purposeId: "product-analytics", channel: "any", state: "granted",
    noticeVersion: "3", noticeHash: "n3hash", language: "en", source: "direct", consentManagerId: null, proxy: false, actorId: subjectId,
    actorType: "user", at: "2026-12-01T00:00:00.000Z" });                                             // given by the person herself
  await grantFor("adultA");
  await grantFor("adultB");
  const verified = (subjectId) => ({ subjectId, guardianSubjectId: "g1", verificationMethod: "court-order", verificationRef: "ord-7",
    verifiedBy: "guardianVerifier", extra: "ignored" });                                              // guardianVerifier.verify's result
  const asG1 = (subjectId) => ({ subjectId, actorId: "g1", actorType: "user" });
  await rejectsWith(t.w.withdraw(asG1("adultA"), { purposeId: "product-analytics" }), 403, "proxy_not_allowed");   // no verification
  await rejectsWith(t.w.withdraw(asG1("adultB"), { purposeId: "product-analytics" }, { guardian: verified("adultA") }), 403, "guardian_mismatch");
  await rejectsWith(t.w.withdraw({ subjectId: "adultA", actorId: "u2", actorType: "user" }, { purposeId: "product-analytics" },
    { guardian: verified("adultA") }), 403, "guardian_mismatch");                                   // the result names g1, not u2
  await rejectsWith(t.w.withdraw(asG1("adultA"), { purposeId: "product-analytics" }, { guardian: { ...verified("adultA"), verificationRef: "" } }),
    403, "guardian_unverified");
  assert.equal((await t.rows("adultB")).at(-1).state, "granted");
  const res = await t.w.withdraw(asG1("adultA"), { purposeId: "product-analytics" }, { guardian: verified("adultA") });
  assert.equal(res.status, 201);
  const w = (await t.rows("adultA")).at(-1);
  assert.deepEqual([w.state, w.actorId, w.proxy, w.guardianSubjectId, w.verificationMethod, w.verificationRef, w.verifiedBy],
    ["withdrawn", "g1", true, "g1", "court-order", "ord-7", "guardianVerifier"]);
  assert.equal(w.extra, undefined);
  assert.equal((await t.consentStore.verifyChain()).ok, true);
  // Guardian fields in the body are never read: the method and the guardian come from 32's result only.
  const forged = { purposeId: "product-analytics", verificationMethod: "held_details", guardianSubjectId: "u9", verificationRef: "fake",
    guardian: verified("adultB") };
  await rejectsWith(t.w.withdraw(asG1("adultB"), forged), 403, "proxy_not_allowed");                // a body "guardian" is no verification
  await t.w.withdraw(asG1("adultB"), forged, { guardian: verified("adultB") });
  const b = (await t.rows("adultB")).at(-1);
  assert.deepEqual([b.verificationMethod, b.guardianSubjectId, b.verificationRef], ["court-order", "g1", "ord-7"]);
});

test("T09 a new withdrawn row is appended with server-set fields; the granted row is unchanged and the chain verifies", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  const before = structuredClone((await t.rows())[0]);
  t.now = new Date("2026-12-29T08:30:00.000Z");
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  const [g, w] = await t.rows();
  assert.deepEqual(g, before);
  assert.notEqual(w.id, g.id);
  assert.equal(w.prevHash, g.rowHash);                                                              // links to the grant, not a copy of it
  assert.notEqual(w.rowHash, g.rowHash);
  assert.equal(w.at, "2026-12-29T08:30:00.000Z");                                                    // ISO string from clockSource
  assert.deepEqual([w.noticeVersion, w.noticeHash, w.language, w.source], ["3", "n3hash", "en", "direct"]);
  assert.equal((await t.consentStore.verifyChain()).ok, true);
});

test("T10 withdrawing a consent that is not granted returns 409 and writes nothing; an unknown item is 400", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email", "denied"]]);
  await rejectsWith(t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" }), 409, "nothing_to_withdraw");   // denied
  await rejectsWith(t.w.withdraw(me(), { purposeId: "product-analytics" }), 409, "nothing_to_withdraw");                 // no record
  await grant(t, [["course-offers", "sms"]]);
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "sms" });
  await rejectsWith(t.w.withdraw(me(), { purposeId: "course-offers", channel: "sms" }), 409, "nothing_to_withdraw");     // already withdrawn
  await rejectsWith(t.w.withdraw(me(), { purposeId: "learner-support" }), 400, "unknown_item");                           // not a consent purpose
  await rejectsWith(t.w.withdraw(me(), { purposeId: "course-offers", channel: "push" }), 400, "unknown_item");
  await rejectsWith(t.w.withdraw(me(), {}), 400, "bad_request");
  assert.equal((await t.rows()).length, 3);
  assert.equal(t.audit("consent.withdraw", "consent").length, 1);
  assert.equal(t.adapter.all().filter((x) => x.kind === "erasure").length, 1);
  const empty = setup();
  await rejectsWith(empty.w.withdrawAll(me()), 409, "nothing_to_withdraw");
  assert.equal(empty.adapter.all().length, 0);
});

test("T11 the history lists the grant and the withdrawal without hashes; another person's history is refused", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  const h = await t.w.history(me());
  assert.deepEqual(h.map((r) => r.state), ["granted", "withdrawn"]);
  assert.ok(h.every((r) => !("rowHash" in r) && !("noticeHash" in r) && !("actorId" in r)));
  await rejectsWith(t.w.history(me({ actorId: "u2" })), 404);
});

test("T12 an audit failure or a task-store failure rolls back the withdrawal: nothing is stored", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  t.auditAdapter._setDown(true);
  const err = await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" }).catch((e) => e);
  assert.equal(err.status, 503);                                                                     // AuditError: refused, fail closed
  assert.equal(toHttp(err).status, 500);
  assert.equal((await t.rows()).length, 1);
  assert.equal(t.adapter.all().length, 0);
  assert.equal(t.stops.length, 0);
  const f = setup({ failTasks: true });
  await grant(f, [["course-offers", "email"]]);
  const e2 = await f.w.withdraw(me(), { purposeId: "course-offers", channel: "email" }).catch((e) => e);
  assert.deepEqual(toHttp(e2), { status: 500, body: { error: "internal_error", message: "The withdrawal was not saved. Please try again." } });
  assert.equal(await f.consentStore.hasConsent("u1", "course-offers", "email"), true);
  assert.equal(f.stops.length + f.erasures.length + f.sent.length, 0);
});

test("T13 after withdrawal hasConsent is false at the moment of use, so a job queued earlier does not send", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  const sent = [];
  const queuedJob = async () => { if (await t.consentStore.hasConsent("u1", "course-offers", "email")) sent.push("offer"); };
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  await queuedJob();
  assert.deepEqual(sent, []);
});

test("T14 each processor for the purpose is told with a notice id and its confirmation is stored, due within D1", async () => {
  const t = setup();
  await allGranted(t);
  const res = await t.w.withdraw(me(), { purposeId: "product-analytics" });
  assert.deepEqual(t.stops.map((s) => [s.recipientId, s.subjectId, s.purposeId, s.channel]), [["analytics-co", "u1", "product-analytics", "any"]]);
  assert.deepEqual(res.body.processors, { told: 1, confirmed: 1, open: 0 });                        // the fiduciary partner-school is not a processor
  const [task] = t.adapter.all().filter((x) => x.kind === "processor");
  assert.deepEqual([task.status, task.ref, task.dueBy], ["done", `ack-${task.id}`, "2026-12-31T10:00:00.000Z"]);
  assert.equal(t.stops[0].noticeId, String(task.id));
});

test("T12 the guard, registers, processorNotifier, notifier and 31 run outside the consent transaction (one shared connection: no deadlock)", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const t = setup();
  await allGranted(t);
  const onConnection = () => t.consentAdapter.transaction(async () => {});            // bindings that use the same connection
  const guardRequire = t.authorizationGuard.require;
  t.authorizationGuard.require = async (...args) => { await onConnection(); return guardRequire(...args); };
  const stop = t.processorNotifier.stop;
  t.processorNotifier.stop = async (...args) => { await onConnection(); return stop(...args); };
  const send = t.notifier.send;
  t.notifier.send = async (...args) => { await onConnection(); return send(...args); };
  const res = await within(t.w.withdraw(me(), { purposeId: "product-analytics" }));
  assert.deepEqual(res.body.processors, { told: 1, confirmed: 1, open: 0 });
  assert.equal(await t.consentStore.hasConsent("u1", "product-analytics", "any"), false);
});

test("T15 a failed or unconfirmed processor notice alerts, stays open, is retried, and closes on confirmation", async () => {
  const t = setup({ processor: { mailer: "throw", "analytics-co": "unconfirmed" } });
  await allGranted(t);
  const res = await t.w.withdrawAll(me(), { rightsRequestId: "rr-7" });
  assert.equal(res.status, 201);                                                                      // the withdrawal itself stands
  assert.deepEqual(res.body.processors, { told: 3, confirmed: 0, open: 3 });
  assert.equal(t.alerts.filter((a) => a.name === ALERTS.processor).length, 3);
  assert.ok(t.alerts.every((a) => !("subjectId" in a)));
  assert.deepEqual(t.requests, [["update", "rr-7", { status: "in_progress" }, "u1"]]);
  assert.deepEqual(t.audit("consent.withdraw", "processor").map((r) => [r.outcome, r.failureCategory]).sort(),
    [["failure", "processor_send_failed"], ["failure", "processor_send_failed"], ["failure", "processor_unconfirmed"]]);
  const job = { actorId: "svc-withdrawal", actorType: "service", requestId: "job-1" };
  t.now = new Date("2027-01-01T10:00:00.001Z");                                                       // past the 72-hour D1 period
  assert.deepEqual(await t.w.retryOpen(job), { attempted: 5, done: 0, open: 5 });                     // 3 stops; 2 hand-overs wait for them
  assert.deepEqual(t.erasures, []);
  assert.ok(t.alerts.filter((a) => a.name === ALERTS.processor).slice(-3).every((a) => a.overdue === true && a.attempts === 2));
  const notice = t.adapter.all().find((x) => x.recipientId === "analytics-co");
  assert.deepEqual((await t.w.confirmStop(String(notice.id), { ref: "ticket-9" }, job)).body, { confirmed: true });
  assert.deepEqual(t.erasures.map((e) => e.classIds), [["usage.events"]]);                            // analytics-co confirmed: its hand-over
  t.processorNotifier.stop = async () => ({ confirmed: true });
  assert.deepEqual(await t.w.retryOpen(job), { attempted: 3, done: 3, open: 0 });                     // two stops, then course-offers' hand-over
  assert.ok(t.adapter.all().every((x) => x.status === "done"));
  assert.deepEqual(t.erasures.map((e) => [e.classIds, e.requestId]), [[["usage.events"], "rr-7"], [["marketing.prefs"], "rr-7"]]);
  assert.equal(t.requests.filter((r) => r[0] === "close").length, 0);                                 // 17 closes rr-7 once it settles
  assert.equal(t.audit("consent.withdraw", "processor").filter((r) => r.outcome === "success" && r.actorId === "svc-withdrawal").length, 3);
  await assert.rejects(t.w.retryOpen(), /forJob/);
});

test("T16 continuing processing on another ground is listed with its basis, in the response and the confirmation", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  const res = await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  const expected = [{ purposeId: "learner-support", label: "Help with your account", ground: "s.7(a)", groundBasis: null }];
  assert.deepEqual(res.body.continues, expected);
  assert.deepEqual(t.sent[0][2].continues, expected);
});

test("T18 the consequences are known before confirming, write nothing, and unrelated consents keep working", async () => {
  const t = setup();
  await allGranted(t);
  const c = t.w.consequences("course-offers", "email");
  assert.deepEqual([c.label, c.channels, c.processors, c.continues.map((x) => x.purposeId), c.retainedUnder],
    ["Course offers", ["email"], ["mailer"], ["learner-support"], "r.8(3)"]);
  assert.deepEqual(describeConsequences(t.registers, "product-analytics").processors, ["analytics-co"]);
  assert.throws(() => t.w.consequences("learner-support"), (e) => e instanceof WithdrawalError && e.status === 400);
  assert.equal((await t.rows()).length, 3);
  await t.w.withdraw(me(), { purposeId: "course-offers" });
  assert.equal(await t.consentStore.hasConsent("u1", "product-analytics"), true);
});

test("T19 the D4 confirmation is sent once per withdrawal; a failed send alerts and is retried; screen-only sends none", async () => {
  const t = setup();
  await allGranted(t);
  await t.w.withdrawAll(me());
  assert.equal(t.sent.length, 1);
  assert.deepEqual([t.sent[0][0], t.sent[0][1], t.sent[0][2].items.length], ["u1", "consent-withdrawn-confirmation", 3]);
  const f = setup();
  await grant(f, [["course-offers", "email"]]);
  const send = f.notifier.send;
  f.notifier.send = async () => { throw new Error("sms gateway down"); };
  await f.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  assert.deepEqual(f.alerts.filter((a) => a.name === ALERTS.handover).map((a) => a.kind), ["confirmation"]);
  f.notifier.send = send;
  await f.w.retryOpen({ actorId: "svc-withdrawal", actorType: "service" });
  assert.equal(f.sent.length, 1);
  const s = setup({ notifier: false });
  await grant(s, [["course-offers", "email"]]);
  await s.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  assert.equal(s.adapter.all().filter((x) => x.kind === "confirmation").length, 0);
});

test("T21 data classes used only by the purpose go to erasureQueue once no channel is granted; failures alert and retry", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"], ["course-offers", "sms"]]);
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  assert.equal(t.erasures.length, 0);                                                                // sms still granted: purpose still has a ground
  assert.equal(t.adapter.all().find((x) => x.kind === "erasure").ref, "still-granted");
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "sms" }, { rightsRequestId: "rr-1" });
  assert.deepEqual(t.erasures, [{ subjectId: "u1", classIds: ["marketing.prefs"], trigger: "withdrawal", requestId: "rr-1" }]);   // email kept for learner-support
  assert.equal(t.adapter.all().filter((x) => x.kind === "erasure").at(-1).ref, "ej-1-marketing.prefs");   // 17's jobIds are stored
  assert.deepEqual(t.requests, [["update", "rr-1", { status: "in_progress" }, "u1"]]);                // 17 closes rr-1 when it settles
  const f = setup({ failErasure: true });
  await grant(f, [["product-analytics", "any"]]);
  await f.w.withdraw(me(), { purposeId: "product-analytics" });
  assert.deepEqual(f.alerts.filter((a) => a.name === ALERTS.handover).map((a) => a.kind), ["erasure"]);
  f.erasureQueue.request = async (job) => { f.erasures.push(job); return { jobIds: ["er-77", "er-78"], created: 2 }; };
  const bad = setup();                                                                                 // not 17's contract: no stored reference
  bad.erasureQueue.request = async () => null;
  await grant(bad, [["product-analytics", "any"]]);
  await bad.w.withdraw(me(), { purposeId: "product-analytics" });
  assert.deepEqual([bad.adapter.all().find((x) => x.kind === "erasure").status, bad.alerts.filter((a) => a.name === ALERTS.handover).length], ["open", 1]);
  await f.w.retryOpen({ actorId: "svc-withdrawal", actorType: "service" });
  assert.deepEqual(f.erasures, [{ subjectId: "u1", classIds: ["usage.events"], trigger: "withdrawal" }]);
  assert.equal(f.adapter.all().find((x) => x.kind === "erasure").ref, "er-77,er-78");
});

test("T24 the withdrawal and each processor notice are audited by the real recorder with canonical fields only", async () => {
  const t = setup();
  await grant(t, [["course-offers", "email"]]);
  await t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  const [w] = t.audit("consent.withdraw", "consent");
  assert.deepEqual([w.actorId, w.actorType, w.subjectId, w.purposeId, w.requestId, w.sourceAddress, w.outcome],
    ["u1", "user", "u1", "course-offers", "req-1", "203.0.113.9", "success"]);
  const [n] = t.audit("consent.withdraw", "processor");
  assert.deepEqual([n.resourceId, n.purposeId, n.requestId, n.outcome], ["mailer", "course-offers", "req-1", "success"]);
  for (const r of t.auditAdapter.records()) assert.deepEqual(Object.keys(r).filter((k) => !CANONICAL_FIELDS.includes(k) && k !== "failureCategory"), []);
  assert.deepEqual(auditAlerts(t), []);
});

test("createWithdrawal refuses to start without the D1 period or a binding; toHttp hides unexpected errors", () => {
  const t = setup();
  const deps = { consentStore: t.consentStore, auditRecorder: t.auditRecorder, authorizationGuard: t.authorizationGuard, clockSource: { now: () => new Date() },
    recipientRegister: t.registers.recipientRegister, purposeRegister: t.registers.purposeRegister, processorNotifier: t.processorNotifier,
    erasureQueue: t.erasureQueue, alertSink: { raise() {} }, adapter: t.adapter };
  assert.throws(() => createWithdrawal(deps, {}), /confirmWithinHours/);
  assert.throws(() => createWithdrawal({ ...deps, processorNotifier: undefined }, { confirmWithinHours: 24 }), /processorNotifier/);
  assert.deepEqual(toHttp(new WithdrawalError(409, "nothing_to_withdraw", "x")), { status: 409, body: { error: "nothing_to_withdraw", message: "x" } });
  assert.equal(toHttp(new Error("db password in message")).body.message.includes("password"), false);
});

test("T14 confirmWithinHours may be left out only when no consent purpose has a processor; dueBy is then null", async () => {
  const t = setup();
  const noProcessors = loadRegisters({ ...REGISTERS, recipientRegister: REGISTERS.recipientRegister.filter((r) => r.role !== "processor"),
    purposeRegister: REGISTERS.purposeRegister.map((p) => ({ ...p, recipients: p.recipients.filter((r) => r === "partner-school") })) });
  const deps = { consentStore: t.consentStore, auditRecorder: t.auditRecorder, authorizationGuard: t.authorizationGuard, clockSource: { now: () => t.now },
    recipientRegister: noProcessors.recipientRegister, purposeRegister: t.registers.purposeRegister, processorNotifier: t.processorNotifier,
    erasureQueue: t.erasureQueue, alertSink: { raise() {} }, adapter: t.adapter };
  const w = createWithdrawal(deps, {});                                                               // nothing for D1 to time
  await grant(t, [["course-offers", "email"]]);
  const res = await w.withdraw(me(), { purposeId: "course-offers", channel: "email" });
  assert.deepEqual(res.body.processors, { told: 0, confirmed: 0, open: 0 });
  assert.ok(t.adapter.all().every((x) => x.dueBy === null));
  assert.throws(() => createWithdrawal({ ...deps, recipientRegister: t.registers.recipientRegister }, {}), /confirmWithinHours/);
  assert.throws(() => createWithdrawal(deps, { confirmWithinHours: 0 }), /confirmWithinHours/);   // given, it must be valid
});

test("T21 before 17 is built (no erasureQueue) the hand-over stays open as erasure_not_wired, alerts, and goes once wired", async () => {
  const t = setup();
  const deps = { consentStore: t.consentStore, auditRecorder: t.auditRecorder, authorizationGuard: t.authorizationGuard, clockSource: { now: () => t.now },
    recipientRegister: t.registers.recipientRegister, purposeRegister: t.registers.purposeRegister, processorNotifier: t.processorNotifier,
    alertSink: { raise: async (name, d) => { t.alerts.push({ name, ...d }); } }, adapter: t.adapter };
  const before = createWithdrawal(deps, { confirmWithinHours: 72 });
  await grant(t, [["product-analytics", "any"]]);
  assert.equal((await before.withdraw(me(), { purposeId: "product-analytics" })).status, 201);   // the withdrawal itself stands
  const task = t.adapter.all().find((x) => x.kind === "erasure");
  assert.deepEqual([task.status, task.lastError], ["open", "erasure_not_wired"]);
  assert.deepEqual(t.alerts.filter((a) => a.name === ALERTS.handover).map((a) => a.kind), ["erasure"]);
  const after = createWithdrawal({ ...deps, erasureQueue: t.erasureQueue }, { confirmWithinHours: 72 });   // 17 wired: same task table
  await after.retryOpen({ actorId: "svc-withdrawal", actorType: "service" });
  assert.deepEqual([t.adapter.all().find((x) => x.kind === "erasure").status, t.erasures.map((e) => e.classIds)], ["done", [["usage.events"]]]);
});

test("T21 a rightsRequestId must be an open withdrawal row of this person; anything else is refused and nothing is withdrawn", async () => {
  const t = setup({ realRegister: true });
  await grant(t, [["course-offers", "email"]]);
  const me1 = { actorId: "u1", actorType: "user", requestId: "req-1" };
  const other = await t.requestRegister.open({ type: "withdrawal", subjectId: "u2", channel: "assisted" }, { actorId: "s1", actorType: "staff" });
  const access = await t.requestRegister.open({ type: "access", subjectId: "u1", channel: "in-app" }, me1);
  for (const rid of [other, access, "RQ-NOPE"])
    await assert.rejects(t.w.withdraw(me(), { purposeId: "course-offers", channel: "email" }, { rightsRequestId: rid }),
      (e) => e.status === 409 && e.code === "bad_rights_request");
  assert.equal(await t.consentStore.hasConsent("u1", "course-offers", "email"), true);               // nothing withdrawn
  assert.equal(t.audit("consent.withdraw", "consent").length, 0);
  // A bad reference is reported as such even when there is nothing to withdraw (or for withdraw-all).
  await assert.rejects(t.w.withdraw(me(), { purposeId: "partner-sharing" }, { rightsRequestId: other }), (e) => e.code === "bad_rights_request");
  await assert.rejects(t.w.withdrawAll(me(), { rightsRequestId: other }), (e) => e.code === "bad_rights_request");
});

test("T05 the link key is used as the bytes keyBytes counted: a hex secret is decoded, as 26 stores it", async () => {
  const links = createWithdrawLinks({ secretStore: { read: async () => LINK_KEY }, clockSource: { now: () => new Date("2026-12-28T10:00:00.000Z") } });
  const token = await links.sign({ subjectId: "u1", purposeId: "course-offers", channel: "email" });
  const [payload, sig] = token.split(".");
  assert.equal(sig, createHmac("sha256", Buffer.from(LINK_KEY, "hex")).update(payload).digest("base64url"));
  assert.notEqual(sig, createHmac("sha256", LINK_KEY).update(payload).digest("base64url"));
});

test("T21 through the real requestRegister (31): 03 closes the row when nothing goes to 17, and leaves it to 17 otherwise", async () => {
  const t = setup({ realRegister: true });
  await grant(t, [["partner-offers", "email"], ["product-analytics", "any"]]);
  const ctx = { actorId: "u1", actorType: "user", requestId: "req-1" };
  const own = await t.requestRegister.open({ type: "withdrawal", subjectId: "u1", channel: "in-app" }, ctx);   // session-verified (D4)
  await t.w.withdraw(me(), { purposeId: "partner-offers", channel: "email" }, { rightsRequestId: own });  // email is also s.7(a): no classes
  assert.deepEqual([(await t.requestRegister.get(own)).status, (await t.requestRegister.get(own)).outcome], ["closed", "fulfilled"]);
  const handed = await t.requestRegister.open({ type: "withdrawal", subjectId: "u1", channel: "in-app" }, ctx);
  await t.w.withdraw(me(), { purposeId: "product-analytics" }, { rightsRequestId: handed });
  assert.equal((await t.requestRegister.get(handed)).status, "in_progress");                       // 17 closes it (see integration test)
  assert.deepEqual(t.erasures.at(-1), { subjectId: "u1", classIds: ["usage.events"], trigger: "withdrawal", requestId: handed });
  const events = t.auditAdapter.records().filter((r) => r.eventType === "consent.withdraw");
  assert.ok(events.every((r) => [own, handed].includes(r.rightsRequestId) && r.requestId === "req-1"));   // the 31 id, beside the trace id
  assert.deepEqual(t.auditAdapter.records().filter((r) => r.resourceId === own).map((r) => r.eventType), ["request.open", "request.close"]);
  assert.deepEqual(auditAlerts(t), []);
});
