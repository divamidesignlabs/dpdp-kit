// Kit-level test: the fifteen utilities wired together with their DEFAULT options and no adapter, wrapper or second
// recorder in between, as a host app would wire them. Each utility's own tests prove its control; this file proves
// that their contracts fit (purposeId on every event, role fields, D2 failure modes, list events, types of calls,
// for batch 2: the 31 register's verify / close rules, rightsRequestId, the erasure hand-over and its close; for
// batch 3: the real sessionStore and rateLimiter in place of stubs, 12's sign-in flow recorded by 14 on one hasher,
// role removal ending sessions, CSRF and public rate-limit refusals in the audit trail).
// Run: node --test skill/utilities/*.test.mjs skill/utilities/*/*.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "./audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, createScopeResolver, loadCatalogue } from "./access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as createConsentAdapter } from "./consent/consent.mjs";
import { loadRegisters } from "./registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "./secrets/secrets.mjs";
import { createMemoryAdapter as createNoticeAdapter, createNoticeRegistry } from "./notice/notice.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "./requests/requests.mjs";
import {
  createErasureQueue, createLegalHoldRegister, createMemoryHoldAdapter, createMemoryQueueAdapter, createRetentionSchedule,
} from "./erasure/erasure.mjs";
import { createMemoryAdapter as createWithdrawalAdapter, createWithdrawal } from "./withdrawal/withdrawal.mjs";
import { createCorrections, createMemoryCorrectionStore, loadFieldRules } from "./corrections/corrections.mjs";
import { createAccessExport } from "./export/export.mjs";
import { createMemoryAdapter as createSessionAdapter, createSessions } from "./session/session.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter, createRouteTable } from "./ratelimit/ratelimit.mjs";
import { createAttemptRecorder, createIdentifierHasher, outcomeFor } from "./attempts/attempts.mjs";
import { createCsrfGuard } from "./webguard/webguard.mjs";

const SECURITY = "security-monitoring";
const row = (cls, purposeIds) => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, extra = {}) => ({
  id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "product owner", ...extra,
});
const REGISTERS = {
  dataInventory: [row("contact.email", ["learner-support", "course-offers"]), row("learning.notes", ["learner-support"]),
    row("network.ip", [SECURITY])],
  purposeRegister: [
    purpose("learner-support", "s.7(a)", "service", ["contact.email", "learning.notes"]),
    purpose("course-offers", "consent", "marketing", ["contact.email"], { channels: ["email"] }),
    purpose(SECURITY, "s.7(a)", "service", ["network.ip"]),
  ],
  recipientRegister: [],
};
const CATALOGUE = {
  version: "2026-12-28",
  permissions: {
    "note:read": { self: true, purposeId: "learner-support" }, "note:list": { purposeId: "learner-support" },
    "consent:write": { self: true, event: null }, "role:assign": { event: null }, "role:approve": { event: null },
  },
  roles: {
    "support-agent": { permissions: ["note:read", "note:list", "consent:write"] },
    analyst: { permissions: ["note:list"], privileged: true },
    "role-admin": { permissions: ["role:assign"], privileged: true },
    "access-approver": { permissions: ["role:approve"], privileged: true },
  },
};
const NOTES = [{ id: "n1", learnerId: "u1", tenantId: "t1" }, { id: "n2", learnerId: "u2", tenantId: "t1" }, { id: "n3", learnerId: "u3", tenantId: "t2" }];
const TENANT = { s1: "t1", s2: "t1", an1: "t1" };
const match = (filter) => (n) => Object.entries(filter).every(([k, v]) => n[k] === v);
const notes = {
  findOne: async (filter) => NOTES.find(match(filter)) ?? null,
  exists: async (id) => NOTES.some((n) => n.id === id),
  subjectOf: (note) => note.learnerId,
};

function app() {
  const alerts = [];
  const clockSource = { now: () => new Date("2026-12-28T10:00:00.000Z") };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });   // defaults: D2 mixed, D6 on
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.address ?? null } });
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ "consent-ledger-hmac-key": "a1".repeat(32) }), clockSource, alertSink,
    inventory: [{ name: "consent-ledger-hmac-key", purpose: "consent chain", owner: "security-lead", kind: "hmac-key", minBytes: 32,
      encoding: "hex", rotationDays: null, noRotationReason: "consent rows carry no key id" }],
  });
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", u3: "user", s1: "staff", s2: "staff", an1: "staff", a1: "staff", ap1: "staff" },
    assignments: [["s1", "support-agent"], ["an1", "analyst"], ["a1", "role-admin"], ["ap1", "access-approver"]],
  });
  const scopeResolver = createScopeResolver({ note: async (actorId) => (TENANT[actorId] ? { tenantId: TENANT[actorId] } : null) });
  const authorizationGuard = createAuthorizationGuard({
    catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource, scopeResolver, securityPurposeId: SECURITY,
  });
  const { sessionStore, sessionGuard } = createSessions({ adapter: createSessionAdapter(), clockSource, alertSink, auditRecorder,
    authorizationGuard, securityPurposeId: SECURITY });                     // 09, defaults
  const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY,
    sessionStore });
  const consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore, alertSink, clockSource });
  const consent = createConsentCapture({
    consentStore, authorizationGuard, auditRecorder, clockSource, purposeRegister: registers.purposeRegister,
    noticeRegistry: { current: async (language) => ({ version: "1", hash: "notice-hash", language }) },
  });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, auditAdapter, auditRecorder, auditContext, authorizationGuard, roleAdmin, consent, consentStore, records, sessionStore, sessionGuard };
}

const request = (actorId, actorType) => ({ session: { actorId, actorType }, requestId: `req-${actorId}`, address: "203.0.113.9" });

test("consent capture through the real guard, registers and secret store writes a consent record and its audit record", async () => {
  const a = app();
  const ctx = a.auditContext.fromRequest(request("u1", "user"));
  const res = await a.consent.capture({ subjectId: "u1", actorId: ctx.actorId, actorType: "user", language: "en", shownNoticeVersion: "1",
    shownNoticeHash: "notice-hash", requestId: ctx.requestId, sourceAddress: ctx.sourceAddress },
  { choices: [{ purposeId: "course-offers", channel: "email", state: "granted" }] });
  assert.deepEqual(res, { status: 201, body: { saved: 1 } });
  assert.equal(await a.consentStore.hasConsent("u1", "course-offers", "email"), true);
  const [r] = a.records("consent.grant");
  assert.deepEqual([r.actorId, r.subjectId, r.purposeId, r.requestId, r.sourceAddress], ["u1", "u1", "course-offers", "req-u1", "203.0.113.9"]);
  assert.deepEqual(a.alerts, []);
});

test("a staff on-behalf read is allowed and audited with a purposeId; a denial is recorded", async () => {
  const a = app();
  const ctx = a.auditContext.fromRequest(request("s1", "staff"));
  await a.authorizationGuard.require(ctx.actorId, "note:read", "u2", { requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });
  const [read] = a.records("data.read");
  assert.deepEqual([read.actorId, read.subjectId, read.purposeId, read.requestId], ["s1", "u2", "learner-support", "req-s1"]);
  await assert.rejects(a.authorizationGuard.require("u1", "note:list"), (e) => e.status === 403);
  const [denial] = a.records("authz.denied");
  assert.deepEqual([denial.actorId, denial.actorType, denial.purposeId, denial.failureCategory], ["u1", "user", SECURITY, "no_permission"]);   // denials: security purpose
  await assert.rejects(a.authorizationGuard.require("u1", "order:refund"), (e) => e.status === 403);
  assert.equal(a.records("authz.denied").at(-1).purposeId, SECURITY);       // denials always use securityPurposeId
  await a.authorizationGuard.allows("u1", "__proto__");                     // a malformed permission is still recorded
  assert.deepEqual([a.records("authz.denied").at(-1).resourceType, a.records("authz.denied").at(-1).failureCategory], ["unknown", "unknown_permission"]);
  assert.deepEqual(a.alerts, []);
});

test("role assign, second-person approve and revoke write role.assign and role.revoke with old and new roles", async () => {
  const a = app();
  const s2 = await a.sessionStore.create({ actorId: "s2", actorType: "staff" });
  assert.deepEqual(await a.roleAdmin.assign("a1", "s2", "support-agent", { requestId: "req-a1" }), { status: "assigned" });
  const { requestId } = await a.roleAdmin.assign("a1", "s2", "analyst");
  assert.deepEqual(await a.roleAdmin.approve("ap1", requestId), { status: "assigned" });
  assert.deepEqual(await a.roleAdmin.revoke("a1", "s2", "analyst"), { revoked: true });
  const roleEvents = a.records().filter((r) => r.eventType.startsWith("role."));
  assert.deepEqual(roleEvents.map((r) => [r.eventType, r.actorId, r.oldRoles, r.newRoles, r.requestedBy ?? null, r.purposeId]), [
    ["role.assign", "a1", [], ["support-agent"], null, SECURITY],
    ["role.assign", "ap1", ["support-agent"], ["support-agent", "analyst"], "a1", SECURITY],
    ["role.revoke", "a1", ["support-agent", "analyst"], ["support-agent"], null, SECURITY],
  ]);
  assert.equal(roleEvents[0].requestId, "req-a1");
  await assert.rejects(a.sessionGuard.check(s2.sessionId), (e) => e.status === 401);   // 09's real store: the session ended
  assert.deepEqual(a.records("session.terminate").map((r) => [r.actorId, r.subjectId, r.endReason]), [["a1", "s2", "account-change"]]);
  assert.deepEqual(a.alerts.map((x) => x.name), ["privileged-role-change", "privileged-role-change"]);
});

test("an allowed on-behalf read is refused when the audit store is down; a denial still alerts once", async () => {
  const a = app();
  a.auditAdapter._setDown(true);
  await assert.rejects(a.authorizationGuard.require("s1", "note:read", "u2"), (e) => e.status === 403);
  await assert.rejects(a.authorizationGuard.findInScope("s1", "note:read", "n2", notes), (e) => e.status === 403);
  assert.equal(a.auditRecorder.pending(), 0);                                // refused, not buffered (13 D2 vs 07 R04)
  assert.ok(a.alerts.every((x) => x.name === "audit-write-failed" && x.reason === "store_unavailable"));   // raised by the recorder only
  assert.equal(a.alerts.length, 4);                                          // one per failed write: two uses, two denials
  a.auditAdapter._setDown(false);
  assert.equal((await a.authorizationGuard.findInScope("s1", "note:read", "n2", notes)).id, "n2");
});

test("findInScope: own record is self, another learner's and a missing one give the same 404, staff reads are on behalf", async () => {
  const a = app();
  assert.equal((await a.authorizationGuard.findInScope("u1", "note:read", "n1", notes)).id, "n1");
  assert.equal(a.records().length, 0);                                       // self: nothing to audit
  const other = await a.authorizationGuard.findInScope("u1", "note:read", "n2", notes).catch((e) => e);
  const missing = await a.authorizationGuard.findInScope("u1", "note:read", "n999", notes).catch((e) => e);
  assert.deepEqual([other.status, other.message], [missing.status, missing.message]);
  assert.equal(other.status, 404);
  assert.deepEqual(a.records("authz.denied").map((r) => [r.actorId, r.subjectId, r.failureCategory]), [["u1", "u2", "out_of_scope"]]);
  assert.equal((await a.authorizationGuard.findInScope("s1", "note:read", "n2", notes)).id, "n2");
  assert.deepEqual(a.records("data.read").map((r) => [r.actorId, r.subjectId, r.resourceId]), [["s1", "u2", "n2"]]);
  await assert.rejects(a.authorizationGuard.findInScope("s1", "note:read", "n3", notes), (e) => e.status === 404);   // other tenant
});

test("a list uses scopedFilter, then the caller writes data.list with rowCount and subjectIds", async () => {
  const a = app();
  const ctx = a.auditContext.fromRequest(request("s1", "staff"));
  const filter = await a.authorizationGuard.scopedFilter(ctx.actorId, "note:list", { tenantId: "t2" }, ["learnerId"], { requestId: ctx.requestId });
  const rows = NOTES.filter(match(filter));
  assert.deepEqual(rows.map((n) => n.id), ["n1", "n2"]);                    // the scope wins over the client's tenantId
  assert.equal(a.records().length, 0);                                       // the guard does not write data.list itself
  await a.auditRecorder.write({ ...ctx, eventType: "data.list", outcome: "success", resourceType: "note", purposeId: "learner-support",
    filter, rowCount: rows.length, subjectIds: rows.map((n) => n.learnerId) });
  const [list] = a.records("data.list");
  assert.deepEqual([list.rowCount, list.subjectIds, list.filter], [2, ["u1", "u2"], { tenantId: "[withheld]" }]);
  // A privileged role's list: the guard still leaves data.list to the caller (it could not give rowCount).
  assert.deepEqual(await a.authorizationGuard.scopedFilter("an1", "note:list", {}, []), { tenantId: "t1" });
  assert.equal(a.records().length, 1);
});

// ---- Batch 2: notice (01), withdrawal (03), erasure (17), corrections (18), export (19), requests (31) ----------

const DUTIES = "privacy-duties";                    // one s.7 purpose for the desk, notices, erasure and exports here
const MAILER = {
  id: "mailer", name: "Example Mail Pvt Ltd", role: "processor", dataClasses: ["contact.email", "marketing.prefs", "profile.name"],
  purposeIds: ["learner-support", "course-offers"], ground: "s.7(a)", country: "IN", region: "ap-south-1", codeRef: "src/mail.ts",
  contract: { ref: "DPA-1", date: "2026-10-01", securityClauses: true, eraseOnInstruction: true },
};
const REGISTERS_2 = {
  dataInventory: [row("contact.email", ["learner-support", "course-offers", DUTIES]), row("marketing.prefs", ["course-offers"]),
    row("profile.name", ["learner-support"]), row("network.ip", [SECURITY])],
  purposeRegister: [
    purpose("learner-support", "s.7(a)", "service", ["contact.email", "profile.name"], { recipients: ["mailer"] }),
    purpose("course-offers", "consent", "marketing", ["contact.email", "marketing.prefs"], { channels: ["email"], recipients: ["mailer"] }),
    purpose(SECURITY, "s.7(a)", "service", ["network.ip"]),
    purpose(DUTIES, "s.7(d)", "legal", ["contact.email"], { groundBasis: "DPDP Act s.5, s.11 to s.14; r.8(3)" }),
  ],
  recipientRegister: [MAILER],
};
const CATALOGUE_2 = {
  version: "2026-12-28",
  permissions: {
    "consent:write": { self: true, event: null }, "consent:read": { self: true, event: null }, "notice:publish": { event: null, purposeId: DUTIES },
    "personal-data:export": { self: true, purposeId: DUTIES }, "correction:request": { self: true, event: null },
    "correction:review": { event: null }, "correction:history": { event: "data.read", purposeId: DUTIES },
  },
  roles: {
    "notice-editor": { permissions: ["notice:publish"], privileged: true },
    "support-agent": { permissions: ["consent:write", "correction:request"] },
    "correction-reviewer": { permissions: ["correction:review", "correction:history"] },
    "rights-desk": { permissions: ["personal-data:export"] },
  },
};
const CONTACT = { role: "Data Protection Officer", name: "Data Protection Officer", email: "dpo@example.in", isDpo: true };
const LINKS = { notice: "/privacy", withdraw: "/privacy/consents", rights: "/privacy/requests", grievance: "/privacy/grievance",
  board: "https://board.example.in/complaints" };
const NOTICE_TEXT = {
  title: "Privacy notice", summary: "We use your email to support you and, if you agree, to send course offers.",
  purposes: {
    "learner-support": { purpose: "Support your learning", uses: "Course access and help desk replies" },
    "course-offers": { purpose: "Course offers by email", uses: "Emails about new courses" },
    [SECURITY]: { purpose: "Keep the service secure", uses: "Detect misuse" },
    [DUTIES]: { purpose: "Meet our legal duties", uses: "Answer your requests and keep the records the law requires" },
  },
  dataClasses: { "contact.email": "Email address", "marketing.prefs": "Offer preferences", "profile.name": "Display name", "network.ip": "IP address" },
  retention: { days: "Kept {days} days after we last use it ({basis})", none: "Erased when no longer needed, after the minimum the law sets",
    provisional: "How long we keep it is being decided by {decidedBy}" },
  recipients: { mailer: "Email delivery service in India" },
  routes: { withdraw: "Change or withdraw consent", rights: "Access, correct or erase your data", grievance: "Raise a grievance",
    board: "Complain to the Data Protection Board of India" },
};
// One retention source (17): the notice states these periods and the erasure queue erases by them.
const SCHEDULE_2 = [
  { classId: "contact.email", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
  { classId: "marketing.prefs", retainDays: null, owner: "DPO" },
  { classId: "profile.name", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
  { classId: "network.ip", retainDays: 180, basis: "CERT-In directions", owner: "security-lead" },
];
const CORRECTION_KEY = "corrections-key";
const FIELD_RULES = {
  email: { classId: "contact.email", route: "review", keyId: CORRECTION_KEY, validate: (v) => String(v).trim().toLowerCase() },
  prefs: { classId: "marketing.prefs", route: "direct", keyId: CORRECTION_KEY, validate: (v) => String(v) },
  name: { classId: "profile.name", route: "direct", keyId: CORRECTION_KEY, validate: (v) => String(v).trim() },
  ip: { classId: "network.ip", route: "review", editable: false, keyId: CORRECTION_KEY, validate: (v) => String(v) },
};

// One disclosureLog in the shared DisclosureRow shape: 18 narrows corrections by it, 19 lists it in Part 3.
const DISCLOSURES_2 = [{ subjectId: "u1", recipientId: "mailer", purposeId: "learner-support", dataClasses: ["contact.email"], at: "2026-12-01T00:00:00.000Z" }];

const D1_ANSWERS = { "otp-send": { addressLimit: 10 }, signup: { limit: 20 }, "password-reset": { limit: 5 }, "public-form": { limit: 30 },
  export: { limit: 10 } };

function app2() {
  const alerts = [], stops = [], restricts = [], corrections = [], verifications = [], proofs = [], extraData = {};
  let now = new Date("2026-12-28T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  let consentStore;
  const groundFor = async (subjectId, purposeId) => {                       // 27: does the person still have a ground?
    const p = registers.purposeRegister.get(purposeId);
    return p.ground !== "consent" || consentStore.hasConsent(subjectId, purposeId, "email");
  };
  const registers = loadRegisters(REGISTERS_2, { groundFor });
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.address ?? null } });
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ "consent-ledger-hmac-key": "a1".repeat(32), [CORRECTION_KEY]: "c3".repeat(32) }), clockSource, alertSink,
    inventory: [
      { name: "consent-ledger-hmac-key", purpose: "consent chain", owner: "security-lead", kind: "hmac-key", minBytes: 32, encoding: "hex",
        rotationDays: null, noRotationReason: "consent rows carry no key id" },
      { name: CORRECTION_KEY, purpose: "correction history", owner: "security-lead", kind: "encryption-key", minBytes: 32, encoding: "hex",
        rotationDays: null, noRotationReason: "history rows carry their key id" },
    ],
  });
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", ed1: "staff", s1: "staff", r1: "staff", d1: "staff" },
    assignments: [["ed1", "notice-editor"], ["s1", "support-agent"], ["r1", "correction-reviewer"], ["d1", "rights-desk"]],
  });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE_2), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  const contactSource = { current: async () => CONTACT };
  // Host bindings, in the shared shapes of conventions.md.
  const identityVerifier = { verify: async ({ subjectId, strength, proof, session }) => {
    verifications.push({ subjectId, strength });
    proofs.push({ subjectId, strength, proof, session: session ?? null });
    if (strength === "step-up") return { verified: session?.stepUpAt !== undefined || proof === "pw-ok", subjectId, method: strength, ref: "su-1" };
    return { verified: proof === "id-checked" || proof === "otp-ok", subjectId, method: strength, ref: `${strength}-1` };
  } };
  // 12's real limiter. The policies are the team's D1 answers for the numbers the control leaves TBD, so no
  // provisional alert; every option is the default (the security test below runs with no policies at all).
  const rateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource, alertSink }, { policies: D1_ANSWERS });
  const processorNotifier = {
    stop: async (recipientId, notice) => { stops.push({ recipientId, ...notice }); return { confirmed: true, ref: `stop-${notice.noticeId}` }; },
    restrict: async (recipientId, notice) => { restricts.push({ recipientId, ...notice }); return { confirmed: true }; },
    erase: async () => ({ confirmed: true }),
    correct: async (recipientId, notice) => { corrections.push({ recipientId, ...notice }); return { confirmed: true, ref: "c-1" }; },
  };
  const notifier = { send: async () => {} };
  const disclosureLog = { forSubject: async (subjectId) => DISCLOSURES_2.filter((d) => d.subjectId === subjectId) };
  // 31 R12: the desk's intake and verify routes pass this as onVerified (requests README, "Routing").
  const routeVerified = async (row) => {
    if (row.type !== "erasure") return;
    const consentPurposes = registers.purposeRegister.list().filter((p) => p.ground === "consent");
    const classIds = [...new Set((await Promise.all(consentPurposes.map((p) => registers.purposeRegister.classesOnlyFor(row.subjectId, p.id)))).flat())];
    await erasureQueue.request({ subjectId: row.subjectId, classIds, trigger: "request", requestId: row.requestId });
  };

  const retentionSchedule = createRetentionSchedule(SCHEDULE_2);
  const noticeRegistry = createNoticeRegistry({ adapter: createNoticeAdapter(), purposeRegister: registers.purposeRegister,
    recipientRegister: registers.recipientRegister, retentionSchedule, contactSource, authorizationGuard, auditRecorder,
    alertSink, clockSource, notifier }, { noticePurposeId: DUTIES, links: LINKS });
  consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore, alertSink, clockSource });
  const consent = createConsentCapture({ consentStore, noticeRegistry, authorizationGuard, auditRecorder, clockSource,
    purposeRegister: registers.purposeRegister });
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink, identityVerifier,
    contactSource, purposeRegister: registers.purposeRegister, purposeId: DUTIES, serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
  const erasureQueue = createErasureQueue({ adapter: createMemoryQueueAdapter(), dataInventory: registers.dataInventory,
    recipientRegister: registers.recipientRegister, purposeRegister: registers.purposeRegister,
    legalHoldRegister: createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: registers.dataInventory, clockSource }),
    retentionSchedule, processingLog: { lastProcessedAt: async () => "2026-12-01T00:00:00.000Z" },
    storeErasers: { "postgres-main": { restrict: async () => {}, erase: async () => {}, holds: async () => false } },
    processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource, erasurePurposeId: DUTIES });
  const withdrawal = createWithdrawal({ consentStore, auditRecorder, authorizationGuard, clockSource, recipientRegister: registers.recipientRegister,
    processorNotifier, erasureQueue, purposeRegister: registers.purposeRegister, alertSink, adapter: createWithdrawalAdapter(), requestRegister,
    notifier }, { confirmWithinHours: 72 });
  const correctionStore = createMemoryCorrectionStore({ primary: "postgres-main",
    values: { "postgres-main": { u1: { email: "asha@old.example", name: "Asha" } } } });
  const correctionsApi = createCorrections({ correctionFieldRules: loadFieldRules(FIELD_RULES, registers.dataInventory), correctionStore,
    authorizationGuard, auditRecorder, requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter,
    recipientRegister: registers.recipientRegister, processorNotifier, identityVerifier, erasureQueue, disclosureLog }, { purposeId: DUTIES });
  const exporter = createAccessExport({ identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
    dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
    disclosureLog, contactSource,
    storeReaders: { "postgres-main": async (subjectId) => [{ data: { email: `${subjectId}@example.in`, name: "Asha", ...extraData } }] } },
  { purposeId: DUTIES });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  const ctxOf = (actorId, actorType, extra = {}) => auditContext.fromRequest({ session: { actorId, actorType }, requestId: `req-${actorId}-${extra.n ?? 1}`, address: "203.0.113.9" });
  return { alerts, stops, restricts, corrections, verifications, proofs, extraData, noticeRegistry, consent, consentStore, requestRegister,
    erasureQueue, withdrawal, correctionsApi, correctionStore, exporter, records, ctxOf, routeVerified, retentionSchedule,
    setNow: (d) => { now = new Date(d); } };
}

/** 01 -> 02: publish, show, markShown, then capture with the shown version and hash in the session. */
async function shownAndGranted(a, subjectId = "u1") {
  await a.noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, { requestId: "req-ed1" });
  const ctx = a.ctxOf(subjectId, "user");
  const session = { subjectId, actorId: ctx.actorId, actorType: ctx.actorType, language: "en", requestId: ctx.requestId, sourceAddress: ctx.sourceAddress };
  const notice = await a.noticeRegistry.current("en");                          // what the screen renders
  Object.assign(session, await a.noticeRegistry.markShown(session, { version: notice.version, hash: notice.hash }));
  await a.consent.capture(session, { choices: [{ purposeId: "course-offers", channel: "email", state: "granted" }] });
  return session;
}

test("batch 2: the real notice registry's markShown feeds consent capture; the record cites the shown notice", async () => {
  const a = app2();
  const session = await shownAndGranted(a);
  assert.deepEqual([session.shownNoticeVersion, session.shownNoticeLanguage], ["1", "en"]);
  const latest = await a.consentStore.latest("u1", "course-offers", "email");
  assert.deepEqual([latest.state, latest.noticeVersion, latest.noticeHash], ["granted", "1", session.shownNoticeHash]);
  assert.equal((await a.noticeRegistry.proofFor(latest)).hash, latest.noticeHash);           // s.6(10) proof
  assert.deepEqual(a.records().map((r) => r.eventType), ["notice.published", "notice.shown", "consent.grant"]);
  assert.ok(a.records().every((r) => r.purposeId));
  assert.deepEqual(a.alerts, []);
});

test("batch 2: a withdrawal through the desk hands its classes to the real erasure queue, and runErasure closes the 31 row", async () => {
  const a = app2();
  await shownAndGranted(a);
  const ctx = a.ctxOf("u1", "user");
  const rid = await a.requestRegister.open({ type: "withdrawal", subjectId: "u1", channel: "in-app" }, ctx);    // 31 intake
  const res = await a.withdrawal.withdraw({ subjectId: "u1", actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId,
    sourceAddress: ctx.sourceAddress }, { purposeId: "course-offers", channel: "email" }, { rightsRequestId: rid });
  assert.deepEqual([res.status, res.body.processors], [201, { told: 1, confirmed: 1, open: 0 }]);
  const [status] = await a.erasureQueue.statusFor("u1");
  assert.deepEqual([status.classId, status.trigger, status.status], ["marketing.prefs", "withdrawal", "pending"]);   // email: learner-support
  assert.equal((await a.requestRegister.get(rid)).status, "in_progress");                // 03 handed it to 17; 17 closes it
  const run = await a.erasureQueue.runErasure({ subjectId: "u1", classIds: ["marketing.prefs"], trigger: "withdrawal", requestId: rid });
  assert.deepEqual(run.classes.map((c) => [c.status, c.keptReason]), [["restricted", "minimum"]]);   // r.8(3): restricted for a year
  const row = await a.requestRegister.get(rid);
  assert.deepEqual([row.status, row.outcome], ["closed", "fulfilled"]);
  const close = a.records("request.close").find((r) => r.resourceId === rid);
  assert.deepEqual([close.actorId, close.actorType, close.resourceType], ["svc-erasure", "service", "request"]);
  const restrict = a.records("data.restrict")[0];
  assert.deepEqual([restrict.rightsRequestId, restrict.requestId, restrict.resourceId], [rid, null, "marketing.prefs"]);
  assert.ok(a.records("consent.withdraw").every((r) => r.rightsRequestId === rid && r.requestId === ctx.requestId));
  assert.deepEqual([a.stops.length, a.restricts.map((r) => r.classId)], [1, ["marketing.prefs"]]);
  assert.deepEqual(a.alerts, []);                                                       // no refused 31 call anywhere
});

test("batch 2: a self-service download through export opens, verifies and closes one real 31 row", async () => {
  const a = app2();
  const ctx = a.ctxOf("u1", "user");
  const res = await a.exporter.exportMine({ actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId,
    sourceAddress: ctx.sourceAddress, stepUpAt: "2026-12-28T09:59:00.000Z" });
  assert.equal(res.status, 200);
  const [ev] = a.records("data.export");
  const row = await a.requestRegister.get(ev.rightsRequestId);
  assert.deepEqual([row.type, row.status, row.outcome, row.verificationMethod], ["access", "closed", "fulfilled", "step-up"]);
  assert.deepEqual([ev.requestId, ev.rowCount, ev.subjectIds], [ctx.requestId, 1, ["u1"]]);
  assert.deepEqual(a.records().filter((r) => r.eventType.startsWith("request.")).map((r) => r.eventType), ["request.open", "request.close"]);
  assert.equal(JSON.parse(res.body.toString("utf8")).contact.email, CONTACT.email);
  await assert.rejects(a.exporter.exportMine({ actorId: "u1", actorType: "user" }), (e) => e.status === 401);   // no step-up
  assert.deepEqual(a.alerts, []);
});

test("batch 2: a staff-assisted correction is verified by the real 31 register, reviewed and closed fulfilled", async () => {
  const a = app2();
  const staff = a.ctxOf("s1", "staff");
  const res = await a.correctionsApi.submit({ subjectId: "u1", actorId: staff.actorId, actorType: staff.actorType, requestId: staff.requestId },
    { changes: [{ field: "email", value: "Asha@New.example" }], reason: "learner called the help line" }, { proof: "id-checked" });
  assert.equal(res.status, 202);
  const rid = res.body.reference;
  const opened = await a.requestRegister.get(rid);
  assert.deepEqual([opened.channel, opened.verificationMethod], ["assisted", "assisted"]);   // 31 checked the person
  assert.deepEqual(a.verifications, [{ subjectId: "u1", strength: "assisted" }]);
  const reviewer = a.ctxOf("r1", "staff");
  const out = await a.correctionsApi.review({ actorId: reviewer.actorId, actorType: reviewer.actorType, requestId: reviewer.requestId }, rid,
    { decision: "approve" });
  assert.equal(out.body.outcome, "fulfilled");
  assert.deepEqual([(await a.requestRegister.get(rid)).status, (await a.requestRegister.get(rid)).outcome], ["closed", "fulfilled"]);
  assert.equal(a.correctionStore.value("postgres-main", "u1", "email"), "asha@new.example");
  assert.deepEqual(a.corrections.map((c) => [c.recipientId, c.subjectId, c.fields, c.requestId, c.noticeId]), [["mailer", "u1", ["email"], rid, `${rid}:mailer`]]);
  const [update] = a.records("data.update");
  assert.deepEqual([update.actorId, update.rightsRequestId, update.requestId], ["r1", rid, reviewer.requestId]);
  assert.deepEqual(a.records().filter((r) => r.resourceId === rid && r.eventType.startsWith("request.")).map((r) => [r.eventType, r.actorId]),
    [["request.open", "s1"], ["request.update", "s1"], ["request.close", "r1"]]);
  assert.deepEqual(a.alerts, []);
});

test("batch 2: refusals reach the real 31 register with a reason and basis, and the reply carries both and the contact", async () => {
  const a = app2();
  const me = a.ctxOf("u1", "user");
  const res = await a.correctionsApi.submit({ subjectId: "u1", actorId: me.actorId, actorType: me.actorType, requestId: me.requestId },
    { changes: [{ field: "ip", value: "198.51.100.7" }] });                                 // a field the app cannot edit: review
  const reviewer = a.ctxOf("r1", "staff");
  await a.correctionsApi.review({ actorId: "r1", actorType: "staff", requestId: reviewer.requestId }, res.body.reference,
    { decision: "decline", reasonCode: "data_accurate" });
  const declined = await a.requestRegister.reply(res.body.reference);
  assert.deepEqual([declined.outcome, declined.reasonCode, declined.basis, declined.contact], ["refused", "data_accurate", "s.12(2)", CONTACT]);
  assert.equal((await a.requestRegister.get(res.body.reference)).channel, "in-app");       // 18's default channel is a 31 default channel
  // The desk refuses an access request about data held only on another s.7 ground (31 R17).
  const desk = a.ctxOf("d1", "staff");
  const rid = await a.requestRegister.open({ type: "access", subjectId: "u1", channel: "in-app" }, me);
  await assert.rejects(a.requestRegister.close(rid, "refused", {}, desk), (e) => e.status === 400 && e.code === "reason_required");
  await a.requestRegister.close(rid, "refused", { reasonCode: "ground_not_covered", basis: "s.11(1)" }, desk);
  const reply = await a.requestRegister.reply(rid);
  assert.deepEqual([reply.outcome, reply.reasonCode, reply.basis, reply.contact.email], ["refused", "ground_not_covered", "s.11(1)", CONTACT.email]);
  assert.deepEqual(a.alerts, []);
});

// ---- Batch 2 cross-utility items, all with default options (friction items 7, 9, 28, 29, 37, 42, 43, 44, 45, 46) ----

test("batch 2: staff downloading their own data is self-service through 31; the step-up proof reaches identityVerifier", async () => {
  const a = app2();
  const ctx = a.ctxOf("s1", "staff");
  const res = await a.exporter.exportMine({ actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId, sourceAddress: ctx.sourceAddress },
    { proof: "pw-ok" });                                                                      // no session step-up: the proof does it
  assert.equal(res.status, 200);
  const row = await a.requestRegister.get(a.records("data.export")[0].rightsRequestId);
  assert.deepEqual([row.subjectId, row.channel, row.status, row.outcome, row.verificationMethod], ["s1", "self-service", "closed", "fulfilled", "step-up"]);
  assert.deepEqual(a.proofs.map((p) => [p.subjectId, p.strength, p.proof]), [["s1", "step-up", "pw-ok"]]);
  assert.ok(!JSON.stringify(a.records()).includes("pw-ok"));
  assert.deepEqual(a.alerts, []);
});

test("batch 2: a 31 refusal reaches the export caller as it is (a closed desk row), never as register_unavailable", async () => {
  const a = app2();
  const me = a.ctxOf("u1", "user");
  const desk = a.ctxOf("d1", "staff");
  const rid = await a.requestRegister.open({ type: "access", subjectId: "u1", channel: "in-app" }, me);
  await a.requestRegister.close(rid, "refused", { reasonCode: "ground_not_covered", basis: "s.11(1)" }, desk);
  const err = await a.exporter.exportFor({ actorId: desk.actorId, actorType: desk.actorType, requestId: desk.requestId }, "u1", rid,
    { proof: "pw-ok" }).catch((e) => e);
  assert.ok(err.status >= 400 && err.status < 500, String(err.status));
  assert.notEqual(err.code, "register_unavailable");
  assert.deepEqual(a.alerts, []);                                                             // not the D6 back-fill path
});

test("batch 2: the notice states the periods of 17's retentionSchedule, the one the erasure queue runs by", async () => {
  const a = app2();
  await a.noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, { requestId: "req-ed1" });
  const text = JSON.stringify((await a.noticeRegistry.current("en")).document);
  assert.ok(text.includes("Kept 365 days after we last use it (r.8(3) minimum)"));
  assert.ok(text.includes("Kept 180 days after we last use it (CERT-In directions)"));
  assert.ok(text.includes(NOTICE_TEXT.retention.none));                                       // marketing.prefs: retainDays null
  assert.equal((await a.noticeRegistry.current("en")).provisional, false);
  assert.equal(a.retentionSchedule.get("contact.email").retainDays, 365);                     // the same object 17 holds
});

test("batch 2: a verified erasure request is routed to 17 by onVerified, and the session reaches identityVerifier", async () => {
  const a = app2();
  const staff = a.ctxOf("s1", "staff");
  const session = { actorId: "s1", checkedAt: "2026-12-28T09:58:00.000Z" };
  const rid = await a.requestRegister.open({ type: "erasure", subjectId: "u1", channel: "assisted" }, staff, { onVerified: a.routeVerified });
  assert.deepEqual(await a.erasureQueue.statusFor("u1"), []);                                 // not verified yet: not routed
  await a.requestRegister.verify(rid, "id-checked", staff, { session, onVerified: a.routeVerified });
  const [status] = await a.erasureQueue.statusFor("u1");
  assert.deepEqual([status.classId, status.trigger, status.status], ["marketing.prefs", "request", "pending"]);
  assert.deepEqual(a.proofs.map((p) => [p.strength, p.proof, p.session]), [["assisted", "id-checked", session]]);
  assert.deepEqual(a.alerts, []);
});

test("batch 2: one disclosureLog feeds 18 and 19; 18's sealed history value is withheld from 19's file", async () => {
  const a = app2();
  const me = a.ctxOf("u1", "user");
  const res = await a.correctionsApi.submit({ subjectId: "u1", actorId: me.actorId, actorType: me.actorType, requestId: me.requestId },
    { changes: [{ field: "email", value: "asha@new.example" }] });
  const rid = res.body.reference;
  assert.equal((await a.requestRegister.get(rid)).channel, "in-app");
  await a.correctionsApi.review({ actorId: "r1", actorType: "staff", requestId: "req-r1-1" }, rid, { decision: "approve" });
  assert.deepEqual(a.corrections.map((c) => [c.recipientId, c.classIds]), [["mailer", ["contact.email"]]]);   // from the disclosure log
  const [entry] = await a.correctionStore.history("u1");
  assert.match(entry.newValue, /^v1:/);                                                         // 18's real sealed value
  a.extraData.name = entry.newValue;                                                            // a reader that returns it as it is
  const out = await a.exporter.exportMine({ actorId: me.actorId, actorType: me.actorType, requestId: "req-u1-2", stepUpAt: "2026-12-28T09:59:00.000Z" });
  const doc = JSON.parse(out.body.toString("utf8"));
  assert.deepEqual(doc.manifest.withheld, ["postgres-main.name"]);
  assert.ok(!out.body.toString("utf8").includes(entry.newValue));
  assert.deepEqual(doc.sharedWith.map((r) => [r.recipientId, r.dataClasses]), [["mailer", ["contact.email"]]]);
  assert.deepEqual(a.alerts, []);
});

// ---- Batch 3: sessions (09), webguard (10), rate limits (12), failed attempts (14), all on default options ---------

const CATALOGUE_3 = {
  version: "2026-12-29",
  permissions: {
    "role:assign": { event: null }, "role:approve": { event: null }, "note:read": { self: true, purposeId: "learner-support" },
    "account:unlock": { event: null }, "rate-limit:configure": { event: null }, "session:terminate": { event: null },
  },
  roles: {
    "role-admin": { permissions: ["role:assign"], privileged: true }, "support-agent": { permissions: ["note:read", "account:unlock"] },
    "session-admin": { permissions: ["session:terminate"] },
  },
};
const ACCOUNTS_3 = { "asha@example.in": { id: "u1", password: "right" } };
const ORIGIN = "https://app.example.in";

function app3() {
  const alerts = [];
  let now = new Date("2026-12-29T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS_2);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const clientAddressResolver = createClientAddressResolver();                 // 12's: the socket peer here, no proxies
  const auditContext = createAuditContext({ clientAddressResolver });         // records and counters see one address
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ "identifier-hmac-key": "b2".repeat(32) }), clockSource, alertSink,
    inventory: [{ name: "identifier-hmac-key", purpose: "identifier hashes for counters and records", owner: "security-lead", kind: "hmac-key",
      minBytes: 32, encoding: "hex", rotationDays: null, noRotationReason: "a rotation resets every counter" }],
  });
  // One simulated database connection: the role store reads through the session adapter's queue, as a guard whose
  // roles live in the app's SQLite file would. A guard asked inside a session transaction would wait forever.
  const sessionAdapter = createSessionAdapter();
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", s2: "staff", a1: "staff", st1: "staff", sa1: "staff" },
    assignments: [["a1", "role-admin"], ["s2", "support-agent"], ["st1", "support-agent"], ["sa1", "session-admin"]] });
  const rolesFor = roleStore.rolesFor;
  roleStore.rolesFor = async (actorId, tx) => { if (tx === undefined) await sessionAdapter.transaction(async () => {}); return rolesFor(actorId, tx); };
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE_3), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY });
  const { sessionStore, sessionGuard } = createSessions({ adapter: sessionAdapter, clockSource, alertSink, auditRecorder,
    authorizationGuard, securityPurposeId: SECURITY });
  const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY, sessionStore });
  const identifierHasher = createIdentifierHasher({ secretStore });           // ONE hasher: 12 counts on it, 14 records it
  const rateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource, alertSink });   // no options at all
  const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher,
    captchaVerifier: { verify: async (token) => token === "human" }, notifier: { send: async () => {} }, auditRecorder, alertSink,
    clockSource, authorizationGuard }, { securityPurposeId: SECURITY });
  const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink }, { purposeId: SECURITY });
  const logLines = [];
  const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger: { warn: async (m, f) => { logLines.push(f); }, error: async () => {} } },
    { allowedOrigins: [ORIGIN], securityPurposeId: SECURITY });
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink,
    identityVerifier: { verify: async ({ proof }) => (proof?.otp === "246810" ? { verified: true, subjectId: "u1", method: "otp", ref: "otp-1" } : { verified: false }) },
    contactSource: { current: async () => CONTACT },
    purposeRegister: registers.purposeRegister, purposeId: DUTIES, serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
  const httpReq = (extra = {}) => ({ method: "POST", path: "/api/signin", socket: { remoteAddress: "203.0.113.9" }, headers: {}, requestId: "req-3", ...extra });
  const verifyCalls = [];

  /**
   * The sign-in route of attempts/README.md and session/README.md: 12 decides and counts; 14 records 12's result, a
   * failure with outcomeFor, a success inside 09's session transaction; then the session's CSRF token (10).
   */
  async function signin(identifier, password, { captchaToken = "human" } = {}) {
    const req = httpReq();
    const ctx = auditContext.fromRequest(req, { publicRoute: true });
    const out = await authThrottle.signin(req, { identifier, captchaToken }, async () => {
      verifyCalls.push(identifier);
      const a = ACCOUNTS_3[String(identifier).normalize("NFKC").trim().toLowerCase()];
      return { ok: a?.password === password, accountId: a?.id ?? null };
    }, ctx);
    const base = { flow: "signin", channel: "web", identifierHash: out.identifierHash };
    if (out.status !== 200) {
      await attempts.record(ctx, { ...base, outcome: outcomeFor(out.failureCategory), category: out.failureCategory, accountId: out.accountId });
      return out;
    }
    const session = await sessionStore.create({ actorId: out.accountId, actorType: "user" }, ctx, {
      onCreated: (tx) => attempts.record(ctx, { ...base, outcome: "success", accountId: out.accountId, priorFailures: out.priorFailures }, { tx }) });
    const csrfToken = csrfGuard.issue({}, { rotate: true });
    await sessionStore.setCsrfToken(session.sessionId, csrfToken, ctx);
    return { ...out, session, csrfToken };
  }
  /** The signed-out rights intake of requests/README.md, with 14 recording 12's refusal. */
  async function intake(req) {
    const ctx = auditContext.fromRequest(req, { publicRoute: true });
    const subjectId = ctx.actorId === "anonymous" ? null : ctx.actorId;
    const limit = await rateLimiter.consume("rights-request", subjectId ?? ctx.sourceAddress);
    if (limit.allowed === false) {
      await attempts.recordRefusal(ctx, { eventType: "request.open", resourceType: "request", category: "rate_limited" });
      return { status: 429, retryAfterSeconds: limit.retryAfterSeconds };
    }
    return { status: 201, requestId: await requestRegister.open({ type: "grievance", subjectId, channel: subjectId ? "in-app" : "web-form" }, ctx) };
  }
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, records, auditContext, auditAdapter, sessionStore, sessionGuard, sessionAdapter, roleAdmin, rateLimiter, authThrottle, identifierHasher,
    attempts, csrfGuard, logLines, requestRegister, signin, intake, httpReq, verifyCalls, clientAddressResolver,
    advance: (ms) => { now = new Date(now.getTime() + ms); } };
}

const answerOf = (r) => ({ status: r.status, body: r.body });

test("batch 3: sign-in failures go through 12's flow and are recorded by 14: one count, one lock record, one answer", async () => {
  const a = app3();
  assert.deepEqual(a.alerts.map((x) => x.name), ["rate-limit-provisional"]);   // default options: TBD limits flagged, never refused
  for (let i = 0; i < 10; i++) await a.signin("Asha@Example.in ", "wrong");
  const hash = await a.identifierHasher.hash("asha@example.in");
  assert.equal((await a.rateLimiter.peek("signin", `id:${hash}`)).count, 10);   // one count per failure: 14 adds none
  const fails = a.records("auth.signin");
  assert.equal(fails.length, 10);
  assert.ok(fails.every((r) => r.identifierHash === hash && r.actorId === "anonymous" && r.subjectId === "u1" && r.purposeId === SECURITY));
  assert.deepEqual(fails.map((r) => r.failureCategory), Array(10).fill("bad_credential"));
  const locks = a.records("auth.lock");
  assert.deepEqual(locks.map((r) => [r.actorId, r.actorType, r.subjectId, r.identifierHash, r.priorFailures]), [["rate-limiter", "service", "u1", hash, 10]]);
  assert.deepEqual(fails.map((r) => r.outcome), Array(10).fill("failure"));
  // Locked (the right password) and an unknown identifier at the same stage get the same answer; 14 records both.
  const locked = await a.signin("asha@example.in", "right");
  for (let i = 0; i < 3; i++) await a.signin("nobody@example.in", "wrong");
  const unknown = await a.signin("nobody@example.in", "wrong");
  assert.deepEqual(answerOf(locked), answerOf(unknown));
  assert.deepEqual(a.records("auth.signin").slice(-5).map((r) => [r.failureCategory, r.outcome, r.subjectId]),
    [["account_locked", "denied", null], ["unknown_account", "failure", null], ["unknown_account", "failure", null], ["unknown_account", "failure", null],
      ["unknown_account", "failure", null]]);                                  // 14's outcomeFor: a lock is denied
  assert.equal(a.records("auth.lock").length, 1);
  // Staff unlock (12), then a success: 14 records it with 12's priorFailures.
  await a.authThrottle.unlock({ id: "st1", type: "staff" }, "asha@example.in", "u1", { requestId: "req-st1" });
  const ok = await a.signin("asha@example.in", "right");
  assert.equal(ok.status, 200);
  assert.deepEqual(a.records("auth.unlock").map((r) => [r.actorId, r.subjectId]), [["st1", "u1"]]);
  assert.deepEqual([a.records("auth.signin").at(-1).outcome, a.records("auth.signin").at(-1).priorFailures], ["success", 0]);
  assert.deepEqual(a.alerts.map((x) => x.name), ["rate-limit-provisional"]);   // no unattributed write, no failed write
});

test("batch 3: a signed-out rights request is limited by the real rateLimiter; the refusal is recorded as anonymous, not alerted", async () => {
  const a = app3();
  const req = a.httpReq({ path: "/api/rights-requests", socket: { remoteAddress: "198.51.100.20" } });
  for (let i = 0; i < 5; i++) assert.equal((await a.intake(req)).status, 201);
  const sixth = await a.intake(req);
  assert.equal(sixth.status, 429);
  assert.ok(sixth.retryAfterSeconds > 0);
  const [refusal] = a.records().filter((r) => r.eventType === "request.open" && r.outcome === "denied");
  assert.deepEqual([refusal.actorId, refusal.actorType, refusal.failureCategory, refusal.sourceAddress], ["anonymous", "user", "rate_limited", "198.51.100.20"]);
  assert.equal(a.records("request.open").filter((r) => r.outcome === "success").length, 5);
  // No usable client address: consume refuses with 400, never one shared bucket (requests/README.md).
  await assert.rejects(a.intake(a.httpReq({ socket: {} })), (e) => e.status === 400);
  assert.deepEqual(a.alerts.map((x) => x.name), ["rate-limit-provisional"]);
});

test("batch 3: removing a role through roleAdmin ends the person's sessions in 09's store, and the records name the admin", async () => {
  const a = app3();
  const s2 = await a.sessionStore.create({ actorId: "s2", actorType: "staff" });
  assert.equal((await a.sessionGuard.check(s2.sessionId, { userInitiated: true })).actorId, "s2");
  assert.deepEqual(await a.roleAdmin.revoke("a1", "s2", "support-agent", { requestId: "req-a1", sourceAddress: "203.0.113.9" }), { revoked: true });
  await assert.rejects(a.sessionGuard.check(s2.sessionId), (e) => e.status === 401);
  const [t] = a.records("session.terminate");
  assert.deepEqual([t.actorId, t.actorType, t.subjectId, t.endReason, t.requestId, t.purposeId], ["a1", "staff", "s2", "account-change", "req-a1", SECURITY]);
  assert.deepEqual(a.records("role.revoke").map((r) => r.actorId), ["a1"]);
});

test("batch 3: a CSRF refusal is an authz.denied record from the session's actor; on a public route it is anonymous, not alerted", async () => {
  const a = app3();
  const session = { actorId: "u1", actorType: "user" };
  const token = a.csrfGuard.issue(session);
  const req = a.httpReq({ path: "/api/profile", session, headers: { origin: "https://evil.example", "x-csrf-token": token }, body: { actorId: "a1" } });
  await assert.rejects(a.csrfGuard.verify(req, session, a.auditContext.fromRequest(req)), (e) => e.status === 403);
  await a.csrfGuard.verify({ ...req, headers: { origin: ORIGIN, "x-csrf-token": token } }, session, a.auditContext.fromRequest(req));   // passes
  const pub = a.httpReq({ path: "/api/signin", headers: { origin: "https://evil.example" } });
  await assert.rejects(a.csrfGuard.verify(pub, undefined, a.auditContext.fromRequest(pub, { publicRoute: true })), (e) => e.status === 403);
  assert.deepEqual(a.records("authz.denied").map((r) => [r.actorId, r.actorType, r.failureCategory, r.purposeId, r.sourceAddress]),
    [["u1", "user", "csrf_origin", SECURITY, "203.0.113.9"], ["anonymous", "user", "csrf_origin", SECURITY, "203.0.113.9"]]);
  assert.deepEqual([a.logLines, a.alerts.map((x) => x.name)], [[], ["rate-limit-provisional"]]);
});

const within = (p, ms = 2000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`no answer within ${ms} ms: deadlock?`)), ms).unref())]);

test("batch 3 demo: one sign-in writes exactly one auth.signin, inside the session transaction; none and no session when the audit store is down", async () => {
  const a = app3();
  const ok = await a.signin("asha@example.in", "right");
  assert.equal(ok.status, 200);
  assert.deepEqual(a.records("auth.signin").map((r) => [r.outcome, r.actorId, r.priorFailures]), [["success", "u1", 0]]);
  assert.equal((await a.sessionGuard.check(ok.session.sessionId)).actorId, "u1");
  const rows = a.sessionAdapter._rows().length;
  a.auditAdapter._setDown(true);
  await assert.rejects(a.signin("asha@example.in", "right"), (e) => e.status === 503);
  assert.equal(a.sessionAdapter._rows().length, rows, "no record, no session (13 D2)");
  assert.equal(await a.attempts.pending(), 0);
});

test("batch 3 demo: refused sign-ins (CAPTCHA, locked) still run verify() once, so every 401 costs one password check", async () => {
  const a = app3();
  for (let i = 0; i < 3; i++) await a.signin("asha@example.in", "wrong");
  const before = a.verifyCalls.length;
  const noCaptcha = await a.signin("asha@example.in", "right", { captchaToken: "" });
  assert.deepEqual([noCaptcha.failureCategory, a.verifyCalls.length - before], ["captcha_required", 1]);
  for (let i = 0; i < 7; i++) await a.signin("asha@example.in", "wrong");
  const mid = a.verifyCalls.length;
  const locked = await a.signin("asha@example.in", "right");
  assert.deepEqual([locked.failureCategory, a.verifyCalls.length - mid], ["account_locked", 1]);
  assert.deepEqual(a.records("auth.signin").filter((r) => r.outcome === "denied").map((r) => r.failureCategory), ["captcha_required", "account_locked"]);
});

test("batch 3 demo: staff end another person's session through the real guard on one shared connection, without a deadlock", async () => {
  const a = app3();
  const s = await a.sessionStore.create({ actorId: "u1", actorType: "user" });
  const ctx = { ...a.auditContext.fromRequest(a.httpReq({ session: { actorId: "sa1", actorType: "staff" } })) };
  assert.deepEqual(await within(a.sessionStore.endSession(ctx, s.sessionRef)), { ended: true });
  await assert.rejects(a.sessionGuard.check(s.sessionId), (e) => e.status === 401);
  assert.deepEqual(a.records("session.terminate").map((r) => [r.actorId, r.subjectId, r.endReason]), [["sa1", "u1", "admin"]]);
  // "log out everywhere else"
  const one = await a.sessionStore.create({ actorId: "u1", actorType: "user" });
  const two = await a.sessionStore.create({ actorId: "u1", actorType: "user" });
  const view = await a.sessionGuard.check(two.sessionId, { userInitiated: true });
  const own = a.auditContext.fromRequest(a.httpReq({ session: { actorId: "u1", actorType: "user" } }));
  assert.deepEqual(await a.sessionStore.terminateAllFor("u1", { reason: "user", exceptSessionRef: view.sessionRef, ctx: own }), { ended: 1 });
  await assert.rejects(a.sessionGuard.check(one.sessionId), (e) => e.status === 401);
  assert.equal((await a.sessionGuard.check(two.sessionId)).actorId, "u1");
});

test("batch 3 demo: the CSRF token lives on 09's session and 10 checks it from the check view; sign-in with no session passes on its origin", async () => {
  const a = app3();
  const signinReq = a.httpReq({ headers: { origin: ORIGIN } });
  await a.csrfGuard.verify(signinReq, undefined, a.auditContext.fromRequest(signinReq, { publicRoute: true }));   // no session yet: origin only
  const ok = await a.signin("asha@example.in", "right");
  const view = await a.sessionGuard.check(ok.session.sessionId, { userInitiated: true });
  assert.equal(view.csrfToken, ok.csrfToken);
  const req = a.httpReq({ path: "/api/profile", session: view, headers: { origin: ORIGIN, "x-csrf-token": ok.csrfToken } });
  await a.csrfGuard.verify(req, view, a.auditContext.fromRequest(req));
  const forged = a.httpReq({ path: "/api/profile", session: view, headers: { origin: ORIGIN, "x-csrf-token": "x".repeat(43) } });
  await assert.rejects(a.csrfGuard.verify(forged, view, a.auditContext.fromRequest(forged)), (e) => e.status === 403);
  // a new sign-in is a new session with a new token: the old one does not pass on it
  const again = await a.signin("asha@example.in", "right");
  const v2 = await a.sessionGuard.check(again.session.sessionId);
  assert.notEqual(v2.csrfToken, ok.csrfToken);
  assert.deepEqual(a.records("authz.denied").map((r) => [r.actorId, r.failureCategory]), [["u1", "csrf_token_mismatch"]]);
});

test("batch 3 demo: a signed-out identity check is limited by 12 (per identifier and per code) and its failures recorded by 14", async () => {
  const a = app3();
  const req = a.httpReq({ path: "/api/rights-requests" });
  const { requestId } = await a.intake(req);
  const ctx = a.auditContext.fromRequest(req, { publicRoute: true });
  async function verifyRoute(code) {                          // requests/README.md, "Identity checks"
    const t = await a.authThrottle.otpVerify(req, { identifier: "asha@example.in", codeRef: requestId });
    if (!t.ok) {
      await a.attempts.record(ctx, { flow: "identity-check", channel: "web", identifierHash: t.identifierHash, rightsRequestId: requestId,
        outcome: outcomeFor(t.failureCategory), category: t.failureCategory });
      return t.status;
    }
    try { await a.requestRegister.verify(requestId, { otp: code }, ctx); return 200; } catch (e) { return e.status; }
  }
  for (let i = 0; i < 4; i++) assert.equal(await verifyRoute("000000"), 403);          // 31 refuses and records each
  assert.equal(await verifyRoute("246810"), 200);                                         // the 5th check passes
  assert.equal(await verifyRoute("246810"), 401);                                         // a 6th check: void in 12
  const updates = a.records("request.update").filter((r) => r.outcome === "failure");
  assert.deepEqual(updates.map((r) => [r.failureCategory, r.actorId]),
    [...Array(4).fill(["identity_unverified", "rights-desk"]), ["bad_otp", "rights-desk"]]);   // 31's four, then 14's one
  assert.equal(updates.at(-1).rightsRequestId, requestId);
  assert.ok(!a.alerts.some((x) => x.name === "audit-unattributed-write"));
});

test("batch 3 demo: a route's 429 is recorded under the route's own event type (route table eventType, else eventTypeFor)", async () => {
  const a = app3();
  const routes = createRouteTable([
    { method: "POST", path: "/api/contact", policy: { signedIn: "api-user", signedOut: "public-form" }, eventType: "request.open", resourceType: "request" },
  ], { clientAddressResolver: a.clientAddressResolver, policies: a.rateLimiter.policies() });
  const limited = async (req) => {
    const m = routes.match(req);
    const r = await a.rateLimiter.consume("api-anon", m.key, { limit: 1 });
    if (!r.allowed) await a.attempts.recordRefusal(a.auditContext.fromRequest(req, { publicRoute: true }), { eventType: m.eventType, resourceType: m.resourceType, category: "rate_limited" });
    return m;
  };
  for (let i = 0; i < 2; i++) await limited(a.httpReq({ path: "/api/contact" }));
  for (let i = 0; i < 2; i++) await limited(a.httpReq({ method: "GET", path: "/api/courses", socket: { remoteAddress: "198.51.100.7" } }));
  assert.deepEqual(a.records().filter((r) => r.failureCategory === "rate_limited").map((r) => [r.eventType, r.resourceType, r.outcome, r.actorId]),
    [["request.open", "request", "denied", "anonymous"], ["data.read", "endpoint", "denied", "anonymous"]]);
});
