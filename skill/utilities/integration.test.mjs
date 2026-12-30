// Kit-level test: the twenty-nine utilities wired together with their DEFAULT options and no adapter, wrapper or second
// recorder in between, as a host app would wire them. Each utility's own tests prove its control; this file proves
// that their contracts fit (purposeId on every event, role fields, D2 failure modes, list events, types of calls,
// for batch 2: the 31 register's verify / close rules, rightsRequestId, the erasure hand-over and its close; for
// batch 3: the real sessionStore and rateLimiter in place of stubs, 12's sign-in flow recorded by 14 on one hasher,
// role removal ending sessions, CSRF and public rate-limit refusals in the audit trail; for batch 4: 04's real
// disclosureLog fed by purposeCheck.disclose, refusals, objections, 05's sealed fields, 32's guardian check through 02,
// 30's breach notices and 28's non-prod guard; for batch 5: 20's real contactSource, 29's verifier in 12's sign-in, 12
// then 06's second step into a 09 session, 19 with 06's step-up, 11's tokens on 09, 08's eraser through 17 with its
// ledger, 15's expiry and a 17 hold, 16's forwarder and shipper with 15's digest, 39 with 05's cipher, and 37's gate).
// Run: node --test skill/utilities/*.test.mjs skill/utilities/*/*.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "./audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, createScopeResolver, loadCatalogue, toHttp as accessToHttp } from "./access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as createConsentAdapter } from "./consent/consent.mjs";
import { loadRegisters } from "./registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "./secrets/secrets.mjs";
import { createMemoryAdapter as createNoticeAdapter, createNoticeRegistry } from "./notice/notice.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "./requests/requests.mjs";
import {
  createErasureQueue, createLegalHoldRegister, createMemoryErasureLedger, createMemoryHoldAdapter, createMemoryQueueAdapter,
  createRetentionSchedule,
} from "./erasure/erasure.mjs";
import { createMemoryAdapter as createWithdrawalAdapter, createWithdrawal } from "./withdrawal/withdrawal.mjs";
import { createCorrections, createMemoryCorrectionStore, loadFieldRules } from "./corrections/corrections.mjs";
import { createAccessExport } from "./export/export.mjs";
import { createMemoryAdapter as createSessionAdapter, createSessions } from "./session/session.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter, createRouteTable } from "./ratelimit/ratelimit.mjs";
import { createAttemptRecorder, createIdentifierHasher, createMemoryEventBuffer, outcomeFor } from "./attempts/attempts.mjs";
import { createCsrfGuard, validateInput } from "./webguard/webguard.mjs";
import { createDisclosureLog, createMemoryAdapter as createPurposeAdapter, createObjections, createPurposeCheck, loadFlowPurposeMap,
  toHttp as purposeHttp } from "./purpose/purpose.mjs";
import { createFieldCipher, isSealedValue, loadFieldLists } from "./minimise/minimise.mjs";
import { createNonProdGuard } from "./masking/masking.mjs";
import { createBreachNotices, createMemoryAdapter as createBreachAdapter } from "./breach/breach.mjs";
import { createGuardian, createMemoryOrderAdapter, guardianConsentGuard } from "./guardian/guardian.mjs";
import { createContactSource, createMemoryAdapter as createContactAdapter, validateContact } from "./contact/contact.mjs";
import { createCaptchaVerifier, createMemoryAdapter as createCaptchaStore } from "./captcha/captcha.mjs";
import { base32Decode, createMemoryAdapter as createMfaAdapter, createMfa, hashPassword, loadAuthPolicy, totpCode, verifyPassword } from "./mfa/mfa.mjs";
import { createMemoryAdapter as createTokenAdapter, createTokenIssuer, createTokenValidator } from "./tokens/tokens.mjs";
import { createActorRegistry, createIdentityEraser, createIdentityMap, createMemoryAdapter as createIdsAdapter, createRedactionFilter, toHttp as idsToHttp } from "./ids/ids.mjs";
import { createLogExpiryJob, createLogIntegrity, createMemoryLogAdapter, createMemoryLogStore, loadLogPlan } from "./logretention/logretention.mjs";
import { createAlertForwarder, createCollector, createMemoryOutbox, createSiemShipper } from "./siem/siem.mjs";
import { HSM_PROTECTION, createAadhaarHandling, createMemoryVaultAdapter, verhoeffValid } from "./aadhaar/aadhaar.mjs";
import { evaluate, kitSuites, loadControls, runSuites } from "./compliance/compliance.mjs";
import { generateKeyPairSync } from "node:crypto";
import { fileURLToPath } from "node:url";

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
    row("profile.name", ["learner-support"]), row("network.ip", [SECURITY]), row("identity.govid", ["learner-support"])],
  purposeRegister: [
    purpose("learner-support", "s.7(a)", "service", ["contact.email", "profile.name", "identity.govid"], { recipients: ["mailer"] }),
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
    // batch 4: 04's flow permissions, 30's and 32's (conventions.md, "Permissions hosts add to 07's catalogue")
    "support:send": { event: null, purposeId: "learner-support" }, "offers:use": { event: null, purposeId: "course-offers" },
    "profile:read": { self: true, event: null, purposeId: "learner-support" },   // 04 writes the one data.read of a flow
    "breach:manage": { event: null, purposeId: DUTIES }, "breach:approve": { event: null, purposeId: DUTIES },
    "breach:report": { event: null, purposeId: DUTIES }, "guardian:review": { event: null },
  },
  roles: {
    "notice-editor": { permissions: ["notice:publish"], privileged: true },
    "support-agent": { permissions: ["consent:write", "correction:request", "profile:read"] },
    "correction-reviewer": { permissions: ["correction:review", "correction:history"] },
    "rights-desk": { permissions: ["personal-data:export"] },
    "mail-job": { permissions: ["support:send"] }, "offers-job": { permissions: ["offers:use"] },
    "incident-manager": { permissions: ["breach:manage", "breach:report"] }, dpo: { permissions: ["breach:approve"] },
  },
};
// 04: one purpose and permission per flow.
const FLOWS_2 = { version: "2026-12-29", flows: {
  "support-mail-send": { purposeId: "learner-support", permission: "support:send", kind: "disclose", dataClasses: ["contact.email"] },
  "offers-target": { purposeId: "course-offers", permission: "offers:use", channel: "email", dataClasses: ["contact.email"] },
  "support-profile-read": { purposeId: "learner-support", permission: "profile:read", dataClasses: ["profile.name", "contact.email"] },
} };
const PROFILES_2 = {
  u1: { isChild: false, preferredLanguage: "en", registeredChannels: ["email"] }, u2: { isChild: false, registeredChannels: [] },
  c1: { isChild: true, guardianSubjectId: "p1", registeredChannels: [] }, c2: { isChild: true, guardianSubjectId: "p2", registeredChannels: [] },
  p2: { isChild: false, registeredChannels: [] },
  p1: { isChild: false, preferredLanguage: "en", registeredChannels: ["email"] },
};
const GOVID_KEY = "field-key-govid";
const CONTACT = { role: "Data Protection Officer", name: "Data Protection Officer", email: "dpo@example.in",
  address: "Example Learning Pvt Ltd, 1 MG Road, Bengaluru 560001", isDpo: true };
/**
 * 20's real contactSource. Its table already holds the decided contact (version 1, saved by an earlier deploy through
 * `update`), so it starts decided: no provisional alert, and 01, 18, 19, 30 and 31 read it with `current(language)`.
 */
function realContactSource({ authorizationGuard, auditRecorder, alertSink, clockSource, purposeRegister, eventLogger }) {
  const adapter = createContactAdapter();
  const { record } = validateContact(CONTACT);
  void adapter.transaction((tx) => adapter.append(tx, { version: 1, ...record, changedAt: "2026-12-01T00:00:00.000Z", changedBy: "a1",
    changedFields: ["address", "email", "isDpo", "name", "role"] }));            // queued before the source's first read
  return createContactSource({ adapter, authorizationGuard, auditRecorder, alertSink, clockSource, purposeRegister,
    eventLogger: eventLogger ?? { warn: async (message) => { throw new Error(`contactSource fell back: ${message}`); } } },
  { fallback: { role: "Privacy Team", name: "Privacy Team", email: "privacy@example.in", address: CONTACT.address, isDpo: false },
    purposeId: DUTIES });
}
/**
 * 29's real verifier with a fake provider (`fetch`): a token "human:<action>:<n>" passes for that action, once (the
 * verifier's own single-use store refuses a replay); anything else is a failed check.
 */
const CAPTCHA_PROVIDER = { id: "captcha-provider", name: "Example CAPTCHA Pvt Ltd", role: "processor", dataClasses: ["network.ip"],
  purposeIds: [SECURITY], ground: "s.7(a)", country: "IN", region: "ap-south-1", codeRef: "src/dpdp/captcha.ts",
  contract: { ref: "DPA-CAPTCHA-1", date: "2026-11-01", securityClauses: true, eraseOnInstruction: true } };
function realCaptchaVerifier({ secretStore, clockSource, alertSink, auditRecorder, recipientRegister }) {
  const fetch = async (_url, init) => {
    const [kind, action] = String(new URLSearchParams(init.body).get("response")).split(":");
    return { ok: true, status: 200, json: async () => (kind === "human"
      ? { success: true, hostname: "app.example.in", action, challenge_ts: clockSource.now().toISOString() }
      : { success: false, "error-codes": ["invalid-input-response"] }) };
  };
  return createCaptchaVerifier({ fetch, secretStore, adapter: createCaptchaStore(), clockSource, alertSink, auditRecorder, recipientRegister,
    eventLogger: { warn: () => {} } },
  { provider: "turnstile", siteKey: "0x4AAAAAAA-site-key", hostnames: ["app.example.in"], recipientId: CAPTCHA_PROVIDER.id,
    securityPurposeId: SECURITY });
}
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
  dataClasses: { "contact.email": "Email address", "marketing.prefs": "Offer preferences", "profile.name": "Display name", "network.ip": "IP address",
    "identity.govid": "Government ID number" },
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
  { classId: "identity.govid", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
];
const CORRECTION_KEY = "corrections-key";
const FIELD_RULES = {
  email: { classId: "contact.email", route: "review", keyId: CORRECTION_KEY, validate: (v) => String(v).trim().toLowerCase() },
  prefs: { classId: "marketing.prefs", route: "direct", keyId: CORRECTION_KEY, validate: (v) => String(v) },
  name: { classId: "profile.name", route: "direct", keyId: CORRECTION_KEY, validate: (v) => String(v).trim() },
  ip: { classId: "network.ip", route: "review", editable: false, keyId: CORRECTION_KEY, validate: (v) => String(v) },
};


const D1_ANSWERS = { "otp-send": { addressLimit: 10 }, signup: { limit: 20 }, "password-reset": { limit: 5 }, "public-form": { limit: 30 },
  export: { limit: 10 } };

function app2({ breachSubjects = ["u1", "c1"] } = {}) {
  const alerts = [], stops = [], restricts = [], corrections = [], verifications = [], proofs = [], extraData = {}, sealedRows = {}, sent = [];
  let now = new Date("2026-12-28T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  let consentStore, objections;
  const groundFor = async (subjectId, purposeId) => {                       // 27: does the person still have a ground?
    const p = registers.purposeRegister.get(purposeId);
    if (p.ground === "s.7(a)") return !(await objections.has(subjectId, purposeId));   // 04's objectionRegister
    return p.ground !== "consent" || consentStore.hasConsent(subjectId, purposeId, "email");
  };
  const registers = loadRegisters(REGISTERS_2, { groundFor });
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.address ?? null } });
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ "consent-ledger-hmac-key": "a1".repeat(32), [CORRECTION_KEY]: "c3".repeat(32), [GOVID_KEY]: "d4".repeat(32) }),
    clockSource, alertSink,
    inventory: [
      { name: "consent-ledger-hmac-key", purpose: "consent chain", owner: "security-lead", kind: "hmac-key", minBytes: 32, encoding: "hex",
        rotationDays: null, noRotationReason: "consent rows carry no key id" },
      { name: CORRECTION_KEY, purpose: "correction history", owner: "security-lead", kind: "encryption-key", minBytes: 32, encoding: "hex",
        rotationDays: null, noRotationReason: "history rows carry their key id" },
      { name: GOVID_KEY, purpose: "05 high-risk fields", owner: "security-lead", kind: "encryption-key", minBytes: 32, encoding: "hex",
        rotationDays: null, noRotationReason: "sealed values carry their key id" },
    ],
  });
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", ed1: "staff", s1: "staff", r1: "staff", d1: "staff", c1: "user", c2: "user", p1: "user",
      "svc-mail": "service", "svc-offers": "service", im1: "staff", dpo1: "staff" },
    assignments: [["ed1", "notice-editor"], ["s1", "support-agent"], ["r1", "correction-reviewer"], ["d1", "rights-desk"],
      ["svc-mail", "mail-job"], ["svc-offers", "offers-job"], ["im1", "incident-manager"], ["dpo1", "dpo"]],
  });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE_2), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister,
    scopeResolver: createScopeResolver({ profile: async () => ({ tenantId: "t1" }) }) });
  const contactSource = realContactSource({ authorizationGuard, auditRecorder, alertSink, clockSource, purposeRegister: registers.purposeRegister });   // 20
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
  // conventions.md: notifier.send may return { status?, ok?, ref? }; a throw, ok: false or status "failed" is a failed send.
  const notifier = { send: async (subjectId, templateId, data, opts) => { sent.push({ subjectId, templateId, data, channels: opts?.channels ?? null });
    return { status: "sent", ref: `msg-${sent.length}` }; } };
  const subjectProfile = { get: async (id) => PROFILES_2[id] ?? null };
  const purposeAdapter = createPurposeAdapter();
  const disclosureLog = createDisclosureLog({ adapter: purposeAdapter });   // 04's real log: purposeCheck.disclose writes it
  // 31 R12: the desk's intake and verify routes pass this as onVerified (requests README, "Routing").
  const routeVerified = async (row) => {
    if (row.type !== "erasure") return;
    const consentPurposes = registers.purposeRegister.list().filter((p) => p.ground === "consent");
    const classIds = [...new Set((await Promise.all(consentPurposes.map((p) => registers.purposeRegister.classesOnlyFor(row.subjectId, p.id)))).flat())];
    await erasureQueue.request({ subjectId: row.subjectId, classIds, trigger: "request", requestId: row.requestId });
  };

  const retentionSchedule = createRetentionSchedule(SCHEDULE_2);
  const fieldCipher = createFieldCipher({ dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink },
    { highRiskClasses: { "identity.govid": GOVID_KEY }, rightsPurposeIds: [DUTIES] });   // 05
  const flowPurposeMap = loadFlowPurposeMap(FLOWS_2, { purposeRegister: registers.purposeRegister });   // 04
  // 32: a parent needs no role in 07; consent:write on her own ward comes from the recorded link (guardian/README.md).
  // 01's markShown and 02's capture both ask for it, so both take the wrapped guard.
  const guardianOrders = createMemoryOrderAdapter();
  const consentGuard = guardianConsentGuard(authorizationGuard, { subjectProfile, adapter: guardianOrders });
  const noticeRegistry = createNoticeRegistry({ adapter: createNoticeAdapter(), purposeRegister: registers.purposeRegister,
    recipientRegister: registers.recipientRegister, retentionSchedule, contactSource, authorizationGuard: consentGuard, auditRecorder,
    alertSink, clockSource, notifier }, { noticePurposeId: DUTIES, links: LINKS });
  consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore, alertSink, clockSource });
  const guardian = createGuardian({ subjectProfile, adapter: guardianOrders, authorizationGuard, auditRecorder, clockSource,
    alertSink, purposeRegister: registers.purposeRegister, consentStore,
    ageVerifier: { verify: async ({ subjectId }) => (subjectId === "p1" ? { adult: true, ref: "kyc-p1" } : { adult: false }) } },
  { mode: "children", purposeId: DUTIES });                                // 32
  const consent = createConsentCapture({ consentStore, noticeRegistry, auditRecorder, clockSource, authorizationGuard: consentGuard,
    purposeRegister: registers.purposeRegister, subjectProfile });
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink, identityVerifier,
    contactSource, purposeRegister: registers.purposeRegister, purposeId: DUTIES, serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
  const held = new Set();                                                  // "subject|class" postgres-main still holds
  const erasureLedger = createMemoryErasureLedger();                       // 17 R12: outside the backed-up database
  const legalHoldRegister = createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: registers.dataInventory, clockSource });
  const makeErasureQueue = (adapter) => createErasureQueue({ adapter, dataInventory: registers.dataInventory,
    recipientRegister: registers.recipientRegister, purposeRegister: registers.purposeRegister, legalHoldRegister,
    retentionSchedule, processingLog: { lastProcessedAt: async () => "2026-12-01T00:00:00.000Z" },
    storeErasers: { "postgres-main": { restrict: async () => {}, erase: async (s, c) => { held.delete(`${s}|${c}`); },
      holds: async (s, c) => held.has(`${s}|${c}`) } },
    processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource, erasurePurposeId: DUTIES, erasureLedger });
  const erasureQueue = makeErasureQueue(createMemoryQueueAdapter());
  objections = createObjections({ adapter: purposeAdapter, purposeRegister: registers.purposeRegister,
    recipientRegister: registers.recipientRegister, authorizationGuard, auditRecorder, processorNotifier, erasureQueue, alertSink, clockSource });
  const purposeCheck = createPurposeCheck({ flowPurposeMap, purposeRegister: registers.purposeRegister,
    recipientRegister: registers.recipientRegister, consentStore, objectionRegister: objections, subjectProfile, authorizationGuard,
    auditRecorder, alertSink, clockSource, disclosureLog }, { securityPurposeId: SECURITY });   // 04, defaults
  // 03 takes the same wrapped guard as 02: a guardian withdraws for her ward with the permission she gave it under (R02, R07).
  const withdrawal = createWithdrawal({ consentStore, auditRecorder, authorizationGuard: consentGuard, clockSource, recipientRegister: registers.recipientRegister,
    processorNotifier, erasureQueue, purposeRegister: registers.purposeRegister, alertSink, adapter: createWithdrawalAdapter(), requestRegister,
    notifier }, { confirmWithinHours: 72 });
  const correctionStore = createMemoryCorrectionStore({ primary: "postgres-main",
    values: { "postgres-main": { u1: { email: "asha@old.example", name: "Asha" } } } });
  const correctionsApi = createCorrections({ correctionFieldRules: loadFieldRules(FIELD_RULES, registers.dataInventory), correctionStore,
    authorizationGuard, auditRecorder, requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter,
    recipientRegister: registers.recipientRegister, processorNotifier, identityVerifier, erasureQueue, disclosureLog, fieldCipher }, { purposeId: DUTIES });
  const exporter = createAccessExport({ identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
    dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
    disclosureLog, contactSource,
    storeReaders: { "postgres-main": async (subjectId, fields, ctx) => {
      const row = { email: `${subjectId}@example.in`, name: "Asha", ...extraData, ...(sealedRows[subjectId] ?? {}) };
      const sealed = fieldCipher.highRiskFields("postgres-main").filter((f) => fields.includes(f) && row[f] != null);
      return [{ data: sealed.length && ctx?.rightsRequestId                   // export/README.md, "Store readers": open 05's fields
        ? await fieldCipher.open(ctx, { store: "postgres-main", subjectId, purposeId: ctx.purposeId, rightsRequestId: ctx.rightsRequestId,
          resourceType: "access-request" }, row, sealed)
        : row }];
    } } },
  { purposeId: DUTIES });
  const storeScanners = { "postgres-main": { subjectsWith: async () => ({ subjectIds: breachSubjects,
    query: "SELECT DISTINCT user_id FROM users WHERE updated_at BETWEEN $2 AND $3" }) } };
  const breachTemplates = { get: async (templateId, language) => (templateId === "export-leak" && language === "en"
    ? { templateId, language, version: "1", approvedBy: "dpo1", approvedAt: "2026-12-01T00:00:00.000Z",
      slots: ["description", "consequences", "mitigation", "safetySteps", "contact"] } : null) };
  const breach = createBreachNotices({ adapter: createBreachAdapter(), dataInventory: registers.dataInventory, storeScanners, subjectProfile,
    disclosureLog, breachTemplates, notifier, contactSource, auditRecorder, alertSink, clockSource, authorizationGuard, requestRegister,
    purposeRegister: registers.purposeRegister },
  { purposeId: DUTIES, languages: ["en"], allowedOrigins: ["https://app.example.in"], templateIds: ["export-leak"],
    deadlines: { noticeHours: 24 } });                                     // 30: D8 decided, so no provisional alert
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  const ctxOf = (actorId, actorType, extra = {}) => auditContext.fromRequest({ session: { actorId, actorType }, requestId: `req-${actorId}-${extra.n ?? 1}`, address: "203.0.113.9" });
  return { alerts, stops, restricts, corrections, verifications, proofs, extraData, noticeRegistry, consent, consentStore, requestRegister,
    erasureQueue, withdrawal, correctionsApi, correctionStore, exporter, records, ctxOf, routeVerified, retentionSchedule,
    purposeCheck, objections, disclosureLog, fieldCipher, sealedRows, guardian, breach, sent, auditContext, authorizationGuard,
    held, erasureLedger, restoredErasureQueue: makeErasureQueue,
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

/** 04: a real send to the mailer through purposeCheck.disclose, which writes the one disclosureLog row 18 and 19 read. */
async function discloseEmail(a, subjectId = "u1") {
  return a.purposeCheck.disclose(a.auditContext.forJob("svc-mail", { requestId: "job-mail-1" }), "support-mail-send",
    { subjectId, recipientId: "mailer" });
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

test("scan fix: after a restore of the data and the queue tables, 17 replays from its ledger with 13's records", async () => {
  const a = app2();
  a.held.add("u1|marketing.prefs");
  const backupAt = "2026-12-28T10:00:00.000Z";
  const backup = new Set(a.held);                                          // taken before the erasure, queue tables included (empty)
  await a.erasureQueue.request({ subjectId: "u1", classIds: ["marketing.prefs"], trigger: "withdrawal" });
  a.setNow("2027-12-02T00:00:00.000Z");                                    // the r.8(3) year from the last processing has passed
  const due = await a.erasureQueue.runDue();
  assert.deepEqual(due.results.map((r) => r.status), ["erased"]);
  assert.ok(!a.held.has("u1|marketing.prefs"));
  assert.deepEqual(a.erasureLedger.all().map((e) => [e.subjectId, e.classId, e.store]), [["u1", "marketing.prefs", "postgres-main"]]);
  for (const k of backup) a.held.add(k);                                   // the restore brings the data back
  const restoredAdapter = createMemoryQueueAdapter();                      // and the queue as it was: no job rows
  assert.deepEqual(await restoredAdapter.erasedSince(backupAt), []);
  const out = await a.restoredErasureQueue(restoredAdapter).replay({ since: backupAt });
  assert.deepEqual(out, { replayed: 1, failed: [] });
  assert.ok(!a.held.has("u1|marketing.prefs"));
  const erases = a.records("data.erase");
  assert.equal(erases.length, 2);                                          // the erase and its replay, both through 13
  for (const r of erases)
    assert.deepEqual([r.outcome, r.actorId, r.actorType, r.subjectId, r.purposeId, r.resourceType, r.resourceId],
      ["success", "svc-erasure", "service", "u1", DUTIES, "data-class", "marketing.prefs"]);
  assert.deepEqual(a.alerts, []);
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
  await discloseEmail(a);                                                    // 18 tells the recipients 04's log names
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
  await discloseEmail(a);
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

// ---- Batch 4: purpose (04), minimise (05), masking (28), breach (30), guardian (32), on default options -------------

const asSession = (ctx, subjectId) => ({ subjectId, actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });

test("batch 4: a send through 04's purposeCheck.disclose is the disclosureLog row 19 shows and 18 picks its recipients from", async () => {
  const a = app2();
  const { dataClasses } = await discloseEmail(a);
  assert.deepEqual(dataClasses, ["contact.email"]);
  const [row] = await a.disclosureLog.forSubject("u1");
  assert.deepEqual([row.recipientId, row.purposeId, row.dataClasses, row.lawfulRequest, row.suppressed], ["mailer", "learner-support", ["contact.email"], false, false]);
  const [ev] = a.records("data.disclose");
  assert.deepEqual([ev.actorId, ev.actorType, ev.subjectId, ev.purposeId, ev.dataClasses], ["svc-mail", "service", "u1", "learner-support", ["contact.email"]]);
  const me = a.ctxOf("u1", "user");
  const doc = JSON.parse((await a.exporter.exportMine({ ...asSession(me), stepUpAt: "2026-12-28T09:59:00.000Z" })).body.toString("utf8"));
  assert.deepEqual(doc.sharedWith.map((r) => [r.recipientId, r.dataClasses]), [["mailer", ["contact.email"]]]);
  assert.deepEqual((await a.disclosureLog.forSubject("u2")), []);                            // u2: nothing disclosed, nothing told
  const res = await a.correctionsApi.submit(asSession(me, "u1"), { changes: [{ field: "email", value: "asha@new.example" }] });
  await a.correctionsApi.review({ actorId: "r1", actorType: "staff", requestId: "req-r1-1" }, res.body.reference, { decision: "approve" });
  assert.deepEqual(a.corrections.map((c) => c.recipientId), ["mailer"]);
  assert.deepEqual(a.alerts, []);
});

test("batch 4: a use with no consent and a use outside the purpose get the same 403 body and a purpose.denied record each", async () => {
  const a = app2();
  const job = a.auditContext.forJob("svc-offers", { requestId: "job-offers-1" });
  const noConsent = await a.purposeCheck.check(job, "offers-target", { subjectId: "u2" }).catch((e) => e);
  const outside = await a.purposeCheck.check(job, "offers-target", { subjectId: "u2", dataClasses: ["profile.name"] }).catch((e) => e);
  assert.deepEqual(purposeHttp(noConsent), purposeHttp(outside));
  assert.deepEqual([purposeHttp(noConsent).status, purposeHttp(noConsent).body.error ?? noConsent.code], [403, "purpose_denied"]);
  assert.deepEqual(a.records("purpose.denied").map((r) => [r.actorId, r.subjectId, r.purposeId, r.failureCategory, r.outcome]),
    [["svc-offers", "u2", "course-offers", "no_consent", "denied"], ["svc-offers", "u2", "course-offers", "class_outside_purpose", "denied"]]);
  await shownAndGranted(a, "u1");                                                             // 02's real record
  await a.purposeCheck.check(job, "offers-target", { subjectId: "u1" });                      // now allowed
  assert.deepEqual(a.alerts, []);
});

test("batch 4: one support read through 04's check and 07's findInScope writes exactly one data.read, with the flow's classes", async () => {
  const a = app2();
  const staff = a.ctxOf("s1", "staff");
  const people = { u1: { id: "u1", name: "Asha" } };
  const resolve = (id) => a.authorizationGuard.findInScope({ id: staff.actorId, type: staff.actorType }, "profile:read", id, {
    findOne: async (filter) => people[filter.id] ?? null, exists: async (x) => x in people,
    subjectOf: (r) => r.id, requestId: staff.requestId, purposeId: "learner-support" });
  // README "Order on a route": findInScope first (silent 404), then 04's check, then the read.
  const missing = await resolve("u999").catch((e) => e);
  assert.equal(missing.status, 404);
  assert.deepEqual([a.records("authz.denied").length, a.records("data.read").length], [0, 0]);   // nothing for a missing id
  const person = await resolve("u1");
  await a.purposeCheck.check(staff, "support-profile-read", { subjectId: person.id });
  assert.equal(person.name, "Asha");
  assert.deepEqual(a.records("data.read").map((r) => [r.actorId, r.subjectId, r.purposeId, r.dataClasses, r.requestId]),
    [["s1", "u1", "learner-support", ["profile.name", "contact.email"], staff.requestId]]);
  assert.deepEqual(a.alerts, []);
});

test("batch 4: an objection to an s.7(a) use stops the processor, hands the purpose's classes to 17 and refuses the next send", async () => {
  const a = app2();
  await discloseEmail(a);
  const me = a.ctxOf("u1", "user");
  const res = await a.objections.object(asSession(me, "u1"), { purposeId: "learner-support" });
  assert.ok(res.status === 201 || res.status === 200, String(res.status));
  assert.deepEqual(a.stops.map((x) => [x.recipientId, x.subjectId, x.purposeId, x.channel]), [["mailer", "u1", "learner-support", "any"]]);
  const status = await a.erasureQueue.statusFor("u1");
  assert.deepEqual(status.map((x) => [x.classId, x.trigger]).sort(), [["identity.govid", "objection"], ["profile.name", "objection"]]);   // email: still a ground
  assert.equal(await a.objections.has("u1", "learner-support"), true);
  const again = await discloseEmail(a).catch((e) => e);
  assert.equal(again.status, 403);
  assert.equal(a.records("purpose.denied").at(-1).failureCategory, "objected");
  assert.deepEqual(a.records("objection.received").map((r) => [r.actorId, r.subjectId, r.purposeId]), [["u1", "u1", "learner-support"]]);
  assert.deepEqual(a.alerts, []);
});

test("batch 4: 10's schema is built from 05's API names; 10 checks types first, 05 binds to inventory names; a stale schema is caught", () => {
  const registers = loadRegisters(REGISTERS_2, { groundFor: async () => true });
  const lists = loadFieldLists(JSON.parse(JSON.stringify({                                    // as read from field-lists.json
    "profile.edit": { kind: "write", store: "postgres-main", purposeId: "learner-support", required: ["displayName"],
      fields: [{ field: "name", as: "displayName" }, { field: "email", as: "email" }] },
    "profile.card": { kind: "response", store: "postgres-main", purposeId: "learner-support", fields: [{ field: "name", as: "displayName" }] },
  })), { ...registers, retentionSchedule: createRetentionSchedule(SCHEDULE_2) });
  const schema = Object.fromEntries(lists.schemaKeys("profile.edit").map((k) => [k, { type: "string", maxBytes: 120 }]));
  assert.deepEqual(lists.bind("profile.edit", validateInput({ displayName: "Asha", email: "a@example.in" }, schema)), { name: "Asha", email: "a@example.in" });
  assert.throws(() => validateInput({ displayName: { $ne: null } }, schema), (e) => e.status === 400);   // 10: a nested value, before 05
  assert.throws(() => lists.bind("profile.edit", { name: "Asha" }), (e) => e.status === 400 && e.code === "unknown_fields");
  assert.deepEqual(lists.shape("profile.card", { name: "Asha", email: "a@example.in" }), { displayName: "Asha" });
  assert.deepEqual(lists.checkSchema("profile.edit", { displayName: { type: "string", maxBytes: 120 } }), { ok: false, missing: ["email"], extra: [] });
});

test("batch 4: a 05 high-risk field is sealed, opened under its purpose with a data.read, and exported in clear for the person", async () => {
  const a = app2();
  a.sealedRows.u1 = await a.fieldCipher.seal({ store: "postgres-main", subjectId: "u1" }, { govid: "ABCDE1234F" });
  assert.ok(isSealedValue(a.sealedRows.u1.govid));
  const staff = a.ctxOf("s1", "staff");
  const opened = await a.fieldCipher.open(staff, { store: "postgres-main", subjectId: "u1", purposeId: "learner-support" }, a.sealedRows.u1, ["govid"]);
  assert.equal(opened.govid, "ABCDE1234F");
  const me = a.ctxOf("u1", "user");
  const out = await a.exporter.exportMine({ ...asSession(me), stepUpAt: "2026-12-28T09:59:00.000Z" });
  const doc = JSON.parse(out.body.toString("utf8"));
  assert.equal(doc.personalData[0].records[0].values.govid, "ABCDE1234F");                   // the person's own data, in clear
  assert.deepEqual(doc.manifest.withheld, []);
  const rid = a.records("data.export")[0].rightsRequestId;
  assert.deepEqual(a.records("data.read").map((r) => [r.actorId, r.subjectId, r.purposeId, r.dataClasses, r.rightsRequestId ?? null]),
    [["s1", "u1", "learner-support", ["identity.govid"], null], ["u1", "u1", DUTIES, ["identity.govid"], rid]]);
  assert.deepEqual(a.alerts, []);
});

test("batch 4: a parent with no 07 role consents for her child c1 through 32's guardianConsentGuard, and is refused for c2", async () => {
  const a = app2();
  await a.noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, { requestId: "req-ed1" });
  const parent = a.ctxOf("p1", "user");
  const notice = await a.noticeRegistry.current("en");
  const sessionFor = async (subjectId) => {
    const session = { ...asSession(parent, subjectId), language: "en" };
    return Object.assign(session, await a.noticeRegistry.markShown(session, { version: notice.version, hash: notice.hash }));
  };
  const choices = { choices: [{ purposeId: "course-offers", channel: "email", state: "granted" }] };
  const verified = await a.guardian.guardianVerifier.verify(parent, { subjectId: "c1", method: "held_details" });
  assert.equal(verified.subjectId, "c1");
  await assert.rejects(sessionFor("c2"), (e) => e.status === 404);                           // c2 is not her ward: 07 refuses
  const shownC1 = await sessionFor("c1");
  await assert.rejects(a.consent.capture({ ...shownC1, subjectId: "c2" }, choices, { guardian: verified }), (e) => e.status === 404);
  await assert.rejects(a.guardian.guardianVerifier.verify(parent, { subjectId: "c2", method: "held_details" }), (e) => e.status === 403);
  await assert.rejects(a.consent.capture(await sessionFor("c1"), choices), (e) => e.status === 403 && e.code === "proxy_not_allowed");   // no guardian result
  assert.deepEqual(await a.consent.capture(await sessionFor("c1"), choices, { guardian: verified }), { status: 201, body: { saved: 1 } });
  const row = await a.consentStore.latest("c1", "course-offers", "email");
  assert.deepEqual([row.guardianSubjectId, row.verificationMethod, row.verificationRef, row.actorId, row.proxy], ["p1", "held_details", "kyc-p1", "p1", true]);
  assert.equal(await a.consentStore.latest("c2", "course-offers", "email"), null);
  assert.deepEqual(a.records("guardian.verify").map((r) => [r.actorId, r.subjectId, r.outcome, r.purposeId]), [["p1", "c1", "success", DUTIES], ["p1", "c2", "failure", DUTIES]]);
  assert.deepEqual(a.alerts, []);
});

test("scan fix: the parent who consented for c1 withdraws it with 32's guardianVerifier result; not for c2; a plain proxy is refused", async () => {
  const a = app2();
  await a.noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, { requestId: "req-ed1" });
  const parent = a.ctxOf("p1", "user");
  const notice = await a.noticeRegistry.current("en");
  const shown = { ...asSession(parent, "c1"), language: "en" };
  Object.assign(shown, await a.noticeRegistry.markShown(shown, { version: notice.version, hash: notice.hash }));
  const verified = await a.guardian.guardianVerifier.verify(parent, { subjectId: "c1", method: "held_details" });
  await a.consent.capture(shown, { choices: [{ purposeId: "course-offers", channel: "email", state: "granted" }] }, { guardian: verified });
  const item = { purposeId: "course-offers", channel: "email" };
  await assert.rejects(a.withdrawal.withdraw(asSession(parent, "c2"), item, { guardian: verified }), (e) => e.status === 404);   // not her ward: 07
  const other = a.ctxOf("u1", "user");
  await assert.rejects(a.withdrawal.withdraw(asSession(other, "c1"), item), (e) => e.status === 404);      // a plain proxy: 07 refuses, out of scope
  await assert.rejects(a.withdrawal.withdraw(asSession(parent, "c1"), item, { guardian: { ...verified, subjectId: "c2" } }),
    (e) => e.status === 403 && e.code === "guardian_mismatch");                                     // a result made for another child
  const res = await a.withdrawal.withdraw(asSession(parent, "c1"), item, { guardian: verified });
  assert.equal(res.status, 201);
  const row = await a.consentStore.latest("c1", "course-offers", "email");
  assert.deepEqual([row.state, row.actorId, row.proxy, row.guardianSubjectId, row.verificationMethod, row.verificationRef],
    ["withdrawn", "p1", true, "p1", "held_details", "kyc-p1"]);
  const rec = a.records("consent.withdraw").find((r) => r.resourceType === "consent");
  assert.deepEqual([rec.actorId, rec.subjectId, rec.purposeId], ["p1", "c1", "course-offers"]);
  assert.deepEqual(a.alerts, []);
});

test("batch 4: a breach is opened, approved and sent through the notifier; the child's guardian is notified too", async () => {
  const a = app2();
  const im = a.ctxOf("im1", "staff");
  const facts = { en: { description: "An export file of email addresses was readable by others for a day",
    consequences: "You may receive emails that pretend to come from us", mitigation: "We removed the file and rotated the keys",
    safetySteps: "Do not reply to emails asking you to sign in" } };
  const inc = await a.breach.open(im, { scope: { classIds: ["contact.email"], from: "2026-12-20T00:00:00.000Z", to: "2026-12-28T00:00:00.000Z" },
    templateId: "export-leak", facts });
  assert.equal((await a.breach.resolveAffected(im, inc.incidentId)).affected, 2);
  await assert.rejects(a.breach.send(im, inc.incidentId), (e) => e.status === 409);          // not approved yet
  await a.breach.approve(a.ctxOf("dpo1", "staff"), inc.incidentId);
  await a.breach.send(im, inc.incidentId);
  const to = (id) => a.sent.filter((m) => m.subjectId === id);
  assert.ok(to("u1").length >= 1 && to("c1").length >= 1);
  assert.ok(to("p1").length >= 1 && to("p1").every((m) => m.data.forGuardian === true));   // the guardian of c1
  assert.equal(to("p1")[0].data.contact.email, CONTACT.email);
  const sentRecords = a.records("breach.notice.sent");
  assert.ok(sentRecords.every((r) => r.outcome === "success" && r.purposeId === DUTIES));
  assert.deepEqual([...new Set(sentRecords.map((r) => r.subjectId))].sort(), ["c1", "u1"]);   // the guardian's notice names the child
  assert.deepEqual(a.alerts, []);
});

test("batch 4: a guardian affected herself and told about her ward gets two notices, two report rows, and a rerun sends neither again", async () => {
  const a = app2({ breachSubjects: ["c1", "p1"] });
  const im = a.ctxOf("im1", "staff");
  const facts = { en: { description: "An export file of email addresses was readable by others for a day",
    consequences: "You may receive emails that pretend to come from us", mitigation: "We removed the file and rotated the keys",
    safetySteps: "Do not reply to emails asking you to sign in" } };
  const inc = await a.breach.open(im, { scope: { classIds: ["contact.email"], from: "2026-12-20T00:00:00.000Z", to: "2026-12-28T00:00:00.000Z" },
    templateId: "export-leak", facts });
  await a.breach.resolveAffected(im, inc.incidentId);
  await a.breach.approve(a.ctxOf("dpo1", "staff"), inc.incidentId);
  await a.breach.send(im, inc.incidentId);
  const toP1 = a.sent.filter((m) => m.subjectId === "p1" && m.channels?.[0] === "in-app");
  assert.deepEqual(toP1.map((m) => m.data.forGuardian).sort(), [false, true]);              // about herself, about c1
  const report = await a.breach.report(a.ctxOf("im1", "staff"), inc.incidentId);
  assert.deepEqual(report.rows.filter((r) => r.recipientId === "p1").map((r) => [r.subjectId, r.role]), [["c1", "guardian"], ["p1", "subject"]]);
  const before = a.sent.length;
  await a.breach.send(im, inc.incidentId);
  assert.equal(a.sent.length, before);
  assert.deepEqual(a.alerts, []);
});

test("batch 4: 28's non-prod guard refuses to start an environment that names a production endpoint", async () => {
  const alerts = [];
  const guard = createNonProdGuard({ clockSource: { now: () => new Date("2026-12-29T10:00:00.000Z") },
    alertSink: { raise: async (name, details) => { alerts.push({ name, ...details }); } } },
  { productionMarkers: ["db.prod.example.in"], productionKeyIds: ["kms-prod-1"] });
  await assert.rejects(guard.check({ environment: "qa", endpoints: { db: "postgres://app@db.prod.example.in:5432/app" },
    keyIds: { fieldEncryption: "kms-qa-1" }, outbound: "sink" }), (e) => e.status === 500 && e.code === "nonprod_unsafe");
  assert.deepEqual(alerts.map((x) => [x.name, x.environment]), [["nonprod-unsafe-start", "qa"]]);
  const ok = await guard.check({ environment: "qa", endpoints: { db: "postgres://app@db.qa.example.in:5432/app" },
    keyIds: { fieldEncryption: "kms-qa-1" }, outbound: "sink" });
  assert.equal(ok.treatAsProduction, false);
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
// 27: the CAPTCHA provider is a recipient of the security purpose (29 R12 refuses to start otherwise).
const REGISTERS_3 = { ...REGISTERS_2, recipientRegister: [...REGISTERS_2.recipientRegister, CAPTCHA_PROVIDER],
  purposeRegister: REGISTERS_2.purposeRegister.map((p) => (p.id === SECURITY ? { ...p, recipients: [CAPTCHA_PROVIDER.id] } : p)) };
const ORIGIN = "https://app.example.in";

function app3() {
  const alerts = [];
  let now = new Date("2026-12-29T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS_3);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const clientAddressResolver = createClientAddressResolver();                 // 12's: the socket peer here, no proxies
  const auditContext = createAuditContext({ clientAddressResolver });         // records and counters see one address
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ "identifier-hmac-key": "b2".repeat(32), "captcha-secret": "turnstile-secret-test-only" }), clockSource, alertSink,
    inventory: [{ name: "identifier-hmac-key", purpose: "identifier hashes for counters and records", owner: "security-lead", kind: "hmac-key",
      minBytes: 32, encoding: "hex", rotationDays: null, noRotationReason: "a rotation resets every counter" },
    { name: "captcha-secret", purpose: "29's provider secret", owner: "security-lead", kind: "api-key", minBytes: 16, rotationDays: 365 }],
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
  const captchaVerifier = realCaptchaVerifier({ secretStore, clockSource, alertSink, auditRecorder, recipientRegister: registers.recipientRegister });   // 29
  const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier,
    notifier: { send: async () => {} }, auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: SECURITY });
  // 14 R13: the README wires a durable spool (its own SQLite file); this in-memory one stands in for it and says so.
  const attemptSpool = { ...createMemoryEventBuffer(), durable: true };
  const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, eventBuffer: attemptSpool }, { purposeId: SECURITY });
  const logLines = [];
  const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger: { warn: async (m, f) => { logLines.push(f); }, error: async () => {} } },
    { allowedOrigins: [ORIGIN], securityPurposeId: SECURITY });
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink,
    identityVerifier: { verify: async ({ proof }) => (proof?.otp === "246810" ? { verified: true, subjectId: "u1", method: "otp", ref: "otp-1" } : { verified: false }) },
    contactSource: realContactSource({ authorizationGuard, auditRecorder, alertSink, clockSource, purposeRegister: registers.purposeRegister }),
    purposeRegister: registers.purposeRegister, purposeId: DUTIES, serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
  const httpReq = (extra = {}) => ({ method: "POST", path: "/api/signin", socket: { remoteAddress: "203.0.113.9" }, headers: {}, requestId: "req-3", ...extra });
  const verifyCalls = [];

  /**
   * The sign-in route of attempts/README.md and session/README.md: 12 decides and counts; 14 records 12's result, a
   * failure with outcomeFor, a success inside 09's session transaction; then the session's CSRF token (10).
   */
  let solved = 0;                                                            // each attempt solves a new CAPTCHA (single use)
  async function signin(identifier, password, { captchaToken = `human:signin:${++solved}` } = {}) {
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

// ---- Batch 5: 06, 08, 11, 15, 16, 20, 29, 37, 39 with the others, on default options, in the README's order -------

const ACCOUNT = "account-admin";
const KYC = "kyc-check";
const rowAt = (cls, purposeIds, storeName, fields) => ({ ...row(cls, purposeIds), fields,
  store: { name: storeName, country: "IN", region: "ap-south-1", encrypted: true } });
const REGISTERS_5 = {
  dataInventory: [rowAt("contact.email", [ACCOUNT, DUTIES], "postgres-main", ["email"]),
    rowAt("account.identifiers", [ACCOUNT, DUTIES], "identity-store", ["loginNameHash"]),     // 08's registry: hashes only
    rowAt("network.ip", [SECURITY], "postgres-main", ["ip"]),
    rowAt("identity.aadhaar", [KYC], "aadhaar-vault", ["aadhaarNumber"]),                       // 39's vault, sealed by 05
    rowAt("identity.aadhaar-ref", [KYC], "postgres-main", ["aadhaarRef", "aadhaarLast4"])],
  purposeRegister: [
    purpose(ACCOUNT, "s.7(a)", "service", ["contact.email", "account.identifiers"]),
    purpose(SECURITY, "s.7(a)", "service", ["network.ip"], { recipients: [CAPTCHA_PROVIDER.id] }),
    purpose(DUTIES, "s.7(d)", "legal", ["contact.email", "account.identifiers"], { groundBasis: "DPDP Act s.5, s.11 to s.14; r.8(3)" }),
    purpose(KYC, "consent", "service", ["identity.aadhaar", "identity.aadhaar-ref"]),
  ],
  recipientRegister: [CAPTCHA_PROVIDER],
};
const CATALOGUE_5 = {
  version: "2026-12-30",
  permissions: {
    "mfa:revoke": { self: true, event: null }, "mfa:reset": { event: null }, "mfa:link": { event: null },     // conventions, batch 5
    "personal-data:export": { self: true, purposeId: DUTIES }, "aadhaar:reveal": { event: null }, "contact:manage": { event: null },
  },
  roles: { "support-agent": { permissions: ["mfa:revoke", "mfa:reset"] }, "aadhaar-revealer": { permissions: ["aadhaar:reveal"] } },
};
// One schedule file (conventions, retentionSchedule): classId rows are 17's, the logType row is 15's.
const SCHEDULE_5 = [
  { classId: "contact.email", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
  { classId: "account.identifiers", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
  { classId: "network.ip", retainDays: 180, basis: "CERT-In directions", owner: "security-lead" },
  { classId: "identity.aadhaar", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
  { classId: "identity.aadhaar-ref", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" },
  { logType: "audit", kind: "audit", stores: ["audit-db"], ceilingDays: null, basis: "r.8(3)", owner: "security-lead",
    readers: ["support-agent"], integrity: "signed-digest", holdClasses: [] },
];
const LOG_INVENTORY = { reviewedAt: "2026-12-01", stores: [{ store: "audit-db", content: "13 audit records", owner: "security-lead",
  location: { country: "IN", region: "ap-south-1" }, kind: "live", periodDays: 366, disposal: "row-delete" }] };
const LOGIN_5 = { method: "POST", path: "/api/login" };
const ACCOUNTS_5 = { "asha@example.in": { id: "u1", password: "a long pass phrase" }, "sam@example.in": { id: "s1", password: "staff pass phrase" } };
/** 06's credentialStore reads the stored hash for the password step-up of accounts with no factor. */
const HASHES_5 = (async () => Object.fromEntries(await Promise.all(Object.values(ACCOUNTS_5).map(async (a) => [a.id, await hashPassword(a.password)]))))();
const SIEM_KEY = "siem-sender-key";
const AADHAAR = (() => { for (let d = 0; d < 10; d++) if (verhoeffValid(`23456789012${d}`)) return `23456789012${d}`; throw new Error("none"); })();
const ed = generateKeyPairSync("ed25519");

function app5() {
  const alerts = [], sent = [], shipped = [];
  let now = new Date("2026-12-30T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const onCallSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  // 16 first: every utility's alertSink is the forwarder, so each alert also reaches the SIEM (siem/README.md).
  const siemOutbox = createMemoryOutbox();
  const alertSink = createAlertForwarder({ alertSink: onCallSink, outbox: siemOutbox, clockSource }, { source: "api" });
  const registers = loadRegisters(REGISTERS_5);
  const hex = (b) => b.repeat(32);
  const keys = { "identifier-hmac-key": hex("b2"), "mfa-seal-key": hex("c3"), "captcha-secret": "turnstile-secret-test-only",
    "token-signing-key": ed.privateKey.export({ type: "pkcs8", format: "pem" }), "log-integrity-key": hex("d4"), [SIEM_KEY]: hex("e5"),
    "aadhaar-vault-key": hex("f6") };
  const secretStore = createSecretStore({ provider: createMemoryProvider(keys), clockSource, alertSink,
    inventory: Object.keys(keys).map((name) => ({ name, purpose: name, owner: "security-lead",
      kind: name === "token-signing-key" ? "signing-key" : name === "captcha-secret" ? "api-key" : "hmac-key", minBytes: 16,
      rotationDays: null, noRotationReason: "test keys" })) });
  const redactionFilter = createRedactionFilter({ secretStore });                           // 08: the one filter, 13 to 16
  const auditAdapter = createAuditAdapter();
  // 16's trigger (siem/README.md): each inserted audit record is copied into the outbox in the same write.
  const auditRecorder = createAuditRecorder({ adapter: { ...auditAdapter, async insert(tx, record) {
    const out = await auditAdapter.insert(tx, record);
    await siemOutbox.transaction((t) => siemOutbox.enqueue(t, [{ kind: "audit", payload: record }]));
    return out;
  } }, clockSource, alertSink, redactionFilter });
  const clientAddressResolver = createClientAddressResolver();
  const auditContext = createAuditContext({ clientAddressResolver });
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", s1: "staff", s2: "staff", "svc-kyc": "service" },
    assignments: [["s2", "support-agent"], ["svc-kyc", "aadhaar-revealer"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE_5), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  const { sessionStore, sessionGuard } = createSessions({ adapter: createSessionAdapter(), clockSource, alertSink, auditRecorder,
    authorizationGuard, securityPurposeId: SECURITY });                                        // 09
  const rateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource, alertSink }, { policies: D1_ANSWERS });   // 12
  const identifierHasher = createIdentifierHasher({ secretStore });                           // 14: one hasher for 08, 12, 14
  const notifier = { send: async (subjectId, templateId, data) => { sent.push({ subjectId, templateId, data }); return { status: "sent" }; } };
  const captchaVerifier = realCaptchaVerifier({ secretStore, clockSource, alertSink, auditRecorder, recipientRegister: registers.recipientRegister });   // 29
  const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier, auditRecorder,
    alertSink, clockSource, authorizationGuard }, { securityPurposeId: SECURITY });
  const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, eventBuffer: { ...createMemoryEventBuffer(), durable: true },
    redactionFilter }, { purposeId: SECURITY });                                               // 14, with 08's filter for the User-Agent
  // 06 after 14. Host bindings: the password list, the passkey library and the IdP keys (none used here).
  const hostIdentityVerifier = { verify: async ({ subjectId, strength, proof }) => ({ verified: proof === "id-checked", subjectId, method: strength, ref: `${strength}-1` }) };
  const mfa = createMfa({ adapter: createMfaAdapter(), authPolicy: loadAuthPolicy({ routes: [{ ...LOGIN_5, kind: "password", factors: ["password"] },
    { method: "POST", path: "/api/login/second", kind: "second-factor", factors: ["passkey", "totp", "recovery"] }] }),
  sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard, roleStore, secretStore, notifier, alertSink, clockSource,
  credentialStore: { isBreached: async () => false, setPasswordHash: async (id, h) => { (await HASHES_5)[id] = h; },
    passwordHash: async (id) => (await HASHES_5)[id] ?? null }, identityVerifier: hostIdentityVerifier,
  webauthnVerifier: { verifyAssertion: async () => ({ verified: false }), verifyRegistration: async () => ({ verified: false }) },
  identityProviderClient: { jwks: async () => ({ keys: [] }) } },
  { securityPurposeId: SECURITY, origin: "https://app.example.in", rpId: "example.in" });     // resetLinkMinutes TBD: mfa-provisional
  // 11 after 09: every refresh family wraps a 09 session.
  const tokenIssuer = createTokenIssuer({ secretStore, sessionStore, sessionGuard, adapter: createTokenAdapter(), auditRecorder, clockSource },
    { issuer: "https://auth.example.in", signingKey: { name: "token-signing-key", alg: "EdDSA" }, audiences: { "orders-api": ["orders:read"] },
      securityPurposeId: SECURITY });
  const tokenValidator = createTokenValidator({ keySource: { fetchJwks: async () => tokenIssuer.jwks() }, clockSource, alertSink },
    { issuer: "https://auth.example.in", audience: "orders-api", algorithms: ["EdDSA"] });
  const contactSource = realContactSource({ authorizationGuard, auditRecorder, alertSink, clockSource, purposeRegister: registers.purposeRegister });   // 20, before 31
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink,
    identityVerifier: mfa.identityVerifier, contactSource, purposeRegister: registers.purposeRegister, purposeId: DUTIES,
    serviceActorId: "rights-desk", deadlines: { grievance: 30 } });                            // 31: step-up checked by 06
  const retentionSchedule = createRetentionSchedule(SCHEDULE_5.filter((r) => "classId" in r));
  const legalHoldRegister = createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: registers.dataInventory, clockSource });
  const fieldCipher = createFieldCipher({ dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink },
    { highRiskClasses: { "identity.aadhaar": "aadhaar-vault-key" } });                         // 05
  const aadhaar = createAadhaarHandling({ adapter: createMemoryVaultAdapter(), fieldCipher, authorizationGuard, auditRecorder,
    purposeRegister: registers.purposeRegister, dataInventory: registers.dataInventory, alertSink, clockSource },
  { need: "number", storage: "vault", reveal: "service-role", legalBasis: { [KYC]: "Statute X s.1 (counsel memo 7)" },
    identityDocuments: ["aadhaar", "passport"], keyProtection: HSM_PROTECTION });              // 39 with 05's cipher
  const idsAdapter = createIdsAdapter();
  const actorRegistry = createActorRegistry({ adapter: idsAdapter, identifierHasher, auditRecorder, clockSource, alertSink, sessionStore,
    purposeRegister: registers.purposeRegister }, { purposeId: ACCOUNT });                     // 08 after 14's hasher
  const identityEraser = createIdentityEraser({ adapter: idsAdapter }, { classIds: ["account.identifiers"] });
  const identityMappingStore = createIdentityMap({ adapter: idsAdapter, auditRecorder, clockSource, alertSink, authorizationGuard,
    recipientRegister: registers.recipientRegister }, { purposeId: ACCOUNT });                 // 08's public IDs, same store
  const erasureLedger = createMemoryErasureLedger();
  const erasureQueue = createErasureQueue({ adapter: createMemoryQueueAdapter(), dataInventory: registers.dataInventory,
    recipientRegister: registers.recipientRegister, purposeRegister: registers.purposeRegister, legalHoldRegister, retentionSchedule,
    processingLog: { lastProcessedAt: async () => "2026-12-01T00:00:00.000Z" },
    storeErasers: { "postgres-main": { restrict: async () => {}, erase: async () => {}, holds: async () => false },
      "identity-store": identityEraser, "aadhaar-vault": aadhaar.storeEraser },              // 08's and 39's erasers
    processorNotifier: { stop: async () => ({ confirmed: true }), restrict: async () => ({ confirmed: true }), erase: async () => ({ confirmed: true }),
      correct: async () => ({ confirmed: true }) },
    requestRegister, notifier, auditRecorder, alertSink, clockSource, erasurePurposeId: DUTIES, erasureLedger });   // 17
  const exporter = createAccessExport({ identityVerifier: mfa.identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder,
    clockSource, alertSink, ...registers, disclosureLog: createDisclosureLog({ adapter: createPurposeAdapter() }), contactSource,
    storeReaders: { "postgres-main": async (subjectId) => [{ data: { email: `${subjectId}@example.in` } }],
      "identity-store": async () => [], "aadhaar-vault": async () => [] } },
  { purposeId: DUTIES });                                                                      // 19 with 06's step-up
  // 15 after 17: the same legalHoldRegister and schedule file.
  const logAdapter = createMemoryLogAdapter();
  const logPlan = loadLogPlan({ logInventory: LOG_INVENTORY, retentionSchedule: SCHEDULE_5 },
    { recipientRegister: registers.recipientRegister, dataInventory: registers.dataInventory });
  const logStores = { "audit-db": createMemoryLogStore() };
  const logExpiryJob = createLogExpiryJob({ logPlan, logStores, legalHoldRegister, adapter: logAdapter, auditRecorder, alertSink, clockSource,
    purposeId: DUTIES });
  const logIntegrity = createLogIntegrity({ adapter: logAdapter, secretStore, alertSink, clockSource });
  // 16's shipper and the collector it sends to (here in process; in production over 16's HTTPS sender).
  const collector = createCollector({ secretStore, redactionFilter, alertSink: onCallSink, clockSource },
    { senders: { api: { keyName: SIEM_KEY } }, maxDriftMs: 1000 });
  const siemStore = { send: async (batch) => { shipped.push(batch); const r = await collector.accept("api", batch); return { acknowledged: r.accepted === batch.count }; } };
  const shipper = createSiemShipper({ outbox: siemOutbox, siemStore, secretStore, redactionFilter, alertSink: onCallSink, clockSource, auditRecorder },
    { source: "api", keyName: SIEM_KEY, capacity: 100_000, securityPurposeId: SECURITY });

  const httpReq = (extra = {}) => ({ method: "POST", path: "/api/login", socket: { remoteAddress: "203.0.113.9" }, headers: {}, requestId: "req-5", ...extra });
  const publicCtx = () => auditContext.fromRequest(httpReq(), { publicRoute: true });
  const ctxOf = (session) => auditContext.fromRequest(httpReq({ session: { actorId: session.actorId, actorType: session.actorType } }));
  /** The sign-in route of mfa/README.md: 12 decides and counts, 14 records a failure, 06 takes a 200 to the second step. */
  async function password(identifier, typed = ACCOUNTS_5[identifier]?.password) {
    const req = httpReq();
    const ctx = auditContext.fromRequest(req, { publicRoute: true });
    const out = await authThrottle.signin(req, { identifier }, async () => {
      const a = ACCOUNTS_5[identifier];                                    // the host's check (06's verifyPassword in production)
      return { ok: a !== undefined && a.password === typed, accountId: a?.id ?? null };
    }, ctx);
    if (out.status !== 200) {
      await attempts.record(ctx, { flow: "signin", channel: "web", identifierHash: out.identifierHash, accountId: out.accountId,
        outcome: outcomeFor(out.failureCategory), category: out.failureCategory });
      return out;
    }
    return mfa.afterPassword(ctx, { route: LOGIN_5, accountId: out.accountId, identifierHash: out.identifierHash, priorFailures: out.priorFailures });
  }
  const code = (secret) => totpCode(base32Decode(secret), Math.floor(now.getTime() / 30000));
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, sent, shipped, records, auditContext, sessionStore, sessionGuard, mfa, tokenIssuer, tokenValidator, contactSource,
    requestRegister, exporter, actorRegistry, identityEraser, identityMappingStore, authorizationGuard, erasureQueue, erasureLedger, legalHoldRegister, aadhaar, fieldCipher,
    logStores, logExpiryJob, logIntegrity, shipper, alertSink, redactionFilter, password, publicCtx, ctxOf, code, auditAdapter, auditRecorder,
    advance: (ms) => { now = new Date(now.getTime() + ms); } };
}

/** A real use of a person's email by a job: 13's record names the class it processed (17's processingLog, 15's holds). */
const recordUse = (a, ctx, subjectId) => a.auditRecorder.write({ ...ctx, eventType: "data.read", outcome: "success", subjectId,
  resourceType: "contact", resourceId: subjectId, purposeId: ACCOUNT, dataClasses: ["contact.email"] });

/** A staff account's first sign-in enrols a TOTP inside the challenge (06 D1), then signs in with password and code. */
async function staffWithTotp(a) {
  const first = await a.password("sam@example.in");
  assert.deepEqual([first.status, first.enrolRequired], [202, true]);
  const start = await a.mfa.startEnrolment({ challenge: first.challenge }, a.publicCtx(), { kind: "totp" });
  await a.mfa.confirmEnrolment({ challenge: first.challenge }, a.publicCtx(), { factorId: start.factorId, code: a.code(start.secret) });
  a.advance(31_000);                                                       // the next code is a new time step
  return start.secret;
}

test("batch 5: 12's sign-in, then 06's second step, gives a new 09 session; a wrong code names the proved account, never anonymous", async () => {
  const a = app5();
  const secret = await staffWithTotp(a);
  const ch = await a.password("sam@example.in");
  assert.equal(ch.status, 202);
  assert.equal(ch.session, undefined);                                     // no session before the second factor
  await assert.rejects(a.mfa.complete(a.publicCtx(), { challenge: ch.challenge, method: "totp", code: "000000" }), (e) => e.status === 401);
  const ch2 = await a.password("sam@example.in");
  const { session } = await a.mfa.complete(a.publicCtx(), { challenge: ch2.challenge, method: "totp", code: a.code(secret) });
  const view = await a.sessionGuard.check(session.sessionId, { userInitiated: true });
  assert.deepEqual([view.actorId, view.actorType], ["s1", "staff"]);
  const fail = a.records("auth.mfa").find((r) => r.outcome === "failure");
  assert.deepEqual([fail.actorId, fail.actorType, fail.subjectId, fail.failureCategory], ["s1", "staff", "s1", "bad_otp"]);
  assert.deepEqual(a.records("auth.mfa").filter((r) => r.outcome === "success").map((r) => r.actorId), ["s1", "s1"]);   // enrolment, then sign-in
  assert.ok(a.records("auth.signin").every((r) => r.outcome === "success" && r.actorId === "s1"));   // one per password step
  // An end user with no factor signs in on the password alone (06 D1).
  const user = await a.password("asha@example.in");
  assert.deepEqual([user.status, user.session.actorId], [200, "u1"]);
  assert.deepEqual(a.alerts.map((x) => x.name), ["mfa-provisional"]);                           // D-value TBD, said once at start
});

test("batch 5: 19's download asks 06's step-up through identityVerifier; 31 records the step-up and closes the row", async () => {
  const a = app5();
  const secret = await staffWithTotp(a);
  const ch = await a.password("sam@example.in");
  const { session } = await a.mfa.complete(a.publicCtx(), { challenge: ch.challenge, method: "totp", code: a.code(secret) });
  a.advance(31_000);
  const ctx = a.ctxOf(session);
  const asExportSession = { actorId: session.actorId, actorType: session.actorType, requestId: ctx.requestId, sourceAddress: ctx.sourceAddress };
  await assert.rejects(a.exporter.exportMine(asExportSession, { proof: { challenge: "x".repeat(43), method: "totp", code: "000000" } }),
    (e) => e.status === 401);                                              // no step-up challenge: refused
  const su = await a.mfa.beginStepUp(session, ctx);
  const res = await a.exporter.exportMine(asExportSession, { proof: { challenge: su.challenge, method: "totp", code: a.code(secret) } });
  assert.equal(res.status, 200);
  const rid = a.records("data.export").at(-1).rightsRequestId;
  const row = await a.requestRegister.get(rid);
  assert.deepEqual([row.subjectId, row.status, row.outcome, row.verificationMethod], ["s1", "closed", "fulfilled", "step-up"]);
  assert.equal(JSON.parse(res.body.toString("utf8")).contact.email, CONTACT.email);           // 20's contact in the file
  assert.ok(a.records("auth.stepup").some((r) => r.outcome === "success" && r.actorId === "s1"));
  assert.ok(!JSON.stringify(a.records()).includes(a.code(secret)));
});

test("batch 5: 11's tokens ride on a 09 session: validate, rotate (active resets idle), and a reused refresh token revokes the family", async () => {
  const a = app5();
  await a.tokenIssuer.checkKeys();
  const user = await a.password("asha@example.in");
  const t = await a.tokenIssuer.issue(user.session.sessionId, { clientId: "mobile-app", audience: "orders-api", scope: "orders:read" }, a.publicCtx());
  const who = await a.tokenValidator.fromRequest({ url: "/api/orders", headers: { authorization: `Bearer ${t.access_token}` } });
  assert.deepEqual([who.actorId, who.actorType], ["u1", "user"]);
  a.advance(10 * 60_000);                                                  // 10 of 15 idle minutes
  const t2 = await a.tokenIssuer.refresh(t.refresh_token, { clientId: "mobile-app", active: true }, a.publicCtx());
  a.advance(10 * 60_000);                                                  // 20 minutes after sign-in: alive because of `active`
  const t3 = await a.tokenIssuer.refresh(t2.refresh_token, { clientId: "mobile-app" }, a.publicCtx());
  await assert.rejects(a.tokenIssuer.refresh(t2.refresh_token, { clientId: "mobile-app" }, a.publicCtx()), (e) => e.status === 400 && e.code === "invalid_grant");
  await assert.rejects(a.tokenIssuer.refresh(t3.refresh_token, { clientId: "mobile-app" }, a.publicCtx()), (e) => e.status === 400);   // family revoked
  assert.deepEqual(a.records("token.reuse").map((r) => [r.actorId, r.outcome]), [["u1", "denied"]]);
  assert.equal(a.records("token.refresh").filter((r) => r.outcome === "success").length, 2);
  await a.sessionStore.terminateAllFor("u1");                              // 09 ends the session: a new token for it fails
  await assert.rejects(a.tokenIssuer.issue(user.session.sessionId, { clientId: "mobile-app", audience: "orders-api", scope: "orders:read" }),
    (e) => e.status >= 400);
});

test("batch 5: 08's identity eraser runs through the real 17 queue: restricted now, erased after the r.8(3) year, written to the ledger", async () => {
  const a = app5();
  const admin = a.auditContext.fromRequest({ session: { actorId: "s2", actorType: "staff" }, requestId: "req-s2", socket: { remoteAddress: "203.0.113.9" }, headers: {} });
  const { actorId } = await a.actorRegistry.register(admin, { actorType: "user", loginName: "priya.sharma@example.in" });
  await a.erasureQueue.request({ subjectId: actorId, classIds: ["account.identifiers"], trigger: "request" });
  const [job] = await a.erasureQueue.statusFor(actorId);
  const run = await a.erasureQueue.runErasure({ subjectId: actorId, classIds: ["account.identifiers"], trigger: "request" });
  assert.deepEqual(run.classes.map((c) => [c.status, c.keptReason]), [["restricted", "retention"]]);   // 17's schedule: 365 days
  assert.deepEqual(await a.actorRegistry.actorForSignIn("priya.sharma@example.in"), { allowed: false, reason: "disabled" });
  assert.equal(job.classId, "account.identifiers");
  a.advance(366 * 86_400_000);
  const due = await a.erasureQueue.runDue();
  assert.deepEqual(due.results.map((r) => r.status), ["erased"]);
  assert.equal((await a.actorRegistry.get(actorId)).status, "erased");     // the ID is kept, never reassigned
  assert.deepEqual(a.erasureLedger.all().map((e) => [e.subjectId, e.classId, e.store]), [[actorId, "account.identifiers", "identity-store"]]);
  assert.ok(a.records("data.erase").some((r) => r.subjectId === actorId && r.outcome === "success"));
  assert.ok(!JSON.stringify(a.records()).toLowerCase().includes("priya"));  // 13 holds the opaque ID only
});

test("batch 5: 15's expiry erases 13's records past the ceiling and keeps the one under a 17 legal hold", async () => {
  const a = app5();
  const job = a.auditContext.forJob("svc-mail", { requestId: "job-1" });
  for (const subjectId of ["u1", "u2"]) await recordUse(a, job, subjectId);                  // real 13 records, with their class
  for (const r of a.records("data.read")) await a.logStores["audit-db"].append(r);         // the audit-db log store holds 13's table
  await a.legalHoldRegister.place({ subjectId: "u1", classId: "contact.email", reason: "Case 2027-14", endsAt: "2028-06-30T00:00:00.000Z", placedBy: "s2" });
  a.advance(400 * 86_400_000);                                             // past the 366-day ceiling (r.8(3) + one job interval)
  const run = await a.logExpiryJob.run();
  assert.deepEqual(a.logStores["audit-db"].all().map((r) => r.subjectId), ["u1"]);
  assert.deepEqual(run.results.map((r) => [r.store, r.status, r.count, r.held]), [["audit-db", "erased", 1, 1]]);
  const erase = a.records("data.erase").find((r) => r.resourceId === "audit-db");
  assert.deepEqual([erase.actorId, erase.actorType, erase.purposeId, erase.requestId], ["svc-log-expiry", "service", DUTIES, run.runId]);
});

test("batch 5: 16's forwarder is every utility's alert sink; the shipper sends 13's records and the alerts, and 15 seals the same digest", async () => {
  const a = app5();
  for (const subjectId of ["u1", "u2"]) await recordUse(a, a.auditContext.forJob("svc-mail", { requestId: "job-1" }), subjectId);
  await a.alertSink.flush();                                               // mfa-provisional, raised by 06 at start
  const out = await a.shipper.drain();
  assert.ok(out.sent >= 2, JSON.stringify(out));
  const audit = a.shipped.find((b) => b.logType === "audit");
  const alerts = a.shipped.find((b) => b.logType === "alert");
  assert.deepEqual(audit.records.map((r) => [r.eventType, r.subjectId]), [["data.read", "u1"], ["data.read", "u2"]]);
  assert.deepEqual(alerts.records.map((r) => r.name), ["mfa-provisional"]);
  assert.ok(a.alerts.some((x) => x.name === "mfa-provisional"));           // and on call, through the same raise
  // 15: the batch is the shared LogBatch; its digest is 15's, so seal, verify and shipped agree.
  const manifest = await a.logIntegrity.seal(audit);
  assert.equal(manifest.digest, audit.digest);
  assert.deepEqual(await a.logIntegrity.verifyBatch(audit, manifest), { ok: true, problems: [] });
  assert.equal(await a.logIntegrity.shipped({ logType: audit.logType, store: audit.store, digest: audit.digest }), true);
  assert.ok(!a.alerts.some((x) => x.name.startsWith("siem-")));            // nothing dropped, forged or redacted
});

test("batch 5: 39 seals the Aadhaar number with 05's cipher in the vault, reveals it to the service role with a data.read, and 08's filter masks it", async () => {
  const a = app5();
  const user = { actorId: "u1", actorType: "user", requestId: "req-kyc", sourceAddress: "203.0.113.9" };
  const kept = await a.aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: AADHAAR });
  assert.deepEqual([kept.last4, kept.masked], [AADHAAR.slice(-4), `XXXX XXXX ${AADHAAR.slice(-4)}`]);
  assert.ok(!JSON.stringify(a.records()).includes(AADHAAR));
  await assert.rejects(a.aadhaar.reveal(user, { referenceKey: kept.referenceKey, purposeId: KYC }), (e) => e.status === 403);
  const svc = a.auditContext.forJob("svc-kyc", { requestId: "job-kyc" });
  const { number } = await a.aadhaar.reveal(svc, { referenceKey: kept.referenceKey, purposeId: KYC });
  assert.equal(number, AADHAAR);
  assert.deepEqual(a.records("data.read").map((r) => [r.actorId, r.subjectId, r.purposeId, r.dataClasses]),
    [["svc-kyc", "u1", KYC, ["identity.aadhaar"]]]);                       // 05's open writes it before the value returns
  assert.equal(a.redactionFilter.text(`kyc ${AADHAAR}`), "kyc [aadhaar]");  // the one filter (08) masks it in logs
  await a.erasureQueue.request({ subjectId: "u1", classIds: ["identity.aadhaar"], trigger: "request" });
  await a.erasureQueue.runErasure({ subjectId: "u1", classIds: ["identity.aadhaar"], trigger: "request" });
  await assert.rejects(a.aadhaar.reveal(svc, { referenceKey: kept.referenceKey, purposeId: KYC }), (e) => e.status === 404);   // 17 restricted it
});

test("batch 5: 37's gate over the kit's own tests (20 and 29) maps every result to a T-case: no stale ID, no failure", async () => {
  const here = fileURLToPath(new URL(".", import.meta.url));
  const controls = await loadControls(fileURLToPath(new URL("../controls", import.meta.url)));
  const suites = kitSuites(controls, here).filter((x) => ["20", "29"].includes(x.control));
  assert.equal(suites.length, 2);
  const results = await runSuites(suites, { concurrency: 2 });
  const report = evaluate({ controls, results }, { clockSource: { now: () => new Date("2026-12-30T10:00:00.000Z") }, gate: [] });
  assert.deepEqual(report.problems.filter((p) => p.severity === "error"), []);
  assert.equal(report.ok, true);
  for (const id of ["20", "29"]) assert.ok(report.controls.find((c) => c.id === id).tests.some((t) => t.status === "pass"), id);
});

test("batch 5: 08's 404 for an unknown or restricted public ID is 07's out-of-scope answer, byte for byte; output shows \"restricted\"", async () => {
  const a = app5();
  const outOfScope = await a.authorizationGuard.require("u1", "personal-data:export", "s1").then(() => "allowed", (e) => JSON.stringify(accessToHttp(e)));
  const admin = a.auditContext.fromRequest({ session: { actorId: "s2", actorType: "staff" }, requestId: "req-s2", socket: { remoteAddress: "203.0.113.9" }, headers: {} });
  const { actorId } = await a.actorRegistry.register(admin, { actorType: "user", loginName: "priya.sharma@example.in" });
  const pub = await a.identityMappingStore.publicIdFor("account", actorId, { subjectId: actorId });
  const unknown = await a.identityMappingStore.internalKeyFor("account", "7c9e6679-7425-40de-944b-e07fc1f90ae7").catch((e) => JSON.stringify(idsToHttp(e)));
  await a.erasureQueue.request({ subjectId: actorId, classIds: ["account.identifiers"], trigger: "request" });
  await a.erasureQueue.runErasure({ subjectId: actorId, classIds: ["account.identifiers"], trigger: "request" });   // 17 restricts now
  const restricted = await a.identityMappingStore.internalKeyFor("account", pub).catch((e) => JSON.stringify(idsToHttp(e)));
  assert.deepEqual([unknown, restricted], [outOfScope, outOfScope]);
  assert.equal(await a.identityMappingStore.displayIdFor("account", actorId), "restricted");         // a CSV line, never the internal key
  await assert.rejects(a.identityMappingStore.publicIdFor("account", actorId), (e) => e.status === 409);
});

test("batch 5: a learner with no second factor steps up with her password (06 D1) for 19's download and changes her password; 14 records the User-Agent", async () => {
  const a = app5();
  const UA = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";
  const user = await a.mfa.afterPassword({ ...a.publicCtx(), userAgent: UA }, { route: LOGIN_5, accountId: "u1", identifierHash: "h".repeat(43), priorFailures: 0 });
  assert.equal(user.status, 200);
  assert.equal(a.records("auth.signin").at(-1).userAgent, UA);                                          // 06 -> 14 -> 13
  const ctx = a.ctxOf(user.session);
  const session = { actorId: "u1", actorType: "user", requestId: ctx.requestId, sourceAddress: ctx.sourceAddress };
  await assert.rejects(a.exporter.exportMine(session, { proof: { method: "password", password: "wrong pass phrase" } }), (e) => e.status === 401);
  const res = await a.exporter.exportMine(session, { proof: { method: "password", password: ACCOUNTS_5["asha@example.in"].password } });
  assert.equal(res.status, 200);
  const row = await a.requestRegister.get(a.records("data.export").at(-1).rightsRequestId);
  assert.deepEqual([row.subjectId, row.status, row.verificationMethod], ["u1", "closed", "step-up"]);    // 31 keeps the strength asked
  assert.deepEqual(a.records("auth.stepup").map((r) => [r.subjectId, r.outcome]), [["u1", "failure"], ["u1", "success"]]);
  // Staff (D1 requires a factor) cannot use the password route, even with the right password.
  assert.deepEqual(await a.mfa.identityVerifier.verify({ subjectId: "s1", strength: "step-up", proof: { method: "password", password: ACCOUNTS_5["sam@example.in"].password } }),
    { verified: false });
  assert.deepEqual(await a.mfa.changePassword(user.session, ctx, { newPassword: "a brand new long phrase", currentPassword: ACCOUNTS_5["asha@example.in"].password }), { changed: true });
  assert.ok(await verifyPassword((await HASHES_5).u1, "a brand new long phrase"));
});

test("batch 5: 37 runs a suite through its own command (node --import ... --test) and counts a T-case marked N/A as met, listed in the evidence", async () => {
  const here = fileURLToPath(new URL(".", import.meta.url));
  const controls = await loadControls(fileURLToPath(new URL("../controls", import.meta.url)));
  const [suite] = kitSuites(controls, here).filter((x) => x.control === "20");
  const results = await runSuites([{ ...suite, args: ["--import", "data:text/javascript,globalThis.__viaImport = 1", "--test"] }]);
  assert.ok(results.length > 5 && results.every((r) => r.status === "pass"), JSON.stringify(results.filter((r) => r.status !== "pass")));
  const first = evaluate({ controls, results }, { clockSource: { now: () => new Date("2026-12-30T10:00:00.000Z") }, gate: ["20"] });
  const open = first.controls.find((c) => c.id === "20").tests.find((t) => t.status === "missing" || t.status === "manual");
  assert.ok(open, "20 has a case the kit's tests do not prove");
  const reason = "the host proves it in its own browser suite";
  const report = evaluate({ controls, results }, { clockSource: { now: () => new Date("2026-12-30T10:00:00.000Z") }, gate: ["20"],
    notApplicable: [{ control: "20", test: open.id, reason }] });
  const t = report.controls.find((c) => c.id === "20").tests.find((x) => x.id === open.id);
  assert.deepEqual([t.status, t.naReason], ["n/a", reason]);
  assert.deepEqual(report.notApplicable, [{ control: "20", test: open.id, reason }]);
  assert.ok(!report.problems.some((p) => p.id === open.id));
});
