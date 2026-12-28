// Kit-level test: the five utilities wired together with their DEFAULT options and no adapter, wrapper or second
// recorder in between, as a host app would wire them. Each utility's own tests prove its control; this file proves
// that their contracts fit (purposeId on every event, role fields, D2 failure modes, list events, types of calls).
// Run: node --test skill/utilities/*.test.mjs skill/utilities/*/*.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "./audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, createScopeResolver, loadCatalogue } from "./access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as createConsentAdapter } from "./consent/consent.mjs";
import { loadRegisters } from "./registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "./secrets/secrets.mjs";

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
  const terminated = [];
  const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY,
    sessionStore: { terminateAllFor: async (id) => { terminated.push(id); } } });
  const consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore, alertSink, clockSource });
  const consent = createConsentCapture({
    consentStore, authorizationGuard, auditRecorder, clockSource, purposeRegister: registers.purposeRegister,
    noticeRegistry: { current: async (language) => ({ version: "1", hash: "notice-hash", language }) },
  });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, auditAdapter, auditRecorder, auditContext, authorizationGuard, roleAdmin, consent, consentStore, records, terminated };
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
  assert.deepEqual(a.terminated, ["s2"]);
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
