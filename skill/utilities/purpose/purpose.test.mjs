// Tests for purpose.mjs, named by the T-IDs of ../../controls/04-enforce-purpose-restriction.md §9.
// Wired with the REAL audit recorder (13, default options), guard (07), registers (27) and consent store (02).
// Run: node --test skill/utilities/purpose/purpose.test.mjs
//
// host-tested: T01 (register fields: 27's loadRegisters and an examine of the D2 record), T18 (inactivity erasure job
// only for a Third Schedule entity: examine), T20 (a register or flowPurposeMap change is a reviewed commit and the
// deploy writes config.change: CI and examine). T03's grep of notice and consent texts, T04's CI job and T14's step
// count on the settings screen are the host's too; their code parts are tested here.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter, CANONICAL_FIELDS } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createConsentStore, createMemoryAdapter as createConsentAdapter } from "../consent/consent.mjs";
import { WITHDRAW_PERMISSION } from "../withdrawal/withdrawal.mjs";
import { buildAccessSummary } from "../export/export.mjs";
import {
  ALERTS, OBJECT_PERMISSION, checkFlowCoverage, createDisclosureLog, createMemoryAdapter, createObjections, createPurposeCheck,
  endPurpose, loadFlowPurposeMap, toHttp,
} from "./purpose.mjs";

const SECURITY = "security-monitoring";
const row = (cls, purposeIds) => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, extra = {}) => ({
  id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "product owner", ...extra,
});
const contract = { ref: "DPA-1", date: "2026-01-10", securityClauses: true, eraseOnInstruction: true };
const recipient = (id, role, dataClasses, purposeIds, ground) => ({
  id, name: id, role, dataClasses, purposeIds, ground, country: "IN", region: "ap-south-1", contract, codeRef: "src/send.ts",
});
const REGISTERS = {
  dataInventory: [row("contact.email", ["learner-support", "course-offers", "state-disclosure"]), row("learning.notes", ["learner-support"]),
    row("network.ip", [SECURITY]), row("device.id", ["ad-tracking", "child-safety"])],
  purposeRegister: [
    purpose(SECURITY, "s.7(a)", "service", ["network.ip"]),
    purpose("learner-support", "s.7(a)", "service", ["contact.email", "learning.notes"], { recipients: ["helpdesk-co"] }),
    purpose("course-offers", "consent", "marketing", ["contact.email"], { channels: ["email"], recipients: ["mailer"] }),
    purpose("ad-tracking", "consent", "tracking", ["device.id"]),
    purpose("child-safety", "s.7(a)", "tracking", ["device.id"], { exemption: "Fourth Schedule item recorded by 32" }),
    purpose("state-disclosure", "s.7(d)", "legal", ["contact.email"], { recipients: ["police-portal"], groundBasis: "written request under a named law" }),
    purpose("open-question", "TBD — legal owner", "service", ["contact.email"]),
    purpose("open-tracking", "TBD — legal owner", "tracking", ["device.id"]),
  ],
  recipientRegister: [
    recipient("helpdesk-co", "processor", ["learning.notes"], ["learner-support"], "s.7(a)"),
    recipient("mailer", "processor", ["contact.email"], ["course-offers"], "consent"),
    recipient("police-portal", "fiduciary", ["contact.email"], ["state-disclosure"], "s.7(d)"),
  ],
};
REGISTERS.dataInventory[0].purposeIds.push("open-question");
REGISTERS.dataInventory[3].purposeIds.push("open-tracking");

const FLOWS = {
  version: "2026-12-29",
  flows: {
    "support-note-read": { purposeId: "learner-support", permission: "note:read", dataClasses: ["learning.notes"] },
    "offers-email": { purposeId: "course-offers", permission: "offers:send", channel: "email" },
    "offers-mailer-send": { purposeId: "course-offers", permission: "offers:send", channel: "email", kind: "disclose" },
    "support-helpdesk-send": { purposeId: "learner-support", permission: "support:send", kind: "disclose" },
    "llm-summary": { purposeId: "learner-support", permission: "support:send", kind: "disclose" },
    "ad-track": { purposeId: "ad-tracking", permission: "ads:track" },
    "child-safety-check": { purposeId: "child-safety", permission: "ads:track" },
    "staff-report": { reasons: { "learner-support": "report:support", [SECURITY]: "report:security" } },
    "open-use": { purposeId: "open-question", permission: "note:read" },
    "open-send": { purposeId: "open-question", permission: "support:send", kind: "disclose" },
    "open-track": { purposeId: "open-tracking", permission: "ads:track" },
    "state-request": { purposeId: "state-disclosure", permission: "state:disclose", kind: "disclose" },
    "state-as-use": { purposeId: "state-disclosure", permission: "state:disclose" },
  },
};
const CATALOGUE = {
  version: "2026-12-29",
  permissions: {
    "note:read": { self: true, event: null, purposeId: "learner-support" }, "offers:send": { event: null }, "support:send": { event: null },
    "ads:track": { self: true, event: null }, "report:support": { event: null }, "report:security": { event: null },
    "state:disclose": { event: null }, "consent:write": { self: true, event: null }, "consent:read": { self: true, event: null },
  },
  roles: {
    "support-agent": { permissions: ["note:read", "support:send", "report:support", "consent:write"] },
    "mail-job": { permissions: ["offers:send"] },
    "legal-desk": { permissions: ["state:disclose"], privileged: true },
    "consent-viewer": { permissions: ["consent:read"] },
  },
};
const actor = (actorId, actorType = "user") => ({ actorId, actorType, requestId: `req-${actorId}`, sourceAddress: "203.0.113.9" });
const session = (subjectId, a = actor(subjectId)) => ({ subjectId, ...a });
const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);

function setup({ options = {}, registers: regInput = REGISTERS, erasure = true, confirm = () => true, catalogue = CATALOGUE } = {}) {
  const alerts = [], stops = [], erasures = [];
  let now = new Date("2026-12-29T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const adapter = createMemoryAdapter();
  let objections, consentStore;
  const groundFor = async (subjectId, purposeId) => {                       // 27: consent, objection, else still a ground
    const p = registers.purposeRegister.get(purposeId);
    if (p.ground === "consent") return consentStore.hasConsent(subjectId, purposeId, p.channels?.[0]);
    if (p.ground === "s.7(a)") return !(await objections.has(subjectId, purposeId));
    return true;
  };
  const registers = loadRegisters(regInput, { groundFor });
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });   // defaults
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", c1: "user", s1: "staff", an1: "staff", j1: "service", l1: "staff", v1: "staff" },
    assignments: [["s1", "support-agent"], ["j1", "mail-job"], ["l1", "legal-desk"], ["v1", "consent-viewer"]],
  });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(catalogue), roleStore, auditRecorder, alertSink,
    clockSource, securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister,
    scopeResolver: { filterFor: async () => ({ tenantId: "t1" }) } });
  consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore: { read: async () => "a1".repeat(32) }, alertSink, clockSource });
  const processorNotifier = { stop: async (recipientId, notice) => { stops.push({ recipientId, ...notice }); return confirm(recipientId) ? { confirmed: true, ref: `ack-${recipientId}` } : { confirmed: false }; } };
  const erasureQueue = { request: async (job) => { erasures.push(job); return { jobIds: [`job-${erasures.length}`], created: 1 }; } };
  objections = createObjections({ adapter, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
    authorizationGuard, auditRecorder, processorNotifier, ...(erasure ? { erasureQueue } : {}), alertSink, clockSource });
  const disclosureLog = createDisclosureLog({ adapter });
  const subjectProfile = { get: async (id) => ({ isChild: id === "c1" }) };
  const flowPurposeMap = loadFlowPurposeMap(FLOWS, registers);
  const deps = { flowPurposeMap, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister, consentStore,
    objectionRegister: objections, subjectProfile, authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog };
  const purposeCheck = createPurposeCheck(deps, { securityPurposeId: SECURITY, ...options });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  const grant = (subjectId, purposeId, channel = "email") => consentStore.append({
    subjectId, purposeId, channel, state: "granted", noticeVersion: "1", noticeHash: "notice-hash", language: "en", source: "direct",
    proxy: false, actorId: subjectId, actorType: "user", at: "2026-12-28T10:00:00.000Z",
  });
  return { alerts, stops, erasures, adapter, auditAdapter, records, registers, consentStore, objections, disclosureLog, purposeCheck, deps,
    flowPurposeMap, grant, subjectProfile, setNow: (iso) => { now = new Date(iso); } };
}
const denied = (e) => e.status === 403 && e.code === "purpose_denied";
const lastDenial = (d) => d.records("purpose.denied").at(-1);

test("T02 a purpose whose ground is still TBD is refused: code never assumes a ground", async () => {
  const d = setup();
  await assert.rejects(d.purposeCheck.check(actor("u1"), "open-use", { subjectId: "u1" }), denied);
  assert.deepEqual([lastDenial(d).purposeId, lastDenial(d).failureCategory], ["open-question", "ground_undecided"]);
});

test("T02 with undecidedGround 'provisional' an internal use under a TBD ground runs provisionally and alerts once an hour", async () => {
  const d = setup({ options: { undecidedGround: "provisional" } });
  assert.deepEqual(d.purposeCheck.provisional, ["open-question"]);                          // the host refuses production on this
  const r = await d.purposeCheck.check(actor("s1", "staff"), "open-use", { subjectId: "u1" });
  assert.deepEqual([r.allowed, r.provisional, r.degraded, r.purposeId], [true, true, true, "open-question"]);
  await d.purposeCheck.check(actor("s1", "staff"), "open-use", { subjectId: "u2" });
  assert.deepEqual(d.alerts.filter((a) => a.name === ALERTS.provisional).map((a) => a.purposeId), ["open-question"]);   // once per purpose
  d.setNow("2026-12-29T11:00:01.000Z");
  await d.purposeCheck.check(actor("s1", "staff"), "open-use", { subjectId: "u1" });
  assert.equal(d.alerts.filter((a) => a.name === ALERTS.provisional).length, 2);            // again after an hour
  const settled = await d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" });
  assert.equal(settled.provisional, false);
});

test("T02 a disclosure or a child-restricted use under a TBD ground is refused even in provisional mode; the default refuses all", async () => {
  const d = setup({ options: { undecidedGround: "provisional" } });
  await assert.rejects(d.purposeCheck.disclose(actor("s1", "staff"), "open-send", { subjectId: "u1", recipientId: "helpdesk-co" }), denied);
  assert.equal(lastDenial(d).failureCategory, "ground_undecided");
  await assert.rejects(d.purposeCheck.check(actor("u1"), "open-track", { subjectId: "u1" }), denied);
  assert.equal(lastDenial(d).failureCategory, "ground_undecided");
  assert.ok(!d.purposeCheck.provisional.includes("open-tracking"));
  const strict = setup();
  assert.deepEqual(strict.purposeCheck.provisional, []);
  assert.throws(() => createPurposeCheck(strict.deps, { securityPurposeId: SECURITY, undecidedGround: "allow" }));
});

test("T03 the flow map names only registered purposes, classes they use and their consent channel", () => {
  const { registers } = setup();
  const bad = (flow) => assert.throws(() => loadFlowPurposeMap({ flows: { f1: flow } }, registers), (e) => e.code === "flow_map_invalid");
  bad({ purposeId: "newsletter", permission: "note:read" });                                   // not in purposeRegister
  bad({ purposeId: "learner-support", permission: "note:read", dataClasses: ["network.ip"] });  // class outside the purpose
  bad({ purposeId: "course-offers", permission: "offers:send" });                              // consent purpose with channels, none named
  bad({ purposeId: "learner-support" });                                                       // no 07 permission
  bad({ purposeId: "learner-support", permission: "note:read", reasons: { "learner-support": "report:support" } });
  assert.throws(() => loadFlowPurposeMap({ flows: { "a b": { purposeId: "learner-support", permission: "note:read" } } }, registers));
  assert.equal(loadFlowPurposeMap(FLOWS, registers).get("offers-email").purposeId, "course-offers");
});

test("T04 the CI coverage check lists a new route or job with no flow, or with a flow the map does not have", () => {
  const { flowPurposeMap } = setup();
  const r = checkFlowCoverage(flowPurposeMap, [{ name: "GET /notes/:id", flowId: "support-note-read" },
    { name: "POST /partners/send", flowId: null }, { name: "job: nightly-sync", flowId: "nightly-sync" }]);
  assert.deepEqual(r.unmapped, ["POST /partners/send", "job: nightly-sync"]);
  assert.ok(r.unused.includes("offers-email"));
  assert.deepEqual(checkFlowCoverage(flowPurposeMap, flowPurposeMap.list().map((f) => ({ name: f.flowId, flowId: f.flowId }))).unmapped, []);
});

test("T05 an unclassified flow is refused by default (D4) and logged under the security purpose", async () => {
  const d = setup();
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "unmapped-flow", { subjectId: "u1" }), denied);
  assert.deepEqual([lastDenial(d).purposeId, lastDenial(d).failureCategory, lastDenial(d).resourceId], [SECURITY, "unclassified_flow", "unmapped-flow"]);
});

test("T05 with D4 'allow and alert' an unclassified use runs and alerts; an unclassified disclosure is still refused", async () => {
  const d = setup({ options: { unclassified: "alert" } });
  const r = await d.purposeCheck.check(actor("s1", "staff"), "unmapped-flow", { subjectId: "u1" });
  assert.deepEqual([r.allowed, r.unclassified], [true, true]);
  assert.equal(d.alerts.at(-1).name, ALERTS.unclassified);
  await assert.rejects(d.purposeCheck.disclose(actor("s1", "staff"), "unmapped-send", { subjectId: "u1", recipientId: "mailer" }), denied);
});

test("T06 a flow reading a data class outside its purpose is refused and logged", async () => {
  const d = setup();
  const ok = await d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" });
  assert.deepEqual([ok.purposeId, ok.dataClasses], ["learner-support", ["learning.notes"]]);
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1", dataClasses: ["network.ip"] }), denied);
  assert.equal(lastDenial(d).failureCategory, "class_outside_purpose");
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "offers-mailer-send", { subjectId: "u1" }), (e) => e.code === "wrong_call");
});

test("T06 one staff read writes exactly one data.read, from the check, with the classes; findInScope with the flow's permission adds none", async () => {
  const d = setup();
  const r = await d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" });
  const note = await d.deps.authorizationGuard.findInScope({ id: "s1", type: "staff" }, "note:read", "n1", {
    findOne: async () => ({ id: "n1", subjectId: "u1" }), exists: async () => true, subjectOf: (n) => n.subjectId, requestId: "req-s1", purposeId: r.purposeId });
  assert.equal(note.id, "n1");
  const reads = d.records("data.read");
  assert.equal(reads.length, 1);
  assert.deepEqual([reads[0].actorId, reads[0].subjectId, reads[0].purposeId, reads[0].dataClasses, reads[0].resourceId],
    ["s1", "u1", "learner-support", ["learning.notes"], "support-note-read"]);
  await d.purposeCheck.check(actor("u1"), "support-note-read", { subjectId: "u1" });          // the person's own use: none (07 D8)
  assert.equal(d.records("data.read").length, 1);
  d.auditAdapter._setDown(true);                                                              // no record, no use
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" }), (e) => e.status === 503);
});

test("T06 a flow permission that 07 audits itself (event not null) is refused at start-up: it would write a second record", () => {
  const audited = { ...CATALOGUE, permissions: { ...CATALOGUE.permissions, "note:read": { self: true, purposeId: "learner-support" } } };
  assert.throws(() => setup({ catalogue: audited }), /event: null.*note:read/);
});

test("T07 a consent-based flow is refused with no grant and runs with one (real consentStore)", async () => {
  const d = setup();
  await assert.rejects(d.purposeCheck.check(actor("j1", "service"), "offers-email", { subjectId: "u1" }), denied);
  assert.deepEqual([lastDenial(d).failureCategory, lastDenial(d).actorType], ["no_consent", "service"]);
  await d.grant("u1", "course-offers");
  const r = await d.purposeCheck.check(actor("j1", "service"), "offers-email", { subjectId: "u1" });
  assert.deepEqual([r.allowed, r.purposeId, r.degraded], [true, "course-offers", false]);
});

test("T08 an s.7(a) flow for a person who objected is refused", async () => {
  const d = setup();
  assert.equal((await d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" })).allowed, true);
  await d.objections.object(session("u1"), { purposeId: "learner-support" });
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" }), denied);
  assert.equal(lastDenial(d).failureCategory, "objected");
});

test("T09 with the consent store down, a consent flow is refused (503) and alerts; a core service flow runs degraded (D3)", async () => {
  const d = setup();
  d.consentStore.hasConsent = async () => { throw new Error("db down"); };
  await assert.rejects(d.purposeCheck.check(actor("j1", "service"), "offers-email", { subjectId: "u1" }), (e) => e.status === 503);
  assert.deepEqual([d.alerts.at(-1).name, d.alerts.at(-1).mode], [ALERTS.undecided, "closed"]);
  assert.equal(lastDenial(d).failureCategory, "check_error");
  d.adapter._setDown(true);                                                                   // objection store down
  const r = await d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" });
  assert.deepEqual([r.allowed, r.degraded, d.alerts.at(-1).mode], [true, true, "open"]);
  const strict = setup({ options: { undecided: "closed" } });
  strict.adapter._setDown(true);
  await assert.rejects(strict.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" }), (e) => e.status === 503);
});

test("T10 a payload to a recipient the purpose does not allow is refused; an allowed one writes one disclosureLog row and data.disclose", async () => {
  const d = setup();
  await d.grant("u1", "course-offers");
  await assert.rejects(d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "helpdesk-co" }), denied);
  assert.equal(lastDenial(d).failureCategory, "recipient_not_allowed");
  const r = await d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "mailer" });
  const rows = await d.disclosureLog.forSubject("u1");
  assert.deepEqual(rows, [{ subjectId: "u1", recipientId: "mailer", purposeId: "course-offers", dataClasses: ["contact.email"],
    at: "2026-12-29T10:00:00.000Z", lawfulRequest: false, suppressed: false }]);
  assert.deepEqual(r.disclosure, rows[0]);
  const [ev] = d.records("data.disclose");
  assert.deepEqual([ev.resourceId, ev.dataClasses, ev.purposeId, ev.requestId], ["mailer", ["contact.email"], "course-offers", "req-j1"]);
});

test("T10 a recipient whose contract reference is still TBD is refused like a TBD ground, even in provisional mode", async () => {
  const regs = { ...REGISTERS, recipientRegister: REGISTERS.recipientRegister.map((r) => (r.id === "mailer" ? { ...r, contract: { ...contract, ref: "TBD — legal owner" } } : r)) };
  const d = setup({ registers: regs, options: { undecidedGround: "provisional" } });
  await d.grant("u1", "course-offers");
  await assert.rejects(d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "mailer" }), denied);
  assert.equal(lastDenial(d).failureCategory, "recipient_contract_undecided");
  assert.deepEqual(await d.disclosureLog.forSubject("u1"), []);
});

test("T10 a recipient registered for the purpose but not for a class sent is refused", async () => {
  const d = setup();
  await assert.rejects(d.purposeCheck.disclose(actor("s1", "staff"), "support-helpdesk-send", { subjectId: "u1", recipientId: "helpdesk-co" }), denied);
  assert.equal(lastDenial(d).failureCategory, "recipient_class");
  const ok = await d.purposeCheck.disclose(actor("s1", "staff"), "support-helpdesk-send", { subjectId: "u1", recipientId: "helpdesk-co", dataClasses: ["learning.notes"] });
  assert.equal(ok.disclosure.recipientId, "helpdesk-co");
});

test("T10 the disclosure and its audit record commit together: an audit outage leaves no row", async () => {
  const d = setup();
  await d.grant("u1", "course-offers");
  const txs = [];
  const insert = d.auditAdapter.insert;
  d.auditAdapter.insert = async (tx, record) => { if (record.eventType === "data.disclose") txs.push(tx); return insert(tx, record); };
  await d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "mailer" });
  assert.equal(txs.length, 1);
  assert.ok(txs[0] && typeof txs[0] === "object", "data.disclose is written with the disclosure transaction's tx");
  d.auditAdapter._setDown(true);
  await assert.rejects(d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "mailer" }), (e) => e.status === 503);
  assert.equal((await d.disclosureLog.forSubject("u1")).length, 1);                           // only the first, audited one
});

test("T10 no deadlock: bindings that use the same connection are asked before the disclosure transaction opens", async () => {
  const d = setup();
  await d.grant("u1", "course-offers");
  const real = d.consentStore.hasConsent;
  d.consentStore.hasConsent = async (...a) => { await d.adapter.transaction(async () => {}); return real(...a); };
  const r = await within(d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "mailer" }));
  assert.equal(r.disclosure.recipientId, "mailer");
});

test("T10 19's access summary shows the row 04 wrote and never a suppressed or lawful-request one (the shared DisclosureRow)", async () => {
  const d = setup();
  await d.grant("u1", "course-offers");
  await d.purposeCheck.disclose(actor("j1", "service"), "offers-mailer-send", { subjectId: "u1", recipientId: "mailer" });
  await d.purposeCheck.disclose(actor("l1", "staff"), "state-request", { subjectId: "u1", recipientId: "police-portal", suppressed: true });
  assert.deepEqual((await d.disclosureLog.forSubject("u1")).map((r) => [r.recipientId, r.suppressed]), [["mailer", false], ["police-portal", true]]);
  const summary = await buildAccessSummary({ ...d.registers, disclosureLog: d.disclosureLog, storeReaders: { "postgres-main": async () => [] },
    contactSource: { current: async () => ({ role: "DPO", name: "DPO", email: "dpo@example.test", isDpo: true }) } }, "u1");
  assert.deepEqual(summary.sharedWith.map((g) => g.recipientId), ["mailer"]);
});

test("T11 a call to an AI or analytics service that is not in recipientRegister is refused", async () => {
  const d = setup();
  await assert.rejects(d.purposeCheck.disclose(actor("s1", "staff"), "llm-summary", { subjectId: "u1", recipientId: "llm-vendor", dataClasses: ["learning.notes"] }), denied);
  assert.equal(lastDenial(d).failureCategory, "recipient_not_allowed");
  assert.deepEqual(await d.disclosureLog.forSubject("u1"), []);
});

test("T12 a staff report needs a reason from the register that the role permits (D6); otherwise 403", async () => {
  const d = setup();
  const ok = await d.purposeCheck.check(actor("s1", "staff"), "staff-report", { subjectId: "u2", reason: "learner-support" });
  assert.equal(ok.purposeId, "learner-support");
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "staff-report", { subjectId: "u2", reason: SECURITY }), (e) => e.status === 403);
  assert.equal(lastDenial(d).failureCategory, "no_permission");
  assert.equal(d.records("authz.denied").at(-1).failureCategory, "no_permission");          // 07's record too
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "staff-report", { subjectId: "u2" }), denied);
  assert.equal(lastDenial(d).failureCategory, "reason_missing");
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "staff-report", { subjectId: "u2", reason: "ad-tracking" }), denied);
  assert.equal(lastDenial(d).failureCategory, "reason_not_permitted");
  await assert.rejects(d.purposeCheck.check(actor("an1", "staff"), "staff-report", { subjectId: "u2", reason: "learner-support" }), (e) => toHttp(e).status === 403);
  await assert.rejects(d.purposeCheck.check(actor("an1", "staff"), "support-note-read", { subjectId: "u2" }), (e) => toHttp(e).status === 404);   // 07: self-only
});

test("T13 for a child, a tracking purpose is refused unless it records an exemption", async () => {
  const d = setup();
  await d.grant("c1", "ad-tracking", "any");
  await d.grant("u1", "ad-tracking", "any");
  await assert.rejects(d.purposeCheck.check(actor("c1"), "ad-track", { subjectId: "c1" }), denied);
  assert.equal(lastDenial(d).failureCategory, "child_restricted");
  assert.equal((await d.purposeCheck.check(actor("u1"), "ad-track", { subjectId: "u1" })).allowed, true);
  assert.equal((await d.purposeCheck.check(actor("c1"), "child-safety-check", { subjectId: "c1" })).allowed, true);
  d.subjectProfile.get = async () => ({});                                                    // age unknown: refused, never assumed adult
  await assert.rejects(d.purposeCheck.check(actor("u1"), "ad-track", { subjectId: "u1" }), (e) => e.status === 503);
});

test("T14 one objection per s.7(a) purpose, beside the consents, with the same permission as withdrawing a consent", async () => {
  const d = setup();
  assert.equal(OBJECT_PERMISSION, WITHDRAW_PERMISSION);
  assert.deepEqual((await d.objections.choices(session("u1"))).map((c) => [c.purposeId, c.objected]),
    [[SECURITY, false], ["learner-support", false], ["child-safety", false]]);
  await assert.rejects(d.objections.object(session("u1"), { purposeId: "course-offers" }), (e) => e.code === "not_objectable");
  await assert.rejects(d.objections.object(session("u1", actor("u2")), { purposeId: "learner-support" }), (e) => e.status === 404);
  const r = await d.objections.object(session("u1"), { purposeId: "learner-support", subjectId: "u2" });   // body subjectId ignored
  assert.equal(r.status, 201);
  assert.equal(await d.objections.has("u2", "learner-support"), false);
  assert.equal((await d.objections.object(session("u1"), { purposeId: "learner-support" })).body.alreadyObjected, true);
});

test("T14 listing the choices is a read: the person lists her own; staff need consent:read, and consent:write alone is not enough", async () => {
  const d = setup();
  await assert.rejects(d.objections.choices(session("u1", actor("s1", "staff"))), (e) => e.status === 404);   // a writer, not a reader (07: self-only)
  assert.equal((await d.objections.choices(session("u1", actor("v1", "staff")))).length, 3);
  assert.equal((await d.objections.choices(session("u1"))).length, 3);
  await assert.rejects(d.objections.choices({ subjectId: "u1", actorId: "u1", actorType: "system" }), (e) => e.status === 401);
});

test("T15 an objection writes objection.received, stops the next use and gets a processor stop confirmation", async () => {
  const d = setup();
  const r = await d.objections.object(session("u1"), { purposeId: "learner-support" });
  assert.deepEqual(r.body.processors, { told: 1, confirmed: 1, open: 0 });
  const [ev] = d.records("objection.received");
  assert.deepEqual([ev.subjectId, ev.purposeId, ev.actorId, ev.requestId], ["u1", "learner-support", "u1", "req-u1"]);
  assert.deepEqual(d.stops.map((s) => [s.recipientId, s.purposeId, s.channel]), [["helpdesk-co", "learner-support", "any"]]);
  const [obj] = await d.adapter.objectionsFor("u1");
  assert.deepEqual((await d.objections.tasksFor(obj.id)).map((t) => [t.kind, t.status, t.ref]), [["processor", "done", "ack-helpdesk-co"], ["erasure", "done", "job-1"]]);
  await assert.rejects(d.purposeCheck.check(actor("s1", "staff"), "support-note-read", { subjectId: "u1" }), denied);
});

test("T15 an unconfirmed processor alerts and holds the erasure hand-over until it confirms", async () => {
  let ok = false;
  const d = setup({ confirm: () => ok });
  const r = await d.objections.object(session("u1"), { purposeId: "learner-support" });
  assert.deepEqual(r.body.processors, { told: 1, confirmed: 0, open: 1 });
  assert.equal(d.alerts.at(-1).name, ALERTS.processor);
  assert.equal(d.erasures.length, 0);
  ok = true;
  assert.deepEqual(await d.objections.retryOpen(), { attempted: 2, done: 2, open: 0 });
  assert.equal(d.erasures.length, 1);
});

test("T15 no deadlock and all or nothing: the guard runs before the objection transaction; an audit outage stores nothing", async () => {
  const d = setup();
  const guard = d.deps.authorizationGuard;
  const realRequire = guard.require;
  const wrapped = createObjections({ adapter: d.adapter, purposeRegister: d.registers.purposeRegister, recipientRegister: d.registers.recipientRegister,
    authorizationGuard: { require: async (...a) => { await d.adapter.transaction(async () => {}); return realRequire(...a); } },
    auditRecorder: createAuditRecorder({ adapter: d.auditAdapter, clockSource: { now: () => new Date() }, alertSink: { raise() {} } }),
    processorNotifier: { stop: async () => ({ confirmed: true }) }, alertSink: { raise() {} }, clockSource: { now: () => new Date() } });
  assert.equal((await within(wrapped.object(session("u1"), { purposeId: "learner-support" }))).status, 201);
  d.auditAdapter._setDown(true);
  await assert.rejects(d.objections.object(session("u2"), { purposeId: "learner-support" }), (e) => e.status === 503);
  assert.equal(await d.objections.has("u2", "learner-support"), false);
});

test("T16 an s.7(b)–(i) purpose with no supporting law is refused; s.7(d) only for a disclosure to a non-processor", async () => {
  const d = setup();
  const real = d.registers.purposeRegister;
  const tax = { ...real.get("learner-support"), id: "tax-records", ground: "s.7(b)", groundBasis: undefined };
  const purposeRegister = { ...real, get: (id) => (id === "tax-records" ? tax : real.get(id)) };
  const flowPurposeMap = { version: null, get: (id) => (id === "tax-use" ? { flowId: id, kind: "use", purposeId: "tax-records", permission: "note:read",
    reasons: null, dataClasses: null, channel: null } : undefined), list: () => [] };
  const check = createPurposeCheck({ ...d.deps, purposeRegister, flowPurposeMap }, { securityPurposeId: SECURITY });
  await assert.rejects(check.check(actor("s1", "staff"), "tax-use", { subjectId: "u1" }), denied);
  assert.equal(lastDenial(d).failureCategory, "ground_basis_missing");
  await assert.rejects(d.purposeCheck.check(actor("l1", "staff"), "state-as-use", { subjectId: "u1" }), denied);
  assert.equal(lastDenial(d).failureCategory, "not_a_disclosure");
  assert.equal((await d.purposeCheck.disclose(actor("l1", "staff"), "state-request", { subjectId: "u1", recipientId: "police-portal", lawfulRequest: true })).disclosure.lawfulRequest, true);
});

test("T17 an objected or served purpose hands its classesOnlyFor classes to erasureQueue", async () => {
  const d = setup();
  await d.grant("u1", "course-offers");                                                       // contact.email still has a ground
  await d.objections.object(session("u1"), { purposeId: "learner-support" });
  assert.deepEqual(d.erasures, [{ subjectId: "u1", classIds: ["learning.notes"], trigger: "objection" }]);
  const queue = { request: async (job) => { d.erasures.push(job); return { jobIds: ["j9"], created: 1 }; } };
  const out = await endPurpose({ purposeRegister: d.registers.purposeRegister, erasureQueue: queue }, "u2", "learner-support");
  assert.deepEqual(out, { jobIds: ["j9"], classIds: ["learning.notes"] });
  assert.deepEqual(d.erasures.at(-1), { subjectId: "u2", classIds: ["learning.notes"], trigger: "purpose_end" });
  assert.deepEqual(await endPurpose({ purposeRegister: d.registers.purposeRegister, erasureQueue: queue }, "u2", "course-offers"), { skipped: "no-classes" });
  const none = setup({ erasure: false });
  await none.objections.object(session("u1"), { purposeId: "learner-support" });
  assert.equal(none.alerts.at(-1).name, ALERTS.handover);                                    // before 17 is wired: stays open and alerts
});

test("T19 a refusal record has the canonical fields and no names, emails or field values", async () => {
  const d = setup();
  await assert.rejects(d.purposeCheck.check(actor("j1", "service"), "offers-email", { subjectId: "u1", note: "asha@example.test" }), denied);
  const r = lastDenial(d);
  for (const f of CANONICAL_FIELDS) assert.ok(f in r, f);
  assert.deepEqual(Object.keys(r).filter((k) => !CANONICAL_FIELDS.includes(k)), ["failureCategory"]);
  assert.deepEqual([r.outcome, r.actorType, r.actorId, r.subjectId, r.purposeId, r.resourceType, r.sourceAddress],
    ["denied", "service", "j1", "u1", "course-offers", "flow", "203.0.113.9"]);
  assert.ok(!JSON.stringify(d.records()).includes("@"));
  assert.deepEqual(toHttp(await d.purposeCheck.check(actor("j1", "service"), "offers-email", { subjectId: "u1" }).catch((e) => e)).body.error, "purpose_denied");
});
