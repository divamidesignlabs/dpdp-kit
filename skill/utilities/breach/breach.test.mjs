// Control 30 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/breach/breach.test.mjs
// Wired with the REAL audit recorder (13, default options), guard (07), registers (27) and request register (31).
// Host-tested: T08 (the plain-language review of a sample in each D4 language is a person's job; the unit test
// proves the language choice and the length limit), T10 (the approval record itself lives in the template store),
// T13 (the dry-run record on the real system), T14 (the incident runbook names the CERT-In track and its owner).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import {
  BreachError, DELIVERY_FAILED, INBOX, PROVISIONAL_NOTICE_HOURS, checkNoticeText, createBreachNotices, createMemoryAdapter,
  resolveNoticeHours, toCsv, toHttp,
} from "./breach.mjs";

const T0 = new Date("2027-06-01T10:00:00.000Z");
const HOUR = 3_600_000;
const BREACH = "breach-notification";
const SECURITY = "security-monitoring";
const RIGHTS = "rights-and-grievances";
const row = (cls, store) => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: store, country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds: ["learner-support"], retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, kind, dataClasses) => ({ id, description: id, ground: "s.7(a)", kind, dataClasses, recipients: [], exemption: null, owner: "DPO" });
const REGISTERS = {
  dataInventory: [row("contact.email", "postgres-main"), row("contact.email", "s3-exports"), row("learning.notes", "postgres-main")],
  purposeRegister: [purpose("learner-support", "service", ["contact.email", "learning.notes"]), purpose(BREACH, "legal", ["contact.email"]),
    purpose(SECURITY, "legal", ["contact.email"]), purpose(RIGHTS, "legal", ["contact.email"])],
  recipientRegister: [],
};
const CATALOGUE = {
  version: "2027-06-01",
  permissions: {
    "breach:manage": { event: null, purposeId: BREACH }, "breach:approve": { event: null, purposeId: BREACH },
    "breach:report": { event: null, purposeId: BREACH },
  },
  roles: { "incident-manager": { permissions: ["breach:manage", "breach:report"] }, dpo: { permissions: ["breach:approve"] } },
};
const facts = (lang, over = {}) => ({
  description: `Between 1 and 2 June an exported file of email addresses was readable by others [${lang}]`,
  consequences: `You may receive phishing emails that look like they come from us [${lang}]`,
  mitigation: `We removed the file and rotated the access keys [${lang}]`,
  safetySteps: `Be careful with emails asking you to sign in; change your password in the app [${lang}]`,
  ...over,
});
const FACTS = { en: facts("en"), hi: facts("hi") };
const template = (lang, over = {}) => ({ templateId: "export-leak", language: lang, version: "3", approvedBy: "dpo1",
  approvedAt: "2027-01-10T00:00:00.000Z", slots: ["description", "consequences", "mitigation", "safetySteps", "contact"], ...over });

function setup({ options = {}, data, profiles = {}, disclosures = [], reader, templates, sharedConnection = false, notifierImpl } = {}) {
  let now = T0;
  const clockSource = { now: () => new Date(now) };
  const alerts = [];
  const adapter = createMemoryAdapter();
  const alertSink = { raise: async (name, details) => { if (sharedConnection) await adapter.transaction(async () => {}); alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });           // defaults
  const roleStore = createMemoryRoleStore({ actors: { im1: "staff", dpo1: "staff", dpo2: "staff", x1: "staff", u1: "user", u2: "user" },
    assignments: [["im1", "incident-manager"], ["dpo1", "dpo"], ["dpo2", "dpo"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink,
    clockSource, securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  // store -> [subjectId, class, at] rows the host's stores hold
  const held = data ?? {
    "postgres-main": [["u1", "contact.email", "2027-05-01"], ["u2", "contact.email", "2027-05-31"], ["u3", "learning.notes", "2027-05-31"],
      ["c1", "contact.email", "2027-05-31"]],
    "s3-exports": [["u4", "contact.email", "2027-05-31"]],
  };
  const scans = [];
  const storeScanners = Object.fromEntries(Object.entries(held).map(([store, rows]) => [store, {
    subjectsWith: async ({ classIds, from, to }) => {
      scans.push(store);
      return { subjectIds: [...new Set(rows.filter(([, c, at]) => classIds.includes(c) && at >= from.slice(0, 10) && at <= to.slice(0, 10)).map(([s]) => s))],
        query: `SELECT DISTINCT subject_id FROM ${store} WHERE class = ANY($1) AND updated_at BETWEEN $2 AND $3` };
    },
  }]));
  const profileMap = { u1: { preferredLanguage: "en", isChild: false, registeredChannels: ["email", "sms"] },
    u2: { preferredLanguage: "hi", isChild: false, registeredChannels: ["sms"] }, u4: { preferredLanguage: "ta", isChild: false, registeredChannels: [] },
    c1: { preferredLanguage: "en", isChild: true, guardianSubjectId: "g1", registeredChannels: ["email"] },
    g1: { preferredLanguage: "hi", isChild: false, registeredChannels: ["email"] }, ...profiles };
  const subjectProfile = { get: async (id) => profileMap[id] ?? null };
  const disclosureLog = { forSubject: async (id) => disclosures.filter((d) => d.subjectId === id) };
  const tpl = templates ?? { en: template("en"), hi: template("hi") };
  const breachTemplates = { get: async (id, lang) => (id === "export-leak" ? tpl[lang] ?? null : null) };
  const sent = [];
  const failChannels = new Set();
  const notifier = { send: notifierImpl ? (...a) => notifierImpl(adapter, sent, ...a) : async (to, templateId, d, opts) => {
    sent.push({ to, templateId, data: d, channels: opts.channels });
    if (failChannels.has(`${to}|${opts.channels[0]}`) || failChannels.has(opts.channels[0])) throw new Error("provider down");
    return { status: "sent", ref: `msg-${sent.length}` };
  } };
  const contactRef = { value: { role: "DPO", name: "Data Protection Officer", email: "dpo@example.in", isDpo: true, internal: "x" } };
  const contactSource = { current: async () => contactRef.value };
  const requestAdapter = createRequestAdapter();
  const requestRegister = createRequestRegister({ adapter: requestAdapter, clockSource, auditRecorder, alertSink,
    identityVerifier: { verify: async () => ({ verified: false }) }, contactSource, purposeId: RIGHTS, serviceActorId: "rights-desk",
    deadlines: { grievance: 30 }, purposeRegister: registers.purposeRegister });
  const breach = createBreachNotices({ adapter, ...registers, storeScanners, auditLogReader: reader, subjectProfile, disclosureLog,
    breachTemplates, notifier, contactSource, auditRecorder, alertSink, clockSource, authorizationGuard, requestRegister },
  { purposeId: BREACH, languages: ["en", "hi"], allowedOrigins: ["https://app.example.in"], templateIds: ["export-leak"],
    testSubjectIds: ["u1", "c1", "g1"], deadlines: { noticeHours: 24 }, ...options });
  const ctx = (actorId, actorType = "staff") => ({ actorId, actorType, requestId: `req-${actorId}`, sourceAddress: "203.0.113.5" });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  const scope = { classIds: ["contact.email"], from: "2027-05-15T00:00:00.000Z", to: "2027-06-01T00:00:00.000Z" };
  async function ready({ input = {}, approvers = ["dpo1"] } = {}) {
    const inc = await breach.open(ctx("im1"), { scope, templateId: "export-leak", facts: FACTS, ...input });
    await breach.resolveAffected(ctx("im1"), inc.incidentId);
    for (const a of approvers) await breach.approve(ctx(a), inc.incidentId);
    return inc.incidentId;
  }
  return { breach, adapter, auditAdapter, alerts, sent, failChannels, contactRef, records, ctx, scope, ready, scans, requestAdapter,
    tick: (ms) => { now = new Date(now.getTime() + ms); }, profileMap };
}

const rejectsWith = async (p, status, code) => {
  await assert.rejects(p, (e) => { assert.equal(e.status, status, `${e.status} ${e.code} ${e.message}`); if (code) assert.equal(e.code, code); return true; });
};

test("T01 the affected set is every subject with data in the scoped stores and classes in the window, including ones with no 13 events, and the saved query reruns to the same set", async () => {
  const a = setup();
  const inc = await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak", facts: FACTS });
  assert.deepEqual(inc.scope.stores.map((s) => s.store).sort(), ["postgres-main", "s3-exports"], "stores come from dataInventory");
  const first = await a.breach.resolveAffected(a.ctx("im1"), inc.incidentId);
  assert.equal(first.affected, 3);                                    // u2, c1 (postgres) and u4 (s3); u1 outside window, u3 other class
  const stored = await a.breach.get(inc.incidentId);
  assert.deepEqual(stored.affectedQuery.params, { classIds: ["contact.email"], from: a.scope.from, to: a.scope.to });
  assert.ok(stored.affectedQuery.queries.every((q) => q.query.startsWith("SELECT")));
  const again = await a.breach.resolveAffected(a.ctx("im1"), inc.incidentId);
  assert.equal(again.affected, first.affected, "the saved query reruns to the same set");
  const [list] = a.records("data.list");
  assert.deepEqual([list.rowCount, list.subjectIds.sort(), list.purposeId], [3, ["c1", "u2", "u4"], BREACH]);
});

test("T01 13's evidence only narrows where it proves a subject was not reached; unsure keeps everyone in (D3)", async () => {
  const reader = { reach: async () => ({ provenNotReached: ["u4", "intruder"], basis: "export manifest em-7 covers postgres only" }) };
  const a = setup({ reader });
  const id = (await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak" })).incidentId;
  const r = await a.breach.resolveAffected(a.ctx("im1"), id);
  assert.deepEqual([r.affected, r.ruledOut, r.query.narrowing.basis], [2, 1, "export manifest em-7 covers postgres only"]);
  // a reader that adds people never adds them; one with no basis or that fails narrows nobody
  for (const bad of [{ reach: async () => ({ provenNotReached: ["u2"] }) }, { reach: async () => { throw new Error("SIEM down"); } }]) {
    const b = setup({ reader: bad });
    const bid = (await b.breach.open(b.ctx("im1"), { scope: b.scope, templateId: "export-leak" })).incidentId;
    assert.equal((await b.breach.resolveAffected(b.ctx("im1"), bid)).affected, 3);
  }
  const confirmed = setup({ reader: { reach: async () => ({ confirmedReached: ["u2", "outsider"], basis: "access log" }) }, options: { scopeRule: "confirmed-only" } });
  const cid = (await confirmed.breach.open(confirmed.ctx("im1"), { scope: confirmed.scope, templateId: "export-leak" })).incidentId;
  assert.equal((await confirmed.breach.resolveAffected(confirmed.ctx("im1"), cid)).affected, 1, "confirmed-only never adds an unscanned id");
});

test("T01 a scoped store with no scanner stops the set with an alert instead of silently leaving people out", async () => {
  const a = setup({ data: { "postgres-main": [["u2", "contact.email", "2027-05-31"]] } });
  const id = (await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak" })).incidentId;
  await rejectsWith(a.breach.resolveAffected(a.ctx("im1"), id), 409, "store_not_scannable");
  assert.deepEqual(a.alerts.filter((x) => x.name === "breach-scope-unresolved").map((x) => x.store), ["s3-exports"]);
  await rejectsWith(a.breach.open(a.ctx("im1"), { scope: { ...a.scope, classIds: ["health.record"] }, templateId: "export-leak" }), 400, "unknown_class");
});

test("T02 a child's notice also reaches the guardianSubjectId account, in the guardian's own language", async () => {
  const a = setup();
  const id = await a.ready();
  await a.breach.send(a.ctx("im1"), id);
  const toGuardian = a.sent.filter((s) => s.to === "g1");
  assert.deepEqual(toGuardian.map((s) => s.channels[0]), [INBOX, "email"]);
  assert.equal(toGuardian[0].data.forGuardian, true);
  assert.equal(toGuardian[0].data.language, "hi");
  const rows = a.adapter._deliveries().filter((r) => r.recipientId === "g1");
  assert.ok(rows.every((r) => r.subjectId === "c1" && r.role === "guardian"));
  const [ev] = a.records("breach.notice.sent").filter((r) => r.subjectId === "c1");
  assert.equal(ev.subjectId, "c1", "the event names the child whose data it is");
  // without a guardian on file: the account holder is still told and the gap is alerted
  const b = setup({ profiles: { c1: { isChild: true, registeredChannels: [] } } });
  await b.breach.send(b.ctx("im1"), await b.ready());
  assert.ok(b.sent.some((s) => s.to === "c1"));
  assert.equal(b.alerts.filter((x) => x.name === "breach-guardian-missing")[0].count, 1);
  // an unknown child flag is never read as "adult" (as 04 and 32): the guardian on file is told; none on file alerts
  const u = setup({ profiles: { c1: { preferredLanguage: "en", guardianSubjectId: "g1", registeredChannels: [] }, u2: { registeredChannels: [] } } });
  await u.breach.send(u.ctx("im1"), await u.ready());
  assert.ok(u.sent.some((s) => s.to === "g1" && s.data.forGuardian === true));
  assert.equal(u.alerts.filter((x) => x.name === "breach-guardian-missing")[0].count, 1);   // u2: flag unknown, no guardian
  // D5 account-holder only
  const c = setup({ options: { guardians: "account-holder" } });
  await c.breach.send(c.ctx("im1"), await c.ready());
  assert.ok(!c.sent.some((s) => s.to === "g1"));
});

test("T02 a guardian affected herself and told about her ward gets both notices: two rows, both in the report, none sent twice", async () => {
  const data = { "postgres-main": [["c1", "contact.email", "2027-05-31"], ["g1", "contact.email", "2027-05-31"]], "s3-exports": [] };
  const a = setup({ data });
  const id = await a.ready();
  await a.breach.send(a.ctx("im1"), id);
  const inbox = a.adapter._deliveries().filter((r) => r.recipientId === "g1" && r.channel === INBOX);
  assert.deepEqual(inbox.map((r) => [r.subjectId, r.role, r.status]).sort(), [["c1", "guardian", "sent"], ["g1", "subject", "sent"]]);
  assert.deepEqual(a.sent.filter((m) => m.to === "g1" && m.channels[0] === INBOX).map((m) => m.data.forGuardian).sort(), [false, true]);
  const report = await a.breach.report(a.ctx("im1"), id);
  assert.deepEqual(report.rows.filter((p) => p.recipientId === "g1").map((p) => [p.subjectId, p.role, p.status]),
    [["c1", "guardian", "sent"], ["g1", "subject", "sent"]]);
  assert.equal(toCsv(report).split("\n").filter((l) => l.includes(",g1,")).length, 2);
  const before = a.sent.length;
  await a.breach.send(a.ctx("im1"), id);                                                      // a rerun sends neither again
  assert.equal(a.sent.length, before);
  await rejectsWith(a.breach.receipt({ incidentId: id, recipientId: "g1", channel: INBOX, status: "delivered" }), 409, "ambiguous_delivery");
  assert.equal(await a.breach.receipt({ incidentId: id, recipientId: "g1", subjectId: "c1", channel: INBOX, status: "delivered" }), "delivered");
});

test("T03 a subject with a suppressed disclosure tied to the incident gets no notice; the hold is on the incident", async () => {
  const disclosures = [{ subjectId: "u2", recipientId: "leaky-processor", purposeId: "learner-support", dataClasses: ["contact.email"], at: "2027-05-20T00:00:00.000Z", suppressed: true },
    { subjectId: "u4", recipientId: "other-recipient", purposeId: "learner-support", dataClasses: ["contact.email"], at: "2027-05-20T00:00:00.000Z", suppressed: true }];
  const a = setup({ disclosures });
  const id = await a.ready({ input: { scope: { ...a.scope, recipientIds: ["leaky-processor"] } } });
  const summary = await a.breach.send(a.ctx("im1"), id);
  assert.equal(summary.held, 1);
  assert.ok(!a.sent.some((s) => s.to === "u2"), "held, not sent");
  assert.ok(a.sent.some((s) => s.to === "u4"), "a suppressed disclosure to another recipient does not hold the notice");
  assert.ok(!a.sent.some((s) => JSON.stringify(s.data).includes("leaky-processor")), "no notice names the disclosure");
  const report = await a.breach.report(a.ctx("im1"), id);
  const u2 = report.rows.find((r) => r.recipientId === "u2");
  assert.deepEqual([u2.status, u2.heldReason], ["held", "r23-suppressed"]);
  assert.equal(a.alerts.filter((x) => x.name === "breach-notice-held")[0].count, 1);
});

test("T04 sending without an approval fails; with one it succeeds and records who approved; D1 both needs two different people", async () => {
  const a = setup();
  const inc = await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak", facts: FACTS });
  await a.breach.resolveAffected(a.ctx("im1"), inc.incidentId);
  await rejectsWith(a.breach.send(a.ctx("im1"), inc.incidentId), 409, "approval_required");
  await rejectsWith(a.breach.approve(a.ctx("im1"), inc.incidentId), 403);                      // not the D1 approver
  const approved = await a.breach.approve(a.ctx("dpo1"), inc.incidentId);
  assert.deepEqual(approved.approvals.map((x) => x.actorId), ["dpo1"]);
  assert.ok((await a.breach.send(a.ctx("im1"), inc.incidentId)).sent > 0);
  const b = setup({ options: { approvals: 2 } });
  const bid = (await b.breach.open(b.ctx("im1"), { scope: b.scope, templateId: "export-leak", facts: FACTS })).incidentId;
  await b.breach.resolveAffected(b.ctx("im1"), bid);
  await b.breach.approve(b.ctx("dpo1"), bid);
  await rejectsWith(b.breach.send(b.ctx("im1"), bid), 409, "approval_required");
  await rejectsWith(b.breach.approve(b.ctx("dpo1"), bid), 409, "second_approver_needed");
  await b.breach.approve(b.ctx("dpo2"), bid);
  assert.ok((await b.breach.send(b.ctx("im1"), bid)).sent > 0);
});

test("T05 any of (a)–(e) empty stops the notice; a rendered sample shows all five fields", async () => {
  const a = setup();
  for (const k of ["description", "consequences", "mitigation", "safetySteps"]) {
    const id = (await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak", facts: { en: facts("en", { [k]: "  " }), hi: facts("hi") } })).incidentId;
    await a.breach.resolveAffected(a.ctx("im1"), id);
    await assert.rejects(a.breach.approve(a.ctx("dpo1"), id), (e) => e.status === 422 && e.problems.includes(`en.${k}:empty`));
  }
  const id = await a.ready();
  const sample = await a.breach.preview(a.ctx("im1"), id, "en");
  for (const k of ["description", "consequences", "mitigation", "safetySteps"]) assert.ok(sample[k].length > 0);
  assert.equal(sample.contact.email, "dpo@example.in");
  a.contactRef.value = { role: "DPO", name: "", email: "", isDpo: true };                       // (e) empty at send time
  await rejectsWith(a.breach.send(a.ctx("im1"), id), 500, "contact_missing");
  assert.equal(a.sent.length, 0);
});

test("T06 the contact in a notice is the current contactSource value; facts cannot carry their own", async () => {
  const a = setup();
  const id = await a.ready({ input: { facts: { en: { ...facts("en"), contact: "call 9876543210" }, hi: facts("hi") } } });
  const first = await a.breach.preview(a.ctx("im1"), id, "en");
  assert.deepEqual(first.contact, { role: "DPO", name: "Data Protection Officer", email: "dpo@example.in", isDpo: true });
  a.contactRef.value = { role: "Grievance Officer", name: "Privacy desk", email: "privacy@example.in", phone: "+91 80 0000 0000", isDpo: false };
  assert.equal((await a.breach.preview(a.ctx("im1"), id, "en")).contact.email, "privacy@example.in");
  await a.breach.send(a.ctx("im1"), id);
  assert.ok(a.sent.every((s) => s.data.contact.email === "privacy@example.in"));
});

test("T07 each person gets an inbox message and one on a registered channel only; the notifier never gets an address", async () => {
  const a = setup();
  await a.breach.send(a.ctx("im1"), await a.ready());
  const by = (to) => a.sent.filter((s) => s.to === to).map((s) => s.channels[0]);
  assert.deepEqual(by("u2"), [INBOX, "sms"]);
  assert.deepEqual(by("u4"), [INBOX], "no registered channel: the inbox only, never a guessed one");
  assert.ok(a.sent.every((s) => s.channels.length === 1 && !/@|\d{10}/.test(s.channels[0])));
  const all = setup({ options: { channels: "in-app-all" }, profiles: { u2: { registeredChannels: ["sms", "email"] } } });
  await all.breach.send(all.ctx("im1"), await all.ready());
  assert.deepEqual(all.sent.filter((s) => s.to === "u2").map((s) => s.channels[0]), [INBOX, "sms", "email"]);
  const inbox = setup({ options: { channels: "in-app" } });
  await inbox.breach.send(inbox.ctx("im1"), await inbox.ready());
  assert.ok(inbox.sent.every((s) => s.channels[0] === INBOX));
});

test("T07 a notifier on the app's one database connection does not deadlock the send", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const notifierImpl = async (adapter, sent, to, templateId, data, opts) => { await adapter.transaction(async () => {}); sent.push({ to, data, channels: opts.channels }); return { status: "delivered" }; };
  const a = setup({ sharedConnection: true, notifierImpl });
  const id = await a.ready();
  const summary = await within(a.breach.send(a.ctx("im1"), id));
  assert.equal(summary.failed, 0);
  assert.ok(a.adapter._deliveries().every((r) => r.status === "delivered" || r.status === "held"));
});

test("T08 each notice is in the person's chosen language; a language with no text falls back and is flagged; overlong text is refused", async () => {
  const a = setup();
  await a.breach.send(a.ctx("im1"), await a.ready());
  assert.ok(a.sent.filter((s) => s.to === "u2").every((s) => s.data.language === "hi" && s.data.description.endsWith("[hi]")));
  const u4 = a.adapter._deliveries().find((r) => r.recipientId === "u4");
  assert.deepEqual([u4.language, u4.languageFallback], ["en", true]);
  const b = setup();
  const id = (await b.breach.open(b.ctx("im1"), { scope: b.scope, templateId: "export-leak", facts: { en: facts("en", { description: "x".repeat(1201) }) } })).incidentId;
  await b.breach.resolveAffected(b.ctx("im1"), id);
  await assert.rejects(b.breach.approve(b.ctx("dpo1"), id), (e) => e.problems.includes("en.description:too_long") && e.problems.includes("hi.description:empty"));
  // byte length, not characters: 401 Devanagari characters are 1203 bytes
  assert.equal(Buffer.byteLength("क".repeat(401)), 1203);
  const c = setup();
  const cid = (await c.breach.open(c.ctx("im1"), { scope: c.scope, templateId: "export-leak", facts: { en: facts("en"), hi: facts("hi", { description: "क".repeat(401) }) } })).incidentId;
  await c.breach.resolveAffected(c.ctx("im1"), cid);
  await assert.rejects(c.breach.approve(c.ctx("dpo1"), cid), (e) => e.problems.includes("hi.description:too_long"));
});

test("T09 notices hold no breached values and no password or OTP prompt; such facts cannot be approved", async () => {
  assert.deepEqual(checkNoticeText("Your PAN ABCDE1234F and email a.b@example.com leaked"), ["email", "pan"]);
  assert.deepEqual(checkNoticeText("Your Aadhaar 1234 5678 9012 and phone +91 98765 43210"), ["long_number"]);
  assert.deepEqual(checkNoticeText("Verify your account here and enter your OTP: https://evil.example.com/login"), ["link", "credential_prompt"]);
  assert.deepEqual(checkNoticeText("Change your password in the app. Details: https://app.example.in/security", { allowedOrigins: ["https://app.example.in"] }), []);
  assert.deepEqual(checkNoticeText("See http://app.example.in/security", { allowedOrigins: ["https://app.example.in"] }), ["link"]);
  const a = setup();
  const id = (await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak",
    facts: { en: facts("en", { safetySteps: "Please confirm your password at www.example-verify.com" }), hi: facts("hi") } })).incidentId;
  await a.breach.resolveAffected(a.ctx("im1"), id);
  await assert.rejects(a.breach.approve(a.ctx("dpo1"), id), (e) => e.status === 422 && e.problems.includes("en.safetySteps:link") && e.problems.includes("en.safetySteps:credential_prompt"));
  const ok = setup();
  await ok.breach.send(ok.ctx("im1"), await ok.ready());
  const rendered = JSON.stringify(ok.sent.map((s) => ({ ...s.data, contact: undefined })));
  assert.deepEqual(checkNoticeText(rendered), [], "grep of rendered notices finds nothing");
});

test("T10 only stored, versioned, approved templates with all five slots can be used; the version is recorded per notice", async () => {
  const cases = [[{ en: template("en") }, "export-leak.hi:missing"], [{ en: template("en"), hi: template("hi", { approvedBy: undefined }) }, "export-leak.hi:not_approved"],
    [{ en: template("en", { approvedAt: "2027-07-01T00:00:00.000Z" }), hi: template("hi") }, "export-leak.en:not_approved"],
    [{ en: template("en", { slots: ["description"] }), hi: template("hi") }, "export-leak.en:missing_slot"], [{ en: template("en", { version: "" }), hi: template("hi") }, "export-leak.en:no_version"],
    // a template file read with JSON.parse is checked here, not trusted: slots as one string, a version object
    [{ en: template("en", { slots: "description consequences mitigation safetySteps contact" }), hi: template("hi") }, "export-leak.en:missing_slot"],
    [{ en: template("en", { version: { v: 3 } }), hi: template("hi") }, "export-leak.en:no_version"], [{ en: "approved", hi: template("hi") }, "export-leak.en:missing"]];
  for (const [templates, problem] of cases) {
    const a = setup({ templates });
    const id = (await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak", facts: FACTS })).incidentId;
    await a.breach.resolveAffected(a.ctx("im1"), id);
    await assert.rejects(a.breach.approve(a.ctx("dpo1"), id), (e) => e.status === 409 && e.problems.includes(problem), problem);
    assert.ok((await a.breach.checkReadiness()).problems.includes(problem));
  }
  const a = setup();
  await a.breach.send(a.ctx("im1"), await a.ready());
  assert.ok(a.adapter._deliveries().filter((r) => r.status !== "held").every((r) => r.templateVersion === "3"));
  await rejectsWith(a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "written-tonight" }), 400, "bad_template");
});

test("T11 a forced channel failure retries on another registered channel; the exported report lists every person with a status", async () => {
  const a = setup();
  a.failChannels.add("u1|email");
  const id = await a.ready({ input: { scope: { ...a.scope, from: "2027-04-01T00:00:00.000Z" } } });
  await a.breach.send(a.ctx("im1"), id);
  assert.deepEqual(a.sent.filter((s) => s.to === "u1").map((s) => s.channels[0]), [INBOX, "email", "sms"]);
  // a later bounce on u2's only channel: reported as failed, and the next run retries nothing it cannot reach
  await a.breach.receipt({ incidentId: id, recipientId: "u2", channel: "sms", status: "failed" });
  await a.breach.receipt({ incidentId: id, recipientId: "u1", channel: INBOX, status: "delivered" });
  const report = await a.breach.report(a.ctx("im1"), id);
  assert.deepEqual(report.rows.map((r) => r.recipientId).sort(), ["c1", "g1", "u1", "u2", "u4"]);
  const u1 = report.rows.find((r) => r.recipientId === "u1");
  assert.deepEqual(u1.channels, { [INBOX]: "delivered", email: "failed", sms: "sent" });
  assert.equal(u1.status, "delivered");
  assert.equal(report.rows.find((r) => r.recipientId === "u2").channels.sms, "failed");
  assert.ok(report.boardReportDueAt);
  const csv = toCsv({ ...report, rows: [...report.rows, { ...u1, recipientId: "=HYPERLINK(1)" }] });
  assert.equal(csv.split("\n")[0], "incidentId,seq,recipientId,subjectId,role,status,channels,lastAt,heldReason");
  assert.ok(csv.includes("'=HYPERLINK(1)"));
  const [exp] = a.records("data.export");
  assert.deepEqual([exp.rowCount, exp.resourceId], [report.rows.length, id]);
  const raised = await a.breach.checkDeadlines();
  assert.ok(raised.some((r) => r.alert === "breach-delivery-failed"));
  // the failed email is retried on the next send only if another channel is left: u1 already reached by sms
  const before = a.sent.length;
  await a.breach.send(a.ctx("im1"), id);
  assert.equal(a.sent.filter((s, i) => i >= before && s.to === "u1").length, 0);
});

test("T12 each send writes breach.notice.sent with the canonical fields and no message body; an unrecorded send is retried", async () => {
  const a = setup();
  a.failChannels.add("u2|sms");
  const id = await a.ready();
  await a.breach.send(a.ctx("im1"), id);
  const events = a.records("breach.notice.sent");
  assert.equal(events.length, a.sent.length);
  for (const e of events) {
    assert.deepEqual(Object.keys(e).slice(0, 12), ["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId", "purposeId", "requestId", "sourceAddress", "at"]);
    assert.deepEqual([e.actorId, e.resourceType, e.resourceId, e.purposeId, e.requestId], ["im1", "incident", id, BREACH, "req-im1"]);
    assert.ok(!JSON.stringify(e).includes("phishing") && !JSON.stringify(e).includes("dpo@"));
  }
  const failed = events.find((e) => e.outcome === "failure");
  assert.deepEqual([failed.subjectId, failed.failureCategory], ["u2", DELIVERY_FAILED]);
  // the audit store goes down mid-send: 503, nothing recorded as sent, and a rerun resends the queued row
  const b = setup();
  const bid = await b.ready();
  b.auditAdapter._setDown(true);
  await rejectsWith(b.breach.send(b.ctx("im1"), bid), 503, "delivery_unrecorded");
  assert.equal(b.adapter._deliveries()[0].status, "queued");
  assert.ok(b.alerts.some((x) => x.name === "breach-delivery-unrecorded"));
  b.auditAdapter._setDown(false);
  await b.breach.send(b.ctx("im1"), bid);
  assert.ok(b.adapter._deliveries().every((r) => r.status !== "queued"));
});

test("T13 a dry run reaches test accounts only, and the last dry run must be within the D7 period", async () => {
  const a = setup();
  assert.ok((await a.breach.checkReadiness()).problems.includes("dry-run-overdue"));
  const id = await a.ready({ input: { dryRun: true } });
  assert.equal((await a.breach.get(id)).affectedQuery.droppedNonTest, 2);
  await a.breach.send(a.ctx("im1"), id);
  assert.deepEqual([...new Set(a.sent.map((s) => s.to))].sort(), ["c1", "g1"]);
  const g = setup({ profiles: { c1: { isChild: true, guardianSubjectId: "g2", registeredChannels: [] } } });   // g2 is not a test account
  assert.equal((await g.breach.send(g.ctx("im1"), await g.ready({ input: { dryRun: true } }))).skipped, 1);
  assert.ok(!g.sent.some((s) => s.to === "g2"), "a dry run never reaches a real account");
  assert.deepEqual(await a.breach.checkReadiness(), { ok: true, problems: [], lastDryRun: T0.toISOString(), provisional: [] });
  a.tick(366 * 24 * HOUR);
  assert.ok((await a.breach.checkReadiness()).problems.includes("dry-run-overdue"));
  assert.deepEqual(await a.breach.checkDeadlines(), [], "a dry run never raises an overdue notice");
});

test("T15 sending does not wait for the Board report; a TBD notice time runs provisionally at 72 hours with an alert", async () => {
  const a = setup({ options: { deadlines: { noticeHours: "TBD — DPO" } } });
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(a.breach.provisional, ["noticeHours"]);
  assert.deepEqual(a.alerts.find((x) => x.name === "breach-deadline-provisional"), { name: "breach-deadline-provisional", field: "noticeHours", hours: PROVISIONAL_NOTICE_HOURS });
  const inc = await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak", facts: FACTS, awareAt: "2027-06-01T08:00:00.000Z" });
  assert.deepEqual([inc.noticeDueAt, inc.boardReportDueAt, inc.noticeDueProvisional], ["2027-06-04T08:00:00.000Z", "2027-06-04T08:00:00.000Z", true]);
  a.tick(69 * HOUR);                                                    // 07:00 on the 4th: one hour left
  assert.deepEqual(await a.breach.checkDeadlines(), []);
  a.tick(HOUR);
  assert.deepEqual((await a.breach.checkDeadlines()).map((r) => r.alert), ["breach-notice-overdue"]);
  const b = setup();
  const bid = await b.ready();
  assert.equal((await b.breach.get(bid)).noticeDueAt, new Date(T0.getTime() + 24 * HOUR).toISOString());
  assert.ok((await b.breach.send(b.ctx("im1"), bid)).sent > 0, "the send needs only the approval");
  assert.deepEqual(resolveNoticeHours(12), { hours: 12, provisional: false });
  assert.throws(() => resolveNoticeHours(96));
  await rejectsWith(b.breach.open(b.ctx("im1"), { scope: b.scope, templateId: "export-leak", awareAt: "2027-06-02T00:00:00.000Z" }), 400, "bad_aware_at");
});

test("T16 an update after the first notice is a follow-up to the same set, with its own approval", async () => {
  const a = setup();
  const id = await a.ready();
  await a.breach.send(a.ctx("im1"), id);
  const firstCount = a.sent.length;
  const upd = await a.breach.updateFacts(a.ctx("im1"), id, { en: facts("en", { mitigation: "We also reset all sessions" }), hi: facts("hi") });
  assert.equal(upd.seq, 2);
  await rejectsWith(a.breach.send(a.ctx("im1"), id), 409, "approval_required");
  await rejectsWith(a.breach.resolveAffected(a.ctx("im1"), id), 409, "scope_frozen");
  await a.breach.approve(a.ctx("dpo1"), id);
  await a.breach.send(a.ctx("im1"), id);
  const followUps = a.sent.slice(firstCount);
  assert.equal(followUps.length, firstCount, "the same people and channels again");
  assert.ok(followUps.every((s) => s.data.mitigation.startsWith("We also") || s.data.language === "hi"));
  assert.deepEqual([...new Set((await a.breach.report(a.ctx("im1"), id)).rows.map((r) => r.seq))], [1, 2]);
});

test("T17 a notified person's question opens one 31 grievance with a reference; others get 404", async () => {
  const a = setup();
  const id = await a.ready();
  await a.breach.send(a.ctx("im1"), id);
  const { requestId } = await a.breach.raiseQuestion(a.ctx("u2", "user"), id);
  const again = await a.breach.raiseQuestion(a.ctx("u2", "user"), id);
  assert.equal(again.requestId, requestId, "one row per person and incident");
  const [rowQ] = a.requestAdapter._rows();
  assert.deepEqual([rowQ.type, rowQ.subjectId, rowQ.channel, rowQ.status], ["grievance", "u2", "in-app", "received"]);
  await rejectsWith(a.breach.raiseQuestion(a.ctx("u1", "user"), id), 404);                    // outside the window: not notified
});

test("T18 only staff with the breach permissions open, approve, send and export; a refusal is recorded", async () => {
  const a = setup();
  await rejectsWith(a.breach.open(a.ctx("x1"), { scope: a.scope, templateId: "export-leak" }), 403);
  const [denied] = a.records("authz.denied");
  assert.deepEqual([denied.actorId, denied.requestId], ["x1", "req-x1"]);
  await rejectsWith(a.breach.open({ actorId: "anonymous", actorType: "user" }, { scope: a.scope, templateId: "export-leak" }), 401);
  const id = await a.ready();
  await rejectsWith(a.breach.send(a.ctx("dpo1"), id), 403);
  await rejectsWith(a.breach.report(a.ctx("dpo1"), id), 403);
  // client-supplied extras never reach the stored row
  const inc = await a.breach.open(a.ctx("im1"), { scope: a.scope, templateId: "export-leak", status: "approved", approvals: [{ actorId: "dpo1" }], approvedSeq: 1 });
  assert.deepEqual([inc.status, inc.approvals, inc.approvedSeq], ["draft", [], 0]);
  assert.deepEqual(toHttp(new BreachError(422, "notice_not_ready", "x", ["en.description:empty"])), { status: 422, body: { error: "notice_not_ready", message: "x", problems: ["en.description:empty"] } });
  assert.equal(toHttp(new Error("db password=hunter2")).body.message.includes("hunter2"), false);
});
