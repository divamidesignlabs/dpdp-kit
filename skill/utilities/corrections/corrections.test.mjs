// Control 18 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/corrections/corrections.test.mjs
// Every test wires the REAL auditRecorder (13), authorizationGuard (07) and registers (27) with their default options.
// Host-tested: T02 (published page, see 31), T09 (no second edit route), T13 (UPDATE on history refused by the
// database), the rendered UI, the identity step-up itself (06), the 12 limit numbers, and each store's real field write.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import { createFieldCipher, isSealedValue } from "../minimise/minimise.mjs";
import {
  ALERTS, TEMPLATES, UNREADABLE, createCorrections, createMemoryCorrectionStore, keyBytes, loadFieldRules, toHttp,
} from "./corrections.mjs";

const SECURITY = "security-monitoring";
const RIGHTS = "rights-requests";
const KEY_ID = "corrections-key-1";
const store = (name) => ({ name, country: "IN", region: "ap-south-1", encrypted: true });
const row = (cls, fields, purposeIds, storeName = "main") => ({
  class: cls, principal: "learner", child: false, collectedAt: "profile form", services: ["api"], store: store(storeName),
  fields, purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses) => ({ id, description: id, ground, kind, dataClasses, recipients: ["mailer", "partner-crm"], exemption: null, owner: "dpo" });
const recipient = (id, role, dataClasses) => ({
  id, name: id, role, dataClasses, purposeIds: ["learner-support"], ground: "s.7(a)", country: "IN", region: "ap-south-1",
  contract: { ref: `c-${id}`, date: "2026-01-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/share.ts",
});
const CLASSES = ["profile.name", "profile.city", "contact.email", "learning.grade", "identity.dob"];
const REGISTERS = {
  dataInventory: [
    row("profile.name", ["displayName"], ["learner-support"]), row("profile.name", ["displayName"], ["learner-support"], "search-index"),
    row("profile.city", ["city"], ["learner-support"]), row("contact.email", ["email"], ["learner-support"]),
    row("learning.grade", ["grade"], ["learner-support"]), row("identity.dob", ["dateOfBirth"], ["learner-support"]),
  ],
  purposeRegister: [purpose("learner-support", "s.7(a)", "service", CLASSES)],
  recipientRegister: [recipient("mailer", "processor", ["contact.email", "profile.name"]), recipient("partner-crm", "fiduciary", ["profile.name"])],
};
const text = (v) => { const s = String(v).trim(); if (!s || s.length > 80) throw new Error("bad"); return s; };
const RULES = {
  displayName: { classId: "profile.name", route: "direct", keyId: KEY_ID, validate: text },
  city: { classId: "profile.city", route: "direct", keyId: KEY_ID, validate: text },
  email: { classId: "contact.email", route: "review", signIn: true, keyId: KEY_ID,
    validate: (v) => { if (!/^[^@\s]+@[^@\s]+\.[a-z]+$/i.test(v)) throw new Error("bad"); return v.toLowerCase(); } },
  grade: { classId: "learning.grade", route: "review", editable: false, reviewersNeeded: 2, keyId: KEY_ID, sourceOwner: "exams team",
    validate: (v) => (/^[A-F]$/.test(v) ? v : undefined) },
  dateOfBirth: { classId: "identity.dob", route: "review", evidence: true, keyId: KEY_ID,
    validate: (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v) ? v : undefined) },
};
const CATALOGUE = {
  version: "2026-12-28",
  permissions: {
    "correction:request": { self: true, event: null },
    "correction:review": { event: null },
    "correction:history": { event: "data.read", purposeId: RIGHTS },
  },
  roles: {
    "support-agent": { permissions: ["correction:request"] },
    "correction-reviewer": { permissions: ["correction:review", "correction:history"] },
  },
};
const CONTACT = { role: "Grievance Officer", name: "Grievance Officer", email: "dpo@learnloop.example", isDpo: false };
const SEED = { main: { u1: { displayName: "Asha K", email: "asha@old.example", grade: "B" }, u2: { displayName: "Ravi" } },
  "search-index": { u1: { displayName: "Asha K" } } };

function app({ storeOptions = {}, options = {}, verifierOk = true, limitRefused = false, failRecipients = [], unconfirmed = [], disclosures,
  realRegister = false, sharedConnection = false } = {}) {
  const alerts = [], sent = [], register = [], erasures = [], verifications = [], corrected = [];
  const clockSource = { now: () => new Date("2026-12-28T10:00:00.000Z") };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });            // defaults
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", s1: "staff", r1: "staff", r2: "staff", r3: "staff" },
    assignments: [["s1", "support-agent"], ["r1", "correction-reviewer"], ["r2", "correction-reviewer"], ["r3", "support-agent"], ["r3", "correction-reviewer"]],
  });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY });
  const correctionStore = createMemoryCorrectionStore({ primary: "main", values: SEED, ...storeOptions });
  let n = 0;
  const find = (id) => register.find((r) => r.id === id);
  const identityVerifier = { verify: async (input) => {                     // the shared contract: { verified, subjectId? }
    verifications.push(input);
    return verifierOk ? { verified: true, subjectId: input.subjectId, method: input.strength, ref: "ver-1" } : { verified: false };
  } };
  const contactSource = { current: async () => CONTACT };
  // A stub of 31 that records each call; the "real register" tests below use createRequestRegister itself.
  const stubRegister = {
    open: async ({ type, subjectId, channel }, ctx) => {
      const id = `rr-${++n}`;
      register.push({ id, type, subjectId, channel, status: "received", outcome: null, log: [["open", ctx.actorId, ctx.requestId]] });
      return id;
    },
    verify: async (id, proof, ctx) => {                                   // as 31: identityVerifier at the row's D4 strength
      const r = find(id);
      const res = await identityVerifier.verify({ subjectId: r.subjectId, strength: r.channel === "assisted" ? "assisted" : "otp", proof });
      if (res.verified !== true) throw Object.assign(new Error("the identity check did not pass"), { status: 403, code: "identity_unverified" });
      r.log.push(["verify", ctx.actorId, ctx.requestId]);
    },
    update: async (id, { status }, ctx) => { find(id).status = status; find(id).log.push(["update", ctx.actorId, ctx.requestId]); },
    close: async (id, outcome, details, ctx) => {
        const r = find(id) ?? { id, log: [] };
        if (!find(id)) register.push(r);
        Object.assign(r, { status: "closed", outcome, details });
        r.log.push(["close", ctx.actorId, ctx.requestId]);
      },
  };
  const requestRegister = realRegister
    ? createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink, identityVerifier, contactSource,
      purposeId: RIGHTS, serviceActorId: "rights-desk", deadlines: { grievance: 30 },
      idFactory: () => `rr-${++n}` })
    : stubRegister;
  const deps = {
    correctionFieldRules: loadFieldRules(RULES, registers.dataInventory), correctionStore, authorizationGuard, auditRecorder, clockSource, alertSink,
    requestRegister,
    notifier: { send: async (subjectId, templateId, data) => { sent.push({ subjectId, templateId, ...data }); } },
    contactSource,
    secretStore: { read: async (name) => {
      // sharedConnection: a secret store whose own lookup uses the app's single database connection (it queues there)
      if (sharedConnection) await correctionStore.transaction(async () => {});
      return name === KEY_ID ? "ab".repeat(32) : undefined;
    } },
    rateLimiter: { consume: async () => ({ allowed: !limitRefused, ...(limitRefused ? { retryAfterSeconds: 3600 } : {}) }) },
    recipientRegister: registers.recipientRegister,
    processorNotifier: { correct: async (recipientId, notice) => {          // { confirmed, ref? }; throws only for transport
      if (failRecipients.includes(recipientId)) throw new Error("recipient down");
      if (unconfirmed.includes(recipientId)) return { confirmed: false };
      corrected.push({ recipientId, ...notice });
      return { confirmed: true, ref: `ack-${recipientId}` };
    } },
    identityVerifier,
    erasureQueue: { request: async (job) => { erasures.push(job); return { jobIds: ["ej-1"], created: 1 }; } },
    ...(disclosures ? { disclosureLog: { forSubject: async (s) => disclosures.filter((d) => d.subjectId === s) } } : {}),
  };
  const c = createCorrections(deps, { purposeId: RIGHTS, evidenceClassId: "identity.dob", ...options });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { ...c, deps, alerts, sent, register, erasures, verifications, corrected, correctionStore, auditAdapter, records, requestRegister };
}

const self = (id = "u1") => ({ subjectId: id, actorId: id, actorType: "user", requestId: `req-${id}`, sourceAddress: "203.0.113.9" });
const staff = (actorId, subjectId) => ({ subjectId, actorId, actorType: "staff", requestId: `req-${actorId}` });
const reviewer = (id) => ({ actorId: id, actorType: "staff", requestId: `req-${id}` });
const change = (field, value, kind) => ({ changes: [{ field, value, ...(kind ? { kind } : {}) }] });
const rejects = (p, status, code) => assert.rejects(p, (e) => toHttp(e).status === status && (!code || e.code === code));
const historyOf = async (a, s = "u1") => a.history(reviewer("r1"), s);

test("T01 a correction, a completion and an update are each accepted, applied and tracked", async () => {
  const a = app();
  assert.equal((await a.submit(self(), change("displayName", " Asha Kumar "))).status, 200);
  await a.submit(self(), change("city", "Pune"));                                // city was empty: completion
  await a.submit(self(), change("displayName", "Asha Kumari", "update"));
  assert.equal(a.correctionStore.value("main", "u1", "displayName"), "Asha Kumari");
  assert.equal(a.correctionStore.value("main", "u1", "city"), "Pune");
  const h = await historyOf(a);
  assert.deepEqual(h.map((e) => [e.field, e.kind, e.oldValue, e.newValue]), [
    ["displayName", "correct", "Asha K", "Asha Kumar"], ["city", "complete", null, "Pune"], ["displayName", "update", "Asha Kumar", "Asha Kumari"],
  ]);
});

test("T03 a field the app cannot edit enters review, never a refusal; a decline needs a listed reason, shown to the person", async () => {
  const a = app();
  const res = await a.submit(self(), change("grade", "A"));
  assert.deepEqual([res.status, res.body.pending, res.body.reference], [202, ["grade"], "rr-1"]);
  await rejects(a.review(reviewer("r1"), "rr-1", { decision: "decline" }), 400, "bad_reason_code");
  await rejects(a.review(reviewer("r1"), "rr-1", { decision: "decline", reasonCode: "we-do-not-want-to" }), 400, "bad_reason_code");
  const out = await a.review(reviewer("r1"), "rr-1", { decision: "decline", reasonCode: "data_accurate", note: "The exam record shows B." });
  assert.deepEqual([out.body.outcome, out.body.declined], ["refused", [{ field: "grade", reasonCode: "data_accurate", note: "The exam record shows B." }]]);
  assert.equal(a.correctionStore.value("main", "u1", "grade"), "B");
  const notice = a.sent.find((m) => m.templateId === TEMPLATES.declined);
  assert.deepEqual(notice.declined, out.body.declined);
});

test("T04 person A asking to change person B's data gets the same 404 as a missing person; body identity is ignored", async () => {
  const a = app();
  const other = toHttp(await a.submit({ ...self("u1"), subjectId: "u2" }, change("displayName", "X")).catch((e) => e));
  const missing = toHttp(await a.submit({ ...self("u1"), subjectId: "u999" }, change("displayName", "X")).catch((e) => e));
  assert.deepEqual(other, missing);
  assert.equal(other.status, 404);
  await a.submit(self("u1"), { subjectId: "u2", actorId: "u2", changes: [{ field: "displayName", value: "Asha", subjectId: "u2" }] });
  assert.deepEqual([a.correctionStore.value("main", "u1", "displayName"), a.correctionStore.value("main", "u2", "displayName")], ["Asha", "Ravi"]);
});

test("T05 staff acting for a person need the identity check and a reason; the audit record names staff and the person", async () => {
  const refused = app({ verifierOk: false });
  await rejects(refused.submit(staff("s1", "u1"), { ...change("displayName", "Asha K."), reason: "called the help line" }), 403);
  assert.equal(refused.correctionStore.value("main", "u1", "displayName"), "Asha K");
  assert.deepEqual([refused.register[0].channel, refused.register[0].status], ["assisted", "received"]);   // open, unverified
  const a = app();
  await rejects(a.submit(staff("s1", "u1"), change("displayName", "Asha K.")), 400, "reason_required");
  await rejects(a.submit(staff("u2", "u1"), { ...change("displayName", "X"), reason: "r" }), 404);   // a user, not staff
  const res = await a.submit(staff("s1", "u1"), { ...change("displayName", "Asha K."), reason: "called the help line" },
    { proof: { idDocumentChecked: "aadhaar-offline-xml" } });
  assert.deepEqual(a.verifications.map((v) => [v.subjectId, v.strength, v.proof]), [["u1", "assisted", { idDocumentChecked: "aadhaar-offline-xml" }]]);
  assert.deepEqual(a.register.map((r) => [r.id, r.channel, r.outcome, r.log.map((l) => l[0])]), [["rr-1", "assisted", "fulfilled", ["open", "verify", "close"]]]);
  assert.equal(res.body.reference, "rr-1");
  const [update] = a.records("data.update");
  assert.deepEqual([update.actorId, update.actorType, update.subjectId], ["s1", "staff", "u1"]);
  const [entry] = await historyOf(a);
  assert.deepEqual([entry.requesterId, entry.requesterType, entry.reason], ["s1", "staff", "called the help line"]);
  const off = app({ options: { allowAssisted: false } });
  await rejects(off.submit(staff("s1", "u1"), { ...change("displayName", "X"), reason: "r" }), 403, "assist_not_allowed");
});

test("T06 a sign-in detail changes only after the codes to the current and new contact are confirmed", async () => {
  const refused = app({ verifierOk: false });
  await rejects(refused.submit(self(), change("email", "asha@new.example")), 403);
  assert.deepEqual(refused.register, []);
  const a = app();
  await a.submit(self(), change("email", "Asha@New.example"));
  assert.deepEqual(a.verifications.map((v) => [v.subjectId, v.strength, v.proof.field, v.proof.value]), [["u1", "contact-change", "email", "asha@new.example"]]);
  const otherPerson = app();                                                // a check that confirms someone else does not count
  otherPerson.deps.identityVerifier.verify = async () => ({ verified: true, subjectId: "u2" });
  const c = createCorrections(otherPerson.deps, { purposeId: RIGHTS, evidenceClassId: "identity.dob" });
  await rejects(c.submit(self(), change("email", "asha@new.example")), 403, "verification_required");
});

test("T07 a request over the rights-request limit is throttled and opens nothing", async () => {
  const a = app({ limitRefused: true });
  await rejects(a.submit(self(), change("grade", "A")), 429, "too_many_requests");
  assert.deepEqual([a.register.length, a.records().length], [0, 0]);
});

test("T08 an unlisted field or an invalid value is refused and nothing is stored; rules must cover the inventory", async () => {
  const a = app();
  await rejects(a.submit(self(), change("role", "admin")), 400, "unknown_field");
  await rejects(a.submit(self(), change("email", "not-an-email")), 400, "invalid_value");
  await rejects(a.submit(self(), change("displayName", "")), 400, "empty_value");
  await rejects(a.submit(self(), change("displayName", "x".repeat(2000))), 400, "invalid_value");
  await rejects(a.submit(self(), change("displayName", { $set: "x" })), 400, "invalid_value");
  await rejects(a.submit(self(), { changes: [{ field: "city", value: "A" }, { field: "city", value: "B" }] }), 400, "duplicate_field");
  assert.deepEqual([a.register.length, (await historyOf(a)).length, a.records("data.update").length], [0, 0, 0]);
  const inv = loadRegisters(REGISTERS).dataInventory;
  const { city, ...noCity } = RULES;
  assert.throws(() => loadFieldRules(noCity, inv, { correctableClasses: CLASSES }), /profile\.city\/city/);
  assert.throws(() => loadFieldRules({ ...RULES, nickname: { ...city, classId: "profile.city" } }, inv), /no store/);
  assert.throws(() => loadFieldRules({ ...RULES, grade: { ...RULES.grade, route: "direct" } }, inv), /goes by review/);
  assert.throws(() => loadFieldRules({ ...RULES, city: { ...city, approve: true } }, inv), /unknown key/);
});

test("T08 only correctable classes need written rules; every other inventory field gets a review rule corrected at the source", async () => {
  const inv = loadRegisters({ ...REGISTERS, purposeRegister: [purpose("learner-support", "s.7(a)", "service", [...CLASSES, "ops.logs"])],
    dataInventory: [...REGISTERS.dataInventory, row("ops.logs", ["stdout lines", "requestPath"], ["learner-support"], "log-store")] }).dataInventory;
  const { city, ...noCity } = RULES;
  const rules = loadFieldRules(noCity, inv, { sourceOwners: { "ops.logs": "platform team" } });
  assert.deepEqual(["city", "requestPath"].map((f) => { const r = rules.get(f); return [r.classId, r.route, r.editable, r.keyId, r.sourceOwner, r.stores]; }), [
    ["profile.city", "review", false, KEY_ID, null, ["main"]], ["ops.logs", "review", false, KEY_ID, "platform team", ["log-store"]]]);
  assert.equal(rules.get("stdout lines"), null);                               // not a field name: no rule, never addressable
  assert.throws(() => loadFieldRules({ ...noCity, grade: { ...RULES.grade, keyId: "other-key" } }, inv), /defaultKeyId/);
  assert.equal(loadFieldRules({ ...noCity, grade: { ...RULES.grade, keyId: "other-key" } }, inv, { defaultKeyId: KEY_ID }).get("city").keyId, KEY_ID);
  assert.throws(() => loadFieldRules(noCity, inv, { correctableClasses: ["no.such"] }), /not in dataInventory/);
});

test("T03 approving a field held at its source records the decision and writes nothing; the reply lists it as atSource", async () => {
  const a = app();
  await a.submit(self(), change("grade", "A"));
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  const out = await a.review(reviewer("r2"), "rr-1", { decision: "approve" });
  assert.deepEqual([out.body.outcome, out.body.applied, out.body.atSource], ["fulfilled", [], ["grade"]]);   // never listed as applied
  assert.equal(a.correctionStore.value("main", "u1", "grade"), "B");           // the exams team corrects it at the source
  const [entry] = await historyOf(a);
  assert.deepEqual([entry.field, entry.oldValue, entry.newValue, entry.reviewerIds], ["grade", "B", "A", ["r1", "r2"]]);
  assert.deepEqual(a.records("data.update"), []);                               // the app changed no data
  assert.deepEqual(a.sent.at(-1).atSource, ["grade"]);
});

test("T10 a reviewer cannot decide their own request; a D4 field waits for a second, different reviewer", async () => {
  const a = app();
  await a.submit(staff("r3", "u1"), { ...change("grade", "A"), reason: "learner emailed" });
  await rejects(a.review(reviewer("r3"), "rr-1", { decision: "approve" }), 403, "self_review");
  await rejects(a.review({ actorId: "u1", actorType: "user" }, "rr-1", { decision: "approve" }), 403);   // no reviewer role
  assert.deepEqual((await a.review(reviewer("r1"), "rr-1", { decision: "approve" })).body.state, "awaiting_second_review");
  assert.deepEqual(a.register[0].log.map((l) => l[0]), ["open", "verify", "update"]);   // assisted: 31 checked the person
  assert.deepEqual([a.register[0].status, a.register[0].log.at(-1), a.correctionStore.value("main", "u1", "grade")],
    ["in_progress", ["update", "r1", "req-r1"], "B"]);
  await rejects(a.review(reviewer("r1"), "rr-1", { decision: "approve" }), 403, "already_reviewed");
  assert.equal((await a.review(reviewer("r2"), "rr-1", { decision: "approve" })).body.outcome, "fulfilled");
  assert.deepEqual((await historyOf(a))[0].reviewerIds, ["r1", "r2"]);
  await rejects(a.review(reviewer("r2"), "rr-1", { decision: "approve" }), 409, "already_decided");
  await rejects(a.review(reviewer("r1"), "rr-404", { decision: "approve" }), 404);
});

test("T11 a history entry holds request, field, encrypted old and new values, key ID, reason, requester, reviewers and time", async () => {
  const a = app();
  await a.submit(self(), { ...change("email", "asha@new.example"), reason: "I changed provider" });
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  const [raw] = await a.correctionStore.history("u1");
  assert.deepEqual([raw.requestId, raw.field, raw.kind, raw.keyId, raw.reason, raw.requesterId, raw.reviewerIds, raw.at],
    ["rr-1", "email", "correct", KEY_ID, "I changed provider", "u1", ["r1"], "2026-12-28T10:00:00.000Z"]);
  for (const v of [raw.oldValue, raw.newValue]) assert.match(v, /^v1:/);
  assert.doesNotMatch(JSON.stringify(raw), /asha@/);
  const [plain] = await historyOf(a);
  assert.deepEqual([plain.oldValue, plain.newValue], ["asha@old.example", "asha@new.example"]);
  const none = app({ options: { historyValues: "none" } });                     // D6 option: names and times only
  await none.submit(self(), change("displayName", "Asha"));
  assert.deepEqual((await none.correctionStore.history("u1")).map((e) => [e.oldValue, e.newValue, e.keyId]), [[null, null, null]]);
});

test("T12 secretStore is read before the store transaction opens, never inside it (one shared connection: no deadlock)", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const a = app({ sharedConnection: true });
  assert.equal((await within(a.submit(self(), change("displayName", "Asha Kumar")))).status, 200);   // direct: history keys
  await within(a.submit(self(), change("email", "asha@new.example")));                               // review: sealed values
  assert.equal((await within(a.review(reviewer("r1"), "rr-1", { decision: "approve" }))).body.outcome, "fulfilled");
  assert.deepEqual([a.correctionStore.value("main", "u1", "displayName"), a.correctionStore.value("main", "u1", "email")], ["Asha Kumar", "asha@new.example"]);
});

test("T12 a value for a 05 high-risk field is sealed before the transaction (one shared connection) and stored sealed in every copy", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const a = app({ sharedConnection: true });
  const cipherKeys = { read: async (name) => { await a.deps.secretStore.read(KEY_ID); return name === "field-key-name" ? "cd".repeat(32) : undefined; } };
  const fieldCipher = createFieldCipher({ dataInventory: loadRegisters(REGISTERS).dataInventory, secretStore: cipherKeys,
    auditRecorder: a.deps.auditRecorder, alertSink: a.deps.alertSink }, { highRiskClasses: { "profile.name": "field-key-name", "contact.email": "field-key-name" }, rightsPurposeIds: [RIGHTS] });
  const c = createCorrections({ ...a.deps, fieldCipher }, { purposeId: RIGHTS, evidenceClassId: "identity.dob" });
  await within(c.submit(self(), change("displayName", "Asha Kumar")));                                // direct
  for (const name of ["main", "search-index"]) {
    const v = a.correctionStore.value(name, "u1", "displayName");
    assert.ok(isSealedValue(v), `${name} holds a sealed value`);
    const opened = await fieldCipher.open({ actorId: "u1", actorType: "user" }, { store: name, subjectId: "u1", purposeId: "learner-support" },
      { displayName: v }, ["displayName"]);
    assert.equal(opened.displayName, "Asha Kumar");
  }
  assert.equal(a.correctionStore.value("main", "u1", "city"), null);
  await within(c.submit(self(), change("city", "Pune")));                                             // not high-risk: stored as is
  assert.equal(a.correctionStore.value("main", "u1", "city"), "Pune");
  await within(c.submit(self(), change("email", "asha@new.example")));                               // reviewed
  const { reference } = (await within(c.review(reviewer("r1"), "rr-1", { decision: "approve" }))).body;
  assert.equal(reference, "rr-1");
  const email = a.correctionStore.value("main", "u1", "email");
  assert.ok(isSealedValue(email));
  assert.equal((await fieldCipher.open({ actorId: "u1", actorType: "user" }, { store: "main", subjectId: "u1", purposeId: "learner-support" },
    { email }, ["email"])).email, "asha@new.example");
});

test("T12 a failure leaves the value and the history unchanged: history write fails, audit write fails", async () => {
  const a = app({ storeOptions: { fail: "appendHistory" } });
  await rejects(a.submit(self(), change("displayName", "Asha Kumar")), 500);
  assert.deepEqual([a.correctionStore.value("main", "u1", "displayName"), a.correctionStore.value("search-index", "u1", "displayName")], ["Asha K", "Asha K"]);
  assert.equal(a.records("data.update").length, 0);
  const down = app();
  down.auditAdapter._setDown(true);
  await rejects(down.submit(self(), change("displayName", "Asha Kumar")), 503);
  assert.deepEqual([down.correctionStore.value("main", "u1", "displayName"), (await down.correctionStore.history("u1")).length], ["Asha K", 0]);
  const b = app();
  await b.submit(self(), change("email", "asha@new.example"));
  b.auditAdapter._setDown(true);
  await rejects(b.review(reviewer("r1"), "rr-1", { decision: "approve" }), 503);
  b.auditAdapter._setDown(false);
  const pending = await b.correctionStore.getPending("rr-1");
  assert.deepEqual([pending.status, pending.reviews.length, b.correctionStore.value("main", "u1", "email")], ["pending", 0, "asha@old.example"]);
  assert.equal((await b.correctionStore.history("u1")).length, 0);
});

test("T14 only the reviewer role reads history, and the read is audited", async () => {
  const a = app();
  await a.submit(self(), change("displayName", "Asha Kumar"));
  await rejects(a.history(self("u1"), "u1"), 403);
  await rejects(a.history(staff("s1", "u1"), "u1"), 403);
  assert.equal((await historyOf(a)).length, 1);
  const [read] = a.records("data.read");
  assert.deepEqual([read.actorId, read.subjectId, read.purposeId, read.requestId], ["r1", "u1", RIGHTS, "req-r1"]);
});

test("T15 a history value that cannot be decrypted raises an alert and is never shown as empty", async () => {
  const a = app();
  await a.submit(self(), change("displayName", "Asha Kumar"));
  await a.submit(self(), change("city", "Pune"));
  a.correctionStore._tamperHistory(1, { keyId: "corrections-key-gone" });
  const [first] = await a.correctionStore.history("u1");
  a.correctionStore._tamperHistory(2, { newValue: first.newValue });            // moved from another row: AAD fails
  const h = await historyOf(a);
  assert.deepEqual([h[0].oldValue, h[0].newValue, h[1].oldValue, h[1].newValue], [UNREADABLE, UNREADABLE, null, UNREADABLE]);
  assert.deepEqual(a.alerts.map((x) => [x.name, x.entryId]), [[ALERTS.undecryptable, 1], [ALERTS.undecryptable, 2]]);
});

test("T16 audit records hold field names and IDs only, never the corrected values, and every one has a purposeId", async () => {
  const a = app();
  await a.submit(self(), change("displayName", "Asha Kumar"));
  await a.submit(self(), change("email", "asha@new.example"));
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  await a.submit(self(), change("grade", "A"));
  await a.review(reviewer("r1"), "rr-2", { decision: "decline", reasonCode: "data_accurate" });
  const all = JSON.stringify(a.records());
  for (const v of ["Asha", "asha@", "\"A\""]) assert.ok(!all.includes(v), `value ${v} in audit`);
  assert.ok(a.records().every((r) => r.purposeId === RIGHTS));
  assert.deepEqual(a.records().map((r) => r.eventType), ["data.update", "data.update"]);   // request.* events: 31's register
  assert.deepEqual(a.records("data.update").map((r) => [r.changedFields, r.resourceId]), [[["displayName"], null], [["email"], "rr-1"]]);
  assert.deepEqual(a.alerts, []);
});

test("T17 a correction reaches every inventory copy and every recipient that received the field; a failure alerts", async () => {
  const a = app({ failRecipients: ["partner-crm"] });
  const res = await a.submit(self(), change("displayName", "Asha Kumar"));
  assert.equal(a.correctionStore.value("search-index", "u1", "displayName"), "Asha Kumar");
  assert.deepEqual(res.body.propagation, [{ recipientId: "mailer", status: "confirmed" }, { recipientId: "partner-crm", status: "failed" }]);
  assert.deepEqual(a.corrected.map((c) => [c.recipientId, c.subjectId, c.classIds, c.fields]), [["mailer", "u1", ["profile.name"], ["displayName"]]]);
  assert.deepEqual(a.alerts.map((x) => [x.name, x.recipientId, x.reason]), [[ALERTS.propagation, "partner-crm", "send_failed"]]);
  const recorded = a.correctionStore.propagations();
  assert.deepEqual(recorded.map((p) => [p.recipientId, p.status, p.ref]), [["mailer", "confirmed", "ack-mailer"], ["partner-crm", "failed", null]]);
  assert.equal(a.corrected[0].noticeId, `${recorded[0].batchId}:mailer`);
  await a.propagate("u1", ["displayName"], { batchId: recorded[1].batchId });           // the retry job: same noticeId
  assert.equal(a.corrected.at(-1).noticeId, recorded[0].noticeId);
  const unconfirmed = app({ unconfirmed: ["mailer"] });                              // { confirmed: false } is a failure, not a throw
  assert.deepEqual((await unconfirmed.submit(self(), change("displayName", "Asha Kumar"))).body.propagation.map((p) => p.status), ["failed", "confirmed"]);
  assert.deepEqual(unconfirmed.alerts.map((x) => [x.recipientId, x.reason]), [["mailer", "not_confirmed"]]);
  const logged = app({ disclosures: [{ subjectId: "u1", recipientId: "mailer", purposeId: "learner-support", dataClasses: ["contact.email"],
    at: "2026-12-01T00:00:00.000Z" }] });                                                 // the shared DisclosureRow (04)
  await logged.submit(self(), change("email", "asha@new.example"));
  await logged.review(reviewer("r1"), "rr-1", { decision: "approve" });
  assert.deepEqual(logged.corrected.map((c) => [c.recipientId, c.classIds, c.requestId, c.noticeId]), [["mailer", ["contact.email"], "rr-1", "rr-1:mailer"]]);
  const internal = app({ options: { propagateTo: "internal" } });
  await internal.submit(self(), change("displayName", "Asha Kumar"));
  assert.deepEqual(internal.corrected, []);
  assert.throws(() => createCorrections({ ...a.deps, processorNotifier: undefined }, { purposeId: RIGHTS, evidenceClassId: "identity.dob" }), /D8/);
});

test("T17 retryPropagations resends each still-failed row to that recipient only, with the same noticeId", async () => {
  const a = app({ failRecipients: ["partner-crm"] });
  await a.submit(self(), change("displayName", "Asha Kumar"));
  const [, failed] = a.correctionStore.propagations();
  a.deps.processorNotifier.correct = async (recipientId, notice) => { a.corrected.push({ recipientId, ...notice }); return { confirmed: true }; };
  assert.deepEqual(await a.retryPropagations(), [{ noticeId: failed.noticeId, recipientId: "partner-crm", status: "confirmed" }]);
  assert.deepEqual(a.corrected.map((c) => [c.recipientId, c.noticeId]), [["mailer", `${failed.batchId}:mailer`], ["partner-crm", failed.noticeId]]);
  assert.deepEqual(await a.retryPropagations(), []);                                  // the latest record is confirmed
});

test("T18 the person gets a receipt with a reference and then the outcome, each with the contact", async () => {
  const a = app();
  await a.submit(self(), { changes: [{ field: "email", value: "asha@new.example" }, { field: "grade", value: "A" }] });
  await a.review(reviewer("r1"), "rr-1", { decision: "approve", declineFields: { grade: "data_accurate" } });
  await a.review(reviewer("r2"), "rr-1", { decision: "approve" });
  await a.submit(self(), change("city", "Pune"));
  assert.deepEqual(a.sent.map((m) => [m.subjectId, m.templateId, m.reference, m.contact]), [
    ["u1", TEMPLATES.received, "rr-1", CONTACT], ["u1", TEMPLATES.partly, "rr-1", CONTACT], ["u1", TEMPLATES.done, null, CONTACT],
  ]);
  assert.deepEqual([a.sent[1].fields, a.sent[1].declined.map((d) => d.field)], [["email"], ["grade"]]);
});

test("T19 one register row per request, conventions statuses and outcomes; a requestId from 31 is used, not reopened", async () => {
  const a = app();
  await a.submit(self(), { changes: [{ field: "displayName", value: "Asha Kumar" }, { field: "email", value: "asha@new.example" }] });
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  await a.submit(self(), change("displayName", "Asha"), { rightsRequestId: "desk-42" });   // 31 opened desk-42
  assert.deepEqual(a.register.map((r) => [r.id, r.type ?? null, r.status, r.outcome, r.log]), [
    ["rr-1", "correction", "closed", "fulfilled", [["open", "u1", "req-u1"], ["close", "r1", "req-r1"]]],
    ["desk-42", null, "closed", "fulfilled", [["close", "u1", "req-u1"]]],                 // closed, never reopened
  ]);
  assert.deepEqual([a.register[0].subjectId, a.register[0].channel], ["u1", "in-app"]);   // a 31 D3 channel by default
  await a.submit(self(), change("grade", "A"));
  await a.review(reviewer("r1"), "rr-2", { decision: "decline", reasonCode: "data_current" });
  assert.deepEqual([a.register[2].outcome, a.register[2].details], ["refused", { reasonCode: "data_current", basis: "s.12(2)" }]);
  const b = app();
  await b.submit(self(), change("grade", "A"), { rightsRequestId: "desk-7", channel: "email" });
  assert.deepEqual([b.register.length, (await b.correctionStore.getPending("desk-7")).status], [0, "pending"]);
});

test("T20 a D5 field needs evidence, and the upload is handed to erasure once decided", async () => {
  const a = app();
  await rejects(a.submit(self(), change("dateOfBirth", "2001-04-09")), 400, "evidence_required");
  await a.submit(self(), { ...change("dateOfBirth", "2001-04-09"), evidenceRefs: ["upload-9"] });
  assert.deepEqual(a.erasures, []);
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  assert.deepEqual(a.erasures, [{ subjectId: "u1", classIds: ["identity.dob"], trigger: "purpose_end" }]);   // a 17 trigger; the request is closed
  assert.equal(keyBytes("ab".repeat(16)), 16);                                // a 32-character hex key is only 16 bytes
});

test("T19 through the real requestRegister (31): self, staff-assisted and declined requests open, verify and close one row each", async () => {
  const a = app({ realRegister: true });
  await a.submit(self(), change("email", "asha@new.example"));                               // self: verified by the session
  assert.equal((await a.review(reviewer("r1"), "rr-1", { decision: "approve" })).body.outcome, "fulfilled");
  // D7: staff for the person; 31 checks the person at the assisted strength on the row, so the reviewed close succeeds
  await a.submit(staff("s1", "u1"), { ...change("grade", "A"), reason: "learner called" }, { proof: { idDocumentChecked: "passport" } });
  const assisted = await a.requestRegister.get("rr-2");
  assert.deepEqual([assisted.channel, assisted.verificationMethod, assisted.verificationRef], ["assisted", "assisted", "ver-1"]);
  await a.review(reviewer("r1"), "rr-2", { decision: "approve" });
  assert.equal((await a.review(reviewer("r2"), "rr-2", { decision: "approve" })).body.outcome, "fulfilled");
  await a.submit(self(), change("grade", "C"));
  await a.review(reviewer("r1"), "rr-3", { decision: "decline", reasonCode: "data_accurate" });
  const rows = await Promise.all(["rr-1", "rr-2", "rr-3"].map((id) => a.requestRegister.get(id)));
  assert.deepEqual(rows.map((r) => [r.type, r.status, r.outcome, r.reasonCode, r.basis]), [
    ["correction", "closed", "fulfilled", null, null], ["correction", "closed", "fulfilled", null, null],
    ["correction", "closed", "refused", "data_accurate", "s.12(2)"],
  ]);
  const req = a.records().filter((r) => r.eventType.startsWith("request."));
  assert.deepEqual(req.filter((r) => r.resourceId === "rr-2").map((r) => [r.eventType, r.actorId]),
    [["request.open", "s1"], ["request.update", "s1"], ["request.update", "r1"], ["request.close", "r2"]]);
  assert.ok(req.every((r) => r.resourceType === "request" && r.purposeId === RIGHTS));
  assert.ok(!JSON.stringify(a.records()).includes("passport"));                              // the proof is never stored
  assert.deepEqual(a.records("data.update").map((r) => [r.rightsRequestId, r.requestId]), [["rr-1", "req-r1"]]);   // grade: at its source
  assert.deepEqual(a.alerts, []);
});

test("T06 the D3 codes travel in body.proof to identityVerifier and are never stored", async () => {
  const a = app();
  await a.submit(self(), { ...change("email", "asha@new.example"), proof: { current: "111111", next: "222222" } });
  assert.deepEqual(a.verifications.map((v) => [v.strength, v.proof.field, v.proof.codes]), [["contact-change", "email", { current: "111111", next: "222222" }]]);
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  const stored = JSON.stringify([await a.correctionStore.history("u1"), await a.correctionStore.getPending("rr-1"), a.records()]);
  assert.ok(!stored.includes("111111") && !stored.includes("222222"));
});

test("T10 pendingReviews lists the review queue for the reviewer role only, without the proposed values", async () => {
  const a = app();
  await a.submit(self(), change("grade", "A"));
  await a.submit(self(), change("displayName", "Asha Kumar"));                       // direct: not queued
  await rejects(a.pendingReviews(self()), 403);
  const queue = await a.pendingReviews(reviewer("r1"));
  assert.deepEqual(queue.map((q) => [q.requestId, q.subjectId, q.fields, q.reviewersNeeded]),
    [["rr-1", "u1", [{ field: "grade", kind: "correct", sourceOwner: "exams team" }], 2]]);
  assert.ok(!JSON.stringify(queue).includes("v1:"));
  await a.review(reviewer("r1"), "rr-1", { decision: "decline", reasonCode: "data_accurate" });
  assert.deepEqual(await a.pendingReviews(reviewer("r1")), []);
});

test("T16 options.resourceType and options.directPurposeId set the audit record of a plain edit; a 31 request keeps purposeId", async () => {
  const a = app({ options: { resourceType: "profile", directPurposeId: "learner-support" } });
  await a.submit(self(), change("displayName", "Asha Kumar"));
  await a.submit(self(), change("email", "asha@new.example"));
  await a.review(reviewer("r1"), "rr-1", { decision: "approve" });
  assert.deepEqual(a.records("data.update").map((r) => [r.resourceType, r.purposeId]), [["profile", "learner-support"], ["profile", RIGHTS]]);
});
