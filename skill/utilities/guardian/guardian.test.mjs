// Control 32 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/guardian/guardian.test.mjs
// Host-tested: T01 (rendered sign-up screen and copy review), T11 (examine subjectProfile on accounts and dependants;
// the unit part is below), T12 and T15 (04's purpose check), T13's network capture (the unit part is allowsTrackers),
// T16 (D4 answer) and T17 (s.9(2) product review records). T18's "no mode" case is a kit unit test only: in a
// TypeScript host the `mode` option is required by the types, so it cannot be left out.
// Every test runs on the real audit recorder (13) with its DEFAULT options; the guard (07), registers (27) and
// consent store and capture (02) are the real utilities where this control meets them.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  GuardianError, PARENT_METHODS, adultOn, childDataRecipients, createGuardian, createMemoryOrderAdapter, guardianConsentGuard, isChildOn, toHttp,
} from "./guardian.mjs";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as createConsentAdapter } from "../consent/consent.mjs";

const PURPOSE = "guardian-verification";
const NOW = "2026-12-29T10:00:00.000Z";
const row = (cls, child, purposeIds) => ({
  class: cls, principal: "learner", child, collectedAt: "sign-up", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, extra = {}) => ({
  id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "product owner", ...extra,
});
const REGISTERS = {
  dataInventory: [row("learner.name", true, ["learning", PURPOSE]), row("learner.progress", "TBD — product owner", ["learning"]),
    row("staff.email", false, ["learning"])],
  purposeRegister: [
    purpose("learning", "consent", "service", ["learner.name", "learner.progress", "staff.email"], { recipients: ["tutor-co", "mailer-co"] }),
    purpose(PURPOSE, "s.7(a)", "legal", ["learner.name"], { exemption: "Fourth Schedule Part B item 6" }),
    purpose("security-monitoring", "s.7(a)", "service", ["staff.email"]),
  ],
  recipientRegister: [
    { id: "tutor-co", name: "Tutor Co", role: "processor", dataClasses: ["learner.progress"], purposeIds: ["learning"], ground: "consent",
      country: "IN", region: "Karnataka", contract: { ref: "DPA-1", date: "2026-10-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/tutor.ts" },
    { id: "mailer-co", name: "Mailer Co", role: "processor", dataClasses: ["staff.email"], purposeIds: ["learning"], ground: "consent",
      country: "IN", region: "Karnataka", contract: { ref: "DPA-2", date: "2026-10-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/mail.ts" },
  ],
};
const CATALOGUE = {
  version: "2026-12-29",
  permissions: { "consent:write": { self: true, event: null }, "consent:read": { self: true, event: null },
    "guardian:review": { event: null }, "guardian:submit": { event: null } },
  roles: { parent: { permissions: ["consent:write"] }, "guardian-reviewer": { permissions: ["guardian:review"] },
    "guardian-desk": { permissions: ["guardian:submit"] } },
};
const PROFILES = {
  "child-1": { isChild: true, guardianSubjectId: "parent-1" },
  "child-2": { isChild: true, guardianSubjectId: "parent-1" },          // a dependant the parent added (D7)
  "ward-1": { guardedAdult: true, guardianSubjectId: "guard-1" },
  "parent-1": { isChild: false }, "guard-1": { isChild: false }, "adult-1": { isChild: false }, "teen-1": { isChild: true },
  "orphan-1": { isChild: true, guardianSubjectId: "teen-1" },
  // No parent role in 07 for these two: guardianConsentGuard alone lets them act for their own ward.
  "child-3": { isChild: true, guardianSubjectId: "parent-2" }, "parent-2": { isChild: false },
  "ward-2": { guardedAdult: true, guardianSubjectId: "guard-2" }, "guard-2": { isChild: false },
};
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));
const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
const ctxOf = (actorId, actorType = "user") => ({ actorId, actorType, requestId: `req-${actorId}`, sourceAddress: "203.0.113.9" });

function setup({ mode = "children", profiles = PROFILES, ageChecks = {}, options = {}, deps = {} } = {}) {
  const alerts = [];
  const ageCalls = [];
  const clockSource = { now: () => new Date(deps.now ?? NOW) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });          // 13 defaults
  const registers = loadRegisters(REGISTERS);
  const roleStore = createMemoryRoleStore({
    actors: { "parent-1": "user", "guard-1": "user", "teen-1": "user", "child-1": "user", "rev-1": "staff", "staff-2": "staff",
      "parent-2": "user", "guard-2": "user", "desk-1": "staff" },
    assignments: [["parent-1", "parent"], ["guard-1", "parent"], ["rev-1", "guardian-reviewer"], ["desk-1", "guardian-desk"]],
  });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink,
    clockSource, securityPurposeId: "security-monitoring", purposeRegister: registers.purposeRegister });
  const subjectProfile = { get: async (id) => { if (deps.profileDown) throw new Error("db down"); return profiles[id] ?? null; } };
  const ageVerifier = {
    verify: async (input) => { ageCalls.push(input); if (deps.verifierDown) throw new Error("token service down");
      return ageChecks[`${input.subjectId}:${input.method}`] ?? { adult: false }; },
  };
  const adapter = createMemoryOrderAdapter();
  const consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore: { read: async () => "a1".repeat(32) }, alertSink, clockSource });
  const consent = createConsentCapture({ consentStore, authorizationGuard, auditRecorder, clockSource, subjectProfile,
    purposeRegister: registers.purposeRegister, noticeRegistry: { current: async (language) => ({ version: "1", hash: "n1", language }) } });
  const all = { subjectProfile, ageVerifier, adapter, authorizationGuard, auditRecorder, clockSource, alertSink,
    purposeRegister: registers.purposeRegister, consentStore, ...deps };
  const g = createGuardian(all, { mode, purposeId: PURPOSE, ...options });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { g, alerts, ageCalls, adapter, auditAdapter, records, consent, consentStore, registers, authorizationGuard, all };
}

const HELD = { "parent-1:held_details": { adult: true, ref: "kyc-77" } };
const TOKEN = { "parent-1:virtual_token": { adult: true, ref: "digilocker-91", verifiedBy: "digilocker" } };
const consentSession = (subjectId, actorId) => ({ subjectId, actorId, actorType: "user", language: "en", shownNoticeVersion: "1",
  shownNoticeHash: "n1", requestId: `req-${actorId}`, sourceAddress: "203.0.113.9" });
const learning = { choices: [{ purposeId: "learning", channel: "any", state: "granted" }] };

async function approvedOrder(d) {
  const { body } = await d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "court", orderRef: "GO-2026-14", issuer: "District Court, Pune" });
  await d.g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "approved" });
  return body.orderId;
}

// ---- Age step -------------------------------------------------------------------------------------------------

test("T02 the age step has no default: no answer, a non-boolean or two answers are refused", () => {
  const { g } = setup();
  for (const answer of [undefined, null, {}, { isAdult: "true" }, { isAdult: 1 }, { isAdult: true, dateOfBirth: "1990-01-01" }])
    assert.throws(() => g.declareAge(answer), (e) => e instanceof GuardianError && e.status === 400 && e.code === "age_required");
  assert.deepEqual(g.declareAge({ isAdult: false }), { isChild: true, parentRequired: true, adultOn: null });   // "No" is a real answer
  assert.deepEqual(g.declareAge({ isAdult: true }), { isChild: false, parentRequired: false, adultOn: null });
  assert.throws(() => g.declareAge({ dateOfBirth: "2030-01-01" }), (e) => e.code === "bad_date");               // a future date
  assert.throws(() => g.declareAge({ dateOfBirth: "2010-02-30" }), (e) => e.code === "bad_date");
});

test("T03 the age step returns only what the check needs: the outcome and the day she turns 18, never the date of birth", () => {
  const { g } = setup();
  const child = g.declareAge({ dateOfBirth: "2012-03-04", name: "Asha", school: "St. Mary's", over18: true });
  assert.deepEqual(child, { isChild: true, parentRequired: true, adultOn: "2030-03-04" });
  assert.deepEqual(g.declareAge({ dateOfBirth: "1990-05-06" }), { isChild: false, parentRequired: false, adultOn: null });
  assert.equal(JSON.stringify(child).includes("2012"), false);
  // D6: a child until the day before the 18th birthday, an adult on it; 29 February turns 18 on 1 March.
  assert.equal(isChildOn("2008-12-30", new Date(NOW)), true);
  assert.equal(isChildOn("2008-12-29", new Date(NOW)), false);
  assert.equal(adultOn("2008-02-29"), "2026-03-01");
});

// ---- Parent and guardian checks -------------------------------------------------------------------------------

test("T04 a child's consent through the real consent capture: refused before a verified parent, stored after", async () => {
  const d = setup({ ageChecks: HELD });
  await rejectsWith(d.consent.capture(consentSession("child-1", "parent-1"), learning), 403, "proxy_not_allowed");
  await rejectsWith(d.consent.capture(consentSession("child-1", "child-1"), learning), 403, "guardian_unverified");   // the child alone
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "virtual_token" }), 403, "guardian_unverified");
  assert.equal((await d.consentStore.history("child-1")).length, 0);
  const guardian = await d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "held_details" });
  assert.deepEqual(await d.consent.capture(consentSession("child-1", "parent-1"), learning, { guardian }), { status: 201, body: { saved: 1 } });
  assert.equal(await d.consentStore.hasConsent("child-1", "learning"), true);
});

test("T05 a parent is accepted only when linked, adult and verified by a D2 method; every other case is refused", async () => {
  const d = setup({ ageChecks: { ...HELD, "teen-1:held_details": { adult: true, ref: "x" }, "parent-1:provided_details": { adult: true },
    "parent-1:virtual_token": { adult: false, ref: "dl-under-18" } } });
  const v = (actor, input) => d.g.guardianVerifier.verify(ctxOf(actor), input);
  await rejectsWith(v("adult-1", { subjectId: "child-1", method: "held_details" }), 403, "not_linked");
  await rejectsWith(v("teen-1", { subjectId: "orphan-1", method: "held_details" }), 403, "guardian_is_child");
  await rejectsWith(v("parent-1", { subjectId: "child-1", method: "provided_details" }), 403, "guardian_unverified");   // no evidence ref
  await rejectsWith(v("parent-1", { subjectId: "child-1", method: "virtual_token" }), 403, "guardian_unverified");     // not an adult
  await rejectsWith(v("parent-1", { subjectId: "child-1", method: "guardian_order" }), 400, "method_not_allowed");
  await rejectsWith(v("parent-1", { subjectId: "child-1", method: "selfie" }), 400, "bad_input");
  await rejectsWith(d.g.guardianVerifier.verify({}, { subjectId: "child-1", method: "held_details" }), 401, "unauthenticated");
  const ok = await v("parent-1", { subjectId: "child-1", method: "held_details", proof: { pan: "ABCDE1234F" } });
  assert.deepEqual({ ...ok }, { guardianSubjectId: "parent-1", verificationMethod: "held_details", verificationRef: "kyc-77",
    verifiedBy: "guardianVerifier", subjectId: "child-1" });
  assert.deepEqual(d.ageCalls.at(-1), { subjectId: "parent-1", method: "held_details", proof: { pan: "ABCDE1234F" } });
  assert.deepEqual(toHttp(new GuardianError(403, "not_linked", "x")), { status: 403, body: { error: "not_linked", message: "x" } });
});

test("T05 restrict on doubt: a profile store or age verifier that fails refuses with 503; D2 can narrow the methods", async () => {
  await rejectsWith(setup({ ageChecks: HELD, deps: { profileDown: true } }).g.guardianVerifier.verify(ctxOf("parent-1"),
    { subjectId: "child-1", method: "held_details" }), 503, "profile_unavailable");
  await rejectsWith(setup({ ageChecks: HELD, deps: { verifierDown: true } }).g.guardianVerifier.verify(ctxOf("parent-1"),
    { subjectId: "child-1", method: "held_details" }), 503, "verifier_unavailable");
  const orderDown = setup();
  orderDown.adapter.findApproved = async () => { throw new Error("db down"); };
  await rejectsWith(orderDown.g.guardianVerifier.verify(ctxOf("guard-1"), { subjectId: "ward-1", method: "guardian_order" }), 503, "order_store_unavailable");
  const narrow = setup({ ageChecks: { ...HELD, ...TOKEN }, options: { parentMethods: ["virtual_token"] } });
  await rejectsWith(narrow.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "held_details" }), 400, "method_not_allowed");
  assert.equal((await narrow.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "virtual_token" })).verifiedBy, "digilocker");
  assert.throws(() => setup({ deps: { ageVerifier: undefined } }), /ageVerifier/);
  assert.throws(() => setup({ options: { parentMethods: ["guardian_order"] } }), /parentMethods/);
  assert.throws(() => setup({ options: { purposeId: "not-in-register" } }), /not in purposeRegister/);
});

test("T06 a guardian of a person with disability needs an order from a court, designated authority or local level committee, reviewed by staff", async () => {
  const d = setup();
  const v = () => d.g.guardianVerifier.verify(ctxOf("guard-1"), { subjectId: "ward-1", method: "guardian_order" });
  await rejectsWith(v(), 403, "order_not_approved");
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("guard-1"), { subjectId: "ward-1", method: "held_details" }), 400, "method_not_allowed");
  await rejectsWith(d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "family", orderRef: "x", issuer: "y" }), 400, "bad_input");
  await rejectsWith(d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "court", orderRef: "x".repeat(129), issuer: "y" }), 400, "bad_input");
  const { body } = await d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "court", orderRef: "GO-2026-14",
    issuer: "District Court, Pune", status: "approved", reviewedBy: "guard-1" });                         // client values ignored
  assert.deepEqual([d.adapter._rows()[0].status, d.adapter._rows()[0].reviewedBy, d.adapter._rows()[0].guardianId], ["pending", null, "guard-1"]);
  await rejectsWith(v(), 403, "order_not_approved");                                                      // pending is not enough
  await rejectsWith(d.g.reviewOrder(ctxOf("staff-2", "staff"), body.orderId, { decision: "approved" }), 403);   // no guardian:review
  await rejectsWith(d.g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "rejected" }), 400, "bad_input");   // needs a reason
  assert.deepEqual(await d.g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "approved" }),
    { orderId: body.orderId, status: "approved", subjectId: "ward-1", guardianId: "guard-1" });
  await rejectsWith(d.g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "approved" }), 409, "already_reviewed");
  assert.deepEqual({ ...(await v()) }, { guardianSubjectId: "guard-1", verificationMethod: "guardian_order", verificationRef: body.orderId,
    verifiedBy: "rev-1", subjectId: "ward-1" });
});

test("T06 an order is submitted by the guardian it names, or by staff holding guardian:submit; anyone else is refused", async () => {
  const d = setup();
  const order = { subjectId: "ward-1", appointedBy: "court", orderRef: "GO-7", issuer: "Court" };
  await rejectsWith(d.g.submitOrder(ctxOf("parent-1"), { ...order, guardianId: "guard-1" }), 403);         // not her, no guardian:submit
  await rejectsWith(d.g.submitOrder(ctxOf("staff-2", "staff"), { ...order, guardianId: "guard-1" }), 403);
  assert.equal(d.adapter._rows().length, 0);
  await d.g.submitOrder(ctxOf("desk-1", "staff"), { ...order, guardianId: "guard-1" });                   // staff-assisted
  await d.g.submitOrder(ctxOf("guard-1"), { ...order, guardianId: "guard-1" });                           // self, named
  assert.deepEqual(d.adapter._rows().map((r) => r.guardianId), ["guard-1", "guard-1"]);
  assert.deepEqual(d.records("data.create").map((r) => [r.actorId, r.subjectId]), [["desk-1", "ward-1"], ["guard-1", "ward-1"]]);
});

test("T05 guardianConsentGuard: consent:write and consent:read only for the person's own ward; everything else goes to 07", async () => {
  const d = setup({ ageChecks: { "parent-2:held_details": { adult: true, ref: "kyc-2" } } });
  const guard = guardianConsentGuard(d.authorizationGuard, { subjectProfile: d.all.subjectProfile, adapter: d.adapter });
  assert.equal((await guard.require({ id: "parent-2", type: "user" }, "consent:write", "child-3")).guardian, true);
  assert.equal(await guard.allows("parent-2", "consent:read", "child-3"), true);
  await rejectsWith(guard.require({ id: "parent-2", type: "user" }, "consent:write", "child-1"), 404);   // ward A's parent, ward B
  assert.equal(await guard.allows("parent-2", "consent:write", "child-1"), false);
  await rejectsWith(guard.require({ id: "parent-2", type: "user" }, "guardian:review", "child-3"), 403);  // not a consent permission
  assert.equal((await guard.require({ id: "rev-1", type: "staff" }, "guardian:review", "ward-1")).allowed, true);   // the real guard
  assert.equal(await guard.allows("child-1", "consent:write", "child-1"), true);                         // self: the real guard
  await rejectsWith(guard.require("guard-2", "consent:write", "ward-2"), 404);                            // guarded adult: no order yet
  const { body } = await d.g.submitOrder(ctxOf("guard-2"), { subjectId: "ward-2", appointedBy: "court", orderRef: "GO-9", issuer: "Court" });
  await d.g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "approved" });
  assert.equal((await guard.require("guard-2", "consent:write", "ward-2")).allowed, true);
  // 02's real capture with the wrapped guard: the parent consents for her child, and is refused for another.
  const consent = createConsentCapture({ consentStore: d.consentStore, authorizationGuard: guard, auditRecorder: d.all.auditRecorder,
    clockSource: d.all.clockSource, subjectProfile: d.all.subjectProfile, purposeRegister: d.registers.purposeRegister,
    noticeRegistry: { current: async (language) => ({ version: "1", hash: "n1", language }) } });
  const verified = await d.g.guardianVerifier.verify(ctxOf("parent-2"), { subjectId: "child-3", method: "held_details" });
  assert.deepEqual(await consent.capture(consentSession("child-3", "parent-2"), learning, { guardian: verified }), { status: 201, body: { saved: 1 } });
  await rejectsWith(consent.capture(consentSession("child-1", "parent-2"), learning, { guardian: verified }), 404);
});

test("T06 a guardian cannot review her own order, and a rejected order stays refused", async () => {
  const roleStoreActors = setup();
  const d = roleStoreActors;
  const { body } = await d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "local_level_committee", orderRef: "LLC-3", issuer: "LLC Nagpur" });
  const selfReview = createGuardian({ ...d.all, authorizationGuard: { require: async () => ({ allowed: true }) } }, { mode: "children", purposeId: PURPOSE });
  await rejectsWith(selfReview.reviewOrder(ctxOf("guard-1"), body.orderId, { decision: "approved" }), 403, "self_review");
  await d.g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "rejected", reasonCode: "issuer_not_competent" });
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("guard-1"), { subjectId: "ward-1", method: "guardian_order" }), 403, "order_not_approved");
});

test("T06 the guard is asked before the order transaction opens, never inside it (one shared connection: no deadlock)", async () => {
  const d = setup();
  const { body } = await d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "court", orderRef: "GO-1", issuer: "Court" });
  const onConnection = () => d.adapter.transaction(async () => {});                     // a binding on the same connection
  const guard = { require: async (...args) => { await onConnection(); return d.authorizationGuard.require(...args); } };
  const g = createGuardian({ ...d.all, authorizationGuard: guard }, { mode: "children", purposeId: PURPOSE });
  await within(g.reviewOrder(ctxOf("rev-1", "staff"), body.orderId, { decision: "approved" }));
  assert.equal((await within(g.guardianVerifier.verify(ctxOf("guard-1"), { subjectId: "ward-1", method: "guardian_order" }))).verifiedBy, "rev-1");
  await assert.rejects(d.adapter.insert({}, {}), /outside the open transaction/);          // the adapter refuses a stray tx
});

test("T07 a dependant added by an adult: held details record held_details; without them the D2 check runs", async () => {
  const d = setup({ ageChecks: HELD });
  const held = await d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-2", method: "held_details" });
  assert.equal(held.verificationMethod, "held_details");
  const e = setup({ ageChecks: TOKEN });                                                      // nothing held for this adult
  await rejectsWith(e.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-2", method: "held_details" }), 403, "guardian_unverified");
  assert.equal((await e.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-2", method: "virtual_token" })).verificationRef, "digilocker-91");
});

test("T08 the consent row holds the four guardian fields and no copy of the proof", async () => {
  const d = setup({ ageChecks: TOKEN });
  const guardian = await d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "virtual_token", proof: "TOKEN-SECRET-123" });
  await d.consent.capture(consentSession("child-1", "parent-1"), learning, { guardian });
  const [stored] = await d.consentStore.history("child-1");
  assert.deepEqual([stored.guardianSubjectId, stored.verificationMethod, stored.verificationRef, stored.verifiedBy, stored.proxy],
    ["parent-1", "virtual_token", "digilocker-91", "digilocker", true]);
  assert.equal(JSON.stringify(stored).includes("TOKEN-SECRET"), false);
  assert.equal(JSON.stringify(d.auditAdapter.records()).includes("TOKEN-SECRET"), false);
});

test("T09 every check writes guardian.verify with canonical fields; failures carry a failureCategory from 14's list", async () => {
  const d = setup({ ageChecks: HELD });
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("adult-1"), { subjectId: "child-1", method: "held_details" }), 403);
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "virtual_token" }), 403);
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "nope" }), 400);
  await d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "held_details" });
  const orderId = await approvedOrder(d);
  const recs = d.records("guardian.verify");
  assert.deepEqual(recs.map((r) => [r.outcome, r.failureCategory ?? null, r.actorId, r.subjectId, r.resourceType]), [
    ["failure", "forbidden", "adult-1", "child-1", "guardian"], ["failure", "identity_unverified", "parent-1", "child-1", "guardian"],
    ["failure", "invalid_input", "parent-1", "child-1", "guardian"], ["success", null, "parent-1", "child-1", "guardian"],
    ["success", null, "rev-1", "ward-1", "guardian-order"],
  ]);
  assert.ok(recs.every((r) => r.purposeId === PURPOSE && r.requestId?.startsWith("req-") && r.sourceAddress === "203.0.113.9"));
  assert.equal(recs.at(-1).resourceId, orderId);
  assert.deepEqual(d.records("data.create").map((r) => [r.resourceType, r.actorId]), [["guardian-order", "guard-1"]]);
});

test("T09 no verification is handed out without its record: the audit store down refuses with 503", async () => {
  const d = setup({ ageChecks: HELD });
  d.auditAdapter._setDown(true);
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "held_details" }), 503, "audit_unavailable");
  await rejectsWith(d.g.submitOrder(ctxOf("guard-1"), { subjectId: "ward-1", appointedBy: "court", orderRef: "GO-9", issuer: "Court" }), 503);
  assert.equal(d.adapter._rows().length, 0);                                                    // rolled back with its record
});

test("T10 back-fill: every pre-existing child has verified parent consent, or is pending, then stopped from commencement", async () => {
  const d = setup({ ageChecks: HELD });
  // child-2 was granted before the flags existed: a plain grant with no guardian fields
  await d.consentStore.append({ subjectId: "child-2", purposeId: "learning", channel: "any", state: "granted", noticeVersion: "1",
    noticeHash: "n1", language: "en", source: "direct", proxy: false, actorId: "child-2", actorType: "user", at: NOW });
  const guardian = await d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "held_details" });
  await d.consent.capture(consentSession("child-1", "parent-1"), learning, { guardian });
  const items = [{ purposeId: "learning" }];
  assert.deepEqual(await d.g.backfill(["child-1", "child-2", "adult-1", "teen-1"], items), [
    { subjectId: "child-1", status: "verified", missing: [] },
    { subjectId: "child-2", status: "pending", missing: ["learning"] },
    { subjectId: "teen-1", status: "pending", missing: ["learning"] },
  ]);
  const after = createGuardian({ ...d.all, clockSource: { now: () => new Date("2027-05-13T00:00:00.000Z") } }, { mode: "children", purposeId: PURPOSE });
  assert.deepEqual((await after.backfill(["child-1", "child-2"], items)).map((r) => r.status), ["verified", "stop"]);
});

test("T11 the check reads isChild, guardedAdult and guardianSubjectId from subjectProfile, for accounts and dependants alike", async () => {
  const d = setup({ ageChecks: HELD });
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "adult-1", method: "held_details" }), 409, "not_guarded");
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "unknown-9", method: "held_details" }), 409, "not_guarded");
  for (const subjectId of ["child-1", "child-2"])
    assert.equal((await d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId, method: "held_details" })).subjectId, subjectId);
});

test("T13 ad and analytics SDKs: never for a child, an unknown age or an unreadable profile", async () => {
  const d = setup();
  assert.deepEqual(await Promise.all(["child-1", "adult-1", "ward-1", "unknown-9", null].map((id) => d.g.allowsTrackers(id))),
    [false, true, false, false, false]);                                       // ward-1: no isChild: false, age unknown
  const down = setup({ deps: { profileDown: true } });
  assert.equal(await down.g.allowsTrackers("adult-1"), false);
  const adults = setup({ mode: "adults-only", profiles: { "a-1": { isChild: false }, "c-1": { isChild: true }, "x-1": {} } });
  assert.deepEqual(await Promise.all(["a-1", "c-1", "x-1"].map((id) => adults.g.allowsTrackers(id))), [true, false, false]);
});

test("T14 the recipients that receive child data are listed from the real registers (a TBD child flag counts)", () => {
  const { registers } = setup();
  assert.deepEqual(childDataRecipients(registers), [{ recipientId: "tutor-co", classes: ["learner.progress"] }]);
});

test("T18 adults-only mode: no under-18 account, no parent flow, an alert for a child profile; the r.11 guardian rule still applies", async () => {
  const d = setup({ mode: "adults-only", deps: { ageVerifier: undefined } });              // no ageVerifier needed
  assert.equal(d.g.mode, "adults-only");
  for (const answer of [{ isAdult: false }, { dateOfBirth: "2012-03-04" }])
    assert.throws(() => d.g.declareAge(answer), (e) => e.status === 403 && e.code === "adults_only");
  assert.deepEqual(d.g.declareAge({ isAdult: true }), { isChild: false, parentRequired: false, adultOn: null });
  await rejectsWith(d.g.guardianVerifier.verify(ctxOf("parent-1"), { subjectId: "child-1", method: "held_details" }), 403, "adults_only");
  assert.deepEqual(d.alerts.map((a) => [a.name, a.subjectId]), [["child-profile-in-adults-only-mode", "child-1"]]);
  await approvedOrder(d);
  const guardian = await d.g.guardianVerifier.verify(ctxOf("guard-1"), { subjectId: "ward-1", method: "guardian_order" });
  await rejectsWith(d.consent.capture(consentSession("ward-1", "guard-1"), learning), 403);
  assert.deepEqual(await d.consent.capture(consentSession("ward-1", "guard-1"), learning, { guardian }), { status: 201, body: { saved: 1 } });
  assert.throws(() => setup({ options: { mode: undefined } }), /mode must be one of/);
  assert.deepEqual(PARENT_METHODS, ["held_details", "provided_details", "virtual_token"]);
});
