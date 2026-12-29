// Control 31 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/requests/requests.test.mjs
// Every test writes through the REAL auditRecorder (../audit/) with its default options, so a field it would
// refuse fails here. Host-tested: T02 (each D3 channel end to end; the channel list is unit-tested), T04 (published
// means, identifier and period), T08 (rate limit from 12), T14 (routing to 19, 18, 17 and 03 end to end; the onVerified
// hand-off is unit-tested), T20 (nominee add, change, revoke in nominationStore).
// The host also renders the T16 and T18 replies and decides the s.7 ground for T19.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import {
  ASSISTED_CHANNEL, DEFAULT_ESCALATION, INTAKE_CHANNELS, createMemoryAdapter, createRequestRegister, newReference, resolveDeadlines, toHttp,
} from "./requests.mjs";
import { validateInput } from "../webguard/webguard.mjs";

const PURPOSE = "rights-requests";
const DESK = "rights-desk";
const CONTACT = { role: "Grievance Officer", name: "Grievance Officer", email: "privacy@example.test", isDpo: false };
const T0 = Date.parse("2026-12-01T00:00:00.000Z");
const DAY = 24 * 60 * 60 * 1000;
const PROOF = { otp: "481516-proof-value" };

function setup({ deadlines = { grievance: 30, access: 20 }, nominees = {}, contact = CONTACT, verifyResult, channels } = {}) {
  const alerts = [];
  const verifierCalls = [];
  let t = T0;
  const clockSource = { now: () => new Date(t) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });   // defaults: D2 mixed, purposeId required
  const adapter = createMemoryAdapter();
  const identityVerifier = {
    verify: async (input) => {
      verifierCalls.push(input);
      if (verifyResult) return verifyResult(input);
      return { verified: input.proof === PROOF, subjectId: input.subjectId ?? "subj-otp", method: input.strength, ref: "ver-1" };
    },
  };
  const nominationStore = {
    isActiveNominee: async (s, n) => nominees[`${s}/${n}`]?.active === true,
    proofApproved: async (s, n) => nominees[`${s}/${n}`]?.proof === true,
  };
  const register = createRequestRegister({
    adapter, clockSource, auditRecorder, alertSink, identityVerifier, nominationStore, deadlines,
    contactSource: { current: async () => contact }, purposeId: PURPOSE, serviceActorId: DESK, ...(channels ? { channels } : {}),
  });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { register, adapter, auditAdapter, alerts, verifierCalls, records, setTime: (ms) => { t = ms; } };
}

const self = (id) => ({ actorId: id, actorType: "user", requestId: `req-${id}`, sourceAddress: "203.0.113.7" });
const staff = (id) => ({ actorId: id, actorType: "staff", requestId: `req-${id}` });
const job = { actorId: "erasure-worker", actorType: "service", requestId: "req-job" };
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));

test("T01 a request opens exactly one row; the same submission again returns the same reference", async () => {
  const d = setup();
  const a = await d.register.open({ type: "grievance", subjectId: "u1", channel: "mailbox", idempotencyKey: "<msg-1@mail.test>" }, staff("s1"));
  const b = await d.register.open({ type: "grievance", subjectId: "u1", channel: "mailbox", idempotencyKey: "<msg-1@mail.test>" }, staff("s1"));
  assert.equal(a, b);
  assert.equal(d.adapter._rows().length, 1);
  assert.equal(d.records("request.open").length, 1);
  await rejectsWith(d.register.open({ type: "access", subjectId: "u1", channel: "mailbox", idempotencyKey: "<msg-1@mail.test>" }, staff("s1")), 409, "idempotency_conflict");
  // the key limit counts bytes: 43 euro signs are 43 characters but 129 bytes
  await rejectsWith(d.register.open({ type: "grievance", subjectId: "u1", channel: "mailbox", idempotencyKey: "€".repeat(43) }, staff("s1")), 400, "bad_idempotency_key");
  await d.register.open({ type: "grievance", subjectId: "u1", channel: "mailbox", idempotencyKey: "€".repeat(42) }, staff("s1"));
  assert.equal(d.adapter._rows().length, 2);
});

test("T03 only conventions types, statuses and outcomes; moves follow the lifecycle; closed is final", async () => {
  const d = setup();
  await rejectsWith(d.register.open({ type: "complaint", subjectId: "u1", channel: "in-app" }, self("u1")), 400, "bad_type");
  const id = await d.register.open({ type: "correction", subjectId: "u1", channel: "in-app" }, self("u1"));
  await rejectsWith(d.register.update(id, { status: "done" }), 400, "bad_status");
  await rejectsWith(d.register.update(id, { status: "closed" }), 400, "use_close");
  await rejectsWith(d.register.close(id, "rejected"), 400, "bad_outcome");
  await d.register.update(id, { status: "on_hold" }, staff("s1"));
  await rejectsWith(d.register.update(id, { status: "received" }, staff("s1")), 409, "bad_transition");
  await d.register.close(id, "withdrawn_by_requester", {}, self("u1"));
  await rejectsWith(d.register.update(id, { status: "in_progress" }, staff("s1")), 409, "request_closed");
  await rejectsWith(d.register.close(id, "refused", { reasonCode: "late", basis: "policy" }, staff("s1")), 409, "request_closed");
  await rejectsWith(d.register.verify(id, PROOF, self("u1")), 409, "request_closed");
  const row = await d.register.get(id);
  assert.deepEqual([row.status, row.outcome], ["closed", "withdrawn_by_requester"]);
});

test("T05 the grievance period is required, at most 90 days, and is the value the register uses", async () => {
  assert.throws(() => resolveDeadlines({}), /grievance is not set/);
  assert.throws(() => resolveDeadlines({ grievance: 91 }), /r\.14\(3\) allows at most 90/);
  assert.throws(() => resolveDeadlines({ grievance: "TBD" }), /whole number of days/);          // not the TBD — owner form
  assert.throws(() => resolveDeadlines({ grievance: 30, appeal: 10 }), /not a request type/);
  assert.throws(() => setup({ deadlines: { grievance: 120 } }), /at most 90/);
  const d = setup({ deadlines: { grievance: 90, access: 20 } });
  assert.equal(d.register.periods().grievance, 90);
  assert.equal(d.register.periods().erasure, 90);                          // D2 default: same as D1
  assert.equal(d.register.periods().access, 20);
  const id = await d.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));
  const row = await d.register.get(id);
  assert.equal(Date.parse(row.dueAt) - Date.parse(row.receivedAt), d.register.periods().grievance * DAY);
});

test("T05 a TBD grievance period runs provisionally at the r.14(3) ceiling, marked and alerted; a TBD type of its own is refused", async () => {
  const d = setup({ deadlines: { grievance: "TBD — DPO", access: 20, erasure: "TBD — counsel" } });
  assert.deepEqual([d.register.periods().grievance, d.register.periods().correction, d.register.periods().access, d.register.periods().erasure],
    [90, 90, 20, null]);
  assert.deepEqual([...d.register.provisional].sort(), ["correction", "grievance", "nomination", "nominee_action", "objection", "withdrawal"]);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(d.alerts, [{ name: "request-period-provisional", provisional: [...d.register.provisional], refused: ["erasure"] }]);
  const g = await d.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));
  const row = await d.register.get(g);
  assert.equal(row.provisional, true);
  assert.equal(Date.parse(row.dueAt) - Date.parse(row.receivedAt), 90 * DAY);
  assert.equal((await d.register.acknowledgement(g)).provisional, true);
  const a = await d.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1"));
  assert.equal((await d.register.get(a)).provisional, false);                                  // its own decided period
  await rejectsWith(d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1")), 503, "period_not_set");
  assert.equal(d.adapter._rows().length, 2);
  const decided = setup();
  assert.deepEqual(decided.register.provisional, []);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(decided.alerts, []);
});

test("T02 only D3 channels open a row; the default list holds every channel the kit's utilities use", async () => {
  const d = setup();
  for (const channel of INTAKE_CHANNELS) {
    const input = { type: "grievance", subjectId: "u1", channel, ...(channel === "consent-manager" ? { consentManagerId: "cm-1" } : {}) };
    await d.register.open(input, channel === ASSISTED_CHANNEL ? staff("s1") : job);
  }
  assert.equal(d.adapter._rows().length, INTAKE_CHANNELS.length);
  await rejectsWith(d.register.open({ type: "grievance", subjectId: "u1", channel: "fax" }, job), 400, "unknown_channel");
  const kiosk = setup({ channels: [...INTAKE_CHANNELS, "kiosk"] });
  await kiosk.register.open({ type: "grievance", subjectId: "u1", channel: "kiosk" }, job);
  assert.throws(() => setup({ channels: [] }), /channels/);
});

test("T06 a signed-out person files a grievance, gets a reference, and the identity check binds the subject", async () => {
  const d = setup();
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: () => "198.51.100.4" } });
  const ctx = auditContext.fromRequest({ requestId: "req-public-1" }, { publicRoute: true });   // no session: anonymous
  const id = await d.register.open({ type: "grievance", channel: "web-form" }, ctx);
  assert.match(id, /^RQ-[2-9A-HJ-NP-Z]{12}$/);
  const [opened] = d.records("request.open");
  assert.deepEqual([opened.actorId, opened.actorType, opened.subjectId, opened.requestId, opened.sourceAddress],
    [DESK, "service", null, "req-public-1", "198.51.100.4"]);                // recorded by the intake service
  assert.equal(d.alerts.length, 0);
  await d.register.verify(id, PROOF, ctx);
  assert.equal(d.verifierCalls[0].strength, "otp");                       // D4: signed out
  assert.equal((await d.register.get(id)).subjectId, "subj-otp");
  assert.deepEqual(d.records("request.update")[0].changedFields, ["verifiedAt", "verificationMethod", "verificationRef", "subjectId"]);
});

test("T07 a Consent Manager request is stored with the Consent Manager's id", async () => {
  const d = setup();
  await rejectsWith(d.register.open({ type: "access", subjectId: "u1", channel: "consent-manager" }, job), 400, "consent_manager_missing");
  const id = await d.register.open({ type: "access", subjectId: "u1", channel: "consent-manager", consentManagerId: "cm-7" }, job);
  assert.equal((await d.register.get(id)).consentManagerId, "cm-7");
});

test("T09 erasure needs a step-up check before anyone acts; the proof is never stored", async () => {
  const d = setup();
  const id = await d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1"));
  await rejectsWith(d.register.update(id, { status: "in_progress" }, staff("s1")), 409, "identity_not_verified");
  await rejectsWith(d.register.close(id, "fulfilled", {}, staff("s1")), 409, "identity_not_verified");
  await rejectsWith(d.register.verify(id, { otp: "wrong" }, self("u1")), 403, "identity_unverified");
  assert.equal((await d.register.get(id)).verifiedAt, null);
  assert.equal(d.records("request.update").at(-1).failureCategory, "identity_unverified");
  await d.register.verify(id, PROOF, self("u1"));
  assert.equal(d.verifierCalls.at(-1).strength, "step-up");               // D4: erasure
  await d.register.update(id, { status: "in_progress" }, staff("s1"));
  await d.register.close(id, "fulfilled", {}, staff("s1"));
  const row = await d.register.get(id);
  assert.deepEqual([row.verificationMethod, row.verificationRef, row.outcome], ["step-up", "ver-1", "fulfilled"]);
  const everything = JSON.stringify([d.adapter._rows(), d.records()]);
  assert.ok(!everything.includes(PROOF.otp));
  // signed in, own request: the session is the D4 check for a correction; a step-up made by the caller counts only at that level
  const c = await d.register.open({ type: "correction", subjectId: "u1", channel: "in-app" }, self("u1"));
  assert.equal((await d.register.get(c)).verificationMethod, "session");
  const staffFiled = await d.register.open({ type: "correction", subjectId: "u1", channel: "email" }, staff("s1"));
  assert.equal((await d.register.get(staffFiled)).verifiedAt, null);     // staff-assisted: OTP to the person (D4)
  await rejectsWith(d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1"), { verified: { method: "session" } }), 403, "identity_unverified");
  await rejectsWith(d.register.open({ type: "erasure", subjectId: "u1", channel: "email" }, staff("s1"), { verified: { method: "otp" } }), 403, "identity_unverified");
  const pre = await d.register.open({ type: "erasure", subjectId: "u1", channel: "self-service" }, self("u1"), { verified: { method: "step-up", ref: "su-1" } });
  await d.register.close(pre, "fulfilled", {}, self("u1"));
  assert.equal((await d.register.get(pre)).verificationRef, "su-1");
  // staff filing for a person in front of them (18 D7): the assisted channel, checked at the assisted strength
  const assisted = await d.register.open({ type: "correction", subjectId: "u1", channel: ASSISTED_CHANNEL }, staff("s1"));
  assert.equal((await d.register.get(assisted)).verifiedAt, null);
  await d.register.verify(assisted, PROOF, staff("s1"));
  assert.deepEqual([d.verifierCalls.at(-1).subjectId, d.verifierCalls.at(-1).strength], ["u1", "assisted"]);
  await d.register.close(assisted, "fulfilled", {}, staff("r1"));
  await rejectsWith(d.register.open({ type: "correction", subjectId: "u1", channel: ASSISTED_CHANNEL }, self("u1")), 403, "assisted_needs_staff");
  await rejectsWith(d.register.open({ type: "correction", channel: ASSISTED_CHANNEL }, staff("s1")), 400, "bad_subject");
  // an employee filing about her own record is staff and still files for herself: own request, session-verified
  const ownStaff = await d.register.open({ type: "correction", subjectId: "s1", channel: "in-app" }, staff("s1"));
  const own = await d.register.get(ownStaff);
  assert.deepEqual([own.signedIn, own.verificationMethod], [true, "session"]);
  const ownStep = await d.register.open({ type: "access", subjectId: "s1", channel: "self-service" }, staff("s1"), { verified: { method: "step-up" } });
  assert.equal((await d.register.get(ownStep)).verificationMethod, "step-up");
  // the server session reaches identityVerifier with the proof, for a step-up; neither is stored
  const stepped = await d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1"));
  const session = { actorId: "u1", stepUpAt: "2026-12-01T00:00:00.000Z" };
  await d.register.verify(stepped, PROOF, self("u1"), { session });
  assert.equal(d.verifierCalls.at(-1).session, session);
  assert.ok(!JSON.stringify([d.adapter._rows(), d.records()]).includes("stepUpAt"));
  // a verifier that confirms a different person does not verify this request
  const other = setup({ verifyResult: () => ({ verified: true, subjectId: "u2" }) });
  const id2 = await other.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1"));
  await rejectsWith(other.register.verify(id2, PROOF, self("u1")), 403, "identity_unverified");
});

test("T10 a row holds type, received, due, status, outcome and handler, with times from clockSource", async () => {
  const d = setup();
  const id = await d.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1"));
  await d.register.update(id, { handlerId: "s1" }, staff("lead1"));
  const row = await d.register.get(id);
  assert.deepEqual([row.type, row.receivedAt, row.dueAt, row.status, row.outcome, row.handlerId],
    ["access", new Date(T0).toISOString(), new Date(T0 + 20 * DAY).toISOString(), "received", null, "s1"]);
  assert.deepEqual(d.records("request.update")[0].changedFields, ["handlerId"]);
});

test("T11 the acknowledgement carries the reference number and the contact", async () => {
  const d = setup();
  const id = await d.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));
  const ack = await d.register.acknowledgement(id);
  assert.deepEqual([ack.requestId, ack.dueAt, ack.contact], [id, new Date(T0 + 30 * DAY).toISOString(), CONTACT]);
  assert.match(newReference(), /^RQ-/);
});

test("T12 alerts at 50% to the handler, 80% and the due date to the DPO, once each, and on hold still counts", async () => {
  const d = setup();
  assert.deepEqual(DEFAULT_ESCALATION.map((p) => [p.at, p.to]), [[0.5, "handler"], [0.8, "dpo"], [1, "dpo"]]);
  const id = await d.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));   // 30 days
  const closedId = await d.register.open({ type: "grievance", subjectId: "u2", channel: "in-app" }, self("u2"));
  await d.register.close(closedId, "withdrawn_by_requester", {}, self("u2"));
  await d.register.update(id, { handlerId: "s1" }, staff("lead1"));
  d.setTime(T0 + 14 * DAY);
  assert.deepEqual(await d.register.checkDeadlines(), []);
  d.setTime(T0 + 15 * DAY);
  await d.register.checkDeadlines();
  assert.deepEqual(d.alerts.map((a) => [a.name, a.to, a.handlerId, a.requestId]), [["request-due-soon", "handler", "s1", id]]);
  await d.register.update(id, { status: "on_hold" }, staff("s1"));
  d.setTime(T0 + 24 * DAY);
  await d.register.checkDeadlines();
  d.setTime(T0 + 30 * DAY);
  assert.deepEqual((await d.register.listOverdue()).map((r) => r.requestId), [id]);
  await d.register.checkDeadlines();
  await d.register.checkDeadlines();                                      // no repeats
  assert.deepEqual(d.alerts.map((a) => [a.name, a.to]), [["request-due-soon", "handler"], ["request-due-soon", "dpo"], ["request-overdue", "dpo"]]);
  assert.ok(d.alerts.every((a) => a.subjectId === undefined));            // the reference, never the person
});

test("T13 the owning control updates and closes the same row by its requestId", async () => {
  const d = setup();
  const id = await d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1"));
  await d.register.verify(id, PROOF, self("u1"));
  // what 17 does with the erasureQueue job's requestId, as a service
  await d.register.update(id, { status: "in_progress" }, job);
  await d.register.update(id, { status: "in_progress" }, job);            // a retried job: no error, no second event
  await d.register.close(id, "partly_fulfilled", { reasonCode: "retention_minimum", basis: "s.12(3); r.8(3)" }, job);
  assert.equal(d.adapter._rows().length, 1);
  assert.deepEqual(d.records().map((r) => [r.eventType, r.actorId]), [
    ["request.open", "u1"], ["request.update", "u1"], ["request.update", "erasure-worker"], ["request.close", "erasure-worker"]]);
  await assert.rejects(d.register.close(id, "fulfilled", job), TypeError);   // context passed where details belong
});

test("T14 onVerified hands a verified row to the router once, after commit; a failed route alerts and keeps the row", async () => {
  const d = setup();
  const routed = [];
  const onVerified = async (row, ctx) => { routed.push([row.requestId, row.type, row.verificationMethod, ctx.actorId]); };
  const corr = await d.register.open({ type: "correction", subjectId: "u1", channel: "in-app", idempotencyKey: "k-1" }, self("u1"), { onVerified });
  await d.register.open({ type: "correction", subjectId: "u1", channel: "in-app", idempotencyKey: "k-1" }, self("u1"), { onVerified });   // repeat
  const er = await d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1"), { onVerified });              // step-up: not yet
  assert.deepEqual(routed, [[corr, "correction", "session", "u1"]]);
  await rejectsWith(d.register.verify(er, { otp: "wrong" }, self("u1"), { onVerified }), 403);
  await d.register.verify(er, PROOF, self("u1"), { onVerified });
  assert.deepEqual(routed.at(-1), [er, "erasure", "step-up", "u1"]);
  assert.equal(routed.length, 2);
  const failing = async () => { throw Object.assign(new Error("17 down"), { code: "erasure_unavailable" }); };
  const g = await d.register.open({ type: "grievance", subjectId: "u2", channel: "in-app" }, self("u2"), { onVerified: failing });
  assert.equal((await d.register.get(g)).verificationMethod, "session");
  assert.deepEqual(d.alerts, [{ name: "request-routing-failed", requestId: g, type: "grievance", code: "erasure_unavailable" }]);
});

test("T10 listForSubject returns one person's rows, newest first", async () => {
  const d = setup();
  const a = await d.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1"));
  await d.register.open({ type: "access", subjectId: "u2", channel: "in-app" }, self("u2"));
  d.setTime(T0 + DAY);
  const b = await d.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));
  assert.deepEqual((await d.register.listForSubject("u1")).map((r) => r.requestId), [b, a]);
  assert.deepEqual(await d.register.listForSubject("not an id"), []);
});

test("T15 every change writes request.open, .update or .close with canonical fields, in the same transaction", async () => {
  const d = setup();
  const id = await d.register.open({ type: "access", subjectId: "u1", channel: "in-app", description: "my email is a@b.test",
    status: "closed", receivedAt: "2020-01-01T00:00:00.000Z", dueAt: "2099-01-01T00:00:00.000Z" }, self("u1"));
  const row = await d.register.get(id);
  assert.deepEqual([row.status, row.receivedAt], ["received", new Date(T0).toISOString()]);   // client values ignored
  await d.register.verify(id, PROOF, self("u1"));
  await d.register.close(id, "refused", { reasonCode: "ground_not_covered", basis: "s.11(1); s.7(i)" }, staff("s1"));
  for (const r of d.records()) {
    assert.deepEqual([r.resourceType, r.resourceId, r.purposeId, r.subjectId, r.outcome], ["request", id, PURPOSE, "u1", "success"]);
    assert.ok(r.eventId && r.at && "requestId" in r && "sourceAddress" in r);
  }
  assert.deepEqual(d.records().map((r) => r.eventType), ["request.open", "request.update", "request.close"]);
  assert.deepEqual(d.records("request.close")[0].changedFields, ["status", "outcome", "reasonCode", "basis"]);
  assert.ok(!JSON.stringify([d.adapter._rows(), d.records()]).includes("a@b.test"));
  // audit store down: nothing is opened or changed
  const e = setup();
  const keep = await e.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1"));
  e.auditAdapter._setDown(true);
  await rejectsWith(e.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1")), 503, "audit_unavailable");
  await rejectsWith(e.register.update(keep, { status: "on_hold" }, staff("s1")), 503);
  assert.equal(e.adapter._rows().length, 1);
  assert.equal((await e.register.get(keep)).status, "received");
  assert.equal(toHttp(await e.register.update(keep, { status: "on_hold" }, staff("s1")).catch((x) => x)).status, 503);
});

test("T15 extras in an intake body are refused with 400 on a schema-bound route (10 R05), and never trusted without one", async () => {
  const schema = { type: { type: "string", maxBytes: 20, required: true }, description: { type: "string", maxBytes: 2000 } };
  const body = { type: "access", description: "my data", status: "closed", subjectId: "u2", dueAt: "2099-01-01T00:00:00.000Z" };
  const error = (() => { try { validateInput(body, schema); return null; } catch (e) { return e; } })();
  assert.equal(error?.status, 400);
  assert.deepEqual(error.details.problems.map((p) => [p.field, p.reason]), [["status", "unknown_field"], ["subjectId", "unknown_field"], ["dueAt", "unknown_field"]]);
  const d = setup();                                                                    // no schema: the register reads only its own fields
  const id = await d.register.open({ ...body, subjectId: "u1", channel: "in-app" }, self("u1"));
  const row = await d.register.get(id);
  assert.deepEqual([row.status, row.subjectId, row.dueAt === "2099-01-01T00:00:00.000Z"], ["received", "u1", false]);
});

test("T15 identityVerifier, contactSource and onVerified run outside the register's transaction (one shared connection: no deadlock)", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const d = setup({ verifyResult: async (input) => {
    await d.adapter.transaction(async () => {});                                       // a verifier that uses the same connection
    return { verified: input.proof === PROOF, subjectId: input.subjectId ?? "subj-otp", method: input.strength, ref: "ver-1" };
  } });
  const id = await within(d.register.open({ type: "grievance", subjectId: null, channel: "web-form" }, { actorId: "anonymous", actorType: "user" }));
  let routed = 0;
  await within(d.register.verify(id, PROOF, { actorId: "anonymous", actorType: "user" }, { onVerified: async () => { await d.adapter.transaction(async () => {}); routed += 1; } }));
  await within(d.register.close(id, "fulfilled", {}, staff("s1")));
  assert.deepEqual([(await d.register.get(id)).status, routed], ["closed", 1]);
});

test("T15 wired to the real auditContext, auditRecorder and purposeRegister with default options", async () => {
  const fixture = (id, ground, kind, dataClasses) => ({ id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "dpo" });
  const registers = loadRegisters({                                                       // test fixture only
    dataInventory: [{ class: "contact.email", principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
      store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: ["email"],
      purposeIds: [PURPOSE], retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts" }],
    purposeRegister: [fixture(PURPOSE, "s.7(a)", "legal", ["contact.email"])],
    recipientRegister: [],
  });
  const clockSource = { now: () => new Date(T0) };
  const alerts = [];
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.address } });
  const deps = { adapter: createMemoryAdapter(), clockSource, auditRecorder, alertSink, purposeRegister: registers.purposeRegister,
    identityVerifier: { verify: async () => ({ verified: true, method: "step-up", ref: "ver-9" }) },
    contactSource: { current: async () => CONTACT }, purposeId: PURPOSE, serviceActorId: DESK, deadlines: { grievance: 30 } };
  assert.throws(() => createRequestRegister({ ...deps, purposeId: "not-registered" }), /not in purposeRegister/);
  assert.throws(() => createRequestRegister({ ...deps, purposeId: undefined }), /needs purposeId/);
  const register = createRequestRegister(deps);
  const ctx = auditContext.fromRequest({ session: { actorId: "u1", actorType: "user" }, requestId: "req-77", address: "203.0.113.9" });
  const id = await register.open({ type: "access", subjectId: "u1", channel: "in-app" }, ctx);
  await register.verify(id, { session: true }, ctx);
  const worker = auditContext.forJob("access-export-job", { requestId: ctx.requestId });
  await register.update(id, { status: "in_progress" }, worker);
  await register.close(id, "fulfilled", {}, worker);
  assert.deepEqual(auditAdapter.records().map((r) => [r.eventType, r.actorId, r.actorType, r.requestId, r.purposeId]), [
    ["request.open", "u1", "user", "req-77", PURPOSE], ["request.update", "u1", "user", "req-77", PURPOSE],
    ["request.update", "access-export-job", "service", "req-77", PURPOSE], ["request.close", "access-export-job", "service", "req-77", PURPOSE]]);
  assert.deepEqual(alerts, []);
});

test("T16 every response, a refusal included, carries the contact from contactSource", async () => {
  const d = setup();
  const id = await d.register.open({ type: "correction", subjectId: "u1", channel: "in-app" }, self("u1"));
  await rejectsWith(d.register.reply(id), 409, "not_closed");
  await d.register.close(id, "refused", { reasonCode: "accurate_already", basis: "s.12(1)" }, staff("s1"));
  assert.deepEqual((await d.register.reply(id)).contact, CONTACT);
  const none = setup({ contact: null });
  const id2 = await none.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));
  await assert.rejects(none.register.acknowledgement(id2), /every response carries the contact/);
});

test("T17 a refusal or partial answer states the reason and its legal basis", async () => {
  const d = setup();
  const id = await d.register.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, self("u1"));
  await rejectsWith(d.register.close(id, "refused", {}, staff("s1")), 400, "reason_required");
  await rejectsWith(d.register.close(id, "refused", { reasonCode: "retention_minimum" }, staff("s1")), 400, "reason_required");
  await rejectsWith(d.register.close(id, "refused", { reasonCode: "retention_minimum", basis: "you asked too often!" }, staff("s1")), 400, "bad_basis");
  await rejectsWith(d.register.close(id, "refused", { reasonCode: "Retention Minimum", basis: "r.8(3)" }, staff("s1")), 400, "bad_reason");
  await d.register.verify(id, PROOF, self("u1"));
  await rejectsWith(d.register.close(id, "partly_fulfilled", { basis: "r.8(3)" }, staff("s1")), 400, "reason_required");
  await d.register.close(id, "refused", { reasonCode: "retention_minimum", basis: "s.12(3); r.8(3)" }, staff("s1"));
  const reply = await d.register.reply(id);
  assert.deepEqual([reply.outcome, reply.reasonCode, reply.basis], ["refused", "retention_minimum", "s.12(3); r.8(3)"]);
});

test("T18 a grievance reply carries the Board line; other replies do not need it", async () => {
  const d = setup();
  const g = await d.register.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, self("u1"));
  await d.register.verify(g, PROOF, self("u1"));
  await d.register.close(g, "fulfilled", {}, staff("s1"));
  assert.equal((await d.register.reply(g)).boardRecourse, true);
  const a = await d.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("u1"));
  await d.register.close(a, "withdrawn_by_requester", {}, self("u1"));
  assert.equal((await d.register.reply(a)).boardRecourse, false);
});

test("T19 a request about data held only under s.7(i) closes refused with that reason, unverified or not", async () => {
  const d = setup();
  const id = await d.register.open({ type: "access", subjectId: "emp-1", channel: "in-app" }, self("emp-1"));
  await d.register.close(id, "refused", { reasonCode: "ground_not_covered", basis: "s.11(1); s.7(i)" }, staff("s1"));
  const reply = await d.register.reply(id);
  assert.deepEqual([reply.outcome, reply.reasonCode, reply.basis], ["refused", "ground_not_covered", "s.11(1); s.7(i)"]);
});

test("T21 a nominee acts only with approved proof and a check of the nominee; nobody else may file for a person", async () => {
  const d = setup({ nominees: { "u1/n1": { active: true, proof: false }, "u1/n2": { active: true, proof: true } } });
  const claim = (nomineeId, ctx = self(nomineeId)) => d.register.open({ type: "nominee_action", subjectId: "u1", channel: "nominee", nomineeId }, ctx);
  await rejectsWith(claim("n9"), 403, "nominee_not_authorised");          // not a nominee
  await rejectsWith(claim("n1"), 403, "nominee_not_authorised");          // nominee, proof not approved
  await rejectsWith(claim("n2", self("n1")), 403, "nominee_mismatch");    // the signed-in person must be the nominee
  assert.equal(d.adapter._rows().length, 0);
  assert.deepEqual(d.records().map((r) => [r.eventType, r.outcome, r.failureCategory]),
    [["request.open", "denied", "nominee_not_authorised"], ["request.open", "denied", "nominee_not_authorised"]]);
  await rejectsWith(d.register.open({ type: "access", subjectId: "u1", channel: "in-app" }, self("n2")), 403, "not_own_request");
  const id = await claim("n2");
  await rejectsWith(d.register.update(id, { status: "in_progress" }, staff("s1")), 409, "identity_not_verified");
  await d.register.verify(id, PROOF, self("n2"));
  assert.deepEqual([d.verifierCalls.at(-1).subjectId, d.verifierCalls.at(-1).strength], ["n2", "step-up"]);   // the nominee is checked
  await d.register.update(id, { status: "in_progress" }, staff("s1"));
});

test("T22 a nominee's request is recorded with the nominee as actor and the person as subject", async () => {
  const d = setup({ nominees: { "u1/n2": { active: true, proof: true } } });
  const id = await d.register.open({ type: "nominee_action", subjectId: "u1", channel: "nominee", nomineeId: "n2" }, self("n2"));
  const row = await d.register.get(id);
  assert.deepEqual([row.subjectId, row.nomineeId], ["u1", "n2"]);
  const [opened] = d.records("request.open");
  assert.deepEqual([opened.actorId, opened.actorType, opened.subjectId], ["n2", "user", "u1"]);
});
