// Control 17 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/erasure/erasure.test.mjs
// Every test writes through the REAL auditRecorder (13) with its default options, so a field it refuses fails here.
// Host-tested: T03 (refusal through 31), T04 app routes return nothing, T05 file versions, caches and search index
// really emptied, T09 retention config matches 02 D3, T12 a real backup restore, T14 grep for cascades and hand-run
// deletes, T16 which classes are excepted (account access, stored tokens), and processor contracts and real store deletes.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import {
  ErasureError, NOT_PROCESSING_EVENTS, addOneYear, createErasureQueue, createLegalHoldRegister, createMemoryHoldAdapter,
  createMemoryErasureLedger, createMemoryQueueAdapter, createRetentionSchedule, processingLogFromAudit, toHttp, validateJob,
} from "./erasure.mjs";

const T0 = new Date("2027-06-01T00:00:00.000Z");
const DAY = 86_400_000;
const PURPOSE = "retention-and-erasure";
const INVENTORY = [
  { class: "contact.email", store: { name: "postgres-main" } },
  { class: "contact.email", store: { name: "s3-uploads" } },
  { class: "learning.notes", store: { name: "postgres-main" } },
  { class: "billing.invoice", store: { name: "postgres-main" } },
  { class: "consent.record", store: { name: "postgres-main" } },
  { class: "legacy.blob", store: { name: "old-nas" } },
];
const SCHEDULE = [
  { classId: "contact.email", retainDays: null, owner: "DPO" },
  { classId: "learning.notes", retainDays: null, owner: "DPO" },
  { classId: "billing.invoice", retainDays: 8 * 365, basis: "CGST Act s.36 (TBD — finance confirms)", owner: "Finance lead" },
  { classId: "consent.record", retainDays: 3 * 365, basis: "see 02 D3", owner: "Counsel" },
  { classId: "legacy.blob", retainDays: null, owner: "DPO" },
];

function setup({ inventory = INVENTORY, schedule = SCHEDULE, recipients = [], processed = {}, failStore, leftover, unconfirmed,
  safetyLimit, purposeNeed, erasers, closeFails, erasureLedger = createMemoryErasureLedger() } = {}) {
  let now = T0;
  const clockSource = { now: () => new Date(now) };
  const alerts = [];
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });          // defaults
  const dataInventory = { byClass: (c) => inventory.filter((r) => r.class === c) };
  const recipientRegister = { list: ({ role, dataClasses }) => recipients.filter((r) => r.role === role && r.dataClasses.includes(dataClasses)) };
  const data = new Set();                         // "store|subject|class" the stores still hold
  const calls = [];
  const eraser = (store, stage) => ({
    stage,
    restrict: async (s, c) => { calls.push(["restrict", store, s, c]); },
    erase: async (s, c) => {
      calls.push(["erase", store, s, c]);
      if (failStore === store) throw new Error("disk full");
      if (leftover !== store) data.delete(`${store}|${s}|${c}`);
    },
    holds: async (s, c) => data.has(`${store}|${s}|${c}`),
  });
  const storeErasers = erasers ?? { "postgres-main": eraser("postgres-main"), "s3-uploads": eraser("s3-uploads", "after-database") };
  const seed = (subjectId) => { for (const r of inventory) data.add(`${r.store.name}|${subjectId}|${r.class}`); };
  const processingLog = { lastProcessedAt: async (s, c) => processed[`${s}|${c}`] ?? processed[c] ?? null };
  const processorCalls = [];
  const processorNotifier = {
    restrict: async (rid, n) => { processorCalls.push(["restrict", rid, n.subjectId, n.classId, n.eraseAfter]); return { confirmed: unconfirmed !== rid, ref: `${rid}-r` }; },
    erase: async (rid, n) => { processorCalls.push(["erase", rid, n.subjectId, n.classId]); return unconfirmed === rid ? null : { confirmed: true, ref: `${rid}-e` }; },
  };
  const requestCalls = [];
  const closeDetails = [];
  const requestRegister = {
    update: async (id, patch) => { requestCalls.push(["update", id, patch.status]); },
    close: async (id, outcome, details) => {
      if (closeFails) throw Object.assign(new Error("refused"), { status: 409, code: "identity_not_verified" });
      requestCalls.push(["close", id, outcome]); closeDetails.push(details);
    },
  };
  const sent = [];
  const notifier = { send: async (s, tpl, d) => { sent.push([s, tpl, d, clockSource.now().toISOString()]); } };
  const legalHoldRegister = createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory, clockSource });
  const retentionSchedule = createRetentionSchedule(schedule, { purposeNeed });
  const adapter = createMemoryQueueAdapter();
  const deps = { adapter, dataInventory, recipientRegister, legalHoldRegister, retentionSchedule, processingLog,
    storeErasers, processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource, erasurePurposeId: PURPOSE, erasureLedger };
  const queue = createErasureQueue(deps, { safetyLimit });
  return {
    queue, adapter, deps, erasureLedger,
    /** A restore: the queue starts again on the restored copy of its own tables, with the same ledger outside the backup. */
    restoredQueue: (restoredAdapter) => createErasureQueue({ ...deps, adapter: restoredAdapter }, { safetyLimit }),
    alerts, calls, data, seed, processorCalls, requestCalls, closeDetails, sent, legalHoldRegister, records: () => auditAdapter.records(),
    advance: (days) => { now = new Date(now.getTime() + days * DAY); }, auditAdapter,
  };
}
const ago = (days) => new Date(T0.getTime() - days * DAY);
const daysUntilYearAfter = (date) => (addOneYear(date).getTime() - T0.getTime()) / DAY;   // 2028 is a leap year
const statusOf = (res, classId) => res.classes.find((c) => c.classId === classId);

test("T01 withdrawal and end of purpose: every class is restricted or erased at once, never left queued; request is idempotent", async () => {
  const a = setup({ processed: { "contact.email": ago(30), "learning.notes": ago(400) } });
  a.seed("u1"); a.seed("u2");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email", "learning.notes"], trigger: "withdrawal" });
  assert.equal(statusOf(res, "contact.email").status, "restricted");
  assert.equal(statusOf(res, "learning.notes").status, "erased");
  const end = await a.queue.runErasure({ subjectId: "u2", classIds: ["learning.notes"], trigger: "purpose_end" });
  assert.equal(end.classes[0].status, "erased");
  assert.ok(!(await a.queue.statusFor("u1")).some((c) => c.status === "pending"));
  assert.deepEqual(await a.queue.request({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" }), { jobIds: ["ej-1"], created: 0 });
  assert.equal(a.adapter.all().length, 3);
  await assert.rejects(a.queue.request({ subjectId: "u1", classIds: ["contact.email"], trigger: "review" }), (e) => e.status === 400);
  const copy = validateJob({ subjectId: "u1", classIds: ["a", "a"], trigger: "request", status: "erased", requestId: "r1" });
  assert.deepEqual(copy, { subjectId: "u1", classIds: ["a"], trigger: "request", requestId: "r1" });   // allow-listed fields only
});

test("T02 erasure request: kept classes have a reason, the rest follow the pipeline, the 31 row closes with the right outcome", async () => {
  const a = setup({ processed: { "learning.notes": ago(400), "billing.invoice": ago(400), "contact.email": ago(30) } });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes", "billing.invoice"], trigger: "request", requestId: "rq-1" });
  assert.equal(statusOf(res, "learning.notes").status, "erased");
  const bill = statusOf(res, "billing.invoice");
  assert.deepEqual([bill.status, bill.keptReason, bill.keptBasis], ["restricted", "retention", "CGST Act s.36 (TBD — finance confirms)"]);
  assert.deepEqual(a.requestCalls, [["update", "rq-1", "in_progress"], ["close", "rq-1", "partly_fulfilled"]]);
  const b = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "request", requestId: "rq-2" });
  assert.equal(b.classes[0].keptReason, "minimum");                         // the r.8(3) minimum alone: fulfilled
  assert.deepEqual(a.requestCalls.at(-1), ["close", "rq-2", "fulfilled"]);
  assert.deepEqual(await a.queue.request({ subjectId: "u1", classIds: ["contact.email"], trigger: "request", requestId: "rq-8" }), { jobIds: [b.classes[0].jobId], created: 0 });
  assert.deepEqual(a.requestCalls.at(-1), ["close", "rq-8", "fulfilled"]);   // joined an open, already restricted row
  assert.deepEqual(a.closeDetails, [{ reasonCode: "kept_for_law", basis: "s.12(3)" }, {}, {}]);
  const f = setup({ processed: { "learning.notes": ago(400) }, closeFails: true });
  await f.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes"], trigger: "request", requestId: "rq-6" });
  assert.deepEqual(f.alerts.map((x) => [x.name, x.requestId, x.code]), [["erasure-request-update-failed", "rq-6", "identity_not_verified"]]);
  assert.equal(await f.adapter.isRequestClosed("rq-6"), false);
  const p = setup({ processed: { "learning.notes": ago(400) }, purposeNeed: async () => new Date(T0.getTime() + 20 * DAY) });
  const kept = await p.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes"], trigger: "request", requestId: "rq-3" });
  assert.deepEqual([kept.classes[0].status, kept.classes[0].keptReason], ["restricted", "purpose"]);
  assert.deepEqual(p.requestCalls.at(-1), ["close", "rq-3", "partly_fulfilled"]);
});

test("T02 with the real 31 requestRegister: the row moves to in_progress and closes partly_fulfilled with a reason and basis", async () => {
  let now = T0;
  const clockSource = { now: () => new Date(now) };
  const alerts = [];
  const alertSink = { raise: async (name, d) => { alerts.push({ name, ...d }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const requestRegister = createRequestRegister({
    adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink, deadlines: { grievance: 30 }, purposeId: "rights-requests",
    serviceActorId: "rights-desk", contactSource: { current: async () => ({ role: "DPO", email: "privacy@example.test" }) },
    identityVerifier: { verify: async ({ subjectId, strength }) => ({ verified: true, subjectId, method: strength, ref: "ver-1" }) },
  });
  const inventory = [{ class: "learning.notes", store: { name: "db" } }, { class: "billing.invoice", store: { name: "db" } }];
  const queue = createErasureQueue({
    adapter: createMemoryQueueAdapter(), dataInventory: { byClass: (c) => inventory.filter((r) => r.class === c) },
    recipientRegister: { list: () => [] }, retentionSchedule: createRetentionSchedule(SCHEDULE), requestRegister,
    legalHoldRegister: createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: { byClass: () => [1] }, clockSource }),
    processingLog: { lastProcessedAt: async () => ago(400) }, storeErasers: { db: { restrict: async () => {}, erase: async () => {}, holds: async () => false } },
    processorNotifier: { restrict: async () => ({ confirmed: true }), erase: async () => ({ confirmed: true }) }, notifier: { send: async () => {} },
    auditRecorder, alertSink, clockSource, erasurePurposeId: PURPOSE, erasureLedger: createMemoryErasureLedger(),
  });
  const requestId = await requestRegister.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, { actorId: "u1", actorType: "user" });
  await requestRegister.verify(requestId, "proof", { actorId: "u1", actorType: "user" });
  await queue.runErasure({ subjectId: "u1", classIds: ["learning.notes", "billing.invoice"], trigger: "request", requestId });
  const row = await requestRegister.get(requestId);
  assert.deepEqual([row.status, row.outcome, row.reasonCode, row.basis], ["closed", "partly_fulfilled", "kept_for_law", "s.12(3)"]);
  assert.deepEqual(alerts, []);
  const close = auditAdapter.records().find((r) => r.eventType === "request.close");
  assert.deepEqual([close.actorId, close.actorType], ["svc-erasure", "service"]);
});

test("T04 data processed 30 days ago is restricted, not erased, with erasure due one year from that processing", async () => {
  const a = setup({ processed: { "contact.email": ago(30) } });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "request" });
  assert.equal(res.classes[0].status, "restricted");
  assert.equal(res.classes[0].notBefore, addOneYear(ago(30)).toISOString());
  assert.deepEqual(a.calls.map((c) => c[0]), ["restrict", "restrict"]);    // every store, no erase
  assert.ok(a.data.has("postgres-main|u1|contact.email"));
  assert.deepEqual(a.records().map((r) => r.eventType), ["data.restrict"]);
  assert.equal(addOneYear(new Date("2028-02-29T10:00:00.000Z")).toISOString(), "2029-03-01T10:00:00.000Z");   // never short of a year
});

test("T05 once the minimum has passed, the class is erased from every store in dataInventory", async () => {
  const a = setup({ processed: { "contact.email": ago(30) } });
  a.seed("u1");
  await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" });
  a.advance(daysUntilYearAfter(ago(30)) - 1);
  assert.equal((await a.queue.runDue()).results.length, 0);                 // one day short of the year: nothing due
  a.advance(1);
  const run = await a.queue.runDue();
  assert.equal(run.results[0].status, "erased");
  assert.deepEqual(a.calls.filter((c) => c[0] === "erase").map((c) => c[1]), ["postgres-main", "s3-uploads"]);
  assert.ok(![...a.data].some((k) => k.includes("|u1|contact.email")));
});

test("T06 never erase on doubt: unknown class, no eraser, unknown last processing or TBD retention keep the data and alert", async () => {
  const a = setup({ processed: { "contact.email": ago(400), "legacy.blob": ago(400) },
    schedule: [{ classId: "contact.email", retainDays: "TBD — counsel", owner: "Counsel" }] });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["no.such.class", "legacy.blob", "learning.notes", "contact.email"],
    trigger: "request", requestId: "rq-9" });
  assert.deepEqual(res.classes.map((c) => [c.classId, c.status, c.blockedReason]), [
    ["no.such.class", "blocked", "unknown_class"], ["legacy.blob", "blocked", "no_eraser"],
    ["learning.notes", "blocked", "processing_unknown"], ["contact.email", "blocked", "retention_tbd"],
  ]);
  assert.equal(a.calls.filter((c) => c[0] === "erase").length, 0);
  // R06: a doubt about *when* to erase never leaves the class in use: restricted at once, erasure waits (R07)
  assert.deepEqual(a.calls.filter((c) => c[0] === "restrict").map((c) => [c[1], c[3]]),
    [["postgres-main", "learning.notes"], ["postgres-main", "contact.email"], ["s3-uploads", "contact.email"]]);
  assert.deepEqual(res.classes.map((c) => c.restrictedAt !== null), [false, false, true, true]);
  assert.deepEqual(a.records().filter((r) => r.eventType === "data.restrict").map((r) => r.resourceId), ["learning.notes", "contact.email"]);
  assert.equal(a.alerts.filter((x) => x.name === "erasure-needs-decision").length, 4);
  assert.deepEqual(a.requestCalls.at(-1), ["update", "rq-9", "on_hold"]);
  assert.ok(!a.requestCalls.some((c) => c[0] === "close"));
  const none = setup({ processed: { "contact.email": ago(400) }, schedule: [] });   // a class with no schedule row
  assert.equal((await none.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" })).classes[0].blockedReason, "retention_tbd");
  await a.queue.runDue();
  assert.equal(a.alerts.filter((x) => x.name === "erasure-needs-decision").length, 4);   // re-checked, not re-alerted
  assert.equal(a.calls.filter((c) => c[0] === "restrict").length, 3);                     // restricted once
});

test("T04 a TBD retention, an unknown last processing or a hold never delays restriction; erasure waits for the decision", async () => {
  const recipients = [{ id: "mailer", role: "processor", dataClasses: ["contact.email"] }];
  const a = setup({ recipients, processed: {}, schedule: [{ classId: "contact.email", retainDays: "TBD — counsel", owner: "Counsel" }] });
  a.seed("u1");
  await a.legalHoldRegister.place({ subjectId: "u1", classId: "contact.email", reason: "case 42", endsAt: new Date(T0.getTime() + 30 * DAY), placedBy: "dpo-1" });
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" });
  const c = statusOf(res, "contact.email");
  assert.deepEqual([c.status, c.blockedReason, c.restrictedAt], ["blocked", "processing_unknown", T0.toISOString()]);
  assert.deepEqual(a.calls.map((x) => x[0]), ["restrict", "restrict"]);
  assert.deepEqual(a.processorCalls, [["restrict", "mailer", "u1", "contact.email", null]]);   // erase date not known yet
  // the owner decides: last processing known, retention null. Restricted already: no second restrict, a date now.
  const b = setup({ recipients, processed: { "contact.email": ago(30) } });
  b.seed("u1");
  const first = await b.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" });
  assert.equal(statusOf(first, "contact.email").status, "restricted");
  assert.equal(b.processorCalls[0][4], addOneYear(ago(30)).toISOString());
});

test("T04 processingLogFromAudit: the latest successful event naming the class, not the pipeline's own or request events", async () => {
  const auditAdapter = createAuditAdapter();
  let t = new Date("2027-01-01T00:00:00.000Z");
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource: { now: () => t }, alertSink: { raise: async () => {} } });
  const ev = (eventType, extra = {}) => auditRecorder.write({ eventType, outcome: "success", actorId: "u1", actorType: "user", subjectId: "u1",
    resourceType: "profile", purposeId: PURPOSE, ...extra });
  await ev("data.read", { dataClasses: ["contact.email"] });
  t = new Date("2027-02-01T00:00:00.000Z");
  await ev("data.update", { dataClasses: ["contact.email", "learning.notes"], changedFields: ["email"] });
  t = new Date("2027-03-01T00:00:00.000Z");
  await ev("data.restrict", { dataClasses: ["contact.email"], resourceType: "data-class" });                // the retention itself
  await ev("request.open", { dataClasses: ["contact.email"], resourceType: "request" });
  await auditRecorder.write({ eventType: "data.read", outcome: "failure", failureCategory: "store_down", actorId: "u1", actorType: "user",
    subjectId: "u1", resourceType: "profile", purposeId: PURPOSE, dataClasses: ["contact.email"] });
  await ev("data.read");                                                                                    // names no class
  const log = processingLogFromAudit({ recordsFor: async (s) => auditAdapter.records().filter((r) => r.subjectId === s) });
  assert.equal((await log.lastProcessedAt("u1", "contact.email")).toISOString(), "2027-02-01T00:00:00.000Z");
  assert.equal(await log.lastProcessedAt("u1", "billing.invoice"), null);
  const withFallback = processingLogFromAudit({ recordsFor: async () => [], fallback: async () => "2026-05-01T00:00:00.000Z" });
  assert.equal((await withFallback.lastProcessedAt("u1", "x.y")).toISOString(), "2026-05-01T00:00:00.000Z");
  assert.ok(NOT_PROCESSING_EVENTS.includes("data.erase"));
  assert.throws(() => processingLogFromAudit({}), /recordsFor/);
});

test("T07 a hold on one class keeps that class to the hold's end; other classes are erased", async () => {
  const a = setup({ processed: { "contact.email": ago(400), "learning.notes": ago(400) } });
  a.seed("u1");
  const hold = await a.legalHoldRegister.place({ subjectId: "u1", classId: "learning.notes", reason: "case CS-12", endsAt: "2027-09-01T00:00:00.000Z", placedBy: "dpo-1" });
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email", "learning.notes"], trigger: "request", requestId: "rq-4" });
  assert.equal(statusOf(res, "contact.email").status, "erased");
  assert.deepEqual([statusOf(res, "learning.notes").status, statusOf(res, "learning.notes").keptReason, statusOf(res, "learning.notes").keptBasis,
    statusOf(res, "learning.notes").notBefore], ["restricted", "hold", hold.id, "2027-09-01T00:00:00.000Z"]);
  assert.deepEqual(a.requestCalls.at(-1), ["close", "rq-4", "partly_fulfilled"]);
  a.advance(92);
  assert.equal((await a.queue.runDue()).results[0].status, "erased");
  for (const bad of [{ classId: "*" }, { classId: "learning.notes", endsAt: undefined }, { classId: "learning.notes", endsAt: "2027-01-01T00:00:00Z" },
    { classId: "learning.notes", reason: "" }])
    await assert.rejects(a.legalHoldRegister.place({ subjectId: "u1", reason: "case", endsAt: "2028-01-01T00:00:00Z", placedBy: "dpo-1", ...bad }), (e) => e.status === 400);
});

test("T08 processors are told to restrict now and to erase only when the minimum ends; confirmations are stored", async () => {
  const recipients = [{ id: "mailer", role: "processor", dataClasses: ["contact.email"] }, { id: "partner", role: "fiduciary", dataClasses: ["contact.email"] }];
  const a = setup({ recipients, processed: { "contact.email": ago(30) } });
  a.seed("u1");
  await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" });
  assert.deepEqual(a.processorCalls, [["restrict", "mailer", "u1", "contact.email", addOneYear(ago(30)).toISOString()]]);
  a.advance(daysUntilYearAfter(ago(30)));
  await a.queue.runDue();
  assert.deepEqual(a.processorCalls.map((c) => c[0]), ["restrict", "erase"]);
  assert.deepEqual(a.adapter.all()[0].confirmations.map((c) => [c.recipientId, c.step, c.ref]), [["mailer", "restrict", "mailer-r"], ["mailer", "erase", "mailer-e"]]);
  const u = setup({ recipients, processed: { "contact.email": ago(400) }, unconfirmed: "mailer" });
  u.seed("u1");
  const res = await u.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" });
  assert.deepEqual([res.classes[0].status, res.classes[0].lastError], ["pending", "processor_unconfirmed"]);
  assert.ok(u.alerts.some((x) => x.name === "erasure-step-failed" && x.category === "processor_unconfirmed"));
});

test("T09 erasing a person keeps consent records for the period set in 02", async () => {
  const a = setup({ processed: { "consent.record": ago(400), "learning.notes": ago(400) } });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["consent.record", "learning.notes"], trigger: "request" });
  assert.deepEqual([statusOf(res, "consent.record").status, statusOf(res, "consent.record").keptBasis], ["restricted", "see 02 D3"]);
  assert.ok(a.data.has("postgres-main|u1|consent.record"));
  assert.throws(() => createRetentionSchedule([{ classId: "x", retainDays: 30, owner: "o" }]), /legal basis/);
  assert.throws(() => createRetentionSchedule([{ classId: "x", retainDays: "forever", owner: "o" }]), /retainDays/);
});

test("T10 a failed store step retries, alerts and leaves the job open; a database failure leaves the files in place", async () => {
  const a = setup({ processed: { "contact.email": ago(400) }, failStore: "postgres-main" });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "request", requestId: "rq-5" });
  assert.deepEqual([res.classes[0].status, res.classes[0].lastError], ["pending", "store_failed"]);
  assert.ok(!a.calls.some((c) => c[0] === "erase" && c[1] === "s3-uploads"));   // files only after the database step
  assert.ok(a.data.has("s3-uploads|u1|contact.email"));
  assert.ok(a.alerts.some((x) => x.name === "erasure-step-failed" && x.store === "postgres-main"));
  assert.ok(!a.requestCalls.some((c) => c[0] === "close"));
  assert.deepEqual(a.records().map((r) => [r.eventType, r.outcome, r.failureCategory]), [["data.erase", "failure", "store_failed"]]);
  assert.equal((await a.queue.runDue()).results[0].lastError, "store_failed");   // still due: retried
  assert.equal(a.adapter.all()[0].attempts, 2);
});

test("T11 a soft delete or any leftover found by the re-search is not erasure: the job stays open and alerts", async () => {
  const a = setup({ processed: { "contact.email": ago(400) }, leftover: "s3-uploads" });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["contact.email"], trigger: "withdrawal" });
  assert.deepEqual([res.classes[0].status, res.classes[0].lastError], ["pending", "leftover"]);
  assert.ok(a.alerts.some((x) => x.name === "erasure-step-failed" && x.category === "leftover" && x.store === "s3-uploads"));
});

test("T12 after a backup restore, replay erases every class erased since the backup again", async () => {
  const a = setup({ processed: { "learning.notes": ago(400), "contact.email": ago(400) } });
  a.seed("u1");
  const backup = { data: new Set(a.data), queue: createMemoryQueueAdapter() };   // taken before the erasure: no job rows yet
  await a.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes", "contact.email"], trigger: "request" });
  assert.deepEqual(a.erasureLedger.all().map((e) => [e.subjectId, e.classId, e.store]),
    [["u1", "learning.notes", "postgres-main"], ["u1", "contact.email", "postgres-main"], ["u1", "contact.email", "s3-uploads"]]);
  assert.ok(a.erasureLedger.all().every((e) => Object.keys(e).sort().join() === "classId,erasedAt,jobId,store,subjectId"));   // ids only
  a.data.clear(); for (const k of backup.data) a.data.add(k);                    // restore the stores AND the queue tables
  const restored = a.restoredQueue(backup.queue);
  assert.deepEqual(await backup.queue.erasedSince(ago(1).toISOString()), []);  // the restored queue lists none of them
  const out = await restored.replay({ since: ago(1) });
  assert.deepEqual(out, { replayed: 2, failed: [] });
  assert.equal(a.records().filter((r) => r.eventType === "data.erase").length, 4);
  for (const k of ["postgres-main|u1|learning.notes", "postgres-main|u1|contact.email", "s3-uploads|u1|contact.email"]) assert.ok(!a.data.has(k), k);
  await assert.rejects(restored.replay({ since: "yesterday" }), (e) => e instanceof ErasureError && e.status === 400);
});

test("T12 replay has no fallback to the restored queue: no erasureLedger, no queue; an unreadable ledger fails the replay", async () => {
  const a = setup({ processed: { "learning.notes": ago(400) } });
  assert.throws(() => createErasureQueue({ ...a.deps, erasureLedger: undefined }), /erasureLedger/);
  a.seed("u1");
  await a.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes"], trigger: "request" });
  a.seed("u1");
  // A ledger that lost its entries (kept inside the restored database): the queue's own erased rows are NOT used.
  const empty = createErasureQueue({ ...a.deps, erasureLedger: createMemoryErasureLedger() });
  assert.deepEqual(await empty.replay({ since: ago(1) }), { replayed: 0, failed: [] });
  assert.ok(a.data.has("postgres-main|u1|learning.notes"));
  const down = createErasureQueue({ ...a.deps, erasureLedger: { append: async () => {}, since: async () => { throw new Error("ledger down"); } } });
  await assert.rejects(down.replay({ since: ago(1) }), /ledger down/);
});

test("T12 a failed ledger write keeps the job open with erasure-ledger-failed, and the next run records it", async () => {
  const ledger = createMemoryErasureLedger();
  let down = true;
  const flaky = { append: async (e) => { if (down) throw new Error("ledger down"); return ledger.append(e); }, since: (s) => ledger.since(s) };
  const a = setup({ processed: { "learning.notes": ago(400) }, erasureLedger: flaky });
  a.seed("u1");
  const res = await a.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes"], trigger: "request" });
  assert.deepEqual([res.classes[0].status, res.classes[0].lastError], ["pending", "ledger_failed"]);
  assert.ok(a.alerts.some((x) => x.name === "erasure-ledger-failed" && x.jobId === res.classes[0].jobId));
  assert.ok(!a.alerts.some((x) => x.name === "erasure-step-failed"));
  down = false;
  const again = await a.queue.runDue();
  assert.equal(again.results[0].status, "erased");
  assert.deepEqual(ledger.all().map((e) => [e.jobId, e.classId]), [[res.classes[0].jobId, "learning.notes"]]);
});

test("T13 with the real recorder, registers and classesOnlyFor: every step event has the canonical fields, a purposeId and no personal data", async () => {
  const row = (cls, purposeIds, store = "postgres-main") => ({ class: cls, principal: "learner", child: false, collectedAt: "signup", services: ["api"],
    store: { name: store, country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]], purposeIds,
    retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts" });
  const purpose = (id, ground, kind, dataClasses, extra = {}) => ({ id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "po", ...extra });
  const registers = loadRegisters({
    dataInventory: [row("contact.email", ["course-offers", "learner-support"]), row("contact.phone", ["course-offers"]), row("learning.notes", ["learner-support"]),
      row("audit.trail", [PURPOSE])],
    purposeRegister: [purpose("course-offers", "consent", "marketing", ["contact.email", "contact.phone"], { channels: ["email"], recipients: ["mailer"] }),
      purpose("learner-support", "s.7(a)", "service", ["contact.email", "learning.notes"]), purpose(PURPOSE, "s.7(a)", "legal", ["audit.trail"])],
    recipientRegister: [{ id: "mailer", name: "Mailer", role: "processor", dataClasses: ["contact.phone"], purposeIds: ["course-offers"], ground: "consent",
      country: "IN", region: "ap-south-1", contract: { ref: "C-1", date: "2026-01-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/mail.ts" }],
  }, { groundFor: async (_s, p) => p === "learner-support" });
  let now = T0;
  const clockSource = { now: () => new Date(now) };
  const alerts = [];
  const alertSink = { raise: async (name, d) => { alerts.push({ name, ...d }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });
  const held = new Set(["postgres-main|u1|contact.phone"]);
  const queue = createErasureQueue({
    adapter: createMemoryQueueAdapter(), dataInventory: registers.dataInventory, recipientRegister: registers.recipientRegister,
    legalHoldRegister: createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: registers.dataInventory, clockSource }),
    retentionSchedule: createRetentionSchedule([{ classId: "contact.phone", retainDays: null, owner: "DPO" }]),
    processingLog: { lastProcessedAt: async () => "2027-05-02T00:00:00.000Z" },
    storeErasers: { "postgres-main": { restrict: async () => {}, erase: async (s, c) => { held.delete(`postgres-main|${s}|${c}`); }, holds: async (s, c) => held.has(`postgres-main|${s}|${c}`) } },
    processorNotifier: { restrict: async () => ({ confirmed: true, ref: "m-1" }), erase: async () => ({ confirmed: true, ref: "m-2" }) },
    requestRegister: { update: async () => {}, close: async () => {} }, notifier: { send: async () => {} },
    auditRecorder, alertSink, clockSource, erasurePurposeId: PURPOSE, purposeRegister: registers.purposeRegister,
    erasureLedger: createMemoryErasureLedger(),
  });
  const classIds = await registers.purposeRegister.classesOnlyFor("u1", "course-offers");   // 03 and 31 resolve classIds this way
  assert.deepEqual(classIds, ["contact.phone"]);                            // contact.email is still used by learner-support
  await queue.runErasure({ subjectId: "u1", classIds, trigger: "withdrawal", requestId: "rq-7" });
  now = new Date("2028-05-03T00:00:00.000Z");
  await queue.runDue();
  const recs = auditAdapter.records();
  assert.deepEqual(recs.map((r) => r.eventType), ["data.restrict", "data.erase"]);
  for (const r of recs) {
    assert.deepEqual([r.actorId, r.actorType, r.subjectId, r.purposeId, r.resourceType, r.resourceId, r.rightsRequestId, r.requestId],
      ["svc-erasure", "service", "u1", PURPOSE, "data-class", "contact.phone", "rq-7", null]);   // the 31 row; no trace ID in a job
    assert.ok(r.eventId && r.at);
    assert.doesNotMatch(JSON.stringify(r), /@|\+91|Asha/);
  }
  assert.deepEqual(alerts, []);
  assert.throws(() => createErasureQueue({ ...Object.fromEntries(["adapter", "dataInventory", "recipientRegister", "legalHoldRegister", "retentionSchedule",
    "processingLog", "storeErasers", "processorNotifier", "requestRegister", "notifier", "auditRecorder", "alertSink", "clockSource"].map((k) => [k, {}])),
  erasurePurposeId: "not-registered", purposeRegister: registers.purposeRegister, erasureLedger: createMemoryErasureLedger() }), /not in purposeRegister/);
});

test("T15 a scheduled run above the D6 limit stops and alerts; a dry run changes nothing; an interrupted run resumes", async () => {
  const a = setup({ processed: { "learning.notes": ago(400) }, safetyLimit: 2 });
  for (const s of ["u1", "u2", "u3"]) { a.seed(s); await a.queue.request({ subjectId: s, classIds: ["learning.notes"], trigger: "purpose_end" }); }
  const stopped = await a.queue.runDue();
  assert.deepEqual([stopped.stopped, stopped.count, stopped.limit], [true, 3, 2]);
  assert.equal(a.calls.length, 0);
  assert.ok(a.alerts.some((x) => x.name === "erasure-abnormal-count" && x.count === 3));
  const b = setup({ processed: { "learning.notes": ago(400) } });
  for (const s of ["u1", "u2"]) { b.seed(s); await b.queue.request({ subjectId: s, classIds: ["learning.notes"], trigger: "purpose_end" }); }
  const dry = await b.queue.runDue({ dryRun: true });
  assert.deepEqual([dry.dryRun, dry.count, dry.limit, b.calls.length], [true, 2, 1000, 0]);
  assert.ok(b.adapter.all().every((r) => r.status === "pending"));
  await b.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes"], trigger: "purpose_end" });   // a run stopped after one row
  const resumed = await b.queue.runDue();
  assert.deepEqual(resumed.results.map((r) => r.status), ["erased"]);
  assert.equal(b.calls.filter((c) => c[0] === "erase").length, 2);           // the erased row is not run again
  assert.deepEqual((await b.queue.runDue()).count, 0);
  const seen = [];
  const c = setup({ processed: { "learning.notes": ago(400) }, safetyLimit: (ctx) => { seen.push(ctx.erasedLast30Days); return 10; } });
  for (const s of ["u1", "u2"]) { c.seed(s); await c.queue.runErasure({ subjectId: s, classIds: ["learning.notes"], trigger: "purpose_end" }); }
  await c.queue.runDue();
  assert.deepEqual(seen, [2]);                                             // D6 is computed from the 30-day history
});

test("T16 inactivity erasure warns at least 48 hours before and erases only after the warning", async () => {
  const a = setup({ processed: { "learning.notes": ago(3 * 365 + 10), "contact.email": ago(3 * 365 + 10) } });
  a.seed("u1");
  const first = await a.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes", "contact.email"], trigger: "inactivity" });
  assert.ok(first.classes.every((c) => c.status === "pending"));
  assert.equal(a.sent.length, 1);                                           // one warning per person
  assert.equal(a.sent[0][1], "inactivity-erasure-warning");
  assert.equal(a.calls.length, 0);
  a.advance(1);
  assert.equal((await a.queue.runDue()).count, 0);                          // 24 hours: nothing due
  a.advance(1);
  const run = await a.queue.runDue();
  assert.deepEqual(run.results.map((r) => r.status), ["erased", "erased"]);
  assert.ok(new Date(a.records()[0].at) - new Date(a.sent[0][3]) >= 48 * 3_600_000);
});

test("T17 a login, contact or use of rights in the warning window cancels the inactivity erasure", async () => {
  const a = setup({ processed: { "learning.notes": ago(3 * 365 + 10) } });
  a.seed("u1");
  await a.queue.runErasure({ subjectId: "u1", classIds: ["learning.notes"], trigger: "inactivity" });
  assert.equal(await a.queue.cancelInactivity("u1"), 1);
  a.advance(3);
  assert.equal((await a.queue.runDue()).count, 0);
  assert.ok(a.data.has("postgres-main|u1|learning.notes"));
  assert.equal((await a.queue.statusFor("u1"))[0].status, "cancelled");
});

test("toHttp maps ErasureError and hides unknown errors", () => {
  assert.deepEqual(toHttp(new ErasureError(400, "bad_job", "x")), { status: 400, body: { error: "bad_job", message: "x" } });
  assert.equal(toHttp(new Error("db password=secret")).status, 500);
  assert.doesNotMatch(JSON.stringify(toHttp(new Error("db password=secret"))), /secret/);
});
