// Control 15 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/logretention/logretention.test.mjs
// Every test writes through the REAL auditRecorder (13) with its default options, reads roles through the REAL guard
// (07), holds through the REAL legalHoldRegister (17), purposes through the REAL registers (27) and redaction through
// the REAL redactionFilter (08).
// Host-tested: T01 the search of code and infrastructure for log stores and processors that hold logs; T03 the real
// oldest entry per store; T05 the signed contract clauses; T06 real archive, backup and SIEM deletes; T08 the real
// India-region copy; T09 the exported cloud settings; T10 database grants (UPDATE/DELETE denied, no cascade); T14 NTP
// configuration on hosts; T15 log rotation by time and size on hosts and the dated review; T16 the key management
// record; T17 a real disk-full on the log host.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { createLegalHoldRegister, createMemoryHoldAdapter } from "../erasure/erasure.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createRedactionFilter } from "../ids/ids.mjs";
import {
  BATCH_FORMAT, CERT_IN_DAYS, DAY_MS, LogRetentionError, MINIMUM_DAYS, PROVISIONAL_DRIFT_MS, buildBatch, canonicalJson,
  checkAppliedSettings, checkOldestEntries, checkReviewRoster, createLogAdmin, createLogExpiryJob, createLogIntegrity,
  createLogMonitor, createLogReader, createMemoryLogAdapter, createMemoryLogStore, isUtcMillis, loadLogPlan, toHttp,
} from "./logretention.mjs";

const T0 = new Date("2028-06-01T00:00:00.000Z");
const SECURITY = "security-monitoring";
const RETENTION = "retention-and-erasure";
const ANALYTICS = "product-analytics";
const invRow = (cls, store) => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: store, country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds: ["learner-support"], retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, kind, recipients = []) => ({ id, description: id, ground: "s.7(a)", kind, dataClasses: ["contact.email", "learning.notes"], recipients, exemption: null, owner: "DPO" });
const REGISTERS = {
  dataInventory: [invRow("contact.email", "postgres-main"), invRow("learning.notes", "postgres-main")],
  purposeRegister: [purpose("learner-support", "service"), purpose(SECURITY, "legal", ["logs-saas"]), purpose(RETENTION, "legal"), purpose(ANALYTICS, "analytics")],
  recipientRegister: [{ id: "logs-saas", name: "Log SaaS", role: "processor", dataClasses: ["contact.email"], purposeIds: [SECURITY],
    ground: "s.7(a)", country: "IN", region: "ap-south-1", contract: { ref: "C-9", date: "2027-01-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/log.ts" }],
};
const CATALOGUE = {
  version: "2028-01-01",
  permissions: { "logs:read": { event: null, purposeId: SECURITY }, "logs:configure": { event: null, purposeId: SECURITY },
    "legal-hold:manage": { event: null, purposeId: RETENTION } },
  roles: { "security-admin": { permissions: ["logs:read", "logs:configure", "legal-hold:manage"] }, auditor: { permissions: ["logs:read"] },
    "data-analyst": { permissions: ["logs:read"] }, marketing: { permissions: [] } },
};
const store = (name, over = {}) => ({ store: name, content: "13 audit records", owner: "Security lead", location: { country: "IN", region: "ap-south-1" },
  kind: "live", periodDays: 366, disposal: "row-delete", ...over });
const INVENTORY = {
  reviewedAt: "2028-01-15",
  stores: [store("audit-db"), store("audit-archive", { kind: "archive", disposal: "lifecycle" }), store("audit-backup", { kind: "backup", disposal: "lifecycle" }),
    store("siem", { kind: "siem", disposal: "partition-drop" }), store("app-logs", { content: "app and request logs", kind: "file" })],
};
const SCHEDULE = [
  { classId: "contact.email", retainDays: null, owner: "DPO" },                       // 17's row: ignored here
  { logType: "audit", kind: "audit", stores: ["audit-db", "audit-archive", "audit-backup", "siem"], ceilingDays: null, basis: "r.8(3)",
    owner: "Security lead", readers: ["security-admin", "auditor"], integrity: "signed-digest", holdClasses: ["contact.email"] },
  { logType: "app", kind: "app", stores: ["app-logs"], ceilingDays: null, basis: "r.8(3)", owner: "Engineering lead",
    readers: ["security-admin"], integrity: "signed-digest", holdClasses: [] },
];
const ago = (days, ms = 0) => new Date(T0.getTime() - days * DAY_MS - ms).toISOString();
const entry = (id, at, over = {}) => ({ eventId: id, eventType: "data.read", outcome: "success", actorId: "aud1", actorType: "staff",
  subjectId: "u1", resourceType: "contact", resourceId: "u1", purposeId: SECURITY, requestId: `r-${id}`, sourceAddress: null, at, ...over });

function setup({ inventory = INVENTORY, schedule = SCHEDULE, planOptions = {}, holdAdapter, sharedConnection = false } = {}) {
  let now = T0;
  const clockSource = { now: () => new Date(now) };
  const alerts = [];
  const adapter = createMemoryLogAdapter();
  const alertSink = { raise: async (name, details) => { if (sharedConnection) await adapter.transaction(async () => {}); alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });                // defaults
  const roleStore = createMemoryRoleStore({ actors: { sec1: "staff", sec2: "staff", aud1: "staff", ana1: "staff", mkt1: "staff", u1: "user" },
    assignments: [["sec1", "security-admin"], ["sec2", "security-admin"], ["aud1", "auditor"], ["ana1", "data-analyst"], ["mkt1", "marketing"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  const baseHolds = createMemoryHoldAdapter();
  const legalHoldRegister = createLegalHoldRegister({ adapter: holdAdapter ? holdAdapter(baseHolds, adapter) : baseHolds,
    dataInventory: registers.dataInventory, clockSource });
  const logPlan = loadLogPlan({ logInventory: inventory, retentionSchedule: schedule },
    { recipientRegister: registers.recipientRegister, dataInventory: registers.dataInventory, ...planOptions });
  const logStores = Object.fromEntries(logPlan.stores().map((s) => [s.store, createMemoryLogStore()]));
  const job = createLogExpiryJob({ logPlan, logStores, legalHoldRegister, adapter, auditRecorder, alertSink, clockSource, purposeId: RETENTION });
  const redactionFilter = createRedactionFilter();
  const reader = createLogReader({ logPlan, logStores, authorizationGuard, purposeRegister: registers.purposeRegister, auditRecorder, redactionFilter },
    { allowedPurposeIds: [SECURITY] });
  const admin = createLogAdmin({ logPlan, logStores, authorizationGuard, legalHoldRegister, auditRecorder, alertSink }, { purposeId: RETENTION });
  const secretStore = { read: async () => (sharedConnection ? adapter.transaction(async () => "k".repeat(32)) : "k".repeat(32)) };
  const integrity = createLogIntegrity({ adapter, secretStore, alertSink, clockSource });
  const ctx = (actorId, purposeId = SECURITY) => ({ actorId, actorType: "staff", requestId: `req-${actorId}`, sourceAddress: "203.0.113.7", purposeId });
  return { clockSource, alerts, adapter, alertSink, registers, auditAdapter, auditRecorder, authorizationGuard, legalHoldRegister, logPlan,
    logStores, job, reader, admin, integrity, ctx, secretStore, setNow: (d) => { now = d; } };
}
const plan = (over = {}) => loadLogPlan({ logInventory: INVENTORY, retentionSchedule: SCHEDULE, ...over.input }, over.options);
const codes = (fn) => { try { fn(); } catch (e) { return e.problems.map((p) => p.code); } return []; };
const records = (s) => s.auditAdapter.records();

// ---- T01, T02: inventory and schedule ------------------------------------------------------------------------------

test("T01 every log store is in logInventory with content, owner, location and period; unlisted stores are found", () => {
  const p = plan();
  assert.equal(p.stores().length, 5);
  assert.deepEqual(codes(() => plan({ input: { logInventory: { stores: [...INVENTORY.stores, store("debug-logs")] } } })), ["store_without_period"]);
  const missing = codes(() => plan({ input: { logInventory: { stores: INVENTORY.stores.map((s) => (s.store === "siem" ? { ...s, owner: "", periodDays: undefined } : s)) } } }));
  assert.deepEqual(missing.sort(), ["missing", "missing"]);
  assert.deepEqual(codes(() => plan({ input: { retentionSchedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, stores: ["app-logs", "k8s-logs"] } : r)) } })), ["unknown_store"]);
  const r = checkAppliedSettings(p, { "audit-db": 366, "audit-archive": 366, "audit-backup": 366, siem: 366, "app-logs": 366, "old-nas": 30 });
  assert.deepEqual(r.findings, [{ store: "old-nas", code: "unlisted_store", expected: null, applied: 30 }]);
});

test("T02 each log type has minimum, ceiling, basis and owner; a longer ceiling names its law; TBD is provisional", () => {
  const p = plan();
  assert.deepEqual([p.type("audit").minimumDays, p.type("audit").ceilingDays, p.type("audit").basis, p.type("audit").owner], [365, 366, "r.8(3)", "Security lead"]);
  const without = (field) => SCHEDULE.map((r) => (r.logType === "app" ? { ...r, [field]: "" } : r));
  assert.deepEqual(codes(() => plan({ input: { retentionSchedule: without("owner") } })), ["missing"]);
  assert.deepEqual(codes(() => plan({ input: { retentionSchedule: without("basis") } })), ["missing"]);
  assert.deepEqual(codes(() => plan({ input: { retentionSchedule: SCHEDULE.filter((r) => !r.logType) } })).includes("missing"), true);
  const longer = INVENTORY.stores.map((s) => (s.store === "app-logs" ? { ...s, periodDays: 3000 } : s));
  const long = SCHEDULE.map((r) => (r.logType === "app" ? { ...r, ceilingDays: 3000 } : r));
  assert.deepEqual(codes(() => plan({ input: { logInventory: { ...INVENTORY, stores: longer }, retentionSchedule: long } })), ["ceiling_without_law"]);
  const p2 = plan({ input: { logInventory: { ...INVENTORY, stores: longer }, retentionSchedule: long.map((r) => (r.logType === "app" ? { ...r, ceilingBasis: "RBI KYC Master Direction s.46" } : r)) } });
  assert.equal(p2.type("app").ceilingDays, 3000);
  const p3 = plan({ input: { retentionSchedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, ceilingDays: "TBD — Counsel" } : r)) } });
  assert.deepEqual(p3.provisional, [{ logType: "app", ceiling: "TBD — Counsel" }]);
  assert.equal(p3.cutoff("app", T0), null);
  assert.throws(() => plan({ input: { retentionSchedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, ceilingDays: "forever" } : r)) } }), (e) => toHttp(e).status === 500);
});

// ---- T03, T04: the one-year minimum ----------------------------------------------------------------------------------

test("T02 the schedule loads as one flat list or as { classes, logs }, with the same plan; other shapes are refused", () => {
  const flat = plan();
  const split = plan({ input: { retentionSchedule: { classes: SCHEDULE.filter((r) => !r.logType), logs: SCHEDULE.filter((r) => r.logType) } } });
  assert.deepEqual(JSON.parse(JSON.stringify(split)), JSON.parse(JSON.stringify(flat)));
  assert.deepEqual(JSON.parse(JSON.stringify(plan({ input: { retentionSchedule: { logs: SCHEDULE.filter((r) => r.logType) } } }))), JSON.parse(JSON.stringify(flat)));
  assert.ok(codes(() => plan({ input: { retentionSchedule: { classes: [], logs: [...SCHEDULE.filter((r) => r.logType), { classId: "contact.email" }] } } })).includes("missing"));
  assert.ok(codes(() => plan({ input: { retentionSchedule: { rows: SCHEDULE } } })).includes("bad_value"));
  assert.ok(codes(() => plan({ input: { retentionSchedule: { classes: "x", logs: SCHEDULE.filter((r) => r.logType) } } })).includes("bad_value"));
});

test("T03 no log type is kept under a year: minimum, short stores and ceilings are refused; oldest entries checked", () => {
  assert.ok(codes(() => plan({ input: { retentionSchedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, minimumDays: 180 } : r)) } })).includes("below_minimum"));
  assert.ok(codes(() => plan({ input: { retentionSchedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, ceilingDays: 200 } : r)) } })).includes("below_minimum"));
  const short = { ...INVENTORY, stores: INVENTORY.stores.map((s) => (s.store === "app-logs" ? { ...s, periodDays: 30 } : s)) };
  assert.deepEqual(codes(() => plan({ input: { logInventory: short }, options: { certIn: false } })).sort(), ["no_full_period_copy", "store_under_minimum"]);
  const hot = { ...INVENTORY, stores: [...INVENTORY.stores, store("audit-hot", { periodDays: 90, tier: "search" })] };
  const p = plan({ input: { logInventory: hot, retentionSchedule: SCHEDULE.map((r) => (r.logType === "audit" ? { ...r, stores: [...r.stores, "audit-hot"] } : r)) } });
  assert.equal(p.type("audit").stores.length, 5);                                                       // D4: a 90-day search tier is allowed
  const oldest = Object.fromEntries(p.stores().map((s) => [s.store, { oldestAt: ago(366), createdAt: ago(800) }]));
  assert.equal(checkOldestEntries(p, oldest, T0).ok, true);
  assert.deepEqual(checkOldestEntries(p, { ...oldest, siem: { oldestAt: ago(100), createdAt: ago(800) } }, T0).findings, [{ store: "siem", logType: "audit", code: "too_young" }]);
  assert.equal(checkOldestEntries(p, { ...oldest, siem: { oldestAt: ago(100), createdAt: ago(100) } }, T0).ok, true);   // store younger than a year
});

test("T04 a deleted account's processing logs (13's real records) stay a year and are readable by the auditor", async () => {
  const s = setup();
  s.setNow(new Date(T0.getTime() - 30 * DAY_MS));                                                       // processing 30 days ago
  await s.auditRecorder.write({ actorId: "u1", actorType: "user", requestId: "req-1", sourceAddress: null, eventType: "data.update", outcome: "success",
    subjectId: "u1", resourceType: "contact", resourceId: "u1", purposeId: "learner-support", changedFields: ["phone"] });
  for (const r of records(s)) for (const name of s.logPlan.type("audit").stores) await s.logStores[name].append(r);
  s.setNow(T0);                                                                                          // account deleted since (17 erased its data)
  const run = await s.job.run();
  assert.ok(run.results.filter((r) => r.logType === "audit").every((r) => r.count === 0 && r.status === "erased"));
  s.setNow(new Date(T0.getTime() + 300 * DAY_MS));
  await s.job.run();
  const out = await s.reader.read(s.ctx("aud1"), { logType: "audit", subjectId: "u1" });
  assert.equal(out.rowCount, 1);
  assert.equal(out.records[0].eventType, "data.update");
});

// ---- T05: processors ---------------------------------------------------------------------------------------------

test("T05 a processor that holds logs is a processor in recipientRegister with the retention and erasure clause", () => {
  const registers = loadRegisters(REGISTERS);
  const withProc = (over) => ({ ...INVENTORY, stores: [...INVENTORY.stores, store("vendor-logs", { kind: "processor", processorId: "logs-saas", contractClause: true, ...over })] });
  const sched = SCHEDULE.map((r) => (r.logType === "app" ? { ...r, stores: ["app-logs", "vendor-logs"] } : r));
  const load = (over) => loadLogPlan({ logInventory: withProc(over), retentionSchedule: sched }, { recipientRegister: registers.recipientRegister });
  assert.equal(load({}).store("vendor-logs").processorId, "logs-saas");
  assert.deepEqual(codes(() => load({ contractClause: false })), ["processor_contract"]);
  assert.deepEqual(codes(() => load({ processorId: "someone-else" })), ["unknown_processor"]);
});

// ---- T06, T18: the expiry job --------------------------------------------------------------------------------------

async function seedAll(s, list) { for (const name of s.logPlan.type("audit").stores) for (const e of list) await s.logStores[name].append(e); }

test("T06 entries past the ceiling are erased from the live store, archive, backup and SIEM; leftovers and missing erasers alert", async () => {
  const s = setup();
  await seedAll(s, [entry("e-old", ago(367)), entry("e-new", ago(10))]);
  const run = await s.job.run();
  for (const name of s.logPlan.type("audit").stores) assert.deepEqual(s.logStores[name].all().map((r) => r.eventId), ["e-new"], name);
  assert.equal(run.results.filter((r) => r.logType === "audit" && r.count === 1).length, 4);

  const s2 = setup();
  await seedAll(s2, [entry("e-old", ago(367))]);
  s2.logStores.siem.erase = async () => ({ count: 0 });                                                  // a SIEM that ignores the delete
  delete s2.logStores["audit-backup"];
  const run2 = await s2.job.run();
  const by = Object.fromEntries(run2.results.map((r) => [r.store, r.status]));
  assert.deepEqual([by.siem, by["audit-backup"], by["audit-db"]], ["leftover", "blocked", "erased"]);
  assert.ok(s2.alerts.some((a) => a.name === "log-expiry-leftover" && a.store === "siem"));
  assert.ok(s2.alerts.some((a) => a.name === "log-expiry-blocked" && a.store === "audit-backup"));
  const failed = records(s2).filter((r) => r.eventType === "data.erase" && r.outcome === "failure").map((r) => r.resourceId).sort();
  assert.deepEqual(failed, ["audit-backup", "siem"]);
});

test("T18 just inside survives, just outside is erased, a held entry is skipped, and a disposal record is written", async () => {
  const s = setup();
  await s.admin.placeHold(s.ctx("sec1"), { subjectId: "u9", classId: "contact.email", reason: "Case 2028-114", endsAt: "2029-01-01T00:00:00.000Z" });
  await seedAll(s, [entry("inside", ago(366, -1)), entry("outside", ago(366, 1)), entry("held", ago(500), { subjectId: "u9" }),
    entry("held-by-class", ago(500), { subjectId: "u8", dataClasses: ["learning.notes"] })]);
  await s.legalHoldRegister.place({ subjectId: "u8", classId: "learning.notes", reason: "Notice 77", endsAt: "2029-01-01T00:00:00.000Z", placedBy: "sec1" });
  const run = await s.job.run();
  assert.deepEqual(s.logStores["audit-db"].all().map((r) => r.eventId).sort(), ["held", "held-by-class", "inside"]);
  const d = (await s.adapter.disposals()).find((x) => x.store === "audit-db");
  assert.deepEqual({ date: d.date, store: d.store, from: d.from, to: d.to, count: d.count, held: d.held, method: d.method, status: d.status },
    { date: "2028-06-01", store: "audit-db", from: ago(366, 1), to: ago(366, 1), count: 1, held: 2, method: "row-delete", status: "erased" });
  assert.equal((await s.adapter.disposals()).length, 5);                                                 // one per store per run
  const erase = records(s).find((r) => r.eventType === "data.erase" && r.resourceId === "audit-db");
  assert.deepEqual([erase.actorId, erase.actorType, erase.purposeId, erase.subjectId, erase.requestId], ["svc-log-expiry", "service", RETENTION, null, run.runId]);

  const dry = setup();                                                                                 // dry run changes nothing
  await seedAll(dry, [entry("outside", ago(400)), entry("recent", ago(3))]);
  const all = dry.logStores["audit-db"];
  all.expired = async () => all.all().map((e) => ({ id: e.eventId, at: e.at, subjectId: e.subjectId }));   // a store that returns too much
  const r = await dry.job.run({ dryRun: true });
  assert.equal(r.results[0].count, 1);
  assert.equal(dry.logStores["audit-db"].all().length, 2);
  assert.equal((await dry.adapter.disposals()).length, 0);
});

test("T18 a TBD ceiling keeps the entries with an alert; a failed hold check keeps them too (never erase on doubt)", async () => {
  const s = setup({ schedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, ceilingDays: "TBD — Counsel" } : r)) });
  await s.logStores["app-logs"].append(entry("a-old", ago(900)));
  const run = await s.job.run();
  assert.equal(run.results.find((r) => r.store === "app-logs").status, "kept-provisional");
  assert.equal(s.logStores["app-logs"].all().length, 1);
  assert.ok(s.alerts.some((a) => a.name === "log-retention-provisional" && a.logType === "app"));

  const f = setup({ holdAdapter: (base) => ({ ...base, list: async () => { throw new Error("hold table down"); } }) });
  await seedAll(f, [entry("old", ago(400))]);
  await f.job.run();
  assert.equal(f.logStores["audit-db"].all().length, 1);
  assert.ok(f.alerts.some((a) => a.name === "log-expiry-hold-check-failed"));
});

test("T18 no deadlock: holds, alerts and keys that use the same connection are asked outside the transaction", async () => {
  const s = setup({ sharedConnection: true, holdAdapter: (base, adapter) => ({ ...base, list: async (...a) => { await adapter.transaction(async () => {}); return base.list(...a); } }) });
  await seedAll(s, [entry("old", ago(400), { subjectId: "u5" }), entry("new", ago(1))]);
  const timeout = new Promise((_, no) => setTimeout(() => no(new Error("deadlock")), 2000));
  const run = await Promise.race([s.job.run(), timeout]);
  assert.equal(run.results.length, 5);
  const batch = buildBatch({ logType: "audit", store: "audit-archive", records: [entry("x", ago(1))] });
  const m = await Promise.race([s.integrity.seal(batch), timeout]);
  assert.equal(m.seq, 1);
});

test("T18 the job refuses to erase inside the minimum even if the plan says otherwise", async () => {
  const s = setup();
  const bent = { ...s.logPlan, cutoff: (_t, now) => new Date(now.getTime() - 10 * DAY_MS) };
  const job = createLogExpiryJob({ logPlan: bent, logStores: s.logStores, legalHoldRegister: s.legalHoldRegister, adapter: s.adapter,
    auditRecorder: s.auditRecorder, alertSink: s.alertSink, clockSource: s.clockSource, purposeId: RETENTION });
  await seedAll(s, [entry("recent", ago(20))]);
  await assert.rejects(job.run(), (e) => e.code === "inside_minimum");
  assert.equal(s.logStores["audit-db"].all().length, 1);
});

// ---- T07, T12: who may read -----------------------------------------------------------------------------------------

test("T07 an analytics purpose or a marketing role is refused, and the refusal is recorded", async () => {
  const s = setup();
  await seedAll(s, [entry("e1", ago(5))]);
  await assert.rejects(s.reader.read(s.ctx("aud1", ANALYTICS), { logType: "audit" }), (e) => toHttp(e).status === 403 && e.code === "log_purpose_refused");
  assert.ok(records(s).some((r) => r.eventType === "purpose.denied" && r.purposeId === ANALYTICS && r.actorId === "aud1"));
  await assert.rejects(s.reader.read(s.ctx("mkt1"), { logType: "audit" }), (e) => toHttp(e).status === 403);
  assert.ok(records(s).some((r) => r.eventType === "authz.denied" && r.actorId === "mkt1"));
  assert.throws(() => createLogReader({ logPlan: s.logPlan, logStores: s.logStores, authorizationGuard: s.authorizationGuard,
    purposeRegister: s.registers.purposeRegister, auditRecorder: s.auditRecorder, redactionFilter: createRedactionFilter() }, { allowedPurposeIds: [ANALYTICS] }), /R06/);
});

test("T12 only named roles read; each read is recorded (closed); app logs are redacted; own actions need a second reviewer", async () => {
  const s = setup();
  await seedAll(s, [entry("e1", ago(5)), entry("e2", ago(4), { actorId: "sec1", subjectId: "u2" })]);
  await assert.rejects(s.reader.read(s.ctx("ana1"), { logType: "audit" }), (e) => e.code === "not_a_log_reader");   // has logs:read, not a named reader
  assert.ok(records(s).some((r) => r.eventType === "authz.denied" && r.actorId === "ana1" && r.failureCategory === "no_permission"));
  await assert.rejects(s.reader.read(s.ctx("aud1"), { logType: "app" }), (e) => e.code === "not_a_log_reader");
  const out = await s.reader.read(s.ctx("sec1"), { logType: "audit", from: ago(30), password: "x" });
  assert.equal(out.rowCount, 2);
  assert.equal(out.ownActions, 1);
  const list = records(s).filter((r) => r.eventType === "data.list").at(-1);
  assert.deepEqual([list.actorId, list.purposeId, list.rowCount, list.subjectIds.sort(), Object.keys(list.filter).sort()],
    ["sec1", SECURITY, 2, ["u1", "u2"], ["from", "logType"]]);
  await s.logStores["app-logs"].append({ id: "a1", at: ago(1), message: "reset sent to priya@example.com", subjectId: "u1" });
  const app = await s.reader.read(s.ctx("sec1"), { logType: "app" });
  assert.ok(!JSON.stringify(app.records).includes("priya@example.com"));
  s.auditAdapter._setDown(true);
  await assert.rejects(s.reader.read(s.ctx("aud1"), { logType: "audit" }), (e) => toHttp(e).status === 503);
  assert.deepEqual(checkReviewRoster([{ readerId: "sec1", reviewerId: "sec2" }, { readerId: "aud1", reviewerId: "aud1" }], ["sec1", "aud1", "sec2"]),
    { ok: false, missing: ["sec2"], selfReviewed: ["aud1"] });
});

// ---- T08: CERT-In ----------------------------------------------------------------------------------------------------

test("T08 where CERT-In applies, each type has a 180-day copy in India; a 179-day entry is still there after the job", async () => {
  const abroad = { ...INVENTORY, stores: INVENTORY.stores.map((x) => (x.store === "app-logs" ? { ...x, location: { country: "SG", region: "ap-southeast-1" } } : x)) };
  assert.deepEqual(codes(() => plan({ input: { logInventory: abroad } })), ["cert_in_india_copy"]);
  assert.equal(plan({ input: { logInventory: abroad }, options: { certIn: false } }).certIn, false);         // D2 no, reason recorded
  assert.deepEqual(codes(() => plan({ input: { logInventory: abroad, retentionSchedule: SCHEDULE.map((r) => (r.logType === "app" ? { ...r, ictSystem: false } : r)) } })), []);
  assert.deepEqual(codes(() => plan({ options: { certIn: "maybe" } })), ["bad_value"]);
  assert.equal(CERT_IN_DAYS, 180);
  const s = setup();
  await s.logStores["app-logs"].append(entry("a179", ago(179)));
  await s.job.run();
  assert.equal(s.logStores["app-logs"].all().length, 1);
});

// ---- T09, T13: settings ----------------------------------------------------------------------------------------------

test("T09 each store's applied setting equals the register; a store with no setting is non-compliant", () => {
  const p = plan();
  const applied = { "audit-db": 366, "audit-archive": 366, "audit-backup": 366, siem: 400 };
  assert.deepEqual(checkAppliedSettings(p, applied).findings, [
    { store: "siem", code: "mismatch", expected: 366, applied: 400 }, { store: "app-logs", code: "missing", expected: 366, applied: null }]);
  assert.equal(checkAppliedSettings(p, { ...applied, siem: 366, "app-logs": 366 }).ok, true);
  const over = { ...INVENTORY, stores: INVENTORY.stores.map((x) => (x.store === "siem" ? { ...x, periodDays: 400 } : x)) };
  assert.deepEqual(codes(() => plan({ input: { logInventory: over } })), ["store_over_ceiling"]);
});

test("T13 a retention setting or hold change without the admin role is refused; with it, a record is written", async () => {
  const s = setup();
  await assert.rejects(s.admin.applySetting(s.ctx("aud1"), "siem"), (e) => toHttp(e).status === 403);
  assert.equal(s.logStores.siem.appliedRetention(), null);
  const out = await s.admin.applySetting(s.ctx("sec1"), "siem");
  assert.deepEqual(out, { store: "siem", periodDays: 366 });                                             // the register's value
  assert.equal(s.logStores.siem.appliedRetention(), 366);
  const change = records(s).find((r) => r.eventType === "config.change" && r.resourceType === "log-retention");
  assert.deepEqual([change.actorId, change.resourceId, change.changedFields], ["sec1", "siem", ["periodDays"]]);
  assert.ok(s.alerts.some((a) => a.name === "log-config-changed"));
  await assert.rejects(s.admin.placeHold(s.ctx("aud1"), { subjectId: "u1", classId: "contact.email", reason: "x", endsAt: "2029-01-01T00:00:00.000Z" }),
    (e) => toHttp(e).status === 403);
  const hold = await s.admin.placeHold(s.ctx("sec1"), { subjectId: "u1", classId: "contact.email", reason: "Case 1", endsAt: "2029-01-01T00:00:00.000Z", placedBy: "mkt1" });
  assert.equal(hold.placedBy, "sec1");                                                                   // never the body's
  await s.admin.releaseHold(s.ctx("sec2"), hold.id);
  const holds = records(s).filter((r) => r.eventType === "config.change" && r.resourceType === "legal-hold").map((r) => [r.actorId, r.changedFields[0]]);
  assert.deepEqual(holds, [["sec1", "placed"], ["sec2", "releasedAt"]]);
});

// ---- T10: append only ------------------------------------------------------------------------------------------------

test("T10 the application has no update or delete path: the reader and store adapter expose none", () => {
  const s = setup();
  assert.deepEqual(Object.keys(s.reader), ["read"]);
  for (const k of ["update", "delete", "remove", "truncate", "reset"]) assert.equal(s.logStores["audit-db"][k], undefined);
  for (const k of ["updateDisposal", "deleteDisposal", "deleteManifest", "updateManifest"]) assert.equal(s.adapter[k], undefined);
});

// ---- T11, T15: integrity and rotation --------------------------------------------------------------------------------

test("T11 a changed record, a removed record, a changed manifest or a removed batch is detected and alerts", async () => {
  const s = setup();
  const b1 = buildBatch({ logType: "audit", store: "audit-archive", records: [entry("e1", ago(3)), entry("e2", ago(2))] });
  const b2 = buildBatch({ logType: "audit", store: "audit-archive", records: [entry("e3", ago(1))] });
  const b3 = buildBatch({ logType: "audit", store: "audit-archive", records: [entry("e4", ago(0))] });
  const m1 = await s.integrity.seal(b1);
  const m2 = await s.integrity.seal(b2);
  await s.integrity.seal(b3);
  assert.equal(b1.format, BATCH_FORMAT);
  assert.deepEqual(await s.integrity.verifyBatch(b1, m1), { ok: true, problems: [] });
  assert.equal((await s.integrity.verifyChain({ logType: "audit", store: "audit-archive" })).ok, true);
  const changed = structuredClone(b1); changed.records[0].outcome = "failure";
  assert.deepEqual((await s.integrity.verifyBatch(changed, m1)).problems, ["digest_mismatch"]);
  const removed = structuredClone(b1); removed.records.pop();
  assert.deepEqual((await s.integrity.verifyBatch(removed, m1)).problems.sort(), ["count_mismatch", "digest_mismatch"]);
  assert.deepEqual((await s.integrity.verifyBatch(b1, { ...m1, count: 2, digest: s.integrity.digestOf(removed.records) })).problems, ["manifest_changed", "digest_mismatch"]);
  assert.ok((await s.integrity.verifyBatch(b2, { ...m2, signature: "0".repeat(64) })).problems.includes("bad_signature"));
  s.adapter._editManifests((list) => list.filter((m) => m.batchId !== m2.batchId));                     // remove the middle batch
  const chain = await s.integrity.verifyChain({ logType: "audit", store: "audit-archive" });
  assert.deepEqual(chain.problems.map((p) => p.problem).sort(), ["broken_link", "gap"]);
  assert.ok(s.alerts.filter((a) => a.name === "log-integrity-failed").length >= 4);
  await assert.rejects(createLogIntegrity({ adapter: s.adapter, secretStore: { read: async () => "short" }, alertSink: s.alertSink, clockSource: s.clockSource })
    .seal(b1), (e) => e.code === "weak_key");
  assert.equal(canonicalJson({ b: 1, a: [2, { d: 3, c: 4 }] }), '{"a":[2,{"c":4,"d":3}],"b":1}');
});

test("T15 a rotated file may be removed only once the central store holds it; the yearly review and added stores are flagged", async () => {
  const s = setup();
  const local = buildBatch({ logType: "app", store: "app-logs", records: [entry("a1", ago(1))] });
  const digest = s.integrity.digestOf(local.records);
  assert.equal(await s.integrity.shipped({ logType: "app", store: "app-logs", digest }), false);
  await s.integrity.seal(local);
  assert.equal(await s.integrity.shipped({ logType: "app", store: "app-logs", digest }), true);
  const p = plan();
  assert.deepEqual(p.reviewDue(T0), { due: false, reasons: [] });
  assert.deepEqual(p.reviewDue(new Date("2029-02-01T00:00:00.000Z")).reasons, ["over_a_year"]);
  const added = plan({ input: { logInventory: { ...INVENTORY, stores: INVENTORY.stores.map((x) => (x.store === "siem" ? { ...x, addedAt: "2028-03-01" } : x)) } } });
  assert.deepEqual(added.reviewDue(T0).reasons, ["store_added:siem"]);
  assert.deepEqual(plan({ input: { logInventory: INVENTORY.stores } }).reviewDue(T0).reasons, ["never_reviewed"]);
  const monitor = createLogMonitor({ alertSink: s.alertSink, clockSource: s.clockSource }, { maxDriftMs: 500 });
  await monitor.checkReview(added);
  assert.ok(s.alerts.some((a) => a.name === "log-review-due"));
});

// ---- T14, T16, T17 ---------------------------------------------------------------------------------------------------

test("T14 times are UTC with milliseconds; a host clock past the drift alerts; a TBD drift runs provisional", async () => {
  assert.equal(isUtcMillis("2028-06-01T00:00:00.000Z"), true);
  for (const bad of ["2028-06-01T00:00:00Z", "2028-06-01T05:30:00.000+05:30", "2028-06-01 00:00:00.000", "2028-13-01T00:00:00.000Z"]) assert.equal(isUtcMillis(bad), false, bad);
  assert.throws(() => buildBatch({ logType: "app", store: "app-logs", records: [entry("x", "2028-06-01T05:30:00+05:30")] }), (e) => e.code === "bad_timestamp");
  const s = setup();
  await s.auditRecorder.write({ actorId: "sec1", actorType: "staff", requestId: "q", sourceAddress: null, eventType: "config.change", outcome: "success",
    subjectId: null, resourceType: "log-retention", resourceId: "siem", purposeId: SECURITY });
  assert.ok(records(s).every((r) => isUtcMillis(r.at)));                                                // 13 writes them from clockSource
  const m = createLogMonitor({ alertSink: s.alertSink, clockSource: s.clockSource }, { maxDriftMs: 500 });
  const r = await m.checkClocks([{ host: "web-1", now: new Date(T0.getTime() + 200) }, { host: "web-2", now: new Date(T0.getTime() - 900) }]);
  assert.deepEqual(r.drifted, [{ host: "web-2", driftMs: 900 }]);
  assert.ok(s.alerts.some((a) => a.name === "log-clock-drift" && a.host === "web-2"));
  const p = createLogMonitor({ alertSink: s.alertSink, clockSource: s.clockSource });
  assert.deepEqual(p.provisional, [{ field: "maxDriftMs", value: PROVISIONAL_DRIFT_MS }]);
  await new Promise((r2) => setImmediate(r2));
  assert.ok(s.alerts.some((a) => a.name === "log-clock-drift-provisional"));
});

test("T16 key destruction counts as disposal only when the inventory records no backup or escrow copy of the key", () => {
  const keyed = (over) => ({ ...INVENTORY, stores: INVENTORY.stores.map((x) => (x.store === "audit-archive" ? { ...x, disposal: "key-destroy", ...over } : x)) });
  assert.deepEqual(codes(() => plan({ input: { logInventory: keyed({}) } })), ["key_copies"]);
  assert.deepEqual(codes(() => plan({ input: { logInventory: keyed({ keyCopies: "escrow" }) } })), ["key_copies"]);
  assert.equal(plan({ input: { logInventory: keyed({ keyCopies: "none" }) } }).store("audit-archive").disposal, "key-destroy");
});

test("T17 storage at 80 percent or unknown raises an alert; a failed log write alerts and logging continues", async () => {
  const s = setup();
  const m = createLogMonitor({ alertSink: s.alertSink, clockSource: s.clockSource }, { maxDriftMs: 500 });
  const r = await m.checkCapacity([{ store: "audit-db", usedBytes: 79, capacityBytes: 100 }, { store: "siem", usedBytes: 80, capacityBytes: 100 },
    { store: "app-logs", usedBytes: 5, capacityBytes: 0 }]);
  assert.deepEqual(r.high.map((h) => h.store), ["siem", "app-logs"]);
  assert.ok(s.alerts.some((a) => a.name === "log-storage-high" && a.store === "siem" && a.percent === 80));
  s.auditAdapter._setDown(true);                                                                         // 13's D2: reads buffer, others refuse
  const w = await s.auditRecorder.write({ actorId: "aud1", actorType: "staff", requestId: "q1", sourceAddress: null, eventType: "data.read",
    outcome: "success", subjectId: "u1", resourceType: "contact", resourceId: "u1", purposeId: SECURITY });
  assert.equal(w.status, "buffered");
  assert.ok(s.alerts.some((a) => a.name === "audit-write-failed"));
  s.auditAdapter._setDown(false);
  assert.equal((await s.auditRecorder.flush()).written, 1);
});

test("toHttp maps errors without leaking internals; loader errors carry every problem", () => {
  assert.deepEqual(toHttp(new LogRetentionError(403, "not_a_log_reader", "no")), { status: 403, body: { error: "not_a_log_reader", message: "no" } });
  assert.deepEqual(toHttp(new Error("db password=x")), { status: 500, body: { error: "internal_error", message: "Internal error" } });
  assert.equal(MINIMUM_DAYS, 365);
  try { plan({ input: { logInventory: { stores: [] } } }); } catch (e) { assert.ok(e.problems.length >= 2); }
});
