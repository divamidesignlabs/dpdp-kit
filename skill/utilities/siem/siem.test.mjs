// Control 16 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/siem/siem.test.mjs
// Records are written through the REAL auditRecorder (13) with its default options (D2 mixed, purposeId required); a
// test helper copies each inserted record into the outbox, as the database trigger in README.md does in the same
// transaction. Redaction is 08's REAL createRedactionFilter over 26's REAL secretStore, which also holds the batch
// signing key. The SIEM side is the REAL collector; 15's batch format and digest come from its REAL logretention.mjs.
// No network: the transport is an injected function.
// Host-tested: T01 (every source in 15's inventory reaches the SIEM or has an exception), the end-to-end half of T02
// and T06 (each service's records in the real SIEM within the agreed delay, mapped without dropping a field), T07's
// certificate, mutual TLS and plain TCP/UDP refusal on the real network path, T12 (SIEM store grants and its access
// log), T13 (retention and region against 15's register), T14 (hosted SIEM in recipientRegister with a contract),
// T15's breach hand-over to 30 (interview), T17's stopped real shipper, T21 (dated quarterly path test).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { EVENT_TYPES as AUDIT_EVENT_TYPES, CANONICAL_FIELDS as AUDIT_CANONICAL, LIST_FIELDS, OPTIONAL_FIELDS as AUDIT_OPTIONAL,
  createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createRedactionFilter } from "../ids/ids.mjs";
import { createMemoryProvider, createSecretStore } from "../secrets/secrets.mjs";
import { BATCH_FORMAT as RETENTION_BATCH_FORMAT, createLogIntegrity } from "../logretention/logretention.mjs";
import {
  ALERTS, BATCH_FORMAT, CANONICAL_FIELDS, DEFAULT_RULES, EVENT_TYPES, OPTIONAL_FIELDS, REQUEST_ID_PATTERN, SiemError,
  buildBatch, createAlertForwarder, createCollector, createDetector, createHttpsSender, createMemoryOutbox,
  createSiemShipper, toHttp, toLine, toSiemRecord,
} from "./siem.mjs";

const SECURITY = "security-monitoring";
const KEY_NAME = "siem-sender-key";
const KEY = "k".repeat(48);
const OTHER_KEY = "z".repeat(48);
const START = "2026-12-29T10:00:00.000Z";
const EMAIL = "Priya.Sharma@example.in";
const PHONE = "+91 98765 43210";
const TOKEN = "eyJhbGciOiJIUzI1NiJ9.secret-token-value";
const actor = { actorId: "u-1001", actorType: "user", requestId: "req-0001-abcd", sourceAddress: "10.0.0.1" };
const hashOf = (i) => `idhash-${i}-abcdefghijklmnop`;
const signinFailure = (i, address) => ({ eventType: "auth.signin", outcome: "failure", failureCategory: "unknown_account",
  actorId: "anonymous", actorType: "user", subjectId: null, resourceType: "account", resourceId: null, purposeId: SECURITY,
  requestId: `req-signin-${i}`, sourceAddress: address, identifierHash: hashOf(i) });

/** The database trigger of README.md, in memory: every inserted audit record is copied into the outbox. */
const withOutboxTrigger = (adapter, outbox) => ({
  ...adapter,
  async insert(tx, record) {
    const out = await adapter.insert(tx, record);
    await outbox.transaction((t) => outbox.enqueue(t, [{ kind: "audit", payload: record }]));
    return out;
  },
});

function setup({ capacity = 1000, shipper: shipperOptions = {}, collector: collectorOptions = {}, outboxCapacity } = {}) {
  const alerts = [];
  let time = Date.parse(START);
  const clockSource = { now: () => new Date(time) };
  const advance = (seconds) => { time += seconds * 1000; };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ [KEY_NAME]: KEY, "other-key": OTHER_KEY }), alertSink, clockSource,
    inventory: [KEY_NAME, "other-key"].map((name) => ({ name, purpose: "SIEM batch signing", owner: "security-lead", kind: "hmac-key",
      minBytes: 32, rotationDays: 90 })),
  });
  const redactionFilter = createRedactionFilter({ secretStore });
  const outbox = createMemoryOutbox({ capacity: outboxCapacity });
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: withOutboxTrigger(auditAdapter, outbox), clockSource, alertSink });   // defaults
  const collector = createCollector({ secretStore, redactionFilter, alertSink, clockSource },
    { senders: { api: { keyName: KEY_NAME }, worker: { keyName: KEY_NAME, maxGapSeconds: 60 } }, maxDriftMs: 1000, ...collectorOptions });
  const siem = { down: false, refuseAck: false, records: [], lines: [], batches: [] };
  const siemStore = {
    async send(batch) {
      if (siem.down) throw Object.assign(new Error("connect refused"), { code: "econnrefused" });
      siem.batches.push(batch);
      if (siem.refuseAck) return { acknowledged: false };
      const r = await collector.accept("api", batch);
      siem.records.push(...r.records);
      siem.lines.push(...r.lines);
      return { acknowledged: true };
    },
  };
  const shipper = createSiemShipper({ outbox, siemStore, secretStore, redactionFilter, alertSink, clockSource, auditRecorder },
    { source: "api", keyName: KEY_NAME, capacity, securityPurposeId: SECURITY, ...shipperOptions });
  const forwarder = createAlertForwarder({ alertSink, outbox, clockSource }, { source: "api" });
  return { alerts, clockSource, advance, alertSink, secretStore, redactionFilter, outbox, auditAdapter, auditRecorder, collector,
    siem, siemStore, shipper, forwarder, named: (n) => alerts.filter((a) => a.name === n) };
}
const enqueue = (outbox, kind, payload) => outbox.transaction((tx) => outbox.enqueue(tx, [{ kind, payload }]));
const auditPayload = (over = {}) => ({ eventId: "e-1", eventType: "data.read", outcome: "success", actorId: "u-1", actorType: "user",
  subjectId: "u-1", resourceType: "contact", resourceId: "u-1", purposeId: "account", requestId: "req-0001-abcd", sourceAddress: null,
  at: START, ...over });

// ---- Format and scope ---------------------------------------------------------------------------------------------

test("T02 a sign-in failure, an access denial and an audit-trail change arrive with every canonical field, one JSON line each", async () => {
  const s = setup();
  await s.auditRecorder.write(signinFailure(1, "10.0.0.9"));
  await s.auditRecorder.write({ ...actor, eventType: "authz.denied", outcome: "denied", failureCategory: "no_permission", subjectId: "u-2002",
    resourceType: "contact", resourceId: "u-2002", purposeId: SECURITY });
  await s.auditRecorder.write({ ...actor, eventType: "data.update", outcome: "success", subjectId: "u-1001", resourceType: "contact",
    resourceId: "u-1001", purposeId: "account", changedFields: ["phone"] });
  s.forwarder.raise("audit-write-failed", { reason: "store_unavailable" });                  // R01: the alert stream too
  await s.forwarder.flush();
  const r = await s.shipper.drain();
  assert.equal(r.sent, 4);
  const audit = s.siem.records.filter((x) => x.kind === "audit");
  assert.deepEqual(audit.map((x) => x.eventType), ["auth.signin", "authz.denied", "data.update"]);
  const stored = s.auditAdapter.records();
  for (const [i, rec] of audit.entries()) {
    for (const f of CANONICAL_FIELDS) assert.ok(f in rec, `${f} missing`);
    assert.equal(rec.eventId, stored[i].eventId);
    assert.equal(rec.schema, "dpdp-kit.siem/1");
    assert.equal(rec.source, "api");
  }
  assert.equal(audit[0].identifierHash, hashOf(1));
  assert.deepEqual(audit[2].changedFields, ["phone"]);
  assert.equal(s.siem.records.find((x) => x.kind === "alert").name, "audit-write-failed");
  assert.equal(s.siem.lines.length, 4);
  for (const line of s.siem.lines) { assert.ok(!line.includes("\n")); JSON.parse(line); }
  assert.equal((await s.outbox.transaction((tx) => s.outbox.stats(tx))).pending, 0);
});

test("T02 the closed event list and canonical fields match 13's exactly", () => {
  assert.deepEqual([...EVENT_TYPES], [...AUDIT_EVENT_TYPES]);
  assert.deepEqual([...CANONICAL_FIELDS], [...AUDIT_CANONICAL]);
  assert.deepEqual(new Set(OPTIONAL_FIELDS), new Set([...AUDIT_OPTIONAL, ...LIST_FIELDS]));
});

test("T03 at comes from clockSource: the record keeps 13's time, alerts and batches take the shipper's clock", async () => {
  const s = setup();
  await s.auditRecorder.write({ ...actor, eventType: "data.read", outcome: "success", subjectId: "u-1001", resourceType: "contact",
    resourceId: "u-1001", purposeId: "account" });
  s.advance(5);
  s.forwarder.raise("secret-rotation-due", { count: 1 });
  await s.forwarder.flush();
  s.advance(5);
  await s.shipper.drain();
  assert.equal(s.siem.records.find((x) => x.kind === "audit").at, START);
  assert.equal(s.siem.records.find((x) => x.kind === "alert").at, "2026-12-29T10:00:05.000Z");
  for (const b of s.siem.batches) assert.equal(b.createdAt, "2026-12-29T10:00:10.000Z");
});

test("T04 a request ID with a line break, quotes, 500 characters or a 13-valid but non-matching form is replaced; no extra record", async () => {
  const s = setup();
  const bad = ["abc\ndef-forged", 'req"injected"', "r".repeat(500)];
  for (const [i, requestId] of bad.entries()) await enqueue(s.outbox, "audit", auditPayload({ eventId: `e-${i}`, requestId }));
  await s.auditRecorder.write({ ...actor, requestId: "trace:abc.def", eventType: "data.read", outcome: "success", subjectId: "u-1001",
    resourceType: "contact", resourceId: "u-1001", purposeId: "account" });                  // 13 accepts it; 16's pattern does not
  await s.auditRecorder.write({ ...actor, eventType: "data.read", outcome: "success", subjectId: "u-1001", resourceType: "contact",
    resourceId: "u-1001", purposeId: "account" });
  await s.shipper.drain();
  assert.equal(s.siem.records.length, 5);
  assert.equal(s.siem.lines.length, 5);
  for (const r of s.siem.records.slice(0, 4)) {
    assert.ok(REQUEST_ID_PATTERN.test(r.requestId));
    assert.equal(r.requestIdReplaced, true);
  }
  assert.equal(s.siem.records[4].requestId, actor.requestId);
  assert.equal(s.siem.records[4].requestIdReplaced, undefined);
  assert.ok(!s.siem.lines.join("\n").includes("forged") && !s.siem.lines.join("\n").includes("injected"));
});

test("T05 line breaks, DEL, C1 controls and U+2028/U+2029 in any value cannot start, split or hide a record", async () => {
  const s = setup();
  s.forwarder.raise("probe-alert", { note: "a\nb\r\u2028c\u2029d\u0085e\u007ff\u001b[2J" });
  await s.forwarder.flush();
  await enqueue(s.outbox, "audit", auditPayload({ eventId: "e-ua", userAgent: "Mozilla\u2028{\"forged\":1}\n" }));
  await s.shipper.drain();
  assert.equal(s.siem.lines.length, 2);
  for (const line of s.siem.lines) {
    assert.ok(!/[\n\r\u2028\u2029\u0085\u007f\u001b]/.test(line), line);
    assert.equal(typeof JSON.parse(line), "object");
  }
  assert.equal(JSON.parse(s.siem.lines[0]).details.note, "a\nb\r\u2028c\u2029d\u0085e\u007ff\u001b[2J");   // value kept, encoded
  assert.equal(toLine({ v: "x\u2028y" }), '{"v":"x\\u2028y"}');
});

// ---- Content protection -------------------------------------------------------------------------------------------

test("T06 tokens, passwords, OTPs, emails, phone and Aadhaar numbers are removed at the source and again at the collector", async () => {
  const s = setup();
  s.forwarder.raise("probe-alert", { token: TOKEN, password: "hunter2-secret", otp: "482913", contact: `${EMAIL} / ${PHONE}`,
    key: KEY, nested: { email: EMAIL }, note: "kyc 2341 2341 2346" });                       // 08's one filter masks Aadhaar too
  await s.forwarder.flush();
  await s.auditRecorder.write({ ...actor, userAgent: `curl ${EMAIL}`, eventType: "data.read", outcome: "success", subjectId: "u-1001",
    resourceType: "contact", resourceId: "u-1001", purposeId: "account" });                  // 13 without a redactionFilter keeps it
  await enqueue(s.outbox, "audit", auditPayload({ eventId: "e-phone", subjectId: "9876543210" }));   // a phone number used as an ID
  await s.shipper.drain();
  const all = s.siem.lines.join("\n");
  for (const v of [TOKEN, "hunter2-secret", "482913", EMAIL, "98765 43210", "9876543210", KEY, "2341 2341 2346"]) assert.ok(!all.includes(v), v);
  assert.equal(s.siem.records.length, 3);
  assert.ok(s.named(ALERTS.redactionHit).some((a) => a.side === "source"));
  // A sender that skipped redaction: the collector removes the value and alerts.
  const records = [toSiemRecord({ id: 9, kind: "alert", payload: { alertId: "a-9", name: "probe", at: START, details: {} } },
    { source: "api", redactionFilter: { clean: (o) => o, text: (t) => t } }).record];
  records[0].details = { contact: EMAIL };
  const out = await s.collector.accept("api", buildBatch({ logType: "alert", store: "siem", source: "api", batchId: "b-raw",
    createdAt: START, records }, KEY, KEY_NAME));
  assert.ok(!out.lines[0].includes(EMAIL));
  assert.ok(s.named(ALERTS.redactionHit).some((a) => a.side === "collector" && a.count === 1));
});

// ---- Transport and delivery ---------------------------------------------------------------------------------------

test("T07 the HTTPS sender refuses http: and other schemes, follows no redirect, and treats a non-2xx answer as not delivered", async () => {
  const calls = [];
  const fetch = async (url, init) => { calls.push({ url, init }); return { ok: calls.length === 1, status: calls.length === 1 ? 202 : 503 }; };
  for (const url of ["http://siem.internal/ingest", "ftp://siem.internal/x", "ws://siem.internal/x"])
    assert.throws(() => createHttpsSender({ fetch }, { url }), /https/);
  const sender = createHttpsSender({ fetch }, { url: "https://siem.internal/ingest", headers: { "content-type": "text/plain" } });
  assert.deepEqual(await sender.send({ batchId: "b-1" }), { acknowledged: true });
  assert.equal(calls[0].url, "https://siem.internal/ingest");
  assert.equal(calls[0].init.method, "POST");
  assert.equal(calls[0].init.redirect, "error");
  assert.equal(calls[0].init.headers["content-type"], "application/json");
  assert.deepEqual(JSON.parse(calls[0].init.body), { batchId: "b-1" });
  await assert.rejects(sender.send({ batchId: "b-2" }), (e) => e instanceof SiemError && e.code === "collector_503");
});

test("T08 the collector accepts only listed senders; an unlisted one is refused with 403 and alerted", async () => {
  const s = setup();
  const batch = buildBatch({ logType: "alert", store: "siem", source: "intruder", batchId: "b-x", createdAt: START,
    records: [{ schema: "dpdp-kit.siem/1", kind: "alert", source: "intruder", outboxId: "1", alertId: "a-1", name: "x", at: START, details: {} }] },
  KEY, KEY_NAME);
  for (const sender of ["intruder", "__proto__", "constructor", ""])
    await assert.rejects(s.collector.accept(sender, batch), (e) => e.status === 403 && e.code === "sender_not_listed");
  assert.equal(s.named(ALERTS.senderRefused).length, 4);
  assert.equal(toHttp(new SiemError(403, "sender_not_listed", "x")).status, 403);
});

test("T09 with the SIEM down for an hour, records stay in the buffer with back-off, the 80% alert fires, and all arrive after recovery", async () => {
  const s = setup({ capacity: 10 });
  s.siem.down = true;
  for (let i = 0; i < 8; i += 1)
    await s.auditRecorder.write({ ...actor, eventType: "data.read", outcome: "success", subjectId: `u-${i}`, resourceType: "contact",
      resourceId: `u-${i}`, purposeId: "account" });
  const first = await s.shipper.ship();
  assert.equal(first.failed, 8);
  const rows = s.outbox._rows();
  assert.equal(rows.length, 8);
  assert.ok(rows.every((r) => r.attempts === 1 && r.nextAttemptAt === "2026-12-29T10:00:01.000Z"));
  assert.equal((await s.shipper.ship()).sent, 0);                                            // not due yet: back-off
  assert.equal(s.named(ALERTS.bufferHigh).length, 1);
  for (let m = 0; m < 60; m += 1) { s.advance(60); await s.shipper.ship(); }
  assert.ok(s.outbox._rows().filter((r) => r.kind === "audit").every((r) => r.attempts > 1));
  assert.equal(s.siem.batches.length, 0);                                                     // nothing reached the SIEM
  s.siem.down = false;
  s.advance(300);
  await s.shipper.drain();
  const reads = s.siem.records.filter((r) => r.eventType === "data.read");
  assert.deepEqual(reads.map((r) => r.subjectId), [0, 1, 2, 3, 4, 5, 6, 7].map((i) => `u-${i}`));
  assert.equal(s.outbox._rows().length, 0);
  assert.equal(s.shipper.health().consecutiveFailures, 0);
});

test("T09 a batch the SIEM does not acknowledge, or a shipper that dies after claiming, is sent again, never lost", async () => {
  const s = setup({ shipper: { leaseSeconds: 30 } });
  await enqueue(s.outbox, "audit", auditPayload());
  s.siem.refuseAck = true;
  assert.equal((await s.shipper.ship()).failed, 1);
  s.siem.refuseAck = false;
  await s.outbox.transaction((tx) => s.outbox.claim(tx, { limit: 10, now: "2026-12-29T10:00:05.000Z", leaseUntil: "2026-12-29T10:00:35.000Z" }));
  s.advance(10);
  assert.equal((await s.shipper.ship()).sent, 0);                                            // still leased by the dead shipper
  s.advance(30);
  assert.equal((await s.shipper.ship()).sent, 1);
  assert.equal(s.siem.records.length, 1);
});

test("T10 a full alert buffer or a failed outbox write is counted and alerted; an unforwardable record is kept and alerted", async () => {
  const s = setup({ outboxCapacity: 2 });
  for (const n of ["a-one", "a-two", "a-three"]) s.forwarder.raise(n, {});
  await s.forwarder.flush();
  assert.equal(s.forwarder.drops(), 1);
  assert.deepEqual(s.named(ALERTS.dropped).map((a) => a.reason), ["buffer_full"]);
  s.outbox._setDown(true);
  s.forwarder.raise("a-four", {});
  await s.forwarder.flush();
  s.outbox._setDown(false);
  assert.equal(s.forwarder.drops(), 2);
  assert.equal(s.named(ALERTS.dropped)[1].reason, "outbox_unavailable");
  assert.ok(s.alerts.some((a) => a.name === "a-three") && s.alerts.some((a) => a.name === "a-four"));   // the host sink still got them
  const t = setup();
  await enqueue(t.outbox, "audit", auditPayload({ eventType: "made.up" }));
  await enqueue(t.outbox, "audit", auditPayload({ eventId: "e-ok" }));
  const r = await t.shipper.drain();
  assert.equal(r.sent, 1);
  const kept = t.outbox._rows();
  assert.equal(kept.length, 1);
  assert.equal(kept[0].deadReason, "record_invalid");
  assert.deepEqual(t.named(ALERTS.deadLettered).map((a) => a.count), [1]);
  assert.equal(t.shipper.health().dead, 1);
});

test("T10 an alert raised inside an open transaction on the same outbox connection does not deadlock (rule 9)", async () => {
  const s = setup();
  const outcome = await Promise.race([
    s.outbox.transaction(async (tx) => {
      await s.forwarder.raise("raised-inside-tx", {});                                       // 13 awaits raise inside write(tx, ...)
      await s.outbox.enqueue(tx, [{ kind: "audit", payload: auditPayload() }]);
      return "done";
    }),
    new Promise((resolve) => setTimeout(() => resolve("deadlock"), 500)),
  ]);
  assert.equal(outcome, "done");
  await s.forwarder.flush();
  assert.equal(s.outbox._rows().length, 2);
  // The real recorder with the forwarder as its alertSink: a store failure alert reaches the outbox too.
  const auditAdapter = createAuditAdapter();
  const recorder = createAuditRecorder({ adapter: auditAdapter, clockSource: s.clockSource, alertSink: s.forwarder });
  auditAdapter._setDown(true);
  await assert.rejects(recorder.write({ ...actor, eventType: "data.update", outcome: "success", subjectId: "u-1001", resourceType: "contact",
    resourceId: "u-1001", purposeId: "account", changedFields: ["phone"] }));
  await s.forwarder.flush();
  assert.ok(s.outbox._rows().some((r) => r.kind === "alert" && r.payload.name === "audit-write-failed"));
});

test("T11 a D6-listed admin action is refused (503) while the buffer is full, during an outage past the D8 time, or when unsure", async () => {
  const s = setup({ capacity: 2, shipper: { failClosedActions: ["role:assign"] } });
  await s.shipper.guard("role:assign");
  for (let i = 0; i < 2; i += 1) await enqueue(s.outbox, "audit", auditPayload({ eventId: `e-${i}` }));
  await assert.rejects(s.shipper.guard("role:assign"), (e) => toHttp(e).status === 503 && toHttp(e).body.error === "logging_unavailable");
  await s.shipper.guard("profile:update");                                                  // not listed: goes on
  assert.equal(s.named(ALERTS.bufferFull).length, 1);
  const o = setup({ shipper: { failClosedActions: ["role:assign"] } });
  o.siem.down = true;
  await enqueue(o.outbox, "audit", auditPayload());
  await o.shipper.ship();
  await o.shipper.guard("role:assign");                                                      // failing, but not yet past 5 min
  o.advance(301);
  await o.shipper.ship();
  await assert.rejects(o.shipper.guard("role:assign"), (e) => e.status === 503);
  const d = setup({ shipper: { failClosedActions: ["role:assign"] } });
  d.outbox._setDown(true);
  await assert.rejects(d.shipper.guard("role:assign"), (e) => e.status === 503);            // outbox unreadable: fail closed
});

// ---- Detection ----------------------------------------------------------------------------------------------------

const OWNERS = Object.fromEntries(DEFAULT_RULES.map((r) => [r.id, { owner: "security-on-call", response: `runbook/${r.id}` }]));

test("T15 each rule carries its owner; repeated sign-in failures fire to that owner; a rule with no owner is provisional and alerted", async () => {
  const s = setup();
  for (let i = 0; i < 10; i += 1) await s.auditRecorder.write({ ...signinFailure(1, "10.0.0.9"), requestId: `req-burst-${i}` });
  await s.shipper.drain();
  const detector = createDetector({ alertSink: s.alertSink }, { owners: OWNERS });
  assert.equal(detector.provisional, false);
  const fired = await detector.evaluate(s.siem.records, { now: s.clockSource.now() });
  const burst = fired.find((f) => f.ruleId === "signin-failures-burst");
  assert.equal(burst.owner, "security-on-call");
  assert.equal(burst.count, 10);
  assert.ok(s.named(ALERTS.detection).some((a) => a.ruleId === "signin-failures-burst" && a.owner === "security-on-call"));
  const nine = await detector.evaluate(s.siem.records.slice(1), { now: s.clockSource.now() });
  assert.ok(!nine.some((f) => f.ruleId === "signin-failures-burst"));
  const { "staff-lock": _, ...partial } = OWNERS;
  const p = createDetector({ alertSink: s.alertSink }, { owners: partial });
  assert.equal(p.provisional, true);
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(s.named(ALERTS.ownerMissing).at(-1).ruleIds, ["staff-lock"]);
  assert.throws(() => createDetector({ alertSink: s.alertSink }, { overrides: { "access-denials": { count: 0 } } }), /positive/);
  assert.throws(() => createDetector({ alertSink: s.alertSink }, { owners: { "no-such-rule": OWNERS["staff-lock"] } }), /no rule/);
});

test("T16 every conventions default fires once, including both credential-stuffing signals, and not one below its threshold", async () => {
  const s = setup();
  const w = (e) => s.auditRecorder.write(e);
  const svc = { actorId: "svc-ratelimit", actorType: "service", requestId: null, sourceAddress: null };
  for (let i = 0; i < 20; i += 1) await w({ ...actor, eventType: "authz.denied", outcome: "denied", failureCategory: "no_permission",
    subjectId: null, resourceType: "contact", resourceId: null, purposeId: SECURITY });
  for (let i = 0; i < 19; i += 1) await w({ ...actor, actorId: "u-near", eventType: "authz.denied", outcome: "denied",
    failureCategory: "no_permission", subjectId: null, resourceType: "contact", resourceId: null, purposeId: SECURITY });
  await w({ ...actor, eventType: "token.reuse", outcome: "denied", failureCategory: "token_refused", subjectId: "u-1001",
    resourceType: "refresh-token", resourceId: "rt-1", purposeId: SECURITY });
  await w({ ...svc, eventType: "auth.lock", outcome: "success", subjectId: "staff-7", resourceType: "account", resourceId: "staff-7", purposeId: SECURITY });
  await w({ ...svc, eventType: "auth.lock", outcome: "success", subjectId: "u-5", resourceType: "account", resourceId: "u-5", purposeId: SECURITY });
  await w({ ...actor, actorId: "staff-9", actorType: "staff", eventType: "data.export", outcome: "success", subjectId: null,
    resourceType: "contact", resourceId: null, purposeId: "support", rowCount: 400, exportManifestId: "m-1" });
  await w({ ...actor, actorId: "staff-8", actorType: "staff", eventType: "data.export", outcome: "success", subjectId: null,
    resourceType: "contact", resourceId: null, purposeId: "support", rowCount: 290, exportManifestId: "m-2" });
  await w({ ...actor, actorId: "staff-1", actorType: "staff", eventType: "config.change", outcome: "success", subjectId: null,
    resourceType: "logging", resourceId: "shipper", purposeId: SECURITY, changedFields: ["level"] });
  await w({ ...svc, actorId: "siem-shipper", eventType: "log.pipeline.gap", outcome: "failure", failureCategory: "delivery_failed",
    subjectId: null, resourceType: "log-pipeline", resourceId: "api", purposeId: SECURITY });
  for (let i = 0; i < 50; i += 1) await w({ ...signinFailure(100 + i, "203.0.113.5"), requestId: `req-stuff-a-${i}` });
  for (let i = 0; i < 49; i += 1) await w({ ...signinFailure(300 + i, "203.0.113.6"), requestId: `req-stuff-b-${i}` });
  for (let i = 0; i < 10; i += 1) await w({ ...signinFailure(7, `198.51.100.${i}`), requestId: `req-stuff-c-${i}` });
  for (let i = 0; i < 9; i += 1) await w({ ...signinFailure(8, `198.51.100.${i}`), requestId: `req-stuff-d-${i}` });
  for (let i = 0; i < 50; i += 1) await w({ ...signinFailure(500 + (i % 5), "203.0.113.7"), requestId: `req-stuff-e-${i}` });   // 50 failures, 5 identifiers
  await s.shipper.drain({ maxBatches: 10 });
  const detector = createDetector({ alertSink: s.alertSink }, { owners: OWNERS });
  const fired = await detector.evaluate(s.siem.records, { now: s.clockSource.now(), baselines: { "staff-9": 100, "staff-8": 100 },
    isStaffAccount: (id) => id.startsWith("staff-") });
  const byRule = (id) => fired.filter((f) => f.ruleId === id);
  assert.deepEqual(byRule("access-denials").map((f) => f.group), ["u-1001"]);
  assert.equal(byRule("refresh-token-reuse").length, 1);
  assert.deepEqual(byRule("staff-lock").map((f) => f.group), ["staff-7"]);
  assert.deepEqual(byRule("bulk-export").map((f) => f.group), ["staff-9"]);
  assert.equal(byRule("logging-config-change").length, 1);
  assert.equal(byRule("pipeline-gap").length, 1);
  assert.deepEqual(byRule("stuffing-by-address").map((f) => f.group), ["203.0.113.5"]);
  assert.deepEqual(byRule("stuffing-by-identifier").map((f) => f.group), [hashOf(7)]);
  for (const id of DEFAULT_RULES.map((r) => r.id).filter((x) => x !== "signin-failures-burst")) assert.ok(byRule(id).length, id);
  s.advance(16 * 60);                                                                        // outside every short window
  const later = await detector.evaluate(s.siem.records, { now: s.clockSource.now(), baselines: { "staff-9": 100 } });
  assert.deepEqual(later.map((f) => f.ruleId), ["bulk-export"]);                           // the 24 h window still holds it
});

// ---- Pipeline health ----------------------------------------------------------------------------------------------

test("T17 a source silent for twice its normal gap, or 5 minutes, raises one alert per silence and clears when it sends", async () => {
  const s = setup();
  s.advance(121);
  assert.deepEqual(await s.collector.checkSilence(), ["worker"]);                           // maxGapSeconds 60: silent after 120 s
  assert.deepEqual(await s.collector.checkSilence(), ["worker"]);
  assert.equal(s.named(ALERTS.silent).length, 1);
  s.advance(180);
  assert.deepEqual(await s.collector.checkSilence(), ["api", "worker"]);                    // default 300 s
  assert.deepEqual(s.named(ALERTS.silent).map((a) => a.source), ["worker", "api"]);
  await enqueue(s.outbox, "audit", auditPayload());
  await s.shipper.drain();
  assert.deepEqual(await s.collector.checkSilence(), ["worker"]);
  assert.equal(s.named(ALERTS.silent).length, 2);
});

test("T18 repeated delivery failure alerts and writes one log.pipeline.gap; logging disabled is a config.change and an alert", async () => {
  const s = setup({ shipper: { failAlertAfter: 3, maxBackoffSeconds: 1 } });
  s.siem.down = true;
  await enqueue(s.outbox, "audit", auditPayload());
  for (let i = 0; i < 2; i += 1) { await s.shipper.ship(); s.advance(2); }
  assert.equal(s.named(ALERTS.deliveryFailed).length, 0);
  await s.shipper.ship();
  assert.equal(s.named(ALERTS.deliveryFailed).length, 1);
  assert.equal(s.named(ALERTS.deliveryFailed)[0].consecutiveFailures, 3);
  for (let i = 0; i < 160; i += 1) { s.advance(2); await s.shipper.ship(); }
  const gaps = s.auditAdapter.records().filter((r) => r.eventType === "log.pipeline.gap");
  assert.equal(gaps.length, 1);
  assert.equal(gaps[0].actorType, "service");
  assert.equal(gaps[0].purposeId, SECURITY);
  assert.equal(gaps[0].resourceId, "api");
  s.siem.down = false;
  s.advance(5);
  await s.shipper.drain();
  assert.ok(s.siem.records.some((r) => r.eventType === "log.pipeline.gap"));               // the gap itself reaches the SIEM

  const admin = { actorId: "staff-1", actorType: "staff", requestId: "req-stop-0001", sourceAddress: "10.0.0.2" };
  await s.shipper.stop({ ...admin, email: EMAIL, eventType: "data.delete" });                // extra keys are ignored, never spread
  assert.deepEqual(await s.shipper.ship(), { sent: 0, stopped: true });
  const change = s.auditAdapter.records().find((r) => r.eventType === "config.change");
  assert.equal(change.resourceType, "logging");
  assert.equal(change.actorId, "staff-1");
  assert.equal(s.named(ALERTS.disabled).length, 1);
  await s.shipper.start(admin);
  await s.shipper.drain();
  const fired = await createDetector({ alertSink: s.alertSink }, { owners: OWNERS }).evaluate(s.siem.records, { now: s.clockSource.now() });
  assert.ok(fired.some((f) => f.ruleId === "logging-config-change"));
  s.auditAdapter._setDown(true);
  await assert.rejects(s.shipper.stop(admin), (e) => e.status === 503);
  assert.equal(s.shipper.health().stopped, false);                                           // not stopped without its record
});

test("T19 a batch whose clock is off by more than the drift limit raises clock drift; a TBD limit runs provisional with an alert", async () => {
  const s = setup({ collector: { maxDriftMs: 500 } });
  const rec = toSiemRecord({ id: 1, kind: "audit", payload: auditPayload() }, { source: "api", redactionFilter: s.redactionFilter }).record;
  const batch = (createdAt, id) => buildBatch({ logType: "audit", store: "siem", source: "api", batchId: id, createdAt, records: [rec] }, KEY, KEY_NAME);
  await s.collector.accept("api", batch("2026-12-29T10:00:00.400Z", "b-1"));
  assert.equal(s.named(ALERTS.drift).length, 0);
  await s.collector.accept("api", batch("2026-12-29T09:59:58.000Z", "b-2"));
  assert.deepEqual(s.named(ALERTS.drift).map((a) => a.driftMs), [2000]);
  const t = setup({ collector: { maxDriftMs: "TBD — owner" } });
  assert.equal(t.collector.provisional, true);
  await new Promise((r) => setImmediate(r));
  assert.equal(t.named(ALERTS.driftProvisional).length, 1);
  assert.throws(() => setup({ collector: { maxDriftMs: 0 } }), /maxDriftMs/);
});

test("T20 a forged or changed batch is refused (400) and alerted; the batch is 15's format and digest", async () => {
  const s = setup();
  await enqueue(s.outbox, "audit", auditPayload());
  await s.shipper.drain();
  const good = s.siem.batches[0];
  const refused = async (batch, sender, reason) => {
    await assert.rejects(s.collector.accept(sender, batch), (e) => e.status === 400 && e.code === "batch_forged");
    assert.equal(s.named(ALERTS.forged).at(-1).reason, reason);
  };
  const changed = structuredClone(good);
  changed.records[0].actorId = "u-someone-else";
  await refused(changed, "api", "digest_mismatch");
  const added = structuredClone(good);
  added.records.push({ ...added.records[0], eventId: "e-forged" });
  added.count = 2;
  added.digest = buildBatch({ ...added, records: added.records }, OTHER_KEY, "x").digest;
  await refused(added, "api", "bad_signature");
  await refused(buildBatch({ ...good, batchId: "b-other" }, OTHER_KEY, "other-key"), "api", "bad_signature");
  await refused(good, "worker", "source_mismatch");
  const extra = structuredClone(good.records);
  extra[0].email = EMAIL;
  await refused(buildBatch({ ...good, batchId: "b-extra", records: extra }, KEY, KEY_NAME), "api", "bad_record");
  assert.equal((await s.collector.accept("api", good)).accepted, 1);                         // the real one still passes
  assert.equal(good.format, RETENTION_BATCH_FORMAT);
  assert.equal(BATCH_FORMAT, RETENTION_BATCH_FORMAT);
  const integrity = createLogIntegrity({ adapter: {}, secretStore: s.secretStore, alertSink: s.alertSink, clockSource: s.clockSource });
  assert.equal(integrity.digestOf(good.records), good.digest);
});

test("T09 start-up refuses a shipper with no capacity, purpose or key name, and a collector with no senders", () => {
  const s = setup();
  const deps = { outbox: s.outbox, siemStore: s.siemStore, secretStore: s.secretStore, redactionFilter: s.redactionFilter,
    alertSink: s.alertSink, clockSource: s.clockSource, auditRecorder: s.auditRecorder };
  assert.throws(() => createSiemShipper(deps, { source: "api", keyName: KEY_NAME, securityPurposeId: SECURITY }), /capacity/);
  assert.throws(() => createSiemShipper(deps, { source: "api", keyName: KEY_NAME, capacity: 10 }), /securityPurposeId/);
  assert.throws(() => createSiemShipper(deps, { source: "api", capacity: 10, securityPurposeId: SECURITY }), /keyName/);
  assert.throws(() => createSiemShipper({ ...deps, outbox: undefined }, { source: "api", keyName: KEY_NAME, capacity: 10, securityPurposeId: SECURITY }), /outbox/);
  assert.throws(() => createCollector({ secretStore: s.secretStore, redactionFilter: s.redactionFilter, alertSink: s.alertSink,
    clockSource: s.clockSource }, { senders: {} }), /senders/);
});

// The README's SQLite outbox and trigger against 13's SQLite table, both taken from the READMEs as written.
const sqlBlockAfter = (file, heading) => {
  const text = readFileSync(new URL(file, import.meta.url), "utf8");
  const from = text.indexOf(heading);
  assert.ok(from >= 0, `${heading} in ${file}`);
  return /```sql\n([\s\S]*?)```/.exec(text.slice(from))[1];
};
test("T02 the README's SQLite trigger fits 13's SQLite table: every NEW column exists, and every field reaches the outbox", async () => {
  const auditDdl = sqlBlockAfter("../audit/README.md", "## Table (SQLite)");
  const siemDdl = sqlBlockAfter("./README.md", "SQLite. 13's SQLite table");
  const table = /CREATE TABLE IF NOT EXISTS audit_records \(([\s\S]*?)\n\);/.exec(auditDdl)[1].replace(/--[^\n]*/g, "");
  const columns = new Set([...table.matchAll(/(?:^|,)\s*([a-z_]+)\s+(?:INTEGER|TEXT)/g)].map((m) => m[1]));
  const used = [...siemDdl.matchAll(/NEW\.([a-z_]+)/g)].map((m) => m[1]);
  assert.ok(used.length >= 12);
  assert.deepEqual(used.filter((c) => !columns.has(c)), []);                // SQLite refuses a trigger naming a missing column
  let sqlite;
  try { sqlite = await import("node:sqlite"); } catch { return; }            // older runtimes: the column check above only
  const db = new sqlite.DatabaseSync(":memory:");
  db.exec(auditDdl);
  db.exec(siemDdl);
  const insert = db.prepare(`INSERT INTO audit_records (event_id, event_type, outcome, actor_id, actor_type, subject_id, resource_type,
    resource_id, purpose_id, request_id, source_address, at, rights_request_id, details) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  // 13's README adapter: rights_request_id in its column, the other optional fields in details.
  insert.run("e1", "data.export", "success", "u1", "user", "u1", "account", null, "rights", "req-1", "203.0.113.9", "2026-12-30T10:00:00.000Z",
    "rr-1", JSON.stringify({ rowCount: 3, dataClasses: ["contact.email"] }));
  // An adapter from before the column: rightsRequestId inside details.
  insert.run("e2", "data.erase", "success", "svc-erasure", "service", "u2", "account", null, "rights", "req-2", null, "2026-12-30T10:00:01.000Z",
    null, JSON.stringify({ rightsRequestId: "rr-2" }));
  const rows = db.prepare("SELECT kind, payload FROM siem_outbox ORDER BY id").all();
  assert.deepEqual(rows.map((r) => r.kind), ["audit", "audit"]);
  const [a, b] = rows.map((r) => JSON.parse(r.payload));
  assert.deepEqual([a.eventId, a.eventType, a.actorId, a.subjectId, a.requestId, a.sourceAddress, a.at, a.rightsRequestId, a.rowCount, a.dataClasses],
    ["e1", "data.export", "u1", "u1", "req-1", "203.0.113.9", "2026-12-30T10:00:00.000Z", "rr-1", 3, ["contact.email"]]);
  assert.deepEqual([b.eventId, b.actorType, b.rightsRequestId], ["e2", "service", "rr-2"]);
  db.close();
});

test("T09 one shipper over two outboxes (13's audit outbox and the alert outbox): each arrives in order, none lost, ids never collide", async () => {
  const s = setup({ shipper: { batchSize: 3 } });
  const alertOutbox = createMemoryOutbox();
  const forwarder = createAlertForwarder({ alertSink: s.alertSink, outbox: alertOutbox, clockSource: s.clockSource }, { source: "api" });
  const shipper = createSiemShipper({ outboxes: [s.outbox, alertOutbox], siemStore: s.siemStore, secretStore: s.secretStore,
    redactionFilter: s.redactionFilter, alertSink: s.alertSink, clockSource: s.clockSource, auditRecorder: s.auditRecorder },
  { source: "api", keyName: KEY_NAME, capacity: 1000, securityPurposeId: SECURITY, batchSize: 3 });
  for (let i = 0; i < 5; i += 1) {
    await s.auditRecorder.write({ ...actor, eventType: "data.read", outcome: "success", subjectId: `u-${i}`, resourceType: "contact",
      resourceId: `u-${i}`, purposeId: "account" });
    forwarder.raise(`alert-${i}`, { n: i });
  }
  await forwarder.flush();
  s.siem.down = true;                                                         // the first round fails in both: kept for later
  const failed = await shipper.ship();
  assert.equal(failed.failed, 6);                                             // 3 from each outbox, batchSize per outbox
  s.siem.down = false;
  s.advance(600);
  await shipper.drain();
  assert.deepEqual(s.siem.records.filter((r) => r.kind === "audit").map((r) => r.subjectId), [0, 1, 2, 3, 4].map((i) => `u-${i}`));
  assert.deepEqual(s.siem.records.filter((r) => r.kind === "alert").map((r) => r.name), [0, 1, 2, 3, 4].map((i) => `alert-${i}`));
  assert.equal(new Set(s.siem.records.map((r) => r.outboxId)).size, 10);       // "0:1" and "1:1" are different records
  assert.ok(s.siem.records.every((r) => /^[01]:\d+$/.test(r.outboxId)));
  assert.deepEqual([s.outbox._rows().length, alertOutbox._rows().length], [0, 0]);
  assert.deepEqual(shipper.health().pending, 0);
  // One outbox: the plain id, as before; both forms at once are refused.
  await enqueue(s.outbox, "audit", auditPayload({ eventId: "e-single" }));
  await s.shipper.drain();
  assert.match(s.siem.records.at(-1).outboxId, /^\d+$/);
  assert.throws(() => createSiemShipper({ outbox: s.outbox, outboxes: [alertOutbox], siemStore: s.siemStore, secretStore: s.secretStore,
    redactionFilter: s.redactionFilter, alertSink: s.alertSink, clockSource: s.clockSource, auditRecorder: s.auditRecorder },
  { source: "api", keyName: KEY_NAME, capacity: 10, securityPurposeId: SECURITY }), /outbox or outboxes/);
});
