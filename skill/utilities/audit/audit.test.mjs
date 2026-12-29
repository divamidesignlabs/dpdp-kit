// Control 13 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/audit/audit.test.mjs
// Host-tested: T01–T04 and T06 end to end (every real write, read, job and rollback path), T05 (dataInventory map
// and the grep for unmapped write calls), T11 end to end (the trusted-proxy setup of clientAddressResolver, see 12),
// T13 end to end (POST, PUT, DELETE on every audit route) and the database grants and triggers in README.md.
// The unit tests below prove the recorder and context half of each of those cases.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ANONYMOUS, AuditError, CANONICAL_FIELDS, EVENT_TYPES, LIMITS, UNATTRIBUTED, createAuditContext, createAuditRecorder,
  createMemoryAdapter, encodeText, toHttp,
} from "./audit.mjs";

const AT = "2026-12-24T10:00:00.123Z";

function setup({ failurePolicy, maxBuffer, nonPersonalFilterKeys, redactionFilter } = {}) {
  const adapter = createMemoryAdapter();
  const alerts = [];
  let n = 0;
  const audit = createAuditRecorder({
    adapter, failurePolicy, maxBuffer, nonPersonalFilterKeys, redactionFilter,
    clockSource: { now: () => new Date(AT) },
    alertSink: { raise: async (name, details) => { alerts.push({ name, ...details }); } },
    idFactory: () => `evt-${++n}`,
  });
  const context = createAuditContext({ clientAddressResolver: { resolve: (req) => req.trustedAddress ?? null } });
  return { adapter, alerts, audit, context, records: () => adapter.records() };
}

const req = (over = {}) => ({
  session: { actorId: "u-17", actorType: "user" }, requestId: "req-1", trustedAddress: "203.0.113.9",
  headers: {}, body: {}, ...over,
});
const base = (ctx, over = {}) => ({
  ...ctx, eventType: "data.read", outcome: "success", subjectId: "u-17", resourceType: "contact",
  resourceId: "c-1", purposeId: "account-management", ...over,
});
const rejectsInvalid = (p, re) => assert.rejects(p, (e) => e instanceof AuditError && e.code === "invalid_audit_event" && (!re || re.test(e.message)));

test("T01 each create, update, delete, soft delete and restore gives one record with all canonical fields", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  await d.audit.write(base(ctx, { eventType: "data.create" }));
  await d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["phone"] }));
  await d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["deletedAt"] }));   // soft delete
  await d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["deletedAt"] }));   // restore
  await d.audit.write(base(ctx, { eventType: "data.delete" }));
  const rows = d.records();
  assert.equal(rows.length, 5);
  for (const r of rows) {
    for (const f of CANONICAL_FIELDS) assert.ok(f in r, `field ${f} missing`);
    for (const f of ["eventId", "eventType", "outcome", "actorId", "actorType", "resourceType", "purposeId", "requestId", "sourceAddress", "at"])
      assert.notEqual(r[f], null, `field ${f} empty`);
    assert.equal(r.at, AT);
  }
  assert.equal(new Set(rows.map((r) => r.eventId)).size, 5);
});

test("T01 write(tx, event) passes the caller's transaction to the adapter", async () => {
  const seen = [];
  const audit = createAuditRecorder({
    adapter: { insert: async (tx, r) => { seen.push([tx, r.eventType]); } },
    clockSource: { now: () => new Date(AT) }, alertSink: { raise() {} },
  });
  const tx = { name: "tx-1" };
  const ctx = createAuditContext({ clientAddressResolver: { resolve: () => null } }).fromRequest(req());
  await audit.write(tx, base(ctx, { eventType: "data.create" }));
  await audit.write(base(ctx));
  assert.deepEqual(seen, [[tx, "data.create"], [undefined, "data.read"]]);
});

test("T02 a search and an export carry filter, row count and subjectIds, or a manifest that resolves to them", async () => {
  const d = setup({ nonPersonalFilterKeys: ["courseId"] });
  const ctx = d.context.fromRequest(req({ session: { actorId: "staff-3", actorType: "staff" } }));
  const list = { ...base(ctx), eventType: "data.list", resourceId: null, subjectId: null };
  await d.audit.write({ ...list, filter: { courseId: "c-9" }, rowCount: 2, subjectIds: ["u-1", "u-2"] });
  const many = Array.from({ length: LIMITS.inlineSubjectIds + 5 }, (_, i) => `u-${i}`);
  await d.audit.write({ ...list, eventType: "data.export", filter: {}, rowCount: many.length, subjectIds: many });
  const [search, exp] = d.records();
  assert.deepEqual([search.filter, search.rowCount, search.subjectIds], [{ courseId: "c-9" }, 2, ["u-1", "u-2"]]);
  assert.equal(exp.subjectIds, undefined);
  assert.ok(exp.exportManifestId);
  assert.deepEqual(await d.audit.resolveManifest(exp.exportManifestId), many);
});

test("T02 a list or export without row count, or without subjectIds or a manifest, is refused", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  const list = { ...base(ctx), eventType: "data.list" };
  await rejectsInvalid(d.audit.write({ ...list, filter: {}, subjectIds: ["u-1"] }), /rowCount/);
  await rejectsInvalid(d.audit.write({ ...list, filter: {}, rowCount: 1 }), /subjectIds or an exportManifestId/);
  await rejectsInvalid(d.audit.write({ ...base(ctx), rowCount: 1 }), /data.list and data.export only/);
  assert.equal(d.records().length, 0);
});

test("T03 a change after a queue step keeps the originating actorId and requestId", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  const message = JSON.parse(JSON.stringify({ audit: d.context.carry(ctx) }));   // through a queue
  const later = d.context.resume(message.audit);
  await d.audit.write(base(later, { eventType: "data.update", changedFields: ["avatar"] }));
  const [r] = d.records();
  assert.deepEqual([r.actorId, r.actorType, r.requestId], ["u-17", "user", "req-1"]);
  assert.throws(() => d.context.resume({ actorType: "user", requestId: "req-1" }), AuditError);
  assert.throws(() => d.context.resume({ actorId: "u-1", actorType: "system", requestId: "req-1" }), AuditError);
});

test("T03 a scheduled job or import records actorType service under its own ID, linked to the originating request", async () => {
  const d = setup();
  const job = d.context.forJob("svc-import", { requestId: "req-1" });
  await d.audit.write(base(job, { eventType: "data.create", subjectId: "u-5", resourceId: "c-5" }));
  const [r] = d.records();
  assert.deepEqual([r.actorType, r.actorId, r.requestId, r.sourceAddress], ["service", "svc-import", "req-1", null]);
  assert.throws(() => d.context.forJob(""), AuditError);
});

test("T04 a failed change needs a failureCategory; failed and denied attempts are recorded", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  await rejectsInvalid(d.audit.write(base(ctx, { eventType: "data.update", outcome: "failure" })), /failureCategory/);
  await d.audit.write(base(ctx, { eventType: "data.update", outcome: "failure", failureCategory: "write_failed" }));
  await d.audit.write(base(ctx, { eventType: "data.update", outcome: "denied" }));
  assert.deepEqual(d.records().map((r) => [r.outcome, r.failureCategory]), [["failure", "write_failed"], ["denied", undefined]]);
});

test("T06 a change to audit settings is recorded and raises an alert", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req({ session: { actorId: "admin-1", actorType: "staff" } }));
  await d.audit.write({ ...ctx, eventType: "config.change", outcome: "success", resourceType: "audit-config",
    resourceId: "read-granularity", purposeId: "security-operations", changedFields: ["readGranularity"] });
  assert.equal(d.records()[0].eventType, "config.change");
  assert.equal(d.alerts.find((a) => a.name === "audit-config-changed")?.actorId, "admin-1");
});

test("T07 an update lists field names only; values, value-like keys and personal filter values never reach a record", async () => {
  const d = setup({ redactionFilter: { text: (s) => s.replace(/\S+@\S+/g, "[email]") } });
  const ctx = d.context.fromRequest(req());
  await rejectsInvalid(d.audit.write(base(ctx, { eventType: "data.update" })), /changed fields/);
  await rejectsInvalid(d.audit.write(base(ctx, { eventType: "data.update", changedFields: [{ phone: "9876543210" }] })), /names/);
  await rejectsInvalid(d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["a@b.in"] })), /names/);
  for (const key of ["old", "new", "before", "email", "phone", "otp", "token", "password"])
    await rejectsInvalid(d.audit.write(base(ctx, { [key]: "x" })), /looks like a field value/);
  await rejectsInvalid(d.audit.write(base(ctx, { note: "x" })), /unknown field/);
  await rejectsInvalid(d.audit.write(base(ctx, { subjectId: "asha@example.in" })), /opaque ID/);
  await rejectsInvalid(d.audit.write(base(ctx, { actorId: "Asha Rao" })), /opaque ID/);
  await d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["phone", "email"] }));
  await d.audit.write({ ...base(ctx), eventType: "data.list", filter: { email: "asha@example.in", name: "Asha" }, rowCount: 1, subjectIds: ["u-17"] });
  await d.audit.write(base(ctx, { userAgent: "Mozilla/5.0 contact asha@example.in" }));
  const dump = JSON.stringify(d.records());
  for (const secret of ["asha@example.in", "Asha", "9876543210"]) assert.ok(!dump.includes(secret), `${secret} leaked`);
  assert.deepEqual(d.records()[0].changedFields, ["phone", "email"]);
  assert.deepEqual(d.records()[1].filter, { email: "[withheld]", name: "[withheld]" });
});

test("T07 a role change carries oldRoles, newRoles and requestedBy as ids; oldValue, newEmail and role names are refused", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req({ session: { actorId: "ap-1", actorType: "staff" } }));
  const role = { ...ctx, eventType: "role.assign", outcome: "success", subjectId: "s-2", resourceType: "role", resourceId: "analyst",
    purposeId: "security-monitoring" };
  await d.audit.write({ ...role, oldRoles: ["order-clerk"], newRoles: ["order-clerk", "analyst"], requestedBy: "a-1" });
  const [r] = d.records();
  assert.deepEqual([r.oldRoles, r.newRoles, r.requestedBy], [["order-clerk"], ["order-clerk", "analyst"], "a-1"]);
  for (const key of ["oldValue", "newEmail", "oldPhone", "newValues"])
    await rejectsInvalid(d.audit.write({ ...role, [key]: "x" }), /looks like a field value/);
  await rejectsInvalid(d.audit.write({ ...role, newRoles: ["Asha Rao"] }), /role ids/);
  await rejectsInvalid(d.audit.write({ ...role, oldRoles: "order-clerk" }), /role ids/);
  await rejectsInvalid(d.audit.write({ ...role, newRoles: Array.from({ length: LIMITS.roles + 1 }, (_, i) => `r${i}`) }), /role ids/);
  await rejectsInvalid(d.audit.write({ ...role, requestedBy: "asha@example.in" }), /opaque ID/);
  await rejectsInvalid(d.audit.write(base(ctx, { oldRoles: [] })), /role.assign and role.revoke only/);
  await rejectsInvalid(d.audit.write(base(ctx, { requestedBy: "a-1" })), /role.assign and role.revoke only/);
  assert.equal(d.records().length, 1);
});

test("T07 rightsRequestId carries the 31 register id beside the trace requestId; value-like keys are still refused", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  await d.audit.write(base(ctx, { eventType: "data.erase", rightsRequestId: "RQ-ABCDEFGH2345" }));
  const [r] = d.records();
  assert.deepEqual([r.rightsRequestId, r.requestId], ["RQ-ABCDEFGH2345", ctx.requestId]);
  await rejectsInvalid(d.audit.write(base(ctx, { rightsRequestId: "asha@example.in" })), /opaque ID/);
  for (const key of ["newRightsRequestId", "oldRequestId", "valueRequestId"])
    await rejectsInvalid(d.audit.write(base(ctx, { [key]: "RQ-1" })), /looks like a field value/);
  assert.equal(d.records().length, 1);
});

test("T07 dataClasses carries data class ids for 17's processing log; values in it are refused", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  await d.audit.write(base(ctx, { eventType: "data.read", dataClasses: ["contact.email", "contact.email", "learning.notes"] }));
  assert.deepEqual(d.records()[0].dataClasses, ["contact.email", "learning.notes"]);
  await rejectsInvalid(d.audit.write(base(ctx, { dataClasses: ["asha@example.in"] })), /data class ids/);
  await rejectsInvalid(d.audit.write(base(ctx, { dataClasses: "contact.email" })), /data class ids/);
  await rejectsInvalid(d.audit.write(base(ctx, { dataClasses: Array.from({ length: LIMITS.dataClasses + 1 }, (_, i) => `c.${i}`) })), /data class ids/);
  assert.equal(d.records().length, 1);
});

test("T07 endReason says why a session ended, on session end events only; a value-like code is refused", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  const end = base(ctx, { eventType: "session.terminate", resourceType: "session", resourceId: "sref-1", endReason: "account-change" });
  await d.audit.write(end);
  await d.audit.write({ ...end, eventType: "auth.signout", endReason: "logout" });
  assert.deepEqual(d.records().map((r) => r.endReason), ["account-change", "logout"]);
  await rejectsInvalid(d.audit.write({ ...end, eventType: "data.read", resourceType: "contact" }), /endReason belongs/);
  await rejectsInvalid(d.audit.write({ ...end, endReason: "Ended by asha@example.in" }), /endReason must/);
  assert.equal(d.records().length, 2);
});

test("T08 an eventType outside the closed list is refused", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  for (const eventType of ["data.view", "user.update", "DATA.READ", "", undefined])
    await rejectsInvalid(d.audit.write(base(ctx, { eventType })), /closed list/);
  assert.equal(d.records().length, 0);
  assert.ok(EVENT_TYPES.includes("data.read") && EVENT_TYPES.includes("log.pipeline.gap"));
});

test("T09 a line break and a 10 000-character value are encoded and cut; no extra record appears", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  const forged = 'Mozilla\n{"eventType":"data.delete","actorId":"admin"}\r\u2028x';
  await d.audit.write(base(ctx, { userAgent: forged }));
  await d.audit.write(base(ctx, { userAgent: "é".repeat(10_000) }));
  const [a, b] = d.records();
  assert.equal(d.records().length, 2);
  assert.ok(!/[\r\n\u2028\u2029]/.test(a.userAgent));
  assert.match(a.userAgent, /\\u000a/);
  assert.ok(Buffer.byteLength(b.userAgent, "utf8") <= LIMITS.userAgent);
  assert.ok(b.userAgent.endsWith("...[cut]"));
  assert.equal(encodeText("a\\u000ab", 100), "a\\\\u000ab");               // an encoded-looking input stays distinguishable
});

test("T10 a forged x-user-id header or actorId in the body does not change the actor; eventId and at cannot be set", async () => {
  const d = setup();
  const forged = req({ headers: { "x-user-id": "admin-1" }, body: { actorId: "admin-1", actorType: "staff" } });
  const ctx = d.context.fromRequest(forged);
  assert.deepEqual([ctx.actorId, ctx.actorType], ["u-17", "user"]);
  await rejectsInvalid(d.audit.write({ ...base(ctx), eventId: "mine" }), /set by auditRecorder/);
  await rejectsInvalid(d.audit.write({ ...base(ctx), at: "2020-01-01T00:00:00.000Z" }), /set by auditRecorder/);
  await d.audit.write(base(ctx));
  assert.deepEqual([d.records()[0].actorId, d.records()[0].eventId, d.records()[0].at], ["u-17", "evt-1", AT]);
});

test("T11 sourceAddress comes only from clientAddressResolver, not a forged X-Forwarded-For", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req({ headers: { "x-forwarded-for": "198.51.100.66" } }));
  assert.equal(ctx.sourceAddress, "203.0.113.9");
  await rejectsInvalid(d.audit.write(base(ctx, { sourceAddress: "198.51.100.66, 10.0.0.1" })), /sourceAddress/);
});

test("T12 a write with no actor is system / unattributed and raises an alert; system is refused otherwise", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req({ session: undefined }));
  assert.deepEqual([ctx.actorId, ctx.actorType], [UNATTRIBUTED, "system"]);
  await d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["status"] }));
  assert.equal(d.records()[0].actorType, "system");
  assert.equal(d.alerts.find((a) => a.name === "audit-unattributed-write")?.eventType, "data.update");
  await rejectsInvalid(d.audit.write(base(ctx, { actorType: "system", actorId: "cron" })), /system/);
  await rejectsInvalid(d.audit.write(base(ctx, { actorType: "user", actorId: UNATTRIBUTED })), /system/);
  const claimed = d.context.fromRequest(req({ session: { actorId: "u-1", actorType: "system" } }));   // system is never taken from a session
  assert.deepEqual([claimed.actorId, claimed.actorType], [UNATTRIBUTED, "system"]);
});

test("T12 a failed sign-in with no session on a public route is user / anonymous, not alerted; anonymous is refused elsewhere", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req({ session: undefined }), { publicRoute: true });
  assert.deepEqual([ctx.actorId, ctx.actorType], [ANONYMOUS, "user"]);
  const signin = { ...ctx, eventType: "auth.signin", outcome: "failure", failureCategory: "bad_credential", resourceType: "session",
    purposeId: "account-security", identifierHash: "c2lnbmluLWhhc2gtMDAwMDAx" };
  await d.audit.write(signin);
  await d.audit.write({ ...signin, eventType: "data.create", resourceType: "account", failureCategory: "duplicate_account" });   // sign-up
  assert.deepEqual(d.records().map((r) => [r.actorId, r.actorType, r.identifierHash]),
    [[ANONYMOUS, "user", "c2lnbmluLWhhc2gtMDAwMDAx"], [ANONYMOUS, "user", "c2lnbmluLWhhc2gtMDAwMDAx"]]);
  assert.equal(d.alerts.length, 0);                                               // not an unattributed write
  await rejectsInvalid(d.audit.write({ ...signin, outcome: "success", failureCategory: undefined }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...signin, actorType: "staff" }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...signin, eventType: "data.update", changedFields: ["status"] }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...signin, eventType: "data.create", resourceType: "consent-manager-message" }), /anonymous/);
  const custom = createAuditRecorder({ adapter: createMemoryAdapter(), clockSource: d.clock ?? { now: () => new Date("2026-12-28T10:00:00.000Z") },
    alertSink: { raise() {} }, signupResourceType: "user" });
  const refusedSignup = { ...signin, eventType: "data.create", resourceType: "user" };
  assert.equal((await custom.write(refusedSignup)).status, "written");
  await rejectsInvalid(custom.write({ ...refusedSignup, resourceType: "account" }), /anonymous/);
  // A public refusal (12's rate limit, 10's CSRF check) and a refresh token sent with no session: anonymous, not alerted.
  const refusal = { ...ctx, outcome: "denied", purposeId: "account-security" };
  const alertsBefore = d.alerts.length;
  await d.audit.write({ ...refusal, eventType: "request.open", resourceType: "request", failureCategory: "rate_limited" });
  await d.audit.write({ ...refusal, eventType: "authz.denied", resourceType: "endpoint", failureCategory: "csrf_origin" });
  await d.audit.write({ ...signin, eventType: "token.refresh", resourceType: "token", failureCategory: "token_refused" });
  assert.deepEqual(d.records().slice(2).map((r) => [r.eventType, r.actorId, r.failureCategory]),
    [["request.open", ANONYMOUS, "rate_limited"], ["authz.denied", ANONYMOUS, "csrf_origin"], ["token.refresh", ANONYMOUS, "token_refused"]]);
  assert.equal(d.alerts.length, alertsBefore);
  // Other anonymous uses are still refused: a refusal that is not denied, another category, a bare prefix, a success.
  await rejectsInvalid(d.audit.write({ ...refusal, eventType: "request.open", resourceType: "request", outcome: "failure", failureCategory: "rate_limited" }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...refusal, eventType: "authz.denied", resourceType: "endpoint", failureCategory: "no_permission" }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...refusal, eventType: "authz.denied", resourceType: "endpoint", failureCategory: "csrf_" }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...refusal, eventType: "token.refresh", resourceType: "token", outcome: "success", failureCategory: undefined }), /anonymous/);
  await rejectsInvalid(d.audit.write({ ...refusal, eventType: "data.update", resourceType: "profile", failureCategory: "write_failed" }), /anonymous/);
  assert.equal(d.records().length, 5);
  const signedIn = d.context.fromRequest(req(), { publicRoute: true });           // a session always wins
  assert.deepEqual([signedIn.actorId, signedIn.actorType], ["u-17", "user"]);
  const forged = d.context.fromRequest(req({ session: { actorId: ANONYMOUS, actorType: "user" } }));
  assert.deepEqual([forged.actorId, forged.actorType], [UNATTRIBUTED, "system"]);  // anonymous never comes from a session
});

test("T13 the adapter interface is insert-only: no update or delete path exists", () => {
  const { adapter } = setup();
  for (const m of ["update", "delete", "remove", "replace", "upsert", "truncate"]) assert.equal(adapter[m], undefined);
});

test("T14 with the store down a write is refused (503) and alerts; a single read is buffered and alerts", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  d.adapter._setDown(true);
  await assert.rejects(d.audit.write(base(ctx, { eventType: "data.update", changedFields: ["phone"] })),
    (e) => e.code === "audit_unavailable" && toHttp(e).status === 503);
  await assert.rejects(d.audit.write(base(ctx, { eventType: "data.export", rowCount: 0, subjectIds: [] })), (e) => e.code === "audit_unavailable");
  await assert.rejects(d.audit.write({ tx: 1 }, base(ctx)), (e) => e.code === "audit_unavailable");   // in a transaction: closed
  await assert.rejects(d.audit.write(base(ctx), { onFailure: "closed" }), (e) => e.code === "audit_unavailable");
  const res = await d.audit.write(base(ctx));
  assert.equal(res.status, "buffered");
  assert.equal(d.alerts.filter((a) => a.name === "audit-write-failed").length, 5);
  assert.deepEqual(d.alerts.map((a) => a.mode), ["closed", "closed", "closed", "closed", "open"]);
  assert.deepEqual(await d.audit.flush(), { written: 0, pending: 1 });
  d.adapter._setDown(false);
  assert.deepEqual(await d.audit.flush(), { written: 1, pending: 0 });
  assert.equal(d.records()[0].eventId, res.record.eventId);
});

test("T14 a read lost because the buffer is full raises its own alert; D2 closed refuses reads too", async () => {
  const d = setup({ maxBuffer: 1 });
  const ctx = d.context.fromRequest(req());
  d.adapter._setDown(true);
  await d.audit.write(base(ctx));
  assert.equal((await d.audit.write(base(ctx))).status, "lost");
  assert.equal(d.alerts.at(-1).name, "audit-record-lost");
  const closed = setup({ failurePolicy: "closed" });
  closed.adapter._setDown(true);
  await assert.rejects(closed.audit.write(base(closed.context.fromRequest(req()))), (e) => e.code === "audit_unavailable");
  assert.throws(() => createAuditRecorder({ adapter: closed.adapter, alertSink: { raise() {} }, clockSource: { now: () => new Date() }, failurePolicy: "sometimes" }), /D2/);
});

test("T14 an invalid event is never silently dropped: it throws and alerts", async () => {
  const d = setup();
  await rejectsInvalid(d.audit.write({ eventType: "data.read" }));
  assert.equal(d.alerts[0].name, "audit-write-failed");
  assert.equal(d.alerts[0].reason, "invalid_event");
  assert.equal(toHttp(new AuditError(500, "invalid_audit_event", "x")).status, 500);
});

test("T01 purposeId is required by default (D6) and optional when the team chose 'only where known'", async () => {
  const d = setup();
  const ctx = d.context.fromRequest(req());
  await rejectsInvalid(d.audit.write(base(ctx, { purposeId: undefined })), /D6/);
  const loose = createAuditRecorder({ adapter: createMemoryAdapter(), clockSource: { now: () => new Date(AT) }, alertSink: { raise() {} }, requirePurposeId: false });
  assert.equal((await loose.write(base(ctx, { purposeId: null }))).status, "written");
});

test("EVENT_TYPES is the closed list in reference/conventions.md, no more and no less", async () => {
  const { readFile } = await import("node:fs/promises");
  const conv = await readFile(new URL("../../reference/conventions.md", import.meta.url), "utf8");
  const section = conv.slice(conv.indexOf("**Event types (closed list"), conv.indexOf("Failures use the base type"));
  const listed = new Set([...section.matchAll(/`([a-z]+(?:\.[a-z]+)+)`/g)].map((m) => m[1]));
  assert.ok(listed.size > 20, "could not read the closed list from conventions.md");
  assert.deepEqual([...EVENT_TYPES].sort(), [...listed].sort());
});
