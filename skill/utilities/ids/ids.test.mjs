// Control 08 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/ids/ids.test.mjs
// Every test writes through the REAL auditRecorder (13) with its default options (D2 mixed, purposeId required). The
// registry hashes identifiers with 14's REAL identifierHasher over 26's REAL secretStore; lookups go through 07's REAL
// authorizationGuard; recipients come from 27's REAL registers; disabling ends sessions through 09's REAL sessionStore;
// T11 uses 28's REAL scanText for Aadhaar.
// Host-tested: T01's code search for other login paths, jobs and integrations; T03's search of the production user
// store; T05's check that every route takes the actor from the session; T09's end-to-end run with a forged header on
// the real routes; T11 and T12 on the real access log, file names, cache keys and queue of a test run; T15 (07's
// object-level check on the real routes; here only the same 404 for malformed, unknown and restricted IDs).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditContext, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { NOT_FOUND_BODY as ACCESS_NOT_FOUND, createAuthorizationGuard, createMemoryRoleStore, loadCatalogue, toHttp as accessToHttp } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "../secrets/secrets.mjs";
import { createIdentifierHasher } from "../attempts/attempts.mjs";
import { createMemoryAdapter as createSessionAdapter, createSessions } from "../session/session.mjs";
import { scanText, verhoeffValid } from "../masking/masking.mjs";
import {
  IdError, KEY_FORMATS, NOT_FOUND_BODY, checkIdSample, checkUrl, createActorRegistry, createIdentityEraser, createIdentityMap,
  createMemoryAdapter, createRedactionFilter, findPersonalData, isPublicId, newPublicId, requireActor, toHttp,
} from "./ids.mjs";

const SECURITY = "security-monitoring";
const ADMIN = "account-admin";
const SUPPORT = "customer-support";
const KEY_HEX = "b7".repeat(32);
const EMAIL = "Priya.Sharma@example.in";
const PHONE = "+91 98765 43210";
const NAME = "Priya Sharma";
const store = { name: "main", country: "IN", region: "ap-south-1", encrypted: true };
const row = (cls, purposeIds) => ({ class: cls, principal: "customer", child: false, collectedAt: "signup form", services: ["api"], store,
  fields: [cls.split(".")[1]], purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts" });
const purpose = (id, dataClasses, recipients = []) => ({ id, description: id, ground: "s.7(a)", kind: "service", dataClasses, recipients,
  exemption: null, owner: "dpo" });
const recipient = (id) => ({ id, name: id, role: "processor", dataClasses: ["account.identifiers"], purposeIds: [SUPPORT], ground: "s.7(a)",
  country: "IN", region: "ap-south-1", contract: { ref: `c-${id}`, date: "2026-01-01", securityClauses: true, eraseOnInstruction: true },
  codeRef: "src/send.ts" });
const REGISTERS = {
  dataInventory: [row("account.identifiers", [ADMIN, SUPPORT]), row("network.ip", [SECURITY])],
  purposeRegister: [purpose(ADMIN, ["account.identifiers"]), purpose(SUPPORT, ["account.identifiers"], ["mailer", "sms-gateway"]),
    purpose(SECURITY, ["network.ip"])],
  recipientRegister: [recipient("mailer"), recipient("sms-gateway")],
};
const CATALOGUE = {
  version: "2026-12-29",
  permissions: { "identity:lookup": { event: null, purposeId: SUPPORT } },       // ids writes the one data.read (R19)
  roles: { "identity-reviewer": { permissions: ["identity:lookup"], privileged: true } },
};

function setup({ registry = {}, map = {}, deps = {}, start = "2026-12-29T10:00:00.000Z" } = {}) {
  const alerts = [];
  let time = new Date(start).getTime();
  const clockSource = { now: () => new Date(time) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });           // defaults
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.peer ?? null } });
  const registers = loadRegisters(REGISTERS);
  const secretStore = createSecretStore({
    provider: createMemoryProvider({ "identifier-hmac-key": KEY_HEX }), clockSource, alertSink,
    inventory: [{ name: "identifier-hmac-key", purpose: "identifier hash", owner: "security-lead", kind: "hmac-key", minBytes: 32,
      encoding: "hex", rotationDays: null, noRotationReason: "rotation resets 12's counters; planned with 14" }],
  });
  const identifierHasher = createIdentifierHasher({ secretStore });
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", rev1: "staff", s1: "staff" }, assignments: [["rev1", "identity-reviewer"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  const { sessionStore } = createSessions({ adapter: createSessionAdapter(), clockSource, alertSink, auditRecorder, authorizationGuard,
    securityPurposeId: SECURITY });
  const adapter = createMemoryAdapter();
  const all = { adapter, identifierHasher, auditRecorder, clockSource, alertSink, sessionStore, purposeRegister: registers.purposeRegister,
    authorizationGuard, recipientRegister: registers.recipientRegister, ...deps };
  const actors = createActorRegistry(all, { purposeId: ADMIN, ...registry });
  const ids = createIdentityMap(all, { purposeId: SUPPORT, ...map });
  const req = (session, extra = {}) => ({ session, requestId: "req-1", peer: "203.0.113.7", headers: {}, ...extra });
  const admin = auditContext.fromRequest(req({ actorId: "s1", actorType: "staff" }));
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, adapter, auditAdapter, auditRecorder, auditContext, actors, ids, admin, req, records, sessionStore, secretStore,
    registers, advanceDays: (d) => { time += d * 86_400_000; } };
}

const person = (loginName = EMAIL, extra = {}) => ({ actorType: "user", loginName, contacts: [PHONE], ...extra });
const status = (code, http) => (e) => e instanceof IdError && e.code === code && (http === undefined || e.status === http);

test("T01 every actor kind is registered with its own ID, type and owner; unknown kinds and a 'system' type are refused", async () => {
  const a = setup();
  await a.actors.register(a.admin, person());
  await a.actors.register(a.admin, { actorType: "staff", loginName: "rahul.verma@corp.example" });
  await a.actors.register(a.admin, { actorType: "service", kind: "service", owner: "platform-lead", loginName: "svc-billing" });
  await a.actors.register(a.admin, { actorType: "service", kind: "job", owner: "platform-lead" });
  await a.actors.register(a.admin, { actorType: "service", kind: "integration", owner: "crm-owner" });
  const list = await a.actors.list();
  assert.deepEqual(list.map((r) => `${r.actorType}/${r.kind}`).sort(),
    ["service/integration", "service/job", "service/service", "staff/null", "user/null"]);
  assert.ok(list.every((r) => isPublicId(r.actorId)));
  assert.deepEqual(findPersonalData(list, { knownValues: [EMAIL, PHONE, "rahul.verma", "svc-billing"] }), []);   // registry holds no PD
  await assert.rejects(a.actors.register(a.admin, { actorType: "service", owner: "x" }), status("invalid_kind", 400));
  await assert.rejects(a.actors.register(a.admin, { actorType: "service", kind: "job" }), status("owner_required", 400));
  await assert.rejects(a.actors.register(a.admin, { actorType: "system", loginName: "x" }), status("invalid_actor_type", 400));
  assert.equal(a.records("data.create").length, 5);
});

test("T02 no two actors share an ID, and one login name maps to one account only", async () => {
  const a = setup();
  const seen = new Set();
  for (let i = 0; i < 200; i++) seen.add((await a.actors.register(a.admin, { actorType: "user", loginName: `learner.${i}@example.in` })).actorId);
  assert.equal(seen.size, 200);
  const first = await a.actors.list({ actorType: "user" });
  await assert.rejects(a.adapter.transaction((tx) => a.adapter.insertActor(tx, { ...first[0] })), /duplicate actor_id/);
  const { actorId } = await a.actors.register(a.admin, person());
  await assert.rejects(a.actors.register(a.admin, person(" priya.sharma@EXAMPLE.in ")), status("identifier_unavailable", 409));
  assert.deepEqual(await a.actors.actorForSignIn("PRIYA.SHARMA@example.in"), { allowed: true, actorId, actorType: "user" });
});

test("T03 shared, generic and test logins are refused; a break-glass account is held by one person at a time and alerted", async () => {
  const a = setup();
  for (const name of ["support-desk", "admin", "Test.User1", "qa@corp.example", "shared_team", "ＡＤＭＩＮ"])
    await assert.rejects(a.actors.register(a.admin, { actorType: "staff", loginName: name }), status("generic_account", 400), name);
  const { actorId: bg } = await a.actors.register(a.admin, { actorType: "staff", loginName: "breakglass-1", breakGlass: true });
  await assert.rejects(a.actors.register(a.admin, { actorType: "user", loginName: "x.y@example.in", breakGlass: true }), status("invalid_break_glass"));
  assert.deepEqual(await a.actors.actorForSignIn("breakglass-1"), { allowed: false, reason: "not-checked-out" });
  const ctxA = a.auditContext.fromRequest(a.req({ actorId: "s1", actorType: "staff" }));
  const ctxB = a.auditContext.fromRequest(a.req({ actorId: "s2", actorType: "staff" }));
  const ctxU = a.auditContext.fromRequest(a.req({ actorId: "u1", actorType: "user" }));
  await a.actors.checkOut(ctxA, bg);
  await assert.rejects(a.actors.checkOut(ctxB, bg), status("checked_out", 409));
  await assert.rejects(a.actors.checkOut(ctxU, bg), status("not_allowed", 403));
  assert.deepEqual(await a.actors.actorForSignIn("Breakglass-1"), { allowed: true, actorId: bg, actorType: "staff", heldBy: "s1" });
  assert.deepEqual(a.alerts.map((x) => x.name), ["break-glass-checkout", "break-glass-signin"]);
  await assert.rejects(a.actors.checkIn(ctxB, bg), status("not_found", 404));
  await a.actors.checkIn(ctxA, bg);
  await a.actors.checkOut(ctxB, bg);                                           // free again
  const holds = a.records("data.update").filter((r) => r.resourceId === bg).map((r) => [r.actorId, r.changedFields.join()]);
  assert.deepEqual(holds, [["s1", "heldBy"], ["s1", "heldBy"], ["s2", "heldBy"]]);
});

test("T04 a service identity is refused at interactive sign-in in any letter case, with an alert and no account named", async () => {
  const a = setup();
  await a.actors.register(a.admin, { actorType: "service", kind: "service", owner: "platform-lead", loginName: "svc-billing" });
  for (const typed of ["svc-billing", "SVC-Billing", "  svc-BILLING ", "ｓｖｃ-billing"])
    assert.deepEqual(await a.actors.actorForSignIn(typed), { allowed: false, reason: "service-identity" }, typed);
  assert.equal(a.alerts.filter((x) => x.name === "service-identity-interactive-signin").length, 4);
  assert.deepEqual(await a.actors.actorForSignIn("nobody@example.in"), { allowed: false, reason: "unknown" });
});

test("T05 a request with no actor, actor 0, -1 or 'system' is refused, and nothing is written", async () => {
  for (const s of [undefined, {}, { actorId: "0", actorType: "user" }, { actorId: "-1", actorType: "staff" }, { actorId: " SYSTEM ", actorType: "staff" },
    { actorId: "anonymous", actorType: "user" }, { actorId: "unattributed", actorType: "system" }, { actorId: 7, actorType: "user" },
    { actorId: "a1", actorType: "system" }, { actorId: "a1" }])
    assert.throws(() => requireActor(s), status("no_actor", 401), JSON.stringify(s));
  assert.deepEqual(requireActor({ actorId: "s1", actorType: "staff", extra: 1 }), { actorId: "s1", actorType: "staff" });
  const a = setup();
  const { actorId } = await a.actors.register(a.admin, person());
  const before = a.records().length;
  for (const ctx of [{ actorId: "0", actorType: "staff" }, { actorId: "system", actorType: "staff" }, null]) {
    await assert.rejects(a.actors.disable(ctx, actorId, { reason: "left" }), status("no_actor", 401));
    await assert.rejects(a.actors.register(ctx, person("other@example.in")), status("no_actor", 401));
  }
  assert.equal(a.records().length, before);
  assert.ok(a.records().every((r) => !["0", "-1"].includes(r.actorId)));
});

test("T06 unused staff and service accounts are disabled after D8; create, disable and delete each leave a record", async () => {
  const a = setup({ start: "2026-09-01T10:00:00.000Z" });
  const { actorId: oldStaff } = await a.actors.register(a.admin, { actorType: "staff", loginName: "anita.rao@corp.example" });
  const { actorId: busyStaff } = await a.actors.register(a.admin, { actorType: "staff", loginName: "vikram.singh@corp.example" });
  const { actorId: job } = await a.actors.register(a.admin, { actorType: "service", kind: "job", owner: "platform-lead" });
  const { actorId: learner } = await a.actors.register(a.admin, person());
  const sessionCtx = a.auditContext.fromRequest(a.req({ actorId: oldStaff, actorType: "staff" }));
  await a.sessionStore.create({ actorId: oldStaff, actorType: "staff" }, sessionCtx);
  a.advanceDays(80);
  await a.actors.markUsed(busyStaff);
  a.advanceDays(11);                                                           // 91 days since creation, 11 since busyStaff's use
  const sweep = a.auditContext.forJob("job-inactive-sweep");
  const { disabled } = await a.actors.disableInactive(sweep);
  assert.deepEqual(disabled.sort(), [job, oldStaff].sort());
  assert.equal((await a.actors.get(learner)).status, "active");               // end users follow 17
  assert.equal((await a.actors.get(busyStaff)).status, "active");
  assert.equal((await a.sessionStore.list(oldStaff)).length, 0);              // 09 ended the disabled account's sessions
  assert.throws(() => createActorRegistry({ ...a, adapter: a.adapter, identifierHasher: { hash: async () => "x" } }, { purposeId: ADMIN, inactiveDays: 0 }));
  await a.actors.disable(a.admin, busyStaff, { reason: "left" });
  await a.actors.remove(a.admin, busyStaff);
  const mine = a.records().filter((r) => r.resourceId === busyStaff).map((r) => [r.eventType, r.actorId, r.resourceType, Boolean(r.at)]);
  assert.deepEqual(mine, [["data.create", "s1", "account", true], ["data.update", "s1", "account", true], ["data.delete", "s1", "account", true]]);
  assert.deepEqual(await a.actors.actorForSignIn("vikram.singh@corp.example"), { allowed: false, reason: "disabled" });
});

test("T07 a caller-supplied ID is refused; a soft-deleted account's login name, email and business code are not reissued", async () => {
  const a = setup();
  for (const key of ["id", "actorId", "userId", "ID"])
    await assert.rejects(a.actors.register(a.admin, { ...person(), [key]: "11111111-1111-4111-8111-111111111111" }), status("caller_id_refused", 400));
  await assert.rejects(a.actors.register(a.admin, { ...person(), role: "admin" }), status("unknown_field", 400));
  assert.equal((await a.actors.list()).length, 0);
  const { actorId } = await a.actors.register(a.admin, { actorType: "staff", loginName: "meera.k", contacts: ["meera@corp.example"], businessCodes: ["EMP-0042"] });
  await a.actors.remove(a.admin, actorId);
  for (const input of [{ loginName: "Meera.K" }, { loginName: "new.one", contacts: ["MEERA@corp.example"] }, { loginName: "new.two", businessCodes: ["emp-0042"] }])
    await assert.rejects(a.actors.register(a.admin, { actorType: "staff", ...input }), status("identifier_unavailable", 409), JSON.stringify(input));
  assert.equal(await a.actors.isAvailable("meera.k"), false);
  const b = setup({ registry: { reuse: "immediately" } });                    // D2 "immediately"
  const { actorId: x } = await b.actors.register(b.admin, { actorType: "staff", loginName: "meera.k" });
  await b.actors.remove(b.admin, x);
  const { actorId: y } = await b.actors.register(b.admin, { actorType: "staff", loginName: "meera.k" });
  assert.notEqual(x, y);                                                       // the ID itself is never reused
});

test("T08 changing a login name or email keeps the account's ID; the old value no longer signs in and is not reissued", async () => {
  const a = setup();
  const { actorId } = await a.actors.register(a.admin, person());
  const self = a.auditContext.fromRequest(a.req({ actorId, actorType: "user" }));
  await a.actors.changeIdentifier(self, actorId, { kind: "loginName", from: EMAIL, to: "priya.new@example.in" });
  await a.actors.changeIdentifier(self, actorId, { kind: "contact", from: PHONE, to: "+91 91234 56789" });
  assert.deepEqual(await a.actors.actorForSignIn(EMAIL), { allowed: false, reason: "unknown" });
  assert.deepEqual(await a.actors.actorForSignIn("priya.new@example.in"), { allowed: true, actorId, actorType: "user" });
  await assert.rejects(a.actors.register(a.admin, person(EMAIL, { contacts: [] })), status("identifier_unavailable", 409));
  await assert.rejects(a.actors.register(a.admin, person("other@example.in", { contacts: [PHONE] })), status("identifier_unavailable", 409));
  await assert.rejects(a.actors.changeIdentifier(self, actorId, { kind: "contact", from: PHONE, to: "+91 90000 11111" }), status("not_found", 404));
  const recs = a.records().filter((r) => r.resourceType === "account");
  assert.ok(recs.every((r) => r.subjectId === actorId && r.resourceId === actorId));
  assert.deepEqual(recs.map((r) => r.changedFields ?? null), [null, ["loginName"], ["contact"]]);
  assert.deepEqual(findPersonalData(a.records(), { knownValues: [EMAIL, PHONE, "priya.new@example.in"] }), []);
});

test("T09 a forged actor in a header or body does not change the recorded actor; a job acting for a person records both IDs", async () => {
  const a = setup();
  const req = a.req({ actorId: "s1", actorType: "staff" }, { headers: { "x-user-id": "0", "x-actor-id": "rev1" }, body: { actorId: "rev1" } });
  const ctx = a.auditContext.fromRequest(req);
  await assert.rejects(a.actors.register(ctx, { ...person(), actorId: req.body.actorId }), status("caller_id_refused"));
  const { actorId } = await a.actors.register(ctx, { actorType: "staff", loginName: "neha.j@corp.example" });
  assert.deepEqual([a.records("data.create")[0].actorId, a.records("data.create")[0].actorType], ["s1", "staff"]);
  a.advanceDays(91);
  await a.actors.disableInactive(a.auditContext.forJob("job-inactive-sweep"));
  const [r] = a.records("data.update");
  assert.deepEqual([r.actorId, r.actorType, r.subjectId], ["job-inactive-sweep", "service", actorId]);
  const signUp = a.auditContext.fromRequest(a.req(undefined), { publicRoute: true });   // public route: no session
  const { actorId: self } = await a.actors.register(signUp, { actorType: "user", loginName: "new.learner@example.in" });
  const created = a.records("data.create").at(-1);
  assert.deepEqual([created.actorId, created.actorType, created.subjectId], [self, "user", self]);   // the account itself, not "anonymous"
  await assert.rejects(a.actors.register(signUp, { actorType: "staff", loginName: "x.staff@corp.example" }), status("not_allowed", 403));
});

test("T10 external IDs are random UUIDv4 with no sequence; counters, time-ordered and low-entropy IDs are caught", async () => {
  const sample = Array.from({ length: 1000 }, newPublicId);
  assert.deepEqual(checkIdSample(sample), { ok: true, problems: [] });
  const codes = (ids) => checkIdSample(ids).problems.map((p) => p.code);
  assert.deepEqual(codes(Array.from({ length: 1000 }, (_, i) => String(1000 + i))), ["not-uuid-v4", "ordered"]);
  const timeOrdered = Array.from({ length: 1000 }, (_, i) => `${(0x10000000 + i).toString(16)}-${newPublicId().slice(9)}`);
  assert.ok(codes(timeOrdered).includes("ordered"));                          // v4 shape, but a time or counter prefix
  const lowEntropy = Array.from({ length: 1000 }, () => `0000${newPublicId().slice(4, 8)}-0000-4000-8000-0000${newPublicId().slice(-8)}`);
  assert.ok(codes(lowEntropy).includes("skewed"));
  assert.deepEqual(codes([...sample.slice(0, 999), sample[0]]), ["duplicate"]);
  assert.deepEqual(codes(sample.slice(0, 50)), ["too-small"]);
  const a = setup();
  const issued = [];
  for (let i = 0; i < 150; i++) issued.push(await a.ids.publicIdFor("order", i + 1));   // sequential keys inside (D1)
  for (let i = 0; i < 150; i++) issued.push((await a.actors.register(a.admin, { actorType: "user", loginName: `l${i}@example.in` })).actorId);
  assert.deepEqual(checkIdSample(issued), { ok: true, problems: [] });
  assert.equal(await a.ids.internalKeyFor("order", issued[41]), "42");
  assert.equal(await a.ids.publicIdFor("order", 42), issued[41]);             // stable
  const inHostTx = await a.adapter.transaction((tx) => a.ids.publicIdFor("order", 9001, { tx }));   // inside the host's own transaction
  assert.equal(await a.adapter.transaction((tx) => a.ids.internalKeyFor("order", inHostTx, { tx })), "9001");
});

test("T11 URLs, file names, cache keys and queue messages are checked for personal data and sequential IDs, never echoing it", async () => {
  const known = { knownValues: [EMAIL, PHONE, NAME] };
  const kinds = (hits) => hits.map((h) => `${h.kind}@${h.where}`).sort();
  assert.deepEqual(kinds(checkUrl(`/reset/${encodeURIComponent(EMAIL)}`, known)), ["email@path[1]", "known-value@path[1]"]);
  assert.deepEqual(kinds(checkUrl("https://app.example/users/1042?tab=notes")), ["sequential-id@path[1]"]);
  assert.deepEqual(kinds(checkUrl("/search?userId=7&phone=%2B91%2098765%2043210", known)),
    ["known-value@query.phone", "phone@query.phone", "sequential-id@query.userId"]);
  assert.deepEqual(kinds(findPersonalData("exports/Priya-Sharma-2026.csv", { knownValues: ["Priya-Sharma"] })), ["known-value@$"]);
  assert.deepEqual(kinds(findPersonalData(`profile:${EMAIL.toLowerCase()}`, known)), ["email@$", "known-value@$"]);
  const msg = { type: "welcome", to: { [EMAIL]: true }, user: { phone: "9876543210", name: NAME } };
  assert.deepEqual(kinds(findPersonalData(msg, known)),
    ["email@$.to.Priya.Sharma@example.in(key)", "known-value@$.to.Priya.Sharma@example.in(key)", "known-value@$.user.name", "known-value@$.user.phone", "phone@$.user.phone"]
      .map((x) => x.replace("$.to.Priya.Sharma@example.in", "$.to." + EMAIL)).sort());
  const id = newPublicId();
  assert.deepEqual(checkUrl(`/orders/${id}?page=2`, known), []);
  assert.deepEqual(findPersonalData({ subjectId: id, cache: `profile:${id}`, file: `export-${id}.csv` }, known), []);
  const digits11 = "23456789012";
  const aadhaar = digits11 + [..."0123456789"].find((d) => verhoeffValid(digits11 + d));
  assert.deepEqual(kinds(findPersonalData({ note: `id ${aadhaar}` }, { scanText })), ["aadhaar@$.note"]);   // 28's scanner
  const all = JSON.stringify([checkUrl(`/reset/${EMAIL}`, known), findPersonalData(msg, known)]);
  assert.ok(!all.includes("98765") && !all.toLowerCase().includes("priya sharma"));   // hits carry kind and place, not values
});

test("T12 log lines and records pass through redactionFilter: no raw identifiers, no email copied from an external ID token", async () => {
  const a = setup();
  const filter = createRedactionFilter({ secretStore: a.secretStore });
  await a.secretStore.read("identifier-hmac-key");                            // 26 redacts secrets it has loaded
  const id = newPublicId();
  const line = filter.text(`sign-in ok actor=${id} for ${EMAIL} phone ${PHONE} key=${KEY_HEX}`);
  assert.ok(line.includes(id) && line.includes("[email]") && line.includes("[phone]") && !line.includes(KEY_HEX), line);
  const idToken = { iss: "https://idp.example", sub: "248289761001", email: EMAIL, name: NAME, given_name: "Priya", email_verified: true };
  const cleaned = filter.clean({ event: "sso.callback", actorId: id, claims: idToken, user_name: "priya", nested: [{ Phone: PHONE }] });
  assert.equal(cleaned.actorId, id);
  assert.equal(cleaned.claims.email, "[redacted]");
  assert.equal(cleaned.claims.name, "[redacted]");
  assert.deepEqual(findPersonalData(cleaned, { knownValues: [EMAIL, PHONE, NAME] }), []);
  // 13's recorder takes the same filter for typed text (userAgent): the record holds no email.
  const recorder = createAuditRecorder({ adapter: a.auditAdapter, clockSource: { now: () => new Date() }, alertSink: { raise() {} }, redactionFilter: filter });
  await recorder.write({ eventType: "auth.signin", outcome: "failure", actorId: "anonymous", actorType: "user", resourceType: "auth",
    purposeId: SECURITY, failureCategory: "bad_credential", userAgent: `Mozilla/5.0 (${EMAIL})` });
  assert.deepEqual(findPersonalData(a.records(), { knownValues: [EMAIL] }), []);
});

test("T13 two recipients get different IDs for the same person (D6); an unknown recipient is refused", async () => {
  const a = setup();
  const { actorId } = await a.actors.register(a.admin, person());
  const m1 = await a.ids.recipientIdFor("mailer", actorId);
  const m2 = await a.ids.recipientIdFor("sms-gateway", actorId);
  assert.ok(isPublicId(m1) && isPublicId(m2) && m1 !== m2 && m1 !== actorId);
  assert.equal(await a.ids.recipientIdFor("mailer", actorId), m1);           // stable per recipient
  assert.equal(await a.ids.subjectForRecipientId("mailer", m1), actorId);
  await assert.rejects(a.ids.subjectForRecipientId("sms-gateway", m1), status("not_found", 404));
  await assert.rejects(a.ids.recipientIdFor("ad-network", actorId), status("unknown_recipient", 400));
  const b = setup({ map: { recipientIds: "same" } });
  assert.equal(await b.ids.recipientIdFor("mailer", actorId), await b.ids.recipientIdFor("sms-gateway", actorId));
});

test("T14 only the D7 role can look up the person behind an ID, each lookup is recorded, and no record means no answer", async () => {
  const a = setup();
  const { actorId } = await a.actors.register(a.admin, person());
  const pseudo = await a.ids.recipientIdFor("mailer", actorId);
  const user = a.auditContext.fromRequest(a.req({ actorId: "u1", actorType: "user" }));
  const support = a.auditContext.fromRequest(a.req({ actorId: "s1", actorType: "staff" }));
  const reviewer = a.auditContext.fromRequest(a.req({ actorId: "rev1", actorType: "staff" }));
  await assert.rejects(a.ids.whoIs(user, "recipient:mailer", pseudo), (e) => e.status === 403);
  await assert.rejects(a.ids.whoIs(support, "recipient:mailer", pseudo), (e) => e.status === 403);
  assert.equal(a.records("data.read").length, 0);
  assert.equal(a.records("authz.denied").length, 2);
  assert.deepEqual(await a.ids.whoIs(reviewer, "recipient:mailer", pseudo), { subjectId: actorId, internalKey: actorId, restricted: false });
  const reads = a.records("data.read");
  assert.equal(reads.length, 1);                                               // exactly one record per lookup
  assert.deepEqual([reads[0].actorId, reads[0].subjectId, reads[0].resourceType, reads[0].resourceId, reads[0].purposeId],
    ["rev1", actorId, "identity-mapping", pseudo, SUPPORT]);
  await assert.rejects(a.ids.whoIs(reviewer, "recipient:mailer", newPublicId()), status("not_found", 404));
  a.auditAdapter._setDown(true);
  await assert.rejects(a.ids.whoIs(reviewer, "recipient:mailer", pseudo), status("store_unavailable", 503));
  a.auditAdapter._setDown(false);
  const b = setup({ map: { lookup: "owning-service" } });
  await assert.rejects(b.ids.whoIs(reviewer, "recipient:mailer", pseudo), status("lookup_disabled", 403));
});

test("T15 (partial) an ID is not a permission: malformed, unknown and restricted IDs get the same 404", async () => {
  const a = setup();
  const pub = await a.ids.publicIdFor("account", 7, { subjectId: "subj-7" });
  const answers = [];
  for (const id of ["7", "../7", newPublicId(), pub]) {
    if (id === pub) await createIdentityEraser({ adapter: a.adapter }, { classIds: ["account.identifiers"] }).restrict("subj-7", "account.identifiers");
    answers.push(await a.ids.internalKeyFor("account", id).catch((e) => JSON.stringify(toHttp(e))));
  }
  assert.equal(new Set(answers).size, 1);
  // 07's out-of-scope answer, byte for byte: another person's record under a self-service permission.
  const guard = createAuthorizationGuard({ catalogue: loadCatalogue({ version: "1", permissions: { "profile:read": { self: true, purposeId: SUPPORT } }, roles: {} }),
    roleStore: createMemoryRoleStore({ actors: { u1: "user" } }), auditRecorder: a.auditRecorder, alertSink: { raise() {} },
    clockSource: { now: () => new Date() }, securityPurposeId: SECURITY, purposeRegister: a.registers.purposeRegister });
  const outOfScope = await guard.require("u1", "profile:read", "u2").then(() => "allowed", (e) => JSON.stringify(accessToHttp(e)));
  assert.equal(answers[0], outOfScope);
  assert.equal(JSON.stringify(NOT_FOUND_BODY), JSON.stringify(ACCESS_NOT_FOUND));
  // whoIs and a recipient's ID answer the same.
  assert.equal(await a.ids.subjectForRecipientId("mailer", newPublicId()).catch((e) => JSON.stringify(toHttp(e))), outOfScope);
});

test("T15 displayIdFor shows a restricted person as \"restricted\", never the internal key; publicIdFor still refuses with 409", async () => {
  const a = setup();
  const pub = await a.ids.publicIdFor("account", 7, { subjectId: "subj-7" });
  assert.equal(await a.ids.displayIdFor("account", 7), pub);
  const other = await a.ids.displayIdFor("account", 8, { subjectId: "subj-8" });   // created on first use, like publicIdFor
  assert.ok(isPublicId(other) && other === await a.ids.publicIdFor("account", 8));
  await createIdentityEraser({ adapter: a.adapter }, { classIds: ["account.identifiers"] }).restrict("subj-7", "account.identifiers");
  assert.equal(await a.ids.displayIdFor("account", 7), "restricted");
  await assert.rejects(a.ids.publicIdFor("account", 7), status("restricted", 409));
  await assert.rejects(a.ids.displayIdFor("account", { bad: 1 }), status("invalid_key", 400));   // other errors still throw
});

test("T12 the one redactionFilter also masks Aadhaar-shaped numbers (39 R06), before the phone rule, and keeps opaque IDs", () => {
  const filter = createRedactionFilter();
  const AADHAAR = "234123412346";                                              // Verhoeff-valid
  for (const n of [AADHAAR, "2341 2341 2346", "2341-2341-2346", "987654321098", "919876543210"])   // checksum or not; Aadhaar before phone
    assert.equal(filter.text(`kyc ${n} done`), "kyc [aadhaar] done", n);
  assert.equal(filter.text(`call ${PHONE}`), "call [phone]");
  assert.equal(filter.text("order 1234567890123"), "order 1234567890123");     // 13 digits: not Aadhaar-shaped
  const id = newPublicId();
  assert.ok(filter.text(`actor ${id}`).includes(id));
  assert.deepEqual(filter.clean({ aadhaarNumber: "x", Aadhaar_No: "y", num: Number(AADHAAR), note: `n ${AADHAAR}`, count: 12 }),
    { aadhaarNumber: "[redacted]", Aadhaar_No: "[redacted]", num: "[aadhaar]", note: "n [aadhaar]", count: 12 });
});

test("T12 redactionFilter masks key formats (26) and extraPatterns after the built-ins; E.164 numbers only when asked", () => {
  const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA9876543210\n+91 98765 43210abc\n-----END RSA PRIVATE KEY-----";
  const filter = createRedactionFilter({}, { extraPatterns: [{ name: "employee-id", pattern: /EMP-\d{6}/ }, { name: "ticket", pattern: /TCK\d+/gi }] });
  assert.equal(filter.text(`key ${pem} end`), "key [private-key] end");
  assert.equal(filter.text("stripe sk_live_abcdEFGH1234 and sk_test_ZZZZ99998888 rk_live_Q1w2E3r4"), "stripe [secret-key] and [secret-key] [secret-key]");
  assert.equal(filter.text("aws AKIAIOSFODNN7EXAMPLE"), "aws [aws-key]");
  assert.equal(filter.text(`by EMP-123456 re tck77 for ${EMAIL}`), "by [employee-id] re [ticket] for [email]");
  assert.equal(filter.text("by EMP-123456 and EMP-654321"), "by [employee-id] and [employee-id]");   // every match, even without /g
  // After the built-ins: an extra pattern that would match an email sees "[email]" instead.
  assert.equal(createRedactionFilter({}, { extraPatterns: [{ name: "at-sign", pattern: /\S+@\S+/ }] }).text(`x ${EMAIL}`), "x [email]");
  assert.deepEqual(filter.clean({ note: "EMP-000001 sk_test_abcdefgh12" }), { note: "[employee-id] [secret-key]" });
  for (const bad of [[{ name: "Email", pattern: /x/ }], [{ name: "phone", pattern: /x/ }], [{ name: "ok", pattern: "x" }], "x"])
    assert.throws(() => createRedactionFilter({}, { extraPatterns: bad }));
  assert.ok(KEY_FORMATS.map((k) => k.name).join() === "private-key,secret-key,aws-key");
  // Phones: Indian mobiles by default; any E.164 number with phones: "e164".
  const intl = "call +44 20 7946 0958 or +14155552671 or +91 98765 43210";
  assert.equal(createRedactionFilter().text(intl), "call +44 20 7946 0958 or +14155552671 or [phone]");
  assert.equal(createRedactionFilter({}, { phones: "e164" }).text(intl), "call [phone] or [phone] or [phone]");
  assert.equal(createRedactionFilter({}, { phones: "e164" }).text("order 1234567 +12345"), "order 1234567 +12345");   // too short
  assert.throws(() => createRedactionFilter({}, { phones: "all" }));
});

test("T16 after erasure the audit trail keeps only the opaque ID; the mapping is restricted, then deleted when 17 erases", async () => {
  const a = setup();
  const { actorId } = await a.actors.register(a.admin, person(EMAIL, { businessCodes: ["CUST-77"] }));
  const pub = await a.ids.publicIdFor("customer", 1042, { subjectId: actorId });
  const pseudo = await a.ids.recipientIdFor("mailer", actorId);
  const reviewer = a.auditContext.fromRequest(a.req({ actorId: "rev1", actorType: "staff" }));
  const eraser = createIdentityEraser({ adapter: a.adapter }, { classIds: ["account.identifiers"] });
  const before = a.records();
  await eraser.restrict(actorId, "account.identifiers");
  await assert.rejects(a.ids.internalKeyFor("customer", pub), status("not_found", 404));
  await assert.rejects(a.ids.recipientIdFor("mailer", actorId), status("restricted", 409));   // no new disclosure
  assert.deepEqual(await a.actors.actorForSignIn(EMAIL), { allowed: false, reason: "disabled" });
  assert.equal((await a.ids.whoIs(reviewer, "recipient:mailer", pseudo)).restricted, true);   // r.8(3) investigation, recorded
  assert.equal(await eraser.holds(actorId, "account.identifiers"), true);
  assert.equal(await eraser.holds(actorId, "contact.email"), false);         // not this store's class
  await eraser.erase(actorId, "account.identifiers");
  assert.equal(await eraser.holds(actorId, "account.identifiers"), false);
  await assert.rejects(a.ids.whoIs(reviewer, "recipient:mailer", pseudo), status("not_found", 404));
  assert.equal((await a.actors.get(actorId)).status, "erased");               // the ID is kept, never reassigned
  assert.equal(await a.actors.isAvailable(EMAIL), true);                     // D2 default: released once erased
  const after = a.records();
  assert.deepEqual(after.slice(0, before.length), before);                     // nothing rewritten or deleted
  assert.ok(after.filter((r) => r.resourceType === "account").every((r) => r.subjectId === actorId));
  assert.deepEqual(findPersonalData(after, { knownValues: [EMAIL, PHONE, "CUST-77"] }), []);
  const b = setup({ registry: { reuse: "never" } });                          // D2 "never": claims outlive erasure
  const { actorId: x } = await b.actors.register(b.admin, person());
  const neverEraser = createIdentityEraser({ adapter: b.adapter }, { classIds: ["account.identifiers"], reuse: "never" });
  await neverEraser.erase(x, "account.identifiers");
  assert.equal(await neverEraser.holds(x, "account.identifiers"), false);
  assert.equal(await b.actors.isAvailable(EMAIL), false);
});

test("store down: a registration is refused with 503 and an alert, and nothing is half-written", async () => {
  const a = setup();
  a.adapter._setDown(true);
  await assert.rejects(a.actors.register(a.admin, person()), status("store_unavailable", 503));
  assert.ok(a.alerts.some((x) => x.name === "ids-store-unavailable"));
  a.adapter._setDown(false);
  a.auditAdapter._setDown(true);                                               // no account without its record (R08)
  await assert.rejects(a.actors.register(a.admin, person()), status("store_unavailable", 503));
  a.auditAdapter._setDown(false);
  assert.equal((await a.actors.list()).length, 0);
  assert.equal(await a.actors.isAvailable(EMAIL), true);
});

test("rule 9: bindings that use the same connection are called outside the transaction, so nothing deadlocks", async () => {
  const shared = createMemoryAdapter();
  const base = setup();
  const viaShared = async () => { await shared.transaction(async () => {}); };   // a binding on the same single connection
  const identifierHasher = { hash: async (typed) => { await viaShared(); return `h-${typed.toLowerCase()}`; } };
  const sessionStore = { terminateAllFor: async () => { await viaShared(); return { ended: 0 }; } };
  const authorizationGuard = { require: async (actor, permission, subjectId, ctx) => { await viaShared(); return base.registers && { allowed: true }; } };
  const recipientRegister = { get: (id) => (id === "mailer" ? { id } : undefined) };
  const deps = { adapter: shared, identifierHasher, sessionStore, authorizationGuard, recipientRegister, auditRecorder: base.auditRecorder,
    clockSource: { now: () => new Date() }, alertSink: { raise() {} } };
  const actors = createActorRegistry(deps, { purposeId: ADMIN });
  const ids = createIdentityMap(deps, { purposeId: SUPPORT });
  const work = (async () => {
    const { actorId } = await actors.register(base.admin, person());
    await actors.changeIdentifier(base.admin, actorId, { kind: "loginName", from: EMAIL, to: "p2@example.in" });
    await actors.disable(base.admin, actorId, { reason: "left" });
    const pseudo = await ids.recipientIdFor("mailer", actorId);
    await ids.whoIs(base.admin, "recipient:mailer", pseudo);
    return "done";
  })();
  const timeout = new Promise((resolve) => { setTimeout(() => resolve("deadlock"), 2000).unref(); });
  assert.equal(await Promise.race([work, timeout]), "done");
});

test("errors map to HTTP with no personal data; options are validated at start-up", () => {
  assert.deepEqual(toHttp(new IdError(409, "identifier_unavailable", "x")), { status: 409, body: { error: "identifier_unavailable", message: "x" } });
  assert.deepEqual(toHttp(new Error(`boom ${EMAIL}`)), { status: 500, body: { error: "internal", message: "Internal error" } });
  const a = setup();
  const deps = { adapter: a.adapter, identifierHasher: { hash: async () => "h" }, auditRecorder: a.auditRecorder, clockSource: { now: () => new Date() },
    alertSink: { raise() {} } };
  assert.throws(() => createActorRegistry(deps, {}), /purposeId/);
  assert.throws(() => createActorRegistry(deps, { purposeId: ADMIN, reuse: "sometimes" }), /D2/);
  assert.throws(() => createActorRegistry({ ...deps, purposeRegister: a.registers.purposeRegister }, { purposeId: "nope" }), /purposeRegister/);
  assert.throws(() => createIdentityMap(deps, { purposeId: SUPPORT }), /authorizationGuard/);
  assert.throws(() => createIdentityMap(deps, { purposeId: SUPPORT, recipientIds: "all", lookup: "owning-service" }), /D6/);
  assert.throws(() => createIdentityEraser({ adapter: a.adapter }, {}), /classIds/);
});
