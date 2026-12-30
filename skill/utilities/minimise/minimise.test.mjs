// Control 05 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/minimise/minimise.test.mjs
// Every test wires the REAL registers (27) and, where used, the REAL auditRecorder (13, default options), secretStore
// (26) and retentionSchedule (17). The erasure queue is a recorder that runs 17's own validateJob on each job.
// Host-tested: T03 (D2 decisions recorded, examine), T04 (01's notice list regenerated), T05's network capture of
// forms and SDKs, T06's end-to-end main task, T11 (URLs and browser storage), T12's log lines through redactionFilter,
// T13's direct database read and key location, T17 (28's checks), T18's release review. The utility opens no
// transaction (it stores nothing), so there is no deadlock case: seal before BEGIN, open after the read.

import assert from "node:assert/strict";
import { createDecipheriv, hkdfSync } from "node:crypto";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "../secrets/secrets.mjs";
import { createRetentionSchedule, processingLogFromAudit, validateJob } from "../erasure/erasure.mjs";
import { isSealedValue as exportIsSealed } from "../export/export.mjs";
import { validateInput } from "../webguard/webguard.mjs";
import {
  ALERTS, MinimiseError, createFieldCipher, inventoryGaps, isSealedValue, keyBytes, loadFieldLists, queueRemovedClass, toHttp,
} from "./minimise.mjs";

const PROFILE = "profile-service";
const KYC = "kyc-check";
const KEY = "field-key-govid";
const OLD_KEY = "field-key-govid-2025";
const store = { name: "main", country: "IN", region: "ap-south-1", encrypted: true };
const row = (cls, fields, purposeIds) => ({
  class: cls, principal: "customer", child: false, collectedAt: "signup form", services: ["api"], store,
  fields, purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, dataClasses, recipients = []) => ({ id, description: id, ground, kind: "service", dataClasses, recipients, exemption: null, owner: "dpo" });
const REGISTERS = {
  dataInventory: [
    row("profile.name", ["displayName", "users.display_name"], [PROFILE, KYC]), row("contact.phone", ["phone", "users.phone"], [PROFILE, KYC]),
    row("identity.govid", ["taxId"], [KYC]), row("profile.city", ["city"], [PROFILE]),
  ],
  purposeRegister: [
    purpose(PROFILE, "consent", ["profile.name", "contact.phone", "profile.city"]),
    purpose(KYC, "s.7(b)", ["profile.name", "identity.govid", "contact.phone"], ["kyc-bureau"]),
  ],
  recipientRegister: [{
    id: "kyc-bureau", name: "KYC Bureau", role: "processor", dataClasses: ["profile.name", "identity.govid"], purposeIds: [KYC],
    ground: "s.7(b)", country: "IN", region: "ap-south-1",
    contract: { ref: "c-1", date: "2026-01-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/kyc.ts",
  }],
};
// s.7(b) needs its basis written down (04).
REGISTERS.purposeRegister[1].groundBasis = "KYC direction";
const SPECS = {
  "profile.update": { kind: "write", store: "main", purposeId: PROFILE, fields: ["displayName", "phone", "city"], required: ["displayName"] },
  "kyc.submit": { kind: "write", store: "main", purposeId: KYC, fields: ["taxId"], required: ["taxId"] },
  "profile.self": { kind: "response", store: "main", purposeId: PROFILE, fields: ["displayName", "phone"], nonPersonal: ["id"], partial: { phone: { keepLast: 4 } } },
  "kyc.bureau": { kind: "outbound", store: "main", purposeId: KYC, recipientId: "kyc-bureau", fields: ["displayName", "taxId"] },
  "profile.snapshot": { kind: "snapshot", store: "main", purposeId: PROFILE, fields: ["displayName", "city"] },
};
const RETENTION = [
  { classId: "profile.name", retainDays: null, owner: "dpo" },
  { classId: "profile.city", retainDays: null, owner: "dpo" },
];

function setup({ specs = SPECS, highRiskClasses = { "identity.govid": { keyId: KEY, previousKeyIds: [OLD_KEY] } }, secrets, rightsPurposeIds } = {}) {
  const registers = loadRegisters(REGISTERS);
  const alerts = [];
  const alertSink = { raise: (name, details) => { alerts.push({ name, details }); } };
  const clockSource = { now: () => new Date("2026-06-01T10:00:00.000Z") };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });   // defaults: purposeId required
  const provider = createMemoryProvider(secrets ?? { [KEY]: "a1".repeat(32), [OLD_KEY]: "b2".repeat(32) });
  const secretStore = createSecretStore({
    provider, clockSource, alertSink,
    inventory: [KEY, OLD_KEY].map((name) => ({ name, purpose: "field encryption", owner: "security-lead", kind: "encryption-key", minBytes: 32, encoding: "hex", rotationDays: 365, required: false })),
  });
  const retentionSchedule = createRetentionSchedule(RETENTION);
  const fieldAllowList = loadFieldLists(specs, { ...registers, retentionSchedule });
  const fieldCipher = createFieldCipher({ dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink }, { highRiskClasses, rightsPurposeIds });
  return { registers, alerts, auditAdapter, provider, fieldAllowList, fieldCipher, retentionSchedule };
}
const ctx = { actorId: "s-17", actorType: "staff", requestId: "req-1", sourceAddress: "10.0.0.1" };
const refused = (status, code) => (e) => { assert.equal(e.status, status); assert.equal(e.code, code); return true; };
const loadWith = (extra) => {
  const registers = loadRegisters(REGISTERS);
  return () => loadFieldLists({ ...SPECS, ...extra }, { ...registers, retentionSchedule: createRetentionSchedule(RETENTION) });
};

// ---- Necessity ---------------------------------------------------------------------------------------------------

test("T01 a list naming a field that is not in dataInventory refuses to load, and inventoryGaps finds schema columns missing from it", () => {
  assert.throws(loadWith({ x: { kind: "write", store: "main", purposeId: PROFILE, fields: ["displayName", "dateOfBirth"] } }),
    (e) => e.code === "bad_field_list" && /dateOfBirth is not in dataInventory/.test(e.message));
  const { registers } = setup();
  const columns = [{ store: "main", field: "displayName" }, { store: "main", field: "salary" }, { store: "main", field: "id" }];
  assert.deepEqual(inventoryGaps(registers.dataInventory, columns, [{ store: "main", field: "id" }]), [{ store: "main", field: "salary" }]);
});

test("T02 a field whose inventory row does not list the purpose cannot be in that purpose's list", () => {
  // taxId is inventoried for kyc-check only: profile-service may not collect, show or send it.
  for (const kind of ["write", "response", "snapshot"])
    assert.throws(loadWith({ x: { kind, store: "main", purposeId: PROFILE, fields: ["taxId"] } }), /taxId \(identity.govid\) is not needed by purpose profile-service/);
  assert.throws(loadWith({ x: { kind: "write", store: "main", purposeId: "no-such-purpose", fields: [] } }), /purposeId is not in purposeRegister/);
  assert.throws(loadWith({ x: { kind: "response", store: "main", purposeId: PROFILE, fields: [], nonPersonal: ["phone"] } }), /phone is personal data/);
});

test("T05 a form list binds only inventoried fields its purpose needs: an offered contact list is refused", () => {
  const { fieldAllowList } = setup();
  assert.throws(() => fieldAllowList.bind("profile.update", { displayName: "A", contacts: [{ name: "B", phone: "1" }] }), refused(400, "unknown_fields"));
});

test("T06 optional fields left empty do not block the write; only required ones are enforced", () => {
  const { fieldAllowList } = setup();
  assert.deepEqual(fieldAllowList.bind("profile.update", { displayName: "Asha" }), { displayName: "Asha" });
  assert.throws(() => fieldAllowList.bind("profile.update", { city: "Pune" }), (e) => refused(400, "missing_fields")(e) && e.fields.includes("displayName"));
  assert.throws(() => fieldAllowList.bind("profile.update", { displayName: "" }), refused(400, "missing_fields"));
  assert.throws(loadWith({ x: { kind: "response", store: "main", purposeId: PROFILE, fields: ["city"], required: ["city"] } }), /only a write list/);
});

// ---- Input and output -------------------------------------------------------------------------------------------

test("T07 a write with an extra field (role, status) is a 400 that returns nothing to persist", () => {
  const { fieldAllowList } = setup();
  for (const body of [{ displayName: "A", role: "admin" }, { displayName: "A", status: "verified" }, JSON.parse('{"displayName":"A","__proto__":{"admin":true}}')]) {
    let out;
    assert.throws(() => { out = fieldAllowList.bind("profile.update", body); }, refused(400, "unknown_fields"));
    assert.equal(out, undefined);
  }
  for (const body of [null, [], "displayName=A", Object.create({ displayName: "A" })])
    assert.throws(() => fieldAllowList.bind("profile.update", body), refused(400, "bad_body"));
  const bound = fieldAllowList.bind("profile.update", { displayName: "A", city: "Pune" });
  assert.deepEqual(Object.keys(bound).sort(), ["city", "displayName"]);
  assert.equal(toHttp(new MinimiseError(400, "unknown_fields", "1 field(s) not accepted here", ["role"])).body.fields[0], "role");
  assert.throws(() => fieldAllowList.bind("profile.self", {}), refused(500, "wrong_list_kind"));
});

// Inventory fields named table.column (27 D2) with the API names the routes use.
const API_SPECS = {
  "profile.edit": { kind: "write", store: "main", purposeId: PROFILE, required: ["displayName"],
    fields: [{ field: "users.display_name", as: "displayName" }, { field: "users.phone", as: "phone" }] },
  "profile.card": { kind: "response", store: "main", purposeId: PROFILE, nonPersonal: [{ field: "users.id", as: "id" }],
    fields: [{ field: "users.display_name", as: "displayName" }, { field: "users.phone", as: "phone" }], partial: { phone: { keepLast: 4 } } },
};

test("T07 a list entry may give an inventory field an API name: bind reads API names and returns inventory names", () => {
  const { fieldAllowList } = setup({ specs: { ...SPECS, ...API_SPECS } });
  assert.deepEqual(fieldAllowList.bind("profile.edit", { displayName: "Asha", phone: "9876543210" }),
    { "users.display_name": "Asha", "users.phone": "9876543210" });
  assert.throws(() => fieldAllowList.bind("profile.edit", { "users.display_name": "Asha" }), (e) => e.code === "unknown_fields" && e.fields[0] === "users.display_name");
  assert.throws(() => fieldAllowList.bind("profile.edit", { phone: "1" }), (e) => e.code === "missing_fields" && e.fields[0] === "displayName");
  assert.deepEqual(fieldAllowList.bind("profile.update", { displayName: "A" }), { displayName: "A" });   // bare names keep working
  assert.throws(loadWith({ x: { kind: "write", store: "main", purposeId: PROFILE, fields: [{ field: "users.salary", as: "salary" }] } }), /users.salary is not in dataInventory/);
  assert.throws(loadWith({ x: { kind: "write", store: "main", purposeId: PROFILE, fields: [{ field: "users.phone", as: "phone" }, "phone"] } }), /listed twice/);
});

test("T07 10's schema is built from 05's API names; checkSchema catches a listed field the schema lacks, and 10 runs before 05", () => {
  const { fieldAllowList } = setup({ specs: { ...SPECS, ...API_SPECS } });
  assert.deepEqual(fieldAllowList.schemaKeys("profile.edit"), ["displayName", "phone"]);
  const schema = Object.fromEntries(fieldAllowList.schemaKeys("profile.edit").map((k) => [k, { type: "string", maxBytes: 80 }]));
  assert.deepEqual(fieldAllowList.checkSchema("profile.edit", schema), { ok: true, missing: [], extra: [] });
  const stale = { displayName: { type: "string", maxBytes: 80 }, nickname: { type: "string", maxBytes: 20 } };   // phone forgotten
  assert.deepEqual(fieldAllowList.checkSchema("profile.edit", stale), { ok: false, missing: ["phone"], extra: ["nickname"] });
  const body = { displayName: "Asha", phone: "9876543210" };
  assert.deepEqual(fieldAllowList.bind("profile.edit", validateInput(body, schema)), { "users.display_name": "Asha", "users.phone": "9876543210" });
});

test("T08 a response is built from its list: a new column on the record changes nothing", () => {
  const { fieldAllowList } = setup();
  const before = fieldAllowList.shape("profile.self", { id: "u1", displayName: "Asha", phone: "9876543210" });
  const after = fieldAllowList.shape("profile.self", { id: "u1", displayName: "Asha", phone: "9876543210", taxId: "v1:xxxxxxxxxxxxxxxxxxxx", passwordHash: "h", city: "Pune" });
  assert.deepEqual(after, before);
  assert.deepEqual(Object.keys(after).sort(), ["displayName", "id", "phone"]);
});

test("T08 shape reads inventory names and returns API names; partial is keyed by the API name", () => {
  const { fieldAllowList } = setup({ specs: { ...SPECS, ...API_SPECS } });
  assert.deepEqual(fieldAllowList.shape("profile.card", { "users.id": "u1", "users.display_name": "Asha", "users.phone": "9876543210", "users.password_hash": "x" }),
    { displayName: "Asha", phone: "3210", id: "u1" });
});

test("T09 an outbound payload needs a list agreed with a registered recipient and carries exactly its fields", () => {
  const { fieldAllowList } = setup();
  const payload = fieldAllowList.shape("kyc.bureau", { displayName: "Asha", taxId: "ABCDE1234F", phone: "98", city: "Pune" });
  assert.deepEqual(payload, { displayName: "Asha", taxId: "ABCDE1234F" });
  assert.equal(fieldAllowList.check("kyc.bureau", payload).ok, true);
  assert.throws(loadWith({ x: { kind: "outbound", store: "main", purposeId: KYC, recipientId: "unknown-crm", fields: ["displayName"] } }), /not in recipientRegister/);
  assert.throws(loadWith({ x: { kind: "outbound", store: "main", purposeId: PROFILE, recipientId: "kyc-bureau", fields: ["displayName"] } }), /not allowed for profile-service/);
  assert.throws(loadWith({ x: { kind: "outbound", store: "main", purposeId: KYC, fields: ["displayName"] } }), /recipientId is not in recipientRegister/);
  // phone is used for kyc-check, but not agreed with the bureau (27 lists only name and government ID).
  assert.throws(loadWith({ x: { kind: "outbound", store: "main", purposeId: KYC, recipientId: "kyc-bureau", fields: ["displayName", "phone"] } }), /phone \(contact.phone\) is not agreed with kyc-bureau/);
});

test("T10 a field the screen shows only in part leaves the server as that part only", () => {
  const { fieldAllowList } = setup();
  assert.equal(fieldAllowList.shape("profile.self", { displayName: "A", phone: "9876543210" }).phone, "3210");
  assert.equal(fieldAllowList.shape("profile.self", { displayName: "A", phone: null }).phone, null);
  assert.throws(loadWith({ x: { kind: "write", store: "main", purposeId: PROFILE, fields: ["phone"], partial: { phone: { keepLast: 4 } } } }), /partial is for response and outbound/);
});

test("T12 refusals carry field names only, never the submitted values", async () => {
  const { fieldAllowList, fieldCipher } = setup();
  const secret = "9876543210-PERSONAL";
  const errors = [];
  for (const body of [{ displayName: "A", [secret]: 1 }, { displayName: "A", role: secret }, { phone: secret }]) {
    try { fieldAllowList.bind("profile.update", body); } catch (e) { errors.push(e); }
  }
  try { await fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: KYC }, { taxId: secret }, ["taxId"]); } catch (e) { errors.push(e); }
  try { fieldAllowList.shape("profile.self", { displayName: "A", phone: `v1:${"Q".repeat(30)}` }); } catch (e) { errors.push(e); }
  assert.equal(errors.length, 5);
  for (const e of errors) assert.ok(!JSON.stringify({ m: e.message, f: e.fields, h: toHttp(e) }).includes("9876543210"), e.code);
  assert.equal(errors[0].fields.length, 0, "a key that is not a field name is counted, not echoed");
});

// ---- Storage ----------------------------------------------------------------------------------------------------

test("T13 high-risk fields are stored in the kit's sealed v1 format under a secretStore key; the stored value holds no plaintext", async () => {
  const { fieldAllowList, fieldCipher, alerts } = setup();
  assert.equal(fieldCipher.provisional, false);
  assert.deepEqual(await fieldCipher.checkKeys(), { checked: 2 });
  const bound = fieldAllowList.bind("kyc.submit", { taxId: "ABCDE1234F" });
  const stored = await fieldCipher.seal({ store: "main", subjectId: "u1" }, { ...bound, displayName: "Asha" });
  assert.equal(stored.displayName, "Asha");                                        // not high-risk: unchanged
  assert.ok(isSealedValue(stored.taxId) && exportIsSealed(stored.taxId), "19 recognises it as the kit's sealed format");
  assert.ok(!stored.taxId.includes("ABCDE") && !Buffer.from(stored.taxId.slice(3), "base64url").toString("latin1").includes("ABCDE"));
  // 18's layout: iv 12 | tag 16 | ciphertext, AES-256-GCM over JSON, key = HKDF(secret).
  const b = Buffer.from(stored.taxId.slice(3), "base64url");
  const key = Buffer.from(hkdfSync("sha256", Buffer.from("a1".repeat(32), "hex"), Buffer.alloc(0), "dpdp-kit field v1", 32));
  const d = createDecipheriv("aes-256-gcm", key, b.subarray(0, 12)).setAAD(Buffer.from("dpdp-kit field v1\nmain\ntaxId\nu1"));
  d.setAuthTag(b.subarray(12, 28));
  assert.equal(JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString()), "ABCDE1234F");
  // The row as the database holds it: the check finds plaintext left by a missing backfill.
  assert.deepEqual(fieldCipher.findPlaintext("main", [stored, { taxId: "ABCDE1234F", displayName: "B" }]), [{ index: 1, field: "taxId" }]);
  await assert.rejects(fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: KYC }, { taxId: "ABCDE1234F" }, ["taxId"]), refused(500, "plaintext_high_risk"));
  assert.ok(alerts.some((a) => a.name === ALERTS.plaintext));
  // Bound to its row: the value copied to another person does not decrypt.
  await assert.rejects(fieldCipher.open(ctx, { store: "main", subjectId: "u2", purposeId: KYC }, stored, ["taxId"]), refused(500, "undecryptable"));
  assert.ok(alerts.some((a) => a.name === ALERTS.undecryptable && !JSON.stringify(a.details).includes("ABCDE")));
});

test("T13 keys come from secretStore, counted in bytes; a short, missing or unknown key refuses", async () => {
  assert.equal(keyBytes("a1".repeat(32)), 32);
  assert.equal(keyBytes("é".repeat(16)), 32);                                      // 16 characters, 32 bytes
  const short = setup({ secrets: { [KEY]: "a1".repeat(31), [OLD_KEY]: "b2".repeat(32) } });
  await assert.rejects(short.fieldCipher.seal({ store: "main", subjectId: "u1" }, { taxId: "X" }), (e) => e.status === 500);   // 26 refuses it
  const { registers } = setup();
  const base = { dataInventory: registers.dataInventory, secretStore: { read: async () => null }, auditRecorder: { write: async () => ({}) }, alertSink: { raise() {} } };
  const bare = createFieldCipher({ ...base, secretStore: { read: async () => "é".repeat(15) } }, { highRiskClasses: { "identity.govid": KEY } });
  await assert.rejects(bare.seal({ store: "main", subjectId: "u1" }, { taxId: "X" }), refused(500, "weak_key"));   // 30 bytes, here too
  await assert.rejects(createFieldCipher(base, { highRiskClasses: { "identity.govid": KEY } }).seal({ store: "main", subjectId: "u1" }, { taxId: "X" }), refused(500, "key_missing"));
  assert.throws(() => createFieldCipher(base, { highRiskClasses: { "identity.gov-id": KEY } }), /not a dataInventory class/);
  const alerts = [];
  const none = createFieldCipher({ ...base, alertSink: { raise: (n) => alerts.push(n) } }, { highRiskClasses: {} });
  assert.equal(none.provisional, true);
  assert.deepEqual(alerts, [ALERTS.noHighRisk]);
});

test("T13 a rotated key: old values open with a previous key, new values seal with the current one", async () => {
  const old = setup({ highRiskClasses: { "identity.govid": OLD_KEY } });
  const sealedOld = await old.fieldCipher.seal({ store: "main", subjectId: "u1" }, { taxId: "OLD1" });
  const { fieldCipher } = setup();
  const out = await fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: KYC }, sealedOld, ["taxId"]);
  assert.equal(out.taxId, "OLD1");
});

test("T14 each decryption writes one data.read event through the real recorder before the value is returned", async () => {
  const { fieldCipher, auditAdapter } = setup();
  const stored = await fieldCipher.seal({ store: "main", subjectId: "u1" }, { taxId: "ABCDE1234F", displayName: "Asha" });
  const out = await fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: KYC, resourceType: "customer", resourceId: "cust-1" }, stored, ["taxId"]);
  assert.deepEqual(out, { taxId: "ABCDE1234F", displayName: "Asha" });
  const recs = auditAdapter.records();
  assert.equal(recs.length, 1);
  assert.deepEqual({ ...recs[0], eventId: undefined, at: undefined }, {
    eventId: undefined, at: undefined, eventType: "data.read", outcome: "success", actorId: "s-17", actorType: "staff",
    subjectId: "u1", resourceType: "customer", resourceId: "cust-1", purposeId: KYC, requestId: "req-1",
    sourceAddress: "10.0.0.1", dataClasses: ["identity.govid"],
  });
  assert.ok(!JSON.stringify(recs[0]).includes("ABCDE"));
  // 17 reads it as processing of the class (the start of the r.8(3) year).
  const last = await processingLogFromAudit({ recordsFor: () => auditAdapter.records() }).lastProcessedAt("u1", "identity.govid");
  assert.equal(last?.toISOString(), "2026-06-01T10:00:00.000Z");
});

test("T14 no audit record, no plaintext: the audit store down refuses with 503; a wrong purpose or a non-high-risk field is refused", async () => {
  const { fieldCipher, auditAdapter } = setup();
  const stored = await fieldCipher.seal({ store: "main", subjectId: "u1" }, { taxId: "ABCDE1234F" });
  auditAdapter._setDown(true);
  let out;
  await assert.rejects(async () => { out = await fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: KYC }, stored, ["taxId"]); },
    (e) => e.status === 503 && toHttp(e).status === 503);
  assert.equal(out, undefined);
  auditAdapter._setDown(false);
  await assert.rejects(fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: PROFILE }, stored, ["taxId"]), refused(403, "purpose_mismatch"));
  await assert.rejects(fieldCipher.open(ctx, { store: "main", subjectId: "u1", purposeId: KYC }, stored, ["displayName"]), refused(500, "not_high_risk"));
  await assert.rejects(fieldCipher.open({}, { store: "main", subjectId: "u1", purposeId: KYC }, stored, ["taxId"]), refused(401, "unauthenticated"));
  assert.equal(auditAdapter.records().length, 0);
});

test("T14 the rights desk (19's store reader) opens a field under its own purpose only with a rightsRequestId, and is audited with it", async () => {
  const { fieldCipher, auditAdapter } = setup({ rightsPurposeIds: ["rights-requests"] });
  const stored = await fieldCipher.seal({ store: "main", subjectId: "u1" }, { taxId: "ABCDE1234F" });
  const ref = { store: "main", subjectId: "u1", purposeId: "rights-requests" };
  await assert.rejects(fieldCipher.open(ctx, ref, stored, ["taxId"]), refused(403, "purpose_mismatch"));
  const out = await fieldCipher.open(ctx, { ...ref, rightsRequestId: "rr-9" }, stored, ["taxId"]);
  assert.equal(out.taxId, "ABCDE1234F");
  assert.equal(auditAdapter.records().length, 1);
  assert.equal(auditAdapter.records()[0].rightsRequestId, "rr-9");
});

test("T15 a stored snapshot is reduced to its list and every class it holds has a retention in retentionSchedule", () => {
  const { fieldAllowList } = setup();
  const raw = { displayName: "Asha", city: "Pune", phone: "98", partnerScore: 712, rawHeaders: { cookie: "x" } };
  assert.deepEqual(fieldAllowList.shape("profile.snapshot", raw), { displayName: "Asha", city: "Pune" });
  assert.deepEqual([...fieldAllowList.classesOf("profile.snapshot")].sort(), ["profile.city", "profile.name"]);
  assert.throws(loadWith({ x: { kind: "snapshot", store: "main", purposeId: PROFILE, fields: ["phone"] } }), /contact.phone has no retention/);
  const registers = loadRegisters(REGISTERS);
  assert.throws(() => loadFieldLists({ s: SPECS["profile.snapshot"] }, registers), /needs retentionSchedule/);
});

test("T16 a class removed from use goes to erasureQueue per person with trigger field_removed, only once no list carries it", async () => {
  const { registers, retentionSchedule } = setup();
  const jobs = [];
  const erasureQueue = { request: async (job) => { validateJob(job); jobs.push(job); return { jobIds: [`j-${jobs.length}`], created: 1 }; } };
  const inUse = loadFieldLists(SPECS, { ...registers, retentionSchedule });
  await assert.rejects(queueRemovedClass({ fieldAllowList: inUse, erasureQueue }, "profile.city", ["u1"]), refused(409, "still_collected"));
  assert.equal(jobs.length, 0);
  const { "profile.snapshot": _s, ...rest } = SPECS;
  const specs = { ...rest, "profile.update": { ...SPECS["profile.update"], fields: ["displayName", "phone"] } };
  const after = loadFieldLists(specs, { ...registers, retentionSchedule });
  const res = await queueRemovedClass({ fieldAllowList: after, erasureQueue }, "profile.city", ["u1", "u2", "u1"]);
  assert.deepEqual(res, { queued: 2, jobIds: ["j-1", "j-2"] });
  assert.deepEqual(jobs, [
    { subjectId: "u1", classIds: ["profile.city"], trigger: "field_removed" },
    { subjectId: "u2", classIds: ["profile.city"], trigger: "field_removed" },
  ]);
});

// ---- Change control ---------------------------------------------------------------------------------------------

test("T18 a new personal column with no inventory entry is reported, so the release review fails", () => {
  const { registers } = setup();
  const columns = [...["displayName", "phone", "taxId", "city"].map((field) => ({ store: "main", field })), { store: "main", field: "aadhaarLast4" }];
  assert.deepEqual(inventoryGaps(registers.dataInventory, columns), [{ store: "main", field: "aadhaarLast4" }]);
});

test("T19 the CI field-list check fails when a response gains an extra field", () => {
  const { fieldAllowList } = setup();
  assert.deepEqual(fieldAllowList.check("profile.self", { id: "u1", displayName: "A", phone: "3210" }), { ok: true, extra: [] });
  assert.deepEqual(fieldAllowList.check("profile.self", { id: "u1", displayName: "A", email: "a@x.in" }), { ok: false, extra: ["email"] });
  assert.equal(fieldAllowList.check("profile.self", null).ok, false);
  const named = setup({ specs: { ...SPECS, ...API_SPECS } }).fieldAllowList;                   // API names, not inventory names
  assert.deepEqual(named.check("profile.card", { id: "u1", displayName: "A", phone: "3210" }), { ok: true, extra: [] });
  assert.deepEqual(named.check("profile.card", { "users.display_name": "A" }), { ok: false, extra: ["users.display_name"] });
});
