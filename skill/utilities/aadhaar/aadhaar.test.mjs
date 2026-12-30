// Control 39 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/aadhaar/aadhaar.test.mjs
// Every test wires the REAL registers (27), auditRecorder (13, default options), secretStore (26), fieldCipher (05),
// authorizationGuard (07), redactionFilter (08) and 28's scanner; only the vault store is the in-memory adapter.
// Host-tested: T01's search of forms for Aadhaar fields, T02's identity screen, T03's schema search, T04's direct
// database query and the HSM key location (examine), T05's rendered screens and documents, T06's request that errors
// end to end (logs, traces), T07's real OCR of stored images, T10's scan of non-production databases (28's checks).
// Numbers here are generated to pass Verhoeff; none is a real Aadhaar number.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "../secrets/secrets.mjs";
import { createFieldCipher } from "../minimise/minimise.mjs";
import { createRedactionFilter } from "../ids/ids.mjs";
import { scanRows, scanText, verhoeffValid as maskingVerhoeff } from "../masking/masking.mjs";
import {
  ALERTS, AadhaarError, DEFAULTS, HSM_PROTECTION, REDACTED, assertNoAadhaar, checkDocument, createAadhaarHandling,
  createMemoryVaultAdapter, findAadhaar, isAadhaarNumber, last4, maskAadhaar, redactAadhaar, toHttp, verhoeffValid,
  withAadhaarRedaction,
} from "./aadhaar.mjs";

const KYC = "kyc-check";
const PROFILE = "profile-service";
const SEC = "security-monitoring";
const KEY = "aadhaar-vault-key";
const CLS = DEFAULTS.aadhaarClass;
const aadhaarLike = (base = "23456789012") => { for (let d = 0; d < 10; d++) if (maskingVerhoeff(base + d)) return base + d; throw new Error("none"); };
const NUM = aadhaarLike();
const NUM2 = aadhaarLike("87654321098");
const BAD = NUM.slice(0, 11) + String((Number(NUM[11]) + 1) % 10);        // wrong check digit

const mainStore = { name: "main", country: "IN", region: "ap-south-1", encrypted: true };
const vaultStore = { name: "aadhaar-vault", country: "IN", region: "ap-south-1", encrypted: true };
const row = (cls, store, fields, purposeIds) => ({ class: cls, principal: "customer", child: false, collectedAt: "kyc form",
  services: ["api"], store, fields, purposeIds, retentionClass: "kyc", deletion: "hard delete by 17", codeRef: "src/kyc.ts" });
const purpose = (id, dataClasses, extra = {}) => ({ id, description: id, ground: "consent", kind: "service", dataClasses,
  recipients: [], exemption: null, owner: "dpo", ...extra });
// KYC's data classes are those of the inventory rows that list it, so each variant stays a valid register (27).
const registerFiles = ({ vaultRows = [row(CLS, vaultStore, ["aadhaarNumber"], [KYC])], ref = true, extraRows = [] } = {}) => {
  const inventory = [
    row("profile.name", mainStore, ["displayName"], [PROFILE, KYC]),
    ...(ref ? [row("identity.aadhaar-ref", mainStore, ["aadhaarRef", "aadhaarLast4"], [KYC])] : []),
    row("security.address", mainStore, ["lastAddress"], [SEC]),
    ...vaultRows, ...extraRows,
  ];
  const kycClasses = [...new Set(inventory.filter((r) => r.purposeIds.includes(KYC)).map((r) => r.class))];
  return {
    dataInventory: inventory,
    purposeRegister: [purpose(PROFILE, ["profile.name"]), purpose(KYC, kycClasses),
      purpose(SEC, ["security.address"], { ground: "s.7(i)", groundBasis: "employment security duty" })],
    recipientRegister: [],
  };
};
const VAULT_OPTIONS = { need: "number", storage: "vault", reveal: "service-role", legalBasis: { [KYC]: "Statute X s.1 (counsel memo 7)" },
  identityDocuments: ["aadhaar", "passport", "voter-id"], keyProtection: HSM_PROTECTION };

function setup({ options = VAULT_OPTIONS, files = registerFiles(), highRisk = { [CLS]: KEY }, sharedConnection = false, failurePolicy } = {}) {
  const alerts = [];
  const alertSink = { raise: (name, details) => { alerts.push({ name, ...details }); } };
  const clockSource = { now: () => new Date("2026-12-29T10:00:00.000Z") };
  const registers = loadRegisters(files);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink, ...(failurePolicy ? { failurePolicy } : {}) });   // defaults unless a test sets D2
  const secretStore = createSecretStore({ provider: createMemoryProvider({ [KEY]: "c3".repeat(32) }), clockSource, alertSink,
    inventory: [{ name: KEY, purpose: "aadhaar vault", owner: "security-lead", kind: "encryption-key", minBytes: 32, encoding: "hex", rotationDays: 365, required: false }] });
  const fieldCipher = createFieldCipher({ dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink }, { highRiskClasses: highRisk });
  const adapter = createMemoryVaultAdapter();
  const base = createMemoryRoleStore({ actors: { "kyc-svc": "service", "other-svc": "service", s1: "staff" },
    assignments: [["kyc-svc", "aadhaar-revealer"], ["s1", "aadhaar-revealer"]] });
  // sharedConnection: the role store reads through the vault's one connection, so a guard call inside a vault
  // transaction would wait for itself (utilities rule 9).
  const roleStore = sharedConnection ? { ...base, rolesFor: async (id, tx) => { await adapter.transaction(async () => {}); return base.rolesFor(id, tx); } } : base;
  const authorizationGuard = createAuthorizationGuard({
    catalogue: loadCatalogue({ version: "1", permissions: { [DEFAULTS.revealPermission]: { event: null } },
      roles: { "aadhaar-revealer": { permissions: [DEFAULTS.revealPermission] } } }),
    roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SEC, purposeRegister: registers.purposeRegister,
  });
  const make = (opts = options) => createAadhaarHandling({ adapter, fieldCipher, authorizationGuard, auditRecorder,
    purposeRegister: registers.purposeRegister, dataInventory: registers.dataInventory, alertSink, clockSource }, opts);
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, registers, auditAdapter, adapter, fieldCipher, authorizationGuard, make, records, aadhaar: make() };
}
const user = { actorId: "u1", actorType: "user", requestId: "req-1", sourceAddress: "10.0.0.1" };
const svc = { actorId: "kyc-svc", actorType: "service", requestId: "req-2", sourceAddress: null };
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && e.code === code);
const throwsWith = (fn, status, code) => assert.throws(fn, (e) => e.status === status && e.code === code);
const hasDigits = (v) => JSON.stringify(v).includes(NUM) || JSON.stringify(v).includes(NUM.slice(0, 8));

// ---- R01, R02, R11: whether Aadhaar is taken at all ----------------------------------------------------------------

test("T01 by default (D1 no Aadhaar) the number is refused, and registers listing the class refuse to start", async () => {
  const { make } = setup({ files: registerFiles({ vaultRows: [], ref: false }), highRisk: {}, options: {} });
  const none = make({});
  assert.equal(none.decisions.need, "none");
  await rejectsWith(none.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM }), 403, "aadhaar_not_collected");
  assert.throws(() => setup().make({}), /D1 is "no Aadhaar"/);                         // class still in the registers
});

test("T01 only a purpose with a recorded legal basis that lists the class may collect; a TBD basis is refused and alerted", async () => {
  const { aadhaar, make, alerts } = setup();
  await rejectsWith(aadhaar.collect(user, { subjectId: "u1", purposeId: PROFILE, number: NUM }), 403, "aadhaar_purpose_not_allowed");
  assert.throws(() => make({ ...VAULT_OPTIONS, legalBasis: {} }), /no D1 legal basis: kyc-check/);
  assert.throws(() => make({ ...VAULT_OPTIONS, legalBasis: { [KYC]: "x", [PROFILE]: "y" } }), /profile-service does not list identity.aadhaar/);
  const tbd = make({ ...VAULT_OPTIONS, legalBasis: { [KYC]: "TBD — legal owner" } });
  assert.equal(tbd.provisional, true);
  assert.deepEqual(tbd.provisionalReasons, ["legal-basis:kyc-check"]);
  assert.ok(alerts.some((a) => a.name === ALERTS.basisUndecided && a.purposeIds.includes(KYC)));
  await rejectsWith(tbd.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM }), 403, "aadhaar_basis_undecided");
  assert.equal(aadhaar.provisional, false);
});

test("T02 the identity step offers another document unless a cited law makes Aadhaar mandatory; TBD is not a citation", () => {
  const { make, aadhaar } = setup();
  assert.deepEqual(aadhaar.identityDocuments(), ["aadhaar", "passport", "voter-id"]);
  assert.throws(() => make({ ...VAULT_OPTIONS, identityDocuments: ["aadhaar"] }), /R02/);
  assert.throws(() => make({ ...VAULT_OPTIONS, identityDocuments: ["aadhaar"], aadhaarMandatoryBy: "TBD — counsel" }), /R02/);
  assert.deepEqual(make({ ...VAULT_OPTIONS, identityDocuments: ["aadhaar"], aadhaarMandatoryBy: "Statute X s.1" }).identityDocuments(), ["aadhaar"]);
});

test("T11 under D1 offline verification a full number is refused; only the method, reference and last 4 are kept", () => {
  // No vault: the Aadhaar class holds only the offline result in the main store.
  const files = registerFiles({ ref: false, vaultRows: [row(CLS, mainStore, ["aadhaarLast4", "aadhaarVerificationRef"], [KYC])] });
  const { aadhaar: offline } = setup({ files, highRisk: {}, options: { need: "offline", legalBasis: { [KYC]: "Statute X s.1" }, identityDocuments: ["aadhaar", "passport"] } });
  return (async () => {
    await rejectsWith(offline.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM }), 403, "aadhaar_number_refused");
    const r = offline.acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "digilocker", verificationRef: "dl-7f3a", last4: NUM.slice(-4) });
    assert.deepEqual(Object.keys(r).sort(), ["last4", "method", "purposeId", "subjectId", "verificationRef", "verifiedAt"]);
    throwsWith(() => offline.acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "qr", verificationRef: `ref-${NUM}` }), 422, "aadhaar_in_payload");
    throwsWith(() => offline.acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "qr", verificationRef: `ref-${BAD}` }), 422, "aadhaar_in_payload");
    throwsWith(() => offline.acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "qr", verificationRef: "r1", aadhaar: NUM }), 400, "unknown_fields");
    throwsWith(() => offline.acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "qr", verificationRef: "r1", last4: NUM.slice(-6) }), 400, "invalid_last4");
    throwsWith(() => offline.acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "otp", verificationRef: "r1" }), 400, "invalid_method");
  })();
});

// ---- R03: biometrics -----------------------------------------------------------------------------------------------

test("T03 biometric data is refused wherever it is offered, and nothing is stored", async () => {
  const { aadhaar, adapter, make } = setup();
  await rejectsWith(aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM, fingerprint: "AAEC" }), 422, "biometric_refused");
  await rejectsWith(aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM, Face_Image: "..." }), 422, "biometric_refused");
  throwsWith(() => make().acceptOffline(user, { subjectId: "u1", purposeId: KYC, method: "qr", verificationRef: "r", pidBlock: "x" }), 422, "biometric_refused");
  assert.equal(adapter._rows().length, 0);
  assert.deepEqual(findAadhaar({ kyc: { iris: "..", ok: 1 } }), [{ kind: "biometric", where: "$.kyc.iris" }]);
  throwsWith(() => assertNoAadhaar({ payload: [{ fingerprints: [] }] }), 422, "biometric_refused");
});

// ---- R04, R09: the vault -------------------------------------------------------------------------------------------

test("T04 a kept number exists only in the vault, sealed by 05 (v1:); the caller gets only the reference key and last 4", async () => {
  const { aadhaar, adapter, records } = setup();
  const out = await aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: `${NUM.slice(0, 4)} ${NUM.slice(4, 8)} ${NUM.slice(8)}` });
  assert.deepEqual(Object.keys(out).sort(), ["last4", "masked", "referenceKey"]);
  assert.equal(out.last4, NUM.slice(-4));
  assert.ok(!hasDigits(out));
  const [stored] = adapter._rows();
  assert.equal(stored.referenceKey, out.referenceKey);
  assert.match(stored.sealed, /^v1:[A-Za-z0-9_-]+$/);
  assert.ok(!hasDigits(stored));
  assert.deepEqual(scanRows(adapter._rows()), [], "28's scanner finds no Aadhaar in the vault store");
  const [created] = records("data.create");
  assert.deepEqual([created.resourceType, created.resourceId, created.purposeId, created.dataClasses], ["aadhaar", out.referenceKey, KYC, [CLS]]);
  assert.ok(!hasDigits(records()));
});

test("T04 the vault key must be held in an HSM: software refuses to start, TBD runs provisional and stores nothing", async () => {
  const { make, alerts, adapter } = setup();
  assert.throws(() => make({ ...VAULT_OPTIONS, keyProtection: "software" }), /HSM/);
  assert.throws(() => make({ ...VAULT_OPTIONS, keyProtection: undefined }), /HSM/);
  const tbd = make({ ...VAULT_OPTIONS, keyProtection: "TBD — counsel" });
  assert.deepEqual(tbd.provisionalReasons, ["vault-key"]);
  assert.ok(alerts.some((a) => a.name === ALERTS.keyUnconfirmed));
  await rejectsWith(tbd.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM }), 503, "vault_key_unconfirmed");
  assert.equal(adapter._rows().length, 0);
  assert.throws(() => setup({ highRisk: {} }).make(), /highRiskClasses/);           // not sealed by 05: refuses to start
  assert.throws(() => make({ ...VAULT_OPTIONS, need: "offline" }), /D2 vault needs D1 'number'/);
});

test("T04 no audit record, no kept number: with the audit store down a collect is 503 and the vault row is removed", async () => {
  const { aadhaar, adapter, auditAdapter } = setup();
  auditAdapter._setDown(true);
  await rejectsWith(aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM }), 503, "audit_unavailable");
  assert.equal(adapter._rows().length, 0);
  const open = setup({ failurePolicy: "open" });                                    // even where 13's D2 buffers other events
  open.auditAdapter._setDown(true);
  await rejectsWith(open.aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM }), 503, "audit_unavailable");
  assert.equal(open.adapter._rows().length, 0);
});

test("T04 D2 'do not store': the number is checked and dropped; nothing reaches the vault or the audit trail", async () => {
  const { make, adapter, records } = setup();
  const out = await make({ ...VAULT_OPTIONS, storage: "none", reveal: "nobody" }).collect(user, { subjectId: "u1", purposeId: KYC, number: NUM });
  assert.deepEqual(out, { referenceKey: null, last4: NUM.slice(-4), masked: `XXXX XXXX ${NUM.slice(-4)}` });
  assert.equal(adapter._rows().length, 0);
  assert.equal(records().length, 0);
});

test("T09 dataInventory must list the vault as its own store holding only the Aadhaar class", () => {
  const main = row(CLS, mainStore, ["aadhaar"], [KYC]);
  assert.throws(() => setup({ files: registerFiles({ extraRows: [main] }) }).make(), /R09: dataInventory must list identity.aadhaar in the aadhaar-vault store only/);
  const other = row("profile.name2", vaultStore, ["nickname"], [KYC]);
  assert.throws(() => setup({ files: registerFiles({ extraRows: [other] }) }).make(),
    /holds only identity.aadhaar/);
  assert.throws(() => setup({ files: registerFiles({ vaultRows: [row(CLS, vaultStore, ["num"], [KYC])] }) }).make(), /no aadhaar-vault.aadhaarNumber/);
});

// ---- R05, R06, R07: display, logs, documents -----------------------------------------------------------------------

test("T05 display shows at most the last 4 digits, and the masked form is not an Aadhaar number to 28's scanner", () => {
  assert.equal(maskAadhaar(NUM), `XXXX XXXX ${NUM.slice(-4)}`);
  assert.equal(maskAadhaar(NUM.slice(-4)), `XXXX XXXX ${NUM.slice(-4)}`);
  throwsWith(() => maskAadhaar(NUM.slice(-5)), 400, "invalid_aadhaar");
  throwsWith(() => maskAadhaar(BAD), 400, "invalid_aadhaar");
  assert.equal(last4(NUM), NUM.slice(-4));
  assert.deepEqual(scanText(`Aadhaar ${maskAadhaar(NUM)}`), []);
  assert.equal(scanText(`Aadhaar ${NUM}`)[0].kind, "aadhaar");
});

test("T06 logs, errors and payloads never carry the number: the real 08 filter, wrapped for biometric keys, toHttp, and the payload check", async () => {
  const base = createRedactionFilter();
  const filter = withAadhaarRedaction(base);
  const spaced = `${NUM.slice(0, 4)} ${NUM.slice(4, 8)} ${NUM.slice(8)}`;
  assert.equal(base.text(`kyc for ${NUM}`), `kyc for ${REDACTED}`, "08's one filter masks the number itself");
  assert.deepEqual(base.clean({ fingerprint: "x" }), { fingerprint: "x" }, "biometric keys are the wrapper's addition");
  for (const s of [NUM, spaced, NUM.replace(/(\d{4})(?=\d)/g, "$1-"), BAD]) assert.equal(filter.text(`kyc for ${s} done`), `kyc for ${REDACTED} done`);
  const cleaned = filter.clean({ aadhaarNumber: NUM, Aadhaar_No: "x", note: `n ${spaced}`, num: Number(NUM), email: "a@b.in", list: [NUM2] });
  assert.deepEqual(cleaned, { aadhaarNumber: "[redacted]", Aadhaar_No: "[redacted]", note: `n ${REDACTED}`, num: REDACTED, email: "[redacted]", list: [REDACTED] });
  assert.deepEqual(toHttp(new AadhaarError(400, "x", `bad ${NUM}`)).body.message, `bad ${REDACTED}`);
  const { aadhaar } = setup();
  await assert.rejects(aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: BAD }), (e) => !String(e.message).includes(BAD.slice(0, 8)) && toHttp(e).status === 400);
  throwsWith(() => assertNoAadhaar({ url: `/kyc?ref=${NUM}`, event: { props: { id: NUM2 } } }), 422, "aadhaar_in_payload");
  assert.deepEqual(findAadhaar({ url: `/kyc?ref=${NUM}` }), [{ kind: "aadhaar", where: "$.url" }]);
  assert.doesNotThrow(() => assertNoAadhaar({ order: "234567890123", masked: maskAadhaar(NUM) }));   // order number fails Verhoeff
  assert.equal(redactAadhaar(`${NUM}9`), `${NUM}9`, "13 digits is not Aadhaar-shaped");
});

test("T07 an uploaded image is kept only when its OCR text shows no full number (D3 masked); D3 'none' keeps nothing", () => {
  const { aadhaar, make } = setup();
  assert.deepEqual(aadhaar.checkDocument({ ocrText: `Name ... XXXX XXXX ${NUM.slice(-4)}` }), { ok: true });
  throwsWith(() => aadhaar.checkDocument({ ocrText: `Name ... ${NUM.slice(0, 4)} ${NUM.slice(4, 8)} ${NUM.slice(8)}` }), 422, "document_not_masked");
  throwsWith(() => aadhaar.checkDocument({ ocrText: `misread ${BAD}` }), 422, "document_not_masked");
  throwsWith(() => aadhaar.checkDocument({}), 400, "ocr_text_required");
  throwsWith(() => make({ ...VAULT_OPTIONS, documents: "none" }).checkDocument({ ocrText: "" }), 403, "aadhaar_document_not_kept");
  throwsWith(() => checkDocument({ ocrText: "" }, { documents: "none" }), 403, "aadhaar_document_not_kept");
});

// ---- R08: reveal ---------------------------------------------------------------------------------------------------

test("T08 only the D4 service role reveals the number; each reveal writes a data.read with the purpose", async () => {
  const { aadhaar, make, records } = setup();
  const { referenceKey } = await aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM });
  const r = await aadhaar.reveal(svc, { referenceKey, purposeId: KYC });
  assert.deepEqual(r, { number: NUM, subjectId: "u1" });
  const reads = records("data.read");
  assert.equal(reads.length, 1);
  assert.deepEqual([reads[0].actorId, reads[0].purposeId, reads[0].resourceType, reads[0].resourceId, reads[0].dataClasses],
    ["kyc-svc", KYC, "aadhaar", referenceKey, [CLS]]);
  await rejectsWith(aadhaar.reveal({ ...svc, actorId: "s1", actorType: "staff" }, { referenceKey, purposeId: KYC }), 403, "aadhaar_reveal_service_only");
  await rejectsWith(aadhaar.reveal({ ...svc, actorId: "other-svc" }, { referenceKey, purposeId: KYC }), 403, "forbidden");
  await rejectsWith(aadhaar.reveal(svc, { referenceKey, purposeId: PROFILE }), 403, "aadhaar_purpose_not_allowed");
  await rejectsWith(make({ ...VAULT_OPTIONS, reveal: "nobody" }).reveal(svc, { referenceKey, purposeId: KYC }), 403, "aadhaar_reveal_disabled");
  await rejectsWith(aadhaar.reveal(svc, { referenceKey: "00000000-0000-4000-8000-000000000000", purposeId: KYC }), 404, "not_found");
  assert.equal(records("data.read").length, 1, "refusals return no value and write no read");
});

test("T08 with the audit store down a reveal returns no value (503); a restricted or erased reference is 404", async () => {
  const { aadhaar, auditAdapter } = setup();
  const { referenceKey } = await aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM });
  auditAdapter._setDown(true);
  await assert.rejects(aadhaar.reveal(svc, { referenceKey, purposeId: KYC }), (e) => e.status === 503);
  auditAdapter._setDown(false);
  await aadhaar.storeEraser.restrict("u1", CLS);                                   // 17 restricts first
  await rejectsWith(aadhaar.reveal(svc, { referenceKey, purposeId: KYC }), 404, "not_found");
  assert.equal(await aadhaar.storeEraser.holds("u1", CLS), true);
  await aadhaar.storeEraser.erase("u1", "profile.name");                           // another class: untouched
  await aadhaar.storeEraser.erase("u1", CLS);
  assert.equal(await aadhaar.storeEraser.holds("u1", CLS), false);
});

test("T08 no deadlock: the guard reads through the vault's one connection, and is asked outside the vault transaction", async () => {
  const { aadhaar } = setup({ sharedConnection: true });
  const { referenceKey } = await aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: NUM });
  const done = aadhaar.reveal(svc, { referenceKey, purposeId: KYC });
  const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error("deadlock")), 2000).unref());
  assert.equal((await Promise.race([done, timeout])).number, NUM);
});

test("T04 the in-memory vault refuses use outside an open transaction and rolls back a failed one", async () => {
  const adapter = createMemoryVaultAdapter();
  await assert.rejects(adapter.get({}, "x"), /outside its open transaction/);
  const row1 = { referenceKey: "r1", subjectId: "u1", purposeId: KYC, sealed: "v1:x", createdAt: "t", restricted: false };
  await assert.rejects(adapter.transaction(async (tx) => { await adapter.insert(tx, row1); throw new Error("audit failed"); }));
  assert.equal(adapter._rows().length, 0);
});

// ---- R10, R12: what counts as an Aadhaar number --------------------------------------------------------------------

test("T12 a number is accepted only with 12 digits, a first digit 2-9 and a valid Verhoeff check digit", async () => {
  assert.equal(isAadhaarNumber(NUM), true);
  assert.equal(isAadhaarNumber(`${NUM.slice(0, 4)}-${NUM.slice(4, 8)}-${NUM.slice(8)}`), true);
  const lead1 = aadhaarLike("13456789012");
  const lead0 = aadhaarLike("03456789012");
  assert.ok(maskingVerhoeff(lead1) && maskingVerhoeff(lead0), "check digit valid, first digit not 2-9");
  for (const v of [BAD, lead1, lead0, NUM.slice(1), `${NUM}0`, Number(NUM), `${NUM.slice(0, 6)}  ${NUM.slice(6)}`, null])
    assert.equal(isAadhaarNumber(v), false, String(v));
  const { aadhaar, adapter } = setup();
  await rejectsWith(aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: BAD }), 400, "invalid_aadhaar");
  await rejectsWith(aadhaar.collect(user, { subjectId: "u1", purposeId: KYC, number: Number(NUM) }), 400, "invalid_aadhaar");
  assert.equal(adapter._rows().length, 0);
});

test("T10 this utility and 28's scanner agree on what an Aadhaar number is, so 28's non-production scan finds them", () => {
  let state = 7;
  const rand = () => { state = (state * 1103515245 + 12345) % 2147483648; return state; };
  for (let i = 0; i < 3000; i++) {
    const n = String(2 + (rand() % 8)) + String(rand() % 100000).padStart(5, "0") + String(rand() % 1000000).padStart(6, "0");
    assert.equal(verhoeffValid(n), maskingVerhoeff(n), n);
    assert.equal(findAadhaar(`x ${n} y`).length > 0, scanText(`x ${n} y`).some((h) => h.kind === "aadhaar"), n);
  }
  assert.deepEqual(scanRows([{ note: maskAadhaar(NUM) }, { note: REDACTED }]), []);
});
