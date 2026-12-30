// Type check for the kit-level wiring: the twenty-nine utilities with their default options, bound to each other with no
// adapter, wrapper or cast. Not run; only compiled. See README.md, "Use the utilities together".
// tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext skill/utilities/integration.check.mts

import { createAuditRecorder, createAuditContext, createMemoryAdapter as auditMemory } from "./audit/audit.mjs";
import { NOT_FOUND_BODY as ACCESS_NOT_FOUND, createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, createScopeResolver, loadCatalogue } from "./access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as consentMemory } from "./consent/consent.mjs";
import { loadRegisters, storeForTable } from "./registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "./secrets/secrets.mjs";
import { createMemoryAdapter as noticeMemory, createNoticeRegistry } from "./notice/notice.mjs";
import { createMemoryAdapter as requestMemory, createRequestRegister } from "./requests/requests.mjs";
import {
  createErasureQueue, createLegalHoldRegister, createMemoryErasureLedger, createMemoryHoldAdapter, createMemoryQueueAdapter,
  createRetentionSchedule,
} from "./erasure/erasure.mjs";
import { createMemoryAdapter as withdrawalMemory, createWithdrawal } from "./withdrawal/withdrawal.mjs";
import { createCorrections, createMemoryCorrectionStore, loadFieldRules } from "./corrections/corrections.mjs";
import { createAccessExport } from "./export/export.mjs";
import { createMemoryAdapter as sessionMemory, createSessions } from "./session/session.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter, createRouteTable, toHttp as rateToHttp,
  type PolicyStore } from "./ratelimit/ratelimit.mjs";
import { createAttemptRecorder, createIdentifierHasher, outcomeFor, type EventBuffer } from "./attempts/attempts.mjs";
import { createCsrfGuard, createSecurityHeaders, validateInput } from "./webguard/webguard.mjs";
import { createDisclosureLog, createMemoryAdapter as purposeMemory, createObjections, createPurposeCheck, loadFlowPurposeMap,
  toHttp as purposeToHttp } from "./purpose/purpose.mjs";
import { createFieldCipher, loadFieldLists } from "./minimise/minimise.mjs";
import { checkMaskingPlan, createMasker, createMemoryAdapter as refreshMemory, createNonProdGuard, createRefreshLog, keyFingerprint, runRefresh } from "./masking/masking.mjs";
import { createBreachNotices, createMemoryAdapter as breachMemory, type StoreScanners } from "./breach/breach.mjs";
import { createGuardian, createMemoryOrderAdapter, guardianConsentGuard } from "./guardian/guardian.mjs";
import type { ContactReader, DisclosureLog, NotFoundBody, GuardianVerification, LogBatch, PiiScanner, ProcessorNotifier, RateLimiter } from "./shared-bindings.mjs";
import { scanText } from "./masking/masking.mjs";
import { createContactSource, createMemoryAdapter as contactMemory } from "./contact/contact.mjs";
import { createCaptchaVerifier, createMemoryAdapter as captchaMemory } from "./captcha/captcha.mjs";
import { createMemoryAdapter as mfaMemory, createMfa, hashPassword, loadAuthPolicy } from "./mfa/mfa.mjs";
import { createMemoryAdapter as tokenMemory, createTokenIssuer, createTokenValidator } from "./tokens/tokens.mjs";
import { NOT_FOUND_BODY as IDS_NOT_FOUND, createActorRegistry, createIdentityEraser, createIdentityMap, createMemoryAdapter as idsMemory, createRedactionFilter } from "./ids/ids.mjs";
import { createLogExpiryJob, createLogIntegrity, createMemoryLogAdapter, createMemoryLogStore, loadLogPlan } from "./logretention/logretention.mjs";
import { createAlertForwarder, createCollector, createMemoryOutbox, createSiemShipper, type SiemBatch } from "./siem/siem.mjs";
import { createAadhaarHandling, createMemoryVaultAdapter, withAadhaarRedaction } from "./aadhaar/aadhaar.mjs";
import { checkFixtures, evaluate, kitSuites, loadControls, runSuites } from "./compliance/compliance.mjs";

declare const registerFiles: { dataInventory: unknown; purposeRegister: unknown; recipientRegister: unknown };
declare const permissionsJson: Parameters<typeof loadCatalogue>[0];

const clockSource = { now: () => new Date() };
const alertSink = { raise: (_name: string, _details?: Record<string, unknown>) => {} };

const registers = loadRegisters(registerFiles);
const auditRecorder = createAuditRecorder({ adapter: auditMemory(), clockSource, alertSink });
const auditContext = createAuditContext({ clientAddressResolver: { resolve: () => null } });

const provider = createMemoryProvider({});
provider.set("consent-ledger-hmac-key", "0".repeat(64));                    // string by default
const seeded = createMemoryProvider({ "api-key": "test-only-value" });
seeded.set("api-key", "rotated-value");                                     // literal seeds widen to string
createMemoryProvider({ "signing-key": new Uint8Array(32) }).set("signing-key", new Uint8Array(32));
const secretStore = createSecretStore({
  provider, clockSource, alertSink,
  inventory: [{ name: "consent-ledger-hmac-key", purpose: "consent chain", owner: "security lead", kind: "hmac-key",
    minBytes: 32, encoding: "hex", rotationDays: null, noRotationReason: "rows carry no key id" }],
});

const roleStore = createMemoryRoleStore({ actors: { s1: "staff" } });
const authorizationGuard = createAuthorizationGuard({
  catalogue: loadCatalogue(permissionsJson), roleStore, auditRecorder, alertSink, clockSource,
  securityPurposeId: "security-monitoring", scopeResolver: createScopeResolver({}),
});
// 09's real sessionStore (batch 3), and a host store that still takes only (actorId).
const { sessionStore, sessionGuard } = createSessions({ adapter: sessionMemory(), clockSource, alertSink, auditRecorder, authorizationGuard,
  securityPurposeId: "security-monitoring" });
const roleAdmin = createRoleAdmin({
  authorizationGuard, roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: "security-monitoring", sessionStore,
});
void createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: "s",
  sessionStore: { terminateAllFor: async (_actorId: string) => {} } });

const consentStore = createConsentStore({ adapter: consentMemory(), secretStore, alertSink, clockSource });
const consent = createConsentCapture({
  consentStore, authorizationGuard, auditRecorder, clockSource,
  purposeRegister: registers.purposeRegister,                               // sync, readonly, as loaded
  noticeRegistry: { current: async (language: string) => ({ version: "1", hash: "h", language }) },
});

declare const req: unknown;
const ctx = auditContext.fromRequest(req);
void consent.capture({ subjectId: "u1", actorId: "u1", actorType: "user", language: "en", requestId: ctx.requestId,
  sourceAddress: ctx.sourceAddress }, {});
void authorizationGuard.require({ id: ctx.actorId, type: "staff" }, "profile:read", "u1", { requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });
void roleAdmin.assign("a1", "s1", "support-agent", { requestId: ctx.requestId });

// Filter keys are the entry's fields.
registers.purposeRegister.list({ ground: "consent" });
// @ts-expect-error a typo in a filter key fails
registers.purposeRegister.list({ grond: "consent" });

// ---- Batch 2: the shared binding shapes of conventions.md, written once and passed to every utility as they are ----

const contactSource = { current: async () => ({ role: "DPO", name: "Data Protection Officer", email: "dpo@example.in", isDpo: true }) };
const identityVerifier = {
  verify: async (input: { subjectId: string | null; strength: string; proof?: unknown; session?: unknown }) =>
    ({ verified: input.proof === "ok", subjectId: input.subjectId ?? undefined, method: input.strength, ref: "v-1" }),
};
// 12's real rateLimiter (batch 3): one object for 12's flows and for 18, 19 and 31, typed once in shared-bindings.
const clientAddressResolver = createClientAddressResolver({ trustedProxies: ["10.0.0.0/8"] });
const rateLimiter: RateLimiter = createRateLimiter({ store: createMemoryStore(), clockSource, alertSink, authorizationGuard, auditRecorder });
// A host's own { consume } still fits 18 and 19 (they take Pick<RateLimiter, "consume">).
const ownLimiter = { consume: async (_policy: string, _key: string) => ({ allowed: true, retryAfterSeconds: 0 }) };
// One object of the shared type (28): 03, 17 and 18 each take it as it is.
const processorNotifier: ProcessorNotifier = {
  stop: async (_r, _n) => ({ confirmed: true }),
  restrict: async (_r, n) => ({ confirmed: n.eraseAfter !== null }),      // eraseAfter null: a TBD retention, restrict only
  erase: async (_r, _n) => ({ confirmed: true, ref: "e-1" }),
  correct: async (_r, _n) => ({ confirmed: false }),
};
// One disclosureLog (46): 04's real one, fed by purposeCheck.disclose; 18, 19 and 30 each take it as it is.
const purposeAdapter = purposeMemory();
const disclosureLog = createDisclosureLog({ adapter: purposeAdapter });
const sharedLog: DisclosureLog = disclosureLog;                              // it is the shared type
void sharedLog;
const readerOnlyLog: DisclosureLog = { forSubject: async () => [] };          // a reader-only stub still fits 18 and 19
void readerOnlyLog;
// conventions.md: notifier.send may return { status?, ok?, ref? }.
const notifier = { send: async (_s: string, _t: string, _d: object, _o?: { channels?: string[] }) => ({ status: "sent", ref: "m-1" }) };

const retentionSchedule = createRetentionSchedule([{ classId: "marketing.prefs", retainDays: null, owner: "DPO" }]);   // 17 and 01 share it
const noticeRegistry = createNoticeRegistry({
  adapter: noticeMemory(), purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  retentionSchedule, contactSource, authorizationGuard, auditRecorder, alertSink, clockSource, notifier,
}, { noticePurposeId: "privacy-duties", links: { notice: "/privacy", withdraw: "/w", rights: "/r", grievance: "/g", board: "https://board.example.in" } });
const consentWithNotice = createConsentCapture({                         // the real registry, not a stub
  consentStore, authorizationGuard, auditRecorder, clockSource, purposeRegister: registers.purposeRegister, noticeRegistry,
});
void noticeRegistry.markShown({ subjectId: "u1", actorId: "u1", actorType: "user", language: "en" }, { version: "1", hash: "h" })
  .then((shown) => consentWithNotice.capture({ subjectId: "u1", actorId: "u1", actorType: "user", language: "en", ...shown }, {}));

const requestRegister = createRequestRegister({
  adapter: requestMemory(), clockSource, auditRecorder, alertSink, identityVerifier, contactSource, purposeRegister: registers.purposeRegister,
  purposeId: "privacy-duties", serviceActorId: "rights-desk", deadlines: { grievance: 30 },
});
const erasureQueue = createErasureQueue({
  adapter: createMemoryQueueAdapter(), dataInventory: registers.dataInventory, recipientRegister: registers.recipientRegister,
  legalHoldRegister: createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: registers.dataInventory, clockSource }),
  retentionSchedule,
  processingLog: { lastProcessedAt: async (_s: string, _c: string) => null },
  storeErasers: { "postgres-main": { restrict: async () => {}, erase: async () => {}, holds: async () => false } },
  processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource, erasurePurposeId: "privacy-duties",
  purposeRegister: registers.purposeRegister, erasureLedger: createMemoryErasureLedger(),   // 17 R12: outside the backup
});
void erasureQueue.replay({ since: "2026-12-01T00:00:00.000Z" });
const withdrawal = createWithdrawal({
  consentStore, auditRecorder, authorizationGuard, clockSource, recipientRegister: registers.recipientRegister, processorNotifier, erasureQueue,
  purposeRegister: registers.purposeRegister, alertSink, adapter: withdrawalMemory(), requestRegister, notifier,
}, { confirmWithinHours: 72 });
// 03 before 17 (03-b) and with no processor (03-a): both optional now.
void createWithdrawal({ consentStore, auditRecorder, authorizationGuard, clockSource, recipientRegister: registers.recipientRegister,
  processorNotifier, purposeRegister: registers.purposeRegister, alertSink, adapter: withdrawalMemory() });
void withdrawal.withdraw({ subjectId: "u1", actorId: ctx.actorId, actorType: "user", requestId: ctx.requestId, sourceAddress: ctx.sourceAddress },
  { purposeId: "course-offers" }, { rightsRequestId: "RQ-1" });

declare const fieldRules: Parameters<typeof loadFieldRules>[0];
const corrections = createCorrections({
  correctionFieldRules: loadFieldRules(fieldRules, registers.dataInventory), correctionStore: createMemoryCorrectionStore(), authorizationGuard,
  auditRecorder, requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter,
  recipientRegister: registers.recipientRegister, processorNotifier, identityVerifier, erasureQueue, disclosureLog,
}, { purposeId: "privacy-duties" });
void corrections.submit({ subjectId: "u1", actorId: "s1", actorType: "staff", requestId: ctx.requestId }, { changes: [] }, { proof: "ok" });
void corrections.submit({ subjectId: "u1", actorId: "u1", actorType: "user" },                      // D3 codes in the body (44)
  { changes: [{ field: "email", value: "a@b.in" }], proof: { current: "111111", next: "222222" } });
void corrections.pendingReviews({ actorId: "r1", actorType: "staff" }).then((q) => q.map((p) => p.fields.map((f) => f.sourceOwner)));
void corrections.retryPropagations();
void loadFieldRules(fieldRules, registers.dataInventory, { sourceOwners: { "audit.records": "security lead" }, defaultKeyId: "k" });

const exporter = createAccessExport({
  identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
  dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  disclosureLog, contactSource, storeReaders: { "postgres-main": async () => [] },
}, { purposeId: "privacy-duties" });
void exporter.exportMine({ actorId: ctx.actorId, actorType: "user", requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });
void exporter.exportMine({ actorId: "s1", actorType: "staff" }, { proof: "pw" });            // staff, own data (7); step-up proof (44)
void exporter.exportFor({ actorId: "d1", actorType: "staff" }, "u1", "RQ-1", { proof: "pw" });
// 31 routes a verified request (29); the session reaches identityVerifier (44).
void requestRegister.verify("RQ-1", "id-checked", { actorId: "s1", actorType: "staff" }, {
  session: { stepUpAt: "2026-12-28T10:00:00Z" },
  onVerified: async (row) => { if (row.type === "erasure" && row.subjectId) await erasureQueue.request({ subjectId: row.subjectId, classIds: ["marketing.prefs"], trigger: "request", requestId: row.requestId }); },
});
void requestRegister.open({ type: "erasure", subjectId: "u1", channel: "in-app" }, { actorId: "u1", actorType: "user" }, { onVerified: async () => {} });
void requestRegister.close("RQ-1", "refused", { reasonCode: "ground_not_covered", basis: "s.11(1)" }, ctx);

void createAccessExport({ identityVerifier, authorizationGuard, rateLimiter: ownLimiter, requestRegister, auditRecorder, clockSource, alertSink,
  dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  disclosureLog, contactSource, storeReaders: {} }, { purposeId: "privacy-duties" });

// ---- Batch 4: 04, 05, 28, 30 and 32 with their default options ----------------------------------------------------

const subjectProfile = { get: async (_id: string) => ({ isChild: false, guardedAdult: false, guardianSubjectId: null as string | null,
  preferredLanguage: "en", registeredChannels: ["email"] }) };
// Reviewed JSON files go into the loaders straight from JSON.parse: they check at run time, so no type assertion.
declare function readText(file: string): string;
const flowMapFile: unknown = JSON.parse(readText("docs/dpdp/flow-purpose-map.json"));
const fieldListFile: unknown = JSON.parse(readText("docs/dpdp/field-lists.json"));
const maskingPlanFile: unknown = JSON.parse(readText("docs/dpdp/masking-plan.json"));
const templateFile: unknown = JSON.parse(readText("docs/dpdp/breach-templates.json"));
void checkMaskingPlan(maskingPlanFile, registers.dataInventory).ok;
const masker = createMasker({ dataInventory: registers.dataInventory }, { plan: maskingPlanFile });
void masker.maskRow("postgres-main", { id: 1 }, { table: "users" });
const nonProdGuard = createNonProdGuard({ clockSource, alertSink }, { productionMarkers: ["db.prod.example.in"], productionKeyIds: ["kms-prod-1"],
  productionKeyFingerprints: [keyFingerprint(new Uint8Array(32))] });
void nonProdGuard.check({ environment: "qa", endpoints: { db: "postgres://db.qa.example.in/app" }, keyIds: {},
  keyFingerprints: { fieldEncryption: keyFingerprint("ab".repeat(32)) }, outbound: "sink" })
  .then((r) => r.treatAsProduction);
const refreshLog = createRefreshLog({ adapter: refreshMemory(), auditRecorder, authorizationGuard, alertSink, clockSource },
  { purposeId: "security-monitoring" });
void refreshLog;
const fieldAllowList = loadFieldLists(fieldListFile, { ...registers, retentionSchedule });
void fieldAllowList.shape("profile.self", { displayName: "A" });
// 10 then 05, from one list: the schema is built from 05's API names (minimise/README.md).
declare const body: unknown;
const signupSchema = Object.fromEntries(fieldAllowList.schemaKeys("signup").map((k) => [k, { type: "string" as const, maxBytes: 200 }]));
const bound: Record<string, unknown> = fieldAllowList.bind("signup", validateInput(body, signupSchema));
void bound;
void fieldAllowList.checkSchema("signup", signupSchema).missing;
const fieldCipher = createFieldCipher({ dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink },
  { highRiskClasses: { "identity.govid": "field-key-govid" }, rightsPurposeIds: ["privacy-duties"] });
const flowPurposeMap = loadFlowPurposeMap(flowMapFile, { purposeRegister: registers.purposeRegister });
const objections = createObjections({ adapter: purposeAdapter, purposeRegister: registers.purposeRegister,
  recipientRegister: registers.recipientRegister, authorizationGuard, auditRecorder, processorNotifier, erasureQueue, alertSink, clockSource });
const purposeCheck = createPurposeCheck({ flowPurposeMap, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  consentStore, objectionRegister: objections, subjectProfile, authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog },
{ securityPurposeId: "security-monitoring" });
// D2 provisional mode: the host refuses production while purposeCheck.provisional is not empty.
const provisionalCheck = createPurposeCheck({ flowPurposeMap, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  consentStore, objectionRegister: objections, subjectProfile, authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog },
{ securityPurposeId: "security-monitoring", undecidedGround: "provisional" });
const stillTbd: readonly string[] = provisionalCheck.provisional;
void stillTbd;
void provisionalCheck.check(auditContext.forJob("svc-report"), "support-read", { subjectId: "u1" }).then((d) => d.provisional);
void objections.choices({ subjectId: "u1", actorId: "u1", actorType: "user" });
void purposeCheck.disclose(auditContext.forJob("svc-mail"), "support-mail-send", { subjectId: "u1", recipientId: "mailer" })
  .then((r) => r.dataClasses)
  .catch((e: unknown) => purposeToHttp(e).status);
void objections.object({ subjectId: "u1", actorId: "u1", actorType: "user" }, { purposeId: "learner-support" }, { rightsRequestId: "RQ-1" });

const guardianOrders = createMemoryOrderAdapter();
const guardian = createGuardian({ subjectProfile, adapter: guardianOrders, authorizationGuard, auditRecorder, clockSource, alertSink,
  purposeRegister: registers.purposeRegister, consentStore,
  ageVerifier: { verify: async (_i: { subjectId: string }) => ({ adult: true, ref: "kyc-1" }) } }, { mode: "children", purposeId: "privacy-duties" });
// 32's guardian consent role wraps 07's guard for 01's markShown and 02's capture (guardian/README.md).
const consentGuard = guardianConsentGuard(authorizationGuard, { subjectProfile, adapter: guardianOrders });
void (async () => {                                                  // the grant's guardian flag is typed: no cast
  const grant = await consentGuard.require({ id: "p1", type: "user" }, "consent:write", "c1", { requestId: ctx.requestId });
  const byGuardian: boolean = grant.guardian === true;
  const roles: string[] = grant.roles;                               // 07's Decision fields are still there
  void [byGuardian, roles, consentGuard.findInScope, await consentGuard.allows({ id: "p1", type: "user" }, "consent:read", "c1")];
})();
void createNoticeRegistry({ adapter: noticeMemory(), purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  retentionSchedule, contactSource, authorizationGuard: consentGuard, auditRecorder, alertSink, clockSource, notifier },
{ noticePurposeId: "privacy-duties", links: { notice: "/privacy", withdraw: "/privacy/consents", rights: "/privacy/requests",
  grievance: "/privacy/grievance", board: "https://board.example.in" } });
void guardian.submitOrder(ctx, { subjectId: "w1", appointedBy: "court", orderRef: "GO-1", issuer: "Court", guardianId: "g1" });
const consentForChildren = createConsentCapture({ consentStore, authorizationGuard: consentGuard, auditRecorder, clockSource,
  purposeRegister: registers.purposeRegister, noticeRegistry, subjectProfile });
void (async () => {
  const verified: GuardianVerification = await guardian.guardianVerifier.verify(ctx, { subjectId: "c1", method: "held_details" });
  await consentForChildren.capture({ subjectId: verified.subjectId, actorId: ctx.actorId, actorType: "user", language: "en",
    requestId: ctx.requestId, sourceAddress: ctx.sourceAddress }, {}, { guardian: verified });
  // 03 R07: the same guardian withdraws it, with the same wrapped guard and 32's result
  const guardianWithdrawal = createWithdrawal({ consentStore, auditRecorder, authorizationGuard: consentGuard, clockSource,
    recipientRegister: registers.recipientRegister, processorNotifier, erasureQueue, purposeRegister: registers.purposeRegister, alertSink,
    adapter: withdrawalMemory(), requestRegister, notifier }, { confirmWithinHours: 72 });
  await guardianWithdrawal.withdraw({ subjectId: verified.subjectId, actorId: ctx.actorId, actorType: "user", requestId: ctx.requestId,
    sourceAddress: ctx.sourceAddress }, { purposeId: "course-offers" }, { guardian: verified });
})();

void createCorrections({
  correctionFieldRules: loadFieldRules(fieldRules, registers.dataInventory), correctionStore: createMemoryCorrectionStore(), authorizationGuard,
  auditRecorder, requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter,
  recipientRegister: registers.recipientRegister, processorNotifier, identityVerifier, erasureQueue, disclosureLog, fieldCipher,
}, { purposeId: "privacy-duties" });
void createAccessExport({
  identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
  dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  disclosureLog, contactSource, storeReaders: { "postgres-main": async (subjectId, fields, readerCtx) => {
    const row: Record<string, unknown> = { govid: "v1:..." };
    const sealed = fieldCipher.highRiskFields("postgres-main").filter((f) => fields.includes(f));
    return [{ data: sealed.length && readerCtx?.rightsRequestId
      ? await fieldCipher.open(readerCtx, { store: "postgres-main", subjectId, purposeId: readerCtx.purposeId,
        rightsRequestId: readerCtx.rightsRequestId }, row, sealed)
      : row }];
  } },
}, { purposeId: "privacy-duties" });

const storeScanners: StoreScanners = { "postgres-main": { subjectsWith: async () => ({ subjectIds: ["u1"], query: "SELECT 1" }) } };
const breach = createBreachNotices({ adapter: breachMemory(), dataInventory: registers.dataInventory, storeScanners, subjectProfile,
  disclosureLog, breachTemplates: { get: (id: string, language: string) => (Array.isArray(templateFile)
    ? templateFile.find((t: { templateId?: unknown; language?: unknown }) => t?.templateId === id && t?.language === language) ?? null : null) },
  notifier, contactSource, auditRecorder, alertSink, clockSource,
  authorizationGuard, requestRegister, purposeRegister: registers.purposeRegister },
{ purposeId: "privacy-duties", languages: ["en"], allowedOrigins: ["https://app.example.in"], templateIds: ["export-leak"],
  deadlines: { noticeHours: "TBD — DPO" } });
void breach.send(ctx, "INC-1");

// ---- Batch 3: 09, 10, 12 and 14 with their default options --------------------------------------------------------

const auditContext3 = createAuditContext({ clientAddressResolver });           // 12's resolver fits 13's context
const identifierHasher = createIdentifierHasher({ secretStore });           // one hasher for 12 and 14
const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher,
  captchaVerifier: { verify: async (_t: string, _a: string, _ip?: string) => true }, notifier, auditRecorder, alertSink, clockSource,
  authorizationGuard }, { securityPurposeId: "security-monitoring" });
declare const attemptSpool: EventBuffer;                                    // 14 R13: the durable spool (README, "Event buffer")
const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, eventBuffer: attemptSpool }, { purposeId: "security-monitoring" });
const attemptsProvisional: boolean = attempts.provisional;
void attemptsProvisional;
declare const httpReq: { method: string; path: string; headers: Record<string, string>; socket: { remoteAddress: string }; body: { identifier: string } };
const publicCtx = auditContext3.fromRequest(httpReq, { publicRoute: true });
void authThrottle.signin(httpReq, { identifier: httpReq.body.identifier }, async () => ({ ok: false, accountId: null }), publicCtx)
  .then((out) => attempts.record(publicCtx, out.status === 200
    ? { flow: "signin", channel: "web", identifier: httpReq.body.identifier, outcome: "success", accountId: out.accountId, priorFailures: out.priorFailures }
    : { flow: "signin", channel: "web", identifier: httpReq.body.identifier, outcome: outcomeFor(out.failureCategory), category: out.failureCategory, accountId: out.accountId }));
void attempts.recordRefusal(publicCtx, { eventType: "request.open", resourceType: "request", category: "rate_limited" });
void sessionStore.terminateAllFor("u1", { ctx: auditContext3.fromRequest(httpReq) });
void sessionGuard.check("sid", { userInitiated: true }, publicCtx);
const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger: { warn: async () => {}, error: async () => {} } },
  { allowedOrigins: ["https://app.example.in"], securityPurposeId: "security-monitoring" });
void csrfGuard.verify(httpReq, { csrfToken: "t" }, auditContext3.fromRequest(httpReq));
void createSecurityHeaders({ alertSink, clockSource }, { reportUri: "/csp-reports" }).html("bm9uY2Utbm9uY2Utbm9uY2U=");

// ---- Batch 3 demo fixes: the README snippets, strict, with no cast ------------------------------------------------

// 12's sign-in route (ratelimit/README.md, attempts/README.md): every result has headers; 14's outcomeFor; the
// success inside 09's session transaction (onCreated tx); the session's CSRF token stored by 09, checked by 10.
declare const res: { status(n: number): typeof res; set(h: Record<string, string>): typeof res; json(b: unknown): void };
void (async () => {
  const out = await authThrottle.signin(httpReq, { identifier: httpReq.body.identifier }, async () => ({ ok: true, accountId: "u1" }), publicCtx);
  if (out.status !== 200) {
    await attempts.record(publicCtx, { flow: "signin", channel: "web", identifierHash: out.identifierHash, accountId: out.accountId,
      outcome: outcomeFor(out.failureCategory), category: out.failureCategory });
    res.status(out.status).set(out.headers).json(out.body);
    return;
  }
  const created = await sessionStore.create({ actorId: out.accountId, actorType: "user" }, publicCtx, {
    onCreated: (tx) => attempts.record(publicCtx, { flow: "signin", channel: "web", outcome: "success", accountId: out.accountId,
      priorFailures: out.priorFailures, identifierHash: out.identifierHash }, { tx }),
  });
  await sessionStore.setCsrfToken(created.sessionId, csrfGuard.issue({}, { rotate: true }), publicCtx);
  const view = await sessionGuard.check(created.sessionId, { userInitiated: true });
  await csrfGuard.verify(httpReq, view, auditContext3.fromRequest(httpReq));            // 09's view is 10's session
  const token = csrfGuard.issue({ csrfToken: view.csrfToken });
  if (token !== view.csrfToken) await sessionStore.setCsrfToken(created.sessionId, token);
  await sessionStore.terminateAllFor(view.actorId, { reason: "user", exceptSessionRef: view.sessionRef, ctx: auditContext3.fromRequest(httpReq) });
  const g = await authThrottle.gate(httpReq, "password-reset", { captchaToken: "t", failureStatus: 400 });
  if (!g.allowed) res.status(g.status).set(g.headers).json(g.body);
  const sent = await authThrottle.otpSend(httpReq, { identifier: "a@b.in", captchaToken: "t" });
  if (!sent.allowed) res.status(sent.status).set(sent.headers).json(sent.body);
  // 31's signed-out identity check (requests/README.md): 12 counts without a check, 14 records identity-check
  const t = await authThrottle.otpVerify(httpReq, { identifier: "a@b.in", codeRef: "RQ-1" });
  if (!t.ok) {
    await attempts.record(publicCtx, { flow: "identity-check", channel: "web", identifierHash: t.identifierHash, rightsRequestId: "RQ-1",
      outcome: outcomeFor(t.failureCategory), category: t.failureCategory });
    res.status(t.status).set(t.headers).json(t.body);
  }
  const reply = rateToHttp(new Error("x"), clockSource.now());
  res.status(reply.status).set(reply.headers).json(reply.body);
})();
// A route that names a policy per caller and its refusal event; the match feeds 14's recordRefusal as it is.
const routeTable = createRouteTable([{ method: "POST", path: "/api/contact", policy: { signedIn: "api-user", signedOut: "public-form" },
  eventType: "request.open", resourceType: "request" }, { method: "GET", path: "/api/courses", policy: "api-anon" }],
{ clientAddressResolver, policies: rateLimiter.policies() });
const matched = routeTable.match(httpReq);
void attempts.recordRefusal(publicCtx, { eventType: matched.eventType, resourceType: matched.resourceType, category: "rate_limited" });
// No CAPTCHA provider bound yet: explicit, provisional.
const unboundThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier: null, notifier, auditRecorder,
  alertSink, clockSource }, { securityPurposeId: "security-monitoring", captcha: "none" });
void unboundThrottle.provisional;
// A policyStore keeps configure changes for every instance.
const policyStore: PolicyStore = { load: async () => ({ "api-anon": { limit: 120 } }), save: async () => {} };
const persisted = createRateLimiter({ store: createMemoryStore(), clockSource, alertSink, authorizationGuard, auditRecorder, policyStore },
  { securityPurposeId: "security-monitoring" });
void persisted.ready.then(() => persisted.configure({ id: "s1", type: "staff" }, "api-anon", { limit: 90 }));
// 10's guard with exemptions and the no-session rule.
void createCsrfGuard({ auditRecorder, eventLogger: { warn: async () => {} } }, { allowedOrigins: ["https://app.example.in"],
  securityPurposeId: "security-monitoring", noSession: "origin", exempt: [{ method: "POST", path: "/api/cm/:id/consents", reason: "HMAC-signed" }] });

// ---- Batch 5: 06, 08, 11, 15, 16, 20, 29, 37 and 39, in the README's order, with no cast -----------------------------

// 16 first: the forwarder is every utility's alertSink. 08's one filter goes to 13 (and 14, 15, 16).
const siemOutbox = createMemoryOutbox();
const forwarder = createAlertForwarder({ alertSink, outbox: siemOutbox, clockSource }, { source: "api" });
const redactionFilter = createRedactionFilter({ secretStore });
const auditRecorder5 = createAuditRecorder({ adapter: auditMemory(), clockSource, alertSink: forwarder, redactionFilter });
void auditRecorder5;
// 20: the one contactSource, of the shared type; 01, 18, 19, 30 and 31 take it as it is (with current(language)).
const contactSource5 = createContactSource({ adapter: contactMemory(), authorizationGuard, auditRecorder, alertSink: forwarder, clockSource,
  eventLogger: { warn: () => {} }, purposeRegister: registers.purposeRegister },
{ fallback: { role: "Privacy Team", name: "Privacy Team", email: "privacy@example.in", address: "1 MG Road, Bengaluru", isDpo: false },
  purposeId: "privacy-duties", languages: ["en", "hi"] });
const sharedContact: ContactReader = contactSource5;
void sharedContact;
void createNoticeRegistry({ adapter: noticeMemory(), purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  retentionSchedule, contactSource: contactSource5, authorizationGuard, auditRecorder, alertSink: forwarder, clockSource, notifier },
{ noticePurposeId: "privacy-duties", links: { notice: "/privacy", withdraw: "/w", rights: "/r", grievance: "/g", board: "https://board.example.in" } });
void contactSource5.update(ctx.actorId, { role: "DPO", name: "DPO", email: "dpo@example.in", isDpo: true }, ctx).then((r) => r.republish);
// 29 into 12: the real verifier replaces `captchaVerifier: null, captcha: "none"`.
const captchaVerifier = createCaptchaVerifier({ fetch: globalThis.fetch, secretStore, adapter: captchaMemory(), clockSource, alertSink: forwarder,
  eventLogger: { warn: () => {} }, auditRecorder, recipientRegister: registers.recipientRegister },
{ provider: "turnstile", siteKey: "0x4AAAAAAA", hostnames: ["app.example.in"], recipientId: "captcha-provider", securityPurposeId: "security-monitoring" });
void captchaVerifier.widget("signup").siteKey;
const authThrottle5 = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier, auditRecorder,
  alertSink: forwarder, clockSource, authorizationGuard }, { securityPurposeId: "security-monitoring" });
// 06 after 14: 12's 200 goes to afterPassword; the second step creates the 09 session.
const mfa = createMfa({ adapter: mfaMemory(), authPolicy: loadAuthPolicy({ routes: [{ method: "POST", path: "/api/login", kind: "password", factors: ["password"] },
  { method: "POST", path: "/api/login/second", kind: "second-factor", factors: ["passkey", "totp", "recovery"] }] }),
sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard, roleStore, secretStore, notifier, alertSink: forwarder, clockSource,
credentialStore: { isBreached: async (_pw: string) => false, setPasswordHash: async (_id: string, _h: string) => {},
  passwordHash: async (_id: string) => hashPassword("a long pass phrase") }, identityVerifier,
webauthnVerifier: {                                                       // the host's WebAuthn library
  verifyAssertion: async () => ({ verified: false, origin: "https://app.example.in", rpId: "example.in", userVerified: false }),
  verifyRegistration: async () => ({ verified: false, origin: "https://app.example.in", rpId: "example.in", credentialId: "c", publicKey: null }) },
identityProviderClient: { jwks: async (_issuer: string) => ({ keys: [] }) } },
{ securityPurposeId: "security-monitoring", origin: "https://app.example.in", rpId: "example.in" });
void (async () => {
  const out = await authThrottle5.signin(httpReq, { identifier: httpReq.body.identifier }, async () => ({ ok: true, accountId: "s1" }), publicCtx);
  if (out.status !== 200) return;
  const next = await mfa.afterPassword(publicCtx, { route: { method: "POST", path: "/api/login" }, accountId: out.accountId,
    identifierHash: out.identifierHash, priorFailures: out.priorFailures });
  const session = next.status === 200 ? next.session : (await mfa.complete(publicCtx, { challenge: next.challenge, method: "totp", code: "123456" })).session;
  await sessionGuard.check(session.sessionId, { userInitiated: true });
  await mfa.requireStepUp({ sessionRef: session.sessionRef, actorId: session.actorId, actorType: session.actorType }, "export.bulk");
})();
// 06: a learner with no factor steps up with her password; the verifier says how strong the proof was.
void mfa.identityVerifier.verify({ subjectId: "u1", strength: "step-up", proof: { method: "password", password: "x" } })
  .then((v) => (v.verified && v.assurance === "single" ? v.method : null));
void (async () => {
  const s = await sessionStore.create({ actorId: "u1", actorType: "user" }, publicCtx);
  await mfa.changePassword({ sessionRef: s.sessionRef, actorId: s.actorId, actorType: s.actorType }, { ...ctx, userAgent: "Mozilla/5.0" },
    { newPassword: "a new long phrase", currentPassword: "a long pass phrase" });
})();
// 19 and 31 take 06's step-up identityVerifier (other strengths go to the host's).
void createAccessExport({ identityVerifier: mfa.identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource,
  alertSink: forwarder, dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  disclosureLog, contactSource: contactSource5, storeReaders: {} }, { purposeId: "privacy-duties" });
const requestRegister5 = createRequestRegister({ adapter: requestMemory(), clockSource, auditRecorder, alertSink: forwarder,
  identityVerifier: mfa.identityVerifier, contactSource: contactSource5, purposeRegister: registers.purposeRegister, purposeId: "privacy-duties",
  serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
// 11 after 09: a refresh family wraps a 09 session; `active` resets 09's idle timer through sessionGuard.check.
const tokenIssuer = createTokenIssuer({ secretStore, sessionStore, sessionGuard, adapter: tokenMemory(), auditRecorder, clockSource },
  { issuer: "https://auth.example.in", signingKey: { name: "token-signing-key", alg: "EdDSA" }, audiences: { "orders-api": ["orders:read"] },
    securityPurposeId: "security-monitoring" });
const tokenValidator = createTokenValidator({ keySource: { fetchJwks: async () => tokenIssuer.jwks() }, clockSource, alertSink: forwarder },
  { issuer: "https://auth.example.in", audience: "orders-api", algorithms: ["EdDSA"] });
void tokenIssuer.refresh("rt1_x", { clientId: "mobile-app", active: true }, publicCtx).then((r) => r.access_token);
void tokenValidator.fromRequest(httpReq).then((t) => authorizationGuard.require({ id: t.actorId, type: t.actorType }, "orders:read"));
// 08 after 14's hasher; its eraser into 17's storeErasers. 39 with 05's cipher; its eraser too.
const idsAdapter = idsMemory();
const actorRegistry = createActorRegistry({ adapter: idsAdapter, identifierHasher, auditRecorder, clockSource, alertSink: forwarder, sessionStore,
  purposeRegister: registers.purposeRegister }, { purposeId: "account-admin" });
void actorRegistry.register(ctx, { actorType: "user", loginName: "priya@example.in" });
const identityEraser = createIdentityEraser({ adapter: idsAdapter }, { classIds: ["account.identifiers"] });
// 08's public IDs: the same 404 body as 07 (one literal type), "restricted" for output, the table's store from 27.
const identityMappingStore = createIdentityMap({ adapter: idsAdapter, auditRecorder, clockSource, alertSink: forwarder, authorizationGuard,
  recipientRegister: registers.recipientRegister }, { purposeId: "account-admin" });
const notFound: NotFoundBody = IDS_NOT_FOUND;
const sameBody: typeof ACCESS_NOT_FOUND = notFound;
void sameBody;
void identityMappingStore.displayIdFor("account", 7).then((id) => id.length);
const identityStore: string | undefined = storeForTable(registers.dataInventory, "public_ids");
void identityStore;
const filterWithExtras = createRedactionFilter({ secretStore }, { extraPatterns: [{ name: "employee-id", pattern: /EMP-\d{6}/ }], phones: "e164" });
void filterWithExtras.text("x");
const aadhaar = createAadhaarHandling({ adapter: createMemoryVaultAdapter(), fieldCipher, authorizationGuard, auditRecorder,
  purposeRegister: registers.purposeRegister, dataInventory: registers.dataInventory, alertSink: forwarder, clockSource },
{ need: "number", storage: "vault", reveal: "service-role", legalBasis: { "kyc-check": "TBD — legal owner" } });
void aadhaar.collect(ctx, { subjectId: "u1", purposeId: "kyc-check", number: "234567890124" }).then((k) => k.referenceKey);
void withAadhaarRedaction(redactionFilter).text("x");
const legalHoldRegister5 = createLegalHoldRegister({ adapter: createMemoryHoldAdapter(), dataInventory: registers.dataInventory, clockSource });
void createErasureQueue({ adapter: createMemoryQueueAdapter(), dataInventory: registers.dataInventory, recipientRegister: registers.recipientRegister,
  legalHoldRegister: legalHoldRegister5, retentionSchedule, processingLog: { lastProcessedAt: async () => null },
  storeErasers: { "postgres-main": { restrict: async () => {}, erase: async () => {}, holds: async () => false },
    "identity-store": identityEraser, "aadhaar-vault": aadhaar.storeEraser },
  processorNotifier, requestRegister: requestRegister5, notifier, auditRecorder, alertSink: forwarder, clockSource, erasurePurposeId: "privacy-duties",
  purposeRegister: registers.purposeRegister, erasureLedger: createMemoryErasureLedger() });
// 15 after 17: the same holds; the schedule file's logType rows.
const logAdapter = createMemoryLogAdapter();
const logPlan = loadLogPlan({ logInventory: JSON.parse(readText("docs/dpdp/log-inventory.json")), retentionSchedule: JSON.parse(readText("docs/dpdp/retention-schedule.json")) },
  { recipientRegister: registers.recipientRegister, dataInventory: registers.dataInventory });
const logExpiryJob = createLogExpiryJob({ logPlan, logStores: { "audit-db": createMemoryLogStore() }, legalHoldRegister: legalHoldRegister5,
  adapter: logAdapter, auditRecorder, alertSink: forwarder, clockSource, purposeId: "privacy-duties" });
void logExpiryJob.run({ dryRun: true });
const logIntegrity = createLogIntegrity({ adapter: logAdapter, secretStore, alertSink: forwarder, clockSource });
// 16's batch is the shared LogBatch: 15 seals it as it is.
const collector = createCollector({ secretStore, redactionFilter, alertSink, clockSource }, { senders: { api: { keyName: "siem-sender-key" } } });
const siemStore = { send: async (batch: SiemBatch) => {
  const shared: LogBatch<unknown> = batch;
  const manifest = await logIntegrity.seal(batch);
  const accepted = await collector.accept("api", shared);
  return { acknowledged: manifest.digest === batch.digest && accepted.accepted === batch.count };
} };
void createSiemShipper({ outbox: siemOutbox, siemStore, secretStore, redactionFilter, alertSink, clockSource, auditRecorder },
  { source: "api", keyName: "siem-sender-key", capacity: 100_000, securityPurposeId: "security-monitoring" });
// One shipper over 13's audit outbox and the alert outbox (each its own connection).
void createSiemShipper({ outboxes: [siemOutbox, createMemoryOutbox()], siemStore, secretStore, redactionFilter, alertSink, clockSource, auditRecorder },
  { source: "api", keyName: "siem-sender-key", capacity: 100_000, securityPurposeId: "security-monitoring" });
// 15 takes the schedule split in two lists as well.
void loadLogPlan({ logInventory: JSON.parse(readText("docs/dpdp/log-inventory.json")), retentionSchedule: { classes: [], logs: [] } }, {});
// 28's refresh creates 13's and 16's triggers after the load.
void runRefresh({ mask: async () => ({ tables: { users: 1 } }), sample: () => [], publish: () => {}, discard: () => {},
  postLoad: async (_staged: { tables: Record<string, number> }) => {}, alertSink, clockSource });
// 29: a self-hosted provider needs no recipient register entry and, in process, no fetch.
void createCaptchaVerifier({ secretStore, adapter: captchaMemory(), clockSource, alertSink: forwarder, eventLogger: { warn: () => {} }, auditRecorder },
  { provider: { name: "own-captcha", selfHosted: true, tokenLifetimeSeconds: 300, siteverify: async (_form: URLSearchParams) => ({ success: true }) },
    siteKey: "k", hostnames: ["app.example.in"], securityPurposeId: "security-monitoring", environment: "staging" });
// 37: 28's scanner is the shared piiScanner; the gate reads the controls and the kit's own suites.
const piiScanner: PiiScanner = { scanText };
void checkFixtures([{ path: "test/fixtures/users.json", text: "{}" }], { piiScanner });
void loadControls("skill/controls").then(async (controls) => evaluate({ controls, results: await runSuites(kitSuites(controls, "skill/utilities")) },
  { clockSource, gate: ["02", "03", "13", "17", "19"] }).ok);
// The host's TypeScript tests through tsx, a vitest JUnit file, and one T-case not applicable with its reason.
void loadControls("skill/controls").then(async (controls) => evaluate({ controls, results: await runSuites([
  { file: "test/**/*.test.ts", cwd: "server", args: ["--import", "tsx", "--test"] }, { junitFile: "reports/web.xml" }, { tapFile: "reports/e2e.tap", control: "19" }]) },
{ clockSource, notApplicable: [{ control: "19", test: "T08", reason: "no recipients (19 D2)" }] }).notApplicable.length);

// The retired shapes no longer fit (each line must fail to compile).
const correctionDeps = { correctionFieldRules: loadFieldRules(fieldRules, registers.dataInventory), correctionStore: createMemoryCorrectionStore(),
  authorizationGuard, auditRecorder, requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter,
  recipientRegister: registers.recipientRegister, identityVerifier, erasureQueue };
// @ts-expect-error corrections' old processorNotifier.correct(recipientId, subjectId, change), which threw when unconfirmed
createCorrections({ ...correctionDeps, processorNotifier: { correct: async (_r: string, _s: string, _c: object) => {} } }, { purposeId: "p" });
// @ts-expect-error a rateLimiter answering { refused } instead of { allowed, retryAfterSeconds? }
createCorrections({ ...correctionDeps, processorNotifier, rateLimiter: { consume: async () => ({ refused: false }) } }, { purposeId: "p" });
// @ts-expect-error a guardian result that does not say whom it was verified for (02 R18)
void consentForChildren.capture({ subjectId: "c2", actorId: "p1", actorType: "user", language: "en" }, {}, { guardian: { guardianSubjectId: "p1",
  verificationMethod: "held_details", verificationRef: "kyc-1", verifiedBy: "guardianVerifier" } });
// @ts-expect-error 14's retired recordLock: lock records are 12's
void attempts.recordLock;
// @ts-expect-error 14's retired rateLimiter dependency (12 owns counting)
void createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, rateLimiter }, { purposeId: "p", policies: {} });
// @ts-expect-error a CAPTCHA verifier with captcha "none" is a contradiction
createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier: { verify: () => true }, notifier, auditRecorder,
  alertSink, clockSource }, { securityPurposeId: "s", captcha: "none" });
// @ts-expect-error no verifier without the explicit "none"
createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier: null, notifier, auditRecorder, alertSink, clockSource },
  { securityPurposeId: "s" });
// @ts-expect-error export's old identityVerifier.requireRecent(session)
createAccessExport({ identityVerifier: { requireRecent: async () => true }, authorizationGuard, rateLimiter, requestRegister, auditRecorder,
  clockSource, dataInventory: registers.dataInventory, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  disclosureLog: { forSubject: async () => [] }, contactSource, storeReaders: {} }, { purposeId: "p" });
createRequestRegister({ adapter: requestMemory(), clockSource, auditRecorder, alertSink, identityVerifier, purposeId: "p", serviceActorId: "s",
  // @ts-expect-error a contact without an email
  deadlines: { grievance: 30 }, contactSource: { current: async () => ({ role: "DPO", name: "DPO", isDpo: true }) } });
