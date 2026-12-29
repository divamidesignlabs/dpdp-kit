// Type check for the kit-level wiring: the fifteen utilities with their default options, bound to each other with no
// adapter, wrapper or cast. Not run; only compiled. See README.md, "Use the utilities together".
// tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext skill/utilities/integration.check.mts

import { createAuditRecorder, createAuditContext, createMemoryAdapter as auditMemory } from "./audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, createScopeResolver, loadCatalogue } from "./access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as consentMemory } from "./consent/consent.mjs";
import { loadRegisters } from "./registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "./secrets/secrets.mjs";
import { createMemoryAdapter as noticeMemory, createNoticeRegistry } from "./notice/notice.mjs";
import { createMemoryAdapter as requestMemory, createRequestRegister } from "./requests/requests.mjs";
import {
  createErasureQueue, createLegalHoldRegister, createMemoryHoldAdapter, createMemoryQueueAdapter, createRetentionSchedule,
} from "./erasure/erasure.mjs";
import { createMemoryAdapter as withdrawalMemory, createWithdrawal } from "./withdrawal/withdrawal.mjs";
import { createCorrections, createMemoryCorrectionStore, loadFieldRules } from "./corrections/corrections.mjs";
import { createAccessExport } from "./export/export.mjs";
import { createMemoryAdapter as sessionMemory, createSessions } from "./session/session.mjs";
import { createAuthThrottle, createClientAddressResolver, createMemoryStore, createRateLimiter, createRouteTable, toHttp as rateToHttp,
  type PolicyStore } from "./ratelimit/ratelimit.mjs";
import { createAttemptRecorder, createIdentifierHasher, outcomeFor } from "./attempts/attempts.mjs";
import { createCsrfGuard, createSecurityHeaders } from "./webguard/webguard.mjs";
import type { DisclosureLog, ProcessorNotifier, RateLimiter } from "./shared-bindings.mjs";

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
// One disclosureLog of the shared type (46): 18 and 19 each take it as it is.
const disclosureLog: DisclosureLog = {
  forSubject: async (subjectId) => [{ subjectId, recipientId: "mailer", purposeId: "course-offers", dataClasses: ["contact.email"], at: "2026-12-01T00:00:00Z" }],
};
const notifier = { send: async (_s: string, _t: string, _d: Record<string, unknown>) => {} };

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
  purposeRegister: registers.purposeRegister,
});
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

// ---- Batch 3: 09, 10, 12 and 14 with their default options --------------------------------------------------------

const auditContext3 = createAuditContext({ clientAddressResolver });           // 12's resolver fits 13's context
const identifierHasher = createIdentifierHasher({ secretStore });           // one hasher for 12 and 14
const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher,
  captchaVerifier: { verify: async (_t: string, _a: string, _ip?: string) => true }, notifier, auditRecorder, alertSink, clockSource,
  authorizationGuard }, { securityPurposeId: "security-monitoring" });
const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink }, { purposeId: "security-monitoring" });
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

// The retired shapes no longer fit (each line must fail to compile).
const correctionDeps = { correctionFieldRules: loadFieldRules(fieldRules, registers.dataInventory), correctionStore: createMemoryCorrectionStore(),
  authorizationGuard, auditRecorder, requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter,
  recipientRegister: registers.recipientRegister, identityVerifier, erasureQueue };
// @ts-expect-error corrections' old processorNotifier.correct(recipientId, subjectId, change), which threw when unconfirmed
createCorrections({ ...correctionDeps, processorNotifier: { correct: async (_r: string, _s: string, _c: object) => {} } }, { purposeId: "p" });
// @ts-expect-error a rateLimiter answering { refused } instead of { allowed, retryAfterSeconds? }
createCorrections({ ...correctionDeps, processorNotifier, rateLimiter: { consume: async () => ({ refused: false }) } }, { purposeId: "p" });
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
