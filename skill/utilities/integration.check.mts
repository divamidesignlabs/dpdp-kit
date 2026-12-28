// Type check for the kit-level wiring: the five utilities with their default options, bound to each other with no
// adapter, wrapper or cast. Not run; only compiled. See README.md, "Use the utilities together".
// tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext skill/utilities/integration.check.mts

import { createAuditRecorder, createAuditContext, createMemoryAdapter as auditMemory } from "./audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, createRoleAdmin, createScopeResolver, loadCatalogue } from "./access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as consentMemory } from "./consent/consent.mjs";
import { loadRegisters } from "./registers/registers.mjs";
import { createMemoryProvider, createSecretStore } from "./secrets/secrets.mjs";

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
const roleAdmin = createRoleAdmin({
  authorizationGuard, roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: "security-monitoring",
  sessionStore: { terminateAllFor: async (_actorId: string) => {} },
});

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
