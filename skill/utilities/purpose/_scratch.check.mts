// Scratch strict-TS check (not committed): the real 02, 07, 13, 27 utilities wired into 04 with no cast.
import { createAuditRecorder, createAuditContext, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createConsentStore, createMemoryAdapter as createConsentAdapter } from "../consent/consent.mjs";
import type { DisclosureLog as SharedDisclosureLog, ProcessorNotifier } from "../shared-bindings.mjs";
import { createCorrections } from "../corrections/corrections.mjs";
import { createAccessExport } from "../export/export.mjs";
import {
  createDisclosureLog, createMemoryAdapter, createObjections, createPurposeCheck, endPurpose, loadFlowPurposeMap, toHttp,
  type Decision, type DisclosureDecision,
} from "./purpose.mjs";

const clockSource = { now: () => new Date() };
const alertSink = { raise: async (_name: string, _details?: Record<string, unknown>) => {} };
let objectionsRef: { has(s: string, p: string): Promise<boolean> } | undefined;
const registers = loadRegisters({ dataInventory: [], purposeRegister: [], recipientRegister: [] }, {
  groundFor: async (s, p) => !(await objectionsRef?.has(s, p)),
});
const auditRecorder = createAuditRecorder({ adapter: createAuditAdapter(), clockSource, alertSink });
const auditContext = createAuditContext({ clientAddressResolver: { resolve: () => null } });
const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue({ version: "1", permissions: {}, roles: {} }),
  roleStore: createMemoryRoleStore(), auditRecorder, alertSink, clockSource, securityPurposeId: "security-monitoring" });
const consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore: { read: async () => "k" }, alertSink, clockSource });
const processorNotifier: ProcessorNotifier = {
  stop: async () => ({ confirmed: true }), restrict: async () => ({ confirmed: true }),
  erase: async () => ({ confirmed: true }), correct: async () => ({ confirmed: true }),
};
const erasureQueue = { request: async (_j: { subjectId: string; classIds: string[]; trigger: string; requestId?: string }) => ({ jobIds: ["j1"], created: 1 }) };

const adapter = createMemoryAdapter();
const objections = createObjections({ adapter, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  authorizationGuard, auditRecorder, processorNotifier, erasureQueue, alertSink, clockSource });
objectionsRef = objections;
const disclosureLog = createDisclosureLog({ adapter });
const flowPurposeMap = loadFlowPurposeMap({ version: "1", flows: {} }, registers);
const purposeCheck = createPurposeCheck({ flowPurposeMap, purposeRegister: registers.purposeRegister,
  recipientRegister: registers.recipientRegister, consentStore, objectionRegister: objections,
  subjectProfile: { get: async (_id: string) => ({ isChild: false }) }, authorizationGuard, auditRecorder, alertSink, clockSource,
  disclosureLog }, { securityPurposeId: "security-monitoring" });

// One disclosureLog of the shared type: 18 and 19 take 04's object as it is.
const shared: SharedDisclosureLog = disclosureLog;
void shared;
void createCorrections;
void createAccessExport;

export async function route(req: { session?: { actorId: string; actorType: "user" }; requestId?: string }) {
  const ctx = auditContext.fromRequest(req);
  try {
    const d: Decision = await purposeCheck.check(ctx, "support-note-read", { subjectId: ctx.actorId });
    const s: DisclosureDecision = await purposeCheck.disclose(ctx, "offers-mailer-send", { subjectId: ctx.actorId, recipientId: "mailer" });
    const r = await objections.object({ subjectId: ctx.actorId, ...ctx }, { purposeId: "learner-support" });
    const told: number = r.status === 201 ? r.body.processors.told : 0;
    const e = await endPurpose({ purposeRegister: registers.purposeRegister, erasureQueue }, ctx.actorId, "learner-support");
    const jobs: string[] = e.skipped ? [] : e.jobIds;
    return { d: d.degraded, s: s.disclosure.at, told, jobs };
  } catch (error) { return toHttp(error); }
}
import type { ErasureQueue as RealErasureQueue } from "../erasure/erasure.mjs";
declare const realQueue: RealErasureQueue;
export const viaReal = createObjections({ adapter, purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister,
  authorizationGuard, auditRecorder, processorNotifier, erasureQueue: realQueue, alertSink, clockSource });
