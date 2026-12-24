// Test doubles for the kit's shared bindings. Real projects pass their own bound helpers instead.
import { createConsentStore } from "../src/index.js";
import { createMemoryAdapter } from "../adapters/memory-adapter.js";

export const KEY = "test-only-key-0123456789abcdef0123456789abcdef";
export const NOTICE = { version: "3", hash: "n3hash", language: "en" };

export function fakeDeps({ adapter = createMemoryAdapter(), profiles = {}, denyAuth = false, failAudit = false } = {}) {
  const alerts = [];
  const audit = [];
  const deps = {
    adapter,
    alerts,
    audit,
    secretStore: { read: async (name) => (name === "consent-ledger-hmac-key" ? KEY : null) },
    alertSink: { raise: async (name, details) => { alerts.push({ name, ...details }); } },
    clockSource: { now: () => new Date("2026-12-24T10:00:00.000Z") },
    noticeRegistry: { current: async (language) => ({ ...NOTICE, language }) },
    purposeRegister: {
      list: async ({ ground }) => (ground === "consent"
        ? [{ id: "course-offers", channels: ["email", "sms"] }, { id: "partner-offers", channels: ["email"] }]
        : []),
    },
    authorizationGuard: {
      require: async (actorId, permission, subjectId) => {
        if (denyAuth) throw Object.assign(new Error("not found"), { status: 404, code: "not_found" });
      },
    },
    auditRecorder: {
      write: async (_tx, event) => {
        if (failAudit) throw new Error("audit store down");
        audit.push(event);
      },
    },
    subjectProfile: { get: async (subjectId) => profiles[subjectId] ?? null },
  };
  deps.consentStore = createConsentStore(deps);
  return deps;
}

export const userSession = (over = {}) => ({
  subjectId: "subj-1", actorId: "subj-1", actorType: "user", language: "en",
  shownNoticeVersion: NOTICE.version, shownNoticeHash: NOTICE.hash, ...over,
});
