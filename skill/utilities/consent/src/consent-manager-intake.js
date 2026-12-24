// Consent Manager intake (control 02, D7 and R20). Accepts grants and denials only from Consent Managers
// registered with the Board, and stores them with source "consentManager" and the manager's id.

import { ConsentError } from "./errors.js";
import { CAPTURE_STATES } from "./record-spec.js";

/**
 * @param {Object} deps
 * @param {ReturnType<import("./consent-store.js").createConsentStore>} deps.consentStore
 * @param {{ verify(message: unknown): Promise<{ consentManagerId: string, actorId: string } | null> }} deps.consentManagerGateway
 *        authenticates the sender and checks its Board registration; returns null if either fails
 * @param {{ current(language: string): Promise<{version:string, hash:string, language:string}> }} deps.noticeRegistry
 * @param {{ write(tx: any, event: object): Promise<void>|void }} deps.auditRecorder
 * @param {{ now(): Date }} deps.clockSource
 */
export function createConsentManagerIntake({ consentStore, consentManagerGateway, noticeRegistry, auditRecorder, clockSource }) {
  /** @param {{ subjectId:string, purposeId:string, channel:string, state:string, language?:string }} message */
  async function receive(message) {
    const sender = await consentManagerGateway.verify(message);
    if (!sender) throw new ConsentError(403, "consent_manager_unregistered", "sender is not a registered Consent Manager");
    if (!message || typeof message.subjectId !== "string" || typeof message.purposeId !== "string" ||
        typeof message.channel !== "string" || !CAPTURE_STATES.includes(message.state))
      throw new ConsentError(400, "bad_message", "message needs subjectId, purposeId, channel and state granted or denied");
    const notice = await noticeRegistry.current(message.language ?? "en");
    const record = {
      subjectId: message.subjectId, purposeId: message.purposeId, channel: message.channel, state: message.state,
      noticeVersion: notice.version, noticeHash: notice.hash, language: notice.language,
      source: "consentManager", consentManagerId: sender.consentManagerId, proxy: false,
      actorId: sender.actorId, actorType: "service", at: clockSource.now().toISOString(),
    };
    const saved = await consentStore.append(record, {
      onAppended: (tx, [r]) => auditRecorder.write(tx, {
        eventType: r.state === "granted" ? "consent.grant" : "consent.deny", outcome: "success",
        actorId: r.actorId, actorType: "service", subjectId: r.subjectId, purposeId: r.purposeId,
        resourceType: "consent", resourceId: String(r.id),
      }),
    });
    return { status: 201, body: { id: saved.id } };
  }
  return { receive };
}
