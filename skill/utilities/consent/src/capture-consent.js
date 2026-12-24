// Server-side consent capture (control 02, sections 5 and 8). Framework-agnostic: call capture() from any
// route handler and map ConsentError with toHttp().

import { ConsentError } from "./errors.js";
import { CAPTURE_STATES, CLIENT_FIELDS } from "./record-spec.js";

const itemKey = (purposeId, channel) => `${purposeId}:${channel}`;

/** Read only the fields a person chooses; everything else in the body is ignored (R12). */
export function parseChoices(body) {
  const raw = body?.choices;
  if (!Array.isArray(raw) || raw.length === 0) throw new ConsentError(400, "no_choices", "choose at least one item, or use 'decide later'");
  const seen = new Set();
  return raw.map((c) => {
    if (!c || typeof c.purposeId !== "string" || typeof c.channel !== "string" || !CAPTURE_STATES.includes(c.state))
      throw new ConsentError(400, "bad_choice", "each choice needs purposeId, channel and state granted or denied");
    const k = itemKey(c.purposeId, c.channel);
    if (seen.has(k)) throw new ConsentError(400, "duplicate_choice", "each item may appear once");
    seen.add(k);
    return Object.fromEntries(CLIENT_FIELDS.map((f) => [f, c[f]]));
  });
}

/** Consent items offered: one per consent-based purpose and channel (D1), from purposeRegister. */
export async function consentItems(purposeRegister) {
  const purposes = await purposeRegister.list({ ground: "consent" });
  const keys = new Set();
  for (const p of purposes) for (const ch of p.channels?.length ? p.channels : ["any"]) keys.add(itemKey(p.id, ch));
  return keys;
}

/**
 * @param {Object} deps
 * @param {ReturnType<import("./consent-store.js").createConsentStore>} deps.consentStore
 * @param {{ current(language: string): Promise<{version:string, hash:string, language:string}> }} deps.noticeRegistry
 * @param {{ list(filter?: object): Promise<Array<{id:string, channels?:string[]}>> }} deps.purposeRegister
 * @param {{ require(actorId: string, permission: string, subjectId: string): Promise<void>|void }} deps.authorizationGuard
 * @param {{ write(tx: any, event: object): Promise<void>|void }} deps.auditRecorder
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ get(subjectId: string): Promise<{isChild?:boolean, guardedAdult?:boolean}|null> }} [deps.subjectProfile]
 * @param {Object} [options]
 * @param {boolean} [options.allowAssisted=true] D6: staff may record a choice for a person, marked as proxy
 */
export function createConsentCapture(deps, options = {}) {
  const { consentStore, noticeRegistry, purposeRegister, authorizationGuard, auditRecorder, clockSource, subjectProfile } = deps;
  const allowAssisted = options.allowAssisted ?? true;

  /**
   * @param {{subjectId:string, actorId:string, actorType:"user"|"staff"|"service", language:string,
   *          shownNoticeVersion?:string, shownNoticeHash?:string}} session  server-side session only
   * @param {unknown} body        request body; only `choices[].purposeId|channel|state` is read
   * @param {{ guardian?: {guardianSubjectId:string, verificationMethod:string, verificationRef:string, verifiedBy:string} }} [ctx]
   *        guardian: the result of guardianVerifier (control 32), never client input
   * @returns {Promise<{ status: 201, body: { saved: number } }>}
   */
  async function capture(session, body, ctx = {}) {
    if (!session?.subjectId || !session.actorId) throw new ConsentError(401, "unauthenticated", "sign in first");
    await authorizationGuard.require(session.actorId, "consent:write", session.subjectId);                // R16

    const proxy = session.actorId !== session.subjectId;                                                  // R19
    if (proxy && !(allowAssisted && session.actorType === "staff") && !ctx.guardian)
      throw new ConsentError(403, "proxy_not_allowed", "only the person, recorded staff or a verified guardian may choose");

    const profile = subjectProfile ? await subjectProfile.get(session.subjectId) : null;
    if ((profile?.isChild || profile?.guardedAdult) && !ctx.guardian)                                     // R18
      throw new ConsentError(403, "guardian_unverified", "a verified parent or guardian must give this consent");

    const notice = await noticeRegistry.current(session.language);
    if (session.shownNoticeVersion !== notice.version || session.shownNoticeHash !== notice.hash)         // R01
      throw new ConsentError(409, "notice_not_shown", "show the current privacy notice first");

    const choices = parseChoices(body);
    const allowed = await consentItems(purposeRegister);
    const unknown = choices.find((c) => !allowed.has(itemKey(c.purposeId, c.channel)));                   // R03, R09
    if (unknown) throw new ConsentError(400, "unknown_item", `unknown consent item ${unknown.purposeId}/${unknown.channel}`);

    const at = clockSource.now().toISOString();                                                           // R12
    const rows = choices.map((c) => ({
      ...c,
      subjectId: session.subjectId, noticeVersion: notice.version, noticeHash: notice.hash, language: notice.language,
      source: "direct", consentManagerId: null, proxy, actorId: session.actorId, actorType: session.actorType,
      ...(ctx.guardian ?? {}), at,
    }));

    const saved = await consentStore.appendAll(rows, {                                                    // R10, R13
      onAppended: async (tx, stored) => {
        for (const r of stored)
          await auditRecorder.write(tx, {
            eventType: r.state === "granted" ? "consent.grant" : "consent.deny", outcome: "success",
            actorId: r.actorId, actorType: r.actorType, subjectId: r.subjectId, purposeId: r.purposeId,
            resourceType: "consent", resourceId: String(r.id),
          });
      },
    });
    return { status: 201, body: { saved: saved.length } };
  }

  return { capture };
}
