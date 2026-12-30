// Reference utility for DPDP control 31 Run a Rights and Grievance Desk (../../controls/31-rights-grievance-desk.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (clockSource, auditRecorder, alertSink, identityVerifier, contactSource, nominationStore). Comments cite the
// control's R-IDs. This file owns `requestRegister`: controls 03, 17, 18 and 19 update and close its rows.

import { randomBytes } from "node:crypto";

// ---- 1. Closed lists (../../reference/conventions.md, "Request register values", owner 31) -----------------------

export const TYPES = Object.freeze(["access", "correction", "erasure", "withdrawal", "objection", "grievance", "nomination", "nominee_action"]);
export const STATUSES = Object.freeze(["received", "verifying", "in_progress", "on_hold", "closed"]);
export const OUTCOMES = Object.freeze(["fulfilled", "partly_fulfilled", "refused", "withdrawn_by_requester"]);
/**
 * Moves `update()` may make. `closed` is reached only through `close()` and is final (R02). `on_hold` does not stop
 * the deadline clock: r.14(3) sets a response period, not a working-time budget (R11).
 */
export const TRANSITIONS = Object.freeze({
  received: Object.freeze(["verifying", "in_progress", "on_hold"]),
  verifying: Object.freeze(["in_progress", "on_hold"]),
  in_progress: Object.freeze(["on_hold"]),
  on_hold: Object.freeze(["verifying", "in_progress"]),
});
/** Outcomes that act on the person's data: the requester's identity must be verified first (R08). */
export const ACTING_OUTCOMES = Object.freeze(["fulfilled", "partly_fulfilled"]);
/** Outcomes that must state a reason and its legal basis (s.12(3), R15). */
export const REASONED_OUTCOMES = Object.freeze(["refused", "partly_fulfilled"]);
/** r.14(3): the published grievance period may not exceed ninety days (R04). */
export const GRIEVANCE_MAX_DAYS = 90;
/**
 * D4 default (policy): session for low-risk requests, step-up for access, erasure and nomination, OTP when signed
 * out, and `assisted` for a request staff file for a person in front of them (18 D7, the ASSISTED_CHANNEL).
 * These values, plus 18's `contact-change`, are the `strength` values identityVerifier.verify receives.
 */
export const DEFAULT_STRENGTHS = Object.freeze({
  default: "session", access: "step-up", erasure: "step-up", nomination: "step-up", nominee_action: "step-up", signedOut: "otp",
  assisted: "assisted",
});
/** D5 default (policy): the handler at 50%, the DPO at 80% and on the due date. `at` is the share of the period. */
export const DEFAULT_ESCALATION = Object.freeze([
  Object.freeze({ at: 0.5, alert: "request-due-soon", to: "handler" }),
  Object.freeze({ at: 0.8, alert: "request-due-soon", to: "dpo" }),
  Object.freeze({ at: 1, alert: "request-overdue", to: "dpo" }),
]);
/** Free-text limits, in UTF-8 bytes. */
export const LIMITS = Object.freeze({ idempotencyKey: 128, reasonCode: 64, basis: 64 });
/** Channel that requires a consentManagerId (R06, see 02). */
export const CONSENT_MANAGER_CHANNEL = "consent-manager";
/** Channel of a request staff file for a person (18 D7, 03 D6): opened by staff only, checked at `strengths.assisted`. */
export const ASSISTED_CHANNEL = "assisted";
/**
 * D3 default intake channels, and every channel the kit's own utilities open rows on: `in-app` (signed in, and 18's
 * default), `web-form` (public form), `mailbox` and `email` (the role mailbox of 20), `assisted` (staff for a person),
 * `self-service` (19's download), `consent-manager` (R06) and `nominee` (R19). Add your own with
 * `channels: [...INTAKE_CHANNELS, "kiosk"]`.
 */
export const INTAKE_CHANNELS = Object.freeze(["in-app", "web-form", "mailbox", "email", ASSISTED_CHANNEL, "self-service", CONSENT_MANAGER_CHANNEL, "nominee"]);
/** The only fields `open()` reads from its input; anything else (a complaint body, a name) is never stored (R13). */
export const OPEN_FIELDS = Object.freeze(["type", "subjectId", "channel", "idempotencyKey", "consentManagerId", "nomineeId"]);

const TBD = /^TBD — \S/;
const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;                // the audit utility's opaque ID rule (see 08)
const TOKEN = /^[a-z][a-z0-9_.-]{0,63}$/;
const BASIS = /^[A-Za-z0-9 .,;:()/'-]{1,64}$/;                 // a citation such as "s.12(3); r.8(3)", never free text
const DAY_MS = 24 * 60 * 60 * 1000;
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);
const bytes = (s) => Buffer.byteLength(s, "utf8");

/**
 * @typedef {Object} RequestRow
 * @property {string} requestId  the reference number given to the person (R10)
 * @property {string} type  @property {string|null} subjectId  @property {string} channel
 * @property {string|null} consentManagerId  @property {string|null} nomineeId  @property {string|null} idempotencyKey
 * @property {string} status  @property {string|null} outcome  @property {string|null} reasonCode  @property {string|null} basis
 * @property {string|null} handlerId  @property {boolean} signedIn
 * @property {string} receivedAt  @property {string} dueAt  @property {string|null} closedAt  @property {string} updatedAt
 * @property {string|null} verifiedAt  @property {string|null} verificationMethod  @property {string|null} verificationRef
 * @property {number[]} escalations  indexes of the D5 points already alerted
 * @property {boolean} provisional  dueAt comes from a provisional period (D1 TBD)
 */

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class RequestError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "RequestError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof RequestError && error.status < 500) return { status: error.status, body: { error: error.code, message: error.message } };
  if (!(error instanceof RequestError) && Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  if (error?.status === 503) return { status: 503, body: { error: error.code ?? "unavailable", message: "The request was not recorded. Please try again." } };
  return { status: 500, body: { error: "internal_error", message: "The request was not recorded. Please try again." } };
}

const bad = (code, message) => new RequestError(400, code, message);

// ---- 3. Configuration: deadlines (D1, D2) and escalation points (D5) -------------------------------------------

/**
 * Days per type. `grievance` is D1: required, a whole number of days, at most 90 (r.14(3)). Any other type uses its
 * own entry or, by default (D2), the grievance value. The kit never picks a period, but it does not stop the desk
 * while the owner decides: a `TBD — owner` grievance period runs provisionally at the r.14(3) ceiling of 90 days
 * (and so does every type that follows it by D2). A type whose own entry is TBD has no ceiling in law: that type
 * alone is refused (`days[type]` is null) until the owner sets it.
 * @param {Record<string, number|string>} deadlines
 * @returns {{ days: Readonly<Record<string, number|null>>, provisional: readonly string[], refused: readonly string[] }}
 */
export function resolveDeadlines(deadlines) {
  if (!deadlines || typeof deadlines !== "object") throw new Error("requestRegister needs deadlines: { grievance: days } (D1 of 31)");
  const tbd = new Set();
  for (const [k, v] of Object.entries(deadlines)) {
    if (!TYPES.includes(k)) throw new Error(`deadlines.${k} is not a request type`);
    if (typeof v === "string" && TBD.test(v)) { tbd.add(k); continue; }
    if (!Number.isInteger(v) || v < 1) throw new Error(`deadlines.${k} must be a whole number of days or "TBD — owner"`);
  }
  if (deadlines.grievance === undefined) throw new Error('deadlines.grievance is not set: give the D1 period, or "TBD — owner" while the owner decides (D1 of 31)');
  if (deadlines.grievance > GRIEVANCE_MAX_DAYS) throw new Error(`deadlines.grievance is ${deadlines.grievance} days: r.14(3) allows at most ${GRIEVANCE_MAX_DAYS}`);
  const grievanceTbd = tbd.has("grievance");
  const grievance = grievanceTbd ? GRIEVANCE_MAX_DAYS : deadlines.grievance;
  const days = {};
  const provisional = [];
  const refused = [];
  for (const t of TYPES) {
    if (t !== "grievance" && tbd.has(t)) { days[t] = null; refused.push(t); continue; }
    const own = t !== "grievance" && deadlines[t] !== undefined;
    days[t] = own ? deadlines[t] : grievance;
    if (!own && grievanceTbd) provisional.push(t);
  }
  return Object.freeze({ days: Object.freeze(days), provisional: Object.freeze(provisional), refused: Object.freeze(refused) });
}

/** D5 points: each `{ at, alert, to }`, `at` > 0; one point must be at 1 or later so a late request always alerts (R11). */
export function resolveEscalation(points) {
  if (!Array.isArray(points) || points.length === 0) throw new Error("escalation needs at least one point");
  const out = points.map((p) => {
    if (!(typeof p?.at === "number" && p.at > 0 && Number.isFinite(p.at)) || !TOKEN.test(p.alert ?? "") || !TOKEN.test(p.to ?? ""))
      throw new Error("each escalation point is { at: share of the period > 0, alert: name, to: role }");
    return Object.freeze({ at: p.at, alert: p.alert, to: p.to });
  });
  if (!out.some((p) => p.at >= 1)) throw new Error("escalation needs a point at the due date (at: 1) so an overdue request always alerts");
  return Object.freeze(out);
}

/** R10: a reference number the person can quote to the Board (s.13(3)): `RQ-` and 12 random characters, no 0/O or 1/I. */
export function newReference() {
  const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
  return "RQ-" + Array.from(randomBytes(12), (b) => alphabet[b % 32]).join("");
}

// ---- 4. requestRegister -----------------------------------------------------------------------------------------

/**
 * Storage adapter: one per database. SQL for each method is in README.md.
 * @typedef {Object} RequestAdapter
 * @property {<T>(work: (tx: any) => Promise<T>) => Promise<T>} transaction  rolls back if `work` throws
 * @property {(requestId: string, tx?: any) => Promise<RequestRow|null>} get  inside a transaction when `tx` is given
 * @property {(tx: any, channel: string, idempotencyKey: string) => Promise<RequestRow|null>} findByKey
 * @property {(tx: any, row: RequestRow) => Promise<RequestRow>} insert
 * @property {(tx: any, row: RequestRow) => Promise<RequestRow>} update  replaces the row with this requestId
 * @property {() => Promise<RequestRow[]>} listOpen  every row whose status is not closed, earliest dueAt first
 * @property {(subjectId: string) => Promise<RequestRow[]>} listForSubject  every row of one person, newest first
 */

/**
 * @param {Object} deps
 * @param {RequestAdapter} deps.adapter
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ write(a: any, b?: any, c?: any): Promise<any> }} deps.auditRecorder  the 13 recorder with its defaults
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ verify(input: { subjectId: string|null, strength: string, proof?: unknown, session?: unknown }): Promise<{ verified: boolean, subjectId?: string, method?: string, ref?: string }> }} deps.identityVerifier
 * @param {{ current(): { role: string, name: string, email: string, phone?: string, address?: string, isDpo: boolean } }} deps.contactSource  control 20
 * @param {string} deps.purposeId  the purposeRegister id for handling rights requests and grievances
 * @param {string} deps.serviceActorId  the desk's own service ID: the actor when no person is behind a call
 * @param {Record<string, number|string>} deps.deadlines  D1, D2
 * @param {{ isActiveNominee(subjectId: string, nomineeId: string): any, proofApproved(subjectId: string, nomineeId: string): any }} [deps.nominationStore]
 * @param {{ get(purposeId: string): unknown }} [deps.purposeRegister]  `loadRegisters(...).purposeRegister`: checks purposeId at start
 * @param {Partial<typeof DEFAULT_STRENGTHS>} [deps.strengths]  D4
 * @param {Array<{ at: number, alert: string, to: string }>} [deps.escalation]  D5
 * @param {string[]} [deps.channels]  D3: the intake channels; default INTAKE_CHANNELS
 * @param {() => string} [deps.idFactory]
 */
export function createRequestRegister({
  adapter, clockSource, auditRecorder, alertSink, identityVerifier, contactSource, purposeId, serviceActorId, deadlines,
  nominationStore, purposeRegister, strengths = {}, escalation = DEFAULT_ESCALATION, channels = INTAKE_CHANNELS, idFactory = newReference,
}) {
  if (!adapter || !clockSource || !auditRecorder || !alertSink || !identityVerifier || !contactSource)
    throw new Error("requestRegister needs adapter, clockSource, auditRecorder, alertSink, identityVerifier and contactSource");
  if (!isId(purposeId)) throw new Error("requestRegister needs purposeId: the purposeRegister id for rights requests and grievances");
  if (purposeRegister && !purposeRegister.get(purposeId)) throw new Error(`purpose ${purposeId} is not in purposeRegister`);
  if (!isId(serviceActorId)) throw new Error("requestRegister needs serviceActorId: the desk's own service ID (see 08)");
  const periods = resolveDeadlines(deadlines);                                                           // R04, R09
  const days = periods.days;
  const points = resolveEscalation(escalation);                                                          // R11
  const strength = Object.freeze({ ...DEFAULT_STRENGTHS, ...strengths });
  if (!Array.isArray(channels) || channels.length === 0 || !channels.every((c) => typeof c === "string" && TOKEN.test(c)))
    throw new Error("channels must be a non-empty list of short lowercase channel names (D3)");
  const channelList = new Set(channels);
  // A provisional or missing period is not hidden: one alert at start, `provisional` on the register and on each row
  // it dates, so a host that wants to refuse to run in production can (D1, D2).
  if (periods.provisional.length || periods.refused.length)
    Promise.resolve().then(() => alertSink.raise("request-period-provisional", { provisional: [...periods.provisional], refused: [...periods.refused] }))
      .catch(() => {});

  function now() {
    const d = clockSource.now();
    if (!(d instanceof Date) || Number.isNaN(d.getTime())) throw new Error("clockSource.now() must return a valid Date");
    return d;
  }

  /**
   * The actor and trace of an audit record, from `auditContext` output only (13). No context, or the anonymous actor
   * of a public route, is the desk's own service: a signed-out filing is recorded by the intake service (R05).
   */
  /** A person, not a job: the actor types that can file their own request or act as a nominee. */
  const isPerson = (actor) => actor.actorType === "user" || actor.actorType === "staff";

  /** After the row is stored and verified: hand it to the caller's router (R12). A failure alerts; it never undoes the row. */
  async function route(onVerified, row, ctx) {
    if (typeof onVerified !== "function") return;
    try { await onVerified(row, ctx); } catch (error) {
      try { await alertSink.raise("request-routing-failed", { requestId: row.requestId, type: row.type, code: typeof error?.code === "string" ? error.code : null }); }
      catch { /* the row stays verified and open: the desk sees it in listOpen() */ }
    }
  }

  function actorOf(ctx) {
    const trace = {};
    if (ctx?.requestId != null) trace.requestId = ctx.requestId;
    if (ctx?.sourceAddress != null) trace.sourceAddress = ctx.sourceAddress;
    if (!ctx?.actorId || ctx.actorId === "anonymous") return { actorId: serviceActorId, actorType: "service", trace };
    return { actorId: ctx.actorId, actorType: ctx.actorType, trace };
  }

  const event = (eventType, row, actor, extra = {}) => ({
    eventType, outcome: "success", actorId: actor.actorId, actorType: actor.actorType, subjectId: row.subjectId ?? null,
    resourceType: "request", resourceId: row.requestId ?? null, purposeId, ...actor.trace, ...extra,
  });

  /** A refusal record is best effort: the refusal itself must still reach the caller. */
  async function recordRefusal(eventType, row, actor, failureCategory, outcome = "denied") {
    try { await auditRecorder.write(event(eventType, row, actor, { outcome, failureCategory })); } catch { /* recorder alerts */ }
  }

  async function load(requestId, tx) {
    if (!isId(requestId)) throw new RequestError(404, "not_found", "no such request");
    const row = await adapter.get(requestId, tx);
    if (!row) throw new RequestError(404, "not_found", "no such request");
    return row;
  }

  /** Update one row and write its audit event in the same transaction (R13): both or neither. */
  async function change(requestId, actor, fn) {
    return adapter.transaction(async (tx) => {
      const row = await load(requestId, tx);
      if (row.status === "closed") throw new RequestError(409, "request_closed", "this request is closed");   // R02
      const result = fn(row);
      if (!result) return { ...row };
      const next = { ...row, ...result.patch, updatedAt: now().toISOString() };
      const saved = await adapter.update(tx, next);
      await auditRecorder.write(tx, event(result.eventType, next, actor, { changedFields: result.changedFields }));
      return saved;
    });
  }

  function strengthFor(row) {                                                                            // D4, R08
    if (row.type === "nominee_action") return strength.nominee_action ?? strength.default;
    if (row.channel === ASSISTED_CHANNEL) return strength.assisted;
    if (!row.signedIn) return strength.signedOut;
    return strength[row.type] ?? strength.default;
  }

  /**
   * Open exactly one row for a request from any channel (R01). Returns the requestId, the person's reference number.
   * @param {{ type: string, subjectId?: string|null, channel: string, idempotencyKey?: string, consentManagerId?: string, nomineeId?: string }} input
   * A request the person files herself while signed in counts as verified when D4 asks only for the session; for a
   * stronger D4 level, a caller that has just run that check itself (19's step-up) passes `{ verified: { method, ref } }`,
   * and `method` must be the D4 level for this type. Nobody else may pass it (R08).
   * @param {{ actorId?: string, actorType?: string, requestId?: string|null, sourceAddress?: string|null }} [ctx]  auditContext output
   * The person's own request is the one whose subjectId is the actorId, whatever the actorType (an employee filing
   * about her own record is staff, and still files for herself; conventions "Self, staff and on-behalf access").
   * @param {{ verified?: { method: string, ref?: string }, onVerified?: (row: RequestRow, ctx?: object) => any }} [options]
   *        `onVerified`: called once, after commit, when this call opened a row that is already verified (R12 routing)
   */
  async function open(input, ctx, { verified, onVerified } = {}) {
    const f = Object.fromEntries(OPEN_FIELDS.map((k) => [k, input?.[k]]));                               // R13
    if (!TYPES.includes(f.type)) throw bad("bad_type", "type must be one of the conventions request types");   // R02
    if (typeof f.channel !== "string" || !TOKEN.test(f.channel)) throw bad("bad_channel", "channel must be a short lowercase name");
    if (channelList && !channelList.has(f.channel)) throw bad("unknown_channel", "this channel is not a D3 intake channel");
    const subjectId = f.subjectId ?? null;
    if (subjectId !== null && !isId(subjectId)) throw bad("bad_subject", "subjectId must be an opaque ID");
    const consentManagerId = f.consentManagerId ?? null;                                                 // R06
    if (consentManagerId !== null && !isId(consentManagerId)) throw bad("bad_consent_manager", "consentManagerId must be an opaque ID");
    if (f.channel === CONSENT_MANAGER_CHANNEL && !consentManagerId) throw bad("consent_manager_missing", "a Consent Manager request carries the Consent Manager's id");
    if (f.channel === ASSISTED_CHANNEL && !subjectId) throw bad("bad_subject", "an assisted request names the person it is for");
    const key = f.idempotencyKey ?? null;                                                                // R01
    if (key !== null && (typeof key !== "string" || key.length === 0 || bytes(key) > LIMITS.idempotencyKey || /[\u0000-\u001f\u007f]/.test(key)))
      throw bad("bad_idempotency_key", `idempotencyKey must be 1 to ${LIMITS.idempotencyKey} bytes with no control characters`);
    const actor = actorOf(ctx);

    let nomineeId = null;
    if (f.type === "nominee_action") {                                                                   // R19, R20
      if (!subjectId) throw bad("bad_subject", "a nominee request names the person it is for");
      if (!isPerson(actor) || actor.actorId !== f.nomineeId)
        throw new RequestError(403, "nominee_mismatch", "the nominee must be the person signed in");
      if (!nominationStore) throw new Error("nominee requests need nominationStore");
      const allowed = (await nominationStore.isActiveNominee(subjectId, f.nomineeId)) === true
        && (await nominationStore.proofApproved(subjectId, f.nomineeId)) === true;
      if (!allowed) {
        await recordRefusal("request.open", { subjectId }, actor, "nominee_not_authorised");
        throw new RequestError(403, "nominee_not_authorised", "a nominee may act only after proof of death or incapacity is approved");
      }
      nomineeId = f.nomineeId;
    } else if (actor.actorType === "user" && subjectId !== null && actor.actorId !== subjectId) {      // R19: not a general proxy
      await recordRefusal("request.open", { subjectId }, actor, "not_own_request");
      throw new RequestError(403, "not_own_request", "a person may file requests only for herself");
    }
    if (f.channel === ASSISTED_CHANNEL && actor.actorType !== "staff") {                                // 18 D7: staff only
      await recordRefusal("request.open", { subjectId }, actor, "not_staff");
      throw new RequestError(403, "assisted_needs_staff", "only staff may file an assisted request");
    }

    if (days[f.type] === null)                                                                          // D2: TBD, no ceiling in law
      throw new RequestError(503, "period_not_set", "this kind of request cannot be recorded until its response period is set; please raise a grievance");
    const at = now();
    const iso = at.toISOString();
    const row = {
      requestId: String(idFactory()), type: f.type, subjectId, channel: f.channel, consentManagerId, nomineeId, idempotencyKey: key,
      status: "received", outcome: null, reasonCode: null, basis: null, handlerId: null,
      signedIn: isPerson(actor) && subjectId !== null && actor.actorId === subjectId,
      receivedAt: iso, dueAt: new Date(at.getTime() + days[f.type] * DAY_MS).toISOString(), closedAt: null, updatedAt: iso,   // R09
      provisional: periods.provisional.includes(f.type),
      verifiedAt: null, verificationMethod: null, verificationRef: null, escalations: [],
    };
    if (!isId(row.requestId)) throw new Error("idFactory must return an opaque ID");
    const level = strengthFor(row);                                                                      // R08
    if (verified !== undefined) {
      if (!row.signedIn) throw new RequestError(403, "identity_unverified", "only the signed-in person's own request may carry a check already made");
      if (verified?.method !== level) throw new RequestError(403, "identity_unverified", `this request needs the ${level} check`);
      Object.assign(row, { verifiedAt: iso, verificationMethod: level, verificationRef: isId(verified.ref) ? verified.ref : null });
    } else if (row.signedIn && level === "session") {
      Object.assign(row, { verifiedAt: iso, verificationMethod: "session" });
    }
    let created = false;
    const saved = await adapter.transaction(async (tx) => {
      if (key !== null) {
        const existing = await adapter.findByKey(tx, f.channel, key);
        if (existing) {
          if (existing.type !== f.type || existing.subjectId !== subjectId)
            throw new RequestError(409, "idempotency_conflict", "this key was used for a different request");
          return existing;                                                                               // same request: no second row
        }
      }
      const stored = await adapter.insert(tx, row);
      await auditRecorder.write(tx, event("request.open", row, actor));                                 // R13
      created = true;
      return stored;
    });
    if (created && saved.verifiedAt) await route(onVerified, saved, ctx);
    return saved.requestId;
  }

  /**
   * Check the requester through identityVerifier at the D4 strength before anyone acts (R08). The proof is passed on
   * and never stored; only the method and an opaque reference are kept. A signed-out request gets its subjectId here.
   * A nominee request verifies the nominee. `session` (the server session, for a step-up check) is passed to
   * identityVerifier beside the proof and never stored. `onVerified(row, ctx)` runs once the check passed (R12 routing).
   * @param {{ session?: unknown, onVerified?: (row: RequestRow, ctx?: object) => any }} [options]
   */
  async function verify(requestId, proof, ctx, { session, onVerified } = {}) {
    const actor = actorOf(ctx);
    const row = await load(requestId);
    if (row.status === "closed") throw new RequestError(409, "request_closed", "this request is closed");
    const target = row.type === "nominee_action" ? row.nomineeId : row.subjectId;
    const level = strengthFor(row);
    const res = await identityVerifier.verify({ subjectId: target, strength: level, proof, ...(session !== undefined ? { session } : {}) });
    const resolved = res?.subjectId ?? target;
    const ok = res?.verified === true && isId(resolved) && (target === null || resolved === target);
    if (!ok) {
      await recordRefusal("request.update", row, actor, "identity_unverified", "failure");
      throw new RequestError(403, "identity_unverified", "the identity check did not pass");
    }
    const verifiedRow = await change(requestId, actor, (fresh) => {
      if (fresh.subjectId !== null && row.type !== "nominee_action" && fresh.subjectId !== resolved)
        throw new RequestError(403, "identity_unverified", "the identity check did not pass");
      const patch = {
        verifiedAt: now().toISOString(), verificationMethod: TOKEN.test(res.method ?? "") ? res.method : level,
        verificationRef: isId(res.ref) ? res.ref : null,
      };
      const changedFields = ["verifiedAt", "verificationMethod", "verificationRef"];
      if (fresh.subjectId === null) { patch.subjectId = resolved; changedFields.push("subjectId"); }
      return { eventType: "request.update", patch, changedFields };
    });
    await route(onVerified, verifiedRow, ctx);
    return verifiedRow;
  }

  /**
   * Move a row along TRANSITIONS or set its handler. Only `status` and `handlerId` are read. Setting the status it
   * already has is a no-op, so a retried job does not fail. `in_progress` needs a verified requester (R08).
   */
  async function update(requestId, changes, ctx) {
    const status = changes?.status;
    const handlerId = changes?.handlerId;
    if (status !== undefined && !STATUSES.includes(status)) throw bad("bad_status", "status must be one of the conventions statuses");
    if (status === "closed") throw bad("use_close", "close a request with close(requestId, outcome)");
    if (handlerId !== undefined && handlerId !== null && !isId(handlerId)) throw bad("bad_handler", "handlerId must be an opaque ID");
    return change(requestId, actorOf(ctx), (row) => {
      const patch = {};
      const changedFields = [];
      if (status !== undefined && status !== row.status) {
        if (!TRANSITIONS[row.status].includes(status))
          throw new RequestError(409, "bad_transition", `a request cannot move from ${row.status} to ${status}`);
        if (status === "in_progress" && !row.verifiedAt)
          throw new RequestError(409, "identity_not_verified", "verify the requester before acting on the request");
        patch.status = status;
        changedFields.push("status");
      }
      if (handlerId !== undefined && handlerId !== row.handlerId) { patch.handlerId = handlerId; changedFields.push("handlerId"); }
      return changedFields.length ? { eventType: "request.update", patch, changedFields } : null;
    });
  }

  /**
   * Close a row with a conventions outcome (R02). Refused and partly fulfilled carry `reasonCode` and `basis`
   * (s.12(3), R15). Fulfilled and partly fulfilled need a verified requester (R08). Closed is final.
   * @param {{ reasonCode?: string, basis?: string }} [details]  @param {object} [ctx]  auditContext output
   */
  async function close(requestId, outcome, details = {}, ctx) {
    if (details && "actorId" in details) throw new TypeError("close(requestId, outcome, details, ctx): pass the audit context as the fourth argument");
    if (!OUTCOMES.includes(outcome)) throw bad("bad_outcome", "outcome must be one of the conventions outcomes");
    const reasonCode = details?.reasonCode ?? null;
    const basis = details?.basis ?? null;
    if (reasonCode !== null && (typeof reasonCode !== "string" || !TOKEN.test(reasonCode) || bytes(reasonCode) > LIMITS.reasonCode))
      throw bad("bad_reason", "reasonCode must be a short lowercase code");
    if (basis !== null && (typeof basis !== "string" || !BASIS.test(basis) || bytes(basis) > LIMITS.basis))
      throw bad("bad_basis", "basis must be a short legal citation, for example s.12(3); r.8(3)");
    if (REASONED_OUTCOMES.includes(outcome) && (!reasonCode || !basis))
      throw bad("reason_required", "a refusal or partial answer states the reason and its legal basis");
    return change(requestId, actorOf(ctx), (row) => {
      if (ACTING_OUTCOMES.includes(outcome) && !row.verifiedAt)
        throw new RequestError(409, "identity_not_verified", "verify the requester before fulfilling the request");
      const changedFields = ["status", "outcome", ...(reasonCode ? ["reasonCode"] : []), ...(basis ? ["basis"] : [])];
      return { eventType: "request.close", changedFields,
        patch: { status: "closed", outcome, reasonCode, basis, closedAt: now().toISOString() } };
    });
  }

  async function currentContact() {
    const contact = await contactSource.current();
    if (!contact) throw new Error("contactSource.current() returned nothing: every response carries the contact (r.9, see 20)");
    return contact;
  }

  /**
   * Run on a schedule. Raises each D5 alert once per row, the due-date one included, and keeps counting while a row
   * is on hold (R11). Alerts carry the reference, never the person.
   */
  async function checkDeadlines() {
    const t = now().getTime();
    const raised = [];
    for (const row of await adapter.listOpen()) {
      const start = Date.parse(row.receivedAt);
      const share = (t - start) / (Date.parse(row.dueAt) - start);
      const due = points.map((p, i) => i).filter((i) => share >= points[i].at && !row.escalations.includes(i));
      if (due.length === 0) continue;
      for (const i of due) {                                    // alert first: a lost write repeats an alert, never loses one
        const p = points[i];
        await alertSink.raise(p.alert, { requestId: row.requestId, type: row.type, dueAt: row.dueAt, to: p.to, handlerId: row.handlerId, share: p.at });
        raised.push({ requestId: row.requestId, alert: p.alert, to: p.to });
      }
      await adapter.transaction(async (tx) => {
        const fresh = await adapter.get(row.requestId, tx);
        if (!fresh || fresh.status === "closed") return;
        await adapter.update(tx, { ...fresh, escalations: [...new Set([...fresh.escalations, ...due])].sort((a, b) => a - b) });
      });
    }
    return raised;
  }

  return {
    open, verify, update, close, checkDeadlines,
    /** Request types whose period is provisional (D1 TBD: the r.14(3) ceiling). Empty once the owner decided. */
    provisional: periods.provisional,
    /** One row, or null. Authorise the reader first (07): the register does not know who is asking. */
    get: async (requestId) => (isId(requestId) ? adapter.get(requestId) : null),
    /** Every row of one person, newest first: "my requests", and 03's check that a rightsRequestId is hers. Authorise first (07). */
    listForSubject: async (subjectId) => (isId(subjectId) ? adapter.listForSubject(subjectId) : []),
    /** Open rows, earliest due first: the desk's work list. */
    listOpen: () => adapter.listOpen(),
    /** Open rows whose due date has passed. */
    listOverdue: async () => { const t = now().getTime(); return (await adapter.listOpen()).filter((r) => Date.parse(r.dueAt) <= t); },
    /** Days per type, the values the register uses: publish these, not a copy (R04). */
    periods: () => days,
    /** The data for the acknowledgement: reference number, due date and the contact (R10, R14). */
    async acknowledgement(requestId) {
      const row = await load(requestId);
      return { requestId: row.requestId, type: row.type, receivedAt: row.receivedAt, dueAt: row.dueAt, provisional: row.provisional === true,
        contact: await currentContact() };
    },
    /**
     * The data for the reply to a closed request: outcome, reason and basis, the contact (r.9, R14), and for a
     * grievance the line that the person may approach the Board (s.13(3), R16). Send it with notifier.
     */
    async reply(requestId) {
      const row = await load(requestId);
      if (row.status !== "closed") throw new RequestError(409, "not_closed", "reply after the request is closed");
      return { requestId: row.requestId, type: row.type, outcome: row.outcome, reasonCode: row.reasonCode, basis: row.basis,
        contact: await currentContact(), boardRecourse: row.type === "grievance" };
    },
  };
}

// ---- 5. In-memory adapter -----------------------------------------------------------------------------------------

/** In-memory adapter: for tests and demos, and the readable reference for a real one. */
export function createMemoryAdapter() {
  let rows = new Map();
  let queue = Promise.resolve();
  const copy = (r) => (r ? { ...r, escalations: [...r.escalations] } : null);
  const store = (r) => Object.freeze({ ...r, escalations: Object.freeze([...r.escalations]) });
  return {
    transaction(work) {
      const run = queue.then(async () => {
        const snapshot = new Map(rows);
        try { return await work({}); } catch (e) { rows = snapshot; throw e; }
      });
      queue = run.catch(() => {});
      return run;
    },
    get: async (requestId) => copy(rows.get(requestId) ?? null),
    findByKey: async (_tx, channel, key) => copy([...rows.values()].find((r) => r.channel === channel && r.idempotencyKey === key) ?? null),
    async insert(_tx, row) {
      if (rows.has(row.requestId)) throw new Error("duplicate requestId");
      if (row.idempotencyKey !== null && [...rows.values()].some((r) => r.channel === row.channel && r.idempotencyKey === row.idempotencyKey))
        throw new Error("duplicate idempotency key");                                       // the UNIQUE constraint
      rows.set(row.requestId, store(row));
      return copy(row);
    },
    async update(_tx, row) {
      if (!rows.has(row.requestId)) throw new Error("no such request");
      rows.set(row.requestId, store(row));
      return copy(row);
    },
    listOpen: async () => [...rows.values()].filter((r) => r.status !== "closed").sort((a, b) => a.dueAt.localeCompare(b.dueAt)).map(copy),
    listForSubject: async (subjectId) => [...rows.values()].filter((r) => r.subjectId === subjectId)
      .sort((a, b) => b.receivedAt.localeCompare(a.receivedAt)).map(copy),
    /** Test-only: every row. */
    _rows: () => [...rows.values()].map(copy),
  };
}
