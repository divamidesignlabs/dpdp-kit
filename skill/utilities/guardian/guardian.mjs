// Reference utility for DPDP control 32 Protect Children's Data (../../controls/32-children-and-guardians.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (subjectProfile, auditRecorder, authorizationGuard, clockSource, ...). Comments cite the control's R-IDs.
//
// What it gives: the age step (declareAge), the `guardianVerifier` binding 02's consent capture takes its guardian
// fields from (r.10 parent, r.11 guardian), the D3 guardian-order review, the SDK gate for child sessions, the list of
// recipients that receive child data, and the r.10 back-fill check. The per-purpose block on tracking, profiling and
// targeted ads is 04's purpose check, not this file (R11).

// ---- 1. Constants ---------------------------------------------------------------------------------------------

/** D8: a product that serves children, or one that declares itself adults only (no under-18 accounts). */
export const MODES = Object.freeze(["children", "adults-only"]);
/** D2 methods for a parent (r.10(1)): details already held (a), details the parent provides (b), a virtual token (b). */
export const PARENT_METHODS = Object.freeze(["held_details", "provided_details", "virtual_token"]);
/** D3: a lawful guardian of a person with disability, appointed by order (r.11). */
export const GUARDIAN_METHOD = "guardian_order";
export const VERIFICATION_METHODS = Object.freeze([...PARENT_METHODS, GUARDIAN_METHOD]);
/** r.11(1): who may appoint a guardian. */
export const APPOINTED_BY = Object.freeze(["court", "designated_authority", "local_level_committee"]);
export const ORDER_STATUSES = Object.freeze(["pending", "approved", "rejected"]);
export const ADULT_AGE = 18;
/** r.10 to r.12 apply eighteen months after the Rules were published (../../reference/dpdp-law.md). */
export const R10_COMMENCEMENT = "2027-05-13";
/** The permission a staff reviewer of guardian orders needs in 07's catalogue (with `event: null`: this file logs it). */
export const REVIEW_PERMISSION = "guardian:review";
/** The permission staff need to submit an order on a guardian's behalf (with `event: null`: this file logs it). */
export const SUBMIT_PERMISSION = "guardian:submit";
/** What `guardianConsentGuard` grants a parent or guardian for her own ward; every other permission goes to 07. */
export const GUARDIAN_PERMISSIONS = Object.freeze(["consent:write", "consent:read"]);
/** Free-text limits, in UTF-8 bytes. */
export const LIMITS = Object.freeze({ id: 128, orderRef: 128, issuer: 200, documentRef: 256 });

const CODE = /^[a-z][a-z0-9_-]{0,63}$/;
const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class GuardianError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "GuardianError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof GuardianError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 600)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The check could not be completed. Please try again." } };
}

const fail = (status, code, message) => new GuardianError(status, code, message);
const text = (value, max, name) => {
  if (typeof value !== "string" || value.trim() === "") throw fail(400, "bad_input", `${name} is required`);
  if (Buffer.byteLength(value, "utf8") > max) throw fail(400, "bad_input", `${name} is longer than ${max} bytes`);
  return value;
};

// ---- 3. Age (R01, R02, D6) ------------------------------------------------------------------------------------

function parseDate(value) {
  const m = typeof value === "string" ? DATE.exec(value) : null;
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const date = new Date(Date.UTC(y, mo - 1, d));
  return date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d ? { y, mo, d } : null;
}

/** The day a person born on `dateOfBirth` (YYYY-MM-DD) turns 18, as YYYY-MM-DD. 29 February: 1 March in a common year. */
export function adultOn(dateOfBirth) {
  const b = parseDate(dateOfBirth);
  if (!b) throw fail(400, "bad_date", "dateOfBirth must be a real date, YYYY-MM-DD");
  return new Date(Date.UTC(b.y + ADULT_AGE, b.mo - 1, b.d)).toISOString().slice(0, 10);
}

/** True while the person is under 18 on `at` (a Date, UTC). On the 18th birthday it is false (D6). */
export function isChildOn(dateOfBirth, at) {
  return at.toISOString().slice(0, 10) < adultOn(dateOfBirth);
}

// ---- 4. Recipients of child data (R12) -----------------------------------------------------------------------

/**
 * Recipients in `recipientRegister` that receive a data class `dataInventory` marks as child data. A `TBD` child flag
 * counts as child data until the owner decides. Feed it the registers 27 loads; review the list with D4.
 */
export function childDataRecipients({ dataInventory, recipientRegister }) {
  const childClasses = new Set(dataInventory.list().filter((row) => row.child !== false).map((row) => row.class));
  return recipientRegister.list()
    .map((r) => ({ recipientId: r.id, classes: r.dataClasses.filter((c) => childClasses.has(c)) }))
    .filter((r) => r.classes.length > 0);
}

// ---- 5. Guardian orders: storage (D3) -------------------------------------------------------------------------

/**
 * In-memory adapter: the readable reference; SQL for each method is in README.md. Like one shared database connection,
 * it runs one transaction at a time and queues every other call behind it, so a binding called inside a transaction
 * that touches the same connection hangs here (the deadlock test catches it). `insert`, `lockForReview` and `update`
 * work only inside the open transaction and refuse any other `tx`.
 */
export function createMemoryOrderAdapter() {
  let rows = new Map();
  let open = null;
  let queue = Promise.resolve();
  let next = 1;
  const copy = (r) => (r ? { ...r } : null);
  const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };
  const use = (tx) => { if (!open || tx !== open) throw new Error("guardian order adapter called outside the open transaction: pass tx"); };
  return {
    transaction: (work) => queued(async () => {
      const snapshot = new Map(rows);
      open = {};
      try { return await work(open); } catch (e) { rows = snapshot; throw e; } finally { open = null; }
    }),
    async insert(tx, order) { use(tx); const id = `go-${next++}`; rows.set(id, Object.freeze({ ...order, id })); return copy(rows.get(id)); },
    async lockForReview(tx, orderId) { use(tx); return copy(rows.get(orderId) ?? null); },
    async update(tx, orderId, changes) { use(tx); rows.set(orderId, Object.freeze({ ...rows.get(orderId), ...changes })); },
    get: (orderId) => queued(async () => copy(rows.get(orderId) ?? null)),
    findApproved: (guardianId, subjectId) => queued(async () => copy([...rows.values()]
      .filter((r) => r.guardianId === guardianId && r.subjectId === subjectId && r.status === "approved")
      .sort((a, b) => b.reviewedAt.localeCompare(a.reviewedAt))[0] ?? null)),
    /** Test-only: every row. */
    _rows: () => [...rows.values()].map(copy),
  };
}

// ---- 6. The guardian's consent role (R04, R05) ---------------------------------------------------------------

/**
 * Wrap 07's guard for 02's consent capture (and the consent screens): `consent:write` and `consent:read` on a ward are
 * granted to her recorded guardian only (a child's `guardianSubjectId`, or a guarded adult's with an approved order);
 * every other call, and every other person, goes to the real guard unchanged. No parent role in 07 is needed, so a
 * parent can never act for someone else's child. A profile or order store that fails falls back to the real guard.
 * 02 still needs the `guardianVerifier` result per consent: this decides only who may ask.
 * @param {{ require: Function, allows?: Function }} authorizationGuard  07's guard
 * @param {{ subjectProfile: { get(subjectId: string): any }, adapter: { findApproved(guardianId: string, subjectId: string): any } }} deps
 */
export function guardianConsentGuard(authorizationGuard, { subjectProfile, adapter } = /** @type {any} */ ({})) {
  if (typeof authorizationGuard?.require !== "function" || !subjectProfile?.get || !adapter?.findApproved)
    throw new Error("guardianConsentGuard needs 07's guard, subjectProfile and the guardian order adapter");
  const idOf = (actor) => (typeof actor === "string" ? actor : actor?.id ?? actor?.actorId);
  async function isGuardian(actor, permission, subjectId) {
    const actorId = idOf(actor);
    if (!GUARDIAN_PERMISSIONS.includes(permission) || typeof actorId !== "string" || !actorId
      || typeof subjectId !== "string" || !subjectId || actorId === subjectId) return false;
    try {
      const ward = await subjectProfile.get(subjectId);
      if (!ward || ward.guardianSubjectId !== actorId || !(ward.isChild === true || ward.guardedAdult === true)) return false;
      if ((await subjectProfile.get(actorId))?.isChild !== false) return false;                         // an adult, known
      return ward.isChild === true || Boolean(await adapter.findApproved(actorId, subjectId));            // r.11: an approved order
    } catch { return false; }                                                                            // doubt: 07 decides
  }
  const decision = (actor, subjectId) => Object.freeze({ allowed: true, actorId: idOf(actor),
    actorType: typeof actor === "object" && actor?.type ? actor.type : "user", subjectId, self: false, onBehalf: true,
    privileged: false, roles: Object.freeze([]), guardian: true });
  return Object.freeze({
    ...authorizationGuard,
    async require(actor, permission, subjectId, ctx) {
      if (await isGuardian(actor, permission, subjectId)) return decision(actor, subjectId);
      return authorizationGuard.require(actor, permission, subjectId, ctx);
    },
    async allows(actor, permission, subjectId, ctx) {
      if (await isGuardian(actor, permission, subjectId)) return true;
      if (typeof authorizationGuard.allows === "function") return authorizationGuard.allows(actor, permission, subjectId, ctx);
      try { await authorizationGuard.require(actor, permission, subjectId, ctx); return true; } catch { return false; }
    },
  });
}

// ---- 7. The control ------------------------------------------------------------------------------------------

/**
 * @param {Object} deps  bindings from .dpdp-kit/project-bindings.md
 * @param {{ get(subjectId: string): any }} deps.subjectProfile  `{ isChild?, guardedAdult?, guardianSubjectId? }` or null
 * @param {{ verify(input: { subjectId: string, method: string, proof?: unknown }): any }} [deps.ageVerifier]
 *        r.10 adult check: `{ adult, ref, verifiedBy? }`. Required in "children" mode
 * @param {ReturnType<typeof createMemoryOrderAdapter>} deps.adapter  guardian orders (D3)
 * @param {{ require(actor: any, permission: string, subjectId?: string, ctx?: object): any }} deps.authorizationGuard  07
 * @param {{ write(a: any, b?: any, c?: any): any }} deps.auditRecorder  13, default options
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ get(purposeId: string): unknown }} [deps.purposeRegister]  27: refuse to start if `purposeId` is missing
 * @param {{ latest(subjectId: string, purposeId: string, channel?: string): any }} [deps.consentStore]  02, for backfill
 * @param {{ mode: "children"|"adults-only", purposeId: string, parentMethods?: string[], commencement?: string,
 *           verifierId?: string }} options
 */
export function createGuardian(deps, options = /** @type {any} */ ({})) {
  const { subjectProfile, ageVerifier, adapter, authorizationGuard, auditRecorder, clockSource, alertSink, purposeRegister, consentStore } = deps;
  const { mode, purposeId, parentMethods = PARENT_METHODS, commencement = R10_COMMENCEMENT, verifierId = "guardianVerifier" } = options;
  if (!subjectProfile || !adapter || !authorizationGuard || !auditRecorder || !clockSource || !alertSink)
    throw new Error("guardian needs subjectProfile, adapter, authorizationGuard, auditRecorder, clockSource and alertSink");
  if (!MODES.includes(mode)) throw new Error(`mode must be one of ${MODES.join(", ")} (D8)`);
  if (typeof purposeId !== "string" || !purposeId) throw new Error("purposeId is required: the purposeRegister id of guardian checks");
  if (purposeRegister && !purposeRegister.get(purposeId)) throw new Error(`purpose ${purposeId} is not in purposeRegister`);
  if (!Array.isArray(parentMethods) || !parentMethods.length || parentMethods.some((m) => !PARENT_METHODS.includes(m)))
    throw new Error(`parentMethods must be a non-empty list from ${PARENT_METHODS.join(", ")} (D2)`);
  if (mode === "children" && !ageVerifier) throw new Error("children mode needs ageVerifier for the r.10 parent check");
  if (!parseDate(commencement)) throw new Error("commencement must be YYYY-MM-DD");
  const adultsOnly = mode === "adults-only";

  const trace = (ctx) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => ctx?.[f] != null).map((f) => [f, ctx[f]]));
  const actorOf = (ctx) => {
    if (typeof ctx?.actorId !== "string" || !ctx.actorId) throw fail(401, "unauthenticated", "sign in first");
    return { actorId: ctx.actorId, actorType: ctx.actorType ?? "user" };
  };
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the refusal */ } };
  const profileOf = async (subjectId) => {
    try { return (await subjectProfile.get(subjectId)) ?? null; } catch { throw fail(503, "profile_unavailable", "the check could not be completed"); }
  };

  /** R01, R02, R16, D5: the age step. Reads only the answer; keeps nothing. */
  function declareAge(answer) {
    const hasDate = answer?.dateOfBirth !== undefined;
    const hasFlag = answer?.isAdult !== undefined;
    if (hasDate === hasFlag) throw fail(400, "age_required", "answer the age question: a date of birth, or yes or no");   // R01: no default
    if (hasFlag && typeof answer.isAdult !== "boolean") throw fail(400, "age_required", "isAdult must be true or false");
    let child;
    let turns18 = null;
    if (hasDate) {
      const now = clockSource.now();
      if (!parseDate(answer.dateOfBirth) || answer.dateOfBirth > now.toISOString().slice(0, 10))
        throw fail(400, "bad_date", "dateOfBirth must be a real past date, YYYY-MM-DD");
      child = isChildOn(answer.dateOfBirth, now);
      if (child) turns18 = adultOn(answer.dateOfBirth);
    } else child = !answer.isAdult;
    if (child && adultsOnly) throw fail(403, "adults_only", "This service is for people aged 18 or over.");                 // R16, D5
    return { isChild: child, parentRequired: child, adultOn: turns18 };                                                      // R02
  }

  async function record(ctx, actor, subjectId, outcome, extra) {
    const event = { eventType: "guardian.verify", outcome, ...actor, subjectId, purposeId, ...trace(ctx), ...extra };
    return outcome === "success" ? auditRecorder.write(event, { onFailure: "closed" }) : auditRecorder.write(event);
  }

  const guardianVerifier = {
    /**
     * R04–R08: check the person acting (ctx.actorId) as the parent (r.10) or lawful guardian (r.11) of `subjectId`.
     * Returns the four fields 02's capture stores (plus `subjectId`); throws GuardianError on any failure. Every
     * check writes `guardian.verify`. The proof is passed to ageVerifier and never stored.
     * @param {{ actorId: string, actorType?: string, requestId?: string, sourceAddress?: string|null }} ctx  auditContext output
     * @param {{ subjectId: string, method: string, proof?: unknown }} input
     */
    async verify(ctx, input) {
      const actor = actorOf(ctx);
      const guardianId = actor.actorId;
      const subjectId = typeof input?.subjectId === "string" ? input.subjectId : "";
      const method = input?.method;
      const refuse = async (status, code, category, message) => {
        try { await record(ctx, actor, subjectId || null, "failure", { resourceType: "guardian", resourceId: guardianId, failureCategory: category }); }
        catch { /* the refusal stands; 13 has raised its own alert */ }
        throw fail(status, code, message);
      };
      if (!subjectId || Buffer.byteLength(subjectId, "utf8") > LIMITS.id || !VERIFICATION_METHODS.includes(method))
        return refuse(400, "bad_input", "invalid_input", `subjectId and a method from ${VERIFICATION_METHODS.join(", ")} are required`);
      let profile, guardian;
      try { [profile, guardian] = [await profileOf(subjectId), await profileOf(guardianId)]; }
      catch (e) { return refuse(e.status, e.code, "identity_unverified", e.message); }                                     // fail closed
      if (!profile?.isChild && !profile?.guardedAdult)
        return refuse(409, "not_guarded", "forbidden", "this person gives consent herself");
      if (profile.guardianSubjectId !== guardianId)                                                                     // link from the D2/D7 flow
        return refuse(403, "not_linked", "forbidden", "you are not recorded as this person's parent or guardian");
      if (guardian?.isChild) return refuse(403, "guardian_is_child", "forbidden", "a parent or guardian must be an adult");

      let ref, by;
      if (profile.isChild) {
        if (adultsOnly) {                                                                                               // R16
          await alert("child-profile-in-adults-only-mode", { subjectId, requestId: ctx.requestId ?? null });
          return refuse(403, "adults_only", "forbidden", "This service is for people aged 18 or over.");
        }
        if (!parentMethods.includes(method)) return refuse(400, "method_not_allowed", "invalid_input", "use a parent check method (D2)");
        let check;
        try { check = await ageVerifier.verify({ subjectId: guardianId, method, proof: input.proof }); }               // R04: r.10(1)
        catch { return refuse(503, "verifier_unavailable", "identity_unverified", "the check could not be completed"); }
        if (check?.adult !== true || typeof check.ref !== "string" || !check.ref)
          return refuse(403, "guardian_unverified", "identity_unverified", "the parent could not be verified as an identifiable adult");
        [ref, by] = [check.ref, typeof check.verifiedBy === "string" && check.verifiedBy ? check.verifiedBy : verifierId];
      } else {
        if (method !== GUARDIAN_METHOD) return refuse(400, "method_not_allowed", "invalid_input", "a guardian needs a reviewed appointment order (r.11)");
        let order;
        try { order = await adapter.findApproved(guardianId, subjectId); }                                            // R05: r.11
        catch { return refuse(503, "order_store_unavailable", "identity_unverified", "the check could not be completed"); }
        if (!order) return refuse(403, "order_not_approved", "identity_unverified", "no reviewed appointment order for this guardian");
        [ref, by] = [order.id, order.reviewedBy];
      }
      await record(ctx, actor, subjectId, "success", { resourceType: "guardian", resourceId: guardianId });           // R08, closed
      return Object.freeze({ guardianSubjectId: guardianId, verificationMethod: method, verificationRef: ref, verifiedBy: by, subjectId });
    },
  };

  /**
   * R05, D3: a guardian uploads her appointment order (self), or staff with `guardian:submit` upload it for her
   * (`guardianId` in the body); staff review it. Allow-listed fields only.
   */
  async function submitOrder(ctx, body) {
    const actor = actorOf(ctx);
    const guardianId = body?.guardianId === undefined ? actor.actorId : text(body.guardianId, LIMITS.id, "guardianId");
    const order = {
      guardianId,
      subjectId: text(body?.subjectId, LIMITS.id, "subjectId"),
      appointedBy: body?.appointedBy,
      orderRef: text(body?.orderRef, LIMITS.orderRef, "orderRef"),
      issuer: text(body?.issuer, LIMITS.issuer, "issuer"),
      documentRef: body?.documentRef === undefined ? null : text(body.documentRef, LIMITS.documentRef, "documentRef"),
      status: "pending", submittedAt: clockSource.now().toISOString(), reviewedBy: null, reviewedAt: null, reasonCode: null,
    };
    if (!APPOINTED_BY.includes(order.appointedBy)) throw fail(400, "bad_input", `appointedBy must be one of ${APPOINTED_BY.join(", ")} (r.11)`);
    if (order.subjectId === order.guardianId) throw fail(400, "bad_input", "a guardian cannot be appointed for herself");
    if (guardianId !== actor.actorId)                                                                    // staff-assisted: 07 decides
      await authorizationGuard.require({ id: actor.actorId, type: actor.actorType }, SUBMIT_PERMISSION, order.subjectId, trace(ctx));
    const stored = await adapter.transaction(async (tx) => {
      const row = await adapter.insert(tx, order);
      await auditRecorder.write(tx, { eventType: "data.create", outcome: "success", ...actor, subjectId: order.subjectId,
        resourceType: "guardian-order", resourceId: String(row.id), purposeId, ...trace(ctx) });
      return row;
    });
    return { status: 201, body: { orderId: String(stored.id), status: "pending" } };
  }

  /**
   * R05, D3: a staff reviewer, never the guardian, approves or rejects a pending order. The guard is asked before the
   * transaction opens; inside it only the adapter and the recorder run (utilities README, rule 9). On approval the host
   * sets `guardedAdult` and `guardianSubjectId` in subjectProfile from the returned ids.
   */
  async function reviewOrder(ctx, orderId, decision) {
    const actor = actorOf(ctx);
    if (!["approved", "rejected"].includes(decision?.decision)) throw fail(400, "bad_input", "decision must be approved or rejected");
    const reasonCode = decision.reasonCode ?? null;
    if (reasonCode !== null && (typeof reasonCode !== "string" || !CODE.test(reasonCode))) throw fail(400, "bad_input", "reasonCode must be a short code");
    if (decision.decision === "rejected" && !reasonCode) throw fail(400, "bad_input", "a rejection needs a reasonCode");
    const before = typeof orderId === "string" ? await adapter.get(orderId) : null;
    if (!before) throw fail(404, "not_found", "no such order");
    await authorizationGuard.require({ id: actor.actorId, type: actor.actorType }, REVIEW_PERMISSION, before.subjectId, trace(ctx));
    if (actor.actorId === before.guardianId || actor.actorId === before.subjectId) throw fail(403, "self_review", "a reviewer cannot review her own order");
    const at = clockSource.now().toISOString();
    return adapter.transaction(async (tx) => {
      const order = await adapter.lockForReview(tx, orderId);                                                          // re-read inside
      if (!order || order.status !== "pending") throw fail(409, "already_reviewed", "this order has already been reviewed");
      await adapter.update(tx, orderId, { status: decision.decision, reviewedBy: actor.actorId, reviewedAt: at, reasonCode });
      const approved = decision.decision === "approved";
      await auditRecorder.write(tx, { eventType: "guardian.verify", outcome: approved ? "success" : "failure", ...actor,
        subjectId: order.subjectId, resourceType: "guardian-order", resourceId: orderId, purposeId, ...trace(ctx),
        ...(approved ? {} : { failureCategory: "identity_unverified" }) });
      return { orderId, status: decision.decision, subjectId: order.subjectId, guardianId: order.guardianId };
    });
  }

  /**
   * R12: may third-party ad and analytics SDKs load for this session? Only for a profile that says `isChild: false`:
   * never for a child, an unknown age (no subjectId, no profile, no boolean flag) or a profile that cannot be read.
   * 04's purpose check reads the same flag and also refuses when it is not a boolean.
   */
  async function allowsTrackers(subjectId) {
    if (typeof subjectId !== "string" || !subjectId) return false;
    let profile;
    try { profile = await subjectProfile.get(subjectId); } catch { return false; }
    return profile?.isChild === false;
  }

  /**
   * R09: the r.10 back-fill. For each child or guarded person, every listed consent item must have a granted latest
   * record carrying the guardian fields. Otherwise `pending` until `commencement`, then `stop` (17's retention aside).
   */
  async function backfill(subjectIds, items) {
    if (!consentStore) throw new Error("backfill needs consentStore");
    if (!Array.isArray(items) || !items.length) throw new Error("backfill needs the consent items to check");
    const due = clockSource.now().toISOString().slice(0, 10) >= commencement;
    const out = [];
    for (const subjectId of subjectIds) {
      const profile = await profileOf(subjectId);
      if (!profile?.isChild && !profile?.guardedAdult) continue;
      const missing = [];
      for (const { purposeId: p, channel } of items) {
        const row = await consentStore.latest(subjectId, p, channel);
        if (!(row?.state === "granted" && row.guardianSubjectId && row.verificationMethod && row.verificationRef && row.verifiedBy))
          missing.push(channel ? `${p}:${channel}` : p);
      }
      out.push({ subjectId, status: missing.length === 0 ? "verified" : due ? "stop" : "pending", missing });
    }
    return out;
  }

  return { mode, purposeId, declareAge, guardianVerifier, submitOrder, reviewOrder, allowsTrackers, backfill };
}
