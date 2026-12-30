// Reference utility for DPDP control 04 Enforce Purpose Restriction (../../controls/04-enforce-purpose-restriction.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (purposeRegister, recipientRegister, consentStore, authorizationGuard, auditRecorder, ...). Comments cite the R-IDs.

// ---- 1. Constants ---------------------------------------------------------------------------------------------

/** s.9(3): kinds refused for a child unless the purpose records a Fourth Schedule exemption (R15, see 32). */
export const CHILD_RESTRICTED_KINDS = Object.freeze(["tracking", "profiling", "advertising"]);
/** Objecting needs the same permission as giving or withdrawing a consent (R16): never a stronger one. */
export const OBJECT_PERMISSION = "consent:write";
/** Listing the objection choices is a read: staff need this; the person may always list their own (R16). */
export const CHOICES_PERMISSION = "consent:read";
/** `processorNotifier.stop` takes a channel; an objection covers the whole purpose. */
export const ANY_CHANNEL = "any";
/** `use`: read, send inside, export, report. `disclose`: data leaves to a recipient, logged in disclosureLog (R12). */
export const FLOW_KINDS = Object.freeze(["use", "disclose"]);
/** failureCategory values on `purpose.denied` (R21). Chosen in code, never from error text. */
export const DENIAL_CATEGORIES = Object.freeze([
  "unclassified_flow", "reason_missing", "reason_not_permitted", "class_outside_purpose", "ground_undecided",
  "ground_basis_missing", "not_a_disclosure", "recipient_not_allowed", "recipient_contract_undecided", "recipient_class",
  "no_permission", "no_consent", "objected", "child_restricted", "check_error",
]);
export const ALERTS = Object.freeze({
  undecided: "purpose-check-undecided", unclassified: "purpose-flow-unclassified", provisional: "purpose-ground-provisional",
  processor: "objection-processor-unconfirmed", handover: "objection-handover-failed",
});
/** Erasure task refs that mean nothing was handed to 17. */
export const ERASURE_SKIPPED = Object.freeze(["no-classes"]);
/** A provisional-ground alert is raised at most once per purpose in this window (D2 "provisional"). */
export const PROVISIONAL_ALERT_MS = 60 * 60 * 1000;
export const TASK_UPDATE_FIELDS = Object.freeze(["status", "attempts", "lastAttemptAt", "lastError", "doneAt", "ref"]);

const ID = /^[A-Za-z0-9._:-]{1,128}$/;                       // opaque ids, as 13 accepts them
const PERMISSION = /^[a-z][a-z0-9_-]*:[a-z0-9][a-z0-9_.-]*$/; // 07's pattern
const S7 = /^s\.7\([a-i]\)$/;
const TBD = /^TBD — \S/;
const ACTOR_TYPES = ["user", "staff", "service"];
const isId = (v) => typeof v === "string" && ID.test(v) && Buffer.byteLength(v, "utf8") <= 128;
const isTbd = (v) => typeof v === "string" && TBD.test(v);
const groundDecided = (g) => g === "consent" || S7.test(g);
const isRestricted = (p) => CHILD_RESTRICTED_KINDS.includes(p.kind) || isTbd(p.kind);
/** A TBD ground may run provisionally only for an internal use: never a disclosure, a consent-shaped or child-restricted purpose. */
const provisionalEligible = (p, outbound) => !outbound && !isRestricted(p) && !(p.channels?.length);
const hasExemption = (p) => typeof p.exemption === "string" && p.exemption !== "none" && !isTbd(p.exemption);
const traceOf = (o) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => o?.[f] != null).map((f) => [f, o[f]]));

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class PurposeError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "PurposeError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }`. A 4xx from a binding (the guard's 403/404) passes through; others are 500. */
export function toHttp(error) {
  if (error instanceof PurposeError && error.status !== 500) return { status: error.status, body: { error: error.code, message: error.message } };
  if (!(error instanceof PurposeError) && Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The request could not be completed." } };
}

/** One answer for every purpose refusal, so a caller cannot learn a person's consent or objection state (R21). */
const refused = () => new PurposeError(403, "purpose_denied", "This use of personal data is not allowed.");
const unavailable = () => new PurposeError(503, "purpose_check_unavailable", "The request could not be checked. Please try again.");

// ---- 3. flowPurposeMap (R03–R05, R09) --------------------------------------------------------------------------

/**
 * Load the versioned flow map (a file in the repo, like the registers) against `purposeRegister`. Each flow names ONE
 * purpose and the 07 permission that runs it; a staff report or reveal (D6) names `reasons` instead: purpose id ->
 * permission, and the caller passes the reason chosen from the register. Throws 500 `flow_map_invalid` listing every
 * problem, so the app does not start on a wrong map.
 * @param {{ version?: string, flows: Record<string, object> }} def
 * @param {{ purposeRegister: { get(id: string): any } }} deps
 */
export function loadFlowPurposeMap(def, { purposeRegister }) {
  if (!purposeRegister?.get) throw new Error("loadFlowPurposeMap needs purposeRegister");
  const problems = [];
  const flows = new Map();
  const entries = def && typeof def.flows === "object" && def.flows !== null && !Array.isArray(def.flows) ? Object.entries(def.flows) : null;
  if (!entries) problems.push("flows must be an object of flowId -> flow");
  for (const [flowId, f] of entries ?? []) {
    const bad = (why) => problems.push(`flow ${flowId.slice(0, 64)}: ${why}`);
    if (!isId(flowId)) { bad("id must be an opaque id (letters, digits, . _ : -)"); continue; }
    if (!f || typeof f !== "object") { bad("must be an object"); continue; }
    for (const k of Object.keys(f)) if (!["purposeId", "permission", "reasons", "dataClasses", "channel", "kind", "description"].includes(k)) bad(`unknown key ${k}`);
    const kind = f.kind ?? "use";
    if (!FLOW_KINDS.includes(kind)) bad(`kind must be ${FLOW_KINDS.join(" or ")}`);
    if ((f.purposeId === undefined) === (f.reasons === undefined)) { bad("name exactly one of purposeId (with permission) or reasons (D6)"); continue; }
    const pairs = f.purposeId !== undefined ? [[f.purposeId, f.permission]] : Object.entries(f.reasons ?? {});
    if (f.reasons !== undefined && (typeof f.reasons !== "object" || pairs.length === 0)) bad("reasons must map purpose ids to permissions");
    if (f.reasons !== undefined && f.permission !== undefined) bad("a reasons flow names a permission per reason, not one permission");
    for (const [pid, perm] of pairs) {
      const p = purposeRegister.get(pid);
      if (!p) { bad(`purpose ${String(pid).slice(0, 64)} is not in purposeRegister (R03)`); continue; }
      if (typeof perm !== "string" || !PERMISSION.test(perm)) bad(`purpose ${pid} needs a 07 permission ("resource:action")`);
      if (f.dataClasses !== undefined) {
        if (!Array.isArray(f.dataClasses) || f.dataClasses.length === 0 || !f.dataClasses.every(isId)) bad("dataClasses must be a non-empty list of class ids");
        else for (const c of f.dataClasses) if (!p.dataClasses.includes(c)) bad(`class ${c} is not used by purpose ${pid}`);
      }
      const channels = p.ground === "consent" && p.channels?.length ? p.channels : null;
      if (channels && !channels.includes(f.channel)) bad(`consent purpose ${pid} needs a channel from ${channels.join(", ")}`);
      if (!channels && f.channel !== undefined && f.channel !== ANY_CHANNEL) bad(`purpose ${pid} has no channels`);
    }
    flows.set(flowId, Object.freeze({
      flowId, kind, purposeId: f.purposeId ?? null, permission: f.permission ?? null,
      reasons: f.reasons ? Object.freeze({ ...f.reasons }) : null,
      dataClasses: f.dataClasses ? Object.freeze([...f.dataClasses]) : null, channel: f.channel ?? null,
    }));
  }
  if (problems.length)
    throw new PurposeError(500, "flow_map_invalid", `${problems.length} flowPurposeMap problem(s): ${problems.slice(0, 20).join("; ")}`);
  return Object.freeze({
    version: def.version === undefined ? null : String(def.version),
    get: (flowId) => flows.get(flowId),
    list: () => Object.freeze([...flows.values()]),
  });
}

/**
 * The CI check (R04, R05): every route and job that touches personal data names a flow in the map. `uses` is the
 * host's inventory, e.g. `[{ name: "POST /api/partners/send", flowId: "partner-send" }]` from route metadata.
 * The build fails when `unmapped` is not empty.
 */
export function checkFlowCoverage(flowMap, uses) {
  const unmapped = [];
  const seen = new Set();
  for (const u of uses ?? []) {
    if (typeof u?.flowId === "string" && flowMap.get(u.flowId)) seen.add(u.flowId);
    else unmapped.push(String(u?.name ?? "unnamed"));
  }
  return { unmapped, unused: flowMap.list().map((f) => f.flowId).filter((id) => !seen.has(id)) };
}

// ---- 4. Storage adapter (disclosures, objections, objection tasks) --------------------------------------------

/**
 * In-memory adapter: for tests and demos, and the readable reference for a real one (SQL in README.md). It serialises
 * transactions like one shared connection, and every method that takes `tx` refuses to run outside the open one.
 */
export function createMemoryAdapter() {
  let disclosures = [], objections = [], tasks = [];
  let nextId = 1;
  let open = null;
  let down = false;
  let queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated purpose store outage");
    if (!open || tx !== open) throw new Error("purpose adapter called outside the open transaction: pass tx");
  };
  const read = () => { if (down) throw new Error("simulated purpose store outage"); };
  const copy = (r) => (r ? structuredClone(r) : null);
  return {
    transaction(work) {
      const run = queue.then(async () => {
        read();
        const snap = [disclosures, objections, tasks, nextId].map((x) => structuredClone(x));
        open = {};
        try { return await work(open); } catch (e) { [disclosures, objections, tasks, nextId] = snap; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insertDisclosure(tx, row) { use(tx); const s = { id: nextId++, ...row }; disclosures.push(s); return copy(s); },
    async disclosuresFor(subjectId) { read(); return disclosures.filter((r) => r.subjectId === subjectId).map(copy); },
    async insertObjection(tx, row) { use(tx); const s = { id: nextId++, ...row }; objections.push(s); return copy(s); },
    async objectionFor(tx, subjectId, purposeId) { use(tx); return copy(objections.find((o) => o.subjectId === subjectId && o.purposeId === purposeId)); },
    async hasObjection(subjectId, purposeId) { read(); return objections.some((o) => o.subjectId === subjectId && o.purposeId === purposeId); },
    async objectionsFor(subjectId) { read(); return objections.filter((o) => o.subjectId === subjectId).map(copy); },
    async insertTasks(tx, rows) { use(tx); const s = rows.map((r) => ({ id: nextId++, ...r })); tasks.push(...s); return s.map(copy); },
    async getTask(id) { read(); return copy(tasks.find((t) => String(t.id) === String(id))); },
    async tasksFor(objectionId) { read(); return tasks.filter((t) => t.objectionId === objectionId).map(copy); },
    async openTasks() { read(); return tasks.filter((t) => t.status === "open").map(copy); },
    async updateTask(id, changes) {
      read();
      const t = tasks.find((x) => String(x.id) === String(id));
      if (!t) throw new Error("no such task");
      for (const f of TASK_UPDATE_FIELDS) if (f in changes) t[f] = changes[f];
    },
    /** Test-only. */
    _setDown(value) { down = value; },
  };
}

// ---- 5. disclosureLog (R12) -----------------------------------------------------------------------------------

/**
 * Copy the shared `DisclosureRow` fields only (`../shared-bindings.d.mts`), checking each. `lawfulRequest` and
 * `suppressed` are always stored as booleans, so 19 never has to guess (R12).
 */
export function disclosureRow(input) {
  const ok = isId(input?.subjectId) && isId(input.recipientId) && isId(input.purposeId)
    && Array.isArray(input.dataClasses) && input.dataClasses.length > 0 && input.dataClasses.length <= 50 && input.dataClasses.every(isId)
    && typeof input.at === "string" && !Number.isNaN(Date.parse(input.at))
    && [undefined, true, false].includes(input.lawfulRequest) && [undefined, true, false].includes(input.suppressed);
  if (!ok) throw new PurposeError(500, "invalid_disclosure", "a disclosure row needs subjectId, recipientId, purposeId, dataClasses, at and boolean flags");
  return {
    subjectId: input.subjectId, recipientId: input.recipientId, purposeId: input.purposeId, dataClasses: [...new Set(input.dataClasses)],
    at: input.at, lawfulRequest: input.lawfulRequest === true, suppressed: input.suppressed === true,
  };
}

/**
 * The `disclosureLog` binding 18 and 19 read. `record(row, { onRecorded })` inserts in one transaction and runs
 * `onRecorded(tx, saved)` inside it (the purpose check writes `data.disclose` there: Rule 9, adapter and recorder only).
 */
export function createDisclosureLog({ adapter }) {
  if (!adapter?.transaction || !adapter.insertDisclosure || !adapter.disclosuresFor) throw new Error("disclosureLog needs the purpose adapter");
  const view = ({ subjectId, recipientId, purposeId, dataClasses, at, lawfulRequest, suppressed }) =>
    Object.freeze({ subjectId, recipientId, purposeId, dataClasses: Object.freeze([...dataClasses]), at, lawfulRequest, suppressed });
  return {
    async record(row, { onRecorded } = {}) {
      const clean = disclosureRow(row);
      return adapter.transaction(async (tx) => {
        const saved = view(await adapter.insertDisclosure(tx, clean));
        if (onRecorded) await onRecorded(tx, saved);
        return saved;
      });
    },
    forSubject: async (subjectId) => Object.freeze((await adapter.disclosuresFor(subjectId)).map(view)),
  };
}

// ---- 6. purposeCheck (R02, R05–R15, R21) ----------------------------------------------------------------------

/**
 * @param {object} deps  bindings from .dpdp-kit/project-bindings.md (shapes in purpose.d.mts)
 * @param {{ securityPurposeId: string, undecided?: "mixed"|"closed", unclassified?: "block"|"alert",
 *           undecidedGround?: "refuse"|"provisional" }} options
 *        securityPurposeId: the purpose of refusals that have none of their own (07's). undecided: D3, default
 *        "mixed" (closed for consent, disclosure and child-restricted uses; open with an alert for core service flows).
 *        unclassified: D4, default "block". A disclose flow is always blocked when unclassified.
 *        undecidedGround: D2 while the ground is `TBD — owner`, default "refuse". "provisional" lets an internal `use`
 *        run with `provisional: true` and an alert; disclosures, consent-shaped and child-restricted uses still refuse.
 *
 * One record per use: for an allowed on-behalf `use`, this check writes the one `data.read` (with `dataClasses`); the
 * flow's 07 permission must therefore have `event: null`, and is refused at start-up when the guard's catalogue says
 * otherwise. A `disclose` writes `data.disclose` instead.
 */
export function createPurposeCheck(deps, options) {
  const { flowPurposeMap, purposeRegister, recipientRegister, consentStore, objectionRegister, subjectProfile,
    authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog } = deps ?? {};
  const missing = Object.entries({ flowPurposeMap, purposeRegister, recipientRegister, consentStore, objectionRegister,
    subjectProfile, authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog }).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) throw new Error(`createPurposeCheck needs ${missing.join(", ")}`);
  const { securityPurposeId, undecided = "mixed", unclassified = "block", undecidedGround = "refuse" } = options ?? {};
  if (!isId(securityPurposeId) || !purposeRegister.get(securityPurposeId)) throw new Error("options.securityPurposeId must be a purpose in purposeRegister");
  if (!["mixed", "closed"].includes(undecided)) throw new Error("options.undecided (D3) must be mixed or closed");
  if (!["block", "alert"].includes(unclassified)) throw new Error("options.unclassified (D4) must be block or alert");
  if (!["refuse", "provisional"].includes(undecidedGround)) throw new Error("options.undecidedGround (D2) must be refuse or provisional");
  const flowPurposes = (f) => (f.reasons ? Object.entries(f.reasons) : [[f.purposeId, f.permission]]);
  const catalogue = typeof authorizationGuard.catalogue?.permission === "function" ? authorizationGuard.catalogue : null;
  if (catalogue) {                                                                                       // one record per use
    const audited = [...new Set(flowPurposeMap.list().flatMap((f) => flowPurposes(f).map(([, perm]) => perm))
      .filter((perm) => { const e = catalogue.permission(perm)?.event; return e !== undefined && e !== null; }))];
    if (audited.length) throw new Error(`flow permissions must have event: null in 07's catalogue (04 writes the use record): ${audited.join(", ")}`);
  }
  /** Purposes whose ground is TBD and that run provisionally (D2): a host refuses to start in production when not empty. */
  const provisional = undecidedGround !== "provisional" ? [] : [...new Set(flowPurposeMap.list().flatMap((f) => flowPurposes(f)
    .map(([pid]) => purposeRegister.get(pid))
    .filter((p) => p && !groundDecided(p.ground) && provisionalEligible(p, f.kind === "disclose")).map((p) => p.id)))];
  const lastProvisionalAlert = new Map();
  const raise = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the cause */ } };

  async function deny(actor, flowId, subjectId, purposeId, category) {                                   // R21
    try {
      await auditRecorder.write({
        eventType: "purpose.denied", outcome: "denied", actorId: actor.actorId, actorType: actor.actorType,
        subjectId, purposeId: purposeId ?? securityPurposeId, resourceType: "flow", resourceId: isId(flowId) ? flowId : null,
        failureCategory: category, ...traceOf(actor),
      });
    } catch { /* 13 has raised audit-write-failed; the refusal stands */ }
  }

  async function evaluate(actor, flowId, input, outbound) {
    if (!actor || !isId(actor.actorId) || !ACTOR_TYPES.includes(actor.actorType)) throw new PurposeError(401, "unauthenticated", "sign in first");
    const subjectId = input?.subjectId;
    if (!isId(subjectId)) throw new PurposeError(400, "bad_subject", "name the person whose data is used");
    const no = async (purposeId, category) => { await deny(actor, flowId, subjectId, purposeId, category); throw refused(); };
    const flow = typeof flowId === "string" ? flowPurposeMap.get(flowId) : undefined;
    if (!flow) {                                                                                         // R09, D4
      if (unclassified === "alert" && !outbound) {
        await raise(ALERTS.unclassified, { flowId: isId(flowId) ? flowId : null });
        return { allowed: true, flowId, purposeId: null, dataClasses: [], degraded: false, unclassified: true, provisional: false };
      }
      return no(null, "unclassified_flow");
    }
    if ((flow.kind === "disclose") !== outbound)
      throw new PurposeError(500, "wrong_call", outbound ? "this flow is not a disclosure: use check()" : "this flow discloses data: use disclose()");
    let purposeId = flow.purposeId, permission = flow.permission;
    if (flow.reasons) {                                                                                  // R14, D6
      const reason = input.reason;
      if (reason === undefined || reason === null || reason === "") return no(null, "reason_missing");
      if (typeof reason !== "string" || !Object.hasOwn(flow.reasons, reason)) return no(null, "reason_not_permitted");
      purposeId = reason;
      permission = flow.reasons[reason];
    }
    const purpose = purposeRegister.get(purposeId);
    if (!purpose) return no(null, "unclassified_flow");
    const classes = input.dataClasses ?? flow.dataClasses ?? purpose.dataClasses.filter((c) => !isTbd(c));
    if (!Array.isArray(classes) || classes.length === 0 || !classes.every((c) => typeof c === "string" && purpose.dataClasses.includes(c)))
      return no(purposeId, "class_outside_purpose");                                                     // R06
    const ground = purpose.ground;
    const groundProvisional = !groundDecided(ground);
    if (groundProvisional && !(undecidedGround === "provisional" && provisionalEligible(purpose, outbound)))
      return no(purposeId, "ground_undecided");                                                          // R02: never assume one
    if (/^s\.7\([b-i]\)$/.test(ground) && !(typeof purpose.groundBasis === "string" && purpose.groundBasis.trim())) return no(purposeId, "ground_basis_missing");   // R18
    let recipient = null;
    if (outbound) {                                                                                      // R11, R13
      const rid = input.recipientId;
      recipient = isId(rid) ? recipientRegister.get(rid) : undefined;
      if (!recipient || !purpose.recipients.includes(rid) || !recipientRegister.allowed(rid, purposeId)
        || !(typeof recipient.contract?.ref === "string" && recipient.contract.ref.trim())) return no(purposeId, "recipient_not_allowed");
      if (isTbd(recipient.contract.ref)) return no(purposeId, "recipient_contract_undecided");          // like a TBD ground, never provisional
      if (!classes.every((c) => recipient.dataClasses.includes(c))) return no(purposeId, "recipient_class");
    }
    if (ground === "s.7(d)" && (!outbound || recipient.role === "processor")) return no(purposeId, "not_a_disclosure");   // R18

    try {                                                                                                // R06, R14: the role
      await authorizationGuard.require({ id: actor.actorId, type: actor.actorType }, permission, subjectId, { ...traceOf(actor), purposeId });
    } catch (error) {
      await deny(actor, flowId, subjectId, purposeId, "no_permission");
      throw error;                                                                                       // 07's 401 / 403 / 404, unchanged
    }

    const restricted = isRestricted(purpose);
    let verdict;
    try {                                                                                                // R07, R08, R15
      if (ground === "consent" && !(await consentStore.hasConsent(subjectId, purposeId, flow.channel ?? undefined))) verdict = "no_consent";
      else if (ground === "s.7(a)" && (await objectionRegister.has(subjectId, purposeId))) verdict = "objected";
      else if (restricted && !hasExemption(purpose)) {
        const profile = await subjectProfile.get(subjectId);
        if (typeof profile?.isChild !== "boolean") throw new Error("child flag unknown");
        if (profile.isChild) verdict = "child_restricted";
      }
    } catch {                                                                                            // R10, D3
      const core = purpose.kind === "service" && ground !== "consent" && !outbound && !restricted;
      const closed = undecided === "closed" || !core;
      await raise(ALERTS.undecided, { flowId, purposeId, mode: closed ? "closed" : "open" });
      if (closed) { await deny(actor, flowId, subjectId, purposeId, "check_error"); throw unavailable(); }
      return allow(actor, flow, subjectId, purposeId, classes, true, groundProvisional, outbound);
    }
    if (verdict) return no(purposeId, verdict);
    return allow(actor, flow, subjectId, purposeId, classes, groundProvisional, groundProvisional, outbound);
  }

  /** The allowed answer. A provisional ground alerts (once per purpose per hour); an on-behalf use is recorded once. */
  async function allow(actor, flow, subjectId, purposeId, classes, degraded, isProvisional, outbound) {
    if (isProvisional) {
      const now = clockSource.now().getTime();
      if (!(now - (lastProvisionalAlert.get(purposeId) ?? -Infinity) < PROVISIONAL_ALERT_MS)) {
        lastProvisionalAlert.set(purposeId, now);
        await raise(ALERTS.provisional, { purposeId, flowId: flow.flowId });
      }
    }
    if (!outbound && actor.actorId !== subjectId) {                                                      // one data.read per use
      try {
        await auditRecorder.write({
          eventType: "data.read", outcome: "success", actorId: actor.actorId, actorType: actor.actorType, subjectId, purposeId,
          resourceType: "flow", resourceId: flow.flowId, dataClasses: [...classes], ...traceOf(actor),
        }, { onFailure: "closed" });
      } catch { throw unavailable(); }                                                                   // no record, no use (13 D2)
    }
    return { allowed: true, flowId: flow.flowId, purposeId, dataClasses: [...classes], degraded, unclassified: false, provisional: isProvisional };
  }

  return {
    provisional: Object.freeze(provisional),
    /**
     * Before every use of a person's data. `actor`: `auditContext.fromRequest(req)` (or `.forJob`). Resolves the
     * decision; refuses with 403 `purpose_denied` (and a `purpose.denied` record), the guard's own 403/404, or 503.
     */
    check: (actor, flowId, input) => evaluate(actor, flowId, input, false),

    /**
     * Before data leaves for a recipient (R11, R12): the same check plus the recipient, then one disclosureLog row
     * and its `data.disclose` record in one transaction. Call it right before sending; the row is the record 19 shows.
     */
    async disclose(actor, flowId, input) {
      const decision = await evaluate(actor, flowId, input, true);
      const row = disclosureRow({ subjectId: input.subjectId, recipientId: input.recipientId, purposeId: decision.purposeId,
        dataClasses: decision.dataClasses, at: clockSource.now().toISOString(), lawfulRequest: input.lawfulRequest, suppressed: input.suppressed });
      const disclosure = await disclosureLog.record(row, {
        onRecorded: (tx, saved) => auditRecorder.write(tx, {
          eventType: "data.disclose", outcome: "success", actorId: actor.actorId, actorType: actor.actorType,
          subjectId: saved.subjectId, purposeId: saved.purposeId, resourceType: "recipient", resourceId: saved.recipientId,
          dataClasses: [...saved.dataClasses], ...traceOf(actor),
        }),
      });
      return { ...decision, disclosure };
    },
  };
}

// ---- 7. Objection to s.7(a) uses (R16, R17, R19) --------------------------------------------------------------

const jobRef = (job) => {
  if (!Array.isArray(job?.jobIds) || job.jobIds.length === 0) throw new Error("erasureQueue.request must return { jobIds, created }");
  return job.jobIds.join(",").slice(0, 512);
};

/**
 * End of purpose (R19): hand the classes only this purpose used to 17, which applies holds and the r.8(3) minimum.
 * For an objection `createObjections` does this itself, after processors confirmed.
 */
export async function endPurpose({ purposeRegister, erasureQueue }, subjectId, purposeId, { trigger = "purpose_end", requestId } = {}) {
  if (!["purpose_end", "objection"].includes(trigger)) throw new Error("trigger must be purpose_end or objection");
  const classIds = [...await purposeRegister.classesOnlyFor(subjectId, purposeId)];
  if (classIds.length === 0) return { skipped: ERASURE_SKIPPED[0] };
  const job = await erasureQueue.request({ subjectId, classIds, trigger, ...(requestId ? { requestId } : {}) });
  return { jobIds: [...job.jobIds], classIds };
}

/**
 * The `objectionRegister` binding (`has`) and the objection route. Objecting is one call with the same permission as a
 * consent withdrawal (R16); it is recorded and audited as `objection.received` in one transaction with the processor
 * and erasure tasks; then processors are told through `processorNotifier.stop` and, once all confirmed, the classes go
 * to `erasureQueue` (R17, R19). `retryOpen` (a scheduled job) retries until every task is done.
 */
export function createObjections(deps) {
  const { adapter, purposeRegister, recipientRegister, authorizationGuard, auditRecorder, processorNotifier,
    erasureQueue, alertSink, clockSource } = deps ?? {};
  const missing = Object.entries({ adapter, purposeRegister, recipientRegister, authorizationGuard, auditRecorder,
    processorNotifier, alertSink, clockSource }).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) throw new Error(`createObjections needs ${missing.join(", ")}`);
  const raise = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the cause */ } };
  const objectable = () => purposeRegister.list().filter((p) => p.ground === "s.7(a)");

  function signedIn(session) {
    if (!session || !isId(session.subjectId) || !isId(session.actorId) || !ACTOR_TYPES.includes(session.actorType))
      throw new PurposeError(401, "unauthenticated", "sign in first");
    return traceOf(session);
  }
  async function begin(session, permission = OBJECT_PERMISSION) {
    const trace = signedIn(session);
    await authorizationGuard.require({ id: session.actorId, type: session.actorType }, permission, session.subjectId, trace);   // R16
    return trace;
  }

  async function finish(task, attempts, now, ref) {
    await adapter.updateTask(task.id, { status: "done", attempts, lastAttemptAt: now, lastError: null, doneAt: now, ref });
    return true;
  }
  async function fail(task, attempts, now, code) {
    await adapter.updateTask(task.id, { attempts, lastAttemptAt: now, lastError: code });
    await raise(task.kind === "processor" ? ALERTS.processor : ALERTS.handover,
      { taskId: String(task.id), recipientId: task.recipientId, purposeId: task.purposeId, attempts });
    return false;
  }

  async function runTask(task) {
    const now = clockSource.now().toISOString();
    const attempts = task.attempts + 1;
    try {
      if (task.kind === "processor") {
        const receipt = await processorNotifier.stop(task.recipientId,
          { subjectId: task.subjectId, purposeId: task.purposeId, channel: ANY_CHANNEL, noticeId: String(task.id) });
        return receipt?.confirmed === true ? finish(task, attempts, now, typeof receipt.ref === "string" ? receipt.ref : null)
          : fail(task, attempts, now, "unconfirmed");
      }
      // Stop, tell processors, then hand over: wait, without counting an attempt, while a processor is unconfirmed.
      if ((await adapter.tasksFor(task.objectionId)).some((t) => t.kind === "processor" && t.status !== "done")) return false;
      if (!erasureQueue) return fail(task, attempts, now, "erasure_not_wired");
      const out = await endPurpose({ purposeRegister, erasureQueue }, task.subjectId, task.purposeId, { trigger: "objection" });
      return finish(task, attempts, now, out.skipped ?? jobRef(out));
    } catch {
      return fail(task, attempts, now, "send_failed");
    }
  }

  async function runAll(objectionId) {
    const processors = { told: 0, confirmed: 0, open: 0 };
    for (const t of await adapter.tasksFor(objectionId)) {
      if (t.status !== "open") continue;
      const ok = await runTask(t);
      if (t.kind === "processor") { processors.told += 1; processors[ok ? "confirmed" : "open"] += 1; }
    }
    return processors;
  }

  return {
    /** For 04's check and 27's `groundFor`: an objection on record means the s.7(a) use stops at next use (R08, R17). */
    has: (subjectId, purposeId) => adapter.hasObjection(subjectId, purposeId),

    /** The settings screen (R16): one entry per s.7(a) purpose, beside the consents, with its current state. */
    async choices(session) {
      if (session?.actorId === session?.subjectId) signedIn(session);                                     // the person's own list
      else await begin(session, CHOICES_PERMISSION);                                                     // staff: a read permission
      const mine = new Set((await adapter.objectionsFor(session.subjectId)).map((o) => o.purposeId));
      return objectable().map((p) => ({ purposeId: p.id, label: p.label ?? p.description, objected: mine.has(p.id) }));
    },

    /** One call: `{ purposeId }` from the body, nothing else read. The person, or staff 07 allows on their behalf. */
    async object(session, body, { rightsRequestId } = {}) {
      const trace = await begin(session);
      const purposeId = body?.purposeId;
      if (!isId(purposeId)) throw new PurposeError(400, "bad_request", "name the use to object to: purposeId");
      if (purposeRegister.get(purposeId)?.ground !== "s.7(a)")
        throw new PurposeError(400, "not_objectable", "only a use based on data you provided (s.7(a)) can be objected to here");
      if (rightsRequestId !== undefined && !isId(rightsRequestId)) throw new PurposeError(400, "bad_request", "bad rights request reference");
      const at = clockSource.now().toISOString();
      const result = await adapter.transaction(async (tx) => {                                           // Rule 9: adapter and recorder only
        if (await adapter.objectionFor(tx, session.subjectId, purposeId)) return null;
        const saved = await adapter.insertObjection(tx, { subjectId: session.subjectId, purposeId, at,
          actorId: session.actorId, actorType: session.actorType, rightsRequestId: rightsRequestId ?? null });
        await auditRecorder.write(tx, {                                                                  // R17
          eventType: "objection.received", outcome: "success", actorId: session.actorId, actorType: session.actorType,
          subjectId: session.subjectId, purposeId, resourceType: "objection", resourceId: String(saved.id), ...trace,
          ...(rightsRequestId ? { rightsRequestId } : {}),
        });
        const base = { objectionId: saved.id, subjectId: session.subjectId, purposeId, status: "open", attempts: 0,
          createdAt: at, lastAttemptAt: null, lastError: null, doneAt: null, ref: null };
        const processors = recipientRegister.list({ role: "processor", purposeIds: purposeId });
        await adapter.insertTasks(tx, [...processors.map((r) => ({ ...base, kind: "processor", recipientId: r.id })),
          { ...base, kind: "erasure", recipientId: null }]);
        return saved;
      });
      if (!result) return { status: 200, body: { alreadyObjected: true, purposeId } };
      const processors = await runAll(result.id);
      return { status: 201, body: { objected: true, purposeId, processors } };
    },

    /** Scheduled job: retry every open task until done. Tasks come back oldest first, so processors run before the hand-over. */
    async retryOpen() {
      const open = await adapter.openTasks();
      let done = 0;
      for (const t of open) if (await runTask(t)) done += 1;
      return { attempted: open.length, done, open: (await adapter.openTasks()).length };
    },

    /** A processor's confirmation that arrived later (webhook). `noticeId` was sent with the stop. */
    async confirmStop(noticeId, { ref } = {}) {
      const task = await adapter.getTask(noticeId);
      if (!task || task.kind !== "processor") throw new PurposeError(404, "not_found", "no such processor notice");
      if (task.status === "done") return { status: 200, body: { alreadyConfirmed: true } };
      await finish(task, task.attempts, clockSource.now().toISOString(), typeof ref === "string" ? ref : null);
      for (const t of await adapter.tasksFor(task.objectionId)) if (t.kind === "erasure" && t.status === "open") await runTask(t);
      return { status: 200, body: { confirmed: true } };
    },

    /** Processor confirmations and the erasure hand-over for one objection: the audit evidence (R17). */
    tasksFor: (objectionId) => adapter.tasksFor(objectionId),
  };
}
