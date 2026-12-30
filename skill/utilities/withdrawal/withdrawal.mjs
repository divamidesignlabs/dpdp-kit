// Reference utility for DPDP control 03 Allow Easy Consent Withdrawal (../../controls/03-consent-withdrawal.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (consentStore, auditRecorder, processorNotifier, erasureQueue, ...). Comments cite the control's R-IDs.

import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";

// ---- 1. Constants ---------------------------------------------------------------------------------------------

/** Channel value of a per-purpose consent item (02 D1), as in consent.mjs. */
export const ANY_CHANNEL = "any";
/** Withdrawing needs the same permission as giving (R02): never a stronger one. */
export const WITHDRAW_PERMISSION = "consent:write";
export const HISTORY_PERMISSION = "consent:read";
/** The only fields read from the request body. No reason field: none is asked for (R02). */
export const BODY_FIELDS = Object.freeze(["purposeId", "channel"]);
/** What the history view returns: no hashes, no notice hashes, no guardian verification details. */
export const HISTORY_FIELDS = Object.freeze(["purposeId", "channel", "state", "source", "proxy", "actorType", "at"]);
/** Work done after the withdrawal commits, saved in the same transaction so it survives a crash (R12). */
export const TASK_KINDS = Object.freeze(["processor", "erasure", "confirmation"]);
export const TASK_UPDATE_FIELDS = Object.freeze(["status", "attempts", "lastAttemptAt", "lastError", "doneAt", "ref"]);
export const CONFIRMATION_TEMPLATE = "consent-withdrawn-confirmation";
export const LINK_KEY_NAME = "withdraw-link-hmac-key";
/** The four fields copied from 32's guardianVerifier result onto the withdrawal record, as 02 does on a grant. */
export const GUARDIAN_FIELDS = Object.freeze(["guardianSubjectId", "verificationMethod", "verificationRef", "verifiedBy"]);
export const ALERTS = Object.freeze({ processor: "processor-stop-unconfirmed", handover: "withdrawal-handover-failed" });

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class WithdrawalError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "WithdrawalError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }`. A 4xx from a binding (guard 403/404) passes through; others become 500. */
export function toHttp(error) {
  if (error instanceof WithdrawalError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The withdrawal was not saved. Please try again." } };
}

// ---- 3. Pure helpers ------------------------------------------------------------------------------------------

const channelsOf = (purpose) => (purpose.channels?.length ? [...purpose.channels] : [ANY_CHANNEL]);
/** Erasure task refs that mean nothing was handed to 17: the purpose still has a ground, or no class is its alone. */
export const ERASURE_SKIPPED = Object.freeze(["still-granted", "no-classes"]);
/** What 17's `erasureQueue.request` returned, `{ jobIds, created }`: the job ids, stored as the task's reference. */
const jobRef = (job) => {
  if (!Array.isArray(job?.jobIds) || job.jobIds.length === 0 || !job.jobIds.every((id) => typeof id === "string" || typeof id === "number"))
    throw new Error("erasureQueue.request must return { jobIds, created }");
  return job.jobIds.join(",").slice(0, 512);
};
/**
 * R07: copy only the four guardian fields of a guardianVerifier result (32), the rule of 02's `pickGuardian`: the
 * verified guardian is the person acting in this session, and the check was made for the person whose consent it is.
 */
function pickGuardian(verified, actorId, subjectId) {
  const out = Object.fromEntries(GUARDIAN_FIELDS.map((f) => [f, verified?.[f]]));
  if (GUARDIAN_FIELDS.some((f) => typeof out[f] !== "string" || out[f] === ""))
    throw new WithdrawalError(403, "guardian_unverified", "guardian verification is incomplete");
  if (out.guardianSubjectId !== actorId || typeof subjectId !== "string" || verified.subjectId !== subjectId)
    throw new WithdrawalError(403, "guardian_mismatch", "the verified guardian must be the person withdrawing, verified for this person");
  return out;
}
const traceOf = (o) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => o?.[f] != null).map((f) => [f, o[f]]));

/** Read only `purposeId` and `channel` from the body; everything else is ignored (R02, R09). */
export function parseRequest(body) {
  const ok = (v) => typeof v === "string" && v.length > 0 && Buffer.byteLength(v, "utf8") <= 128;
  if (!ok(body?.purposeId) || (body.channel !== undefined && !ok(body.channel)))
    throw new WithdrawalError(400, "bad_request", "name the consent to withdraw: purposeId, and channel if it has one");
  return body.channel === undefined ? { purposeId: body.purposeId } : { purposeId: body.purposeId, channel: body.channel };
}

function consentPurpose(purposeRegister, purposeId, channel) {
  const p = purposeRegister.get(purposeId);
  if (!p || p.ground !== "consent" || (channel !== undefined && !channelsOf(p).includes(channel)))
    throw new WithdrawalError(400, "unknown_item", "this is not a consent item");
  return p;
}

/**
 * What withdrawing will stop and what continues, for the screen before the person confirms (R17, R19) and for the
 * confirmation (R20). Pure: reads only the registers. `continues` lists processing on another ground (s.7) that uses
 * the same data, with its basis; the data itself is kept as r.8(3) requires, then erased by 17.
 */
export function describeConsequences({ purposeRegister, recipientRegister }, purposeId, channel) {
  const p = consentPurpose(purposeRegister, purposeId, channel);
  const classes = new Set(p.dataClasses ?? []);
  const continues = purposeRegister.list()
    .filter((o) => o.id !== p.id && o.ground !== "consent" && (o.dataClasses ?? []).some((c) => classes.has(c)))
    .map((o) => Object.freeze({ purposeId: o.id, label: o.label ?? o.description ?? o.id, ground: o.ground, groundBasis: o.groundBasis ?? null }));
  return Object.freeze({
    purposeId: p.id, label: p.label ?? p.description ?? p.id,
    channels: Object.freeze(channel === undefined ? channelsOf(p) : [channel]),
    processors: Object.freeze(recipientRegister.list({ role: "processor", purposeIds: p.id }).map((r) => r.id)),
    continues: Object.freeze(continues), retainedUnder: "r.8(3)",
  });
}

const HEX = /^(?:[0-9a-fA-F]{2})+$/;

/** Key strength in bytes: a Buffer's length, a hex string's decoded length, otherwise UTF-8 bytes. */
export function keyBytes(key) {
  if (Buffer.isBuffer(key) || key instanceof Uint8Array) return key.length;
  if (typeof key !== "string") return 0;
  return HEX.test(key) ? key.length / 2 : Buffer.byteLength(key, "utf8");
}

/** The key bytes `keyBytes` counted: a hex string decoded (as 26 stores an `encoding: "hex"` secret), else as given. */
function keyMaterial(key) {
  if (typeof key === "string") return Buffer.from(key, HEX.test(key) ? "hex" : "utf8");
  return Buffer.from(key);
}

// ---- 4. Signed withdraw links (D5, R05) -----------------------------------------------------------------------

/**
 * A link in a message opens the withdrawal page; it never withdraws on its own (D5: mail scanners follow links).
 * The token is tied to the person, the purpose and the channel, signed with a key from secretStore, and expires.
 */
export function createWithdrawLinks({ secretStore, clockSource, keyName = LINK_KEY_NAME, ttlHours = 720 }) {
  if (!secretStore || !clockSource) throw new Error("withdraw links need secretStore and clockSource");
  if (!(ttlHours > 0)) throw new Error("ttlHours must be a positive number");
  async function key() {
    const k = await secretStore.read(keyName);
    if (keyBytes(k) < 32) throw new Error(`secret ${keyName} is missing or under 32 bytes`);
    return k;
  }
  const mac = (k, payload) => createHmac("sha256", keyMaterial(k)).update(payload).digest("base64url");
  const bad = () => new WithdrawalError(403, "bad_link", "This link is not valid or has expired. Sign in to withdraw.");
  return {
    async sign({ subjectId, purposeId, channel }) {
      const e = clockSource.now().getTime() + ttlHours * 3_600_000;
      const payload = Buffer.from(JSON.stringify({ s: subjectId, p: purposeId, c: channel ?? null, e })).toString("base64url");
      return `${payload}.${mac(await key(), payload)}`;
    },
    /** Returns `{ subjectId, purposeId, channel? }`; throws 403 for a changed, foreign or expired token. */
    async verify(token) {
      if (typeof token !== "string" || token.length > 2048) throw bad();
      const [payload, sig, extra] = token.split(".");
      if (!payload || !sig || extra !== undefined) throw bad();
      const a = Buffer.from(sig);
      const b = Buffer.from(mac(await key(), payload));
      if (a.length !== b.length || !timingSafeEqual(a, b)) throw bad();
      let c;
      try { c = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")); } catch { throw bad(); }
      if (typeof c?.s !== "string" || typeof c.p !== "string" || (c.c !== null && typeof c.c !== "string") || !Number.isFinite(c.e)) throw bad();
      if (clockSource.now().getTime() >= c.e) throw bad();
      return Object.freeze(c.c === null ? { subjectId: c.s, purposeId: c.p } : { subjectId: c.s, purposeId: c.p, channel: c.c });
    },
  };
}

// ---- 5. Task storage (processor confirmations, erasure hand-over, confirmation message) -----------------------

/**
 * Storage adapter for withdrawal tasks. SQL for each method is in README.md. The table must be in the same database
 * as consentStore: `insertAll` runs inside the consent transaction, with its `tx`.
 * @typedef {Object} TaskAdapter
 * @property {(tx: any, tasks: object[]) => Promise<object[]>} insertAll  INSERT every task; returns them with ids
 * @property {(id: string|number) => Promise<object|null>} get
 * @property {() => Promise<object[]>} open      every task with status "open", oldest first
 * @property {(batchId: string) => Promise<object[]>} forBatch
 * @property {(id: string|number, changes: object) => Promise<void>} update  only TASK_UPDATE_FIELDS
 */

/** In-memory adapter: for tests and demos, and the readable reference for a real one. */
export function createMemoryAdapter({ failInsert = false } = {}) {
  const tasks = new Map();
  let nextId = 1;
  const copy = (t) => (t ? structuredClone(t) : null);
  return {
    async insertAll(tx, rows) {
      if (tx === undefined || tx === null) throw new Error("insertAll must run inside the consent transaction (R12): pass the tx from onAppended");
      if (failInsert) throw new Error("simulated database failure");
      const stored = rows.map((r) => ({ ...r, id: nextId++ }));
      for (const s of stored) tasks.set(String(s.id), s);
      return stored.map(copy);
    },
    get: async (id) => copy(tasks.get(String(id)) ?? null),
    open: async () => [...tasks.values()].filter((t) => t.status === "open").map(copy),
    forBatch: async (batchId) => [...tasks.values()].filter((t) => t.batchId === batchId).map(copy),
    async update(id, changes) {
      const t = tasks.get(String(id));
      if (!t) throw new Error("no such task");
      for (const f of TASK_UPDATE_FIELDS) if (f in changes) t[f] = changes[f];
    },
    all: () => [...tasks.values()].map(copy),
  };
}

// ---- 6. Withdrawal ---------------------------------------------------------------------------------------------

/**
 * @param {Object} deps  bindings from .dpdp-kit/project-bindings.md (see withdrawal.d.mts for each shape)
 * @param {{ confirmWithinHours?: number, allowAssisted?: boolean, confirmationTemplate?: string, idFactory?: () => string }} options
 *        confirmWithinHours: the D1 period for a processor's stop confirmation. s.6(6) sets no number, so it is
 *        required as soon as any consent purpose has a processor; with none, it may be left out (dueBy is null).
 *        `erasureQueue` may be left out until 17 is built: erasure hand-overs then stay open with lastError
 *        "erasure_not_wired" and alert, and `retryOpen` hands them over once it is wired (README "Before 17").
 */
export function createWithdrawal(deps, options) {
  const { consentStore, auditRecorder, authorizationGuard, clockSource, recipientRegister, processorNotifier,
    erasureQueue, purposeRegister, alertSink, adapter, requestRegister, notifier } = deps ?? {};
  const missing = Object.entries({ consentStore, auditRecorder, authorizationGuard, clockSource, recipientRegister,
    processorNotifier, purposeRegister, alertSink, adapter }).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) throw new Error(`createWithdrawal needs ${missing.join(", ")}`);
  const { confirmWithinHours, allowAssisted = true, confirmationTemplate = CONFIRMATION_TEMPLATE, idFactory = randomUUID } = options ?? {};
  const hasProcessors = purposeRegister.list().some((p) => p.ground === "consent"
    && recipientRegister.list({ role: "processor", purposeIds: p.id }).length > 0);
  if (confirmWithinHours !== undefined || hasProcessors) {
    if (!(Number.isFinite(confirmWithinHours) && confirmWithinHours > 0))
      throw new Error("set options.confirmWithinHours: the D1 period processors have to confirm a stop (s.6(6) sets none)");
  }
  const registers = { purposeRegister, recipientRegister };
  const raise = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the cause */ } };
  const needActor = (actor) => {
    if (!actor?.actorId || !actor.actorType) throw new Error("pass the job's audit actor: auditContext.forJob(serviceId)");
    return actor;
  };

  async function begin(session, permission) {
    if (!session?.subjectId || !session.actorId || !session.actorType) throw new WithdrawalError(401, "unauthenticated", "sign in first");
    const trace = traceOf(session);
    await authorizationGuard.require(session.actorId, permission, session.subjectId, trace);           // same as capture (R02)
    return trace;
  }

  /**
   * Self; a guardian verified now for this person by 32's guardianVerifier (`ctx.guardian`, already checked by
   * pickGuardian) (R07); or staff after an identity check, if D6 allows it (R06). Being named on the grant is not
   * enough: a guardian whose status has ended since (a revoked order, a child now adult) must not withdraw on it.
   */
  function checkActor(session, ctx, guardian) {
    if (session.actorId === session.subjectId) return;
    if (guardian) return;
    const id = ctx.verifiedIdentity;
    if (allowAssisted && session.actorType === "staff" && id?.verified === true && (id.subjectId ?? session.subjectId) === session.subjectId) return;
    throw new WithdrawalError(403, "proxy_not_allowed",
      "only the person, a guardian verified now by guardianVerifier, or staff after an identity check may withdraw");
  }

  /** Granted items for a purpose: one channel, or every channel when none is named. */
  async function grantedFor(subjectId, purposeId, channel) {
    const p = consentPurpose(purposeRegister, purposeId, channel);
    const out = [];
    for (const ch of channel === undefined ? channelsOf(p) : [channel]) {
      const latest = await consentStore.latest(subjectId, purposeId, ch);                              // newest, at use
      if (latest?.state === "granted") out.push(latest);
    }
    return out;
  }

  function continuesFor(items) {
    const seen = new Map();
    for (const { purposeId } of items) {
      if (purposeRegister.get(purposeId)?.ground !== "consent") continue;
      for (const c of describeConsequences(registers, purposeId).continues) seen.set(c.purposeId, c);
    }
    return [...seen.values()];
  }

  /** A rightsRequestId must be an open withdrawal row of this person (31): never someone else's, never another type. */
  async function checkRightsRequest(session, ctx) {
    const rid = ctx.rightsRequestId;
    if (rid === undefined || rid === null) return;
    if (typeof requestRegister?.get !== "function") throw new Error("a rightsRequestId needs requestRegister.get (31)");
    const row = typeof rid === "string" ? await requestRegister.get(rid) : null;
    if (!row || row.subjectId !== session.subjectId || row.type !== "withdrawal" || row.status === "closed")
      throw new WithdrawalError(409, "bad_rights_request", "This request reference is not an open withdrawal request for this person.");
  }

  async function commit(session, trace, grants, ctx) {
    const guardian = ctx.guardian ? pickGuardian(ctx.guardian, session.actorId, session.subjectId) : null;   // R07
    checkActor(session, ctx, guardian);
    await checkRightsRequest(session, ctx);
    const at = clockSource.now().toISOString();
    const proxy = session.actorId !== session.subjectId;
    // Every field is set here. Nothing is spread from the grant or the client: the grant gives only its item and the
    // notice it was given under, which identifies the consent being withdrawn (R09).
    const rows = grants.map((g) => ({
      subjectId: session.subjectId, purposeId: g.purposeId, channel: g.channel, state: "withdrawn",
      noticeVersion: g.noticeVersion, noticeHash: g.noticeHash, language: g.language,
      source: "direct", consentManagerId: null, proxy, actorId: session.actorId, actorType: session.actorType,
      guardianSubjectId: guardian?.guardianSubjectId ?? null, verificationMethod: guardian?.verificationMethod ?? null,
      verificationRef: guardian?.verificationRef ?? null, verifiedBy: guardian?.verifiedBy ?? null, at,
    }));
    const items = rows.map((r) => ({ purposeId: r.purposeId, channel: r.channel }));
    const batchId = String(idFactory());
    const base = { batchId, subjectId: session.subjectId, rightsRequestId: ctx.rightsRequestId ?? null, status: "open",
      attempts: 0, createdAt: at, lastAttemptAt: null, lastError: null, doneAt: null, ref: null, dueBy: null, items: null };
    const dueBy = confirmWithinHours === undefined ? null : new Date(Date.parse(at) + confirmWithinHours * 3_600_000).toISOString();
    const tasks = [];
    for (const it of items)                                                                            // R15
      for (const r of recipientRegister.list({ role: "processor", purposeIds: it.purposeId }))
        tasks.push({ ...base, kind: "processor", ...it, recipientId: r.id, dueBy });
    for (const purposeId of new Set(items.map((i) => i.purposeId)))                                     // R22
      tasks.push({ ...base, kind: "erasure", purposeId, channel: null, recipientId: null });
    if (notifier) tasks.push({ ...base, kind: "confirmation", purposeId: null, channel: null, recipientId: null, items });   // R20

    await consentStore.appendAll(rows, {                                                               // R09, R12
      onAppended: async (tx, saved) => {
        for (const r of saved)
          await auditRecorder.write(tx, {
            eventType: "consent.withdraw", outcome: "success", actorId: r.actorId, actorType: r.actorType,
            subjectId: r.subjectId, purposeId: r.purposeId, resourceType: "consent", resourceId: String(r.id), ...trace,
            ...(base.rightsRequestId ? { rightsRequestId: base.rightsRequestId } : {}),                   // the 31 row it serves
          });
        await adapter.insertAll(tx, tasks);                                                            // same transaction
      },
    });

    const result = await runBatch(batchId, { actorId: session.actorId, actorType: session.actorType, ...trace }, true);
    return {
      status: 201,
      body: { withdrawn: rows.length, items, processors: result.processors, continues: continuesFor(items) },
    };
  }

  // ---- Propagation: runs after commit, and again from retryOpen() until every task is done (R14–R16, R20, R22) --

  async function auditNotice(task, actor, failureCategory) {
    try {
      await auditRecorder.write({
        eventType: "consent.withdraw", outcome: failureCategory ? "failure" : "success", ...(failureCategory ? { failureCategory } : {}),
        actorId: actor.actorId, actorType: actor.actorType, subjectId: task.subjectId, purposeId: task.purposeId,
        resourceType: "processor", resourceId: task.recipientId, ...traceOf(actor),
        ...(task.rightsRequestId ? { rightsRequestId: task.rightsRequestId } : {}),
      });
    } catch { /* auditRecorder has raised audit-write-failed; the task row still holds the result */ }
  }

  async function stillGranted(subjectId, purposeId) {
    for (const ch of channelsOf(consentPurpose(purposeRegister, purposeId)))
      if (await consentStore.hasConsent(subjectId, purposeId, ch)) return true;
    return false;
  }

  async function finish(task, attempts, now, ref) {
    await adapter.update(task.id, { status: "done", attempts, lastAttemptAt: now, lastError: null, doneAt: now, ref });
    return true;
  }

  async function fail(task, attempts, now, code) {
    await adapter.update(task.id, { attempts, lastAttemptAt: now, lastError: code });
    if (task.kind === "processor")
      await raise(ALERTS.processor, { noticeId: String(task.id), recipientId: task.recipientId, purposeId: task.purposeId,
        attempts, overdue: task.dueBy !== null && now > task.dueBy });
    else await raise(ALERTS.handover, { taskId: String(task.id), kind: task.kind, attempts });
    return false;
  }

  async function runTask(task, actor) {
    const now = clockSource.now().toISOString();
    const attempts = task.attempts + 1;
    try {
      if (task.kind === "processor") {
        const receipt = await processorNotifier.stop(task.recipientId,
          { subjectId: task.subjectId, purposeId: task.purposeId, channel: task.channel, noticeId: String(task.id) });
        const confirmed = receipt?.confirmed === true;
        await auditNotice(task, actor, confirmed ? null : "processor_unconfirmed");
        return confirmed ? finish(task, attempts, now, typeof receipt.ref === "string" ? receipt.ref : null)
          : fail(task, attempts, now, "unconfirmed");
      }
      if (task.kind === "erasure") {
        // Stop, tell processors, then hand over (owner table): wait, without counting an attempt, while a processor
        // notice for this purpose in this withdrawal is unconfirmed. Its own alert and retry cover the wait.
        if ((await adapter.forBatch(task.batchId)).some((t) => t.kind === "processor" && t.purposeId === task.purposeId && t.status !== "done"))
          return false;
        // Another channel of the purpose still granted, or a fresh grant since: the purpose still has a ground.
        if (await stillGranted(task.subjectId, task.purposeId)) return finish(task, attempts, now, ERASURE_SKIPPED[0]);
        const classIds = [...await purposeRegister.classesOnlyFor(task.subjectId, task.purposeId)];
        if (classIds.length === 0) return finish(task, attempts, now, ERASURE_SKIPPED[1]);
        if (!erasureQueue) return fail(task, attempts, now, "erasure_not_wired");                     // before 17: stays open
        const job = await erasureQueue.request({ subjectId: task.subjectId, classIds, trigger: "withdrawal",
          ...(task.rightsRequestId ? { requestId: task.rightsRequestId } : {}) });                     // 17 applies r.8(3)
        return finish(task, attempts, now, jobRef(job));
      }
      await notifier.send(task.subjectId, confirmationTemplate, { items: task.items, continues: continuesFor(task.items) });
      return finish(task, attempts, now, null);
    } catch {
      if (task.kind === "processor") await auditNotice(task, actor, "processor_send_failed");
      return fail(task, attempts, now, "send_failed");
    }
  }

  /**
   * The rights request (31): in progress after the withdrawal commits. When the erasure hand-over gave 17 a job with
   * this requestId, 17 closes the row once its classes are restricted or erased (R04 of 17): 03 does not close it too.
   * Otherwise 03 closes it `fulfilled` once every task is done.
   */
  async function closeRequest(batchId, initial, actor) {
    const ctx = { actorId: actor.actorId, actorType: actor.actorType, ...traceOf(actor) };            // 31 audits with it
    const tasks = await adapter.forBatch(batchId);
    const rid = tasks[0]?.rightsRequestId;
    if (!rid || !requestRegister) return;
    const handedTo17 = tasks.some((t) => t.kind === "erasure" && t.status === "done" && t.ref && !ERASURE_SKIPPED.includes(t.ref));
    try {
      if (!handedTo17 && tasks.every((t) => t.status === "done")) await requestRegister.close(rid, "fulfilled", {}, ctx);
      else if (initial) await requestRegister.update(rid, { status: "in_progress" }, ctx);
    } catch { await raise(ALERTS.handover, { taskId: null, kind: "request", attempts: 1 }); }
  }

  async function runBatch(batchId, actor, initial) {
    const processors = { told: 0, confirmed: 0, open: 0 };
    for (const t of await adapter.forBatch(batchId)) {
      if (t.status !== "open") continue;
      const ok = await runTask(t, actor);
      if (t.kind === "processor") { processors.told += 1; processors[ok ? "confirmed" : "open"] += 1; }
    }
    await closeRequest(batchId, initial, actor);
    return { processors };
  }

  return {
    /** One call, the same permission as giving consent (R02). Body: `{ purposeId, channel? }`; no channel = every channel. */
    async withdraw(session, body, ctx = {}) {
      const trace = await begin(session, WITHDRAW_PERMISSION);
      const { purposeId, channel } = parseRequest(body);
      await checkRightsRequest(session, ctx);                                                          // a bad reference is reported as such first
      const grants = await grantedFor(session.subjectId, purposeId, channel);
      if (!grants.length) throw new WithdrawalError(409, "nothing_to_withdraw", "This consent is not currently given, so there is nothing to withdraw.");   // R10
      return commit(session, trace, grants, ctx);
    },

    /** Withdraw every consent the person has currently given (D3 "withdraw all"). */
    async withdrawAll(session, ctx = {}) {
      const trace = await begin(session, WITHDRAW_PERMISSION);
      await checkRightsRequest(session, ctx);
      const newest = new Map();
      for (const r of await consentStore.history(session.subjectId)) newest.set(`${r.purposeId}\n${r.channel}`, r);   // oldest first
      const grants = [...newest.values()].filter((r) => r.state === "granted");
      if (!grants.length) throw new WithdrawalError(409, "nothing_to_withdraw", "No consent is currently given, so there is nothing to withdraw.");
      return commit(session, trace, grants, ctx);
    },

    /** The screen before confirming (R19): what stops, which processors are told, what continues and why (R17). */
    consequences: (purposeId, channel) => describeConsequences(registers, purposeId, channel),

    /** Grants, denials and withdrawals, oldest first, without hashes (R11). */
    async history(session) {
      await begin(session, HISTORY_PERMISSION);
      return (await consentStore.history(session.subjectId)).map((r) => Object.fromEntries(HISTORY_FIELDS.map((f) => [f, r[f]])));
    },

    /** Scheduled job: retry every open task until done (R16). `actor`: `auditContext.forJob(serviceId)`. */
    async retryOpen(actor) {
      needActor(actor);
      const batches = new Set();
      let done = 0;
      const open = await adapter.open();
      for (const t of open) { batches.add(t.batchId); if (await runTask(t, actor)) done += 1; }
      for (const b of batches) await closeRequest(b, false, actor);
      return { attempted: open.length, done, open: open.length - done };
    },

    /** A processor's confirmation that arrived later (webhook, ticket closed). `noticeId` was sent with the stop. */
    async confirmStop(noticeId, { ref } = {}, actor) {
      needActor(actor);
      const task = await adapter.get(noticeId);
      if (!task || task.kind !== "processor") throw new WithdrawalError(404, "not_found", "no such processor notice");
      if (task.status === "done") return { status: 200, body: { alreadyConfirmed: true } };
      await finish(task, task.attempts, clockSource.now().toISOString(), typeof ref === "string" ? ref : null);
      await auditNotice(task, actor, null);
      for (const t of await adapter.forBatch(task.batchId))                                               // the hand-over it waited for
        if (t.kind === "erasure" && t.status === "open") await runTask(t, actor);
      await closeRequest(task.batchId, false, actor);
      return { status: 200, body: { confirmed: true } };
    },
  };
}
