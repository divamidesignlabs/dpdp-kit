// Reference utility for DPDP control 09 Auto Logout (../../controls/09-auto-logout-control.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (clockSource, alertSink, auditRecorder, timeoutConfig, authorizationGuard). Comments cite the control's R-IDs.
// This file owns `sessionStore`: 07's roleAdmin and 06's account changes call `sessionStore.terminateAllFor(actorId)`.

import { createHash, randomBytes, randomUUID } from "node:crypto";

// ---- 1. Fixed values ----------------------------------------------------------------------------------------------

/** D1 defaults (policy): end users idle 15 min, absolute 8 h; staff and admins idle 5 min, absolute 4 h. */
export const DEFAULT_TIMEOUTS = Object.freeze({
  user: Object.freeze({ idleMinutes: 15, absoluteMinutes: 480 }),
  staff: Object.freeze({ idleMinutes: 5, absoluteMinutes: 240 }),
  warnBeforeSeconds: 120,
});
/** WCAG 2.2 SC 2.2.1: the warning gives at least 20 seconds to extend (R18). */
export const MIN_WARNING_SECONDS = 20;
/** D4 default (policy): unlimited sessions for end users, one active session per staff or admin account. */
export const DEFAULT_MAX_SESSIONS = Object.freeze({ user: null, staff: 1 });
/** The browser cookie: `__Host-` prefix, so it is Secure, host-only and Path=/ (R06). */
export const SESSION_COOKIE = "__Host-sid";
/** 32 random bytes = 256 bits, above the 128-bit floor (R09). */
export const SESSION_ID_BYTES = 32;
/** Why a session ended. Stored on the row and sent as `endReason` on the audit record (R19). */
export const END_REASONS = Object.freeze(["logout", "idle", "absolute", "user", "admin", "account-change", "idp-logout", "replaced"]);
/** Sent with every logout and timeout response (R13). */
export const END_HEADERS = Object.freeze({
  "Set-Cookie": `${SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`,
  "Clear-Site-Data": '"cache", "cookies", "storage"',
  "Cache-Control": "no-store",
});
/** Set on every authenticated response that can carry personal data (R13). */
export const NO_STORE_HEADERS = Object.freeze({ "Cache-Control": "no-store" });

const TBD = /^TBD — \S/;
const SESSION_ID = /^[A-Za-z0-9_-]{43}$/;                     // base64url of SESSION_ID_BYTES, no padding
const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;                 // the audit utility's opaque ID rule (see 08)
const TIERS = ["user", "staff"];
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);

// ---- 2. Errors ----------------------------------------------------------------------------------------------------

export class SessionError extends Error {
  /** @param {number} status @param {string} code @param {string} message @param {Record<string,string>} [headers] */
  constructor(status, code, message, headers) {
    super(message);
    this.name = "SessionError";
    this.status = status;
    this.code = code;
    if (headers) this.headers = headers;
  }
}

/** Map any error to `{ status, body, headers }`. 401s carry END_HEADERS, so a timed-out browser is cleaned (R13). */
export function toHttp(error) {
  const headers = error?.headers ?? {};
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "refused", message: error.message }, headers };
  if (error?.status === 503)
    return { status: 503, body: { error: error.code ?? "unavailable", message: "Please try again shortly." }, headers };
  return { status: 500, body: { error: "internal_error", message: "Please try again shortly." }, headers };
}

const ended = (code, message) => new SessionError(401, code, message, END_HEADERS);

// ---- 3. timeoutConfig (D1, R02) -----------------------------------------------------------------------------------

function positiveInt(value, path) {
  const ok = (typeof value === "number" && Number.isInteger(value) && value > 0)
    || (typeof value === "string" && /^[1-9][0-9]*$/.test(value.trim()));
  if (!ok) throw new Error(`timeoutConfig.${path} must be a whole number above zero, got ${JSON.stringify(value)}`);
  return Number(value);
}

/**
 * Validate `timeoutConfig` at start-up and return milliseconds per tier (R02). Missing values take the D1 default.
 * Zero, negative, blank, fractional and non-numeric values throw, so the service does not start. `"TBD — owner"`
 * takes the D1 default and is listed in `provisional`, so the host can alert; it never stops the service.
 * @param {object} [raw]
 */
export function loadTimeoutConfig(raw = {}) {
  if (raw === null || typeof raw !== "object") throw new Error("timeoutConfig must be an object");
  const provisional = [];
  const read = (obj, key, def, path) => {
    const v = obj?.[key];
    if (v === undefined) return def;
    if (typeof v === "string" && TBD.test(v)) { provisional.push(path); return def; }
    return positiveInt(v, path);
  };
  for (const k of Object.keys(raw)) if (![...TIERS, "warnBeforeSeconds"].includes(k)) throw new Error(`timeoutConfig.${k} is not a known setting`);
  const out = { provisional };
  for (const tier of TIERS) {
    const t = raw[tier] ?? {};
    for (const k of Object.keys(t)) if (!["idleMinutes", "absoluteMinutes"].includes(k)) throw new Error(`timeoutConfig.${tier}.${k} is not a known setting`);
    const idle = read(t, "idleMinutes", DEFAULT_TIMEOUTS[tier].idleMinutes, `${tier}.idleMinutes`);
    const absolute = read(t, "absoluteMinutes", DEFAULT_TIMEOUTS[tier].absoluteMinutes, `${tier}.absoluteMinutes`);
    if (absolute <= idle) throw new Error(`timeoutConfig.${tier}: absoluteMinutes must be greater than idleMinutes`);
    out[tier] = Object.freeze({ idleMs: idle * 60_000, absoluteMs: absolute * 60_000 });
  }
  const warn = read(raw, "warnBeforeSeconds", DEFAULT_TIMEOUTS.warnBeforeSeconds, "warnBeforeSeconds");
  if (warn < MIN_WARNING_SECONDS) throw new Error(`timeoutConfig.warnBeforeSeconds must be at least ${MIN_WARNING_SECONDS} (WCAG 2.2.1)`);
  for (const tier of TIERS)
    if (warn * 1000 >= out[tier].idleMs) throw new Error(`timeoutConfig.warnBeforeSeconds must be shorter than ${tier}.idleMinutes`);
  out.warnBeforeMs = warn * 1000;
  Object.freeze(provisional);
  return Object.freeze(out);
}

// ---- 4. Session IDs and cookies (R06, R08, R09) -------------------------------------------------------------------

/** A new session ID: 256 bits from the operating system's secure generator, base64url (R09). */
export function newSessionId() { return randomBytes(SESSION_ID_BYTES).toString("base64url"); }

/** What the database stores instead of the ID: a stolen table gives no live session. */
export function sessionKeyOf(sessionId) { return createHash("sha256").update(sessionId, "utf8").digest("hex"); }

/** The Set-Cookie value: no Max-Age or Expires, the server decides when it ends (R06, R08). */
export function sessionCookie(sessionId) {
  if (typeof sessionId !== "string" || !SESSION_ID.test(sessionId)) throw new Error("not a session ID from newSessionId()");
  return `${SESSION_COOKIE}=${sessionId}; Path=/; Secure; HttpOnly; SameSite=Lax`;
}

// ---- 5. In-memory adapter -----------------------------------------------------------------------------------------

/**
 * In-memory adapter: for tests and demos, and the readable reference for a real one (SQL in README.md). Like one
 * database connection, every call must pass the open transaction's `tx`; a call outside it throws, so code that would
 * deadlock a single-connection SQLite adapter fails its tests.
 */
export function createMemoryAdapter() {
  let rows = [];
  let down = false;
  let open = null;
  let queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated session store outage");
    if (!open || tx !== open) throw new Error("session adapter called outside the open transaction: pass tx");
  };
  const copy = (r) => (r ? { ...r } : null);
  return {
    transaction(work) {
      const run = queue.then(async () => {
        if (down) throw new Error("simulated session store outage");
        const snapshot = rows.map((r) => ({ ...r }));
        open = {};
        try { return await work(open); } catch (e) { rows = snapshot; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insert(tx, row) { use(tx); rows.push({ ...row }); },
    async byKey(tx, sessionKey) { use(tx); return copy(rows.find((r) => r.sessionKey === sessionKey)); },
    async byRef(tx, sessionRef) { use(tx); return copy(rows.find((r) => r.sessionRef === sessionRef)); },
    async activeFor(tx, actorId) { use(tx); return rows.filter((r) => r.actorId === actorId && r.endedAt === null).map(copy); },
    async touch(tx, sessionKey, lastActivityAt) {
      use(tx);
      const r = rows.find((x) => x.sessionKey === sessionKey && x.endedAt === null);
      if (r) r.lastActivityAt = lastActivityAt;
    },
    async setCsrfToken(tx, sessionKey, csrfToken) {
      use(tx);
      const r = rows.find((x) => x.sessionKey === sessionKey && x.endedAt === null);
      if (!r) return false;
      r.csrfToken = csrfToken;
      return true;
    },
    async end(tx, sessionKey, { endedAt, endReason }) {
      use(tx);
      const r = rows.find((x) => x.sessionKey === sessionKey && x.endedAt === null);
      if (!r) return false;
      Object.assign(r, { endedAt, endReason });
      return true;
    },
    /** Test-only. */
    _rows: () => rows.map(copy),
    _setDown(value) { down = value; },
  };
}

// ---- 6. Sessions: sessionStore and sessionGuard ---------------------------------------------------------------------

/**
 * @param {object} deps
 * @param {object} deps.adapter  see createMemoryAdapter
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ write(event: object, options?: object): any }} deps.auditRecorder  13's recorder with its defaults fits
 * @param {string} deps.securityPurposeId  purposeRegister id for security monitoring (07), the purposeId of session events
 * @param {object} [deps.timeoutConfig]  D1 values, validated by loadTimeoutConfig
 * @param {{ require(actor: any, permission: string, subjectId?: string, ctx?: object): any }} [deps.authorizationGuard]
 *        lets staff end another person's session with `session:terminate` (07); without it only the owner can
 * @param {{ serviceActorId?: string, maxSessions?: { user?: number|null, staff?: number|null }, logoutRedirect?: string,
 *           idFactory?: () => string }} [options]
 */
export function createSessions(deps, options = {}) {
  const { adapter, clockSource, alertSink, auditRecorder, securityPurposeId, authorizationGuard } = deps ?? {};
  if (!adapter?.transaction || !clockSource || !alertSink || !auditRecorder)
    throw new Error("sessions need adapter, clockSource, alertSink and auditRecorder");
  if (!isId(securityPurposeId)) throw new Error("sessions need securityPurposeId: the purposeRegister id for security monitoring");
  const timeouts = loadTimeoutConfig(deps.timeoutConfig ?? {});                                          // R02
  const { serviceActorId = "session-service", logoutRedirect = "/", idFactory = randomUUID } = options;
  const maxSessions = { ...DEFAULT_MAX_SESSIONS, ...(options.maxSessions ?? {}) };
  if (!isId(serviceActorId)) throw new Error("serviceActorId must be an opaque ID");
  for (const t of TIERS)
    if (maxSessions[t] !== null && !(Number.isInteger(maxSessions[t]) && maxSessions[t] > 0)) throw new Error(`maxSessions.${t} must be null or a whole number above zero (D4)`);
  if (typeof logoutRedirect !== "string" || !/^\/(?![/\\])[^\s]*$/.test(logoutRedirect))
    throw new Error("logoutRedirect must be a fixed same-site path such as \"/signed-out\" (R12)");
  if (timeouts.provisional.length)
    Promise.resolve(alertSink.raise("session-timeout-provisional", { provisional: timeouts.provisional })).catch(() => {});

  const now = () => {
    const d = clockSource.now();
    if (!(d instanceof Date) || Number.isNaN(d.getTime())) throw new Error("clockSource.now() must return a valid Date");
    return d.getTime();
  };
  const iso = (ms) => new Date(ms).toISOString();
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the original */ } };
  const service = { actorId: serviceActorId, actorType: "service" };

  /** D3: a store failure denies the request and alerts; refusals from the store or the guard pass through (R05). */
  async function guarded(operation, work, headers) {
    try { return await work(); } catch (error) {
      if (error instanceof SessionError || (Number.isInteger(error?.status) && error.status < 500)) throw error;
      await alert("session-store-unavailable", { operation });
      throw new SessionError(503, "session_check_failed", "the session could not be checked, so the request was refused", headers);
    }
  }

  /**
   * Session events go to auditRecorder after the change is committed. A failed write never undoes an end: the
   * recorder has already alerted (audit-write-failed), and keeping a session open because the log is down would
   * switch the control off (R19, D3).
   */
  async function record(events) {
    for (const e of events) { try { await auditRecorder.write(e); } catch { /* the recorder alerted */ } }
  }
  const event = (eventType, actor, row, ctx, endReason) => ({
    eventType, outcome: "success", actorId: actor.actorId, actorType: actor.actorType, subjectId: row.actorId,
    resourceType: "session", resourceId: row.sessionRef, purposeId: securityPurposeId, endReason,      // never the raw ID
    ...(isId(ctx?.requestId) ? { requestId: ctx.requestId } : {}),
    ...(typeof ctx?.sourceAddress === "string" ? { sourceAddress: ctx.sourceAddress } : {}),
  });

  const limits = (row) => {
    const t = timeouts[row.actorType];
    return { idleExpiresAt: row.lastActivityAt + t.idleMs, absoluteExpiresAt: row.absoluteExpiresAt };
  };
  /** Which limit has passed, if any (R01): absolute first, then idle. */
  const expiredBy = (row, at) => {
    const l = limits(row);
    if (at >= l.absoluteExpiresAt) return "absolute";
    if (at >= l.idleExpiresAt) return "idle";
    return null;
  };
  const view = (row) => {
    const l = limits(row);
    const idleExpiresAt = Math.min(l.idleExpiresAt, l.absoluteExpiresAt);
    return Object.freeze({
      sessionRef: row.sessionRef, actorId: row.actorId, actorType: row.actorType, createdAt: iso(row.createdAt),
      idleExpiresAt: iso(idleExpiresAt), absoluteExpiresAt: iso(l.absoluteExpiresAt),
      warnAt: iso(Math.max(row.lastActivityAt, idleExpiresAt - timeouts.warnBeforeMs)),                 // R18
      csrfToken: row.csrfToken ?? null,                    // 10's synchroniser token, stored here (setCsrfToken)
      headers: NO_STORE_HEADERS,
    });
  };

  /** Read and check a presented session ID; end it if a limit has passed. Never resets the idle timer itself. */
  async function load(tx, sessionId, at, ctx, events) {
    if (typeof sessionId !== "string" || !SESSION_ID.test(sessionId)) return { error: ended("no_session", "sign in to continue") };
    const row = await adapter.byKey(tx, sessionKeyOf(sessionId));
    if (!row || row.endedAt !== null) return { error: ended("no_session", "sign in to continue") };
    const why = expiredBy(row, at);
    if (why) {
      if (await adapter.end(tx, row.sessionKey, { endedAt: at, endReason: why })) events.push(event("session.expire", service, row, ctx, why));
      return { error: ended("session_expired", "your session has ended, please sign in again") };
    }
    return { row };
  }

  /** One transaction; events recorded after commit; a refusal thrown after commit so the end is kept. */
  async function run(operation, work, headers) {
    const events = [];
    const out = await guarded(operation, () => adapter.transaction((tx) => work(tx, now(), events)), headers);
    await record(events);
    if (out?.error) throw out.error;
    return out;
  }

  const sessionGuard = {
    /**
     * Check a session on every authenticated request (R01). `userInitiated: true` only for a request the person made;
     * polling, keep-alive and refresh leave it false and do not reset the idle timer (R04). The absolute limit never
     * moves (R03). Returns the actor for auditContext, the times the client needs for its warning, and no-store headers.
     */
    async check(sessionId, { userInitiated = false } = {}, ctx = {}) {
      return run("check", async (tx, at, events) => {
        const r = await load(tx, sessionId, at, ctx, events);
        if (r.error) return r;
        if (userInitiated === true) { await adapter.touch(tx, r.row.sessionKey, at); r.row.lastActivityAt = at; }
        return view(r.row);
      });
    },
    /** The warning's "continue": a server-confirmed extension of the idle timer only; refused once expired (R18, D2). */
    async extend(sessionId, ctx = {}) { return sessionGuard.check(sessionId, { userInitiated: true }, ctx); },
  };

  const sessionStore = {
    timeouts,
    provisional: timeouts.provisional,

    /**
     * Start a session after sign-in (06 renews the ID by calling this). `actor` comes from the authentication step,
     * never the request body. D4: past the cap, the oldest sessions end (`session.terminate`, reason replaced).
     */
    async create(actor, ctx = {}, { onCreated } = {}) {
      const actorId = actor?.actorId, actorType = actor?.actorType;
      if (!isId(actorId) || !TIERS.includes(actorType)) throw new SessionError(400, "bad_actor", "a session needs an opaque actorId and actorType user or staff");
      if (onCreated !== undefined && typeof onCreated !== "function") throw new Error("onCreated must be a function");
      const sessionId = newSessionId();
      return run("create", async (tx, at, events) => {
        const cap = maxSessions[actorType];
        if (cap !== null) {
          const live = (await adapter.activeFor(tx, actorId)).sort((a, b) => a.createdAt - b.createdAt);
          for (const old of live.slice(0, Math.max(0, live.length - cap + 1)))
            if (await adapter.end(tx, old.sessionKey, { endedAt: at, endReason: "replaced" })) events.push(event("session.terminate", service, old, ctx, "replaced"));
        }
        const row = { sessionKey: sessionKeyOf(sessionId), sessionRef: String(idFactory()), actorId, actorType, createdAt: at,
          absoluteExpiresAt: at + timeouts[actorType].absoluteMs, lastActivityAt: at, endedAt: null, endReason: null, csrfToken: null };
        if (!isId(row.sessionRef)) throw new Error("idFactory must return an opaque ID");
        await adapter.insert(tx, row);
        const created = { sessionId, cookie: sessionCookie(sessionId), ...view(row) };
        // The host's sign-in record (14's attempts.record with this tx), in the same transaction: no record, no session.
        // Only the adapter and auditRecorder.write(tx, ...) may run here (utilities/README.md, rule 9).
        if (onCreated) await onCreated(tx, Object.freeze({ ...created }));
        return created;
      });
    },

    /**
     * For tokenIssuer (11) before every refresh: idle, absolute and terminated are checked, the idle timer is not
     * reset, and `expiresAt` is capped at the absolute limit (R10).
     */
    async forRefresh(sessionId, { lifetimeSeconds }, ctx = {}) {
      const life = positiveInt(lifetimeSeconds, "lifetimeSeconds");
      return run("refresh", async (tx, at, events) => {
        const r = await load(tx, sessionId, at, ctx, events);
        if (r.error) return r;
        return { ...view(r.row), expiresAt: iso(Math.min(at + life * 1000, r.row.absoluteExpiresAt)) };
      });
    },

    /**
     * Logout (R11, R12, R13): ends the session named by the presented credential only, whatever else the request
     * says. Always returns the clearing headers and the fixed redirect, also when the session had already ended.
     */
    async logout(sessionId, ctx = {}) {
      return run("logout", async (tx, at, events) => {
        const row = typeof sessionId === "string" && SESSION_ID.test(sessionId) ? await adapter.byKey(tx, sessionKeyOf(sessionId)) : null;
        const did = row ? await adapter.end(tx, row.sessionKey, { endedAt: at, endReason: "logout" }) : false;
        if (did) events.push(event("auth.signout", row, row, ctx, "logout"));
        return { ended: did, headers: END_HEADERS, redirectTo: logoutRedirect };
      }, END_HEADERS);
    },

    /**
     * Store 10's CSRF token on a live session (10 R17): `csrfGuard.issue(...)` makes it, this keeps it, and
     * `sessionGuard.check` returns it as `csrfToken` for `csrfGuard.verify(req, session)`. Rotate it at sign-in.
     */
    async setCsrfToken(sessionId, csrfToken, ctx = {}) {
      if (typeof csrfToken !== "string" || !/^[A-Za-z0-9_-]{16,256}$/.test(csrfToken))
        throw new SessionError(400, "bad_csrf_token", "csrfToken must be 16 to 256 base64url characters");
      return run("csrf", async (tx, at, events) => {
        const r = await load(tx, sessionId, at, ctx, events);
        if (r.error) return r;
        await adapter.setCsrfToken(tx, r.row.sessionKey, csrfToken);
        return { stored: true };
      });
    },

    /** "Your sessions" (R16): the person's live sessions, without IDs. `currentSessionId` marks the one in use. */
    async list(actorId, { currentSessionId } = {}) {
      if (!isId(actorId)) throw new SessionError(400, "bad_actor", "actorId must come from the server session");
      const currentKey = typeof currentSessionId === "string" ? sessionKeyOf(currentSessionId) : null;
      return run("list", async (tx, at) => (await adapter.activeFor(tx, actorId))
        .filter((r) => !expiredBy(r, at)).sort((a, b) => a.createdAt - b.createdAt)
        .map((r) => ({ sessionRef: r.sessionRef, createdAt: iso(r.createdAt), lastActivityAt: iso(r.lastActivityAt),
          absoluteExpiresAt: iso(r.absoluteExpiresAt), current: r.sessionKey === currentKey })));
    },

    /**
     * End one session by its `sessionRef` (R16). `ctx` is the caller from auditContext. The owner may always; anyone
     * else needs `session:terminate` from authorizationGuard (which audits on-behalf use). An unknown or ended ref is
     * 404; a caller without the permission gets the guard's 403 (refs are opaque, so this reveals nothing usable).
     */
    async endSession(ctx, sessionRef) {
      if (!isId(ctx?.actorId)) throw new SessionError(401, "no_session", "sign in to continue");
      const gone = () => new SessionError(404, "not_found", "no such session");
      // The guard is another binding: it is asked BEFORE the transaction opens, never inside it (a guard writing to
      // the same single connection would wait on this transaction forever). The row is read again inside to end it.
      const found = isId(sessionRef) ? await run("end", async (tx) => adapter.byRef(tx, sessionRef)) : null;
      if (!found || found.endedAt !== null) throw gone();
      const self = found.actorId === ctx.actorId;
      if (!self) {
        if (!authorizationGuard) throw gone();
        await authorizationGuard.require({ id: ctx.actorId, type: ctx.actorType }, "session:terminate", found.actorId,
          { ...(isId(ctx.requestId) ? { requestId: ctx.requestId } : {}), sourceAddress: ctx.sourceAddress ?? null });
      }
      const endReason = self ? "user" : "admin";
      return run("end", async (tx, at, events) => {
        const row = await adapter.byRef(tx, sessionRef);
        if (!row || row.endedAt !== null || row.actorId !== found.actorId) return { error: gone() };   // ended meanwhile
        await adapter.end(tx, row.sessionKey, { endedAt: at, endReason });
        events.push(event("session.terminate", { actorId: ctx.actorId, actorType: ctx.actorType }, row, ctx, endReason));
        return { ended: true };
      });
    },

    /**
     * End every session and with it every refresh of a person (R15, R17): account disabled, password or factor
     * changed, role removed (07's roleAdmin passes the admin as `ctx`), or a back-channel logout from the identity
     * provider (`reason: "idp-logout"`, D5). The events name `ctx`'s actor when given, otherwise the session service.
     * "Log out everywhere else" (R16): `reason: "user"` with `exceptSessionRef` (the session in use, from
     * `sessionGuard.check`) and `ctx` naming the person; only their own sessions, endReason `user`.
     */
    async terminateAllFor(actorId, { reason = "account-change", exceptSessionRef, ctx } = {}) {
      if (!isId(actorId)) throw new SessionError(400, "bad_actor", "actorId must be an opaque ID");
      if (!["account-change", "idp-logout", "admin", "user"].includes(reason)) throw new SessionError(400, "bad_reason", "reason must be account-change, idp-logout, admin or user");
      if (exceptSessionRef !== undefined && !isId(exceptSessionRef)) throw new SessionError(400, "bad_session_ref", "exceptSessionRef must be a sessionRef");
      if (reason === "user" && ctx?.actorId !== actorId) throw new SessionError(403, "not_own_sessions", "a person ends only their own other sessions");
      const actor = isId(ctx?.actorId) && ["user", "staff", "service"].includes(ctx?.actorType) ? { actorId: ctx.actorId, actorType: ctx.actorType } : service;
      return run("terminate-all", async (tx, at, events) => {
        let count = 0;
        for (const row of await adapter.activeFor(tx, actorId)) {
          if (row.sessionRef === exceptSessionRef) continue;
          if (await adapter.end(tx, row.sessionKey, { endedAt: at, endReason: reason })) { count += 1; events.push(event("session.terminate", actor, row, ctx, reason)); }
        }
        return { ended: count };
      });
    },
  };

  return { sessionStore, sessionGuard };
}
