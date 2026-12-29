// Reference utility for DPDP control 14 Track Failed Attempts (../../controls/14-track-failed-attempts.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (auditRecorder, identifierHasher, secretStore, eventBuffer, redactionFilter, alertSink). Comments cite the control's
// R-IDs. This file owns `identifierHasher` (08 and 12 use it) and the `failureCategory` list. It keeps no counters and
// writes no lock records: counting, locks and `auth.lock` / `auth.unlock` are 12's flow, keyed on this hasher's output;
// 14 records each attempt from 12's result. Every record goes through 13's `auditRecorder`.

import { createHmac } from "node:crypto";

// ---- 1. Fixed lists (owner 14) ----------------------------------------------------------------------------------

/**
 * Each identity flow and the base eventType it records under (closed list, conventions.md). SSO is a sign-in.
 * `identity-check`: a rights request's identity check (31 R08, 12's `otpVerify`), under the 31 row's `request.update`.
 */
export const FLOWS = Object.freeze({
  signin: "auth.signin", sso: "auth.signin", mfa: "auth.mfa", stepup: "auth.stepup", recovery: "auth.recovery",
  refresh: "token.refresh", "identity-check": "request.update",
});
/**
 * The fixed failureCategory list (R08). Chosen in code by the caller, never read from an error message; 12's sign-in
 * result carries one of these (`captcha_required` among them). Authorisation refusals are recorded by 07's guard with
 * its own finer categories (`no_permission`, `out_of_scope`, ...); CSRF refusals by 10's guard (`csrf_...`).
 */
export const FAILURE_CATEGORIES = Object.freeze([
  "bad_credential", "unknown_account", "account_locked", "captcha_required", "bad_otp", "expired_otp", "bad_second_factor",
  "reset_refused", "token_refused", "sso_failed", "forbidden", "rate_limited", "write_failed", "invalid_input",
  "identity_unverified",
]);
/** The categories of a refusal made before any proof was checked: `outcome: denied`. Every other one is `failure`. */
const DENIED_CATEGORIES = ["account_locked", "rate_limited", "captcha_required"];
/** R07: the outcome a category is recorded with (12 R27 defers to this). `record` refuses any other. */
export function outcomeFor(category) {
  if (!FAILURE_CATEGORIES.includes(category)) throw new AttemptError(500, "invalid_attempt", "category must be one of FAILURE_CATEGORIES");
  return DENIED_CATEGORIES.includes(category) ? "denied" : "failure";
}
/** Categories `recordRefusal` takes. `invalid_input` only when D1 is "all". */
export const REFUSAL_CATEGORIES = Object.freeze(["rate_limited", "invalid_input"]);
/** D1 options: identity proofs only / plus authorisation and rate-limit refusals (default) / plus validation rejections. */
export const SCOPES = Object.freeze(["identity", "identity+refusals", "all"]);
/** D2 options: every success (default) / only a success that follows failures (R03 holds either way). */
export const SUCCESSES = Object.freeze(["all", "after-failures"]);
/** D3 options. "clear" is not offered: 13 R09 refuses an identifier in clear in any record. */
export const IDENTIFIER_MODES = Object.freeze(["hash", "none"]);
/** D4 options: buffer, alert and let the sign-in go on (default) / refuse the sign-in. */
export const WRITE_FAILURE_MODES = Object.freeze(["open", "closed"]);
/** Every channel uses this one recorder (R06); `resourceId` names the channel. */
export const DEFAULT_CHANNELS = Object.freeze(["web", "mobile-api", "admin", "sso"]);
/** UTF-8 byte limits (R12). The identifier is cut before hashing; the user agent before 13 encodes and cuts it again. */
export const LIMITS = Object.freeze({ identifier: 320, userAgent: 512, minKeyBytes: 32 });
/** The flows 13 lets an `anonymous` actor fail on, and the refusal category it accepts on any route (13 R12). */
const ANONYMOUS_EVENTS = ["auth.signin", "auth.recovery", "token.refresh"];
const ANONYMOUS_REFUSALS = ["rate_limited"];
const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const TOKEN = /^[a-z][a-z0-9_.-]{0,63}$/;
const HASH = /^[A-Za-z0-9_-]{43}$/;                             // identifierHasher output (base64url HMAC-SHA256)
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);

// ---- 2. Errors ---------------------------------------------------------------------------------------------------

export class AttemptError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "AttemptError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }`. A 503 (event store down under D4 "closed") keeps its status. */
export function toHttp(error) {
  const status = Number.isInteger(error?.status) ? error.status : 500;
  if (status >= 400 && status < 500) return { status, body: { error: error.code ?? "request_refused", message: error.message } };
  if (status === 503) return { status, body: { error: "unavailable", message: "Please try again shortly." } };
  return { status: 500, body: { error: "internal_error", message: "Please try again." } };
}

const bug = (message) => new AttemptError(500, "invalid_attempt", message);

// ---- 3. identifierHasher (R09, R10, R12) -------------------------------------------------------------------------

/** Cut a string to at most `maxBytes` UTF-8 bytes on a character boundary. */
export function cutBytes(value, maxBytes) {
  const s = String(value);
  if (Buffer.byteLength(s, "utf8") <= maxBytes) return s;
  let out = "";
  let bytes = 0;
  for (const ch of s) {
    const b = Buffer.byteLength(ch, "utf8");
    if (bytes + b > maxBytes) break;
    out += ch;
    bytes += b;
  }
  return out;
}

/** NFKC, trim, lowercase (R10), then cut to LIMITS.identifier bytes (R12): "Ａlice@Example.com " -> "alice@example.com". */
export function normaliseIdentifier(typed) {
  return cutBytes(String(typed ?? "").normalize("NFKC").trim().toLowerCase(), LIMITS.identifier);
}

/** Key strength in bytes: a Uint8Array's length, a hex string's decoded length, else the UTF-8 length. */
export function keyBytes(key) {
  if (key instanceof Uint8Array) return key.length;
  if (typeof key !== "string") return 0;
  return /^(?:[0-9a-fA-F]{2})+$/.test(key) ? key.length / 2 : Buffer.byteLength(key, "utf8");
}

/**
 * The `identifierHasher` binding: a keyed HMAC-SHA256 of the normalised identifier, base64url (43 characters), so
 * the same person typing "Alice@Example.com" or "alice@example.com" gives one counter key (12) and one hash in the
 * record (D3). The key is read from `secretStore` on every call, so a rotation takes effect without a restart.
 */
export function createIdentifierHasher({ secretStore }, { keyName = "identifier-hmac-key" } = {}) {
  if (!secretStore?.read) throw new Error("identifierHasher needs secretStore");
  return {
    async hash(typed) {
      const normal = normaliseIdentifier(typed);
      if (!normal) throw bug("an empty identifier has nothing to hash");
      const key = await secretStore.read(keyName);
      if (keyBytes(key) < LIMITS.minKeyBytes) throw new AttemptError(500, "weak_key", `${keyName} must be at least ${LIMITS.minKeyBytes} bytes`);
      return createHmac("sha256", key).update(normal, "utf8").digest("base64url");
    },
  };
}

// ---- 4. eventBuffer (D4, R13) ------------------------------------------------------------------------------------

/**
 * In-memory `eventBuffer`: for tests only, and the readable reference for a durable one (a local spool, see README).
 * It reports `durable: false`: a restart loses what it holds, so a recorder on it is provisional and alerts (R13).
 * Never used inside a database transaction: it exists for when the event store is down. Every method may also
 * return a Promise.
 */
export function createMemoryEventBuffer() {
  const items = [];
  return {
    durable: false,
    push(event) { items.push(Object.freeze({ ...event })); },
    peek() { return items[0]; },
    shift() { items.shift(); },
    size() { return items.length; },
  };
}

// ---- 5. Attempt recorder (R01–R09, R11–R14) ----------------------------------------------------------------------

/** Copy the four actor fields of an auditContext; nothing else from the caller reaches the actor or address (R11). */
function contextOf(ctx) {
  if (!ctx || !isId(ctx.actorId) || typeof ctx.actorType !== "string")
    throw bug("pass auditContext.fromRequest(req, { publicRoute }) or .forJob(...) as ctx");
  return { actorId: ctx.actorId, actorType: ctx.actorType, requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null };
}

/**
 * No session where 13 does not allow `anonymous`: the honest record is system / unattributed (13 R14, alerted). A
 * signed-out identity check is run by the rights desk for a person not yet known: its service actor, as 31 records it.
 */
function failingActor(c, eventType, category, deskActorId) {
  if (c.actorId === "anonymous" && deskActorId && !ANONYMOUS_REFUSALS.includes(category)) return { actorId: deskActorId, actorType: "service" };
  if (c.actorId === "anonymous" && !ANONYMOUS_EVENTS.includes(eventType) && !ANONYMOUS_REFUSALS.includes(category))
    return { actorId: "unattributed", actorType: "system" };
  return { actorId: c.actorId, actorType: c.actorType };
}

/**
 * @param {object} deps  auditRecorder, identifierHasher, alertSink; eventBuffer and redactionFilter optional. No
 *   rateLimiter: counting is 12's (R14), so a counter outage can never stop recording (R05).
 * @param {object} options  purposeId (required); scope (D1); successes (D2); identifiers (D3); onWriteFailure (D4);
 *   maxBuffer; channels.
 */
export function createAttemptRecorder(deps, options = {}) {
  const { auditRecorder, identifierHasher, alertSink, redactionFilter } = deps ?? {};
  const eventBuffer = deps?.eventBuffer ?? createMemoryEventBuffer();
  const {
    purposeId, scope = "identity+refusals", successes = "all", identifiers = "hash",
    onWriteFailure = "open", maxBuffer = 1000, channels = DEFAULT_CHANNELS, deskActorId = "rights-desk",
  } = options;
  if (!auditRecorder?.write || !identifierHasher?.hash || !alertSink?.raise)
    throw new Error("attempt recorder needs auditRecorder, identifierHasher and alertSink");
  if (!isId(purposeId)) throw new Error("attempt recorder needs purposeId: the purposeRegister id for security monitoring");
  if (!SCOPES.includes(scope)) throw new Error(`scope (D1) must be one of ${SCOPES.join(", ")}`);
  if (!SUCCESSES.includes(successes)) throw new Error(`successes (D2) must be one of ${SUCCESSES.join(", ")}`);
  if (!IDENTIFIER_MODES.includes(identifiers))
    throw new Error("identifiers (D3) must be hash or none: an identifier in clear is refused by 13 (R09)");
  if (!WRITE_FAILURE_MODES.includes(onWriteFailure)) throw new Error("onWriteFailure (D4) must be open or closed");
  if (!Number.isInteger(maxBuffer) || maxBuffer < 1) throw new Error("maxBuffer must be a positive whole number");
  if (!isId(deskActorId)) throw new Error("deskActorId must be an opaque ID: 31's serviceActorId");
  for (const m of ["push", "peek", "shift", "size"]) if (typeof eventBuffer[m] !== "function") throw new Error(`eventBuffer needs ${m}()`);
  const channelSet = new Set(channels);
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hide the cause */ } };
  // R13 "without loss": only a buffer that declares `durable: true` (a spool that survives a restart) meets it.
  const provisional = eventBuffer.durable !== true;
  if (provisional) void alert("attempt-buffer-not-durable", { durable: false });

  /**
   * R13: write through 13; on a store outage follow D4. A bad event is a bug and always throws. With `tx` (the
   * success written inside 09's session transaction) 13 D2 applies instead: the failure throws and the transaction
   * rolls back, so there is no session without its record.
   */
  async function write(event, tx) {
    if (tx !== undefined) { await auditRecorder.write(tx, event); return "written"; }
    try {
      const r = await auditRecorder.write(event);
      return r?.status === "buffered" || r?.status === "lost" ? r.status : "written";
    } catch (error) {
      if (error?.status !== 503 || onWriteFailure === "closed") throw error;      // D4 closed: 13 alerted; caller answers 503
      const base = { eventType: event.eventType, requestId: event.requestId };
      if ((await eventBuffer.size()) >= maxBuffer) {
        await alert("attempt-event-lost", { ...base, reason: "buffer_full" });   // never dropped silently
        return "lost";
      }
      await eventBuffer.push(event);
      await alert("attempt-event-buffered", { ...base, pending: await eventBuffer.size() });
      return "buffered";
    }
  }

  /** R09, R10: the same hash 12 counts on. The secret store down: recorded without it, and an alert. */
  async function hashOf(identifier, requestId) {
    if (identifier === undefined || identifier === null || String(identifier).trim() === "") return undefined;
    try { return await identifierHasher.hash(String(identifier)); }
    catch { await alert("attempt-identifier-unhashed", { requestId }); return undefined; }
  }

  /** R03: the count from 12's sign-in result (`priorFailures`); undefined when the caller has none. */
  function priorFailuresOf(given) {
    if (given === undefined || given === null) return undefined;
    if (!Number.isInteger(given) || given < 0) throw bug("priorFailures must be a whole number (12's result)");
    return given;
  }

  function channelOf(channel) {
    if (!channelSet.has(channel)) throw bug(`channel must be one of ${[...channelSet].join(", ")}`);
    return channel;
  }

  /** R09, R12: typed text, so only through redactionFilter; with none bound, the user agent is not recorded. */
  function userAgentOf(ua) {
    if (!redactionFilter || ua === undefined || ua === null || ua === "") return undefined;
    return String(redactionFilter.text(cutBytes(String(ua), LIMITS.userAgent)));       // 13 encodes and cuts again
  }

  return {
    /**
     * One identity proof (R01). `attempt` comes from server code, usually from 12's sign-in result: flow, outcome,
     * category (12's `failureCategory`), channel, and the typed identifier, accountId (only when the account exists),
     * userAgent, priorFailures (12's, on a success), actorType for a success. Only these keys are read (no spread).
     * Returns the write status and the identifierHash. Counting and locking stay with 12 (R14).
     */
    async record(ctx, attempt, { tx } = {}) {
      const c = contextOf(ctx);
      const a = attempt ?? {};
      const eventType = FLOWS[a.flow];
      if (!eventType) throw bug(`flow must be one of ${Object.keys(FLOWS).join(", ")}`);
      if (!["success", "failure", "denied"].includes(a.outcome)) throw bug("outcome must be success, failure or denied");
      if (a.outcome === "success" ? a.category !== undefined : !FAILURE_CATEGORIES.includes(a.category))   // R07, R08
        throw bug("a failure or denial needs a category from FAILURE_CATEGORIES, chosen in code; a success has none");
      if (a.outcome !== "success" && a.outcome !== outcomeFor(a.category))                   // R07: one mapping, 12 R27
        throw bug(`category ${a.category} is recorded as ${outcomeFor(a.category)}: use outcomeFor(category)`);
      if (a.accountId !== undefined && a.accountId !== null && !isId(a.accountId)) throw bug("accountId must be an opaque ID");
      if (a.rightsRequestId !== undefined && a.rightsRequestId !== null && !isId(a.rightsRequestId)) throw bug("rightsRequestId must be the 31 row's id");
      if (a.identifierHash !== undefined && !HASH.test(String(a.identifierHash))) throw bug("identifierHash must be identifierHasher output (12's result)");
      // Inside a transaction only the adapter and auditRecorder.write(tx) may run: hashing reads secretStore, so the
      // hash comes from 12's result (utilities/README.md, rule 9).
      if (tx !== undefined && a.identifierHash === undefined && a.identifier !== undefined && a.identifier !== null)
        throw bug("with tx, pass 12's identifierHash instead of the typed identifier: hashing must not run inside a transaction");
      const accountId = a.accountId ?? null;
      const channel = channelOf(a.channel);
      const identifierHash = a.identifierHash ?? await hashOf(a.identifier, c.requestId);   // never the typed value (R09)

      let actor;
      let priorFailures;
      if (a.outcome === "success") {
        if (!accountId) throw bug("a success names the account that signed in");
        actor = { actorId: accountId, actorType: a.actorType === "staff" ? "staff" : "user" };
        priorFailures = priorFailuresOf(a.priorFailures);
        if (successes === "after-failures" && priorFailures === 0)                      // D2; unknown counts are recorded
          return { status: "skipped", identifierHash };
      } else {
        actor = failingActor(c, eventType, a.outcome === "denied" ? a.category : undefined,
          a.flow === "identity-check" ? deskActorId : null);                            // not the account: unproven
      }
      const event = {
        eventType, outcome: a.outcome, ...actor, subjectId: accountId,
        resourceType: "auth", resourceId: channel, purposeId, requestId: c.requestId, sourceAddress: c.sourceAddress,
        ...(a.rightsRequestId ? { rightsRequestId: a.rightsRequestId } : {}),            // the 31 row an identity check serves
        ...(a.outcome === "success" ? {} : { failureCategory: a.category }),
        ...(priorFailures === undefined ? {} : { priorFailures }),
        ...(identifiers === "hash" && identifierHash ? { identifierHash } : {}),
        ...(userAgentOf(a.userAgent) === undefined ? {} : { userAgent: userAgentOf(a.userAgent) }),
      };
      return { status: await write(event, tx), identifierHash };
    },

    /** R02: a rate-limit refusal (or, with D1 "all", a validation rejection) on any route, under the route's eventType. */
    async recordRefusal(ctx, { eventType, resourceType, resourceId = null, subjectId = null, category } = {}) {
      const c = contextOf(ctx);
      if (!REFUSAL_CATEGORIES.includes(category)) throw bug("category must be rate_limited or invalid_input; authorisation refusals go to 07's guard");
      if (typeof eventType !== "string" || typeof resourceType !== "string" || !TOKEN.test(resourceType)) throw bug("eventType and resourceType are required");
      if (scope === "identity" || (category === "invalid_input" && scope !== "all")) return { status: "skipped" };
      return { status: await write({
        eventType, outcome: "denied", ...failingActor(c, eventType, category), subjectId, resourceType, resourceId, purposeId,
        requestId: c.requestId, sourceAddress: c.sourceAddress, failureCategory: category,
      }) };
    },

    /** R13: write buffered events in order, each once; stops at the first failure. Run on a timer and at start-up. */
    async replay() {
      let written = 0;
      while ((await eventBuffer.size()) > 0) {
        const event = await eventBuffer.peek();
        try { await auditRecorder.write(event); } catch { break; }
        await eventBuffer.shift();
        written += 1;
      }
      return { written, pending: await eventBuffer.size() };
    },
    pending: () => eventBuffer.size(),
    /** True while the bound eventBuffer is not durable: a restart during an outage loses buffered events (R13). */
    provisional,
  };
}
