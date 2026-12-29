// Reference utility for DPDP control 02 Capture Consent (../../controls/02-capture-consent.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its
// conventions name (clockSource, secretStore, auditRecorder, ...). Comments cite the control's R-IDs.

import { createHmac, timingSafeEqual } from "node:crypto";

// ---- 1. Record specification (control 02, section 6) ---------------------------------------------------------

export const STATES = Object.freeze(["granted", "denied", "withdrawn", "expired"]);
/** What a person can choose on a capture screen. `withdrawn` belongs to control 03, `expired` to a job (D5). */
export const CAPTURE_STATES = Object.freeze(["granted", "denied"]);
export const SOURCES = Object.freeze(["direct", "consentManager"]);
/** Channel value for a per-purpose item (D1 per purpose), and for purposes with no channel, such as sharing. */
export const ANY_CHANNEL = "any";
export const ACTOR_TYPES = Object.freeze(["user", "staff", "service"]);

/** Fields every stored record must hold, non-null (R11). */
export const REQUIRED_FIELDS = Object.freeze([
  "subjectId", "purposeId", "channel", "state", "noticeVersion", "noticeHash", "language",
  "source", "proxy", "actorId", "actorType", "at",
]);
/** All four or none: filled from guardianVerifier (control 32). */
export const GUARDIAN_FIELDS = Object.freeze(["guardianSubjectId", "verificationMethod", "verificationRef", "verifiedBy"]);
/** Fields covered by the row hash, in a fixed order. Changing the order breaks existing chains. */
export const HASHED_FIELDS = Object.freeze([...REQUIRED_FIELDS, "consentManagerId", ...GUARDIAN_FIELDS]);
/** The only fields read from the client. Everything else is set by the server (R12). */
export const CLIENT_FIELDS = Object.freeze(["purposeId", "channel", "state"]);

/**
 * @typedef {Object} ConsentRecord
 * @property {string} subjectId  @property {string} purposeId  @property {string} channel
 * @property {"granted"|"denied"|"withdrawn"|"expired"} state
 * @property {string} noticeVersion  @property {string} noticeHash  @property {string} language
 * @property {"direct"|"consentManager"} source  @property {string|null} [consentManagerId]
 * @property {boolean} proxy  @property {string} actorId  @property {"user"|"staff"|"service"} actorType
 * @property {string|null} [guardianSubjectId]  @property {string|null} [verificationMethod]
 * @property {string|null} [verificationRef]  @property {string|null} [verifiedBy]
 * @property {string} at  ISO-8601 UTC from clockSource, stored exactly as hashed
 */
/** @typedef {ConsentRecord & { id: number|string, prevHash: string, rowHash: string }} StoredConsent */

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class ConsentError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "ConsentError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof ConsentError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The choice was not saved. Please try again." } };
}

// ---- 3. Tamper evidence: keyed hash chain (D2, R14) -----------------------------------------------------------
// rowHash = HMAC-SHA256(key, prevHash + "\n" + canonical(record)). The key lives in secretStore, never in the
// database, so someone who edits rows cannot recompute a valid chain. A plain SHA-256 chain can be rebuilt.

export const GENESIS = "genesis";

export function canonicalize(record) {
  return JSON.stringify(HASHED_FIELDS.map((f) => (record[f] === undefined ? null : record[f])));
}

/**
 * Strength of a key in bytes: a Buffer's length, a hex string's decoded length, otherwise the UTF-8 length.
 * A 32-character hex string is only 16 bytes, so it is refused.
 */
export function keyBytes(key) {
  if (Buffer.isBuffer(key) || key instanceof Uint8Array) return key.length;
  if (typeof key !== "string") return 0;
  return /^(?:[0-9a-fA-F]{2})+$/.test(key) ? key.length / 2 : Buffer.byteLength(key, "utf8");
}

export function computeRowHash(key, prevHash, record) {
  if (keyBytes(key) < 32) throw new Error("consent ledger key must be at least 32 bytes (64 hex characters)");
  return createHmac("sha256", key).update(prevHash).update("\n").update(canonicalize(record)).digest("hex");
}

/**
 * Check every link, oldest row first. With `anchoredHead` (a head copied outside the database earlier, D2), also
 * fail if that row is gone: that is how deleting the newest rows is caught, which the links alone cannot show.
 */
export function verifyChain(key, rows, { anchoredHead } = {}) {
  let prev = GENESIS;
  let checked = 0;
  for (const row of rows) {
    if (row.prevHash !== prev) return { ok: false, checked, brokenAt: row.id, reason: "link" };
    const expected = computeRowHash(key, prev, row);
    const same = typeof row.rowHash === "string" && row.rowHash.length === expected.length &&
      timingSafeEqual(Buffer.from(row.rowHash, "hex"), Buffer.from(expected, "hex"));
    if (!same) return { ok: false, checked, brokenAt: row.id, reason: "hash" };
    prev = row.rowHash;
    checked += 1;
  }
  if (anchoredHead && anchoredHead !== GENESIS && !rows.some((r) => r.rowHash === anchoredHead))
    return { ok: false, checked, brokenAt: null, reason: "anchor_missing" };
  return { ok: true, checked, head: prev };
}

// ---- 4. consentStore (R10–R15) --------------------------------------------------------------------------------

/**
 * Storage adapter: one per database. SQL for each method is in README.md.
 * @typedef {Object} ConsentAdapter
 * @property {<T>(work: (tx: any) => Promise<T>) => Promise<T>} transaction  one transaction that also serialises
 *           chain writers (BEGIN IMMEDIATE, advisory lock or row lock); rolls back if `work` throws
 * @property {(tx: any) => Promise<StoredConsent|null>} lastRow  newest row, read inside the transaction
 * @property {(tx: any, row: object) => Promise<StoredConsent>} insert  INSERT only; returns the row with its id
 * @property {(subjectId: string, purposeId: string, channel?: string) => Promise<StoredConsent|null>} latest
 * @property {(subjectId: string) => Promise<StoredConsent[]>} history  oldest first
 * @property {() => Promise<StoredConsent[]>} allRows  every row in insertion order
 */

export function validateRecord(r) {
  for (const f of REQUIRED_FIELDS)
    if (r[f] === undefined || r[f] === null || r[f] === "") throw new ConsentError(400, "record_incomplete", `missing ${f}`);
  if (!STATES.includes(r.state)) throw new ConsentError(400, "bad_state", "unknown state");
  if (!SOURCES.includes(r.source)) throw new ConsentError(400, "bad_source", "unknown source");
  if (!ACTOR_TYPES.includes(r.actorType)) throw new ConsentError(400, "bad_actor_type", "unknown actorType");
  if (typeof r.proxy !== "boolean") throw new ConsentError(400, "bad_proxy", "proxy must be true or false");
  if (Number.isNaN(Date.parse(r.at))) throw new ConsentError(400, "bad_time", "at must be an ISO-8601 time");
  if (r.source === "consentManager" && !r.consentManagerId) throw new ConsentError(400, "record_incomplete", "missing consentManagerId");
  const given = GUARDIAN_FIELDS.filter((f) => r[f]).length;
  if (given > 0 && given < GUARDIAN_FIELDS.length) throw new ConsentError(400, "record_incomplete", "guardian consent needs all four guardian fields");
}

/**
 * @param {{ adapter: ConsentAdapter, secretStore: { read(name: string): any }, alertSink: { raise(name: string, details?: object): any },
 *           clockSource: { now(): Date }, keyName?: string }} deps
 */
export function createConsentStore({ adapter, secretStore, alertSink, clockSource, keyName = "consent-ledger-hmac-key" }) {
  if (!adapter || !secretStore || !alertSink || !clockSource) throw new Error("consentStore needs adapter, secretStore, alertSink and clockSource");

  async function key() {
    const k = await secretStore.read(keyName);
    if (!k) throw new Error(`secret ${keyName} is missing: the consent ledger cannot be written or checked`);
    return k;
  }

  /** All records or none (R13). `onAppended(tx, saved)` runs in the same transaction, for audit events. */
  async function appendAll(records, { onAppended } = {}) {
    if (!Array.isArray(records) || records.length === 0) throw new ConsentError(400, "no_records", "nothing to store");
    records.forEach(validateRecord);
    const k = await key();
    return adapter.transaction(async (tx) => {
      let prev = (await adapter.lastRow(tx))?.rowHash ?? GENESIS;
      const saved = [];
      for (const r of records) {
        const row = Object.fromEntries(HASHED_FIELDS.map((f) => [f, r[f] === undefined ? null : r[f]]));
        row.prevHash = prev;
        row.rowHash = computeRowHash(k, prev, row);
        saved.push(await adapter.insert(tx, row));
        prev = row.rowHash;
      }
      if (onAppended) await onAppended(tx, saved);
      return saved;
    });
  }

  return {
    appendAll,
    append: async (record, opts) => (await appendAll([record], opts))[0],
    /** Newest record for the item. Without `channel`, the newest on any channel: for display, never for a decision. */
    latest: (subjectId, purposeId, channel) => adapter.latest(subjectId, purposeId, channel),
    /**
     * The one check controls 03 and 04 call. No record, denied, withdrawn or expired: false (R15).
     * Without `channel` it reads the per-purpose record (channel "any", D1 per purpose), never another channel's:
     * an email grant must not allow an SMS.
     */
    hasConsent: async (subjectId, purposeId, channel = ANY_CHANNEL) =>
      (await adapter.latest(subjectId, purposeId, channel))?.state === "granted",
    history: (subjectId) => adapter.history(subjectId),
    /**
     * Run from a scheduled job (D2). Pass the head you anchored last time; copy the returned `head` outside the
     * database for next time. Alerts on a broken link, a wrong key or a missing anchored row.
     * @param {{ anchoredHead?: string }} [options]
     */
    async verifyChain(options = {}) {
      const result = verifyChain(await key(), await adapter.allRows(), options);
      if (!result.ok) await alertSink.raise("consent-ledger-tampered", { rowId: result.brokenAt, reason: result.reason, at: clockSource.now().toISOString() });
      return result;
    },
  };
}

/**
 * Where chain heads are copied outside the database (D2). Production: a write-once bucket or an external log the
 * application cannot overwrite. A local file on the same host only shows the idea.
 * @typedef {Object} AnchorStore
 * @property {() => Promise<string|undefined|null>} latest  the most recently saved head, if any
 * @property {(head: string) => Promise<void>} append       save a new head; never overwrite earlier ones
 */

/**
 * The scheduled tamper check (D2, R14): verify against the last anchored head, then anchor the new head only if the
 * check passed. Run it daily, at start-up and after every restore.
 * @param {ReturnType<typeof createConsentStore>} consentStore
 * @param {AnchorStore} anchorStore
 */
export async function verifyAndAnchor(consentStore, anchorStore) {
  const anchoredHead = (await anchorStore.latest()) ?? undefined;
  const result = await consentStore.verifyChain({ anchoredHead });
  if (result.ok && result.head !== anchoredHead) await anchorStore.append(result.head);
  return result;
}

/** In-memory AnchorStore, for tests. */
export function createMemoryAnchorStore() {
  const heads = [];
  return { latest: async () => heads.at(-1), append: async (h) => { heads.push(h); }, heads };
}

/** In-memory adapter: for tests and demos, and the readable reference for a real one. */
export function createMemoryAdapter({ failInsertAt } = {}) {
  let rows = [];
  let nextId = 1;
  let inserts = 0;
  let queue = Promise.resolve();
  const copy = (r) => (r ? { ...r } : null);
  const newest = (pred) => { for (let i = rows.length - 1; i >= 0; i--) if (pred(rows[i])) return rows[i]; return null; };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        const snapshot = rows.slice();
        const idBefore = nextId;
        try { return await work({}); } catch (e) { rows = snapshot; nextId = idBefore; throw e; }
      });
      queue = run.catch(() => {});
      return run;
    },
    lastRow: async () => copy(rows[rows.length - 1] ?? null),
    async insert(_tx, row) {
      inserts += 1;
      if (inserts === failInsertAt) throw new Error("simulated database failure");
      const stored = Object.freeze({ id: nextId++, ...row });
      rows.push(stored);
      return { ...stored };
    },
    latest: async (s, p, ch) => copy(newest((r) => r.subjectId === s && r.purposeId === p && (ch === undefined || r.channel === ch))),
    history: async (s) => rows.filter((r) => r.subjectId === s).map(copy),
    allRows: async () => rows.map(copy),
    /** Test-only: edit a row as an attacker with database access would. */
    _tamper(id, changes) { rows = rows.map((r) => (r.id === id ? Object.freeze({ ...r, ...changes }) : r)); },
    /** Test-only: delete the newest rows, which leaves every remaining link valid. */
    _dropNewest(count = 1) { rows = rows.slice(0, rows.length - count); },
  };
}

// ---- 5. Server-side capture (R01–R19) -------------------------------------------------------------------------

const itemKey = (purposeId, channel) => `${purposeId}:${channel}`;

/**
 * Copy only the four guardian fields from a guardianVerifier result, so nothing else in it can replace a server-set
 * field. The verified guardian must be the person acting in this session, and the check must have been made for the
 * person whose consent this is (`verified.subjectId`): a parent verified for one child cannot reuse it for another.
 */
export function pickGuardian(verified, actorId, subjectId) {
  const out = Object.fromEntries(GUARDIAN_FIELDS.map((f) => [f, verified?.[f]]));
  if (GUARDIAN_FIELDS.some((f) => typeof out[f] !== "string" || out[f] === ""))
    throw new ConsentError(403, "guardian_unverified", "guardian verification is incomplete");
  if (out.guardianSubjectId !== actorId || typeof subjectId !== "string" || verified.subjectId !== subjectId)
    throw new ConsentError(403, "guardian_mismatch", "the verified guardian must be the person giving consent, verified for this person");
  return out;
}

/** Read only what the person chooses; everything else in the body is ignored (R12). */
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

/**
 * @param {Object} deps  bindings from .dpdp-kit/project-bindings.md
 * @param {ReturnType<typeof createConsentStore>} deps.consentStore
 * @param {{ current(language: string): Promise<{version:string, hash:string, language:string}> }} deps.noticeRegistry
 * @param {{ list(filter?: object): Array<{id:string, channels?:string[]}>|Promise<Array<{id:string, channels?:string[]}>> }} deps.purposeRegister
 *        `loadRegisters(...).purposeRegister` (27) as it is
 * @param {{ require(actorId: string, permission: string, subjectId: string, ctx?: object): any }} deps.authorizationGuard  throws when refused
 * @param {{ write(tx: any, event: object): any }} deps.auditRecorder  the 13 recorder, inside the consent transaction
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ get(subjectId: string): Promise<{isChild?:boolean, guardedAdult?:boolean}|null> }} [deps.subjectProfile]
 * @param {{ allowAssisted?: boolean }} [options]  D6: staff may record a choice for a person (default true)
 */
export function createConsentCapture(deps, { allowAssisted = true } = {}) {
  const { consentStore, noticeRegistry, purposeRegister, authorizationGuard, auditRecorder, clockSource, subjectProfile } = deps;

  /**
   * @param {{subjectId:string, actorId:string, actorType:string, language:string, shownNoticeVersion?:string,
   *          shownNoticeHash?:string, requestId?:string, sourceAddress?:string|null}} session  the server-side session,
   *          never the request body. requestId and sourceAddress: from `auditContext.fromRequest(req)` (13)
   * @param {unknown} body  only `choices[].purposeId|channel|state` is read
   * @param {{ guardian?: object }} [ctx]  guardian: the guardianVerifier result (control 32), never client input
   */
  async function capture(session, body, ctx = {}) {
    if (!session?.subjectId || !session.actorId) throw new ConsentError(401, "unauthenticated", "sign in first");
    const trace = Object.fromEntries(["requestId", "sourceAddress"].filter((f) => session[f] != null).map((f) => [f, session[f]]));
    await authorizationGuard.require(session.actorId, "consent:write", session.subjectId, trace);       // R16

    const guardian = ctx.guardian ? pickGuardian(ctx.guardian, session.actorId, session.subjectId) : null;           // R18
    const proxy = session.actorId !== session.subjectId;                                                // R19
    if (proxy && !(allowAssisted && session.actorType === "staff") && !guardian)
      throw new ConsentError(403, "proxy_not_allowed", "only the person, recorded staff or a verified guardian may choose");
    const profile = subjectProfile ? await subjectProfile.get(session.subjectId) : null;
    if ((profile?.isChild || profile?.guardedAdult) && !guardian)                                       // R18
      throw new ConsentError(403, "guardian_unverified", "a verified parent or guardian must give this consent");

    const notice = await noticeRegistry.current(session.language);
    if (session.shownNoticeVersion !== notice.version || session.shownNoticeHash !== notice.hash)       // R01
      throw new ConsentError(409, "notice_not_shown", "show the current privacy notice first");

    const choices = parseChoices(body);
    const allowed = new Set();
    for (const p of await purposeRegister.list({ ground: "consent" }))
      for (const ch of p.channels?.length ? p.channels : [ANY_CHANNEL]) allowed.add(itemKey(p.id, ch));
    const unknown = choices.find((c) => !allowed.has(itemKey(c.purposeId, c.channel)));                 // R03, R09
    if (unknown) throw new ConsentError(400, "unknown_item", `unknown consent item ${unknown.purposeId}/${unknown.channel}`);

    const at = clockSource.now().toISOString();                                                         // R12
    const rows = choices.map((c) => ({
      ...c, subjectId: session.subjectId, noticeVersion: notice.version, noticeHash: notice.hash, language: notice.language,
      source: "direct", consentManagerId: null, proxy, actorId: session.actorId, actorType: session.actorType,
      ...(guardian ?? {}), at,
    }));

    const saved = await consentStore.appendAll(rows, {                                                  // R10, R13
      onAppended: async (tx, stored) => {
        for (const r of stored)
          await auditRecorder.write(tx, {
            eventType: r.state === "granted" ? "consent.grant" : "consent.deny", outcome: "success",
            actorId: r.actorId, actorType: r.actorType, subjectId: r.subjectId, purposeId: r.purposeId,
            resourceType: "consent", resourceId: String(r.id), ...trace,
          });
      },
    });
    return { status: 201, body: { saved: saved.length } };
  }

  return { capture };
}
