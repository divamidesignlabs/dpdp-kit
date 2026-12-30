// Reference utility for DPDP control 30 Notify Users of a Breach (../../controls/30-notify-breach.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (dataInventory, storeScanners, auditLogReader, subjectProfile, disclosureLog, breachTemplates, notifier,
// contactSource, auditRecorder, alertSink, clockSource, authorizationGuard, requestRegister). Comments cite the
// control's R-IDs. The incident rows this file stores are 30's part of `incidentRegister` (36 owns the runbook).

import { createHash, randomBytes } from "node:crypto";

// ---- 1. Fixed lists and defaults ---------------------------------------------------------------------------------

/** r.7(1)(a)–(d): the facts the incident owner writes, per language. (e) is never written: it comes from contactSource. */
export const NOTICE_FIELDS = Object.freeze(["description", "consequences", "mitigation", "safetySteps"]);
/** Every approved template has a slot for each of these (R04, R05). */
export const TEMPLATE_SLOTS = Object.freeze([...NOTICE_FIELDS, "contact"]);
/** D3: who is in the affected set when the logs cannot settle it. */
export const SCOPE_RULES = Object.freeze(["cannot-rule-out", "confirmed-only"]);
/** D2: the inbox only, the inbox plus the primary registered channel, or the inbox plus every registered channel. */
export const CHANNEL_MODES = Object.freeze(["in-app", "in-app-primary", "in-app-all"]);
/** D5: notify only the account holder, or also the parent or guardian in subjectProfile.guardianSubjectId. */
export const GUARDIAN_MODES = Object.freeze(["account-holder", "also-guardian"]);
export const DELIVERY_STATUSES = Object.freeze(["queued", "sent", "delivered", "failed", "held"]);
/** The person's inbox in the product: "through her user account" (r.7(1)). Always used. */
export const INBOX = "in-app";
/** Permissions the host adds to 07's catalogue, each with `event: null` (this utility writes its own records). */
export const PERMISSIONS = Object.freeze({ manage: "breach:manage", approve: "breach:approve", report: "breach:report" });
/** r.7(2): the Board's detailed report, which includes the report on intimations, is due within 72 hours. */
export const BOARD_REPORT_HOURS = 72;
/** D8 while `TBD — owner`: the first notice is overdue at the Board's 72 hours, the latest it can be and still be reported. */
export const PROVISIONAL_NOTICE_HOURS = 72;
export const DEFAULTS = Object.freeze({
  scopeRule: "cannot-rule-out", channels: "in-app-primary", guardians: "also-guardian", approvals: 1, dryRunDays: 365,
});
/** In UTF-8 bytes. A notice field over 1200 bytes is not concise (R09). */
export const LIMITS = Object.freeze({ field: 1200, basis: 200, query: 2000 });
/** Failure category on a breach.notice.sent record whose send failed. */
export const DELIVERY_FAILED = "delivery_failed";

const TBD = /^TBD — \S/;
const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const TOKEN = /^[a-z][a-z0-9_.-]{0,63}$/;
const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);
const bytes = (s) => Buffer.byteLength(s, "utf8");
const RANK = { held: 0, failed: 1, queued: 2, sent: 3, delivered: 4 };
/** One delivery per recipient, per person the notice is about, per channel: a guardian told about herself and her ward gets two. */
const deliveryKey = (recipientId, subjectId, channel) => JSON.stringify([recipientId, subjectId, channel]);

// ---- 2. Errors -------------------------------------------------------------------------------------------------

export class BreachError extends Error {
  /** @param {number} status @param {string} code @param {string} message safe to show @param {string[]} [problems] */
  constructor(status, code, message, problems) {
    super(message);
    this.name = "BreachError";
    this.status = status;
    this.code = code;
    if (problems) this.problems = problems;
  }
}

/** Map any error to `{ status, body }`. A 4xx from another utility (the guard's 403/404) passes through. */
export function toHttp(error) {
  const status = Number.isInteger(error?.status) ? error.status : 500;
  if (status >= 400 && status < 500) {
    const body = { error: typeof error.code === "string" ? error.code : "refused", message: String(error.message) };
    if (Array.isArray(error.problems)) body.problems = error.problems;
    return { status, body };
  }
  if (status === 503) return { status, body: { error: error.code ?? "unavailable", message: "Not recorded. Please try again." } };
  return { status: 500, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
}

// ---- 3. Notice text checks (R04, R09, R10) ---------------------------------------------------------------------

const URL_RE = /\b(?:https?:\/\/|www\.)[^\s<>"')]+/gi;
const CREDENTIAL_RE = /\b(?:enter|re-?enter|confirm|verify|share|send|provide|submit|type|give|reply with|update)\b[^.!?\n]{0,40}\b(?:password|passcode|otp|one[- ]time (?:password|code)|pin|cvv)\b/i;
const EMAIL_RE = /[^\s@]+@[^\s@]+\.[^\s@]+/;
const LONG_NUMBER_RE = /\d(?:[ -]?\d){8,}/;              // phone, Aadhaar, card, account numbers
const PAN_RE = /\b[A-Z]{5}\d{4}[A-Z]\b/;

/**
 * Problems in one piece of notice text: `link` (a URL outside `allowedOrigins`, or not https), `credential_prompt`
 * (asks the reader to enter or share a password, OTP, PIN or CVV), and breached-value shapes `email`,
 * `long_number`, `pan`. A heuristic that blocks the common mistakes; the plain-language review stays human (T08).
 * @param {string} text  @param {{ allowedOrigins?: readonly string[] }} [options]
 * @returns {string[]}
 */
export function checkNoticeText(text, { allowedOrigins = [] } = {}) {
  const problems = new Set();
  for (const raw of String(text).match(URL_RE) ?? []) {
    let origin = null;
    try { const u = new URL(raw.startsWith("www.") ? `https://${raw}` : raw); origin = u.protocol === "https:" ? u.origin : null; } catch { /* bad URL */ }
    if (!origin || !allowedOrigins.includes(origin)) problems.add("link");
  }
  const withoutUrls = String(text).replace(URL_RE, " ");
  if (CREDENTIAL_RE.test(withoutUrls)) problems.add("credential_prompt");
  if (EMAIL_RE.test(withoutUrls)) problems.add("email");
  if (LONG_NUMBER_RE.test(withoutUrls)) problems.add("long_number");
  if (PAN_RE.test(withoutUrls)) problems.add("pan");
  return [...problems];
}

/** Copy only the four fact fields of each language; anything else in the input is dropped (never spread). */
function pickFacts(facts) {
  if (facts == null) return {};
  if (typeof facts !== "object" || Array.isArray(facts)) throw new BreachError(400, "bad_facts", "facts is { [language]: { description, consequences, mitigation, safetySteps } }");
  const out = {};
  for (const [lang, f] of Object.entries(facts)) {
    if (!TOKEN.test(lang) || !f || typeof f !== "object") throw new BreachError(400, "bad_facts", "facts is keyed by language code");
    out[lang] = Object.fromEntries(NOTICE_FIELDS.map((k) => [k, typeof f[k] === "string" ? f[k] : ""]));
  }
  return out;
}

/** Copy only the conventions contact fields (20). */
function pickContact(c) {
  if (!c || typeof c.email !== "string" || !c.email) throw new BreachError(500, "contact_missing", "contactSource.current() gave no contact email (r.7(1)(e), see 20)");
  const out = { role: String(c.role ?? ""), name: String(c.name ?? ""), email: c.email, isDpo: c.isDpo === true };
  if (c.phone) out.phone = String(c.phone);
  if (c.address) out.address = String(c.address);
  return out;
}

/** D8: hours from awareness to the first notice. `TBD — owner` runs provisionally at the Board's 72 hours. */
export function resolveNoticeHours(value) {
  if (value === undefined || (typeof value === "string" && TBD.test(value))) return { hours: PROVISIONAL_NOTICE_HOURS, provisional: true };
  if (typeof value !== "number" || !(value > 0) || value > BOARD_REPORT_HOURS)
    throw new Error(`deadlines.noticeHours must be hours > 0 and at most ${BOARD_REPORT_HOURS} (the r.7(2) report covers the notices), or "TBD — owner"`);
  return { hours: value, provisional: false };
}

export function newIncidentId() {
  return "BR-" + randomBytes(9).toString("base64url");
}

// ---- 4. The breach notice flow -----------------------------------------------------------------------------------

/**
 * Storage adapter (SQL in README.md). Every method takes the open transaction's `tx`.
 * @typedef {Object} BreachAdapter
 * @property {<T>(work: (tx: any) => Promise<T>) => Promise<T>} transaction  rolls back if `work` throws
 * @property {(tx: any, row: object) => Promise<void>} insertIncident
 * @property {(tx: any, incidentId: string) => Promise<object|null>} getIncident
 * @property {(tx: any, row: object) => Promise<void>} updateIncident
 * @property {(tx: any) => Promise<object[]>} listIncidents
 * @property {(tx: any, incidentId: string, subjectIds: string[]) => Promise<void>} putAffected  replaces the set
 * @property {(tx: any, incidentId: string) => Promise<string[]>} affected
 * @property {(tx: any, row: object) => Promise<void>} putDelivery  upsert on (incidentId, seq, recipientId, subjectId, channel)
 * @property {(tx: any, incidentId: string) => Promise<object[]>} deliveries
 */

export function createBreachNotices(deps, options = {}) {
  const {
    adapter, dataInventory, storeScanners, auditLogReader, subjectProfile, disclosureLog, breachTemplates, notifier,
    contactSource, auditRecorder, alertSink, clockSource, authorizationGuard, requestRegister, purposeRegister,
  } = deps ?? {};
  const required = { adapter, dataInventory, storeScanners, subjectProfile, disclosureLog, breachTemplates, notifier, contactSource,
    auditRecorder, alertSink, clockSource, authorizationGuard };
  const missing = Object.entries(required).filter(([, v]) => !v).map(([k]) => k);
  if (missing.length) throw new Error(`breach notices need ${missing.join(", ")}`);
  const {
    purposeId, deadlines = {}, scopeRule = DEFAULTS.scopeRule, channels = DEFAULTS.channels, guardians = DEFAULTS.guardians,
    approvals = DEFAULTS.approvals, languages = ["en"], defaultLanguage, allowedOrigins = [], testSubjectIds = [],
    dryRunDays = DEFAULTS.dryRunDays, templateIds = [], idFactory = newIncidentId,
  } = options;
  if (!isId(purposeId)) throw new Error("breach notices need options.purposeId: the purposeRegister id for breach notification");
  if (purposeRegister && !purposeRegister.get(purposeId)) throw new Error(`purpose ${purposeId} is not in purposeRegister`);
  if (!SCOPE_RULES.includes(scopeRule)) throw new Error(`scopeRule (D3) must be one of ${SCOPE_RULES.join(", ")}`);
  if (scopeRule === "confirmed-only" && !auditLogReader) throw new Error("scopeRule confirmed-only needs auditLogReader to confirm who was reached");
  if (!CHANNEL_MODES.includes(channels)) throw new Error(`channels (D2) must be one of ${CHANNEL_MODES.join(", ")}`);
  if (!GUARDIAN_MODES.includes(guardians)) throw new Error(`guardians (D5) must be one of ${GUARDIAN_MODES.join(", ")}`);
  if (approvals !== 1 && approvals !== 2) throw new Error("approvals (D1) is 1 (one approver) or 2 (both: two different approvers)");
  if (!Array.isArray(languages) || !languages.length || !languages.every((l) => TOKEN.test(l))) throw new Error("languages (D4) is a non-empty list of language codes");
  const fallbackLanguage = defaultLanguage ?? languages[0];
  if (!languages.includes(fallbackLanguage)) throw new Error("defaultLanguage must be one of languages");
  if (!Number.isInteger(dryRunDays) || dryRunDays < 1) throw new Error("dryRunDays (D7) must be whole days");
  const testSubjects = new Set(testSubjectIds);
  const noticeHours = resolveNoticeHours(deadlines.noticeHours);                                          // R03, D8
  const provisional = noticeHours.provisional ? Object.freeze(["noticeHours"]) : Object.freeze([]);
  if (noticeHours.provisional)
    Promise.resolve().then(() => alertSink.raise("breach-deadline-provisional", { field: "noticeHours", hours: noticeHours.hours })).catch(() => {});

  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hides the work */ } };
  function now() {
    const d = clockSource.now();
    if (!(d instanceof Date) || Number.isNaN(d.getTime())) throw new Error("clockSource.now() must return a valid Date");
    return d;
  }
  const trace = (ctx) => ({ ...(ctx?.requestId != null ? { requestId: ctx.requestId } : {}), ...(ctx?.sourceAddress != null ? { sourceAddress: ctx.sourceAddress } : {}) });
  const event = (eventType, ctx, incidentId, extra = {}) => ({
    eventType, outcome: "success", actorId: ctx.actorId, actorType: ctx.actorType, subjectId: null,
    resourceType: "incident", resourceId: incidentId, purposeId, ...trace(ctx), ...extra,
  });

  /** R19: staff with the permission only. The actor comes from the server session (auditContext), never a body. */
  async function authorize(ctx, permission) {
    if (!isId(ctx?.actorId) || ctx.actorId === "anonymous") throw new BreachError(401, "no_actor", "sign in first");
    await authorizationGuard.require({ id: ctx.actorId, type: ctx.actorType }, permission, null, trace(ctx));
  }

  async function load(tx, incidentId) {
    const row = isId(incidentId) ? await adapter.getIncident(tx, incidentId) : null;
    if (!row) throw new BreachError(404, "not_found", "no such incident");
    return row;
  }

  /** Every (store, classes) pair in scope, from dataInventory (R01). */
  function storesFor(classIds, onlyStores) {
    const known = new Set(dataInventory.classes());
    for (const c of classIds) if (!known.has(c)) throw new BreachError(400, "unknown_class", `data class ${c} is not in dataInventory`);
    const pairs = new Map();
    for (const c of classIds) for (const row of dataInventory.byClass(c)) {
      const name = row.store.name;
      if (onlyStores && !onlyStores.includes(name)) continue;
      pairs.set(name, [...(pairs.get(name) ?? []), c]);
    }
    if (!pairs.size) throw new BreachError(400, "empty_scope", "no store holds these data classes");
    return [...pairs].map(([store, classes]) => ({ store, classIds: [...new Set(classes)] }));
  }

  /**
   * Open an incident. Reads only the allow-listed fields; the server sets everything else.
   * @param {object} ctx  auditContext output  @param {object} input  { scope: { classIds, stores?, recipientIds?, from, to }, awareAt?, templateId, facts?, dryRun? }
   */
  async function open(ctx, input) {
    await authorize(ctx, PERMISSIONS.manage);
    const s = input?.scope ?? {};
    if (!Array.isArray(s.classIds) || !s.classIds.length || !s.classIds.every(isId)) throw new BreachError(400, "bad_scope", "scope.classIds lists dataInventory classes");
    if (s.stores !== undefined && (!Array.isArray(s.stores) || !s.stores.every((x) => typeof x === "string"))) throw new BreachError(400, "bad_scope", "scope.stores lists store names");
    const recipientIds = s.recipientIds ?? [];
    if (!Array.isArray(recipientIds) || !recipientIds.every(isId)) throw new BreachError(400, "bad_scope", "scope.recipientIds lists recipientRegister ids");
    const from = new Date(s.from); const to = new Date(s.to);
    if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime()) || from > to) throw new BreachError(400, "bad_window", "scope.from and scope.to are dates, from <= to");
    const t = now();
    const aware = input.awareAt === undefined ? t : new Date(input.awareAt);
    if (Number.isNaN(aware.getTime()) || aware > t) throw new BreachError(400, "bad_aware_at", "awareAt is when the team became aware, not in the future");
    if (!isId(input.templateId) || (templateIds.length && !templateIds.includes(input.templateId)))
      throw new BreachError(400, "bad_template", "templateId names an approved breach template");
    const row = {
      incidentId: String(idFactory()), status: "draft", seq: 1, dryRun: input.dryRun === true,
      awareAt: aware.toISOString(), createdAt: t.toISOString(), createdBy: ctx.actorId,
      scope: { classIds: [...new Set(s.classIds)], stores: storesFor(s.classIds, s.stores), recipientIds: [...new Set(recipientIds)],
        from: from.toISOString(), to: to.toISOString() },
      templateId: input.templateId, facts: pickFacts(input.facts), approvals: [], approvedSeq: 0, templateVersions: {},
      affectedQuery: null, affectedCount: null, firstSentAt: null, lastSentAt: null,
      noticeDueAt: new Date(aware.getTime() + noticeHours.hours * HOUR_MS).toISOString(), noticeDueProvisional: noticeHours.provisional,
      boardReportDueAt: new Date(aware.getTime() + BOARD_REPORT_HOURS * HOUR_MS).toISOString(),
    };
    if (!isId(row.incidentId)) throw new Error("idFactory must return an opaque ID");
    await adapter.transaction(async (tx) => {
      await adapter.insertIncident(tx, row);
      await auditRecorder.write(tx, event("data.create", ctx, row.incidentId));
    });
    return structuredClone(row);
  }

  /**
   * R01, R02: every subject with data in the scoped stores and classes during the window, from each store's scanner;
   * 13's evidence (auditLogReader) only narrows, and only where it proves a subject was not reached (D3).
   */
  async function resolveAffected(ctx, incidentId) {
    await authorize(ctx, PERMISSIONS.manage);
    const inc = await adapter.transaction((tx) => load(tx, incidentId));
    if (!["draft", "scoped"].includes(inc.status) || inc.firstSentAt) throw new BreachError(409, "scope_frozen", "the affected set is frozen once approved");
    const { from, to } = inc.scope;
    const all = new Set();
    const queries = [];
    for (const { store, classIds } of inc.scope.stores) {                                // outside any transaction (rule 9)
      const scanner = storeScanners[store];
      if (!scanner) {
        await alert("breach-scope-unresolved", { incidentId, store });
        throw new BreachError(409, "store_not_scannable", `no storeScanners entry for ${store}: the set cannot be listed`);
      }
      const res = await scanner.subjectsWith({ classIds, from, to });
      if (!Array.isArray(res?.subjectIds) || !res.subjectIds.every(isId) || typeof res.query !== "string" || bytes(res.query) > LIMITS.query)
        throw new Error(`storeScanners.${store}.subjectsWith must return { subjectIds: opaque ids, query: text }`);
      res.subjectIds.forEach((id) => all.add(id));
      queries.push({ store, classIds, query: res.query });
    }
    let scanned = [...all];
    let droppedNonTest = 0;
    if (inc.dryRun) { const kept = scanned.filter((id) => testSubjects.has(id)); droppedNonTest = scanned.length - kept.length; scanned = kept; }
    let affected = scanned;
    let narrowing = { basis: null, ruledOut: 0 };
    if (auditLogReader) {
      let r = null;
      try { r = await auditLogReader.reach({ incidentId, classIds: inc.scope.classIds, stores: queries.map((q) => q.store), from, to, subjectIds: scanned }); }
      catch {
        if (scopeRule === "confirmed-only") throw new BreachError(503, "reach_unknown", "who was reached cannot be confirmed now; try again");
        await alert("breach-narrowing-failed", { incidentId });                         // D3: keep everyone in
        narrowing = { basis: "reader-failed-kept-all", ruledOut: 0 };
      }
      const basisOk = typeof r?.basis === "string" && r.basis.length > 0 && bytes(r.basis) <= LIMITS.basis;
      if (r && scopeRule === "confirmed-only") {
        if (!basisOk || !Array.isArray(r.confirmedReached)) throw new BreachError(503, "reach_unknown", "auditLogReader gave no confirmed list with a basis");
        const reached = new Set(r.confirmedReached);
        affected = scanned.filter((id) => reached.has(id));                              // never adds anyone
        narrowing = { basis: r.basis, ruledOut: scanned.length - affected.length };
      } else if (r && basisOk && Array.isArray(r.provenNotReached)) {
        const out = new Set(r.provenNotReached);
        affected = scanned.filter((id) => !out.has(id));
        narrowing = { basis: r.basis, ruledOut: scanned.length - affected.length };
      } else if (r) {
        narrowing = { basis: "no-proof-kept-all", ruledOut: 0 };                           // unsure: keep them in (D3)
      }
    }
    const affectedQuery = { queries, params: { classIds: inc.scope.classIds, from, to }, scopeRule, narrowing, dryRun: inc.dryRun,
      droppedNonTest, resolvedAt: now().toISOString(), resolvedBy: ctx.actorId };
    await adapter.transaction(async (tx) => {
      const fresh = await load(tx, incidentId);
      if (!["draft", "scoped"].includes(fresh.status) || fresh.firstSentAt) throw new BreachError(409, "scope_frozen", "the affected set is frozen once approved");
      await adapter.putAffected(tx, incidentId, affected);
      await adapter.updateIncident(tx, { ...fresh, status: "scoped", affectedQuery, affectedCount: affected.length, approvals: [] });
      await auditRecorder.write(tx, event("data.list", ctx, incidentId, { rowCount: affected.length, subjectIds: affected }));
    });
    return { incidentId, affected: affected.length, ruledOut: narrowing.ruledOut, query: affectedQuery };
  }

  /**
   * D6: replace the facts. Before the first send this resets approvals; after it, a follow-up notice (seq + 1) to the
   * same set, which needs its own approval (R17).
   */
  async function updateFacts(ctx, incidentId, facts) {
    await authorize(ctx, PERMISSIONS.manage);
    const picked = pickFacts(facts);
    return adapter.transaction(async (tx) => {
      const inc = await load(tx, incidentId);
      if (inc.status === "closed") throw new BreachError(409, "closed", "this incident is closed");
      const followUp = inc.firstSentAt !== null && inc.approvedSeq === inc.seq;
      const next = { ...inc, facts: picked, approvals: [], seq: followUp ? inc.seq + 1 : inc.seq,
        status: inc.affectedCount === null ? "draft" : "scoped" };
      await adapter.updateIncident(tx, next);
      await auditRecorder.write(tx, event("data.update", ctx, incidentId, { changedFields: followUp ? ["facts", "seq", "approvals"] : ["facts", "approvals"] }));
      return structuredClone(next);
    });
  }

  /** The problems that stop approval: each D4 language complete, concise and safe (R04, R09, R10). */
  function factProblems(facts) {
    const problems = [];
    for (const lang of languages) {
      const f = facts?.[lang];
      for (const k of NOTICE_FIELDS) {
        const v = f?.[k] ?? "";
        if (!v.trim()) { problems.push(`${lang}.${k}:empty`); continue; }
        if (bytes(v) > LIMITS.field) problems.push(`${lang}.${k}:too_long`);
        for (const p of checkNoticeText(v, { allowedOrigins })) problems.push(`${lang}.${k}:${p}`);
      }
    }
    return problems;
  }

  /** R11: the template for each language is stored, versioned, approved before now, with all five slots. */
  async function templateProblems(templateId) {
    const problems = [];
    const versions = {};
    const t0 = now().getTime();
    for (const lang of languages) {
      let tpl = null;
      try { tpl = await breachTemplates.get(templateId, lang); } catch { /* reported below */ }
      const approvedAt = Date.parse(tpl?.approvedAt ?? "");
      if (!tpl || typeof tpl !== "object") problems.push(`${templateId}.${lang}:missing`);   // checked here: the binding may return parsed JSON
      else if (!["string", "number"].includes(typeof tpl.version) || !isId(String(tpl.version))) problems.push(`${templateId}.${lang}:no_version`);
      else if (!isId(tpl.approvedBy ?? "") || !(approvedAt <= t0)) problems.push(`${templateId}.${lang}:not_approved`);
      else if (!Array.isArray(tpl.slots) || !TEMPLATE_SLOTS.every((s) => tpl.slots.includes(s))) problems.push(`${templateId}.${lang}:missing_slot`);
      else versions[lang] = String(tpl.version);
    }
    return { problems, versions };
  }

  /** R12: a recorded approval by the D1 approver(s); two different people when D1 is "both". */
  async function approve(ctx, incidentId) {
    await authorize(ctx, PERMISSIONS.approve);
    const draft = await adapter.transaction((tx) => load(tx, incidentId));
    const fp = factProblems(draft.facts);
    if (fp.length) throw new BreachError(422, "notice_not_ready", "every notice field must be filled, concise and safe in every language", fp);
    const { problems, versions } = await templateProblems(draft.templateId);
    if (problems.length) throw new BreachError(409, "template_not_approved", "the template is not approved in every language", problems);
    pickContact(await contactSource.current());                                            // R05: fails now, not mid-send
    return adapter.transaction(async (tx) => {
      const inc = await load(tx, incidentId);
      if (inc.status !== "scoped") throw new BreachError(409, inc.status === "approved" ? "already_approved" : "scope_first", "resolve the affected set first; approve each notice once");
      if (inc.seq !== draft.seq || JSON.stringify(inc.facts) !== JSON.stringify(draft.facts)) throw new BreachError(409, "changed", "the notice changed while approving; review it again");
      if (inc.approvals.some((a) => a.actorId === ctx.actorId)) throw new BreachError(409, "second_approver_needed", "D1 needs a different approver");
      const list = [...inc.approvals, { actorId: ctx.actorId, at: now().toISOString(), seq: inc.seq }];
      const done = list.length >= approvals;
      const next = { ...inc, approvals: list, ...(done ? { status: "approved", approvedSeq: inc.seq, templateVersions: versions } : {}) };
      await adapter.updateIncident(tx, next);
      await auditRecorder.write(tx, event("data.update", ctx, incidentId, { changedFields: done ? ["approvals", "status"] : ["approvals"] }));
      return structuredClone(next);
    });
  }

  /** The data a notice carries: the four facts in one language, the time window, and (e) from contactSource now. */
  function noticeData(inc, lang, contact, role) {
    const facts = inc.facts[lang] ?? {};
    const data = { incidentRef: inc.incidentId, language: lang, templateVersion: inc.templateVersions[lang] ?? null,
      occurredFrom: inc.scope.from, occurredTo: inc.scope.to, ...Object.fromEntries(NOTICE_FIELDS.map((k) => [k, facts[k] ?? ""])),
      contact, forGuardian: role === "guardian" };
    const empty = TEMPLATE_SLOTS.filter((k) => (k === "contact" ? !contact?.email : !String(data[k]).trim()));
    if (empty.length) throw new BreachError(422, "notice_incomplete", "a notice with an empty field cannot be sent", empty);   // R04
    return data;
  }

  /** What a recipient would receive now: the approved facts with today's contact (R05, R08 review samples). */
  async function preview(ctx, incidentId, language) {
    await authorize(ctx, PERMISSIONS.manage);
    const inc = await adapter.transaction((tx) => load(tx, incidentId));
    const lang = languages.includes(language) ? language : fallbackLanguage;
    return noticeData(inc, lang, pickContact(await contactSource.current()), "subject");
  }

  /** One send on one channel: queued row, notifier outside any transaction, then status and audit together. */
  async function attempt(ctx, inc, rec, channel, data) {
    const key = { incidentId: inc.incidentId, seq: inc.seq, recipientId: rec.to, subjectId: rec.subjectId, channel };   // who, and about whom
    const base = { ...key, role: rec.role, language: data.language, languageFallback: rec.fallback,
      templateVersion: data.templateVersion, heldReason: null, ref: null };
    await adapter.transaction((tx) => adapter.putDelivery(tx, { ...base, status: "queued", at: now().toISOString() }));
    let status = "sent";
    let ref = null;
    try {
      const res = await notifier.send(rec.to, inc.templateId, data, { channels: [channel] });
      if (res?.status === "failed" || res?.ok === false) status = "failed";
      else if (res?.status === "delivered") status = "delivered";
      ref = isId(res?.ref) ? res.ref : null;
    } catch { status = "failed"; }
    try {
      await adapter.transaction(async (tx) => {
        await adapter.putDelivery(tx, { ...base, status, ref, at: now().toISOString() });
        await auditRecorder.write(tx, event("breach.notice.sent", ctx, inc.incidentId, {                // R14: no content
          subjectId: rec.subjectId, outcome: status === "failed" ? "failure" : "success", ...(status === "failed" ? { failureCategory: DELIVERY_FAILED } : {}) }));
      });
    } catch (error) {
      await alert("breach-delivery-unrecorded", { incidentId: inc.incidentId, channel });
      throw new BreachError(503, "delivery_unrecorded", "a notice went out but its record failed; run send again (it resends queued rows)");
    }
    return status;
  }

  /** R06, R13: the inbox always; then the D2 registered channels, the next one when one fails. */
  async function deliver(ctx, inc, rec, contact, done) {
    const lang = languages.includes(rec.profile?.preferredLanguage) && inc.facts[rec.profile.preferredLanguage] ? rec.profile.preferredLanguage : fallbackLanguage;
    rec.fallback = lang !== rec.profile?.preferredLanguage && rec.profile?.preferredLanguage != null;
    const data = noticeData(inc, lang, contact, rec.role);
    const statusOf = (channel) => done.get(deliveryKey(rec.to, rec.subjectId, channel))?.status;
    const results = [];
    if (!["sent", "delivered"].includes(statusOf(INBOX))) results.push(await attempt(ctx, inc, rec, INBOX, data));
    const registered = (Array.isArray(rec.profile?.registeredChannels) ? rec.profile.registeredChannels : [])
      .filter((c) => typeof c === "string" && TOKEN.test(c) && c !== INBOX);
    if (channels === "in-app-primary") {
      if (!registered.some((c) => ["sent", "delivered"].includes(statusOf(c)))) {
        for (const c of registered) {
          if (statusOf(c) === "failed") continue;                                        // already failed: try the next one
          const s = await attempt(ctx, inc, rec, c, data);
          results.push(s);
          if (s !== "failed") break;
        }
      }
    } else if (channels === "in-app-all") {
      for (const c of registered) if (!["sent", "delivered"].includes(statusOf(c))) results.push(await attempt(ctx, inc, rec, c, data));
    }
    return results;
  }

  /**
   * Send the approved notice (or follow-up) to every person in the set (R03). Safe to run again: it skips what was
   * sent and retries failures on the next registered channel. Never waits for the Board report.
   */
  async function send(ctx, incidentId) {
    await authorize(ctx, PERMISSIONS.manage);
    const { inc, affected, rows } = await adapter.transaction(async (tx) => {
      const i = await load(tx, incidentId);
      if (i.approvedSeq !== i.seq || !["approved", "sending", "sent"].includes(i.status))
        throw new BreachError(409, "approval_required", "this notice has no recorded approval (D1)");
      const t = now().toISOString();
      const next = { ...i, status: "sending", firstSentAt: i.firstSentAt ?? t };
      await adapter.updateIncident(tx, next);
      return { inc: next, affected: await adapter.affected(tx, incidentId), rows: await adapter.deliveries(tx, incidentId) };
    });
    const done = new Map(rows.filter((r) => r.seq === inc.seq).map((r) => [deliveryKey(r.recipientId, r.subjectId, r.channel), r]));
    const contact = pickContact(await contactSource.current());                            // R05: read now, every run
    const summary = { recipients: 0, sent: 0, failed: 0, held: 0, skipped: 0 };
    let guardianMissing = 0;
    for (const subjectId of affected) {
      const disclosures = await disclosureLog.forSubject(subjectId);
      if (disclosures.some((d) => d.suppressed === true && inc.scope.recipientIds.includes(d.recipientId))) {   // R08
        if (!done.has(deliveryKey(subjectId, subjectId, INBOX)))
          await adapter.transaction((tx) => adapter.putDelivery(tx, { incidentId, seq: inc.seq, recipientId: subjectId, channel: INBOX,
            subjectId, role: "subject", status: "held", heldReason: "r23-suppressed", language: null, languageFallback: false,
            templateVersion: null, ref: null, at: now().toISOString() }));
        summary.held += 1;
        continue;
      }
      const profile = (await subjectProfile.get(subjectId)) ?? {};
      const recipients = [{ to: subjectId, subjectId, role: "subject", profile }];
      // R07, D5. An unknown isChild (not a boolean) is never read as "adult", as in 04 and 32: the guardian on file
      // is told too, and with none on file the gap is alerted.
      if (guardians === "also-guardian" && (profile.isChild !== false || profile.guardedAdult === true)) {
        if (isId(profile.guardianSubjectId))
          recipients.push({ to: profile.guardianSubjectId, subjectId, role: "guardian", profile: (await subjectProfile.get(profile.guardianSubjectId)) ?? {} });
        else guardianMissing += 1;
      }
      for (const rec of recipients) {
        if (inc.dryRun && !testSubjects.has(rec.to)) { summary.skipped += 1; continue; }   // R15: a dry run reaches test accounts only
        summary.recipients += 1;
        const results = await deliver(ctx, inc, rec, contact, done);
        summary.sent += results.filter((s) => s !== "failed").length;
        summary.failed += results.filter((s) => s === "failed").length;
      }
    }
    if (guardianMissing) await alert("breach-guardian-missing", { incidentId, count: guardianMissing });
    if (summary.held) await alert("breach-notice-held", { incidentId, count: summary.held });   // legal decision owed (R08)
    await adapter.transaction(async (tx) => {
      const fresh = await load(tx, incidentId);
      await adapter.updateIncident(tx, { ...fresh, status: "sent", lastSentAt: now().toISOString() });
    });
    return summary;
  }

  /**
   * A provider receipt (`delivered` or `failed`) for one channel; a failure is retried on the next send (R13).
   * `subjectId` (whom the notice is about) is needed when the recipient got more than one notice: a guardian told
   * about herself and about her ward.
   */
  async function receipt({ incidentId, recipientId, subjectId, channel, status, ref }) {
    if (!["delivered", "failed"].includes(status)) throw new BreachError(400, "bad_status", "a receipt is delivered or failed");
    return adapter.transaction(async (tx) => {
      const inc = await load(tx, incidentId);
      const matches = (await adapter.deliveries(tx, incidentId)).filter((r) => r.seq === inc.seq && r.recipientId === recipientId
        && r.channel === channel && (subjectId === undefined || r.subjectId === subjectId));
      if (matches.length > 1) throw new BreachError(409, "ambiguous_delivery", "this recipient got more than one notice: name subjectId");
      const [row] = matches;
      if (!row) throw new BreachError(404, "not_found", "no such delivery");
      await adapter.putDelivery(tx, { ...row, status, ref: isId(ref) ? ref : row.ref, at: now().toISOString() });
      return status;
    });
  }

  /** R13: one row per person and notice, for the Board's report on intimations (r.7(2)(b)(vi)). */
  async function report(ctx, incidentId) {
    await authorize(ctx, PERMISSIONS.report);
    const { inc, affected, rows } = await adapter.transaction(async (tx) => ({
      inc: await load(tx, incidentId), affected: await adapter.affected(tx, incidentId), rows: await adapter.deliveries(tx, incidentId) }));
    const people = new Map();
    for (const r of rows) {
      const k = `${r.seq}|${r.recipientId}|${r.subjectId}`;                                 // a guardian's notice about her ward is its own row
      const p = people.get(k) ?? { seq: r.seq, recipientId: r.recipientId, subjectId: r.subjectId, role: r.role, status: "held",
        channels: {}, lastAt: r.at, heldReason: null };
      p.channels[r.channel] = r.status;
      if (RANK[r.status] > RANK[p.status] || Object.keys(p.channels).length === 1) p.status = r.status;
      if (r.heldReason) p.heldReason = r.heldReason;
      if (r.at > p.lastAt) p.lastAt = r.at;
      people.set(k, p);
    }
    const reached = new Set(rows.map((r) => r.subjectId));
    for (const s of affected) if (!reached.has(s))
      people.set(`0|${s}`, { seq: inc.seq, recipientId: s, subjectId: s, role: "subject", status: "not_sent", channels: {}, lastAt: null, heldReason: null });
    const list = [...people.values()].sort((a, b) => a.seq - b.seq || a.recipientId.localeCompare(b.recipientId) || a.subjectId.localeCompare(b.subjectId));
    const summary = {};
    for (const p of list) summary[p.status] = (summary[p.status] ?? 0) + 1;
    await auditRecorder.write(event("data.export", ctx, incidentId, { rowCount: list.length, subjectIds: [...new Set(list.map((p) => p.subjectId))] }));
    return { incidentId, awareAt: inc.awareAt, boardReportDueAt: inc.boardReportDueAt, noticeDueAt: inc.noticeDueAt,
      firstSentAt: inc.firstSentAt, approvals: inc.approvals, affectedQuery: inc.affectedQuery, affectedCount: affected.length, summary, rows: list };
  }

  /** Run on a schedule. Alerts carry the incident, never a person (R03, R13). */
  async function checkDeadlines() {
    const incidents = await adapter.transaction((tx) => adapter.listIncidents(tx));
    const t = now().toISOString();
    const raised = [];
    for (const inc of incidents) {
      if (inc.dryRun || inc.status === "closed") continue;
      if (!inc.firstSentAt && t >= inc.noticeDueAt) {
        await alert("breach-notice-overdue", { incidentId: inc.incidentId, noticeDueAt: inc.noticeDueAt, provisional: inc.noticeDueProvisional });
        raised.push({ incidentId: inc.incidentId, alert: "breach-notice-overdue" });
      }
      const rows = await adapter.transaction((tx) => adapter.deliveries(tx, inc.incidentId));
      const failed = rows.filter((r) => r.seq === inc.seq && r.status === "failed").length;
      if (failed) {
        await alert("breach-delivery-failed", { incidentId: inc.incidentId, count: failed });
        raised.push({ incidentId: inc.incidentId, alert: "breach-delivery-failed" });
      }
    }
    return raised;
  }

  /** Release check (R11, R15): templates approved in every language, and a dry run within the D7 period. */
  async function checkReadiness() {
    const problems = [];
    for (const id of templateIds) problems.push(...(await templateProblems(id)).problems);
    const incidents = await adapter.transaction((tx) => adapter.listIncidents(tx));
    const lastDryRun = incidents.filter((i) => i.dryRun && i.firstSentAt).map((i) => i.firstSentAt).sort().at(-1) ?? null;
    if (!lastDryRun || now().getTime() - Date.parse(lastDryRun) > dryRunDays * DAY_MS) problems.push("dry-run-overdue");
    return { ok: problems.length === 0, problems, lastDryRun, provisional };
  }

  /** R18: a notified person's question about the breach becomes a 31 grievance, with a reference and a deadline. */
  async function raiseQuestion(ctx, incidentId) {
    if (!requestRegister) throw new Error("raiseQuestion needs requestRegister (31)");
    if (!isId(ctx?.actorId) || ctx.actorId === "anonymous") throw new BreachError(401, "no_actor", "sign in first");
    const rows = await adapter.transaction(async (tx) => { await load(tx, incidentId); return adapter.deliveries(tx, incidentId); });
    if (!rows.some((r) => r.recipientId === ctx.actorId && r.status !== "held")) throw new BreachError(404, "not_found", "no such incident");
    const idempotencyKey = "breach-" + createHash("sha256").update(`${incidentId}|${ctx.actorId}`).digest("hex").slice(0, 32);
    const requestId = await requestRegister.open({ type: "grievance", subjectId: ctx.actorId, channel: "in-app", idempotencyKey }, ctx);
    return { requestId };
  }

  return {
    open, resolveAffected, updateFacts, approve, preview, send, receipt, report, checkDeadlines, checkReadiness, raiseQuestion,
    /** Values running provisionally because the owner has not decided (D8 `TBD — owner`). */
    provisional,
    get: async (incidentId) => adapter.transaction(async (tx) => structuredClone(await load(tx, incidentId))),
  };
}

/** The Board report as CSV. Every cell is formula-safe (see 10): a leading = + - @ tab or CR gets a quote. */
export function toCsv(report) {
  const cell = (v) => {
    let s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const head = ["incidentId", "seq", "recipientId", "subjectId", "role", "status", "channels", "lastAt", "heldReason"];
  const lines = report.rows.map((p) => [report.incidentId, p.seq, p.recipientId, p.subjectId, p.role, p.status,
    Object.entries(p.channels).map(([c, s]) => `${c}:${s}`).join(";"), p.lastAt, p.heldReason].map(cell).join(","));
  return [head.join(","), ...lines].join("\n") + "\n";
}

// ---- 5. In-memory adapter -----------------------------------------------------------------------------------------

/**
 * In-memory adapter: for tests and demos, and the readable reference for a real one (SQL in README.md). Like one
 * database connection, every call must pass the open transaction's `tx`; a call outside it throws, so code that would
 * deadlock a single-connection SQLite adapter fails its tests.
 */
export function createMemoryAdapter() {
  let incidents = new Map();
  let affected = new Map();
  let deliveries = [];
  let open = null;
  let queue = Promise.resolve();
  const use = (tx) => { if (!open || tx !== open) throw new Error("breach adapter called outside the open transaction: pass tx"); };
  const dkey = (r) => `${r.incidentId}|${r.seq}|${deliveryKey(r.recipientId, r.subjectId, r.channel)}`;
  return {
    transaction(work) {
      const run = queue.then(async () => {
        const snap = [new Map(incidents), new Map(affected), deliveries.slice()];
        open = {};
        try { return await work(open); } catch (e) { [incidents, affected, deliveries] = snap; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insertIncident(tx, row) { use(tx); if (incidents.has(row.incidentId)) throw new Error("duplicate incidentId"); incidents.set(row.incidentId, structuredClone(row)); },
    async getIncident(tx, id) { use(tx); return incidents.has(id) ? structuredClone(incidents.get(id)) : null; },
    async updateIncident(tx, row) { use(tx); if (!incidents.has(row.incidentId)) throw new Error("no such incident"); incidents.set(row.incidentId, structuredClone(row)); },
    async listIncidents(tx) { use(tx); return [...incidents.values()].map((r) => structuredClone(r)); },
    async putAffected(tx, id, subjectIds) { use(tx); affected.set(id, [...new Set(subjectIds)].sort()); },
    async affected(tx, id) { use(tx); return [...(affected.get(id) ?? [])]; },
    async putDelivery(tx, row) { use(tx); deliveries = [...deliveries.filter((r) => dkey(r) !== dkey(row)), { ...row }]; },
    async deliveries(tx, id) { use(tx); return deliveries.filter((r) => r.incidentId === id).map((r) => ({ ...r })); },
    /** Test-only. */
    _deliveries: () => deliveries.map((r) => ({ ...r })),
  };
}
