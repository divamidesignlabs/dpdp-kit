// Reference utility for DPDP control 01 Show Privacy Notice (../../controls/01-show-privacy-notice.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions
// name (purposeRegister, auditRecorder, ...). Comments cite the control's R-IDs.
//
// noticeRegistry API (the one 02 and every other control calls):
//   current(language)            -> { version, hash, language, publishedAt, document, fallbackFrom? }   (02 reads the first three)
//   get(version, language)       -> the same, for a stored version
//   markShown(session, shown)    -> { shownNoticeVersion, shownNoticeHash, shownNoticeLanguage } and a notice.shown event
//   publish(actor, contents, ctx)-> a new immutable version and a notice.published event (editor role only)
//   sendNotice(ctx, subjectId, reason) -> notifier.send and a notice.sent event
//   importVersion(actor, legacy, ctx) -> stores a notice published before the kit, so its version id is never reused
//   changesSince(version, language), proofFor(consentRecord), checkCoverage(), versions()

import { createHash } from "node:crypto";

// ---- 1. Constants ---------------------------------------------------------------------------------------------

export const ENGLISH = "en";
/** The 22 languages of the Eighth Schedule (s.5(3), s.6(3)), by ISO 639 code. */
export const EIGHTH_SCHEDULE_LANGUAGES = Object.freeze({
  as: "Assamese", bn: "Bengali", brx: "Bodo", doi: "Dogri", gu: "Gujarati", hi: "Hindi", kn: "Kannada", ks: "Kashmiri",
  kok: "Konkani", mai: "Maithili", ml: "Malayalam", mni: "Manipuri", mr: "Marathi", ne: "Nepali", or: "Odia",
  pa: "Punjabi", sa: "Sanskrit", sat: "Santali", sd: "Sindhi", ta: "Tamil", te: "Telugu", ur: "Urdu",
});
/** The routes every notice links to (r.3(c), s.5(1)): withdraw consent, exercise rights, grievance, complain to the Board. */
export const ROUTES = Object.freeze(["withdraw", "rights", "grievance", "board"]);
/** Why a notice is sent (R15, R16, R17, R24). */
export const SEND_REASONS = Object.freeze(["pre-commencement", "older-version", "material-change", "third-party"]);
/** Fields copied from contactSource.current() (see 20). Nothing else in that object reaches the notice. */
export const CONTACT_FIELDS = Object.freeze(["role", "name", "email", "phone", "address", "isDpo"]);
/** The only keys read from an editor's content per language. */
export const CONTENT_FIELDS = Object.freeze(["title", "summary", "purposes", "dataClasses", "retention", "recipients", "routes", "changeSummary"]);
/**
 * D2: the retention sentence frames an editor writes per language. The period itself comes from `retentionSchedule`
 * (17), keyed by data class, so the notice and the erasure pipeline read one source. `days` must contain `{days}`
 * (and may contain `{basis}`); `none` is for `retainDays: null`; `provisional` must contain `{decidedBy}`.
 */
export const RETENTION_TEXT_KEYS = Object.freeze(["days", "none", "provisional"]);
export const PUBLISH_PERMISSION = "notice:publish";

const TAG = /^[a-z]{2,3}(?:-[a-z0-9]{2,8})*$/;
const isPlain = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const isTbd = (v) => typeof v === "string" && v.startsWith("TBD");
/** Who decides a `TBD — owner` value: the text after the dash, or "the owner". */
const decidedByOf = (v) => (typeof v === "string" && /^TBD — \S/.test(v) ? v.slice(6).trim() : "the owner");
const own = (o, k) => isPlain(o) && Object.hasOwn(o, k);

/** `en`, `hi`, `en-IN` ...; lower case. Returns null for anything else. */
export function normaliseLanguage(tag) {
  if (typeof tag !== "string") return null;
  const t = tag.trim().toLowerCase().replace(/_/g, "-");
  return TAG.test(t) ? t : null;
}
/** English or an Eighth Schedule language: the person has the legal option to read the notice in it (s.5(3)). */
export function isLegalLanguage(tag) {
  const t = normaliseLanguage(tag);
  if (!t) return false;
  const primary = t.split("-")[0];
  return primary === ENGLISH || Object.hasOwn(EIGHTH_SCHEDULE_LANGUAGES, primary);
}
/** Only a same-site path or an https URL may be a notice link (R21; see 10). */
export function safeHref(href) {
  return typeof href === "string" && !/[\s\u0000-\u001f]/.test(href) && (/^\/(?!\/)/.test(href) || /^https:\/\/[^/]/.test(href));
}

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class NoticeError extends Error {
  /** @param {number} status @param {string} code @param {string} message safe to show @param {string[]} [problems] */
  constructor(status, code, message, problems = []) {
    super(message);
    this.name = "NoticeError";
    this.status = status;
    this.code = code;
    this.problems = problems;
  }
}

/** Map any error to `{ status, body }` for any web framework. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof NoticeError)
    return { status: error.status, body: { error: error.code, message: error.message, ...(error.problems.length ? { problems: error.problems } : {}) } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 600)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The privacy notice is unavailable. Please try again." } };
}

// ---- 3. Hash: pinned at publish, checked on every load (R18) --------------------------------------------------

/** JSON with object keys sorted at every level, so a database that reorders JSON keys gives the same bytes. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isPlain(value)) return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  return JSON.stringify(value ?? null);
}
export function hashDocument(document) {
  return createHash("sha256").update(canonicalJson(document)).digest("hex");
}

/**
 * The structural facts of a notice as strings: purposes and grounds, data classes, retention classes, recipients,
 * route links. Two notices with the same facts differ only in wording (D5). `named`: recipient names count too (D3).
 */
export function factKeys(doc, { named = false } = {}) {
  const keys = [];
  for (const p of doc.purposes ?? []) {                                       // a legacy (imported) notice has none
    keys.push(`purpose:${p.id}:${p.ground}`);
    for (const d of p.data) {
      keys.push(`data:${p.id}:${d.classId}`);
      const r = d.retention;
      if (r) keys.push(`retention:${p.id}:${d.classId}:${r.provisional ? "tbd" : (r.retainDays ?? "none")}`);
    }
    for (const r of p.recipients) keys.push(`recipient:${p.id}:${r.id}:${r.role}:${r.country}${named ? `:${r.label}` : ""}`);
  }
  for (const k of ROUTES) if (doc.routes?.[k]) keys.push(`route:${k}:${doc.routes[k].href}`);
  return keys.sort();
}

// ---- 4. Storage adapter ---------------------------------------------------------------------------------------

const deepFreeze = (v) => {
  if (v && typeof v === "object" && !Object.isFrozen(v)) { Object.freeze(v); Object.values(v).forEach(deepFreeze); }
  return v;
};

/**
 * In-memory adapter: for tests and demos, and the readable reference for a real one (SQL in README.md).
 * Insert only: there is no update or delete method (R18). Stored versions are frozen.
 */
export function createMemoryAdapter() {
  let rows = [];
  let down = false;
  let queue = Promise.resolve();
  let open = null;                                       // the transaction in progress, like one database connection
  const check = () => { if (down) throw new Error("simulated notice store failure"); };
  // A single-connection adapter cannot read outside the open transaction: reading without it would wait forever.
  const read = (tx) => { check(); if (open && tx !== open) throw new Error("read outside the open transaction: pass tx"); };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        check();
        const snapshot = rows.slice();
        open = {};
        try { return await work(open); } catch (e) { rows = snapshot; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    latest: async (tx) => { read(tx); return rows.at(-1) ?? null; },
    get: async (version) => { check(); return rows.find((r) => r.version === version) ?? null; },
    list: async (tx) => { read(tx); return rows.slice(); },
    async insert(_tx, stored) {
      check();
      if (rows.some((r) => r.version === stored.version || r.seq === stored.seq)) throw new Error("version already exists");
      rows.push(deepFreeze(structuredClone(stored)));
    },
    /** Test-only: change a stored document as someone with database access would; `rehash` also replaces the hash. */
    _tamper(version, language, change, { rehash = false } = {}) {
      rows = rows.map((r) => {
        if (r.version !== version) return r;
        const copy = structuredClone(r);
        change(copy.variants[language].document);
        if (rehash) copy.variants[language].hash = hashDocument(copy.variants[language].document);
        return deepFreeze(copy);
      });
    },
    _setDown(value) { down = value; },
  };
}

// ---- 5. noticeRegistry ----------------------------------------------------------------------------------------

const D3 = ["categories", "named"];
const D5 = ["facts", "any"];
const uniq = (xs) => [...new Set(xs)];

/**
 * @param {object} deps  bindings from .dpdp-kit/project-bindings.md; see notice.d.mts for each shape
 * @param {object} options  noticePurposeId (required), links (required), languages, fallbackLanguage, recipients (D3),
 *        retention (D2), shortLayer (D1), materialChange (D5), channels (D7), templateId
 */
export function createNoticeRegistry(deps, options) {
  const { adapter, purposeRegister, recipientRegister, retentionSchedule, contactSource, authorizationGuard, auditRecorder,
    alertSink, clockSource, notifier } = deps ?? {};
  for (const [n, v] of Object.entries({ adapter, purposeRegister, recipientRegister, contactSource, authorizationGuard, auditRecorder, alertSink, clockSource }))
    if (!v) throw new Error(`noticeRegistry needs ${n}`);
  const { noticePurposeId, links, languages = [ENGLISH], fallbackLanguage = ENGLISH, recipients = "categories",
    retention = "include", shortLayer = true, materialChange = "facts", channels, templateId = "privacy-notice" } = options ?? {};
  if (typeof noticePurposeId !== "string" || !purposeRegister.get(noticePurposeId))
    throw new Error("noticeRegistry needs noticePurposeId: the purposeRegister id its audit events are written under");
  for (const k of ["notice", ...ROUTES])
    if (!safeHref(links?.[k])) throw new Error(`noticeRegistry needs links.${k}: a same-site path or an https URL`);
  const langs = uniq(languages.map(normaliseLanguage));
  const fallback = normaliseLanguage(fallbackLanguage);
  if (!fallback || langs.includes(null) || !langs.includes(fallback)) throw new Error("languages must be valid tags and include fallbackLanguage (D4)");
  if (!D3.includes(recipients)) throw new Error("recipients must be categories or named (D3)");
  if (!["include", "omit"].includes(retention)) throw new Error("retention must be include or omit (D2)");
  if (retention === "include" && typeof retentionSchedule?.get !== "function")
    throw new Error("noticeRegistry needs retentionSchedule (17's createRetentionSchedule) for D2 include: the periods come from it");
  if (!D5.includes(materialChange)) throw new Error("materialChange must be facts or any (D5)");
  const named = recipients === "named";
  const trace = (ctx) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => ctx?.[f] != null).map((f) => [f, ctx[f]]));

  /**
   * Facts from the registers now (R02, R09). A TBD data class cannot be published. Retention comes from
   * `retentionSchedule.get(classId)` (17): a class with no row cannot be published; a TBD period only with
   * `allowProvisional`, and then the notice says who is deciding it.
   */
  async function registerFacts(problems, { allowProvisional = false } = {}) {
    const purposes = [];
    for (const p of await purposeRegister.list()) {
      const data = [];
      for (const classId of p.dataClasses) {
        if (isTbd(classId)) { problems.push(`purpose ${p.id}: a data class is TBD`); continue; }
        let r = null;
        if (retention === "include") {
          const entry = await retentionSchedule.get(classId);
          if (!entry) problems.push(`data class ${classId}: no retentionSchedule row (see 17)`);
          else if (Number.isInteger(entry.retainDays) || entry.retainDays === null)
            r = { retainDays: entry.retainDays, basis: typeof entry.basis === "string" && entry.basis ? entry.basis : null };
          else if (allowProvisional) r = { retainDays: null, basis: null, provisional: true, decidedBy: decidedByOf(entry.retainDays) };
          else problems.push(`data class ${classId}: retention period is TBD (${String(entry.retainDays)}); publish with allowProvisional to say it is being decided`);
        }
        data.push({ classId, retention: r });
      }
      const recs = (await recipientRegister.list({ purposeIds: p.id }))
        .map((r) => ({ id: r.id, role: r.role, country: r.country, ...(named ? { label: r.name } : {}) }));
      purposes.push({ id: p.id, ground: p.ground, data, recipients: recs });
    }
    return { purposes, routes: Object.fromEntries(ROUTES.map((k) => [k, { href: links[k] }])) };
  }

  /** The contact in one language (20 D5: role, name and address may be worded per language). Before any transaction. */
  async function readContact(problems, language) {
    const c = await contactSource.current(language);
    const out = Object.fromEntries(CONTACT_FIELDS.filter((f) => c?.[f] != null).map((f) => [f, c[f]]));
    if (typeof out.email !== "string" || !out.email) problems.push(`contactSource.current(${JSON.stringify(language)}) has no email (see 20)`);
    return out;
  }

  /** Copy only the allowed keys of one language's content and check every r.3 item is there (R01, R03, R07). */
  function readContent(lang, raw, facts, problems) {
    const at = (path) => `${lang}: ${path}`;
    const text = (v, path) => { if (typeof v === "string" && v.trim()) return v; problems.push(at(`${path} is missing`)); return ""; };
    if (!isPlain(raw)) { problems.push(at("content is missing")); return null; }
    const c = raw;
    const map = (key) => (isPlain(c[key]) ? c[key] : {});
    const out = { title: text(c.title, "title"), summary: shortLayer ? text(c.summary, "summary") : null, purposes: [] };
    const frames = map("retention");
    const frame = (key, needs) => {
      const v = own(frames, key) ? frames[key] : null;
      if (typeof v === "string" && v.trim() && needs.every((n) => v.includes(n))) return v;
      problems.push(at(`retention.${key} is missing${needs.length ? ` or lacks ${needs.join(", ")}` : ""}`));
      return "";
    };
    const framesNeeded = {};
    /** The retention line for one class: the editor's frame for the language, the period from retentionSchedule (D2). */
    const retentionText = (r) => {
      const key = r.provisional ? "provisional" : r.retainDays === null ? "none" : "days";
      framesNeeded[key] ??= frame(key, key === "days" ? ["{days}"] : key === "provisional" ? ["{decidedBy}"] : []);
      return framesNeeded[key].replaceAll("{days}", String(r.retainDays ?? "")).replaceAll("{basis}", r.basis ?? "")
        .replaceAll("{decidedBy}", r.decidedBy ?? "");
    };
    for (const f of facts.purposes) {
      const pt = own(map("purposes"), f.id) ? map("purposes")[f.id] : {};
      out.purposes.push({
        id: f.id, ground: f.ground, purpose: text(pt?.purpose, `purposes.${f.id}.purpose`), uses: text(pt?.uses, `purposes.${f.id}.uses`),
        data: f.data.map((d) => ({
          classId: d.classId, label: text(own(map("dataClasses"), d.classId) ? map("dataClasses")[d.classId] : null, `dataClasses.${d.classId}`),
          retention: d.retention ? { ...d.retention, text: retentionText(d.retention) } : null,
        })),
        recipients: f.recipients.map((r) => ({ id: r.id, role: r.role, country: r.country,
          label: named ? r.label : text(own(map("recipients"), r.id) ? map("recipients")[r.id] : null, `recipients.${r.id}`) })),
      });
    }
    out.routes = Object.fromEntries(ROUTES.map((k) => [k, { href: links[k], text: text(own(map("routes"), k) ? map("routes")[k] : null, `routes.${k}`) }]));
    out.changeSummary = typeof c.changeSummary === "string" && c.changeSummary.trim() ? c.changeSummary : null;
    return out;
  }

  /** Check the pinned hash before anything is shown or cited (R18). A mismatch alerts and refuses. */
  /** Raise notice-tampered for an error from `verified(..., { alert: false })`, once its transaction has ended. */
  async function alertTampered(error) {
    if (error?.tampered) await alertSink.raise("notice-tampered", { ...error.tampered, at: clockSource.now().toISOString() });
  }

  async function verified(stored, lang, { alert = true } = {}) {
    const v = stored.variants?.[lang];
    const ok = v && v.document?.version === stored.version && v.document?.language === lang && hashDocument(v.document) === v.hash;
    if (!ok) {
      const error = Object.assign(new NoticeError(500, "notice_integrity", "the stored privacy notice failed its integrity check"),
        { tampered: { version: stored.version, language: lang } });
      if (alert) await alertTampered(error);                                // inside a transaction: alert: false, raised after it
      throw error;
    }
    return { version: stored.version, hash: v.hash, language: lang, publishedAt: stored.publishedAt, document: v.document,
      languages: Object.keys(stored.variants), provisional: stored.provisional === true, ...(stored.legacy ? { legacy: true } : {}) };
  }

  /** The variant for a requested language: exact tag, then its primary subtag, then the fallback (D4, R13). */
  function resolve(stored, requested) {
    const tag = normaliseLanguage(requested);
    if (tag && stored.variants[tag]) return { lang: tag };
    const primary = tag?.split("-")[0];
    if (primary && stored.variants[primary]) return { lang: primary };
    const lang = stored.variants[fallback] ? fallback : Object.keys(stored.variants)[0];     // an imported notice may lack it
    return { lang, fallbackFrom: tag ?? undefined };
  }

  /** A fallback for English or an Eighth Schedule language: a translation is owed within the D4 period (R13). */
  const fellBack = (from) => (from ? { fallbackFrom: from, translationOwed: isLegalLanguage(from) } : {});

  async function load(fn) {
    let stored;
    try { stored = await fn(); } catch { throw new NoticeError(503, "notice_unavailable", "the privacy notice could not be loaded"); }
    return stored;
  }

  /** The current version in the reader's language. Throws 503 when none can be loaded: no consent screen then (R11). */
  async function current(language) {
    const stored = await load(() => adapter.latest());
    if (!stored) throw new NoticeError(503, "notice_unavailable", "no privacy notice has been published");
    const { lang, fallbackFrom } = resolve(stored, language);
    return { ...(await verified(stored, lang)), ...fellBack(fallbackFrom) };
  }

  async function get(version, language) {
    const stored = await load(() => adapter.get(String(version)));
    if (!stored) throw new NoticeError(404, "notice_not_found", "no such notice version");
    const { lang, fallbackFrom } = resolve(stored, language);
    return { ...(await verified(stored, lang)), ...fellBack(fallbackFrom) };
  }

  /**
   * Record that the person was shown this exact version (R23). Call it from the server when the notice screen is
   * acted on (D8 default) or served for display. `shown` holds the version and hash the screen was rendered with;
   * anything else in it is ignored. Save the result in the server session: 02 compares it with current().
   */
  async function markShown(session, shown) {
    if (!session?.subjectId || !session.actorId) throw new NoticeError(401, "unauthenticated", "sign in first");
    const t = trace(session);
    if (session.actorId !== session.subjectId)                                         // assisted: same check as 02
      await authorizationGuard.require(session.actorId, "consent:write", session.subjectId, t);
    const version = shown?.version;
    const hash = shown?.hash;
    if (typeof version !== "string" || typeof hash !== "string") throw new NoticeError(400, "bad_shown", "give the version and hash that were shown");
    const notice = await current(session.language);
    if (version !== notice.version || hash !== notice.hash)
      throw new NoticeError(409, "notice_outdated", "the notice shown is not the current one; show it again");
    await auditRecorder.write({
      eventType: "notice.shown", outcome: "success", actorId: session.actorId, actorType: session.actorType,
      subjectId: session.subjectId, resourceType: "notice", resourceId: `${notice.version}:${notice.language}`,
      purposeId: noticePurposeId, ...t,
    }, { onFailure: "closed" });                                                       // not recorded: not shown
    return { shownNoticeVersion: notice.version, shownNoticeHash: notice.hash, shownNoticeLanguage: notice.language };
  }

  /**
   * Publish a new immutable version (R18, R20). `contents` is `{ [language]: content }`, one per D4 language.
   * The notice.published event is written in the same transaction: no record, no version. A TBD retention period is
   * refused unless `allowProvisional: true`: then each such class says who is deciding the period, and the version is
   * stored and returned with `provisional: true` (D2).
   */
  async function publish(actor, contents, ctx = {}, { allowProvisional = false } = {}) {
    const t = trace(ctx);
    const decision = await authorizationGuard.require(actor, PUBLISH_PERMISSION, undefined, t);      // 403, audited by the guard
    const actorId = decision?.actorId ?? (typeof actor === "string" ? actor : actor?.id);
    const actorType = decision?.actorType ?? (typeof actor === "object" ? actor?.type : undefined) ?? "staff";
    if (!isPlain(contents)) throw new NoticeError(400, "bad_content", "contents must map each language to its notice text");
    const problems = [];
    const variantLangs = uniq([...langs, ...Object.keys(contents).map(normaliseLanguage)]);
    if (variantLangs.includes(null)) problems.push("a content key is not a language tag");
    const facts = await registerFacts(problems, { allowProvisional: allowProvisional === true });
    const contacts = {};
    for (const l of uniq(variantLangs.filter(Boolean))) contacts[l] = await readContact(problems, l);   // one per language variant
    const byLang = Object.fromEntries(Object.entries(contents).map(([k, v]) => [normaliseLanguage(k), v]));
    const read = Object.fromEntries(variantLangs.filter(Boolean).map((l) => [l, readContent(l, byLang[l], facts, problems)]));
    if (problems.length) throw new NoticeError(400, "notice_incomplete", "the notice is missing required items", uniq(problems));

    const provisional = facts.purposes.some((p) => p.data.some((d) => d.retention?.provisional));
    // Inside the transaction only the adapter and auditRecorder.write(tx) run (rule 9): a tampered previous version
    // is alerted after the transaction has rolled back, never from inside it.
    return adapter.transaction(async (tx) => {
      const prev = await adapter.latest(tx);
      const seq = (prev?.seq ?? 0) + 1;
      const version = String(seq);                                    // importVersion keeps seq above any numeric legacy id
      const publishedAt = clockSource.now().toISOString();
      const variants = {};
      for (const [l, r] of Object.entries(read)) {
        const document = { version, language: l, publishedAt, fullNoticeHref: links.notice, ...r, contact: contacts[l] };
        variants[l] = { document, hash: hashDocument(document) };
      }
      const prevDoc = prev ? (await verified(prev, prev.variants[fallback] ? fallback : Object.keys(prev.variants)[0], { alert: false })).document : null;
      const material = !prevDoc || materialChange === "any" || prev.legacy === true ||
        canonicalJson(factKeys(prevDoc, { named })) !== canonicalJson(factKeys(variants[fallback].document, { named }));   // D5
      const missingSummary = Object.keys(variants).filter((l) => prevDoc && material && !variants[l].document.changeSummary);
      if (missingSummary.length)                                                                       // R17
        throw new NoticeError(400, "change_summary_missing", "a material change needs a 'what changed' summary in every language",
          missingSummary.map((l) => `${l}: changeSummary is missing`));
      await adapter.insert(tx, { version, seq, publishedAt, material, publishedBy: actorId, variants, ...(provisional ? { provisional: true } : {}) });
      await auditRecorder.write(tx, {
        eventType: "notice.published", outcome: "success", actorId, actorType, resourceType: "notice", resourceId: version,
        purposeId: noticePurposeId, ...t,
      });
      return { version, publishedAt, material, provisional,
        hashes: Object.fromEntries(Object.entries(variants).map(([l, v]) => [l, v.hash])) };
    }).catch(async (error) => { await alertTampered(error); throw error; });
  }

  /**
   * Store a notice published before the kit (01-a), so consent records that cite it keep their proof and the kit's
   * own versions continue after it instead of reusing its id. Only before the kit has published anything. `documents`
   * maps each language to `{ text, hash? }`: the old notice's full text as it was shown, and the hash the old consent
   * records cite (kept as `legacyHash`, so proofFor accepts it). The kit pins its own hash over the stored document.
   */
  async function importVersion(actor, legacy, ctx = {}) {
    const t = trace(ctx);
    const decision = await authorizationGuard.require(actor, PUBLISH_PERMISSION, undefined, t);
    const actorId = decision?.actorId ?? (typeof actor === "string" ? actor : actor?.id);
    const actorType = decision?.actorType ?? (typeof actor === "object" ? actor?.type : undefined) ?? "staff";
    const version = legacy?.version;
    const at = new Date(String(legacy?.publishedAt ?? ""));
    if (typeof version !== "string" || !/^[A-Za-z0-9._-]{1,32}$/.test(version)) throw new NoticeError(400, "bad_version", "version must be the old notice's id: letters, digits, . _ -");
    if (Number.isNaN(at.getTime())) throw new NoticeError(400, "bad_published_at", "publishedAt must be the date the old notice was published");
    const docs = isPlain(legacy?.documents) ? Object.entries(legacy.documents) : [];
    if (!docs.length || docs.some(([l, d]) => !normaliseLanguage(l) || typeof d?.text !== "string" || !d.text.trim() || (d.hash !== undefined && typeof d.hash !== "string")))
      throw new NoticeError(400, "bad_content", "documents maps each language to { text, hash? }: the full text that was shown");
    return adapter.transaction(async (tx) => {
      const all = await adapter.list(tx);
      if (all.some((s) => !s.legacy)) throw new NoticeError(409, "kit_versions_exist", "import older notices before the first publish");
      if (all.some((s) => s.version === version)) throw new NoticeError(409, "version_exists", `version ${version} is already stored`);
      const prev = await adapter.latest(tx);
      if (prev && Date.parse(prev.publishedAt) > at.getTime()) throw new NoticeError(400, "bad_published_at", "import older notices oldest first");
      const publishedAt = at.toISOString();
      const variants = {};
      for (const [l, d] of docs) {
        const language = normaliseLanguage(l);
        const document = { version, language, publishedAt, legacy: true, text: d.text };
        variants[language] = { document, hash: hashDocument(document), ...(d.hash ? { legacyHash: d.hash } : {}) };
      }
      // The kit numbers its own versions String(seq): keep seq at or above a numeric legacy id, so "3" is never reused.
      const seq = Math.max((prev?.seq ?? 0) + 1, /^[1-9][0-9]{0,8}$/.test(version) ? Number(version) : 0);
      await adapter.insert(tx, { version, seq, publishedAt, material: true, legacy: true, publishedBy: actorId, variants });
      await auditRecorder.write(tx, { eventType: "notice.published", outcome: "success", actorId, actorType, resourceType: "notice",
        resourceId: version, purposeId: noticePurposeId, ...t });
      return { version, seq, publishedAt, languages: Object.keys(variants) };
    });
  }

  /**
   * Send the current notice to one person through notifier (R15, R16, R17, R24). The registry has no subjectProfile:
   * the host's notifier looks up the person's preferredLanguage itself and sends that variant (`get(version, language)`).
   * `ctx` is the actor part from auditContext (a job: `auditContext.forJob(...)`). Records notice.sent either way.
   */
  async function sendNotice(ctx, subjectId, reason) {
    if (!notifier) throw new Error("sendNotice needs the notifier binding");
    if (!SEND_REASONS.includes(reason)) throw new NoticeError(400, "bad_reason", `reason must be one of ${SEND_REASONS.join(", ")}`);
    if (typeof subjectId !== "string" || !subjectId) throw new NoticeError(400, "bad_subject", "subjectId is required");
    const { version, publishedAt } = await current(fallback);
    const base = { eventType: "notice.sent", actorId: ctx?.actorId, actorType: ctx?.actorType, subjectId, resourceType: "notice",
      resourceId: version, purposeId: noticePurposeId, ...trace(ctx) };
    try {
      await notifier.send(subjectId, templateId, { version, publishedAt, link: links.notice, reason }, channels ? { channels } : undefined);
    } catch {
      await auditRecorder.write({ ...base, outcome: "failure", failureCategory: "notifier_error" }).catch(() => {});
      throw new NoticeError(502, "notice_not_sent", "the notice could not be sent; retry later");
    }
    await auditRecorder.write({ ...base, outcome: "success" }, { onFailure: "closed" });
    return { version, sent: true };
  }

  /** Material versions published after `version` (null: all), with their "what changed" text (R17). Empty: no re-prompt. */
  async function changesSince(version, language) {
    const all = await load(() => adapter.list());
    const from = version == null ? 0 : (all.find((s) => s.version === String(version))?.seq ?? 0);
    const out = [];
    for (const s of all.filter((x) => x.seq > from && x.material && !x.legacy)) {
      const v = await verified(s, resolve(s, language).lang);
      out.push({ version: v.version, publishedAt: v.publishedAt, language: v.language, changeSummary: v.document.changeSummary });
    }
    return out;
  }

  /** The exact notice a consent record cites (s.6(10)): its hash must equal the record's noticeHash. */
  async function proofFor(record) {
    const v = await get(record?.noticeVersion, record?.language);
    const legacyHash = v.legacy ? (await adapter.get(v.version))?.variants?.[v.language]?.legacyHash : undefined;
    if (v.language !== normaliseLanguage(record.language) || (v.hash !== record.noticeHash && legacyHash !== record.noticeHash)) {
      await alertSink.raise("notice-tampered", { version: v.version, language: v.language, reason: "consent_hash_mismatch", at: clockSource.now().toISOString() });
      throw new NoticeError(500, "notice_integrity", "the notice text does not match the hash the consent record holds");
    }
    return v;
  }

  /**
   * Release check (R02, R08, R10): the current notice against the registers and contactSource now. `missing`: in the
   * registers but not the notice; `stale`: in the notice but no longer in the registers.
   */
  async function checkCoverage() {
    const problems = [];
    let doc = null;
    let docProvisional = false;
    try { const c = await current(fallback); doc = c.document; docProvisional = c.provisional; } catch (e) { problems.push(`no notice: ${e.code ?? "error"}`); }
    // A provisional notice is compared with the registers as published: a period still TBD is not a new gap.
    const facts = await registerFacts(problems, { allowProvisional: docProvisional });
    const contact = await readContact(problems, doc?.language ?? fallback);
    if (doc) {
      const want = new Set(factKeys(facts, { named }));
      const have = new Set(factKeys(doc, { named }));
      for (const k of want) if (!have.has(k)) problems.push(`missing ${k}`);
      for (const k of have) if (!want.has(k)) problems.push(`stale ${k}`);
      if (canonicalJson(doc.contact) !== canonicalJson(contact)) problems.push("stale contact: contactSource has changed");
    }
    return { ok: problems.length === 0, version: doc?.version ?? null, problems, provisional: docProvisional };
  }

  async function versions() {
    return (await load(() => adapter.list())).map((s) => ({ version: s.version, publishedAt: s.publishedAt, material: s.material,
      languages: Object.keys(s.variants), provisional: s.provisional === true, legacy: s.legacy === true }));
  }

  return { current, get, markShown, publish, importVersion, sendNotice, changesSince, proofFor, checkCoverage, versions };
}
