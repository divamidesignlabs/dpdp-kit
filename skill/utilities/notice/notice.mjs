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
export const PUBLISH_PERMISSION = "notice:publish";

const TAG = /^[a-z]{2,3}(?:-[a-z0-9]{2,8})*$/;
const isPlain = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const isTbd = (v) => typeof v === "string" && v.startsWith("TBD");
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
  for (const p of doc.purposes) {
    keys.push(`purpose:${p.id}:${p.ground}`);
    for (const d of p.data) {
      keys.push(`data:${p.id}:${d.classId}`);
      for (const r of d.retention) keys.push(`retention:${p.id}:${d.classId}:${r.retentionClass}`);
    }
    for (const r of p.recipients) keys.push(`recipient:${p.id}:${r.id}:${r.role}:${r.country}${named ? `:${r.label}` : ""}`);
  }
  for (const k of ROUTES) keys.push(`route:${k}:${doc.routes[k].href}`);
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
  const check = () => { if (down) throw new Error("simulated notice store failure"); };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        check();
        const snapshot = rows.slice();
        try { return await work({}); } catch (e) { rows = snapshot; throw e; }
      });
      queue = run.catch(() => {});
      return run;
    },
    latest: async () => { check(); return rows.at(-1) ?? null; },
    get: async (version) => { check(); return rows.find((r) => r.version === version) ?? null; },
    list: async () => { check(); return rows.slice(); },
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
  const { adapter, purposeRegister, recipientRegister, dataInventory, contactSource, authorizationGuard, auditRecorder,
    alertSink, clockSource, notifier } = deps ?? {};
  for (const [n, v] of Object.entries({ adapter, purposeRegister, recipientRegister, dataInventory, contactSource, authorizationGuard, auditRecorder, alertSink, clockSource }))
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
  if (!D5.includes(materialChange)) throw new Error("materialChange must be facts or any (D5)");
  const named = recipients === "named";
  const trace = (ctx) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => ctx?.[f] != null).map((f) => [f, ctx[f]]));

  /** Facts from the registers now (R02, R09). Unknown (TBD) data classes or retention classes cannot be published. */
  async function registerFacts(problems) {
    const purposes = [];
    for (const p of await purposeRegister.list()) {
      const data = [];
      for (const classId of p.dataClasses) {
        if (isTbd(classId)) { problems.push(`purpose ${p.id}: a data class is TBD`); continue; }
        const rcs = retention === "omit" ? [] : uniq((await dataInventory.byClass(classId)).map((r) => r.retentionClass));
        if (rcs.some(isTbd)) problems.push(`data class ${classId}: retention class is TBD`);
        data.push({ classId, retention: rcs.filter((rc) => !isTbd(rc)).map((retentionClass) => ({ retentionClass })) });
      }
      const recs = (await recipientRegister.list({ purposeIds: p.id }))
        .map((r) => ({ id: r.id, role: r.role, country: r.country, ...(named ? { label: r.name } : {}) }));
      purposes.push({ id: p.id, ground: p.ground, data, recipients: recs });
    }
    return { purposes, routes: Object.fromEntries(ROUTES.map((k) => [k, { href: links[k] }])) };
  }

  async function readContact(problems) {
    const c = await contactSource.current();
    const out = Object.fromEntries(CONTACT_FIELDS.filter((f) => c?.[f] != null).map((f) => [f, c[f]]));
    if (typeof out.email !== "string" || !out.email) problems.push("contactSource.current() has no email (see 20)");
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
    for (const f of facts.purposes) {
      const pt = own(map("purposes"), f.id) ? map("purposes")[f.id] : {};
      out.purposes.push({
        id: f.id, ground: f.ground, purpose: text(pt?.purpose, `purposes.${f.id}.purpose`), uses: text(pt?.uses, `purposes.${f.id}.uses`),
        data: f.data.map((d) => ({
          classId: d.classId, label: text(own(map("dataClasses"), d.classId) ? map("dataClasses")[d.classId] : null, `dataClasses.${d.classId}`),
          retention: d.retention.map((r) => ({ retentionClass: r.retentionClass,
            text: text(own(map("retention"), r.retentionClass) ? map("retention")[r.retentionClass] : null, `retention.${r.retentionClass}`) })),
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
  async function verified(stored, lang) {
    const v = stored.variants?.[lang];
    const ok = v && v.document?.version === stored.version && v.document?.language === lang && hashDocument(v.document) === v.hash;
    if (!ok) {
      await alertSink.raise("notice-tampered", { version: stored.version, language: lang, at: clockSource.now().toISOString() });
      throw new NoticeError(500, "notice_integrity", "the stored privacy notice failed its integrity check");
    }
    return { version: stored.version, hash: v.hash, language: lang, publishedAt: stored.publishedAt, document: v.document };
  }

  /** The variant for a requested language: exact tag, then its primary subtag, then the fallback (D4, R13). */
  function resolve(stored, requested) {
    const tag = normaliseLanguage(requested);
    if (tag && stored.variants[tag]) return { lang: tag };
    const primary = tag?.split("-")[0];
    if (primary && stored.variants[primary]) return { lang: primary };
    return { lang: fallback, fallbackFrom: tag ?? undefined };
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
   * The notice.published event is written in the same transaction: no record, no version.
   */
  async function publish(actor, contents, ctx = {}) {
    const t = trace(ctx);
    const decision = await authorizationGuard.require(actor, PUBLISH_PERMISSION, undefined, t);      // 403, audited by the guard
    const actorId = decision?.actorId ?? (typeof actor === "string" ? actor : actor?.id);
    const actorType = decision?.actorType ?? (typeof actor === "object" ? actor?.type : undefined) ?? "staff";
    if (!isPlain(contents)) throw new NoticeError(400, "bad_content", "contents must map each language to its notice text");
    const problems = [];
    const variantLangs = uniq([...langs, ...Object.keys(contents).map(normaliseLanguage)]);
    if (variantLangs.includes(null)) problems.push("a content key is not a language tag");
    const facts = await registerFacts(problems);
    const contact = await readContact(problems);
    const byLang = Object.fromEntries(Object.entries(contents).map(([k, v]) => [normaliseLanguage(k), v]));
    const read = Object.fromEntries(variantLangs.filter(Boolean).map((l) => [l, readContent(l, byLang[l], facts, problems)]));
    if (problems.length) throw new NoticeError(400, "notice_incomplete", "the notice is missing required items", uniq(problems));

    return adapter.transaction(async (tx) => {
      const prev = await adapter.latest(tx);
      const seq = (prev?.seq ?? 0) + 1;
      const version = String(seq);
      const publishedAt = clockSource.now().toISOString();
      const variants = {};
      for (const [l, r] of Object.entries(read)) {
        const document = { version, language: l, publishedAt, fullNoticeHref: links.notice, ...r, contact };
        variants[l] = { document, hash: hashDocument(document) };
      }
      const prevDoc = prev ? (await verified(prev, fallback)).document : null;
      const material = !prevDoc || materialChange === "any" ||
        canonicalJson(factKeys(prevDoc, { named })) !== canonicalJson(factKeys(variants[fallback].document, { named }));   // D5
      const missingSummary = Object.keys(variants).filter((l) => prevDoc && material && !variants[l].document.changeSummary);
      if (missingSummary.length)                                                                       // R17
        throw new NoticeError(400, "change_summary_missing", "a material change needs a 'what changed' summary in every language",
          missingSummary.map((l) => `${l}: changeSummary is missing`));
      await adapter.insert(tx, { version, seq, publishedAt, material, publishedBy: actorId, variants });
      await auditRecorder.write(tx, {
        eventType: "notice.published", outcome: "success", actorId, actorType, resourceType: "notice", resourceId: version,
        purposeId: noticePurposeId, ...t,
      });
      return { version, publishedAt, material, hashes: Object.fromEntries(Object.entries(variants).map(([l, v]) => [l, v.hash])) };
    });
  }

  /**
   * Send the current notice to one person through notifier, which uses their preferredLanguage (R15, R16, R17, R24).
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
    for (const s of all.filter((x) => x.seq > from && x.material)) {
      const v = await verified(s, resolve(s, language).lang);
      out.push({ version: v.version, publishedAt: v.publishedAt, language: v.language, changeSummary: v.document.changeSummary });
    }
    return out;
  }

  /** The exact notice a consent record cites (s.6(10)): its hash must equal the record's noticeHash. */
  async function proofFor(record) {
    const v = await get(record?.noticeVersion, record?.language);
    if (v.language !== normaliseLanguage(record.language) || v.hash !== record.noticeHash) {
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
    const facts = await registerFacts(problems);
    const contact = await readContact(problems);
    let doc = null;
    try { doc = (await current(fallback)).document; } catch (e) { problems.push(`no notice: ${e.code ?? "error"}`); }
    if (doc) {
      const want = new Set(factKeys(facts, { named }));
      const have = new Set(factKeys(doc, { named }));
      for (const k of want) if (!have.has(k)) problems.push(`missing ${k}`);
      for (const k of have) if (!want.has(k)) problems.push(`stale ${k}`);
      if (canonicalJson(doc.contact) !== canonicalJson(contact)) problems.push("stale contact: contactSource has changed");
    }
    return { ok: problems.length === 0, version: doc?.version ?? null, problems };
  }

  async function versions() {
    return (await load(() => adapter.list())).map((s) => ({ version: s.version, publishedAt: s.publishedAt, material: s.material,
      languages: Object.keys(s.variants) }));
  }

  return { current, get, markShown, publish, sendNotice, changesSince, proofFor, checkCoverage, versions };
}
