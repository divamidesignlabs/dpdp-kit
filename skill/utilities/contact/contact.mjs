// Reference utility for control 20 (Show DPO Details): the `contactSource` binding that 01, 18, 19, 30 and 31 call.
// Plain JavaScript, Node 18+, no dependencies. Every external helper is passed in, named as in
// reference/conventions.md (adapter, authorizationGuard, auditRecorder, alertSink, clockSource, eventLogger,
// purposeRegister). Comments cite the control's requirement IDs (R01..R16).
//
// contactSource.current(language?) -> { role, name, email, phone?, address?, isDpo }: exactly the conventions shape,
// never empty (R04, R16). update() keeps an append-only history (R11); the render helpers give plain text and safe
// links only (R09, R10); checkReplies and findHardCoded back the template and grep checks (R03, R05).

// ---- 1. Constants -----------------------------------------------------------------------------------------------

/** The conventions shape of `contactSource.current()`. Nothing else leaves this utility (R16). */
export const CONTACT_FIELDS = Object.freeze(["role", "name", "email", "phone", "address", "isDpo"]);
/** Fields a D5 language may translate. Email and phone are the same in every language. */
export const TRANSLATABLE_FIELDS = Object.freeze(["role", "name", "address"]);
/** D3 default: role, name, business email and postal address. `role`, `name`, `email` are always required. */
export const DEFAULT_FIELDS = Object.freeze(["role", "name", "email", "address"]);
export const ALWAYS_REQUIRED = Object.freeze(["role", "name", "email"]);
/** 07 permission to change the contact or read its history. Add it to the catalogue with `event: null`. */
export const MANAGE_PERMISSION = "contact:manage";
export const RESOURCE_TYPE = "contact";
export const ALERTS = Object.freeze({ provisional: "contact-provisional" });
/** Links in the contact block: these schemes, or a same-site path for the desk link (R09). */
export const SAFE_SCHEMES = Object.freeze(["mailto:", "tel:", "https:"]);
/**
 * Consumer mailbox domains: an address there is a person's own, not a business contact (s.8(9), R07). The team can
 * replace the check with `emailDomains`, the business domains it owns.
 */
export const FREE_MAIL_DOMAINS = Object.freeze(["gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com",
  "hotmail.com", "outlook.com", "live.com", "msn.com", "rediffmail.com", "icloud.com", "me.com", "aol.com",
  "protonmail.com", "proton.me", "zohomail.in", "gmx.com", "mail.com"]);
/** Limits in UTF-8 bytes. */
export const LIMITS = Object.freeze({ role: 120, name: 120, email: 254, phone: 32, address: 400 });

const EMAIL = /^[A-Za-z0-9._%+-]{1,64}@([A-Za-z0-9-]+\.)+[A-Za-z]{2,63}$/;
const PHONE = /^\+?[0-9][0-9 ()-]{4,30}[0-9]$/;
const CONTROL = /[\u0000-\u0009\u000b-\u001f\u007f\u2028\u2029]/;      // line feed allowed (postal address lines)
const LANG = /^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$/;
const bytes = (s) => Buffer.byteLength(s, "utf8");
/** A placeholder the provisional fallback may carry for its postal address (D1 `TBD — owner`). */
const TBD = /^TBD(\s*[—–-]\s*\S.*)?$/;
/** Default life of `current()`'s cached read, in seconds; a saved change clears it at once. */
export const DEFAULT_CACHE_SECONDS = 30;
const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

// ---- 2. Errors --------------------------------------------------------------------------------------------------

export class ContactError extends Error {
  /** @param {number} status @param {string} code @param {string} message no contact values @param {string[]} [problems] */
  constructor(status, code, message, problems) {
    super(message);
    this.name = "ContactError";
    this.status = status;
    this.code = code;
    if (problems) this.problems = problems;
  }
}

/** Map an error to `{ status, body }`. 4xx keep their code (and `problems`); 503 and 500 say nothing about why. */
export function toHttp(error) {
  const s = error?.status;
  if (Number.isInteger(s) && s >= 400 && s < 500)
    return { status: s, body: { error: error.code ?? "refused", message: error.message, ...(error.problems ? { problems: error.problems } : {}) } };
  if (s === 503) return { status: 503, body: { error: "contact_store_unavailable", message: "The change could not be saved. Please try again." } };
  return { status: 500, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
}

// ---- 3. Validation (R07, R08, R12, R13) ---------------------------------------------------------------------------

function text(v, field, problems, { multiline = false } = {}) {
  if (typeof v !== "string" || !v.trim()) return undefined;
  const s = v.trim();
  if (CONTROL.test(s) || (!multiline && s.includes("\n"))) problems.push(`${field} has control characters`);
  else if (bytes(s) > LIMITS[field.split(".").pop()]) problems.push(`${field} is longer than ${LIMITS[field.split(".").pop()]} bytes`);
  return s;
}

/**
 * Check a contact and copy only the allowed fields: never spread the input (R12). Returns `{ record, problems }`;
 * `record` is `{ contact, translations, basedInIndia }`. Problems name fields, never values.
 * @param {unknown} input
 * `allowTbd` (the provisional fallback only): the address may be `TBD` / `TBD — owner`; it is then left off the record
 * and reported in `tbd`. A decided contact with a TBD address is refused.
 * @param {{ fields?: readonly string[], significantDataFiduciary?: boolean, emailDomains?: readonly string[] | null,
 *   languages?: readonly string[], defaultLanguage?: string, allowTbd?: boolean }} [options]
 */
export function validateContact(input, options = {}) {
  const { fields = DEFAULT_FIELDS, significantDataFiduciary = false, emailDomains = null, languages = ["en"], defaultLanguage = "en",
    allowTbd = false } = options;
  const problems = [];
  const tbd = [];
  if (!isPlain(input)) return { record: null, problems: ["contact is missing"], tbd };
  const c = {};
  for (const f of ["role", "name", "phone"]) { const v = text(input[f], f, problems); if (v !== undefined) c[f] = v; }
  const email = text(input.email, "email", problems);
  if (email !== undefined) c.email = email.toLowerCase();
  const address = text(input.address, "address", problems, { multiline: true });
  const addressTbd = address !== undefined && TBD.test(address);
  if (addressTbd) {
    if (allowTbd) tbd.push("address");
    else problems.push("address is TBD: a decided contact needs its real address (D3)");
  } else if (address !== undefined) c.address = address;
  for (const f of new Set([...ALWAYS_REQUIRED, ...fields])) if (c[f] === undefined && !(f === "address" && addressTbd)) problems.push(`${f} is required (D3)`);
  if (c.email !== undefined) {
    const domain = c.email.split("@")[1] ?? "";
    if (!EMAIL.test(c.email)) problems.push("email is not a valid address");
    else if (emailDomains ? !emailDomains.some((d) => domain === d || domain.endsWith(`.${d}`)) : FREE_MAIL_DOMAINS.includes(domain))
      problems.push("email is not a business mailbox (R07)");
  }
  if (c.phone !== undefined && !PHONE.test(c.phone)) problems.push("phone is not a phone number");
  if (typeof input.isDpo !== "boolean") problems.push("isDpo must be true or false");
  c.isDpo = input.isDpo === true;
  const basedInIndia = typeof input.basedInIndia === "boolean" ? input.basedInIndia : null;
  if (significantDataFiduciary && (!c.isDpo || basedInIndia !== true))                                   // R08, s.10(2)(a)
    problems.push("a Significant Data Fiduciary publishes its DPO, based in India (isDpo and basedInIndia)");
  const translations = {};
  const given = input.translations === undefined ? {} : input.translations;
  if (!isPlain(given)) problems.push("translations must be an object keyed by language");
  else {
    for (const lang of Object.keys(given)) if (!languages.includes(lang) || lang === defaultLanguage) problems.push(`translations.${lang} is not a D5 language`);
    for (const lang of languages.filter((l) => l !== defaultLanguage)) {                                  // R13
      const t = isPlain(given[lang]) ? given[lang] : {};
      const out = {};
      for (const f of TRANSLATABLE_FIELDS) {
        const v = text(t[f], `translations.${lang}.${f}`, problems, { multiline: f === "address" });
        if (v !== undefined) out[f] = v;
      }
      if (out.role === undefined) problems.push(`translations.${lang}.role is required (D5)`);
      translations[lang] = out;
    }
  }
  return { record: problems.length ? null : { contact: pick(c), translations, basedInIndia }, problems, tbd };
}

/** The conventions shape only, in CONTACT_FIELDS order, optional fields left off when absent (R16). */
function pick(c) {
  return Object.freeze(Object.fromEntries(CONTACT_FIELDS.filter((f) => c[f] !== undefined && c[f] !== null).map((f) => [f, c[f]])));
}

// ---- 4. Rendering (R09, R10) --------------------------------------------------------------------------------------

export function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]);
}

/** The href if it is `mailto:`, `tel:`, a valid `https:` URL or a same-site path; otherwise null (render as text). */
export function safeHref(href) {
  if (typeof href !== "string" || href !== href.trim() || /[\s\u0000-\u001f\u007f\\]/.test(href)) return null;
  if (href.startsWith("/") && !href.startsWith("//")) return href;
  const scheme = SAFE_SCHEMES.find((s) => href.toLowerCase().startsWith(s));
  if (!scheme) return null;
  if (scheme === "https:") { try { return new URL(href).protocol === "https:" ? href : null; } catch { return null; } }
  return href.length > scheme.length ? href : null;
}

/** `mailto:` and `tel:` links for a contact; a value that cannot make a safe link gives none. */
export function contactLinks(contact) {
  const links = {};
  if (typeof contact?.email === "string" && EMAIL.test(contact.email)) links.email = `mailto:${contact.email}`;
  if (typeof contact?.phone === "string" && PHONE.test(contact.phone)) links.phone = `tel:${contact.phone.replace(/[ ()-]/g, "")}`;
  return links;
}

const LABELS = Object.freeze({ heading: "Privacy and grievance contact", dpo: "Data Protection Officer", email: "Email", phone: "Phone",
  address: "Address", desk: "Make a request or raise a grievance" });

/**
 * The contact block as HTML: every value escaped, links only from contactLinks / safeHref, the desk link beside it
 * (R09, R10). `labels` translate the fixed words (D5).
 * @param {{ role: string, name: string, email: string, phone?: string, address?: string, isDpo: boolean }} contact
 * @param {{ deskHref: string, labels?: Partial<typeof LABELS> }} options  an unsafe deskHref renders as text
 */
export function renderContactHtml(contact, options) {
  const L = { ...LABELS, ...(options?.labels ?? {}) };
  if (typeof options?.deskHref !== "string") throw new ContactError(500, "desk_link_missing", "renderContactHtml needs deskHref: the block sits beside the desk link (R10)");
  const desk = safeHref(options.deskHref);
  const links = contactLinks(contact);
  const link = (href, label) => (href ? `<a href="${escapeHtml(href)}">${escapeHtml(label)}</a>` : escapeHtml(label));
  const lines = [`<h2>${escapeHtml(L.heading)}</h2>`, `<p>${escapeHtml(contact.role)}${contact.isDpo && contact.role !== L.dpo ? ` (${escapeHtml(L.dpo)})` : ""}</p>`];
  if (contact.name && contact.name !== contact.role) lines.push(`<p>${escapeHtml(contact.name)}</p>`);
  lines.push(`<p>${escapeHtml(L.email)}: ${link(links.email, contact.email)}</p>`);
  if (contact.phone) lines.push(`<p>${escapeHtml(L.phone)}: ${link(links.phone, contact.phone)}</p>`);
  if (contact.address) lines.push(`<p>${escapeHtml(L.address)}: ${escapeHtml(contact.address).replace(/\n/g, "<br>")}</p>`);
  lines.push(`<p>${link(desk, L.desk)}</p>`);
  return `<section class="dpdp-contact" aria-label="${escapeHtml(L.heading)}">${lines.join("")}</section>`;
}

/** The contact block as plain text, for email, SMS and in-app replies (R05). */
export function renderContactText(contact, options = {}) {
  const L = { ...LABELS, ...(options.labels ?? {}) };
  return [`${L.heading}: ${contact.role}${contact.isDpo && contact.role !== L.dpo ? ` (${L.dpo})` : ""}`,
    contact.name && contact.name !== contact.role ? contact.name : null, `${L.email}: ${contact.email}`,
    contact.phone ? `${L.phone}: ${contact.phone}` : null, contact.address ? `${L.address}: ${contact.address}` : null,
    options.deskHref ? `${L.desk}: ${options.deskHref}` : null].filter(Boolean).join("\n");
}

// ---- 5. Checks for templates and code (R03, R05) -------------------------------------------------------------------

/**
 * Render every kind x outcome (and any extra case, such as 30's breach template) and report each output that lacks
 * the contact's email or role. `render(kind, outcome, { contact })` is the host's template call.
 */
export async function checkReplies(render, { kinds, outcomes, contact }) {
  if (!kinds?.length || !outcomes?.length) throw new ContactError(500, "no_cases", "checkReplies needs kinds and outcomes");
  const missing = [];
  for (const kind of kinds) for (const outcome of outcomes) {
    let out;
    try { out = String(await render(kind, outcome, { contact })); } catch { missing.push({ kind, outcome, why: "render failed" }); continue; }
    const has = (v) => out.includes(v) || out.includes(escapeHtml(v));
    if (!has(contact.email) || !has(contact.role)) missing.push({ kind, outcome, why: "no contact" });
  }
  return { ok: missing.length === 0, missing };
}

/** Paths whose text holds a contact email literal, outside the allowed paths (the contactSource seed or config). */
export function findHardCoded(files, emails, { allow = [] } = {}) {
  const needles = emails.map((e) => e.toLowerCase());
  return Object.entries(files).filter(([path, body]) => !allow.includes(path) && needles.some((n) => String(body).toLowerCase().includes(n)))
    .map(([path]) => path).sort();
}

// ---- 6. Storage adapter (R11) ---------------------------------------------------------------------------------------

/**
 * In-memory reference adapter: append-only versions, one transaction at a time (like one database connection), and
 * every read or write refused outside the open transaction, so a call that would deadlock a single-connection
 * SQLite adapter fails here instead.
 */
export function createMemoryAdapter() {
  let rows = [];
  let down = false;
  let open = null;
  let queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated contact store failure");
    if (!open || tx !== open) throw new Error("contact adapter used outside its open transaction: pass tx");
  };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        if (down) throw new Error("simulated contact store failure");
        const snapshot = rows.slice();
        open = {};
        try { return await work(open); } catch (e) { rows = snapshot; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async latest(tx) { use(tx); return rows.at(-1) ?? null; },
    async list(tx) { use(tx); return rows.slice(); },
    async append(tx, row) {
      use(tx);
      if (rows.some((r) => r.version === row.version)) throw new Error("version already exists");
      rows.push(Object.freeze(structuredClone(row)));
    },
    /** Test-only: change the stored latest row as someone with database access would. */
    _tamper(change) { const copy = structuredClone(rows.at(-1)); change(copy); rows = [...rows.slice(0, -1), Object.freeze(copy)]; },
    _setDown(value) { down = value; },
  };
}

// ---- 7. contactSource -------------------------------------------------------------------------------------------------

/**
 * @param {object} deps adapter, authorizationGuard, auditRecorder, alertSink, clockSource, eventLogger, purposeRegister?
 * @param {object} options fallback (required), purposeId (required), fields?, languages?, defaultLanguage?,
 *   significantDataFiduciary?, emailDomains?
 */
export function createContactSource(deps, options) {
  const { adapter, authorizationGuard, auditRecorder, alertSink, clockSource, eventLogger, purposeRegister } = deps ?? {};
  for (const [n, v] of Object.entries({ adapter, authorizationGuard, auditRecorder, alertSink, clockSource, eventLogger }))
    if (!v) throw new Error(`contactSource needs ${n}`);
  const { fallback, purposeId, fields = DEFAULT_FIELDS, languages = ["en"], defaultLanguage = "en", significantDataFiduciary = false,
    emailDomains = null, cacheSeconds = DEFAULT_CACHE_SECONDS } = options ?? {};
  if (!Number.isInteger(cacheSeconds) || cacheSeconds < 0 || cacheSeconds > 3600) throw new Error("options.cacheSeconds must be 0 to 3600");
  if (typeof purposeId !== "string" || !purposeId) throw new Error("contactSource needs options.purposeId (purposeRegister id for config.change)");
  if (purposeRegister && !purposeRegister.get(purposeId)) throw new Error(`purposeId "${purposeId}" is not in purposeRegister`);
  if (typeof significantDataFiduciary !== "boolean") throw new Error("options.significantDataFiduciary must be true or false (notified by the government, s.10)");
  if (!languages.includes(defaultLanguage) || !languages.every((l) => LANG.test(l))) throw new Error("options.languages must be language tags and include defaultLanguage (D5)");
  for (const f of fields) if (!CONTACT_FIELDS.includes(f) || f === "isDpo") throw new Error(`options.fields: unknown field "${f}" (D3)`);
  const rules = { fields, significantDataFiduciary, emailDomains, languages, defaultLanguage };
  // R04: the fiduciary-level fallback from configuration. It must pass every rule, or the app does not start; only its
  // postal address may still be `TBD` (left off what is published, which stays provisional with its alert).
  const fb = validateContact(fallback, { ...rules, allowTbd: true });
  if (!fb.record) throw new Error(`options.fallback is not a valid contact: ${fb.problems.join("; ")}`);

  let provisional = true;
  let lastVersion = null;
  let lastChangedAt = null;
  // Reads: `adapter.readLatest()` when the adapter has one (a plain SELECT, no write transaction); otherwise one
  // transaction, cached for `cacheSeconds` and cleared by a saved change, so readers never queue a write lock per call.
  let cache = null;                                                                                          // { row, at }
  const read = () => (typeof adapter.readLatest === "function" ? adapter.readLatest() : adapter.transaction((tx) => adapter.latest(tx)));
  async function latest() {
    if (typeof adapter.readLatest === "function") return read();
    const t = clockSource.now().getTime();
    if (cache && t - cache.at < cacheSeconds * 1000) return cache.row;
    const row = await read();
    cache = { row, at: t };
    return row;
  }
  const ready = (async () => {                                                                                 // R14
    let row = null;
    try { row = await latest(); } catch { await eventLogger.warn("contact store unreadable at start; fallback shown", { reason: "store_unreadable" }); }
    provisional = !row;
    if (row) { lastVersion = row.version; lastChangedAt = row.changedAt; }
    else await alertSink.raise(ALERTS.provisional, { reason: "no decided contact (D1 TBD — owner): the fiduciary-level fallback is published",
      ...(fb.tbd.length ? { tbdFields: [...fb.tbd] } : {}) });
  })();

  const localise = (record, language) => {
    const t = language && language !== defaultLanguage ? record.translations?.[language] : null;
    return pick({ ...record.contact, ...(t ?? {}) });
  };

  /** R04, R13, R16: the published contact in the conventions shape; the fallback (with a warning) when none is usable. */
  async function current(language) {
    await ready;
    let row;
    try { row = await latest(); } catch {
      await eventLogger.warn("contactSource unreadable; fallback shown", { reason: "store_unreadable" });
      return localise(fb.record, language);
    }
    if (!row) {
      await eventLogger.warn("contactSource empty; fallback shown", { reason: "empty" });
      return localise(fb.record, language);
    }
    const check = validateContact({ ...row.contact, basedInIndia: row.basedInIndia, translations: row.translations }, rules);
    if (!check.record) {
      await eventLogger.warn("contactSource invalid; fallback shown", { reason: "invalid", problems: check.problems });
      return localise(fb.record, language);
    }
    provisional = false;
    return localise(check.record, language);
  }

  /** R11, R12: an authorised change, validated, stored as a new version with its config.change record in one transaction. */
  async function update(actor, input, ctx = {}) {
    await ready;
    const decision = await authorizationGuard.require(actor, MANAGE_PERMISSION, null, ctx);                 // before BEGIN (Rule 9)
    const { record, problems } = validateContact(input, rules);
    if (!record) throw new ContactError(400, "invalid_contact", "The contact was not saved: fix the listed fields.", problems);
    let out;
    try {
      out = await adapter.transaction(async (tx) => {
        const prev = await adapter.latest(tx);
        const flat = (r) => ({ ...r?.contact, basedInIndia: r?.basedInIndia ?? null,
          ...Object.fromEntries(Object.entries(r?.translations ?? {}).map(([l, t]) => [`translations.${l}`, JSON.stringify(t)])) });
        const a = flat(prev), b = flat(record);
        const changedFields = [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => a[k] !== b[k]).sort();
        if (prev && changedFields.length === 0) return { version: prev.version, changedAt: prev.changedAt, changedFields, saved: false };
        const row = { version: (prev?.version ?? 0) + 1, ...record, changedAt: clockSource.now().toISOString(), changedBy: decision.actorId, changedFields };
        await adapter.append(tx, row);
        await auditRecorder.write(tx, { eventType: "config.change", outcome: "success", actorId: decision.actorId, actorType: decision.actorType,
          resourceType: RESOURCE_TYPE, resourceId: `contact-v${row.version}`, changedFields, purposeId,
          requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null });           // field names only, no values
        return { version: row.version, changedAt: row.changedAt, changedFields, saved: true };
      });
    } catch (e) {
      if (Number.isInteger(e?.status) && e.status < 500) throw e;
      throw new ContactError(503, "contact_store_unavailable", "The contact was not changed: the store or the audit trail is unavailable.");
    }
    if (out.saved) { provisional = false; lastVersion = out.version; lastChangedAt = out.changedAt; cache = null; }
    // R15: copies that embed the contact (01's published notice) must be republished; replies read current() live.
    return { ...out, republish: out.saved ? ["notice"] : [] };
  }

  /** R11 evidence: every version, oldest first, with who changed what and when. */
  async function history(actor, ctx = {}) {
    await authorizationGuard.require(actor, MANAGE_PERMISSION, null, ctx);
    const rows = await adapter.transaction((tx) => adapter.list(tx));
    return rows.map((r) => ({ version: r.version, changedAt: r.changedAt, changedBy: r.changedBy, changedFields: [...r.changedFields],
      contact: pick(r.contact), translations: structuredClone(r.translations), basedInIndia: r.basedInIndia }));
  }

  async function status() {
    await ready;
    return { provisional, version: lastVersion, changedAt: lastChangedAt };
  }

  return Object.freeze({ current, update, history, status, get provisional() { return provisional; } });
}
