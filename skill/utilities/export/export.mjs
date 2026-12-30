// Reference utility for DPDP control 19 Provide Downloadable Data (../../controls/19-downloadable-data.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (dataInventory, purposeRegister, requestRegister, auditRecorder, ...). Comments cite the control's R-IDs.

import { createHash, randomBytes, randomUUID } from "node:crypto";

// ---- 1. Constants ---------------------------------------------------------------------------------------------

/** D1: everything the person can be linked to, or only data on consent or s.7(a) (the s.11 scope). */
export const SCOPES = Object.freeze(["all", "consent-and-s7a"]);
/** Labels for data still held (R10). A reader returns one per record; `active` when it says nothing. */
export const RECORD_STATUSES = Object.freeze(["active", "restricted", "soft_deleted", "retained", "legal_hold"]);
/**
 * Field names never exported, even when the inventory lists them (R05). Tested by `isSecretField` against the column
 * part of a name (after the last "."), split into words (`passwordHash` -> `password_hash`), so `sessions.created_at`,
 * `passport_number` and `hashtag` are exported and `password_hash`, `sessions.token` and `apiKey` are not.
 */
export const SECRET_FIELD_PATTERN =
  /(?:^|_)(?:password|passwd|passphrase|pwd|hash|hashed|salt|otp|token|secret|api_?key|totp|mfa|recovery_codes?|nonce|cookie|session_(?:id|token|key|secret))(?:_|$)/;
/** A spreadsheet cell starting with one of these runs as a formula (R12, see 10). */
export const FORMULA_START = /^[=+\-@\t\r]/;
export const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
/** Download link token: 32 random bytes, base64url (43 characters, all ASCII, so 43 bytes). */
export const TOKEN_BYTES = 32;
const TOKEN_LENGTH = 43;
/** D4: async links expire within 24 h (policy). */
export const MAX_LINK_TTL_MINUTES = 24 * 60;
/** The contactSource.current() shape (20): `{ role, name, email, phone?, address?, isDpo }`. Only these are copied. */
export const CONTACT_FIELDS = Object.freeze(["role", "name", "email", "phone", "address", "isDpo"]);
/** identityVerifier strength for R03, and the 31 D4 level of an access request: the same step-up counts for both. */
export const STEP_UP = "step-up";
/** Default channel of the 31 row this utility opens for a self-service download: in 31's default `INTAKE_CHANNELS`. */
export const SELF_SERVICE_CHANNEL = "self-service";
/** What a withheld sealed value is replaced by in the file; the manifest lists each withheld field (`withheld`). */
export const WITHHELD = Object.freeze({ withheld: "reviewer-only" });

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class ExportError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "ExportError";
    this.status = status;
    this.code = code;
  }
}

/** Map any error to `{ status, body }`. A 4xx or 503 with a code passes through; anything else is 500 with no details. */
export function toHttp(error) {
  if (error instanceof ExportError) return { status: error.status, body: { error: error.code, message: error.message } };
  if (Number.isInteger(error?.status) && ((error.status >= 400 && error.status < 500) || (error.status === 503 && error.code)))
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The file could not be prepared. Please try again or contact us." } };
}

const fail = (code, message) => new ExportError(500, code, message);

// ---- 3. Cell and value rules ----------------------------------------------------------------------------------

/** Text for one spreadsheet cell; formula starts are neutralised with a leading apostrophe (R12). Idempotent. */
export function neutraliseCell(value) {
  if (value === null || value === undefined) return "";
  const s = typeof value === "string" ? value : String(value);
  return FORMULA_START.test(s) ? `'${s}` : s;
}

/** RFC 4180 CSV with a UTF-8 BOM (so Excel reads Indic scripts) and neutralised cells. */
export function toCsv(rows) {
  const cell = (v) => {
    const s = neutraliseCell(v);
    return /[",\r\n]|^\s|\s$/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return "\uFEFF" + rows.map((r) => r.map(cell).join(",")).join("\r\n") + "\r\n";
}

/**
 * The kit's own sealed format, `v1:<base64url>` (18's correction history and pending values). 18 R11 makes those
 * values reviewer-only, so 19 withholds them (WITHHELD, listed in `manifest.withheld`) instead of decrypting them.
 */
export function isSealedValue(value) {
  return typeof value === "string" && /^v1:[A-Za-z0-9_-]{16,}$/.test(value);
}

/** Default ciphertext check (R11): binary, the kit's sealed `v1:` format, or one unbroken run of 40+ base64 characters. */
export function looksLikeCiphertext(value) {
  if (value instanceof Uint8Array) return true;
  return typeof value === "string" && (isSealedValue(value) || /^[A-Za-z0-9+/]{40,}={0,2}$/.test(value));
}

/** true when the field (or a key inside a JSON value) names a secret (R05); see SECRET_FIELD_PATTERN. */
export function isSecretField(field) {
  const column = String(field).split(".").at(-1);
  const words = column.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().replace(/[^a-z0-9]+/g, "_");
  return SECRET_FIELD_PATTERN.test(words);
}

/** Fields that may leave the system: inventory fields minus secrets and team exclusions (R05). */
export function exportableFields(fields, exclude = []) {
  return [...new Set(fields)].filter((f) => !isSecretField(f) && !exclude.includes(f));
}

/**
 * A JSON value with every secret-named key removed (R05: a blob column can hold a password hash) and every
 * sealed `v1:` value withheld (18 R11: 18 keeps sealed values inside JSON, e.g. a pending request's changes), at any depth.
 */
function withoutSecrets(v, onSealed = () => {}) {
  if (isSealedValue(v)) { onSealed(); return WITHHELD; }
  if (Array.isArray(v)) return v.map((x) => withoutSecrets(x, onSealed));
  if (v && typeof v === "object" && !(v instanceof Date) && !(v instanceof Uint8Array))
    return Object.fromEntries(Object.entries(v).filter(([k]) => !isSecretField(k)).map(([k, x]) => [k, withoutSecrets(x, onSealed)]));
  return v;
}

function exportValue(value, { store, field, dateOnly, isCiphertext, withheld }) {
  if (value === null || value === undefined) return null;
  if (isSealedValue(value)) { withheld.add(`${store}.${field}`); return WITHHELD; }                // 18 R11: reviewer-only
  if (isCiphertext && isCiphertext(value)) throw fail("ciphertext_in_export", `${store}.${field} looks encrypted: read it through the data layer`);
  if (dateOnly) {                                                                                       // R13
    if (value instanceof Date) throw fail("date_only_as_date", `${store}.${field} is date-only: have the driver return it as YYYY-MM-DD text`);
    if (typeof value !== "string" || !DATE_ONLY.test(value)) throw fail("date_only_format", `${store}.${field} must be YYYY-MM-DD`);
    return value;
  }
  if (value instanceof Date) return value.toISOString();
  if (typeof value === "string" && /^\s*[[{]/.test(value)) {                                           // JSON stored as text
    let parsed;
    try { parsed = JSON.parse(value); } catch { return value; }
    const clean = JSON.stringify(withoutSecrets(parsed, () => withheld.add(`${store}.${field}`)));
    return clean === JSON.stringify(parsed) ? value : clean;
  }
  if (["string", "number", "boolean"].includes(typeof value)) return value;
  return JSON.stringify(withoutSecrets(value, () => withheld.add(`${store}.${field}`)));
}

// ---- 4. The access summary (s.11(1)) --------------------------------------------------------------------------

const inScope = (scope) => (p) => scope === "all" || p.ground === "consent" || p.ground === "s.7(a)";

/**
 * Build the three parts for one person, plus the contact and a manifest of what was included.
 * Never returns omitted rows or counts of them: r.23(2) forbids telling the person a suppressed disclosure exists.
 */
export async function buildAccessSummary(deps, subjectId, options = {}) {
  const { dataInventory, purposeRegister, recipientRegister, disclosureLog, contactSource, storeReaders } = deps;
  const { scope = "all", dateOnlyFields = {}, excludeFields = {}, ciphertextCheck = looksLikeCiphertext,
    exportId = randomUUID(), generatedAt = new Date().toISOString(), readerContext } = options;
  if (!SCOPES.includes(scope)) throw new Error(`scope must be one of ${SCOPES.join(", ")} (D1)`);
  if (typeof subjectId !== "string" || !subjectId) throw new ExportError(401, "unauthenticated", "sign in first");
  const keep = inScope(scope);
  const purposeOk = (id) => { const p = purposeRegister.get(id); return p !== undefined && keep(p); };

  // Inventory rows in scope, grouped by store.
  const byStore = new Map();
  for (const row of dataInventory.list()) {
    const purposeIds = row.purposeIds.filter(purposeOk);
    if (!purposeIds.length) continue;
    if (!byStore.has(row.store.name)) byStore.set(row.store.name, []);
    byStore.get(row.store.name).push({ ...row, purposeIds });
  }

  // Part 1: personal data, read through an allow-list per store (R05, R10, R11, R13).
  const personalData = [];
  const withheld = new Set();
  for (const [store, rows] of byStore) {
    const fieldClasses = {};
    for (const r of rows) for (const f of exportableFields(r.fields, excludeFields[store])) fieldClasses[f] ??= r.class;
    const fields = Object.keys(fieldClasses);
    if (!fields.length) continue;
    if (!Object.hasOwn(storeReaders, store)) throw fail("reader_missing", `no reader for store ${store}: its data would be left out`);
    const read = (await storeReaders[store](subjectId, fields, readerContext)) ?? [];                  // 05: who reads, for which row
    const records = read.map((rec) => {
      const status = rec?.status ?? "active";
      if (!RECORD_STATUSES.includes(status)) throw fail("bad_status", `${store}: unknown record status`);
      const data = rec?.data ?? {};
      const values = {};
      for (const field of fields) {                                                                     // allow-list copy only
        if (!Object.hasOwn(data, field)) continue;
        values[field] = exportValue(data[field], { store, field, dateOnly: (dateOnlyFields[store] ?? []).includes(field),
          isCiphertext: ciphertextCheck, withheld });
      }
      return { status, values };
    });
    personalData.push({ store, fieldClasses, records });
  }

  // Part 2: processing activities per data class (R06).
  const processing = [];
  for (const [store, rows] of byStore)
    for (const r of rows)
      for (const purposeId of r.purposeIds) {
        const p = purposeRegister.get(purposeId);
        const operations = ["collect", "store", ...(p.recipients?.length ? ["share"] : []), ...(p.kind === "profiling" ? ["profile"] : [])];
        processing.push({ dataClass: r.class, store, purposeId, purpose: p.label ?? p.description, ground: p.ground,
          kind: p.kind, operations, retention: r.retentionClass });
      }

  // Part 3: who it was shared with (R07, R08, R09).
  const groups = new Map();
  for (const d of (await disclosureLog.forSubject(subjectId)) ?? []) {
    if (d.subjectId !== subjectId || d.lawfulRequest || d.suppressed) continue;                         // s.11(2), r.23(2)
    if (scope !== "all" && !purposeOk(d.purposeId)) continue;
    const rec = recipientRegister.get(d.recipientId);
    if (!rec) throw fail("recipient_unregistered", "a disclosure names a recipient missing from recipientRegister");
    const g = groups.get(rec.id) ?? { recipientId: rec.id, name: rec.name, role: rec.role, country: rec.country,
      dataClasses: new Set(), purposeIds: new Set(), firstAt: d.at, lastAt: d.at };
    for (const c of d.dataClasses ?? []) g.dataClasses.add(c);
    g.purposeIds.add(d.purposeId);
    if (d.at < g.firstAt) g.firstAt = d.at;
    if (d.at > g.lastAt) g.lastAt = d.at;
    groups.set(rec.id, g);
  }
  const sharedWith = [...groups.values()].map((g) => ({ ...g, dataClasses: [...g.dataClasses].sort(), purposeIds: [...g.purposeIds].sort() }));

  // Contact (R14, r.9).
  const raw = await contactSource.current();
  const contact = Object.fromEntries(CONTACT_FIELDS.filter((f) => raw?.[f] != null).map((f) => [f, raw[f]]));   // nothing else
  if (typeof contact.email !== "string" || !contact.email)
    throw fail("contact_missing", "contactSource returned no contact email; every reply carries the contact (r.9, see 20)");

  const manifest = {
    exportId, subjectId, generatedAt, scope,
    registerVersions: { dataInventory: dataInventory.version ?? null, purposeRegister: purposeRegister.version ?? null,
      recipientRegister: recipientRegister.version ?? null },
    personalData: personalData.map((p) => ({ store: p.store, fields: Object.keys(p.fieldClasses), records: p.records.length })),
    processingRows: processing.length,
    recipients: sharedWith.length,
    withheld: [...withheld].sort(),                       // sealed, reviewer-only values (18 R11): names, never values
  };
  return { personalData, processing, sharedWith, contact, manifest };
}

/** One sheet per part, plus the contact, as rows of neutralised text (D3 xlsx: feed these to your xlsx writer). */
export function toSheets(summary) {
  const rows = (header, body) => [header, ...body].map((r) => r.map(neutraliseCell));
  return {
    "Your data": rows(["Store", "Record", "Status", "Data class", "Field", "Value"], summary.personalData.flatMap((p) =>
      p.records.flatMap((rec, i) => Object.entries(rec.values).map(([f, v]) => [p.store, i + 1, rec.status, p.fieldClasses[f], f, v])))),
    "How it is used": rows(["Data class", "Store", "Purpose", "Purpose ID", "Ground", "Kind", "Operations", "Retention"],
      summary.processing.map((x) => [x.dataClass, x.store, x.purpose, x.purposeId, x.ground, x.kind, x.operations.join(", "), x.retention])),
    "Shared with": rows(["Recipient", "Role", "Country", "Data classes", "Purposes", "First shared", "Last shared"],
      summary.sharedWith.map((x) => [x.name, x.role, x.country, x.dataClasses.join(", "), x.purposeIds.join(", "), x.firstAt, x.lastAt])),
    Contact: rows(["Contact", "Value"], Object.entries(summary.contact)),
  };
}

/** Default renderer: machine-readable JSON with every part, the contact and the manifest (D3). */
export function renderJson(summary) {
  const { personalData, processing, sharedWith, contact, manifest } = summary;
  const doc = { format: "dpdp-access-summary", version: 1, generatedAt: manifest.generatedAt, contact, personalData, processing, sharedWith, manifest };
  return { bytes: Buffer.from(JSON.stringify(doc, null, 2), "utf8"), contentType: "application/json; charset=utf-8", extension: "json" };
}

// ---- 4b. A reader for a store that holds many tables ----------------------------------------------------------

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

/**
 * One `storeReaders` entry for a store with several tables (one SQLite file, one Postgres schema). The inventory lists
 * that store's fields as `table.column`. `tables` maps each table to the column holding the person's id, or `null` for
 * a table not keyed by person (it is read for nobody). `select(table, columns, subjectColumn, subjectId)` returns that
 * person's rows as plain objects; table and column names are checked identifiers, quote them in your SQL. `status(table,
 * row)` labels a record (R10, default "active"). A field naming a table missing from `tables` fails the export, so no
 * table is left out silently.
 */
export function multiTableReader({ tables, select, status }) {
  if (!tables || typeof tables !== "object") throw new Error("multiTableReader needs tables: { [table]: subjectColumn | null }");
  if (typeof select !== "function") throw new Error("multiTableReader needs select(table, columns, subjectColumn, subjectId)");
  for (const [t, c] of Object.entries(tables))
    if (!IDENT.test(t) || (c !== null && !IDENT.test(c))) throw new Error(`multiTableReader: ${t} is not a plain table and column name`);
  return async (subjectId, fields) => {
    const byTable = new Map();
    for (const f of fields) {
      const [table, column, extra] = f.split(".");
      if (!column || extra !== undefined || !IDENT.test(column)) throw fail("bad_field", `${f}: name multi-table fields table.column`);
      if (!Object.hasOwn(tables, table)) throw fail("table_unmapped", `${table} has no subject column in multiTableReader: its data would be left out`);
      if (tables[table] === null) continue;
      if (!byTable.has(table)) byTable.set(table, []);
      byTable.get(table).push(column);
    }
    const out = [];
    for (const [table, columns] of byTable)
      for (const row of (await select(table, columns, tables[table], subjectId)) ?? [])
        out.push({ status: status ? status(table, row) : "active",
          data: Object.fromEntries(columns.filter((c) => Object.hasOwn(row, c)).map((c) => [`${table}.${c}`, row[c]])) });
    return out;
  };
}

// ---- 5. Link and file storage (D4 async) ----------------------------------------------------------------------

export const hashToken = (token) => createHash("sha256").update(token).digest("hex");

/** In-memory link store: the readable reference. `take` must remove and return in one step (single use). */
export function createMemoryLinkStore() {
  const links = new Map();
  return {
    insert: async (link) => { links.set(link.tokenHash, { ...link }); },
    take: async (tokenHash) => { const l = links.get(tokenHash) ?? null; links.delete(tokenHash); return l; },
    takeExpired: async (at) => {
      const out = [...links.values()].filter((l) => l.expiresAt <= at);
      for (const l of out) links.delete(l.tokenHash);
      return out;
    },
    size: () => links.size,
  };
}

/** In-memory file store. Production: private storage, encrypted at rest (see 42), never public (see 44). */
export function createMemoryFileStore() {
  const files = new Map();
  return {
    put: async (exportId, file) => { files.set(exportId, file); },
    get: async (exportId) => files.get(exportId) ?? null,
    delete: async (exportId) => { files.delete(exportId); },
    has: (exportId) => files.has(exportId),
    size: () => files.size,
  };
}

// ---- 6. The download flow -------------------------------------------------------------------------------------

const NO_STORE = Object.freeze({ "Cache-Control": "no-store" });

/**
 * @param {object} deps  bindings from .dpdp-kit/project-bindings.md, plus `storeReaders`, and for D4 link delivery
 *                       `linkStore` and `fileStore`
 * @param {object} options  purposeId (required), permission, ratePolicy, scope, delivery, linkTtlMinutes,
 *                          registerDown, render, dateOnlyFields, excludeFields, ciphertextCheck
 */
export function createAccessExport(deps, options = {}) {
  const { identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
    purposeRegister, linkStore, fileStore, idFactory = randomUUID } = deps;
  for (const name of ["identityVerifier", "authorizationGuard", "rateLimiter", "requestRegister", "auditRecorder", "clockSource",
    "dataInventory", "purposeRegister", "recipientRegister", "disclosureLog", "contactSource", "storeReaders"])
    if (!deps[name]) throw new Error(`accessExport needs ${name}`);
  const { purposeId, permission = "personal-data:export", ratePolicy = "rights-request", scope = "all", delivery = "sync",
    linkTtlMinutes = 60, registerDown = "refuse", render = renderJson, dateOnlyFields, excludeFields, ciphertextCheck,
    channel = SELF_SERVICE_CHANNEL } = options;
  if (typeof channel !== "string" || !/^[a-z][a-z0-9_-]{0,31}$/.test(channel)) throw new Error("options.channel must be one of 31's D3 intake channels");
  if (!purposeId || !purposeRegister.get(purposeId)) throw new Error("options.purposeId must be a purposeRegister id (the rights-request purpose)");
  if (!["sync", "link"].includes(delivery)) throw new Error("delivery must be sync or link (D4)");
  if (delivery === "link" && (!linkStore || !fileStore)) throw new Error("link delivery needs linkStore and fileStore");
  if (!Number.isInteger(linkTtlMinutes) || linkTtlMinutes < 1 || linkTtlMinutes > MAX_LINK_TTL_MINUTES)
    throw new Error(`linkTtlMinutes must be 1 to ${MAX_LINK_TTL_MINUTES} (D4)`);
  if (!["refuse", "backfill"].includes(registerDown)) throw new Error("registerDown must be refuse or backfill (D6)");
  if (registerDown === "backfill" && !alertSink) throw new Error("registerDown backfill needs alertSink to report each gap");

  const traceOf = (s) => Object.fromEntries(["requestId", "sourceAddress"].filter((f) => s[f] != null).map((f) => [f, s[f]]));
  const quietly = async (fn) => { try { await fn(); } catch { /* the original failure is what the caller sees */ } };

  async function run(session, subjectId, routedRequestId, proof) {
    if (!session?.actorId) throw new ExportError(401, "unauthenticated", "sign in first");
    const trace = traceOf(session);
    const decision = await authorizationGuard.require({ id: session.actorId, type: session.actorType }, permission, subjectId, trace); // R02
    const actorType = decision?.actorType ?? session.actorType;
    if (!routedRequestId) {                                                                             // R04: the endpoint's limit
      const r = await rateLimiter.consume(ratePolicy, session.actorId);                                 // a thrown 429 also refuses
      if (r?.allowed === false) throw new ExportError(429, "rate_limited", "too many requests; try again later");
    }
    // R03: a recent step-up of whoever is signed in (the person, or staff for a routed request). The session, and the
    // step-up proof the route collected (a password or code), are passed to identityVerifier and never stored.
    const check = await identityVerifier.verify({ subjectId: session.actorId, strength: STEP_UP, session,
      ...(proof !== undefined ? { proof } : {}) });
    if (check?.verified !== true || (check.subjectId ?? session.actorId) !== session.actorId)
      throw new ExportError(401, "step_up_required", "confirm it is you before downloading");

    const actorCtx = { actorId: session.actorId, actorType, ...trace };                                // carried into 31's own events
    let requestId = routedRequestId ?? null;                                                            // R16, R17
    let backfill = false;
    try {
      if (requestId) await requestRegister.update(requestId, { status: "in_progress" }, actorCtx);
      else requestId = await requestRegister.open({ type: "access", subjectId, channel }, actorCtx,
        { verified: { method: STEP_UP, ...(typeof check.ref === "string" ? { ref: check.ref } : {}) } });   // 31 R08: the step-up just made
    } catch (error) {
      // 31 refused the call (a closed row, an unknown channel, an unverified row): that answer is the reply, not D6.
      if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500) throw error;
      if (registerDown === "refuse")
        throw new ExportError(503, "register_unavailable", "we cannot record your request right now; please use the rights desk or try later");
      backfill = true;
    }
    const exportId = String(idFactory());
    if (backfill) await alertSink.raise("request-register-gap", { exportId, routedRequestId: routedRequestId ?? null });

    const linked = backfill && !routedRequestId ? null : requestId;                                    // the 31 row it serves
    const event = { eventType: "data.export", actorId: session.actorId, actorType, subjectId, resourceType: "access-request",
      resourceId: linked, ...(linked ? { rightsRequestId: linked } : {}), purposeId, exportManifestId: exportId, ...trace };
    let summary;
    let stored = false;
    let tokenHash = null;
    try {
      summary = await buildAccessSummary(deps, subjectId, { scope, dateOnlyFields, excludeFields, ciphertextCheck, exportId,
        generatedAt: clockSource.now().toISOString(),
        readerContext: Object.freeze({ ...actorCtx, purposeId, rightsRequestId: linked }) });   // a reader opens 05's sealed fields with it
      const file = await render(summary);
      const filename = `personal-data-${exportId}.${file.extension}`;                                   // no personal data
      let link = null;
      if (delivery === "link") {
        const token = randomBytes(TOKEN_BYTES).toString("base64url");
        const expiresAt = new Date(clockSource.now().getTime() + linkTtlMinutes * 60_000).toISOString();
        await fileStore.put(exportId, { ...file, filename });
        stored = true;
        tokenHash = hashToken(token);
        await linkStore.insert({ tokenHash, exportId, subjectId, expiresAt });
        link = { token, expiresAt };
      }
      const rowCount = summary.personalData.reduce((n, p) => n + p.records.length, 0);
      await auditRecorder.write({ ...event, outcome: "success", rowCount, subjectIds: [subjectId] }, { onFailure: "closed" }); // R18
      if (requestId && !backfill) await requestRegister.close(requestId, "fulfilled", {}, actorCtx);
      const result = { manifest: summary.manifest, backfill };
      if (link) return { ...result, status: 202, headers: { ...NO_STORE }, body: link };
      return { ...result, status: 200, body: file.bytes,
        headers: { ...NO_STORE, "Content-Type": file.contentType, "Content-Disposition": `attachment; filename="${filename}"` } };
    } catch (error) {
      if (tokenHash) await quietly(() => linkStore.take(tokenHash));
      if (stored) await quietly(() => fileStore.delete(exportId));
      if (requestId && !backfill) await quietly(() => requestRegister.update(requestId, { status: "on_hold" }, actorCtx)); // the desk follows up
      await quietly(() => auditRecorder.write({ ...event, outcome: "failure", failureCategory: "export_failed" }));
      throw error;
    }
  }

  return {
    /**
     * Self-service: the subject is the session's actorId, never a request parameter (R01, R02). `proof`: the step-up
     * the route collected (R03), passed to identityVerifier and never stored.
     */
    exportMine: (session, { proof } = {}) => run(session, session?.actorId, null, proof),
    /** A request routed from the desk (31): its requestId, a role that permits on-behalf export (R02, R16). */
    async exportFor(session, subjectId, requestId, { proof } = {}) {
      if (typeof subjectId !== "string" || !subjectId || typeof requestId !== "string" || !requestId)
        throw new ExportError(400, "routed_request_needed", "an on-behalf export needs the desk's requestId");
      return run(session, subjectId, requestId, proof);
    },
    /** D4 async: single use; expired, reused, wrong person or malformed all give the same 404 (R15). */
    async redeem(session, token) {
      const gone = new ExportError(404, "not_found", "this link has expired or was already used");
      if (delivery !== "link" || typeof token !== "string" || Buffer.byteLength(token, "utf8") !== TOKEN_LENGTH) throw gone;
      const link = await linkStore.take(hashToken(token));
      if (!link) throw gone;
      const file = link.expiresAt > clockSource.now().toISOString() && session?.actorId === link.subjectId
        ? await fileStore.get(link.exportId) : null;
      await fileStore.delete(link.exportId);
      if (!file) throw gone;
      return { status: 200, body: file.bytes,
        headers: { ...NO_STORE, "Content-Type": file.contentType, "Content-Disposition": `attachment; filename="${file.filename}"` } };
    },
    /** Run on a schedule: deletes every expired link and its file (R15). */
    async purgeExpired() {
      if (delivery !== "link") return { purged: 0 };
      const expired = await linkStore.takeExpired(clockSource.now().toISOString());
      for (const l of expired) await fileStore.delete(l.exportId);
      return { purged: expired.length };
    },
  };
}
