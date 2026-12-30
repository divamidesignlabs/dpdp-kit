// Reference utility for control 28 Mask PII Outside Production (../../controls/28-mask-pii-non-prod.md).
// Plain JavaScript, Node 18+, no dependencies. Bindings are passed in (../../reference/conventions.md).
//
//   1. checkMaskingPlan / createMasker: mask rows from a plan that covers every dataInventory field (27), with a
//      keyed HMAC whose key is made per run and destroyed by close() (R04-R08). This is the row-level `maskingTool`
//      for a JavaScript refresh job; it runs inside the production boundary (R02 stays the host's job).
//   2. scanText / scanRows / sampleRows: the `piiScanner` checks for real-looking emails, mobiles, Aadhaar and PAN
//      numbers in data, fixtures and bug reports, and the D4 sample (R11, R12, R16).
//   3. createNonProdGuard: a start-up check that a non-production deployment does not name production endpoints or
//      keys, sends mail and SMS only to a sink, and holds real data only under a live, recorded D3 exception (R09,
//      R10, R14, R15).
//   4. runRefresh: masked rows go to staging, the D4 sample of the STAGED output is scanned, and only a clean scan
//      publishes it; a failed scan deletes the staging output and alerts (R12). createRefreshLog: one complete record
//      per masked refresh, approved by someone else with the approve permission, stored with its audit event in one
//      transaction (R03, R12, R13).

import { createHmac, randomBytes, randomInt, randomUUID } from "node:crypto";

// ---- Errors -----------------------------------------------------------------------------------------------------

export class MaskingError extends Error {
  constructor(status, code, message, problems = []) {
    super(message);
    this.name = "MaskingError";
    this.status = status;
    this.code = code;
    this.problems = problems;      // names and paths only, never values
  }
}

export function toHttp(error) {
  if (error instanceof MaskingError)
    return { status: error.status, body: { error: error.code, message: error.message, ...(error.problems.length ? { problems: error.problems } : {}) } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 600)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The request could not be completed." } };
}

// ---- 1. Masking plan and masker (R04-R08) -----------------------------------------------------------------------

/**
 * `keep` is for columns that hold no personal data. For a dataInventory field it needs the plan's reviewed reason,
 * `{ "rule": "keep", "nonPersonal": "<reason>" }`, and every kept value is scanned. `id` masks keys so joins and integer
 * types survive, keeping the fixed system ids in `PRESERVED_IDS` (and `{ "rule": "id", "preserve": [...] }`) as they
 * are; `shift` moves timestamps by one per-run number of days, the same for every row. `constant` writes one fixed
 * valid value (`{ "rule": "constant", "value": "..." }`) for a sensitive status column that is NOT NULL or has a CHECK
 * list; `json` keeps a JSON column valid and its structure, replacing every string leaf (and the values of `keys`).
 */
export const MASK_RULES = Object.freeze(["keep", "id", "shift", "name", "email", "phone", "birthDate", "pincode", "token", "null", "text", "file", "constant", "json"]);
/** Fixed system actor ids (13's `unattributed`, 12/14's `anonymous`) that `id` always keeps: 13's audit CHECKs tie them to an actor type. */
export const PRESERVED_IDS = Object.freeze(["unattributed", "anonymous"]);
/** `shift` moves every timestamp back by a whole number of days in this range, picked once per run. */
export const SHIFT_DAYS = Object.freeze({ min: 30, max: 395 });

/** D5 defaults: reserved names (RFC 2606, RFC 6761) and a phone prefix the scanner treats as synthetic. */
export const DEFAULT_SYNTHETIC = Object.freeze({
  emailDomain: "example.test",
  allowedEmailDomains: Object.freeze(["example.com", "example.net", "example.org", "example.test"]),
  reservedTlds: Object.freeze(["test", "example", "invalid", "localhost"]),
  phonePrefix: "99999",
  textPlaceholder: "[masked text]",
  filePlaceholder: "placeholders/sample.pdf",
});

const isPlainObject = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const shortText = (v, max = 200) => typeof v === "string" && v.trim() !== "" && Buffer.byteLength(v, "utf8") <= max;
const textList = (v, max) => Array.isArray(v) && v.length <= 50 && v.every((x) => shortText(x, max));
const OBJECT_ENTRIES = '{ rule: "keep", nonPersonal }, { rule: "id", preserve }, { rule: "constant", value } or { rule: "json", keys }';
/**
 * A plan entry is a rule name (not `constant`, which needs its value), `{ rule: "keep", nonPersonal: "<reason>" }`,
 * `{ rule: "id", preserve: ["<fixed id>"] }`, `{ rule: "constant", value }` or `{ rule: "json", keys?: ["<key>"] }`.
 * Anything else, a preserved id that a masked id could equal (digits, `id_...`) and a constant or preserved id the
 * scanner flags are `{ rule: undefined }`.
 */
function entryOf(e) {
  const base = { rule: undefined, nonPersonal: null, preserve: PRESERVED_IDS, value: undefined, keys: [] };
  if (typeof e === "string") return e === "constant" ? base : { ...base, rule: e };
  if (!isPlainObject(e)) return base;
  const only = (...names) => Object.keys(e).every((k) => k === "rule" || names.includes(k));
  const looksPersonal = (v) => scanDefault(String(v)).length > 0;
  if (e.rule === "keep" && only("nonPersonal") && shortText(e.nonPersonal)) return { ...base, rule: "keep", nonPersonal: e.nonPersonal };
  if (e.rule === "id" && only("preserve") && textList(e.preserve, 64)
    && e.preserve.every((v) => !/^\d+$/.test(v) && !v.startsWith("id_") && !looksPersonal(v)))
    return { ...base, rule: "id", preserve: [...new Set([...PRESERVED_IDS, ...e.preserve])] };
  if (e.rule === "constant" && only("value") && (typeof e.value === "boolean" || (typeof e.value === "number" && Number.isFinite(e.value))
    || shortText(e.value)) && !looksPersonal(e.value)) return { ...base, rule: "constant", value: e.value };
  if (e.rule === "json" && only("keys") && (e.keys === undefined || textList(e.keys, 200))) return { ...base, rule: "json", keys: e.keys ?? [] };
  return base;
}

/**
 * Every field of every dataInventory row must have a masking rule. `keep` on one needs `nonPersonal` with a reason:
 * 27's inventory has no marker for "identifies a person", so a reviewed reason in the plan is what decides, and the
 * masker scans every kept value (a hit stops the run). The plan is
 * `{ version, stores: { <store name>: { <field as written in dataInventory>: <rule> } } }`. It is checked here at run
 * time, so `JSON.parse(text)` goes in as it is.
 */
export function checkMaskingPlan(plan, dataInventory) {
  const problems = [];
  if (!isPlainObject(plan) || typeof plan.version !== "string" || !plan.version)
    problems.push("plan.version is required (the refresh record names it)");
  const stores = isPlainObject(plan) && isPlainObject(plan.stores) ? plan.stores : {};
  for (const [store, fields] of Object.entries(stores)) {
    if (!isPlainObject(fields)) { problems.push(`${store}: must be an object of field -> rule`); continue; }
    for (const [field, e] of Object.entries(fields))
      if (!MASK_RULES.includes(entryOf(e).rule))
        problems.push(`${store}.${field}: unknown rule ${typeof e === "string" ? `"${e}"` : `(an object is ${OBJECT_ENTRIES}, with valid values)`}`);
  }
  for (const row of dataInventory.list()) {
    for (const field of row.fields) {
      const fields = Object.hasOwn(stores, row.store.name) && isPlainObject(stores[row.store.name]) ? stores[row.store.name] : {};
      const e = Object.hasOwn(fields, field) ? entryOf(fields[field]) : undefined;
      if (e === undefined) problems.push(`${row.store.name}.${field}: personal field (${row.class}) has no masking rule`);
      else if (e.rule === "keep" && !e.nonPersonal)
        problems.push(`${row.store.name}.${field}: personal field (${row.class}) cannot be kept without nonPersonal and a reason`);
    }
  }
  return { ok: problems.length === 0, problems };
}

const hex = (key, rule, value) => createHmac("sha256", key).update(`${rule}\0${value}`).digest("hex");
/** Hex digits written as letters (0-9 -> g-p), so a masked value never holds a digit run the scanner would flag. */
const letters = (h) => h.replace(/[0-9]/g, (d) => "ghijklmnop"[Number(d)]);

/** Normalise before hashing so the same person gets the same masked value in every table (R06). */
const NORMALISE = {
  name: (v) => String(v).normalize("NFKC").trim().toLowerCase().replace(/\s+/g, " "),
  email: (v) => String(v).normalize("NFKC").trim().toLowerCase(),
  phone: (v) => String(v).replace(/\D/g, "").slice(-10),
  token: (v) => String(v),
};

/**
 * One masking run. The HMAC key is 32 random bytes made here, never returned, logged or stored, and zeroed by
 * close(): the same input maps to the same output within the run, and nobody can map back or redo it later (R05).
 */
export function createMasker({ dataInventory }, options = {}) {
  const { plan } = options;
  const syn = { ...DEFAULT_SYNTHETIC, ...pick(options, ["emailDomain", "phonePrefix", "textPlaceholder", "filePlaceholder"]) };
  if (!/^\d{1,6}$/.test(syn.phonePrefix) || !/^[6-9]/.test(syn.phonePrefix)) throw new Error("phonePrefix must be 1-6 digits starting 6-9");
  const checked = checkMaskingPlan(plan, dataInventory);
  if (!checked.ok) throw new MaskingError(500, "masking_plan_incomplete", "the masking plan does not cover every personal field", checked.problems);
  const stores = plan.stores;
  const entries = new Map(Object.entries(stores).map(([store, fields]) =>
    [store, new Map(Object.entries(fields).map(([field, e]) => [field, entryOf(e)]))]));   // parsed once per run
  let key = randomBytes(32);
  const counts = new Map();
  const shiftDays = randomInt(SHIFT_DAYS.min, SHIFT_DAYS.max + 1);                 // one offset per run, every row
  const ids = new Map();                                                          // masked id -> input, to catch a collision
  const scanKept = scanner({ phonePrefix: syn.phonePrefix });

  /** Keys: an integer stays an integer and a digit string stays digits, so 5 and "5" still join (R06). */
  const maskId = (value) => {
    const integer = typeof value === "number" ? Number.isSafeInteger(value) : typeof value === "bigint" || /^\d{1,18}$/.test(String(value));
    const input = integer ? String(BigInt(value)) : String(value);
    const h = hex(key, "id", input);
    const n = BigInt(`0x${h.slice(0, 14)}`) % BigInt(Number.MAX_SAFE_INTEGER) + 1n;
    const out = integer ? n.toString() : `id_${letters(h.slice(0, 24))}`;
    if (ids.has(out) && ids.get(out) !== input) throw new MaskingError(500, "id_collision", "two keys masked to one value: run the refresh again (a new key)");
    ids.set(out, input);
    if (integer && typeof value === "number") return Number(n);
    return integer && typeof value === "bigint" ? n : out;
  };
  /** Timestamps move back by the run's whole days; the time of day, precision and zone are kept. Unreadable: null. */
  const shift = (value) => {
    const ms = shiftDays * 86_400_000;
    if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : new Date(value.getTime() - ms);
    if (typeof value === "number" && Number.isFinite(value)) return Math.abs(value) >= 1e11 ? value - ms : value - ms / 1000;   // ms or s
    const m = /^(\d{4}-\d{2}-\d{2})((?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?)$/.exec(String(value));
    const day = m ? new Date(`${m[1]}T00:00:00Z`) : null;
    if (!day || Number.isNaN(day.getTime()) || day.toISOString().slice(0, 10) !== m[1]) return null;
    return new Date(day.getTime() - ms).toISOString().slice(0, 10) + m[2];
  };

  /** JSON: structure, numbers, booleans and nulls kept; every string leaf and every value under `keys` replaced. */
  const maskJson = (value, keys, where) => {
    let doc = value;
    const asText = typeof value === "string";
    if (asText) { try { doc = JSON.parse(value); } catch { return null; } }                 // unreadable: dropped, never kept
    else if (!(isPlainObject(doc) || Array.isArray(doc) || typeof doc === "number" || typeof doc === "boolean")) return null;
    const personal = () => new MaskingError(422, "json_value_looks_personal", "a JSON key or number looks personal: name it in keys", [where]);
    const walk = (node, named) => {
      if (node === null) return null;
      if (named || typeof node === "string") return syn.textPlaceholder;
      if (Array.isArray(node)) return node.map((n) => walk(n, false));
      if (isPlainObject(node)) {
        const out = {};
        for (const [k, v] of Object.entries(node)) {
          if (scanKept(k).length) throw personal();
          out[k] = walk(v, keys.includes(k));
        }
        return out;
      }
      if (typeof node === "number" && scanKept(String(node)).length) throw personal();       // a mobile or Aadhaar as a number
      return node;
    };
    const out = walk(doc, false);
    return asText ? JSON.stringify(out) : out;
  };

  const apply = (e, value, where) => {
    const { rule } = e;
    if (rule === "constant") return e.value;                                     // every row, so NOT NULL and CHECK hold
    if (value === null || value === undefined) return null;
    switch (rule) {
      case "keep": return value;
      case "id": return typeof value === "string" && e.preserve.includes(value) ? value : maskId(value);   // fixed system ids kept
      case "json": return maskJson(value, e.keys, where);
      case "shift": return shift(value);
      case "null": return null;
      case "text": return syn.textPlaceholder;                                   // R08: replaced, not partly masked
      case "file": return syn.filePlaceholder;
      case "name": return `User ${letters(hex(key, rule, NORMALISE.name(value)).slice(0, 8))}`;
      case "email": return `u${letters(hex(key, rule, NORMALISE.email(value)).slice(0, 16))}@${syn.emailDomain}`;
      case "token": return `tok_${letters(hex(key, rule, NORMALISE.token(value)).slice(0, 24))}`;
      case "phone": {
        const free = 10 - syn.phonePrefix.length;                               // 10 digits, valid Indian mobile format
        const n = BigInt(`0x${hex(key, rule, NORMALISE.phone(value)).slice(0, 15)}`) % 10n ** BigInt(free);
        return syn.phonePrefix + n.toString().padStart(free, "0");
      }
      case "birthDate": {                                                        // R07: generalised to the year
        const s = value instanceof Date ? (Number.isNaN(value.getTime()) ? "" : value.toISOString()) : String(value);
        const m = /^(\d{4})-\d{2}-\d{2}/.exec(s);
        return m ? `${m[1]}-01-01` : null;                                       // unreadable: dropped, never kept
      }
      case "pincode": {                                                          // R07: to the sorting district
        const m = /^\s*([1-9]\d{2})\s?\d{3}\s*$/.exec(String(value));
        return m ? `${m[1]}000` : null;
      }
      default: throw new MaskingError(500, "unknown_rule", `unknown rule ${rule}`);
    }
  };

  return Object.freeze({
    version: plan.version,
    /**
     * A masked copy of one row. Only planned columns are copied; a column the plan does not name is refused, so a
     * new column cannot leave production unreviewed. `table` prefixes the lookup (`users.email`) when given.
     */
    maskRow(storeName, row, { table } = {}) {
      if (!key) throw new MaskingError(500, "masker_closed", "this masking run is closed; start a new one");
      const fields = Object.hasOwn(stores, storeName) ? entries.get(storeName) : null;
      if (!fields) throw new MaskingError(422, "unplanned_store", `store ${storeName} is not in the masking plan`);
      const out = {};
      const unplanned = [];
      for (const column of Object.keys(row)) {
        const name = table ? `${table}.${column}` : column;
        const e = fields.get(name);
        if (e === undefined) { unplanned.push(`${storeName}.${name}`); continue; }
        if (e.nonPersonal && row[column] != null && typeof row[column] !== "object" && scanKept(String(row[column])).length)
          throw new MaskingError(422, "kept_value_looks_personal", "a column kept as non-personal holds a real-looking value", [`${storeName}.${name}`]);
        out[column] = apply(e, row[column], `${storeName}.${name}`);
      }
      if (unplanned.length) throw new MaskingError(422, "unplanned_column", "a column is not in the masking plan", unplanned);
      const k = table ? `${storeName}.${table}` : storeName;
      counts.set(k, (counts.get(k) ?? 0) + 1);
      return out;
    },
    /** Rows masked per store (or store.table), for the refresh record. */
    counts: () => Object.fromEntries(counts),
    /** Destroy the key. Call it in `finally` when the run ends; the masker refuses work afterwards. */
    close() { if (key) { key.fill(0); key = null; } },
    get closed() { return key === null; },
  });
}

const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]]));

// ---- 2. Scanner and sample (R11, R12, R16) ------------------------------------------------------------------------

export const SCAN_KINDS = Object.freeze(["email", "mobile", "aadhaar", "pan"]);

// Verhoeff check: every issued Aadhaar number passes it, so 12-digit order or invoice numbers mostly do not hit.
const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
export function verhoeffValid(digits) {
  let c = 0;
  const d = String(digits).split("").reverse();
  for (let i = 0; i < d.length; i++) c = VD[c][VP[i % 8][Number(d[i])]];
  return c === 0;
}

const PATTERNS = {
  email: /[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g,
  mobile: /(?<![\d])(?:\+?91[\s-]?|0)?([6-9]\d{4})[\s-]?(\d{5})(?!\d)/g,
  aadhaar: /(?<![\d])([2-9]\d{3})[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)/g,
  pan: /(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z](?![A-Za-z0-9])/g,
};

function scanner(options = {}) {
  const allowed = new Set((options.allowedEmailDomains ?? DEFAULT_SYNTHETIC.allowedEmailDomains).map((d) => d.toLowerCase()));
  const tlds = options.reservedTlds ?? DEFAULT_SYNTHETIC.reservedTlds;
  const prefix = options.phonePrefix ?? DEFAULT_SYNTHETIC.phonePrefix;
  const syntheticDomain = (d) => allowed.has(d) || [...allowed].some((a) => d.endsWith(`.${a}`)) || tlds.includes(d.split(".").at(-1));
  return (text) => {
    const found = [];
    for (const m of text.matchAll(PATTERNS.email)) if (!syntheticDomain(m[1].toLowerCase())) found.push(["email", m.index]);
    for (const m of text.matchAll(PATTERNS.mobile)) if (!(m[1] + m[2]).startsWith(prefix)) found.push(["mobile", m.index]);
    for (const m of text.matchAll(PATTERNS.aadhaar)) if (verhoeffValid(m[1] + m[2] + m[3])) found.push(["aadhaar", m.index]);
    for (const m of text.matchAll(PATTERNS.pan)) found.push(["pan", m.index]);
    return found;
  };
}

const scanDefault = scanner();

/** Real-looking values in a text (a fixture, a log, a bug report). Hits carry the kind and line, never the value. */
export function scanText(text, options = {}) {
  const scan = scanner(options);
  const hits = [];
  String(text).split(/\r?\n/).forEach((line, i) => {
    for (const [kind, index] of scan(line)) hits.push({ kind, line: i + 1, column: index + 1 });
  });
  return hits;
}

/** Real-looking values in rows (a masked table, a sample). Hits carry the kind, row index and column name. */
export function scanRows(rows, options = {}) {
  const scan = scanner(options);
  const hits = [];
  rows.forEach((row, i) => {
    for (const [column, value] of Object.entries(row ?? {})) {
      if (value === null || value === undefined || typeof value === "object") continue;
      for (const [kind] of scan(String(value))) hits.push({ kind, row: i, column });
    }
  });
  return hits;
}

/** D4: a uniform random sample without replacement (default 20 rows), for the per-table sample check. */
export function sampleRows(rows, size = 20) {
  if (!Number.isInteger(size) || size < 1) throw new Error("sample size must be a positive integer");
  const copy = rows.slice();
  const n = Math.min(size, copy.length);
  for (let i = 0; i < n; i++) {
    const j = i + randomInt(copy.length - i);
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy.slice(0, n);
}

// ---- 3. Start-up guard for non-production deployments (R09, R10, R14, R15) ------------------------------------------

export const PRODUCTION = "production";
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const FINGERPRINT = /^kfp1:[A-Za-z0-9_-]{22}$/;

/**
 * A keyed fingerprint of key material, never the key: HMAC-SHA256 keyed with the material over a fixed label, first 16
 * bytes, base64url. Two secrets with the same name but different material differ; the same material matches wherever
 * it is loaded. A hex string is decoded first (as 05 and 26 count it); other strings are UTF-8.
 */
export function keyFingerprint(material) {
  const bytes = material instanceof Uint8Array ? Buffer.from(material)
    : typeof material === "string" && material ? Buffer.from(material, /^(?:[0-9a-fA-F]{2})+$/.test(material) ? "hex" : "utf8") : null;
  if (!bytes || bytes.length === 0) throw new Error("keyFingerprint needs the key material (a non-empty string or bytes)");
  return `kfp1:${createHmac("sha256", bytes).update("dpdp-kit key fingerprint v1").digest().subarray(0, 16).toString("base64url")}`;
}

/** A production marker matches as a whole token (`db.prod.example.in`); a leading dot matches any subdomain. */
function markerMatcher(markers) {
  const res = markers.map((m) => {
    const t = m.toLowerCase();
    return t.startsWith(".")
      ? new RegExp(`[a-z0-9-]${escape(t)}(?![a-z0-9.-])`, "i")
      : new RegExp(`(?<![a-z0-9.-])${escape(t)}(?![a-z0-9.-])`, "i");
  });
  return (value) => res.some((r) => r.test(value));
}

/**
 * options: productionMarkers (hostnames, database, bucket and account names of production), productionKeyIds,
 * productionKeyFingerprints (`keyFingerprint` of each production key: catches the same material under a non-prod name,
 * and tells apart same-named secrets), exceptions (D3: [{ environment, owner, endsOn: "YYYY-MM-DD", reason }]),
 * allowedRecipients ({ addresses, domains }).
 */
export function createNonProdGuard({ clockSource, alertSink }, options = {}) {
  if (!clockSource || !alertSink) throw new Error("createNonProdGuard needs clockSource and alertSink");
  const { productionMarkers = [], productionKeyIds = [], productionKeyFingerprints = [], exceptions = [], allowedRecipients = {} } = options;
  if (!productionMarkers.length) throw new Error("productionMarkers is required: the hostnames and names that mean production");
  if (!Array.isArray(productionKeyFingerprints) || !productionKeyFingerprints.every((f) => FINGERPRINT.test(f)))
    throw new Error("productionKeyFingerprints must be keyFingerprint(...) values (kfp1:...), never key material");
  for (const [i, e] of exceptions.entries())
    if (!e || typeof e.environment !== "string" || !e.owner || !DAY.test(e.endsOn ?? "") || !e.reason)
      throw new Error(`exceptions[${i}] needs environment, owner, endsOn (YYYY-MM-DD) and reason (D3)`);
  const isProd = markerMatcher(productionMarkers);
  const prodKeys = new Set(productionKeyIds);
  const prodFingerprints = new Set(productionKeyFingerprints);
  const addresses = new Set((allowedRecipients.addresses ?? []).map((a) => a.toLowerCase()));
  const domains = (allowedRecipients.domains ?? DEFAULT_SYNTHETIC.allowedEmailDomains).map((d) => d.toLowerCase());

  return Object.freeze({
    /**
     * Run at start-up with the deployment's own settings. Production, or an environment under a live D3 exception,
     * returns `treatAsProduction: true` (every control applies to it). Otherwise any endpoint naming production,
     * any production key id, or outbound mail/SMS not going to a sink or allow-list refuses the start.
     */
    async check(runtime) {
      const env = runtime?.environment;
      if (typeof env !== "string" || !env) throw new MaskingError(500, "nonprod_unsafe", "environment is required", ["environment"]);
      if (env === PRODUCTION) return { environment: env, treatAsProduction: true, exception: null };
      const today = clockSource.now().toISOString().slice(0, 10);
      const exception = exceptions.find((e) => e.environment === env) ?? null;
      if (exception && exception.endsOn >= today) {
        await alertSink.raise("nonprod-real-data-exception", { environment: env, owner: exception.owner, endsOn: exception.endsOn });
        return { environment: env, treatAsProduction: true, exception };
      }
      const problems = [];
      if (exception) problems.push(`exception for ${env} ended on ${exception.endsOn}`);
      for (const [name, value] of Object.entries(runtime.endpoints ?? {}))
        if (typeof value === "string" && isProd(value)) problems.push(`endpoints.${name}: names production`);   // never the value
      for (const [name, id] of Object.entries(runtime.keyIds ?? {}))
        if (prodKeys.has(id)) problems.push(`keyIds.${name}: production key`);
      for (const [name, fp] of Object.entries(runtime.keyFingerprints ?? {}))
        if (prodFingerprints.has(fp)) problems.push(`keyFingerprints.${name}: production key material`);
      if (!["sink", "allowList"].includes(runtime.outbound)) problems.push("outbound: must be sink or allowList");
      if (problems.length) {
        await alertSink.raise("nonprod-unsafe-start", { environment: env, problems });
        throw new MaskingError(500, "nonprod_unsafe", `refusing to start ${env}: it is not separated from production`, problems);
      }
      return { environment: env, treatAsProduction: false, exception: null };
    },
    /** For the host's notifier in non-production: send only to allow-listed addresses or synthetic domains. */
    allowsRecipient(address) {
      const a = String(address ?? "").trim().toLowerCase();
      const at = a.lastIndexOf("@");
      if (at < 1) return false;
      const d = a.slice(at + 1);
      return addresses.has(a) || domains.some((x) => d === x || d.endsWith(`.${x}`));
    },
  });
}

// ---- 4. Refresh run (R12) and record (R03, R12, R13) ---------------------------------------------------------------

/**
 * One refresh, in the only safe order: `mask()` writes the masked rows to a STAGING location (never the target) and
 * returns `{ tables: { <name>: <row count> }, ...yourHandle }`; `sample(staged, table, size)` reads up to `size`
 * random rows of that table from staging (D4); every sample is scanned (`scan`, default `scanRows`); only when every
 * table is sampled in full and clean does `publish(staged)` move it to the target. Otherwise `discard(staged)`
 * deletes the staging output, `nonprod-refresh-scan-failed` is raised (table names, kinds and counts, never a value)
 * and nothing is published. A step that throws discards too, then rethrows (`staged` is undefined when `mask` itself
 * threw: `discard` then empties the staging location it writes to). The result's `tables` and `scan` feed
 * `createRefreshLog().record`. No database transaction is opened here.
 *
 * `postLoad(staged)`, optional, runs once after `publish` succeeded: create the target's triggers there (13's
 * append-only triggers, 16's audit-to-outbox trigger), never before the load, so loading masked rows neither ships them
 * to the SIEM nor trips an append-only trigger. If it throws, `nonprod-refresh-postload-failed` is raised and the error
 * is rethrown (the data is already published: fix the triggers before the environment is used).
 */
export async function runRefresh(steps, options = {}) {
  const { mask, sample, publish, discard, scan = scanRows, postLoad, alertSink, clockSource } = steps ?? {};
  for (const [name, fn] of Object.entries({ mask, sample, publish, discard, scan }))
    if (typeof fn !== "function") throw new Error(`runRefresh needs ${name}()`);
  if (postLoad !== undefined && typeof postLoad !== "function") throw new Error("runRefresh postLoad must be a function");
  if (!alertSink?.raise || !clockSource?.now) throw new Error("runRefresh needs alertSink and clockSource");
  const { sampleSize = 20 } = options;
  if (!Number.isInteger(sampleSize) || sampleSize < 1) throw new Error("sampleSize (D4) must be a positive integer");
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* keep the outcome */ } };

  let staged;
  const fail = async (reason, details) => {                                   // the staging output never survives a failure
    try { await discard(staged); } catch (error) {
      await alert("nonprod-refresh-scan-failed", { reason: "discard_failed", ...details });
      throw error;
    }
    await alert("nonprod-refresh-scan-failed", { reason, ...details });
  };
  try {
    staged = await mask();
  } catch (error) { await fail("mask_failed", {}); throw error; }

  const counts = staged?.tables;
  const tables = {};
  const problems = [];
  const kinds = new Set();
  try {
    if (!counts || typeof counts !== "object" || !Object.keys(counts).length) throw new Error("mask() must return { tables: { <name>: <row count> } }");
    for (const [table, rows] of Object.entries(counts)) {
      if (!isCount(rows)) throw new Error(`mask(): the row count of ${table} must be a whole number`);
      const picked = await sample(staged, table, sampleSize);
      const sampleRowsRead = Array.isArray(picked) ? picked : [];
      const hits = await scan(sampleRowsRead);
      for (const h of hits) kinds.add(h.kind);
      tables[table] = { rows, sampled: sampleRowsRead.length, sampleHits: hits.length };
      if (sampleRowsRead.length < Math.min(sampleSize, rows)) problems.push({ table, problem: "undersampled" });
      if (hits.length) problems.push({ table, problem: "real_looking_values" });
    }
  } catch (error) { await fail("scan_failed", {}); throw error; }

  const at = clockSource.now().toISOString();
  const hitCount = Object.values(tables).reduce((n, t) => n + t.sampleHits, 0);
  if (problems.length) {
    await fail("scan_hits", { tables: problems.map((p) => p.table), problems: problems.map((p) => `${p.table}: ${p.problem}`),
      hits: hitCount, kinds: [...kinds].sort() });
    return { published: false, tables, scan: { at, hits: hitCount }, problems: problems.map((p) => `${p.table}: ${p.problem}`) };
  }
  await publish(staged);
  if (postLoad) {
    try { await postLoad(staged); } catch (error) {
      await alert("nonprod-refresh-postload-failed", { tables: Object.keys(tables) });
      throw error;
    }
  }
  return { published: true, tables, scan: { at, hits: 0 }, problems: [] };
}

export const RECORD_PERMISSION = "nonprod-refresh:record";
export const APPROVE_PERMISSION = "nonprod-refresh:approve";
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
const isText = (v) => typeof v === "string" && v.trim().length > 0 && v.length <= 200;
const isCount = (v) => Number.isInteger(v) && v >= 0;

/** Copy only the allowed fields of a refresh entry and list what is missing or wrong (paths only). */
function readEntry(e, minSample) {
  const p = [];
  const src = e && typeof e === "object" ? e : {};
  for (const k of ["environment", "sourceSnapshot", "maskingVersion", "approverId"]) if (!isText(src[k])) p.push(`${k} is required`);
  for (const k of ["maskedAt", "unmaskedDeletedAt"]) if (!ISO.test(src[k] ?? "")) p.push(`${k} must be an ISO-8601 UTC time`);
  if (ISO.test(src.maskedAt ?? "") && ISO.test(src.unmaskedDeletedAt ?? "") && src.unmaskedDeletedAt < src.maskedAt)
    p.push("unmaskedDeletedAt is before maskedAt");
  const tables = {};
  const t = src.tables && typeof src.tables === "object" ? src.tables : {};
  if (!Object.keys(t).length) p.push("tables: at least one table with rows, sampled and sampleHits");
  for (const [name, v] of Object.entries(t)) {
    if (!isText(name) || !v || !isCount(v.rows) || !isCount(v.sampled) || !isCount(v.sampleHits)) { p.push(`tables.${name}: rows, sampled and sampleHits are counts`); continue; }
    if (v.sampled < Math.min(minSample, v.rows)) p.push(`tables.${name}: sampled fewer than ${minSample} rows (D4)`);
    if (v.sampleHits > 0) p.push(`tables.${name}: the sample has real-looking values`);
    tables[name] = { rows: v.rows, sampled: v.sampled, sampleHits: v.sampleHits };
  }
  const s = src.scan && typeof src.scan === "object" ? src.scan : {};
  const tickets = Array.isArray(s.tickets) ? s.tickets.filter(isText) : [];
  if (!ISO.test(s.at ?? "") || !isCount(s.hits)) p.push("scan: at and hits are required");
  else if (s.hits > tickets.length) p.push("scan: every hit needs a ticket");
  return {
    problems: p,
    entry: {
      environment: src.environment, sourceSnapshot: src.sourceSnapshot, maskingVersion: src.maskingVersion, approverId: src.approverId,
      maskedAt: src.maskedAt, unmaskedDeletedAt: src.unmaskedDeletedAt, tables, scan: { at: s.at, hits: s.hits, tickets },
    },
  };
}

/** One record per masked refresh: append only, with its data.create audit event in the same transaction. */
export function createRefreshLog({ adapter, auditRecorder, authorizationGuard, alertSink, clockSource }, options = {}) {
  if (!adapter || !auditRecorder || !authorizationGuard || !alertSink || !clockSource)
    throw new Error("createRefreshLog needs adapter, auditRecorder, authorizationGuard, alertSink and clockSource");
  const { purposeId, sampleSize = 20 } = options;
  if (!isText(purposeId)) throw new Error("purposeId is required: the purposeRegister id refresh records are kept under");
  if (!Number.isInteger(sampleSize) || sampleSize < 1) throw new Error("sampleSize (D4) must be a positive integer");

  return Object.freeze({
    sampleSize,
    /**
     * actor from the server session; ctx from auditContext.fromRequest(req) or forJob. The guard and the approver
     * check run before the transaction (utilities README rule 9); inside it only the adapter and the recorder run.
     */
    async record(actor, input, ctx = {}) {
      const decision = await authorizationGuard.require(actor, RECORD_PERMISSION, null, { requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });
      const { problems, entry } = readEntry(input, sampleSize);
      if (isText(entry.approverId)) {
        if (entry.approverId === decision.actorId) problems.push("approverId: the person who ran the refresh cannot approve it");
        else if (!(await authorizationGuard.allows(entry.approverId, APPROVE_PERMISSION))) problems.push("approverId: not a data owner who may approve (D2)");
      }
      if (problems.length) throw new MaskingError(400, "refresh_record_incomplete", "the refresh record is incomplete", problems);
      const row = Object.freeze({ id: randomUUID(), ...entry, doneBy: decision.actorId, at: clockSource.now().toISOString() });
      return adapter.transaction(async (tx) => {
        await adapter.insert(tx, row);
        await auditRecorder.write(tx, {
          eventType: "data.create", outcome: "success", actorId: decision.actorId, actorType: decision.actorType,
          resourceType: "nonprod-refresh", resourceId: row.id, purposeId,
          ...(ctx.requestId ? { requestId: ctx.requestId } : {}), ...(ctx.sourceAddress ? { sourceAddress: ctx.sourceAddress } : {}),
        });
        return row;
      });
    },
    /** Records, oldest first, optionally since an ISO time (T13: every refresh in the last year). */
    list: (since) => adapter.list(since ?? null),
  });
}

/** In-memory adapter: the readable reference for a real one (SQL in README.md). Insert and read only. */
export function createMemoryAdapter() {
  let rows = [];
  let down = false;
  let queue = Promise.resolve();
  let open = null;                                       // the transaction in progress, like one database connection
  const check = () => { if (down) throw new Error("simulated refresh store failure"); };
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
    async insert(tx, row) {
      check();
      if (!open || tx !== open) throw new Error("insert outside the open transaction: pass tx");
      rows.push(structuredClone(row));
    },
    /** Outside any transaction: on one shared connection it waits for the open one, like the SQLite queue. */
    list(since) {
      const run = queue.then(() => { check(); return rows.filter((r) => !since || r.at >= since).map((r) => structuredClone(r)); });
      queue = run.catch(() => {});
      return run;
    },
    _setDown(value) { down = value; },
  };
}
