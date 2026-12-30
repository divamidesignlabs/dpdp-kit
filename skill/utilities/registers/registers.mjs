// Reference utility for DPDP control 27 Document Data Flows (../../controls/27-document-data-flows.md).
// Loads the three registers (dataInventory, purposeRegister, recipientRegister) from already-parsed plain objects,
// validates them strictly, and returns frozen read-only lookups. Plain JavaScript, no dependencies, Node 18+.
// Parse YAML (the kit default) or JSON yourself; see README.md. Comments cite the control's R-IDs.

// ---- 1. Allowed values ---------------------------------------------------------------------------------------

export const INDIA = "IN";
/** purposeRegister `kind` values (conventions.md, owner 04). */
export const KINDS = Object.freeze(["service", "communication", "analytics", "profiling", "marketing", "tracking", "advertising", "legal"]);
/** s.9(3): no tracking, behavioural monitoring or targeted advertising for children, unless a Fourth Schedule item applies (see 32). */
export const CHILD_RESTRICTED_KINDS = Object.freeze(["tracking", "profiling", "advertising"]);
export const ROLES = Object.freeze(["processor", "fiduciary"]);
/** Result of the s.16(1) check for one foreign store or recipient. */
export const S16_1_RESULTS = Object.freeze(["clear", "restricted"]);
/**
 * Countries notified under s.16(1). TBD: the D5 owner keeps this list current and passes it to loadRegisters. The
 * kit ships it empty; it does not claim that no notification exists on the day you read this.
 */
export const DEFAULT_RESTRICTED_COUNTRIES = Object.freeze([]);
/** An unknown value, allowed by D3: `TBD — <owner>` (em dash). */
export const TBD_PATTERN = /^TBD — \S/;
/** A legitimate-use ground: one exact s.7 clause. */
export const S7_PATTERN = /^s\.7\([a-i]\)$/;
/** Each register file is a list, or an object with `version`, an optional `_comment` and this list key. */
export const LIST_KEYS = Object.freeze({ dataInventory: "inventory", purposeRegister: "purposes", recipientRegister: "recipients" });

const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
const COUNTRY = /^[A-Z]{2}$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const isTbd = (v) => typeof v === "string" && TBD_PATTERN.test(v);
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v) && !(v instanceof Date);

// ---- 2. Errors -----------------------------------------------------------------------------------------------

export class RegisterError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message @param {object[]} [problems] */
  constructor(status, code, message, problems = []) {
    super(message);
    this.name = "RegisterError";
    this.status = status;
    this.code = code;
    this.problems = problems;
  }
}

/** Map any error to `{ status, body }`. Invalid registers and unknown errors become 500 with no details. */
export function toHttp(error) {
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The request could not be completed." } };
}

// ---- 3. Field specifications (control 27 section 6) ----------------------------------------------------------
// Each type returns [cleanValue] or throws a short reason. Values are copied, never spread from the input.

class Bad extends Error {}
const fail = (why) => { throw new Bad(why); };
const T = {
  id: (v) => (typeof v === "string" && ID.test(v) ? v : fail("must be an id (letters, digits, . _ : -)")),
  text: (v) => (typeof v === "string" && v.trim() !== "" ? v : fail("must be non-empty text or `TBD — owner`")),
  fact: (v) => (typeof v === "string" && v.trim() !== "" && !isTbd(v) ? v : fail("must be recorded, not blank or TBD")),
  bool: (v) => (typeof v === "boolean" || isTbd(v) ? v : fail("must be true, false or `TBD — owner`")),
  flag: (v) => (typeof v === "boolean" ? v : fail("must be true or false")),
  country: (v) => (typeof v === "string" && (COUNTRY.test(v) || isTbd(v)) ? v
    : fail("must be an ISO 3166 two-letter code such as IN (quote it in YAML: NO parses as false)")),
  date: (v) => {
    const s = v instanceof Date && !Number.isNaN(v.getTime()) ? v.toISOString().slice(0, 10) : v;
    return typeof s === "string" && DATE.test(s) && !Number.isNaN(Date.parse(s)) ? s : fail("must be a date YYYY-MM-DD");
  },
  dateOrTbd: (v) => (isTbd(v) ? v : T.date(v)),
  ground: (v) => (v === "consent" || (typeof v === "string" && S7_PATTERN.test(v)) || isTbd(v) ? v
    : fail("must be consent, one exact s.7 clause such as s.7(a), or `TBD — owner`")),
  kind: (v) => (KINDS.includes(v) || isTbd(v) ? v : fail(`must be one of ${KINDS.join(", ")} or \`TBD — owner\``)),
  role: (v) => (ROLES.includes(v) ? v : fail("must be processor or fiduciary")),
  s16: (v) => (S16_1_RESULTS.includes(v) ? v : fail("must be clear or restricted")),
  exemption: (v) => (v === null || (typeof v === "string" && v.trim() !== "") ? v : fail("must be null, none or the Fourth Schedule item")),
};
/** A list of ids; `TBD — owner` entries are allowed where D3 allows unknowns. */
const list = (item, { nonEmpty = true, tbd = false } = {}) => (v) => {
  if (!Array.isArray(v)) fail("must be a list");
  if (nonEmpty && v.length === 0) fail("must not be empty");
  return v.map((x) => (tbd && isTbd(x) ? x : item(x)));
};
const textList = list(T.text, { nonEmpty: true });

const TRANSFER = { required: { date: T.date, s16_1: T.s16, s16_2: T.fact, r15: T.fact }, optional: { by: T.text } };
const STORE = { required: { name: T.id, country: T.country, region: T.text, encrypted: T.bool }, optional: { transferCheck: TRANSFER } };
const LOCALISATION = { required: { basis: T.fact, indiaOnly: T.flag }, optional: {} };
const CONTRACT = { required: { ref: T.text, date: T.dateOrTbd, securityClauses: T.bool, eraseOnInstruction: T.bool }, optional: {} };

/** Field lists for each register entry. Exported so ports and docs read the same list (R03, R05). */
export const SPECS = Object.freeze({
  dataInventory: {
    required: { class: T.id, principal: T.text, child: T.bool, collectedAt: T.text, services: textList, store: STORE,
      fields: textList, purposeIds: list(T.id, { tbd: true }), retentionClass: T.text, deletion: T.text, codeRef: T.text },
    optional: { localisation: LOCALISATION },
  },
  purposeRegister: {
    required: { id: T.id, description: T.text, ground: T.ground, kind: T.kind, dataClasses: list(T.id, { tbd: true }),
      recipients: list(T.id, { nonEmpty: false }), exemption: T.exemption, owner: T.text },
    optional: { label: T.text, channels: list(T.id), groundBasis: T.text },
  },
  recipientRegister: {
    required: { id: T.id, name: T.text, role: T.role, dataClasses: list(T.id), purposeIds: list(T.id, { tbd: true }),
      ground: T.ground, country: T.country, region: T.text, contract: CONTRACT, codeRef: T.text },
    optional: { transferCheck: TRANSFER },
  },
});

const clone = (v) => (v instanceof Date ? new Date(v.getTime()) : structuredClone(v));

/** Copy only the keys in `spec` (plus `extra`), validating each. Unknown keys are problems (R17). */
function readObject(value, spec, path, problems, tbd, extra = []) {
  if (!isObj(value)) { problems.push({ path, code: "bad_type", message: `${path} must be an object` }); return null; }
  const out = {};
  for (const key of Object.keys(value)) {
    if (!(key in spec.required) && !(key in spec.optional) && !extra.includes(key))
      problems.push({ path: `${path}.${key}`, code: "unknown_key", message: `${path}.${key} is not a known field` });
  }
  const fields = [...Object.entries(spec.required).map(([k, t]) => [k, t, true]), ...Object.entries(spec.optional).map(([k, t]) => [k, t, false])];
  for (const [key, type, required] of fields) {
    const p = `${path}.${key}`;
    if (value[key] === undefined) {
      if (required) problems.push({ path: p, code: "missing", message: `${p} is required` });
      continue;
    }
    if (typeof type === "function") {
      try {
        out[key] = type(value[key]);
        if (isTbd(out[key])) tbd.push(p);
        if (Array.isArray(out[key])) out[key].forEach((x, i) => { if (isTbd(x)) tbd.push(`${p}[${i}]`); });
      } catch (e) {
        if (!(e instanceof Bad)) throw e;
        problems.push({ path: p, code: "bad_value", message: `${p} ${e.message}` });
      }
    } else {
      const nested = readObject(value[key], type, p, problems, tbd);
      if (nested) out[key] = nested;
    }
  }
  for (const key of extra) if (key in value && !(key in spec.required) && !(key in spec.optional)) out[key] = clone(value[key]);
  return out;
}

function readRegister(name, input, problems, tbd, extra) {
  let entries = input;
  let version = null;
  if (isObj(input)) {
    const listKey = LIST_KEYS[name];
    for (const k of Object.keys(input))
      if (![listKey, "version", "_comment"].includes(k)) problems.push({ path: `${name}.${k}`, code: "unknown_key", message: `${name}.${k} is not a known field` });
    entries = input[listKey];
    version = input.version === undefined ? null : String(input.version);
  }
  if (!Array.isArray(entries)) {
    problems.push({ path: name, code: "bad_register_shape", message: `${name} must be a list, or an object with a "${LIST_KEYS[name]}" list` });
    return { version, entries: [] };
  }
  const out = [];
  entries.forEach((e, i) => { const r = readObject(e, SPECS[name], `${name}[${i}]`, problems, tbd, extra); if (r) out.push(r); });
  return { version, entries: out };
}

// ---- 4. Cross-references, transfers, children (R06–R11, R16, R18) --------------------------------------------

const real = (xs) => (Array.isArray(xs) ? xs.filter((x) => !isTbd(x)) : []);
export const hasExemption = (p) => typeof p.exemption === "string" && p.exemption !== "none" && !isTbd(p.exemption);

function crossCheck(inv, purposes, recipients, restricted, problems, report) {
  const add = (path, code, message) => problems.push({ path, code, message });
  const dup = (name, keyOf, items) => {
    const seen = new Set();
    items.forEach((x, i) => { const k = keyOf(x); if (seen.has(k)) add(`${name}[${i}]`, "duplicate", `${name} repeats ${k}`); seen.add(k); });
  };
  dup("dataInventory", (r) => `${r.class} in ${r.store?.name}`, inv);                                    // D2
  dup("purposeRegister", (p) => p.id, purposes);
  dup("recipientRegister", (r) => r.id, recipients);

  const classes = new Set(inv.map((r) => r.class));
  const P = new Map(purposes.map((p) => [p.id, p]));
  const R = new Map(recipients.map((r) => [r.id, r]));

  inv.forEach((row, i) => real(row.purposeIds).forEach((pid) => {
    const p = P.get(pid);
    if (!p) add(`dataInventory[${i}].purposeIds`, "unknown_purpose", `dataInventory[${i}] names purpose ${pid}, which is not in purposeRegister`);
    else if (!real(p.dataClasses).includes(row.class) && !p.dataClasses?.some(isTbd))
      add(`dataInventory[${i}].purposeIds`, "class_purpose_mismatch", `purpose ${pid} does not list data class ${row.class}`);
  }));
  purposes.forEach((p, i) => {
    real(p.dataClasses).forEach((c) => { if (!classes.has(c)) add(`purposeRegister[${i}].dataClasses`, "unknown_class", `purpose ${p.id} uses data class ${c}, which is not in dataInventory`); });
    (p.recipients ?? []).forEach((rid) => {
      const r = R.get(rid);
      if (!r) add(`purposeRegister[${i}].recipients`, "unknown_recipient", `purpose ${p.id} allows recipient ${rid}, which is not in recipientRegister`);
      else if (!r.purposeIds?.includes(p.id)) add(`purposeRegister[${i}].recipients`, "recipient_purpose_mismatch", `recipient ${rid} does not list purpose ${p.id}`);
    });
    if (typeof p.ground === "string" && /^s\.7\([b-i]\)$/.test(p.ground) && !p.groundBasis)                   // see 04
      add(`purposeRegister[${i}].groundBasis`, "missing", `purpose ${p.id} rests on ${p.ground}: groundBasis must name the law, order or duty`);
  });
  recipients.forEach((r, i) => {
    const path = `recipientRegister[${i}]`;
    (r.dataClasses ?? []).forEach((c) => { if (!classes.has(c)) add(`${path}.dataClasses`, "unknown_class", `recipient ${r.id} receives data class ${c}, which is not in dataInventory`); });
    const own = real(r.purposeIds).map((pid) => P.get(pid));
    real(r.purposeIds).forEach((pid, k) => {
      if (!own[k]) add(`${path}.purposeIds`, "unknown_purpose", `recipient ${r.id} names purpose ${pid}, which is not in purposeRegister`);
      else if (!own[k].recipients?.includes(r.id)) add(`${path}.purposeIds`, "recipient_purpose_mismatch", `purpose ${pid} does not allow recipient ${r.id}`);
    });
    const known = own.every((p) => p && !p.dataClasses?.some(isTbd)) && !r.purposeIds?.some(isTbd);
    const covered = new Set(own.flatMap((p) => real(p?.dataClasses)));
    if (known) (r.dataClasses ?? []).forEach((c) => {
      if (!covered.has(c)) add(`${path}.dataClasses`, "class_outside_purpose", `recipient ${r.id} receives ${c}, which none of its purposes uses`);
    });
    if (r.role === "processor" && r.contract && (r.contract.securityClauses !== true || !DATE.test(r.contract?.date ?? "")))   // R06
      add(`${path}.contract`, "processor_contract", `processor ${r.id} needs a dated contract with securityClauses: true before data flows`);
  });

  // Transfers outside India (R07, R08) and India-only data classes (R09, R11).
  const indiaOnly = new Map();
  inv.forEach((row) => { if (row.localisation?.indiaOnly) indiaOnly.set(row.class, row.localisation.basis); });
  const transfer = (register, path, id, country, check, classIds) => {
    if (typeof country !== "string") return;
    for (const c of classIds) if (indiaOnly.has(c) && country !== INDIA)
      add(path, "localisation", `${id} is in ${country}, but data class ${c} must stay in India (${indiaOnly.get(c)})`);
    if (country === INDIA) return;
    if (isTbd(country)) { report.transfers.push({ register, id, country, status: "unknown" }); return; }
    if (!check) { add(`${path}.transferCheck`, "transfer_unchecked", `${id} is outside India (${country}) and has no transferCheck`); return; }
    const blocked = restricted.includes(country) || check.s16_1 === "restricted";
    if (blocked) add(`${path}.transferCheck`, "transfer_blocked", `${id} is in ${country}, restricted under s.16(1): the flow is blocked until the owner decides`);
    report.transfers.push({ register, id, country, checkedOn: check.date, s16_1: check.s16_1, s16_2: check.s16_2, r15: check.r15, status: blocked ? "blocked" : "checked" });
  };
  inv.forEach((row, i) => transfer("dataInventory", `dataInventory[${i}].store`, `store ${row.store?.name} (${row.class})`, row.store?.country, row.store?.transferCheck, [row.class]));
  recipients.forEach((r, i) => transfer("recipientRegister", `recipientRegister[${i}]`, `recipient ${r.id}`, r.country, r.transferCheck, r.dataClasses ?? []));

  // Children (R18): flag, do not refuse. The refusal happens per person at use (see 04, 32).
  for (const p of purposes) {
    if (!CHILD_RESTRICTED_KINDS.includes(p.kind) || hasExemption(p)) continue;
    const childRows = inv.filter((row) => row.child === true && row.purposeIds?.includes(p.id)).map((row) => `${row.class} in ${row.store?.name}`);
    report.childRestricted.push({ purposeId: p.id, kind: p.kind, childRows });
  }
}

// ---- 5. Check and load ---------------------------------------------------------------------------------------

function readOptions({ restrictedCountries = DEFAULT_RESTRICTED_COUNTRIES, groundFor, extraKeys = {} } = {}) {
  if (!Array.isArray(restrictedCountries) || !restrictedCountries.every((c) => typeof c === "string" && COUNTRY.test(c)))
    throw new TypeError("restrictedCountries must be a list of ISO 3166 two-letter codes");
  if (groundFor !== undefined && typeof groundFor !== "function") throw new TypeError("groundFor must be a function (subjectId, purposeId) => boolean");
  for (const name of Object.keys(extraKeys)) {
    if (!(name in SPECS)) throw new TypeError(`extraKeys.${name} is not a register`);
    const spec = SPECS[name];
    const clash = (extraKeys[name] ?? []).find((k) => k in spec.required || k in spec.optional);
    if (clash) throw new TypeError(`extraKeys.${name} cannot redefine ${clash}`);
  }
  return { restrictedCountries, groundFor, extraKeys };
}

/**
 * Validate without throwing: for a CI job that fails the PR when a register is wrong (R02, R16, R17).
 * @returns {{ ok: boolean, problems: {path:string, code:string, message:string}[], report: object, parsed: object }}
 */
export function checkRegisters(input, options) {
  const { restrictedCountries, extraKeys } = readOptions(options);
  const problems = [];
  const report = { tbd: [], transfers: [], childRestricted: [] };
  const parsed = {};
  for (const name of Object.keys(SPECS)) parsed[name] = readRegister(name, input?.[name], problems, report.tbd, extraKeys[name] ?? []);
  crossCheck(parsed.dataInventory.entries, parsed.purposeRegister.entries, parsed.recipientRegister.entries, restrictedCountries, problems, report);
  return { ok: problems.length === 0, problems, report, parsed };
}

function deepFreeze(v) {
  if (v && typeof v === "object" && !Object.isFrozen(v)) { Object.freeze(v); Object.values(v).forEach(deepFreeze); }
  return v;
}

/** `list(filter)`: every filter key must be a field; an entry matches when the field equals, or its list contains, the value. */
function lister(entries, name, extra) {
  const allowed = new Set([...Object.keys(SPECS[name].required), ...Object.keys(SPECS[name].optional), ...extra]);
  return (filter = {}) => {
    for (const k of Object.keys(filter)) if (!allowed.has(k)) throw new TypeError(`${name}.list: unknown filter field ${k}`);
    return Object.freeze(entries.filter((e) => Object.entries(filter).every(([k, v]) => (Array.isArray(e[k]) ? e[k].includes(v) : e[k] === v))));
  };
}

/**
 * The dataInventory store that holds a table. Fields are written `table.column`; each physical store (one database,
 * one bucket) is one store name, and several tables of one database are listed as classes of that store. 28's
 * masker, 05's `inventoryGaps` and 19's readers take a store name: map a table to it with this. `undefined` when no
 * field names the table; throws when two stores name it (a table lives in one physical store: fix the inventory).
 * @param {{ list(): readonly { store: { name: string }, fields: readonly string[] }[] }} dataInventory
 * @param {string} table
 */
export function storeForTable(dataInventory, table) {
  if (typeof dataInventory?.list !== "function") throw new Error("storeForTable needs dataInventory (loadRegisters, 27)");
  const stores = new Set();
  for (const row of dataInventory.list())
    for (const f of row.fields) if (typeof f === "string" && f.includes(".") && f.slice(0, f.indexOf(".")) === table) stores.add(row.store.name);
  if (stores.size > 1) throw new RegisterError(500, "table_in_two_stores", `table ${table} is listed under ${stores.size} stores in dataInventory`);
  return stores.size ? [...stores][0] : undefined;
}

/**
 * Load the three registers as frozen read-only lookups (R02). Throws RegisterError (500, "registers_invalid") with
 * every problem listed, so the app does not start on a wrong register.
 * @param {{ dataInventory: unknown, purposeRegister: unknown, recipientRegister: unknown }} input  already parsed
 * @param {{ restrictedCountries?: string[], groundFor?: (subjectId: string, purposeId: string) => boolean|Promise<boolean>,
 *           extraKeys?: { dataInventory?: string[], purposeRegister?: string[], recipientRegister?: string[] } }} [options]
 */
export function loadRegisters(input, options) {
  const { groundFor, extraKeys } = readOptions(options);
  const { ok, problems, report, parsed } = checkRegisters(input, options);
  if (!ok) {
    const shown = problems.slice(0, 20).map((p) => p.message).join("; ");
    throw new RegisterError(500, "registers_invalid", `${problems.length} register problem(s): ${shown}`, problems);
  }
  const inv = deepFreeze(parsed.dataInventory.entries);
  const purposes = deepFreeze(parsed.purposeRegister.entries);
  const recipients = deepFreeze(parsed.recipientRegister.entries);
  const P = new Map(purposes.map((p) => [p.id, p]));
  const R = new Map(recipients.map((r) => [r.id, r]));

  const dataInventory = Object.freeze({
    version: parsed.dataInventory.version,
    list: lister(inv, "dataInventory", extraKeys.dataInventory ?? []),
    classes: () => Object.freeze([...new Set(inv.map((r) => r.class))]),
    byClass: (classId) => Object.freeze(inv.filter((r) => r.class === classId)),
    byStore: (storeName) => Object.freeze(inv.filter((r) => r.store.name === storeName)),
    /** The row that holds a column, for 05's field allow-list and the schema walk in T01. */
    field: (storeName, fieldName) => inv.find((r) => r.store.name === storeName && r.fields.includes(fieldName)),
  });

  const purposeRegister = Object.freeze({
    version: parsed.purposeRegister.version,
    get: (purposeId) => P.get(purposeId),
    list: lister(purposes, "purposeRegister", extraKeys.purposeRegister ?? []),
    /**
     * Data classes this purpose uses that no other purpose the person still has a ground for uses (R19). Asks
     * `groundFor` about every other purpose that shares a class; if that throws, this rejects: erase nothing then.
     */
    async classesOnlyFor(subjectId, purposeId) {
      if (!groundFor) throw new RegisterError(500, "ground_lookup_missing", "classesOnlyFor needs the groundFor option");
      const p = P.get(purposeId);
      if (!p) throw new RegisterError(404, "unknown_purpose", `unknown purpose ${purposeId}`);
      const mine = new Set(real(p.dataClasses));
      for (const other of purposes) {
        if (other.id === purposeId || !other.dataClasses.some((c) => mine.has(c) || isTbd(c))) continue;
        const still = await groundFor(subjectId, other.id);
        if (typeof still !== "boolean") throw new RegisterError(500, "ground_lookup_failed", `groundFor must return true or false for ${other.id}`);
        if (still && other.dataClasses.some(isTbd)) return Object.freeze([]);                   // unknown use: keep everything
        if (still) other.dataClasses.forEach((c) => mine.delete(c));
      }
      return Object.freeze([...mine]);
    },
  });

  const recipientRegister = Object.freeze({
    version: parsed.recipientRegister.version,
    get: (recipientId) => R.get(recipientId),
    list: lister(recipients, "recipientRegister", extraKeys.recipientRegister ?? []),
    /** 04's recipient check: the recipient exists and the purpose allows it (the load made both sides agree). */
    allowed: (recipientId, purposeId) => Boolean(R.has(recipientId) && P.get(purposeId)?.recipients.includes(recipientId)),
  });

  return Object.freeze({ dataInventory, purposeRegister, recipientRegister, report: deepFreeze(report) });
}
