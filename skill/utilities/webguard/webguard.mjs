// Reference utility for DPDP control 10 SQL Injection, XSS and CSRF Protection (../../controls/10-sqli-xss-protection.md).
// Plain JavaScript, no dependencies, Node 18+. Small on purpose: most of control 10 is the framework's job (template
// auto-escaping, the HTML sanitiser itself, the body parser's streaming limit, the ORM). This file holds the parts
// that are the same in every project and easy to get subtly wrong. Bindings are passed in by their conventions names
// (auditRecorder, eventLogger, alertSink, clockSource, htmlSanitizer). Comments cite the control's R-IDs.

import { randomBytes, timingSafeEqual } from "node:crypto";

// ---- 1. Errors (R19) --------------------------------------------------------------------------------------------

export class WebGuardError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.name = "WebGuardError";
    this.status = status;
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

/** The only messages a response ever carries: generic, per status (R19). */
export const GENERIC_MESSAGES = Object.freeze({
  400: "The request is not valid.", 401: "Sign in to continue.", 403: "The request was refused.", 404: "Not found.",
  409: "The request conflicts with the current state.", 413: "The request is too large.", 429: "Too many requests.",
  500: "Something went wrong.",
});
const CODE = /^[a-z][a-z0-9_]{0,63}$/;
const fail = (status, code, details) => new WebGuardError(status, code, GENERIC_MESSAGES[status] ?? GENERIC_MESSAGES[500], details);

/**
 * Error -> response for the app's global error handler (R19). Never copies an error's message, stack, query or
 * driver text. A 4xx from any utility keeps its status and code; everything else is a generic 500.
 */
export function toHttp(error) {
  const status = Number.isInteger(error?.status) && error.status >= 400 && error.status < 500 ? error.status : 500;
  if (status === 500) return { status, body: { error: "internal_error", message: GENERIC_MESSAGES[500] } };
  const body = { error: CODE.test(String(error.code)) ? error.code : "request_refused", message: GENERIC_MESSAGES[status] ?? GENERIC_MESSAGES[400] };
  const fields = error instanceof WebGuardError ? error.details?.problems?.filter((p) => p.reason !== "unknown_field").map((p) => p.field) : undefined;
  if (fields?.length) body.fields = fields;                       // schema names only; client-sent names are never echoed
  return { status, body };
}

// ---- 2. Logging rejections (R20) --------------------------------------------------------------------------------

const encoder = new TextEncoder();

/** Untrusted text made safe for one log line: backslash and control characters escaped, cut to `maxBytes` UTF-8 bytes. */
export function encodeLogText(value, maxBytes = 128) {
  const s = String(value).replace(/[\\\u0000-\u001f\u007f-\u009f\u2028\u2029]/g,
    (c) => (c === "\\" ? "\\\\" : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`));
  if (encoder.encode(s).length <= maxBytes) return s;
  let out = "";
  let used = 0;
  for (const ch of s) {
    const n = encoder.encode(ch).length;
    if (used + n > maxBytes - 3) break;
    out += ch;
    used += n;
  }
  return `${out}...`;
}

/**
 * Log a rejected request through `eventLogger.warn` (R20): the auditContext actor fields, the category and field
 * names, never the raw input. Returns false if the logger failed, so a 400 never turns into a 500.
 */
export async function logRejection({ eventLogger }, ctx, error) {
  const problems = error instanceof WebGuardError ? error.details?.problems ?? [] : [];
  const fields = {
    outcome: "denied",
    failureCategory: CODE.test(String(error?.code)) ? error.code : "rejected",
    status: Number.isInteger(error?.status) ? error.status : 400,
    actorId: encodeLogText(ctx?.actorId ?? "unattributed", 128),
    actorType: encodeLogText(ctx?.actorType ?? "system", 16),
    requestId: ctx?.requestId == null ? null : encodeLogText(ctx.requestId, 128),
    sourceAddress: ctx?.sourceAddress == null ? null : encodeLogText(ctx.sourceAddress, 45),
    problems: problems.slice(0, 20).map((p) => ({ field: p.field == null ? null : encodeLogText(p.field, 64), reason: p.reason })),
  };
  try {
    await eventLogger.warn("request rejected", fields);
    return true;
  } catch {
    return false;
  }
}

// ---- 3. Queries (R01-R03) ---------------------------------------------------------------------------------------

const IDENTIFIERS = new WeakSet();                               // only identifier() can mint one; a client object cannot
const SQL_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?$/;
const mint = (text) => { const id = Object.freeze({ text }); IDENTIFIERS.add(id); return id; };

/** A table or column name from a fixed map (R03, D1). Unknown key: 400. A bad name in the map itself: 500. */
export function identifier(fixedMap, key) {
  if (typeof key !== "string" || !Object.hasOwn(fixedMap, key)) throw fail(400, "invalid_name");
  const name = fixedMap[key];
  if (typeof name !== "string" || !SQL_NAME.test(name)) throw fail(500, "bad_fixed_map");
  return mint(name);
}

/** `ORDER BY` parts from request input (R03, D1): the column from the fixed map, the direction only ASC or DESC. */
export function sortClause(input, { columns, defaultSort, defaultDirection = "ASC" }) {
  const by = input?.sortBy;
  const column = identifier(columns, by === undefined || by === null || by === "" ? defaultSort : by);
  const dir = input?.dir ?? defaultDirection;
  const upper = typeof dir === "string" ? dir.toUpperCase() : "";
  if (upper !== "ASC" && upper !== "DESC") throw fail(400, "invalid_sort");
  return { column, direction: mint(upper) };
}

function queryBuilder(placeholder) {
  return function build(strings, ...values) {
    if (!Array.isArray(strings) || !Array.isArray(strings.raw)) throw fail(500, "sql_not_tagged");   // sql("..." + x)
    let text = strings[0];
    const params = [];
    values.forEach((value, i) => {
      if (IDENTIFIERS.has(value)) text += value.text;           // fixed-map names only (R03)
      else if (value === undefined) throw fail(500, "sql_undefined_value");
      else { params.push(value); text += placeholder(params.length); }   // every value bound (R01, R02)
      text += strings[i + 1];
    });
    return Object.freeze({ text, values: Object.freeze(params) });
  };
}
/** Tagged template for PostgreSQL drivers (`$1`, `$2`): `sql\`... WHERE email = ${email}\`` -> `{ text, values }`. */
export const sql = queryBuilder((n) => `$${n}`);
/** The same for SQLite and MySQL drivers (`?`). */
export const sqlite = queryBuilder(() => "?");

// ---- 4. Input (R04-R06) -----------------------------------------------------------------------------------------

/** D7 defaults: 1 MB for JSON and form bodies, 100 KB for sign-in, OTP and reset, nesting depth 32. */
export const BODY_LIMITS = Object.freeze({ default: 1_048_576, auth: 102_400, maxDepth: 32 });

function headerOf(headers, name) {
  const v = typeof headers?.get === "function" ? headers.get(name) ?? undefined : headers?.[name];
  return Array.isArray(v) ? null : v;                             // a repeated header is never trusted
}

/** Before reading the body (R06): `413` when Content-Length is over the limit; a malformed length is `400`. */
export function checkContentLength(headers, limit = BODY_LIMITS.default) {
  const raw = headerOf(headers, "content-length");
  if (raw === undefined) return;                                  // chunked: parseJson still counts the bytes
  if (typeof raw !== "string" || !/^\d{1,15}$/.test(raw)) throw fail(400, "invalid_length");
  if (Number(raw) > limit) throw fail(413, "body_too_large");
}

/** Parse a JSON body (R06): bytes counted first (413), depth checked before JSON.parse (400), bad JSON 400. */
export function parseJson(raw, { maxBytes = BODY_LIMITS.default, maxDepth = BODY_LIMITS.maxDepth } = {}) {
  const bytes = typeof raw === "string" ? encoder.encode(raw).length : raw instanceof Uint8Array ? raw.byteLength : -1;
  if (bytes < 0) throw fail(400, "invalid_body");
  if (bytes > maxBytes) throw fail(413, "body_too_large");
  let text;
  try { text = typeof raw === "string" ? raw : new TextDecoder("utf-8", { fatal: true }).decode(raw); }
  catch { throw fail(400, "invalid_body"); }
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (escaped) escaped = false;
      else if (c === 92) escaped = true;
      else if (c === 34) inString = false;
    } else if (c === 34) inString = true;
    else if (c === 91 || c === 123) { if (++depth > maxDepth) throw fail(400, "too_deep"); }
    else if (c === 93 || c === 125) depth--;
  }
  try { return JSON.parse(text); } catch { throw fail(400, "invalid_json"); }
}

const isPlainObject = (v) => v !== null && typeof v === "object" && [Object.prototype, null].includes(Object.getPrototypeOf(v));

function problemWith(value, rule, fromStrings) {
  let v = value;
  if (typeof v === "object") return { reason: "not_scalar" };    // { "$ne": null }, { "$regex": ".*" }, arrays (R04)
  if (fromStrings && typeof v === "string") {                    // query, path and header values arrive as text
    if ((rule.type === "integer" || rule.type === "number") && /^-?\d+(\.\d+)?$/.test(v)) v = Number(v);
    else if (rule.type === "boolean" && (v === "true" || v === "false")) v = v === "true";
  }
  switch (rule.type) {
    case "string":
      if (!Number.isInteger(rule.maxBytes)) throw new Error("string rule without maxBytes");   // fail closed below
      if (typeof v !== "string") return { reason: "type" };
      if (encoder.encode(v).length > rule.maxBytes) return { reason: "too_long" };              // bytes, not characters
      if (rule.pattern !== undefined && !(rule.pattern instanceof RegExp)) throw new Error("pattern must be a RegExp");
      if (rule.pattern && !new RegExp(rule.pattern.source, rule.pattern.flags.replace("g", "")).test(v)) return { reason: "pattern" };
      break;
    case "integer": case "number":
      if (rule.type === "integer" ? !Number.isSafeInteger(v) : typeof v !== "number" || !Number.isFinite(v)) return { reason: "type" };
      if ((rule.min !== undefined && v < rule.min) || (rule.max !== undefined && v > rule.max)) return { reason: "range" };
      break;
    case "boolean":
      if (typeof v !== "boolean") return { reason: "type" };
      break;
    default:
      throw new Error("unknown rule type");                      // fail closed below
  }
  if (rule.enum && !rule.enum.includes(v)) return { reason: "not_allowed" };
  return { value: v };
}

/**
 * Check one input location against a schema (R04, R05). Unknown fields, non-scalar values, wrong types, over-long
 * strings and values outside `enum` are each a 400 naming the field. Returns a new object with the schema's fields
 * only: input is never spread. Any exception inside the check denies with 400 (fail closed).
 */
export function validateInput(input, schema, { strings = false } = {}) {
  try {
    if (!isPlainObject(input)) throw fail(400, "invalid_input", { problems: [{ field: null, reason: "not_object" }] });
    const problems = [];
    for (const key of Object.keys(input))
      if (!Object.hasOwn(schema, key)) problems.push({ field: key.slice(0, 64), reason: "unknown_field" });   // encoded when logged
    const out = {};
    for (const [field, rule] of Object.entries(schema)) {
      const v = Object.hasOwn(input, field) ? input[field] : undefined;
      if (v === undefined || v === null || v === "") {
        if (rule.required) problems.push({ field, reason: "required" });
        continue;
      }
      const r = problemWith(v, rule, strings);
      if (r.reason) problems.push({ field, reason: r.reason });
      else out[field] = r.value;
    }
    if (problems.length) throw fail(400, "invalid_input", { problems });
    return out;
  } catch (e) {
    if (e instanceof WebGuardError) throw e;
    throw fail(400, "invalid_input", { problems: [{ field: null, reason: "validator_error" }] });
  }
}

// ---- 5. Output (R08, R11, R14) ----------------------------------------------------------------------------------

const HTML_ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;", "`": "&#96;" };
/** HTML body or quoted attribute text, for HTML built outside the template engine (emails, R07). */
export function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"'`]/g, (c) => HTML_ESCAPES[c]);
}

const NEVER_SCHEMES = ["javascript:", "data:", "vbscript:", "file:", "blob:"];
/** A user-supplied link (R11): the normalised URL when its scheme is allowed, otherwise null (render it inert). */
export function safeUrl(value, schemes = ["https:", "mailto:"]) {
  if (schemes.some((s) => NEVER_SCHEMES.includes(String(s).toLowerCase()))) throw fail(500, "unsafe_scheme_allowed");
  if (typeof value !== "string" || value.length > 2048) return null;
  let url;
  try { url = new URL(value); } catch { return null; }            // relative or malformed: not a user link
  return schemes.includes(url.protocol) ? url.href : null;
}

/** A spreadsheet cell that starts with one of these runs as a formula (R14). Same rule as 19's export. */
export const FORMULA_START = /^[=+\-@\t\r]/;
/** Cell text with a formula start neutralised by a leading apostrophe (R14). Idempotent. */
export function safeCell(value) {
  const s = value === null || value === undefined ? "" : String(value);
  return FORMULA_START.test(s) ? `'${s}` : s;
}
/** One quoted CSV field: formula-safe, quotes doubled. */
export function csvField(value) {
  return `"${safeCell(value).replace(/"/g, '""')}"`;
}

/** Payloads the bound htmlSanitizer must neutralise (T09). Rendered through `render` first when given (Markdown). */
export const SANITIZER_PROBES = Object.freeze([
  ["script", "<p>hi</p><script>alert(1)</script>"],
  ["img_onerror", "<img src=x onerror=alert(1)>"],
  ["iframe", '<iframe src="https://evil.example/"></iframe>'],
  ["javascript_href", '<a href="javascript:alert(1)">x</a>'],
  ["svg_onload", "<svg onload=alert(1)><circle r=1></circle></svg>"],
  ["object", '<object data="https://evil.example/x.swf"></object>'],
]);
const DANGEROUS_OUTPUT = /<\s*\/?\s*(script|iframe|object|embed)\b|<[^>]*\son[a-z]+\s*=|<[^>]*\b(href|src|action|formaction|xlink:href)\s*=\s*["']?\s*(javascript|data|vbscript):/i;

/**
 * Start-up self-test of the bound `htmlSanitizer` (R08): bold survives, every probe comes out inert. Otherwise raises
 * `html-sanitizer-unsafe` and throws 500, so the app does not serve rich text through a sanitiser that lets script by.
 */
export async function checkSanitizer({ htmlSanitizer, alertSink }, { render } = {}) {
  const clean = async (s) => String(await htmlSanitizer.clean(render ? await render(s) : s));
  const problems = [];
  try {
    if (!/<(b|strong)>bold<\/(b|strong)>/i.test(await clean("<b>bold</b>"))) problems.push("bold_removed");
  } catch { problems.push("bold_threw"); }
  for (const [name, probe] of SANITIZER_PROBES) {
    try { if (DANGEROUS_OUTPUT.test(await clean(probe))) problems.push(name); } catch { problems.push(`${name}_threw`); }
  }
  if (!problems.length) return { ok: true };
  await Promise.resolve(alertSink.raise("html-sanitizer-unsafe", { problems })).catch(() => {});
  throw fail(500, "sanitizer_unsafe", { problems });
}

// ---- 6. Headers (R12, R13, R15, R16) ----------------------------------------------------------------------------

const NOSNIFF = Object.freeze({ "X-Content-Type-Options": "nosniff" });
const NONCE = /^[A-Za-z0-9+/]{22,}={0,2}$/;
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/i;
const MEDIA_PARAM = /^[a-z0-9!#$&^_.+-]+=([a-z0-9!#$&^_.+-]+|"[^"\\\r\n]*")$/i;   // token=token or a quoted string, no CR/LF

/** A well-formed type with optional parameters, re-joined as `base; a=b`; otherwise octet-stream (R13). */
function downloadType(contentType) {
  const [base, ...params] = String(contentType).split(";").map((p) => p.trim());
  if (!MEDIA_TYPE.test(base) || params.some((p) => !MEDIA_PARAM.test(p))) return "application/octet-stream";
  return [base, ...params].join("; ");
}

/** A fresh CSP nonce for one response (R15): 16 random bytes, base64. */
export function newNonce() {
  return randomBytes(16).toString("base64");
}

/** Problems with a CSP string against R15; `[]` means it passes. Use on captured headers too (T18). */
export function checkCsp(policy) {
  const directives = new Map();
  for (const part of String(policy ?? "").split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name && !directives.has(name.toLowerCase())) directives.set(name.toLowerCase(), values);
  }
  const problems = [];
  const script = directives.get("script-src");
  if (!script) problems.push("script_src_missing");
  else {
    if (!script.some((v) => /^'(nonce|sha256|sha384|sha512)-/.test(v))) problems.push("no_nonce_or_hash");
    if (!script.includes("'strict-dynamic'")) problems.push("no_strict_dynamic");
  }
  for (const d of ["script-src", "default-src", "script-src-elem", "script-src-attr"]) {
    if (directives.get(d)?.includes("'unsafe-inline'")) problems.push("unsafe_inline");
    if (directives.get(d)?.includes("'unsafe-eval'")) problems.push("unsafe_eval");
  }
  if (directives.get("object-src")?.join(" ") !== "'none'") problems.push("object_src_not_none");
  if (!["'none'", "'self'"].includes(directives.get("base-uri")?.join(" "))) problems.push("base_uri_missing");
  if (!directives.get("frame-ancestors")?.length) problems.push("frame_ancestors_missing");
  if (!directives.get("report-uri")?.length && !directives.get("report-to")?.length) problems.push("no_reporting");
  return [...new Set(problems)];
}

/**
 * The `securityHeaders` binding (R12, R13, R15, R16). `html(nonce)` for pages, error pages and redirects; `json()` for
 * API responses; `download(filename, type)` for user uploads (D5 download only). D3: report-only needs
 * `reportOnlyUntil`; from that time the policy is enforced and `csp-report-only-expired` is raised once. Report-only
 * with no end is never run: the policy is enforced, `provisional` is true and `csp-report-only-without-end` is raised.
 */
export function createSecurityHeaders({ alertSink, clockSource }, { reportUri, frameAncestors = "'none'", mode = "enforce", reportOnlyUntil } = {}) {
  if (typeof reportUri !== "string" || !/^(https:\/\/[^\s;,"]+|\/[^\s;,"]*)$/.test(reportUri)) throw fail(500, "csp_report_uri_required");
  if (typeof frameAncestors !== "string" || !/^('none'|'self'|https:\/\/[^\s;,]+)( ('self'|https:\/\/[^\s;,]+))*$/.test(frameAncestors))
    throw fail(500, "csp_frame_ancestors_invalid");
  if (mode !== "enforce" && mode !== "report-only") throw fail(500, "csp_mode_invalid");
  const until = mode === "report-only" ? Date.parse(reportOnlyUntil ?? "") : NaN;
  const provisional = mode === "report-only" && Number.isNaN(until);                 // D3: never report-only indefinitely
  if (provisional) Promise.resolve(alertSink.raise("csp-report-only-without-end", { enforcing: true })).catch(() => {});
  let expiredRaised = false;

  function currentMode() {
    if (mode === "enforce" || provisional) return "enforce";
    if (clockSource.now().getTime() < until) return "report-only";
    if (!expiredRaised) {
      expiredRaised = true;
      Promise.resolve(alertSink.raise("csp-report-only-expired", { reportOnlyUntil })).catch(() => {});
    }
    return "enforce";
  }

  return Object.freeze({
    provisional,
    get mode() { return currentMode(); },
    html(nonce) {
      if (typeof nonce !== "string" || !NONCE.test(nonce)) throw fail(500, "csp_nonce_invalid");
      const policy = `script-src 'nonce-${nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; `
        + `frame-ancestors ${frameAncestors}; report-uri ${reportUri}; report-to csp`;
      const name = currentMode() === "enforce" ? "Content-Security-Policy" : "Content-Security-Policy-Report-Only";
      return { "Content-Type": "text/html; charset=utf-8", ...NOSNIFF, [name]: policy, "Reporting-Endpoints": `csp="${reportUri}"` };
    },
    json() {
      return { "Content-Type": "application/json; charset=utf-8", ...NOSNIFF };
    },
    download(filename, contentType = "application/octet-stream") {
      const type = downloadType(contentType);
      const name = String(filename ?? "download").normalize("NFC").slice(0, 150);
      const ascii = name.replace(/[^A-Za-z0-9._ -]/g, "_") || "download";
      const encoded = encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
      return {
        "Content-Type": type, ...NOSNIFF,
        "Content-Disposition": `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`,   // never inline (R12)
        "Content-Security-Policy": "sandbox; default-src 'none'",
      };
    },
  });
}

// ---- 7. Origins, CORS and CSRF (R17, R18, R20) ------------------------------------------------------------------

function normaliseOrigin(o) {
  let url;
  try { url = new URL(o); } catch { throw fail(500, "allowed_origin_invalid"); }
  if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.pathname !== "/" || url.search || url.hash
      || url.origin !== String(o).replace(/\/$/, "")) throw fail(500, "allowed_origin_invalid");
  return url.origin;
}

/** Exact-match origin allow list (R17, R18). `*`, `null`, paths and wildcards are refused at start-up. */
export function createOriginPolicy(allowedOrigins) {
  if (!Array.isArray(allowedOrigins) || !allowedOrigins.length) throw fail(500, "allowed_origins_required");
  const allowed = new Set(allowedOrigins.map(normaliseOrigin));
  const allows = (origin) => typeof origin === "string" && allowed.has(origin);
  return Object.freeze({
    allows,
    /** CORS headers for one response: the request's origin only when allowed, never a reflection of any origin (R18). */
    cors(origin, { credentials = false } = {}) {
      if (!allows(origin)) return { Vary: "Origin" };
      return { "Access-Control-Allow-Origin": origin, Vary: "Origin", ...(credentials ? { "Access-Control-Allow-Credentials": "true" } : {}) };
    },
  });
}

export const SAFE_METHODS = Object.freeze(["GET", "HEAD", "OPTIONS"]);
const CSRF_TOKEN = /^[A-Za-z0-9_-]{43}$/;
const AUDITABLE_ACTORS = ["user", "staff", "service"];

const pathParts = (p) => String(p ?? "").split(/[?#]/)[0].split("/").filter(Boolean);

/**
 * The `csrfGuard` binding for cookie-session routes (R17, D4). Strategy "synchronizer" (default): an allowed `Origin`
 * (or `Referer`) AND the session's token in the `x-csrf-token` header or `_csrf` form field. "origin-only": the origin
 * check alone. With no session yet (sign-in, sign-up, a signed-out form) the synchroniser strategy checks the origin
 * alone (`noSession: "origin"`, default) or refuses (`"refuse"`). `exempt` lists signed server-to-server routes
 * (`{ method, path, reason }`, `:name` matches one path segment): each is written to `eventLogger.warn` at start-up,
 * and a request there skips this check; the host must still check the route's own signature. A refusal is 403 and is
 * recorded as `authz.denied` (failureCategory `csrf_*`) through `auditRecorder` under `securityPurposeId`, also for
 * `anonymous` on a public route; with no actor at all (system / unattributed) it goes to `eventLogger.warn` (R20).
 */
export function createCsrfGuard({ auditRecorder, eventLogger }, { allowedOrigins, securityPurposeId, strategy = "synchronizer",
  tokenHeader = "x-csrf-token", tokenField = "_csrf", noSession = "origin", exempt = [] }) {
  const origins = createOriginPolicy(allowedOrigins);
  if (typeof securityPurposeId !== "string" || !securityPurposeId) throw fail(500, "security_purpose_required");
  if (strategy !== "synchronizer" && strategy !== "origin-only") throw fail(500, "csrf_strategy_invalid");
  if (noSession !== "origin" && noSession !== "refuse") throw fail(500, "csrf_no_session_invalid");
  if (!Array.isArray(exempt)) throw fail(500, "csrf_exempt_invalid");
  const exemptions = exempt.map((e) => {
    const method = String(e?.method ?? "").toUpperCase();
    if (!/^[A-Z]{3,10}$/.test(method) || typeof e?.path !== "string" || !e.path.startsWith("/") || typeof e?.reason !== "string" || !e.reason.trim())
      throw fail(500, "csrf_exempt_invalid");                                              // each names method, path and reason
    return Object.freeze({ method, path: e.path, reason: e.reason, parts: pathParts(e.path) });
  });
  if (exemptions.length && typeof eventLogger?.warn !== "function") throw fail(500, "csrf_exempt_needs_logger");
  for (const e of exemptions)                                                              // the start-up log (D6 register)
    Promise.resolve(eventLogger.warn("csrf exemption", { method: e.method, path: encodeLogText(e.path, 200), reason: encodeLogText(e.reason, 300) })).catch(() => {});
  const isExempt = (method, request) => {
    const parts = pathParts(request?.path ?? request?.url);
    return exemptions.some((e) => e.method === method && e.parts.length === parts.length
      && e.parts.every((s, i) => (s.startsWith(":") ? parts[i].length > 0 : s === parts[i])));
  };

  function originProblem(headers) {
    const origin = headerOf(headers, "origin");
    if (origin !== undefined) return origins.allows(origin) ? null : "csrf_origin";        // "null" and repeats fail too
    const referer = headerOf(headers, "referer");
    if (referer !== undefined) {
      let o;
      try { o = new URL(referer).origin; } catch { return "csrf_origin"; }
      return origins.allows(o) ? null : "csrf_origin";
    }
    return headerOf(headers, "sec-fetch-site") === "same-origin" ? null : "csrf_origin_missing";   // fail closed
  }

  function tokenProblem(request, session) {
    const expected = session?.csrfToken;
    if (typeof expected !== "string" || !CSRF_TOKEN.test(expected)) return "csrf_no_session_token";
    const fromHeader = headerOf(request.headers, tokenHeader);
    const given = typeof fromHeader === "string" ? fromHeader
      : isPlainObject(request.body) && typeof request.body[tokenField] === "string" ? request.body[tokenField] : undefined;
    if (given === undefined) return "csrf_token_missing";
    const a = Buffer.from(given);
    const b = Buffer.from(expected);
    return a.length === b.length && timingSafeEqual(a, b) ? null : "csrf_token_mismatch";
  }

  async function record(category, ctx) {
    if (AUDITABLE_ACTORS.includes(ctx?.actorType) && typeof ctx.actorId === "string") {        // anonymous too: 13 accepts csrf_*
      try {
        await auditRecorder.write({
          eventType: "authz.denied", outcome: "denied", actorId: ctx.actorId, actorType: ctx.actorType,
          resourceType: "endpoint", purposeId: securityPurposeId, failureCategory: category,
          ...(ctx.requestId ? { requestId: ctx.requestId } : {}), ...(ctx.sourceAddress ? { sourceAddress: ctx.sourceAddress } : {}),
        });
        return;
      } catch (e) {
        await Promise.resolve(eventLogger?.error?.("csrf denial could not be recorded", { failureCategory: category, cause: e?.code ?? e?.name })).catch(() => {});
      }
    }
    if (eventLogger) await logRejection({ eventLogger }, ctx, fail(403, category));
  }

  return Object.freeze({
    strategy,
    /**
     * The session's token, created on first use; `rotate: true` after sign-in or a privilege change (06). A frozen
     * session (09's `sessionGuard.check` view) is left as it is: store the returned token with
     * `sessionStore.setCsrfToken` when it differs from `session.csrfToken`.
     */
    issue(session, { rotate = false } = {}) {
      if (!session || typeof session !== "object") throw fail(500, "csrf_no_session");
      if (!rotate && typeof session.csrfToken === "string" && CSRF_TOKEN.test(session.csrfToken)) return session.csrfToken;
      const token = randomBytes(32).toString("base64url");
      if (!Object.isFrozen(session)) session.csrfToken = token;
      return token;
    },
    /** Resolves for safe methods and good requests; otherwise records the refusal and throws 403 (R17). */
    async verify(request, session, ctx) {
      const method = String(request?.method ?? "").toUpperCase();
      if (SAFE_METHODS.includes(method)) return;
      if (isExempt(method, request)) return;                                               // signed route: the host checks the signature
      const hasSession = session !== null && session !== undefined;
      const token = strategy === "synchronizer" && (hasSession || noSession === "refuse");
      const category = originProblem(request?.headers) ?? (token ? tokenProblem(request, session) : null);
      if (!category) return;
      await record(category, ctx);
      throw fail(403, "csrf_failed");
    },
  });
}
