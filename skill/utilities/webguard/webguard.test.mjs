// Control 10 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/webguard/webguard.test.mjs
// host-tested: T02, T10, T12, T22 (code and route review, SAST), T13, T19 (rendered UI), and the end-to-end halves of
// T01, T03, T06, T07, T11, T15, T16, T18, T21 (real routes, real database, real browser).

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BODY_LIMITS, WebGuardError, checkContentLength, checkCsp, checkSanitizer, createCsrfGuard, createOriginPolicy,
  createSecurityHeaders, csvField, encodeLogText, escapeHtml, identifier, logRejection, newNonce, parseJson, safeCell,
  safeUrl, sortClause, sql, sqlite, toHttp, validateInput,
} from "./webguard.mjs";
import { createAuditContext, createAuditRecorder, createMemoryAdapter } from "../audit/audit.mjs";

const ORIGIN = "https://app.example.in";
const clockAt = (iso) => ({ now: () => new Date(iso) });
const sink = () => { const alerts = []; return { alerts, raise: async (name, details) => { alerts.push({ name, ...details }); } }; };
const logger = () => { const lines = []; return { lines, warn: async (m, f) => { lines.push({ level: "warn", m, f }); }, error: async (m, f) => { lines.push({ level: "error", m, f }); } }; };
const refused = (status, code) => (e) => e instanceof WebGuardError && e.status === status && (!code || e.code === code);
const SORT = { columns: { name: "display_name", created: "created_at" }, defaultSort: "created" };

// ---- Queries ----------------------------------------------------------------------------------------------------

test("T01 a search term with ' OR 1=1-- is a bound value; the query text never changes", () => {
  const term = "' OR 1=1--";
  const q = sql`SELECT id FROM customers WHERE display_name ILIKE ${`%${term}%`} AND tenant_id = ${7}`;
  assert.equal(q.text, "SELECT id FROM customers WHERE display_name ILIKE $1 AND tenant_id = $2");
  assert.deepEqual(q.values, ["%' OR 1=1--%", 7]);
  assert.ok(!q.text.includes("OR 1=1"));
  const s = sqlite`SELECT id FROM customers WHERE email = ${term}`;
  assert.equal(s.text, "SELECT id FROM customers WHERE email = ?");
  assert.deepEqual(s.values, [term]);
});

test("T01 the sql tag refuses a concatenated string and an undefined value", () => {
  assert.throws(() => sql("SELECT * FROM t WHERE a = '" + "x" + "'"), refused(500, "sql_not_tagged"));
  assert.throws(() => sql`SELECT * FROM t WHERE a = ${undefined}`, refused(500, "sql_undefined_value"));
});

test("T03 a stored '; DROP TABLE x;-- read back by a job is bound again, never inlined", () => {
  const stored = "'; DROP TABLE x;--";
  const q = sql`INSERT INTO report_rows (label) VALUES (${stored})`;
  assert.equal(q.text, "INSERT INTO report_rows (label) VALUES ($1)");
  assert.deepEqual(q.values, [stored]);
  const forged = sql`SELECT * FROM t ORDER BY ${{ text: stored }}`;           // a look-alike identifier from input
  assert.equal(forged.text, "SELECT * FROM t ORDER BY $1");
});

test("T04 sort names come only from the fixed map and direction only as ASC or DESC", () => {
  const ok = sortClause({ sortBy: "name", dir: "desc" }, SORT);
  assert.equal(sql`SELECT * FROM c ORDER BY ${ok.column} ${ok.direction}`.text, "SELECT * FROM c ORDER BY display_name DESC");
  const dflt = sortClause({}, SORT);
  assert.equal(sql`ORDER BY ${dflt.column} ${dflt.direction}`.text, "ORDER BY created_at ASC");
  for (const sortBy of ["password_hash", "display_name; DROP TABLE c", "__proto__", "constructor", ["name"]])
    assert.throws(() => sortClause({ sortBy }, SORT), refused(400, "invalid_name"), String(sortBy));
  for (const dir of ["ASC; DROP TABLE c", "sideways", 1])
    assert.throws(() => sortClause({ sortBy: "name", dir }, SORT), refused(400, "invalid_sort"), String(dir));
  assert.throws(() => identifier({ x: "a b" }, "x"), refused(500, "bad_fixed_map"));
});

test("T05 operator objects and arrays are rejected with 400 in a login body", () => {
  const schema = { email: { type: "string", maxBytes: 254, required: true }, password: { type: "string", maxBytes: 128, required: true } };
  for (const password of [{ $ne: null }, { $regex: ".*" }, { $where: "1" }, ["a"]]) {
    assert.throws(() => validateInput({ email: "a@example.in", password }, schema), (e) =>
      refused(400, "invalid_input")(e) && e.details.problems.some((p) => p.field === "password" && p.reason === "not_scalar"));
  }
  assert.throws(() => validateInput({ email: "a@example.in", password: "x", $where: "1" }, schema), refused(400));
});

// ---- Validation -------------------------------------------------------------------------------------------------

test("T06 unknown fields, wrong types and over-long values (in bytes) are rejected, naming only schema fields", () => {
  const schema = { name: { type: "string", maxBytes: 8 }, age: { type: "integer", min: 0, max: 150 }, plan: { type: "string", maxBytes: 10, enum: ["free", "pro"] } };
  const cases = [
    [{ name: "ok", role: "admin" }, "unknown_field"], [{ age: "12" }, "type"], [{ age: 12.5 }, "type"], [{ age: 200 }, "range"],
    [{ name: "ééééé" }, "too_long"],                     // 5 characters, 10 bytes
    [{ plan: "enterprise" }, "not_allowed"],
  ];
  for (const [input, reason] of cases)
    assert.throws(() => validateInput(input, schema), (e) => refused(400)(e) && e.details.problems.some((p) => p.reason === reason), reason);
  const { body } = toHttp((() => { try { validateInput({ name: "x".repeat(9), "<script>": 1 }, schema); } catch (e) { return e; } })());
  assert.deepEqual(body.fields, ["name"]);              // the client-sent field name is not echoed
  const out = validateInput({ name: "Asha", age: 30 }, schema);
  assert.deepEqual(out, { name: "Asha", age: 30 });
  assert.deepEqual(validateInput({ name: "Asha", age: null }, schema), { name: "Asha" });   // a fresh copy, never the input
  const required = { email: { type: "string", maxBytes: 254, required: true } };
  for (const input of [{}, { email: "" }, { email: null }])
    assert.throws(() => validateInput(input, required), (e) => refused(400)(e) && e.details.problems[0].reason === "required");
});

test("T06 query, path and header values (text) are checked by the same schema", () => {
  const schema = { page: { type: "integer", min: 1, max: 1000 }, id: { type: "string", maxBytes: 36, pattern: /^[a-z0-9-]+$/ } };
  assert.deepEqual(validateInput({ page: "3", id: "a1-b2" }, schema, { strings: true }), { page: 3, id: "a1-b2" });
  assert.throws(() => validateInput({ page: "3abc" }, schema, { strings: true }), refused(400));
  assert.throws(() => validateInput({ id: "../etc" }, schema, { strings: true }), refused(400));
  assert.throws(() => validateInput({ page: { gt: "1" } }, schema, { strings: true }), refused(400));   // qs-style object
  assert.throws(() => validateInput(JSON.parse('{"__proto__": {"admin": true}, "page": 1}'), schema), (e) =>
    refused(400)(e) && e.details.problems.some((p) => p.reason === "unknown_field"));
  assert.equal({}.admin, undefined);
});

test("T07 an exception inside the validator denies with 400 (fail closed)", () => {
  const throwing = Object.defineProperty({}, "name", { enumerable: true, get() { throw new Error("boom"); } });
  assert.throws(() => validateInput(throwing, { name: { type: "string", maxBytes: 10 } }), (e) =>
    refused(400, "invalid_input")(e) && e.details.problems[0].reason === "validator_error");
  assert.throws(() => validateInput({ name: "x" }, { name: { type: "string" } }), refused(400));            // no maxBytes
  assert.throws(() => validateInput({ name: "x" }, { name: { type: "strnig", maxBytes: 5 } }), refused(400)); // typo
  assert.throws(() => validateInput("not an object", { name: { type: "string", maxBytes: 5 } }), refused(400));
});

test("T08 bodies over the D7 limit get 413 before parsing; nesting deeper than D7 gets 400", () => {
  assert.equal(BODY_LIMITS.default, 1_048_576);
  assert.equal(BODY_LIMITS.auth, 102_400);
  assert.equal(BODY_LIMITS.maxDepth, 32);
  assert.throws(() => checkContentLength({ "content-length": String(BODY_LIMITS.auth + 1) }, BODY_LIMITS.auth), refused(413));
  assert.doesNotThrow(() => checkContentLength({ "content-length": "100" }, BODY_LIMITS.auth));
  assert.throws(() => checkContentLength({ "content-length": "12, 13" }), refused(400));
  assert.throws(() => parseJson(`{"a":"${"x".repeat(200)}"}`, { maxBytes: 100 }), refused(413));        // chunked: no length header
  assert.throws(() => parseJson(`"${"é".repeat(60)}"`, { maxBytes: 100 }), refused(413));              // 120 bytes, 62 characters
  let parsed = false;
  const realParse = JSON.parse;
  JSON.parse = (...a) => { parsed = true; return realParse(...a); };
  try { assert.throws(() => parseJson("[".repeat(33) + "]".repeat(33)), refused(400, "too_deep")); } finally { JSON.parse = realParse; }
  assert.equal(parsed, false, "depth is checked before JSON.parse runs");
  assert.deepEqual(parseJson("[".repeat(32) + "]".repeat(32)).length, 1);
  assert.deepEqual(parseJson('{"a":"[[[[{{{{"}', { maxDepth: 1 }), { a: "[[[[{{{{" });                  // brackets in strings ignored
  assert.throws(() => parseJson("{bad"), refused(400, "invalid_json"));
});

// ---- Output -----------------------------------------------------------------------------------------------------

const allowListSanitizer = {                       // stands in for DOMPurify or sanitize-html: allow-list, no attributes
  clean: (html) => html.replace(/<(script|iframe|object|style)[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<\/?([a-z0-9]+)[^>]*>/gi, (m, tag) => (["b", "strong", "p", "em"].includes(tag.toLowerCase()) ? `<${m[1] === "/" ? "/" : ""}${tag.toLowerCase()}>` : "")),
};

test("T09 checkSanitizer passes an allow-list sanitiser: bold kept, script, onerror, iframe and javascript: removed", async () => {
  const alertSink = sink();
  assert.deepEqual(await checkSanitizer({ htmlSanitizer: allowListSanitizer, alertSink }), { ok: true });
  const markdown = (s) => s.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");             // raw HTML passes through, like most renderers
  assert.deepEqual(await checkSanitizer({ htmlSanitizer: allowListSanitizer, alertSink }, { render: markdown }), { ok: true });
  assert.equal(alertSink.alerts.length, 0);
});

test("T09 checkSanitizer fails start-up with an alert for a naive or over-eager sanitiser", async () => {
  const naive = { clean: (s) => s.replace(/<script[\s\S]*?<\/script>/gi, "") };
  const alertSink = sink();
  await assert.rejects(checkSanitizer({ htmlSanitizer: naive, alertSink }), (e) =>
    refused(500, "sanitizer_unsafe")(e) && ["img_onerror", "iframe", "javascript_href", "svg_onload"].every((p) => e.details.problems.includes(p)));
  assert.equal(alertSink.alerts[0].name, "html-sanitizer-unsafe");
  await assert.rejects(checkSanitizer({ htmlSanitizer: { clean: () => "" }, alertSink: sink() }), (e) => e.details.problems.includes("bold_removed"));
  await assert.rejects(checkSanitizer({ htmlSanitizer: { clean: () => { throw new Error("x"); } }, alertSink: sink() }), refused(500));
  assert.equal(toHttp(new WebGuardError(500, "sanitizer_unsafe", "x")).body.message, "Something went wrong.");
});

test("T11 escapeHtml makes <b> and {{7*7}} literal text for code-built HTML", () => {
  assert.equal(escapeHtml(`<b>Asha</b> {{7*7}} "q" 'a' \`t\` &`), "&lt;b&gt;Asha&lt;/b&gt; {{7*7}} &quot;q&quot; &#39;a&#39; &#96;t&#96; &amp;");
  assert.equal(escapeHtml(null), "");
});

test("T14 javascript:, data: and http: links are made inert; https: and mailto: are kept", () => {
  for (const bad of ["javascript:alert(1)", " JaVaScRiPt:alert(1)", "java\tscript:alert(1)", "data:text/html,<script>alert(1)</script>",
    "http://example.in", "vbscript:x", "/relative", "", null, 42, `https://x.in/${"a".repeat(3000)}`])
    assert.equal(safeUrl(bad), null, String(bad));
  assert.equal(safeUrl("https://example.in/a b"), "https://example.in/a%20b");
  assert.equal(safeUrl("mailto:dpo@example.in"), "mailto:dpo@example.in");
  assert.throws(() => safeUrl("x", ["https:", "javascript:"]), refused(500, "unsafe_scheme_allowed"));
});

test("T15 uploads are served as attachments in a sandbox, whatever their type or name", () => {
  const h = createSecurityHeaders({ alertSink: sink(), clockSource: clockAt("2027-01-01T00:00:00Z") }, { reportUri: "/csp-reports" });
  const d = h.download('evil".svg\r\nSet-Cookie: a=b', "image/svg+xml");
  assert.match(d["Content-Disposition"], /^attachment; filename="evil_.svg__Set-Cookie_ a_b"; filename\*=UTF-8''evil%22\.svg%0D%0ASet-Cookie%3A%20a%3Db$/);
  assert.ok(!/[\r\n]/.test(Object.values(d).join("")));
  assert.equal(d["Content-Security-Policy"], "sandbox; default-src 'none'");
  assert.equal(d["X-Content-Type-Options"], "nosniff");
  assert.equal(h.download("a.html", "text/html\r\nX: y")["Content-Type"], "application/octet-stream");
});

test("T15 a download type with parameters keeps them when the base type is well formed; a bad base or parameter is octet-stream", () => {
  const h = createSecurityHeaders({ alertSink: sink(), clockSource: clockAt("2027-01-01T00:00:00Z") }, { reportUri: "/csp-reports" });
  const type = (t) => h.download("x.csv", t)["Content-Type"];
  assert.equal(type("text/csv; charset=utf-8"), "text/csv; charset=utf-8");
  assert.equal(type('text/plain;charset="utf-8"'), 'text/plain; charset="utf-8"');
  for (const bad of ["text; charset=utf-8", "text/csv; charset", "text/csv; a=b\r\nX: y", 'text/csv; a="x"y"', "not a type"])
    assert.equal(type(bad), "application/octet-stream", bad);
});

test("T16 page, API, error and download headers all carry nosniff; JSON is application/json", () => {
  const h = createSecurityHeaders({ alertSink: sink(), clockSource: clockAt("2027-01-01T00:00:00Z") }, { reportUri: "/csp-reports" });
  const page = h.html(newNonce());
  const api = h.json();
  for (const headers of [page, api, h.download("x.csv", "text/csv")]) assert.equal(headers["X-Content-Type-Options"], "nosniff");
  assert.equal(api["Content-Type"], "application/json; charset=utf-8");
  assert.equal(page["Content-Type"], "text/html; charset=utf-8");
});

test("T17 export cells starting with = + - @ tab or CR open as text", () => {
  for (const v of ['=HYPERLINK("http://x")', "+1", "-1", "@SUM(A1)", "\tx", "\rx"]) assert.equal(safeCell(v), `'${v}`);
  assert.equal(safeCell("Asha"), "Asha");
  assert.equal(safeCell(safeCell("=1")), "'=1");                                  // idempotent
  assert.equal(csvField('=A1&"x"'), `"'=A1&""x"""`);
  assert.equal(safeCell(null), "");
});

// ---- Headers ----------------------------------------------------------------------------------------------------

test("T18 the HTML CSP is strict with a fresh nonce; a weak policy fails checkCsp", () => {
  const h = createSecurityHeaders({ alertSink: sink(), clockSource: clockAt("2027-01-01T00:00:00Z") }, { reportUri: "/csp-reports" });
  const [n1, n2] = [newNonce(), newNonce()];
  assert.notEqual(n1, n2);
  const policy = h.html(n1)["Content-Security-Policy"];
  assert.deepEqual(checkCsp(policy), []);
  assert.ok(policy.includes(`'nonce-${n1}'`));
  assert.ok(!/unsafe-inline|unsafe-eval/.test(policy));
  assert.deepEqual(checkCsp("script-src 'self' 'unsafe-inline'").sort(),
    ["base_uri_missing", "frame_ancestors_missing", "no_nonce_or_hash", "no_reporting", "no_strict_dynamic", "object_src_not_none", "unsafe_inline"]);
  assert.ok(checkCsp(policy.replace("'strict-dynamic'", "'strict-dynamic' 'unsafe-eval'")).includes("unsafe_eval"));
  assert.ok(checkCsp(policy.replace("object-src 'none'", "object-src 'self'")).includes("object_src_not_none"));
  assert.throws(() => h.html("short"), refused(500, "csp_nonce_invalid"));
  assert.throws(() => h.html(`${n1}; script-src *`), refused(500, "csp_nonce_invalid"));
  assert.throws(() => createSecurityHeaders({ alertSink: sink(), clockSource: clockAt("2027-01-01T00:00:00Z") }, {}), refused(500, "csp_report_uri_required"));
});

test("T20 report-only runs until the D3 end, then enforces with one alert; report-only with no end enforces, provisional", () => {
  let now = "2027-01-01T00:00:00Z";
  const alertSink = sink();
  const h = createSecurityHeaders({ alertSink, clockSource: { now: () => new Date(now) } },
    { reportUri: "https://reports.example.in/csp", mode: "report-only", reportOnlyUntil: "2027-02-01T00:00:00Z" });
  assert.equal(h.provisional, false);
  assert.ok("Content-Security-Policy-Report-Only" in h.html(newNonce()));
  assert.equal(h.mode, "report-only");
  now = "2027-02-01T00:00:00Z";
  assert.ok("Content-Security-Policy" in h.html(newNonce()));
  h.html(newNonce());
  assert.equal(alertSink.alerts.filter((a) => a.name === "csp-report-only-expired").length, 1);

  const noEnd = sink();
  const p = createSecurityHeaders({ alertSink: noEnd, clockSource: clockAt("2027-01-01T00:00:00Z") }, { reportUri: "/csp", mode: "report-only" });
  assert.equal(p.provisional, true);
  assert.equal(p.mode, "enforce");
  assert.ok("Content-Security-Policy" in p.html(newNonce()));
  assert.equal(noEnd.alerts[0].name, "csp-report-only-without-end");
});

// ---- CSRF and CORS ----------------------------------------------------------------------------------------------

function csrfSetup(opts = {}) {
  const writes = [];
  const eventLogger = logger();
  const auditRecorder = { write: async (event) => { if (opts.auditDown) throw Object.assign(new Error("down"), { code: "audit_unavailable" }); writes.push(event); return { status: "written" }; } };
  const guard = createCsrfGuard({ auditRecorder, eventLogger }, { allowedOrigins: [ORIGIN], securityPurposeId: "security-monitoring", ...opts.options });
  const session = { actorId: "u_1", actorType: "user" };
  const token = guard.issue(session);
  const ctx = { actorId: "u_1", actorType: "user", requestId: "req-1", sourceAddress: "203.0.113.9" };
  return { guard, session, token, ctx, writes, eventLogger };
}

test("T21 a cross-site POST without the token, with a wrong token, a foreign Origin or no origin gets 403", async () => {
  const { guard, session, token, ctx, writes } = csrfSetup();
  const post = (headers, body) => guard.verify({ method: "POST", headers, body }, session, ctx);
  await post({ origin: ORIGIN, "x-csrf-token": token });                                       // passes
  await post({ origin: ORIGIN }, { _csrf: token });                                            // form field passes
  await post({ referer: `${ORIGIN}/settings`, "x-csrf-token": token });                        // Referer fallback
  const cases = [
    [{ origin: ORIGIN }, "csrf_token_missing"],
    [{ origin: ORIGIN, "x-csrf-token": token.replace(/.$/, (c) => (c === "A" ? "B" : "A")) }, "csrf_token_mismatch"],
    [{ origin: ORIGIN, "x-csrf-token": `${token}x` }, "csrf_token_mismatch"],
    [{ origin: "https://evil.example", "x-csrf-token": token }, "csrf_origin"],
    [{ origin: "https://app.example.in.evil.example", "x-csrf-token": token }, "csrf_origin"],
    [{ origin: "null", "x-csrf-token": token }, "csrf_origin"],
    [{ origin: [ORIGIN, ORIGIN], "x-csrf-token": token }, "csrf_origin"],
    [{ "x-csrf-token": token }, "csrf_origin_missing"],
    [{ "x-csrf-token": token, "sec-fetch-site": "cross-site" }, "csrf_origin_missing"],
  ];
  for (const [headers, category] of cases) {
    await assert.rejects(post(headers), refused(403, "csrf_failed"), category);
    assert.equal(writes.at(-1).failureCategory, category);
  }
  assert.equal(writes.length, cases.length);
  assert.ok(writes.every((w) => w.eventType === "authz.denied" && w.outcome === "denied" && w.purposeId === "security-monitoring" && w.actorId === "u_1"));
  await assert.rejects(guard.verify({ method: "POST", headers: { origin: ORIGIN, "x-csrf-token": token } }, {}, ctx), refused(403));   // no session token
  await assert.rejects(guard.verify({ method: "", headers: {} }, session, ctx), refused(403));     // unknown method is unsafe
  await guard.verify({ method: "GET", headers: {} }, session, ctx);                               // safe methods pass
});

test("T21 the token is 32 random bytes per session, rotated on demand; origin-only mode checks the origin alone", async () => {
  const { guard, session, token } = csrfSetup();
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(guard.issue(session), token);
  const rotated = guard.issue(session, { rotate: true });
  assert.notEqual(rotated, token);
  assert.notEqual(guard.issue({}), guard.issue({}));
  const o = csrfSetup({ options: { strategy: "origin-only" } });
  await o.guard.verify({ method: "DELETE", headers: { origin: ORIGIN } }, {}, o.ctx);
  await assert.rejects(o.guard.verify({ method: "DELETE", headers: { origin: "https://evil.example" } }, {}, o.ctx), refused(403));
  assert.throws(() => createCsrfGuard({ auditRecorder: { write: async () => {} } }, { allowedOrigins: ["*"], securityPurposeId: "s" }), refused(500));
  assert.throws(() => createCsrfGuard({ auditRecorder: { write: async () => {} } }, { allowedOrigins: [`${ORIGIN}/app`], securityPurposeId: "s" }), refused(500));
});

test("T21 with no session yet (sign-in, sign-up) the default guard checks the origin alone; noSession refuse demands a token", async () => {
  const { guard, ctx, writes } = csrfSetup();
  const anon = { actorId: "anonymous", actorType: "user", requestId: "req-2", sourceAddress: "203.0.113.9" };
  await guard.verify({ method: "POST", path: "/api/auth/signin", headers: { origin: ORIGIN } }, undefined, anon);      // passes: no token exists yet
  await guard.verify({ method: "POST", path: "/api/auth/signup", headers: { referer: `${ORIGIN}/join` } }, null, anon);
  await assert.rejects(guard.verify({ method: "POST", path: "/api/auth/signin", headers: { origin: "https://evil.example" } }, undefined, anon), refused(403));
  await assert.rejects(guard.verify({ method: "POST", path: "/api/auth/signin", headers: {} }, undefined, anon), refused(403));
  assert.deepEqual(writes.map((w) => w.failureCategory), ["csrf_origin", "csrf_origin_missing"]);
  // a session object without a token is not "no session": still refused (csrf_no_session_token)
  await assert.rejects(guard.verify({ method: "POST", headers: { origin: ORIGIN } }, { actorId: "u_1" }, ctx), refused(403));
  const strict = csrfSetup({ options: { noSession: "refuse" } });
  await assert.rejects(strict.guard.verify({ method: "POST", headers: { origin: ORIGIN } }, undefined, anon), refused(403));
  assert.equal(strict.writes.at(-1).failureCategory, "csrf_no_session_token");
  assert.throws(() => csrfSetup({ options: { noSession: "allow" } }), refused(500));
});

test("T21 an exempt signed server-to-server route skips the check, is logged at start-up, and nothing else is exempt", async () => {
  const exempt = [{ method: "POST", path: "/api/consent-manager/:id/consents", reason: "HMAC-signed by the Consent Manager; no cookie" }];
  const { guard, session, ctx, writes, eventLogger } = csrfSetup({ options: { exempt } });
  await new Promise((r) => setImmediate(r));
  assert.deepEqual(eventLogger.lines.map((l) => [l.level, l.m, l.f.method, l.f.path]), [["warn", "csrf exemption", "POST", "/api/consent-manager/:id/consents"]]);
  await guard.verify({ method: "POST", path: "/api/consent-manager/cm-1/consents", headers: { origin: "https://cm.example" } }, session, ctx);   // the host checks the signature
  await guard.verify({ method: "POST", url: "/api/consent-manager/cm-1/consents?x=1", headers: {} }, undefined, ctx);
  for (const [method, path] of [["PUT", "/api/consent-manager/cm-1/consents"], ["POST", "/api/consent-manager/consents"], ["POST", "/api/consent-manager/cm-1/consents/x"]])
    await assert.rejects(guard.verify({ method, path, headers: { origin: "https://cm.example" } }, session, ctx), refused(403), `${method} ${path}`);
  assert.equal(writes.length, 3);
  for (const bad of [[{ method: "POST", path: "/x" }], [{ method: "POST", path: "x", reason: "r" }], [{ path: "/x", reason: "r" }], "POST /x"])
    assert.throws(() => csrfSetup({ options: { exempt: bad } }), refused(500));
  assert.throws(() => createCsrfGuard({ auditRecorder: { write: async () => {} } }, { allowedOrigins: [ORIGIN], securityPurposeId: "s", exempt }), refused(500));   // no logger
});

test("T21 issue leaves a frozen session (09's check view) unchanged and returns a fresh token to store", () => {
  const { guard } = csrfSetup();
  const view = Object.freeze({ actorId: "u_1", csrfToken: null });
  const token = guard.issue(view);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(view.csrfToken, null);
  const stored = Object.freeze({ csrfToken: token });
  assert.equal(guard.issue(stored), token);
  assert.notEqual(guard.issue(stored, { rotate: true }), token);
});

test("T21 a CSRF refusal still refuses when the audit store is down, and says so through eventLogger", async () => {
  const { guard, session, ctx, eventLogger } = csrfSetup({ auditDown: true });
  await assert.rejects(guard.verify({ method: "POST", headers: { origin: "https://evil.example" } }, session, ctx), refused(403));
  assert.ok(eventLogger.lines.some((l) => l.level === "error" && l.f.failureCategory === "csrf_origin"));
});

test("T23 CORS never reflects a foreign Origin and never sends credentials for one", () => {
  const policy = createOriginPolicy([ORIGIN, "https://admin.example.in"]);
  assert.deepEqual(policy.cors("https://evil.example", { credentials: true }), { Vary: "Origin" });
  assert.deepEqual(policy.cors("null", { credentials: true }), { Vary: "Origin" });
  assert.deepEqual(policy.cors(ORIGIN, { credentials: true }),
    { "Access-Control-Allow-Origin": ORIGIN, Vary: "Origin", "Access-Control-Allow-Credentials": "true" });
  assert.throws(() => createOriginPolicy(["*"]), refused(500));
  assert.throws(() => createOriginPolicy([]), refused(500));
});

// ---- Errors and logging -----------------------------------------------------------------------------------------

test("T24 a query error and an unknown error give a generic message with no SQL, driver text or stack", () => {
  const driver = Object.assign(new Error('syntax error at or near "FROM" in SELECT * FROM users WHERE password = \'hunter2\''), { code: "42601" });
  for (const error of [driver, new TypeError("Cannot read properties of undefined"), "plain string", null]) {
    const { status, body } = toHttp(error);
    assert.equal(status, 500);
    assert.deepEqual(body, { error: "internal_error", message: "Something went wrong." });
  }
  const foreign = Object.assign(new Error("subject u_9 not found in tenant t_2"), { status: 404, code: "not_found" });
  assert.deepEqual(toHttp(foreign), { status: 404, body: { error: "not_found", message: "Not found." } });
  const oddCode = Object.assign(new Error("x"), { status: 409, code: "Bad Code <b>" });
  assert.equal(toHttp(oddCode).body.error, "request_refused");
});

test("T25 a rejected request is logged with actor fields, category and encoded field names, never the raw value", async () => {
  const eventLogger = logger();
  const ctx = { actorId: "u_1", actorType: "user", requestId: "req-2", sourceAddress: "203.0.113.9" };
  let error;
  try { validateInput({ "name\nFAKE 2027 auth.signin success u_admin": "secret-value-123", age: "x" }, { age: { type: "integer" } }); } catch (e) { error = e; }
  assert.equal(await logRejection({ eventLogger }, ctx, error), true);
  const line = eventLogger.lines[0];
  assert.equal(line.level, "warn");
  assert.deepEqual(Object.keys(line.f).sort(), ["actorId", "actorType", "failureCategory", "outcome", "problems", "requestId", "sourceAddress", "status"]);
  assert.equal(line.f.failureCategory, "invalid_input");
  const serialised = JSON.stringify(line.f);
  assert.ok(!serialised.includes("secret-value-123"), "no raw value");
  assert.ok(!line.f.problems.some((p) => /[\n\r]/.test(p.field ?? "")), "no raw newline in a field name");
  assert.ok(line.f.problems.some((p) => p.field?.startsWith("name\\u000aFAKE")));
  assert.equal(encodeLogText("a\\u000ab"), "a\\\\u000ab");                         // a typed escape is not mistaken for one
  assert.equal(encodeLogText("€".repeat(100), 10), "€€...");                        // cut by bytes
  assert.equal(await logRejection({ eventLogger: { warn: async () => { throw new Error("down"); } } }, ctx, error), false);
});

test("T25 with the real auditRecorder and auditContext (default options), a CSRF refusal is a valid authz.denied record", async () => {
  const adapter = createMemoryAdapter();
  const alertSink = sink();
  const auditRecorder = createAuditRecorder({ adapter, clockSource: clockAt("2027-01-05T10:00:00.000Z"), alertSink });
  const auditContext = createAuditContext({ clientAddressResolver: { resolve: (req) => req.ip } });
  const eventLogger = logger();
  const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger }, { allowedOrigins: [ORIGIN], securityPurposeId: "security-monitoring" });
  const req = { method: "POST", ip: "203.0.113.9", requestId: "req-3", session: { actorId: "u_1", actorType: "user" },
    headers: { origin: "https://evil.example" }, body: { actorId: "u_admin" } };
  csrfGuard.issue(req.session);
  await assert.rejects(csrfGuard.verify(req, req.session, auditContext.fromRequest(req)), refused(403));
  const [record] = adapter.records();
  assert.equal(record.eventType, "authz.denied");
  assert.equal(record.outcome, "denied");
  assert.equal(record.actorId, "u_1");                                            // from the session, not the body
  assert.equal(record.requestId, "req-3");
  assert.equal(record.sourceAddress, "203.0.113.9");
  assert.equal(record.purposeId, "security-monitoring");
  assert.equal(record.failureCategory, "csrf_origin");
  assert.equal(eventLogger.lines.length, 0);
  assert.equal(alertSink.alerts.length, 0);

  // No session: nothing to attribute, so no system/unattributed audit write; the refusal goes to eventLogger.
  const anon = { method: "POST", ip: "203.0.113.9", requestId: "req-4", headers: { origin: "https://evil.example" } };
  await assert.rejects(csrfGuard.verify(anon, anon.session, auditContext.fromRequest(anon)), refused(403));
  assert.equal(adapter.records().length, 1);
  assert.equal(eventLogger.lines[0].f.failureCategory, "csrf_origin");
  assert.equal(eventLogger.lines[0].f.actorId, "unattributed");
  // A public route (auditContext publicRoute: true): user / anonymous, which 13 accepts for a csrf_* denial and does not alert.
  await assert.rejects(csrfGuard.verify(anon, anon.session, auditContext.fromRequest(anon, { publicRoute: true })), refused(403));
  assert.equal(adapter.records().length, 2);
  assert.deepEqual([adapter.records()[1].actorId, adapter.records()[1].actorType, adapter.records()[1].failureCategory], ["anonymous", "user", "csrf_origin"]);
  assert.equal(eventLogger.lines.length, 1);
  assert.equal(alertSink.alerts.length, 0);
});
