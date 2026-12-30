# Control 10: SQL Injection, XSS and CSRF Protection (keep user data from being run as instructions)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 10 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, injection and browser protection |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(g). A breach that results is notified under s.8(6) and r.7 (see 30). See `../reference/dpdp-law.md` |
| Also | OWASP ASVS 5.0 V1 (encoding and sanitisation), V2 (validation), V3 (web frontend), V16 (logging and errors); OWASP Cheat Sheets (SQL Injection, XSS, DOM XSS, CSRF, CSP, CSV Injection) |
| Commencement | r.6 security safeguards: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never for a product that holds personal data. The CSRF rows (R17) do not apply to an API that takes no cookie or other ambient credential; record that in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `dataAccessLayer`, `inputValidator`, `htmlSanitizer`, `urlGuard`, `securityHeaders`, `csrfGuard`, `eventLogger`, `redactionFilter`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/webguard/` (`webguard.mjs`, types in `webguard.d.mts`, tests in `webguard.test.mjs` named by T-ID). Most of this control is framework configuration; the utility's README says which part is which |
| Related controls | 07 Role-based access (database account privileges), 09 Auto logout, 12 Rate limits, 13 CRUD logs, 15 Log retention, 19 Downloadable data, 22 SAST, 24 Security UAT, 25 TLS, 30 Breach notice |

## 1. Objective

Input from users, files and other systems is only ever data. It never becomes part of a query, a script, a template
or a spreadsheet formula, and a third-party site cannot make a signed-in browser change state (s.8(4), s.8(5),
r.6(1)(b), r.6(1)(g)). An auditor sees the rules in code, the headers on responses, rejected attempts in the log, and
passing tests.

## 2. Scope

**In scope:** every query (SQL, NoSQL, ORM, stored procedure), every input location (body, query, path, header,
upload, import), every place untrusted data is written to a page, email, link or export, every HTML and API
response's headers, every state-changing route on a cookie session, and error responses.

**Owned elsewhere:** database account privileges (see 07); cookie flags and `SameSite` (see 09); HSTS (see 25); rate
limits (see 12); log retention (see 15); SAST rules (see 22); breach notice (see 30).

## 3. Legal and standards basis

The law does not name injection, XSS or CSRF; this control is one of the safeguards L1–L4 ask for.

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(4) | "Appropriate technical and organisational measures" | Law |
| L2 | s.8(5) | "Reasonable security safeguards to prevent personal data breach" | Law |
| L3 | r.6(1)(b) | Measures "to control access to the computer resources" | Rule |
| L4 | r.6(1)(g) | Technical and organisational measures to make the safeguards work | Rule |
| L5 | s.8(6), r.7 | A breach that results is notified (see 30) | Law, Rule |
| S1 | OWASP SQL Injection Prevention Cheat Sheet | Bound parameters; allow-listed names; no operator objects from input | Standard |
| S2 | OWASP ASVS 5.0 V1 | Encoding and sanitisation; the same rule for stored and indirect values | Standard |
| S3 | OWASP ASVS 5.0 V2 | Server-side validation of every input against a schema | Standard |
| S4 | OWASP XSS Prevention Cheat Sheet | Context encoding, sanitised HTML sinks, no script sinks, untrusted uploads | Standard |
| S5 | OWASP DOM-based XSS Prevention Cheat Sheet | DOM sources are untrusted; `postMessage` origin checks | Standard |
| S6 | OWASP ASVS 5.0 V3 | `nosniff`, correct `Content-Type`, CORS without credentialed reflection | Standard |
| S7 | OWASP CSV Injection | Neutralise formula starts in exported cells | Standard |
| S8 | OWASP Content Security Policy Cheat Sheet | Strict nonce or hash CSP with reporting | Standard |
| S9 | OWASP CSRF Prevention Cheat Sheet | No state change on safe methods; token or origin check | Standard |
| S10 | OWASP ASVS 5.0 V16 | Generic errors; security events logged without raw input; log injection stopped | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Sort and filter names from a request | A fixed list per endpoint / any column of the entity / any column minus a deny list | A fixed list per endpoint, because it is the OWASP primary defence and stops callers sorting or filtering on sensitive columns | Engineering lead |
| D2 | Where rich text is sanitised | At output / on save / both | At output always, plus on save when content leaves the app (email, export), because output is the last step before the browser | Engineering lead |
| D3 | CSP rollout | Enforce the strict policy now / report-only for one release, then enforce / report-only indefinitely | Report-only for one release with reports watched, then enforce, because an unaudited page can break. Report-only indefinitely is not allowed | Security lead |
| D4 | CSRF defence for cookie sessions | Synchroniser token / signed double-submit token bound to the session / `Origin` (or `Sec-Fetch-Site`) check only | Synchroniser token plus the `Origin` check, because the token covers old browsers and the check costs nothing | Security lead |
| D5 | Serving user uploads | Download only (`Content-Disposition: attachment`) / a separate sandbox origin for inline preview | Download only, because an inline SVG or HTML on the app origin runs script | Security lead |
| D6 | Exceptions | None / written, time-limited, approved by the security owner and kept in a register | The register, because an auditor will ask how exceptions are controlled | Security lead |
| D7 | Request body limits | One global limit / per route class | 1 MB for JSON and form bodies, 100 KB for sign-in, OTP and reset bodies, JSON nesting depth 32, uploads limited per route to the largest file the feature needs (policy), because a parser that reads first and checks later can be exhausted | Engineering lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Queries

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every value in a SQL query is a bound parameter of the driver or ORM, never concatenated or interpolated into the query text. Client-side parameterisation by the driver is acceptable | MUST | S1 | T01, T02 |
| R02 | Raw-query and raw-fragment ORM APIs, dynamic SQL in stored procedures, and values read from storage, files or other services follow R01. Database account privileges: see 07 | MUST | S2 | T02, T03 |
| R03 | A table, column or sort name from a request is mapped to a value from a fixed set (D1); sort direction to the literal `ASC` or `DESC` | MUST | S1 | T04 |
| R04 | A NoSQL or ORM filter accepts only scalar values of the expected type for user fields, so `{"$ne": null}`, `$where`, `$regex` and similar operator objects are rejected | MUST | S1 | T05 |

### 5.2 Validation

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R05 | Every input location (body, query, path, header, upload, import) is validated on the server against a schema with types, lengths and allowed values; failure returns a client error and stops processing; an exception inside the validator also denies. Validation at a gateway alone does not count. Where a schema is bound, an unknown or over-long field is refused here with `400`, before rate limits, attempt records or rights intake (12, 14, 31) see it | MUST | S3 | T06, T07 |
| R06 | Body size, nesting depth and upload limits follow D7 and are enforced before the body is parsed; an oversized body gets `413`. Rate limits: see 12 | MUST | P1, S3 | T08 |

### 5.3 Output and the browser

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R07 | Untrusted data is encoded for its output context (HTML body, attribute, JavaScript, URL, CSS) by the template engine; templates are never built from untrusted input | MUST | S4 | T11 |
| R08 | Untrusted data reaches an HTML sink or escape hatch (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`, the Jinja/Django `safe` filter, raw HTML through a Markdown renderer) only through `htmlSanitizer` (D2). Sanitised HTML is not modified, re-parsed or concatenated afterwards | MUST | S4 | T09, T10, T12 |
| R09 | Untrusted data never reaches `eval`, `new Function`, string `setTimeout`/`setInterval` or string event handlers | MUST | S4 | T12 |
| R10 | DOM-XSS sources (`location.hash`, `location.search`, `document.referrer`, `window.name`, `postMessage` data) are untrusted, and a `message` handler checks `event.origin` | MUST | S5 | T13 |
| R11 | User-supplied links are limited to `https:` and `mailto:` through `urlGuard` | MUST | P1 | T14 |
| R12 | Uploaded SVG, HTML and XML are never served inline from the app origin; a preview of untrusted HTML runs only on the sandbox origin or in an `<iframe sandbox>` with no allowances (D5) | MUST | S4 | T15 |
| R13 | Every response carries `X-Content-Type-Options: nosniff` and a correct `Content-Type`; JSON is sent as `application/json`, never `text/html` | MUST | S6 | T16 |
| R14 | Spreadsheet and CSV exports prefix a single quote to any cell that starts with `=`, `+`, `-`, `@`, tab (0x09) or carriage return (0x0D) | MUST | S7 | T17 |

### 5.4 Headers and CSRF

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R15 | Every HTML response carries a strict CSP from `securityHeaders`: `script-src` with a per-response nonce or hashes plus `'strict-dynamic'`, no `'unsafe-inline'` or `'unsafe-eval'`, `object-src 'none'`, `base-uri 'none'` (or `'self'`), and `frame-ancestors`, with reports sent to a monitored endpoint. HSTS: see 25. Cookie flags: see 09 | MUST | S8 | T18, T19 |
| R16 | A report-only CSP has a recorded end (D3); after it the policy is enforced. Report-only indefinitely is not allowed | MUST | P1, S8 | T20 |
| R17 | A state-changing request never uses `GET` or `HEAD`, and on a cookie session passes a `SameSite` cookie (see 09) and also `csrfGuard`: a synchroniser token, a session-bound double-submit token, or an `Origin` check against an allow list (D4). The token is kept with the session (09 R20) and replaced at sign-in. Before a session exists (sign-in, sign-up) the `Origin` check applies alone. A signed server-to-server route with no ambient credential may be a D6 exception: listed with its reason, logged at start-up, and still checked by its own signature | MUST | S9 | T21, T22 |
| R18 | CORS never reflects an arbitrary `Origin` with `Access-Control-Allow-Credentials: true` | MUST | S6 | T23 |

### 5.5 Errors and logging

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R19 | Error responses are generic and never contain stack traces, query text, driver messages, secrets or tokens | MUST | S10 | T24 |
| R20 | Rejected input and CSRF failures are logged through `eventLogger` (CSRF refusals also as `authz.denied` through `auditRecorder`) with the canonical fields (see 13), without the raw input, and with untrusted text encoded to stop log injection; `redactionFilter` is applied to any free text. Retention: see 15 | MUST | S10 | T25 |

## 6. Configuration baseline

| Setting | Required value | Where |
|---|---|---|
| CSP (HTML responses) | `script-src 'nonce-<fresh>' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-uri <endpoint>` | `securityHeaders.html(nonce)` |
| CSP mode | `Content-Security-Policy-Report-Only` until the D3 date, then `Content-Security-Policy` | `createSecurityHeaders` options |
| Every response | `X-Content-Type-Options: nosniff`; `Content-Type` with charset | `securityHeaders` |
| User uploads | `Content-Disposition: attachment`; `Content-Security-Policy: sandbox` | `securityHeaders.download(...)` |
| Body limits | 1 MB default, 100 KB sign-in/OTP/reset, depth 32 (D7) | Body parser and `parseJson` |
| CSRF | Token in `x-csrf-token` header or `_csrf` field, plus allowed `Origin` | `csrfGuard.verify` |
| CORS | Exact-match allow list; never `*` with credentials | `createOriginPolicy` |

## 7. Request flow

```mermaid
flowchart LR
    A[Request] --> B{Content-Length within D7?}
    B -- no --> X1[413]
    B -- yes --> C{Unsafe method on a cookie session?}
    C -- yes --> D{csrfGuard: origin and token}
    D -- fail --> X2[403 + authz.denied]
    C -- no --> E
    D -- pass --> E{inputValidator per location}
    E -- fail --> X3[400 + eventLogger]
    E -- pass --> F[dataAccessLayer: bound values]
    F --> G[Response with securityHeaders]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report: frameworks, data access library, template engine, sanitiser, where headers
   are set, how sessions are carried (cookie or header), and every input entry point. Resolve the bindings, then ask
   D1–D7.
2. **Queries:** route all database access through `dataAccessLayer`. Search for string-built queries, raw fragments
   and NoSQL filters built from request objects; fix each (the utility's `sql` tag and `sortClause`). Add a SAST rule
   (see 22).
3. **Input:** put `inputValidator` in front of every route for every input location, with size limits before
   parsing. Wrap the chosen sanitiser in `htmlSanitizer` and run `checkSanitizer` at start-up; make every escape
   hatch in R08 go through it. Use `urlGuard` wherever a URL is written to a page.
4. **Headers and CSRF:** set `securityHeaders` at the delivery point (fresh nonce per response, `nosniff`,
   `Content-Type`, uploads per D5), and add `csrfGuard` to every state-changing cookie-session route (D4), with the
   actor from `auditContext`. The token is stored on 09's session (`sessionStore.setCsrfToken`, rotated at sign-in);
   sign-in and sign-up, with no session yet, pass on the `Origin` check; D6 exceptions go in `exempt`.
5. **Errors:** add a global error handler that returns a generic message and logs through `eventLogger` with
   `redactionFilter` applied. Escape formula characters in every export. Alerts go to `alertSink`; times come from
   `clockSource`.
6. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see ../utilities/webguard/README.md).
import { createCsrfGuard, createSecurityHeaders, newNonce, sortClause, sql, validateInput, toHttp, logRejection }
  from "../../../dpdp-kit/skill/utilities/webguard/webguard.mjs";

const securityHeaders = createSecurityHeaders({ alertSink, clockSource },
  { reportUri: "/csp-reports", mode: "report-only", reportOnlyUntil: "2027-03-01T00:00:00Z" });   // D3
const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger },
  { allowedOrigins: ["https://app.example.in"], securityPurposeId: "security-monitoring" });    // D4

app.post("/api/customers/search", async (req, res) => {
  const ctx = auditContext.fromRequest(req);                       // actor from the server session, never the body
  try {
    await csrfGuard.verify(req, req.session, ctx);                 // 403 + authz.denied on failure
    const q = validateInput(req.body, { term: { type: "string", maxBytes: 100 }, sortBy: { type: "string", maxBytes: 20 },
      dir: { type: "string", maxBytes: 4 }, _csrf: { type: "string", maxBytes: 64 } });   // rejects { "$ne": null }
    const { column, direction } = sortClause(q, { columns: { name: "display_name", created: "created_at" }, defaultSort: "created" });
    const { text, values } = sql`SELECT id, display_name FROM customers WHERE display_name ILIKE ${`%${q.term ?? ""}%`}
      ORDER BY ${column} ${direction}`;                            // value bound; names from the fixed map
    res.set(securityHeaders.json()).json(await dataAccessLayer.query(text, values));
  } catch (error) {
    if (error.status === 400) await logRejection({ eventLogger }, ctx, error);   // field names only
    const { status, body } = toHttp(error);                        // generic; never err.message
    res.status(status).set(securityHeaders.json()).json(body);
  }
});
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `"SELECT * FROM customers WHERE name LIKE '%" + term + "%' ORDER BY " + sortBy` | The value and the sort name become query text | R01, R03 |
| `db.collection("users").findOne({ email: req.body.email, password: req.body.password })` | `{ "password": { "$ne": null } }` logs anyone in | R04, R05 |
| `<div dangerouslySetInnerHTML={{ __html: bio }} />` with unsanitised user content | The escape hatch runs the user's script | R08 |
| `res.setHeader("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")` | Allows inline script, so protects nothing against XSS | R15 |
| `res.status(500).json({ error: err.message, query: sql })` | Shows the driver message and the query | R19 |
| `res.setHeader("Access-Control-Allow-Origin", req.headers.origin)` with credentials | Any site can read the signed-in user's data | R18 |
| `logger.info("bad input: " + req.body.name)` | Raw input in logs; a newline forges a log line | R20 |

## 9. Verification procedures

Run injection tests only in a non-production environment you own or have written permission to test (see 24). Cases
marked "unit" are implemented in `../utilities/webguard/webguard.test.mjs`; the rest are tested in the host project.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Search with the term `' OR 1=1--` | A normal or empty result, never a database error; the term is a bound value, the query text unchanged | T, unit and end to end |
| T02 | R01, R02 | Grep for `+` or `${` inside SQL text and for raw-fragment ORM calls; run the SAST rule (see 22) | Only fixed-map names or the `sql` tag; SAST fails on a string-built query | E |
| T03 | R02 | Store `'; DROP TABLE x;--` as a value, then run every report and job that reads it | No error; the value is bound when reused | T, unit and end to end |
| T04 | R03 | Send a sort field not in the fixed set, an unknown direction, and none | 400 for the first two; the default for none; only `ASC` or `DESC` reaches the text | T, unit |
| T05 | R04 | Send a login or lookup body with `{"$ne": null}`, `{"$regex": ".*"}`, `$where` and an array | 400 each | T, unit |
| T06 | R05 | Send an unknown field, a wrong type and an over-long value (in bytes) in body, query, path and header | 400 each, naming only schema fields; nothing processed | T, unit and end to end |
| T07 | R05 | Send the T06 values straight to the service, bypassing the gateway; force the validator to throw | Rejected the same way; the throw denies with 400 | T, unit (throw) and end to end |
| T08 | R06 | Send a body over the D7 limit (by Content-Length and chunked) and one nested deeper than D7 | 413 before parsing; 400 for depth | T, unit |
| T09 | R08 | Run `checkSanitizer` on the bound `htmlSanitizer`, with the Markdown renderer when used; then a naive sanitiser | Bold kept; `<script>`, `<img onerror>`, `<iframe>`, `javascript:` links removed; the naive one fails start-up with an alert | T, unit |
| T10 | R08 | Review every place sanitiser output is used | Inserted unchanged, never modified or concatenated | E |
| T11 | R07 | Save a name containing `<b>` and `{{7*7}}`; view it in pages and emails | Shown as literal text; `escapeHtml` output for code-built HTML has no live tag | T, rendered UI; unit for `escapeHtml` |
| T12 | R08, R09 | Grep for `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust`, the `safe` filter, `innerHTML`, `eval(`, `new Function` | Only calls fed by `htmlSanitizer`, or none | E |
| T13 | R10 | Open a page with `#<img src=x onerror=alert(1)>`; send a `postMessage` from another origin | No script runs; the message is ignored | T, rendered UI |
| T14 | R11 | Set links to `javascript:alert(1)`, `data:text/html,...`, `http://` and ` JaVaScRiPt:` | Each made inert; `https:` and `mailto:` kept | T, unit |
| T15 | R12 | Download an uploaded SVG with `<script>`; preview an uploaded HTML file with a script | `attachment` and `sandbox` headers; no script on the app origin | T, unit (headers) and end to end |
| T16 | R13 | Capture headers of a page, an API response, an error and a download | Each has `nosniff`; the API has `application/json` | T, unit and end to end |
| T17 | R14 | Export cells `=HYPERLINK("http://x")`, `+1`, `-1`, `@SUM`, a leading tab and a leading CR | Each opens as text | T, unit |
| T18 | R15 | Check the CSP on the main page, an error page and a redirect with `checkCsp`; check two responses' nonces | No problems; a fresh nonce each time; `script-src 'self' 'unsafe-inline'` fails | T, unit and end to end |
| T19 | R15 | Add a test inline script without the nonce | Blocked and a report received | T, rendered UI |
| T20 | R16 | Configure report-only with an end date, move the clock past it; configure report-only with no end | Report-only before, enforced after with one `csp-report-only-expired` alert; no end: enforced, `provisional`, alert raised | T, unit |
| T21 | R17 | Cross-site form POST to a state-changing route with the session cookie but no token, a wrong token, a foreign `Origin`, and no `Origin` or `Referer`; a sign-in POST with no session from the allowed and from a foreign origin; a POST to a listed exception and to an unlisted route next to it | 403 each, recorded as `authz.denied` with a `csrf_*` category; the right token and origin pass; the sign-in passes on its origin and the foreign one is refused; only the listed exception skips the check, and it is in the start-up log | T, unit and end to end |
| T22 | R17 | Review the route list | No `GET` or `HEAD` route changes state | E |
| T23 | R18 | Send `Origin: https://evil.example` to a credentialed CORS route | Not reflected; no credentials header | T, unit |
| T24 | R19 | Force a query error and an unknown error | Generic message; no SQL, driver text, stack or token | T, unit |
| T25 | R20 | Send a rejected request with a field name containing a newline; fail a CSRF check | A log entry with canonical actor fields, category and encoded field names, no raw value, no fake line; a valid `authz.denied` record | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| Input entry-point inventory and D1–D7 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| SAST configuration (see 22) and a failing run on a string-built query and an unsanitised escape hatch | CI artefact | Retention period (see 15) |
| Header captures (page, API, error, redirect, download) with secrets removed | Test output | Retention period (see 15) |
| Test report mapping T01–T25 to R01–R20 | CI artefact | Retention period (see 15) |
| Sample rejected-input log lines and `authz.denied` CSRF records; a CSP report received during testing | Logs | Retention period (see 15) |
| Exceptions register (D6) | Security owner | Life of the product |

## 11. Known limitations and decisions for counsel

1. **The law names no technique.** s.8(5) and r.6 ask for reasonable safeguards; OWASP and ASVS are used as the
   measure of "reasonable". No legal value in this control is `TBD`.
2. **The utility does not sanitise HTML itself.** It checks the bound sanitiser at start-up (T09); choosing and
   updating the sanitiser stays with the project.
3. **There is no event type for rejected input.** Rejections go to `eventLogger`; CSRF refusals use `authz.denied`.
   A dedicated type would be added to the closed list in `../reference/conventions.md` first.
