# Webguard utility (control 10 SQL Injection, XSS and CSRF Protection)

Reference implementation of the app-code part of
[`controls/10-sqli-xss-protection.md`](../../controls/10-sqli-xss-protection.md). Plain JavaScript, no
dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `webguard.mjs` | `csrfGuard`, `securityHeaders` (strict CSP, `nosniff`, safe downloads), CORS allow list, the `sql` tag and `sortClause`, `validateInput` and body limits, `safeUrl`, `safeCell`, `escapeHtml`, the start-up sanitiser check, generic errors and rejection logging |
| `webguard.d.mts` | TypeScript types for `webguard.mjs`: no `allowJs` and no hand-written types needed |
| `webguard.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/webguard/webguard.test.mjs`

## What stays the framework's job

Control 10 is mostly configuration. This utility does **not** replace any of these; the control is not met until
they are set up too.

| Framework or project job | R-ID | Why it is not in the utility |
|---|---|---|
| Auto-escaping in the template engine (React, Vue, Jinja, Handlebars...) and never building templates from input | R07 | The engine knows the output context; `escapeHtml` is only for HTML built in code (emails) |
| The HTML sanitiser itself (DOMPurify, sanitize-html, bleach) | R08 | Writing a sanitiser is a project of its own. `checkSanitizer` tests the one you bind, at start-up |
| No `eval`, `new Function`, string timers; DOM sources treated as untrusted; `event.origin` checks in `message` handlers | R09, R10 | Browser code, checked by review and SAST (22), T12, T13 |
| The ORM or driver binding the parameters; no raw fragments; database privileges (07) | R01, R02 | `sql` / `sqlite` build `{ text, values }`; the driver binds them |
| The body parser's streaming limit and per-route upload limits | R06 | `checkContentLength` and `parseJson` check what you hand them; the parser must stop reading at the limit |
| A separate sandbox origin for inline previews (D5 option 2) | R12 | Hosting; the utility serves uploads as attachments only |
| `SameSite` and other cookie flags | R17 | Owned by 09 |
| The route list: no state change on `GET` or `HEAD` | R17 | Review, T22 |
| The CSP report endpoint and someone watching it | R15 | Hosting and on-call |
| Signed double-submit tokens (D4 option 2) | R17 | Not provided: use the synchroniser token (default) or `origin-only` |

## What it guarantees

| Behaviour | R-ID | Test |
|---|---|---|
| `sql` / `sqlite` turn every `${value}` into a placeholder and a bound value; only identifiers minted by `identifier` / `sortClause` from a fixed map are inlined; a concatenated string or an `undefined` value is refused | R01, R02 | T01, T03 |
| `sortClause` maps the sort key through the fixed map (own keys only, so `__proto__` and `constructor` fail) and the direction to the literal `ASC` / `DESC`; anything else is 400, nothing given is the default | R03 | T04 |
| `validateInput` rejects operator objects and arrays (`not_scalar`), unknown fields, wrong types, strings over `maxBytes` (counted in UTF-8 bytes), out-of-range numbers and values outside `enum`; it returns a fresh object with the schema's fields only | R04, R05 | T05, T06 |
| Any exception inside `validateInput` (a throwing getter, a string rule without `maxBytes`, an unknown rule type) is a 400 (fail closed) | R05 | T07 |
| `checkContentLength` gives 413 before the body is read; `parseJson` counts bytes (413) and checks nesting depth before `JSON.parse` runs (400); D7 defaults in `BODY_LIMITS` | R06 | T08 |
| `checkSanitizer` refuses start-up (500 and `html-sanitizer-unsafe`) unless the bound sanitiser keeps bold and neutralises script, `onerror`, `iframe`, `object`, `svg onload` and `javascript:` links; pass `render` to test the Markdown path too | R08 | T09 |
| `escapeHtml` encodes the six HTML-significant characters: ampersand, angle brackets, both quotes and the backtick | R07 | T11 |
| `safeUrl` returns the normalised URL for `https:` and `mailto:` only (case, whitespace and tab tricks included), otherwise `null`; it refuses to be configured with `javascript:` or `data:` | R11 | T14 |
| `securityHeaders.download` always sends `attachment`, `Content-Security-Policy: sandbox`, `nosniff`, a filename with no quote or line break, and `application/octet-stream` for a malformed type (a well-formed type keeps its parameters: `text/csv; charset=utf-8`) | R12, R13 | T15, T16 |
| Every builder (`html`, `json`, `download`) sends `nosniff`; `json()` sends `application/json; charset=utf-8` | R13 | T16 |
| `safeCell` / `csvField` prefix `'` to cells starting with `= + - @`, tab or CR; idempotent; same rule as 19's export | R14 | T17 |
| `html(nonce)` sends `script-src 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors …; report-uri …; report-to csp`; a malformed nonce is refused; `checkCsp` lists what a policy lacks (use it on captured headers) | R15 | T18 |
| D3: report-only needs `reportOnlyUntil`; from then it enforces and raises `csp-report-only-expired` once. Report-only with no end **enforces**, sets `provisional: true` and raises `csp-report-only-without-end`: it never runs report-only indefinitely and never refuses to start | R16 | T20 |
| `csrfGuard.verify` refuses (403) an unsafe method unless the `Origin` (else `Referer`) is in the exact allow list **and**, by default, the session's token is in `x-csrf-token` or `_csrf`, compared in constant time. No origin at all, `Origin: null`, a repeated header or a look-alike host fails. Unknown methods count as unsafe | R17 | T21 |
| With no session yet (`session` null or undefined: sign-in, sign-up, a signed-out form) the synchroniser guard checks the origin alone (`noSession: "origin"`, default); `noSession: "refuse"` demands a token there too. A session object without a token is still refused (`csrf_no_session_token`) | R17 | T21 |
| `exempt: [{ method, path, reason }]` lists signed server-to-server routes, and unsigned endpoints that only log and never change state (a CSP report endpoint) (`:name` matches one segment); each is written to `eventLogger.warn("csrf exemption", ...)` at start-up, and a request there skips the CSRF check. The route's own signature is still the host's to check. A malformed entry, or exemptions with no `eventLogger`, stop start-up | R17 | T21 |
| `issue(session)` returns the session's token or a new one; it sets it on a session object that is not frozen, and leaves 09's frozen `check` view alone (store the returned token with `sessionStore.setCsrfToken`) | R17 | T21 |
| Each refusal is an `authz.denied` record (outcome `denied`, `resourceType: "endpoint"`, `failureCategory: csrf_*`, `purposeId: securityPurposeId`) through `auditRecorder`, also for `anonymous` on a public route (13 accepts a `csrf_*` denial there and does not alert); with no actor at all (`system` / `unattributed`), or if the audit write fails, it goes to `eventLogger` instead and the request is still refused | R17, R20 | T21, T25 |
| `createOriginPolicy(...).cors(origin)` never reflects an origin outside the list and never sends credentials for one; `*`, `null` and origins with a path are refused at start-up | R18 | T23 |
| `toHttp` never copies an error's message, stack, SQL or driver text: unknown errors are a generic 500; a 4xx from any utility keeps its status and a safe code with a generic message; only schema field names are echoed | R19 | T24 |
| `logRejection` writes the actor fields, category, status and encoded field names to `eventLogger.warn`, never a value; control characters are escaped, so a newline cannot forge a line; text is cut by bytes | R20 | T25 |

**Restrict on doubt.** Every security decision fails closed: a validator error is a 400, a missing origin or
session token is a 403, an audit store that is down still refuses the request, a sanitiser that fails a probe stops
start-up, and a report-only CSP with no end is enforced.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/webguard/webguard.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/webguard/webguard.mjs`. Bindings come from your own
`./bindings.js`. This works with the other utilities' **default options**: `auditRecorder` is 13's
`createAuditRecorder(...)` as is, `auditContext` is 13's `createAuditContext(...)`, and `securityPurposeId` is the same
purpose 07's guard uses.

```js
// server/src/dpdp/webguard.js (or .ts)
import { createCsrfGuard, createOriginPolicy, createSecurityHeaders, checkSanitizer, checkContentLength, logRejection,
  newNonce, toHttp, BODY_LIMITS } from "../../../dpdp-kit/skill/utilities/webguard/webguard.mjs";
import { auditRecorder, auditContext, alertSink, clockSource, eventLogger, htmlSanitizer } from "./bindings.js";

const ALLOWED_ORIGINS = ["https://app.example.in"];
export const securityHeaders = createSecurityHeaders({ alertSink, clockSource }, {
  reportUri: "/csp-reports", mode: "report-only", reportOnlyUntil: "2027-03-01T00:00:00Z",   // D3: the date is the team's
});
export const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger }, {
  allowedOrigins: ALLOWED_ORIGINS, securityPurposeId: "security-monitoring",                // D4; purpose in purposeRegister
  // noSession: "origin" (default): sign-in and sign-up, with no session yet, need an allowed Origin only.
  exempt: [{ method: "POST", path: "/api/consent-manager/consents", reason: "HMAC-signed by the Consent Manager (02 D7); no cookie" }],
});                                                                                          // each exemption is logged at start-up
export const corsPolicy = createOriginPolicy(ALLOWED_ORIGINS);
await checkSanitizer({ htmlSanitizer, alertSink });                                           // refuses start-up if unsafe

// Express-style middleware, in this order, before the body parser:
export function webguard(app) {
  app.use((req, res, next) => {
    try { checkContentLength(req.headers, req.path.startsWith("/auth/") ? BODY_LIMITS.auth : BODY_LIMITS.default); }
    catch (error) { const { status, body } = toHttp(error); return res.status(status).set(securityHeaders.json()).json(body); }
    res.locals.nonce = newNonce();                                  // put it on every <script nonce="...">
    res.set(corsPolicy.cors(req.headers.origin, { credentials: true }));
    next();
  });
  // after 09's requireSession-style middleware (req.session = the sessionGuard.check view, or undefined when signed
  // out) and a body parser configured with the same limits. Works as written for sign-in and sign-up: with no session
  // the origin is checked alone; with one, the origin and the token 09 stored (session.csrfToken).
  app.use(async (req, res, next) => {
    const ctx = auditContext.fromRequest(req, { publicRoute: !req.session });   // actor from the server session, never the body
    try { await csrfGuard.verify(req, req.session, ctx); next(); }
    catch (error) { const { status, body } = toHttp(error); res.status(status).set(securityHeaders.json()).json(body); }
  });
}

// One global error handler: generic body, rejection logged without values.
export async function onError(error, req, res, _next) {
  if (error?.status === 400) await logRejection({ eventLogger }, auditContext.fromRequest(req), error);
  else if (!(error?.status >= 400 && error?.status < 500)) eventLogger.error("unhandled error", { requestId: req.requestId });
  const { status, body } = toHttp(error);
  res.status(status).set(securityHeaders.json()).json(body);
}
```

**HTML pages:** `res.set(securityHeaders.html(res.locals.nonce))` on every page, error page and redirect.

**Where the token lives: 09's session row.** `sessionStore.setCsrfToken(sessionId, token, ctx?)` stores it and
`sessionGuard.check` returns it as `csrfToken`, so `csrfGuard.verify(req, session)` reads it from the view.
**Sign-in and privilege change (06): rotate** — a new session starts with no token, so issue and store a fresh one
right after `sessionStore.create`: `await sessionStore.setCsrfToken(created.sessionId, csrfGuard.issue({}, { rotate:
true }))` (`session/README.md`, `startSession`). **Single-page apps:** a `GET /api/csrf` route returns the stored token,
or issues and stores one: `const token = csrfGuard.issue({ csrfToken: req.session.csrfToken }); if (token !==
req.session.csrfToken) await sessionStore.setCsrfToken(sid, token)`; the client sends it in `x-csrf-token`.
**Forms:** render the same token into a hidden `_csrf` field.

### Queries

```js
import { sql, sqlite, sortClause, validateInput } from "../../../dpdp-kit/skill/utilities/webguard/webguard.mjs";

const q = validateInput(req.query, { term: { type: "string", maxBytes: 100 }, sortBy: { type: "string", maxBytes: 20 },
  dir: { type: "string", maxBytes: 4 } }, { strings: true });
const { column, direction } = sortClause(q, { columns: { name: "display_name", created: "created_at" }, defaultSort: "created" });

// PostgreSQL (pg): placeholders $1, $2
const { text, values } = sql`SELECT id, display_name FROM customers WHERE display_name ILIKE ${`%${q.term ?? ""}%`}
  ORDER BY ${column} ${direction}`;
const rows = (await pool.query(text, values)).rows;

// SQLite (better-sqlite3, synchronous): placeholders ?
const s = sqlite`SELECT id, display_name FROM customers WHERE display_name LIKE ${`%${q.term ?? ""}%`} ORDER BY ${column} ${direction}`;
const rows2 = db.prepare(s.text).all(...s.values);
```

No transaction is needed: nothing here writes data. The CSRF refusal is written through `auditRecorder.write(event)`,
outside any transaction; do not call `csrfGuard.verify` inside one of yours.

### NoSQL and ORM lookups

Validate first, then build the filter from the validated copy only: `findOne({ email: q.email })`, never
`findOne(req.body)` or `{ ...req.body }`. `validateInput` returns a new object holding only schema fields, each a
scalar, so `{ "$ne": null }` never reaches the driver.

## Logging and events

| What | Where | Fields |
|---|---|---|
| CSRF refusal with a signed-in actor | `auditRecorder.write` | `authz.denied`, outcome `denied`, `resourceType: "endpoint"`, `failureCategory` one of `csrf_origin`, `csrf_origin_missing`, `csrf_no_session_token`, `csrf_token_missing`, `csrf_token_mismatch`, `purposeId`, `requestId`, `sourceAddress` |
| CSRF refusal with no actor at all, or audit store down | `eventLogger.warn` / `.error` | the same category, actor fields from `auditContext` |
| Each `exempt` entry, at start-up | `eventLogger.warn("csrf exemption", { method, path, reason })` | the exemptions register (D6) |
| Rejected input (400) | `eventLogger.warn("request rejected", ...)` via `logRejection` | `outcome`, `failureCategory`, `status`, `actorId`, `actorType`, `requestId`, `sourceAddress`, `problems: [{ field, reason }]` |

The closed event list has no type for rejected input, so rejections go to `eventLogger`, not the audit trail
(control 14's D1 leaves validation noise out of failed-attempt counting by default). CSRF refusals counted as
`authz.denied` feed 16's denial alert. Alerts: `html-sanitizer-unsafe`, `csp-report-only-expired`,
`csp-report-only-without-end`.

## No storage

Nothing is stored here: there are no tables, so no PostgreSQL or SQLite DDL. The CSRF token is stored by 09 on its
session row (`csrf_token`, `sessionStore.setCsrfToken`; `session/README.md`, "Table"); the audit records go to 13's
table.

## TypeScript

`webguard.d.mts` gives full types; no `allowJs` is needed. `validateInput` returns a typed copy of the schema
(`Validated<typeof schema>`; declare the schema `as const`). 13's `createAuditRecorder(...)` result is accepted as
`auditRecorder` and 13's `auditContext.fromRequest(req)` result as `ctx`, with no cast. Requires `"moduleResolution":
"node16"`, `"nodenext"` or `"bundler"`.

After changing `webguard.mjs` or `webguard.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/webguard/webguard.d.mts
node -e 'import("./skill/utilities/webguard/webguard.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/webguard/webguard.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port the tests first; they are the specification. Most frameworks already have the pieces: Django and Rails ship
CSRF tokens and auto-escaping, Spring Security ships CSRF and headers. Keep what the tests check that frameworks often
miss: the exact-match origin list, report-only with an end date, byte-counted lengths, depth checked before parsing,
the sanitiser self-test, formula-safe cells and generic error bodies.
