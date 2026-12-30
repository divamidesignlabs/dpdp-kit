# Rate-limit utility (control 12 Enable Rate Limits)

Reference implementation of `rateLimiter` and `clientAddressResolver` from
[`controls/12-enable-rate-limits.md`](../../controls/12-enable-rate-limits.md), and of the sign-in, OTP and CAPTCHA
flows whose numbers 12 owns. Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `ratelimit.mjs` | Policies and bounds, `createRateLimiter`, `createClientAddressResolver`, `createRouteTable`, `createAuthThrottle`, `inspectGraphql`, in-memory counter store |
| `ratelimit.d.mts` | TypeScript types for `ratelimit.mjs`: no `allowJs` and no hand-written types needed |
| `ratelimit.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real `auditRecorder`, `authorizationGuard` and `requestRegister` |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/ratelimit/ratelimit.test.mjs`

## What it does

| Call | Does | Control |
|---|---|---|
| `rateLimiter.consume(policyName, key)` | The shared contract (18, 19 and 31 already call it): `{ allowed, retryAfterSeconds? }`. Sliding window or token bucket per policy (D2). A key that is a bare IP address is counted by its IPv6 /64, so 31's signed-out `ctx.sourceAddress` key follows R03. An empty key is refused (400), never one shared bucket | R01, R03, R14 |
| `.record`, `.peek`, `.reset`, `.lock`, `.unlock` | Failure counts with distinct members, the true remaining wait, and locks that end by themselves. Used by `createAuthThrottle` | R02, R11, R12 |
| `.acquire(policyName, key)` | At most `concurrent` at once (export: 1); returns `{ acquired, release }`; a lease ends by itself after an hour | R21 |
| `.configure(actor, policyName, changes, ctx)` | `authorizationGuard.require(actor, "rate-limit:configure")`, only existing numeric fields, checked against `BOUNDS`, `config.change` written before the value applies; saved to `policyStore` when one is bound (below), otherwise this instance only | R25 |
| `.ready` | Settles once `policyStore.load()` has been applied; every call waits for it. Build the route table after `await rateLimiter.ready` | R25 |
| `.provisional` | Values running on a provisional number (below) | R01 |
| `createClientAddressResolver({ trustedProxies })` | `resolve(req)` and `bucket(req)`: the socket peer, or the nearest `X-Forwarded-For` entry added by a trusted hop. Never the caller's own entries; `null` when no usable address, never a shared bucket. Fits 13's `createAuditContext` | R03, R04, R24 |
| `createRouteTable(routes, { clientAddressResolver, policies })` | `match(req, { subjectId, clientId })` returns `{ policy, key, inFlow, eventType, resourceType }`. Paths normalised (`/LOGIN`, `//login/`, `/log%69n` are one route); an unlisted route is `api-user` or `api-anon`; `clientId` only after you validated the API key. A route may name `policy: { signedIn, signedOut }` (both count as listed) and the `eventType` / `resourceType` its refusal is recorded under; the default is `eventTypeFor(method)` (`GET`/`HEAD` `data.read`, else `data.update`) and `endpoint` | R01, R05, R06 |
| `createAuthThrottle(...).signin(req, input, verify, ctx)` | Address refusal (429) → lock → CAPTCHA at 3 failures or on a stuffing address → your `verify()`, **on every attempt that got this far, the locked and CAPTCHA-refused ones too** (its result is then ignored) → reset on success, or count the failure, lock at 10, tell the owner, write `auth.lock` | R02, R08–R12, R15, R17, R19, R27 |
| `.unlock(actor, identifier, accountId, ctx)` | Staff unlock with `account:unlock`; tells the owner; writes `auth.unlock` | R19, R27 |
| `.gate(req, policyName, { captchaToken, failureStatus })` | CAPTCHA on every try, then the limit, for `signup`, `password-reset`, `public-form`. A reset never touches sign-in counters | R08, R16, R18 |
| `.otpSend`, `.otpVerify` | 3 sends per identifier and the per-address limit after CAPTCHA; a code void after 5 minutes or 5 checks per identifier, counted across codes, and per code (`codeRef`); no CAPTCHA on checks. `otpVerify` without `check` counts only, for 31, where `identityVerifier` checks the code (`requests/README.md`, "Identity checks"). A password step-up on the same route has no typed identifier: count it with `rateLimiter.consume("otp-verify", "request:" + requestId)` | R13 |
| `inspectGraphql(documents, { guardedFields, maxDepth, maxFields })` | Counts each batched operation and alias of a guarded field as one attempt; refuses over the depth or field cap (400) | R07 |
| `clampPageSize(requested, max)`, `tooManyRequests(seconds, now)`, `toHttp(error, now?)` | Page cap; the 429 reply with `Retry-After`, `Cache-Control: no-store` and `retryAt`; errors to `{ status, headers, body }`. A thrown 429 (any utility's, with `retryAfterSeconds`) becomes the same reply, with `retryAt` when you pass `clockSource.now()` | R17, R21 |

**Every sign-in failure looks the same** (R15): `401 { error: "sign_in_failed", message, captchaRequired }` for a
wrong password, an unknown identifier, a locked identifier and a missing CAPTCHA. Every result of every flow
(`signin`, `gate`, `otpSend`, `otpVerify`) has `headers` (possibly `{}`), so `res.set(out.headers)` compiles in strict
TypeScript. Send `status`, `headers` and `body` only; `failureCategory` (`bad_credential`, `unknown_account`,
`account_locked`, `captcha_required`, `rate_limited`, all in 14's `FAILURE_CATEGORIES`; record it with 14's
`outcomeFor(category)`), `accountId` (on a failure: the account `verify()` named, or null when refused),
`priorFailures` (on a success: the identifier's count just before the reset) and `identifierHash` (the hash 12
counted on) are for 14's record and never go in the reply. **Timing:** `signin` runs your `verify()` once on every
attempt past the address check, including locked and CAPTCHA-refused ones, and ignores its result when it refuses, so
every 401 costs one credential check (the address 429 is a different answer and stays early). Your `verify()` must
take the same time for unknown identifiers (compare against a dummy hash); the utility cannot prove timing, test it
end to end (T04).

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs`. If the deploy does not check
out submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

**Build 12 and 14 together, in the same commit.** 12's sign-in counters are keyed on `id:<hash>` from 14's
`createIdentifierHasher({ secretStore })`, and 14 records the same hash as `identifierHash`; that is how a lock and
the failures that caused it are tied together (12 R02, 14 R10, R14). Wiring 12 first with a hasher of its own (or
the raw identifier) means the counters and the records disagree when 14 arrives, and every counter resets when the
hasher changes. So the one `identifierHasher` object is created with 14 and passed to both in the same change.

```js
// server/src/dpdp/ratelimit.js (or .ts)
import { createRateLimiter, createClientAddressResolver, createRouteTable, createAuthThrottle, tooManyRequests, toHttp }
  from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md (the 13 recorder and 07 guard with their defaults fit as they are):
import { clockSource, alertSink, auditRecorder, authorizationGuard, captchaVerifier, notifier } from "./bindings.js";
import { identifierHasher, attempts } from "./attempts.js";      // 14: one hasher for 12's counters and 14's records
import { auditContext } from "./audit.js";                    // 13, built with this file's clientAddressResolver
import { policyStore } from "./policy-store.js";              // optional: configure changes kept for every instance (R25)
import { counterStore } from "./counter-store.js";            // shared by every instance, see "Adapter" below
import { rateLimitPolicies, routes } from "./ratelimit-config.js";   // D1-D4 answers and the route inventory
// routes: [{ method: "POST", path: "/api/login", policy: "signin" },
//          { method: "POST", path: "/api/contact", policy: { signedIn: "api-user", signedOut: "public-form" },
//            eventType: "request.open", resourceType: "request" }, ...]   every route, R01

const SECURITY = "security-monitoring";                       // your purposeRegister id, as 07's securityPurposeId
export const clientAddressResolver = createClientAddressResolver({ trustedProxies: ["10.0.0.0/8"] });   // your proxies only
export const rateLimiter = createRateLimiter({ store: counterStore, clockSource, alertSink, authorizationGuard, auditRecorder, policyStore },
  { policies: rateLimitPolicies, securityPurposeId: SECURITY });          // storeFailure: D4, default guarded-closed
export const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier,
  auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: SECURITY, captchaDown: "closed" });   // D7
await rateLimiter.ready;                                      // policyStore values applied
export const routeTable = createRouteTable(routes, { clientAddressResolver, policies: rateLimiter.policies() });

// Every route. The session comes from the server; clientId only after your API-key check passed (D5).
export async function rateLimit(req, res, next) {
  try {
    const { policy, key, inFlow, eventType, resourceType } = routeTable.match(req,
      { subjectId: req.session?.actorId ?? null, clientId: req.apiClient?.id ?? null });
    if (inFlow) return next();                                // counted inside its flow below, or by 18, 19, 31
    const r = await rateLimiter.consume(policy, key);
    if (!r.allowed) {
      // 14 R02: the refusal under the route's own event (route entry eventType, default eventTypeFor(method))
      await attempts.recordRefusal(auditContext.fromRequest(req, { publicRoute: !req.session }), { eventType, resourceType, category: "rate_limited" });
      const t = tooManyRequests(r.retryAfterSeconds, clockSource.now());
      return res.status(t.status).set(t.headers).json(t.body);
    }
    next();
  } catch (error) { const { status, headers, body } = toHttp(error, clockSource.now()); res.status(status).set(headers).json(body); }
}
```

The sign-in route (`outcomeFor` from 14, `startSession` from `session/README.md`). 13's `auditContext` is built with
this `clientAddressResolver`, so records and counters see the same address:

```js
app.post("/api/login", async (req, res) => {
  try {
    const ctx = auditContext.fromRequest(req, { publicRoute: true });          // 13: requestId and sourceAddress
    const out = await authThrottle.signin(req, { identifier: req.body.identifier, captchaToken: req.body.captchaToken },
      () => verifyCredentials(req.body.identifier, req.body.password),          // { ok, accountId }; same timing if unknown
      ctx);
    if (out.status !== 200) {                                                   // 14 records 12's result, counts nothing
      await attempts.record(ctx, { flow: "signin", channel: "web", identifierHash: out.identifierHash, accountId: out.accountId,
        outcome: outcomeFor(out.failureCategory), category: out.failureCategory });
      return res.status(out.status).set(out.headers).json(out.body);           // never failureCategory, accountId or the hash
    }
    return startSession(req, res, account(out.accountId), out);               // 09: 14's success record inside the session transaction
  } catch (error) { const { status, headers, body } = toHttp(error, clockSource.now()); res.status(status).set(headers).json(body); }
});
// Signup, reset and public forms: the endpoint's own failure status for "CAPTCHA required" (R16).
const g = await authThrottle.gate(req, "password-reset", { captchaToken: req.body.captchaToken, failureStatus: 400 });
if (!g.allowed) return res.status(g.status).set(g.headers).json(g.body);
// Sign-up: `gate` takes no identifier, so hash the typed email yourself BEFORE the session transaction opens (the
// hasher reads secretStore: another binding, never inside a transaction), then pass it to 14's success record.
const identifierHash = await identifierHasher.hash(req.body.email);
// Staff unlock: the actor from the server session, never the body.
await authThrottle.unlock({ id: req.session.actorId, type: req.session.actorType }, account.email, account.id, auditContext.fromRequest(req));
```

Pass the same `rateLimiter` to 18 (`createCorrections`) and 19 (`createAccessExport`), and call it in 31's intake as
`requests/README.md` shows; they call `consume("rights-request", subjectId)` and refuse with 429.

### Bindings

| Binding | Called as |
|---|---|
| `clockSource` | `now()` returns a `Date` |
| `alertSink` | `raise(name, details)`: `rate-limit-provisional { provisional }`, `rate-limit-store-down { policy, mode }` (once per outage), `captcha-degraded { action }`, `credential-stuffing { bucket, identifiers }`, `rate-limit-audit-failed { eventType, code }`, `account-notice-failed { templateId }`, `captcha-not-bound { mode }`, `rate-limit-policy-store-failed { operation, policy? }`. No identifier or address in clear except the counting bucket |
| `auditRecorder` | `write(event)` for `auth.lock` (actor `service` / `serviceActorId`), `auth.unlock` and `config.change`, each with `purposeId` = `securityPurposeId`, `identifierHash` (never the identifier), `requestId` and `sourceAddress` from `ctx`. 13's recorder with its defaults fits (`AuditWriter`) |
| `authorizationGuard` | `require(actor, "account:unlock", accountId, ctx)` and `require(actor, "rate-limit:configure", null, ctx)`. Add both to 07's catalogue with `event: null` (this utility writes the record) |
| `identifierHasher` | `hash(typed)`: 14's `createIdentifierHasher({ secretStore })`, the **same object** passed to 14's recorder, so the counter key `id:<hash>` and the record's `identifierHash` match. Never a raw identifier |
| `captchaVerifier` | `verify(token, action, ip?)` returns `true` only on a pass, `false` on a failed check, and **throws** when the provider cannot be reached. A verifier that returns `false` on an outage still fails closed, but D7 degraded mode then never starts. 29's `createCaptchaVerifier` (`../captcha/`) is that verifier. **No provider bound yet**: pass `captchaVerifier: null` with the option `captcha: "none"` (below) |
| `policyStore` (optional) | `load()` once at start: `{ [policyName]: { limit?, windowSeconds?, ... } }` (only existing numeric fields are read, each checked against `BOUNDS`; a bad value or a failed load keeps the configured value and raises `rate-limit-policy-store-failed`). `save(policyName, policy)` in `configure`, after the `config.change` record and before the value applies; a failed save is 503 `policy_store_unavailable` and nothing applies. A table `rate_limit_policy (name TEXT PRIMARY KEY, policy TEXT NOT NULL)` on the main database is enough (it runs outside any transaction). **Without one, a `configure` change lasts only for the running instance**: a restart or another instance runs the configured values |
| `notifier` | `send(accountId, "account-locked", { lockedUntil })` and `send(accountId, "account-unlocked", {})`. The templates carry the recovery path; a send failure raises an alert and never changes the sign-in reply |

### Restrict on doubt (D4, D7)

- **Counter store down or slower than `storeTimeoutMs` (250 ms):** `signin`, `otp-send`, `otp-verify`,
  `password-reset` and `export` refuse with 503 `limiter_unavailable`; other policies allow and raise
  `rate-limit-store-down` once per outage. `storeFailure: "closed"` refuses everywhere.
- **CAPTCHA provider down:** refused with 503 `captcha_unavailable`, unless `captchaDown: "degraded"` (D7): then
  an attempt that needed CAPTCHA goes on with halved limits (an identifier locks at 5, an address is refused at 50),
  OTP sends per identifier and per address halve, and `captcha-degraded` is raised.
- **No CAPTCHA provider bound** (`captchaVerifier: null`, `captcha: "none"`): the CAPTCHA steps are skipped and the
  D7 degraded limits apply wherever a CAPTCHA would have been required (sign-in locks at 5 and an address is refused
  at 50, OTP sends halve; `signup`, `password-reset` and `public-form` keep their limits, as in D7). `captcha-not-bound`
  is raised once at start and `authThrottle.provisional` is true, so a host can refuse production:
  `if (process.env.NODE_ENV === "production" && authThrottle.provisional) throw ...`. "None" is never the default: no
  verifier without the option still refuses to start. A bound provider that cannot be reached keeps the D7 rule above.
- **No usable client address:** 400 `client_address_unknown`, never a shared bucket.
- **Audit store down at a lock:** the lock stays and `rate-limit-audit-failed` is raised; the reply does not change.

### Policies and the provisional state (D1-D3)

`POLICIES` holds the kit defaults: sign-in 3 / 10 / 15 min / 100 per address / 50 identifiers; OTP 3 sends and 5
checks per 15 min, 5-minute codes; rights requests 5 per day; `api-user` 300 and `api-anon` 60 per minute. Pass your
D1-D3 answers as `policies` (only the fields you change). The control gives no number for the `signup`,
`password-reset` and `public-form` limits, the `export` limit or the per-address `otp-send` limit: they are
`"TBD — owner"`. The limiter then starts with the fallback policy's rate (`api-anon`, `api-user` for export), lists
them in `rateLimiter.provisional` and raises `rate-limit-provisional` once. It never refuses to start. To refuse in
production: `if (process.env.NODE_ENV === "production" && rateLimiter.provisional.length) throw ...`.

Every number is checked at start-up and by `configure` against `BOUNDS`: counts from 1 to 10 times the kit default,
the sign-in lock from 3 to 100 failures (NIST SP 800-63B), windows up to a day, locks from 1 minute to a day. A
non-standard policy is an exemption and needs `exemption: { caller, reason }` and its own `limit` (R26).
`configure` changes this instance; with a `policyStore` bound it is saved too and every instance loads it at start
(it does not reach instances already running until they restart). Without one the change lasts only for this
instance until it restarts.

### What stays the host's job

Credential checks with equal timing (06), passing each result to 14's `attempts.record` (above), request time limits (the server's
`requestTimeout`) and body limits (10), parsing GraphQL (pass `parse(query)` output to `inspectGraphql`), provider
spend caps and billing alerts (D6), gateway limits, the proxy configuration that `trustedProxies` mirrors, the other
stuffing alerts of 16, and listing every route in the inventory.

## Adapter

`counterStore` has four methods. Every read and write takes the `tx` of an open `transaction`; the in-memory
store refuses any other, so a read outside the transaction fails in tests instead of deadlocking production.

| Method | Does |
|---|---|
| `transaction(fn)` | Runs `fn(tx)` atomically; commits on return, rolls back on a throw |
| `get(tx, key)` | The JSON state, or null |
| `put(tx, key, state, expiresAtMs)` | Insert or replace |
| `delete(tx, key)` | Remove the row |

All instances must use one store (R23). SQLite suits a single instance only.

**SQLite hosts: give the counters their own connection** (a second database file, or Redis), not the app's shared
connection. The limiter's wait is bounded (`storeTimeoutMs`, 250 ms) and the guarded policies fail closed when it
runs out (D4): on the shared connection every counter call queues behind the app's transactions, so a slow request
elsewhere turns sign-ins into 503s, and the limiter can never run inside an app transaction by mistake. A second file
has its own lock and its own queue:

```js
import Database from "better-sqlite3";
const counterDb = new Database(process.env.RATELIMIT_DB ?? "ratelimit.db");   // NOT the app's database file
counterDb.pragma("journal_mode = WAL");
// migration for this file (never start-up code, SKILL.md "Database safety"):
//   CREATE TABLE rate_limit_state (key TEXT PRIMARY KEY, state TEXT NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
if (!counterDb.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'rate_limit_state'").get())
  throw new Error("rate_limit_state missing: run the migrations first");
// counterStore below, with db = counterDb and a queue of its own
```

**PostgreSQL:**

```sql
CREATE TABLE rate_limit_state (key text PRIMARY KEY, state jsonb NOT NULL, expires_at bigint NOT NULL);
CREATE INDEX rate_limit_state_expires ON rate_limit_state (expires_at);
-- transaction: BEGIN ... COMMIT on one pooled client.
-- get:    SELECT pg_advisory_xact_lock(hashtext($1)); SELECT state FROM rate_limit_state WHERE key = $1;
--         (the advisory lock also covers a key with no row yet, so two first hits cannot both read null)
-- put:    INSERT INTO rate_limit_state (key, state, expires_at) VALUES ($1, $2, $3)
--         ON CONFLICT (key) DO UPDATE SET state = excluded.state, expires_at = excluded.expires_at;
-- delete: DELETE FROM rate_limit_state WHERE key = $1;
-- cleanup job: DELETE FROM rate_limit_state WHERE expires_at < $1;   -- now in ms
```

**SQLite (better-sqlite3):**

```sql
CREATE TABLE rate_limit_state (key TEXT PRIMARY KEY, state TEXT NOT NULL, expires_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX rate_limit_state_expires ON rate_limit_state (expires_at);
-- get:    SELECT state FROM rate_limit_state WHERE key = ?          (JSON.parse the text)
-- put:    INSERT INTO rate_limit_state (key, state, expires_at) VALUES (?, ?, ?)
--         ON CONFLICT(key) DO UPDATE SET state = excluded.state, expires_at = excluded.expires_at;
-- delete: DELETE FROM rate_limit_state WHERE key = ?
```

better-sqlite3 is synchronous, but the limiter awaits between statements, so run **every** statement on the shared
connection through one queue, and open each transaction with `BEGIN IMMEDIATE`:

```js
let queue = Promise.resolve();                                 // one queue for every statement on this connection
export const counterStore = {                                 // db: the counters' own connection (above)
  transaction(fn) {
    const run = queue.then(async () => {
      db.exec("BEGIN IMMEDIATE");
      try { const out = await fn(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
    });
    queue = run.catch(() => {});
    return run;
  },
  get: (tx, key) => { const r = tx.prepare("SELECT state FROM rate_limit_state WHERE key = ?").get(key); return r ? JSON.parse(r.state) : null; },
  put: (tx, key, state, exp) => { tx.prepare("INSERT INTO rate_limit_state (key, state, expires_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET state = excluded.state, expires_at = excluded.expires_at").run(key, JSON.stringify(state), exp); },
  delete: (tx, key) => { tx.prepare("DELETE FROM rate_limit_state WHERE key = ?").run(key); },
};
```

If you do share the app's connection anyway, every statement must go through the app's one queue, and you accept
503s on sign-in when the app is slow. **Redis:** implement `transaction` as `WATCH` on the keys read, then `MULTI` / `SET key value PXAT expiresAtMs`
/ `EXEC`, retrying on a conflict.

## TypeScript

`ratelimit.d.mts` gives full types; no `allowJs` is needed. The store is generic over your transaction type:

```ts
import { createRateLimiter, type CounterStore } from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
const counterStore: CounterStore<MyTx> = { /* four methods, see "Adapter" */ };
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `ratelimit.mjs` or `ratelimit.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/ratelimit/ratelimit.d.mts
node -e 'import("./skill/utilities/ratelimit/ratelimit.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/ratelimit/ratelimit.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```
