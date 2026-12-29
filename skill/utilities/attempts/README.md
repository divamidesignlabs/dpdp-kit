# Attempts utility (control 14 Track Failed Attempts)

Reference implementation of the failed-attempt record and `identifierHasher` from
[`controls/14-track-failed-attempts.md`](../../controls/14-track-failed-attempts.md). Plain JavaScript, no
dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `attempts.mjs` | Flows, the fixed `failureCategory` list, `createIdentifierHasher`, `createAttemptRecorder`, in-memory `eventBuffer` |
| `attempts.d.mts` | TypeScript types for `attempts.mjs`: no `allowJs` and no hand-written types needed |
| `attempts.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real `auditRecorder` (13) with its defaults |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/attempts/attempts.test.mjs`

It keeps **no counters, no limits and no lock records**: 12's sign-in flow (`createAuthThrottle`) counts each failure,
locks the identifier and writes `auth.lock` / `auth.unlock`, keyed on the hash from this utility's `identifierHasher`
(pass the same object to both). 14 records each attempt **from 12's result**. It keeps **no records of its own**: each
event goes to 13's `auditRecorder`. Authorisation refusals are recorded by 07's `authorizationGuard` (with its
categories `no_permission`, `out_of_scope`, ...) and CSRF refusals by 10's `csrfGuard`; do not record them a second
time here.

## What it does

| Call | Does | Control |
|---|---|---|
| `identifierHasher.hash(typed)` | NFKC, trim, lowercase, cut to 320 bytes, then HMAC-SHA256 with the key `identifier-hmac-key` from `secretStore` (at least 32 bytes), base64url. The same value is 12's counter key (`id:<hash>`) and the `identifierHash` in records | R09, R10, R12 |
| `attempts.record(ctx, { flow, outcome, category?, channel, identifier?, accountId?, userAgent?, priorFailures?, actorType? })` | One `auth.signin` / `auth.mfa` / `auth.stepup` / `auth.recovery` / `token.refresh` event (`FLOWS`; `sso` is `auth.signin`). Only these keys are read: a spread request body adds nothing. A failure or denial needs a category from `FAILURE_CATEGORIES` (12's `failureCategory` is one); a success has none and names the account as actor, with `priorFailures` from 12's result. Returns `{ status, identifierHash }`; it counts nothing | R01, R03, R06–R09, R11, R12, R14 |
| `attempts.recordRefusal(ctx, { eventType, resourceType, resourceId?, subjectId?, category })` | A rate-limit refusal (`rate_limited`) on any route, under the route's own event type, `outcome: denied`; with D1 `all`, also `invalid_input`. Skipped when D1 is `identity` | R02 |
| `attempts.replay()`, `attempts.pending()` | Writes buffered events in order, each once, stopping at the first failure (D4) | R13 |

Lock and unlock records (R04) are 12's: `authThrottle.signin` writes `auth.lock` (actor: the `rate-limiter` service)
and `authThrottle.unlock` writes `auth.unlock` (actor: the staff member, after `account:unlock`).

**Actor.** A failure keeps the session's actor: `anonymous` on a public sign-in, recovery or token-refresh route, and
on a `rate_limited` refusal there (13 allows it), the signed-in person for `mfa` / `stepup` / `refresh`. The account
an attacker typed is `subjectId`, never the actor, because nothing proved who was typing. A failure with no session
on a flow where 13 does not allow `anonymous` (a step-up with no session) is `system` / `unattributed`, which 13
alerts on. A success names the account (`actorType` `user`, or `staff` when you say so).

**Restrict on doubt.** The security decision (refuse, lock) is 12's, and fails closed there (12 D4). This utility
only records, and the record never waits on a counter:
- The identifier could not be hashed (no key): the event is recorded without `identifierHash` and
  `attempt-identifier-unhashed` is raised. 12 hashes with the same object, so its flow fails closed on the same error.
- No `priorFailures` on a success (a flow 12 does not count): recorded without it (under D2 `after-failures` it is
  still recorded).
- The event store is down: D4 (below). An invalid event (a bug) always throws.

**Decisions** (options of `createAttemptRecorder`, record the answers in `.dpdp-kit/project-bindings.md`):

| Option | Decision | Default |
|---|---|---|
| `scope` | D1: `identity` / `identity+refusals` / `all` | `identity+refusals` |
| `successes` | D2: `all` / `after-failures` (a success after failures is recorded either way, R03) | `all` |
| `identifiers` | D3: `hash` / `none`. `none` keeps the hash out of the record but still keys 12's counter on it. "In clear" is refused at start: 13 R09 forbids an identifier in any record | `hash` |
| `onWriteFailure` | D4: `open` (buffer, alert `attempt-event-buffered`, sign-in goes on; a full buffer alerts `attempt-event-lost`) / `closed` (the 13 recorder's 503 reaches the caller; `toHttp` keeps it) | `open` |
| `maxBuffer` | Bound of the D4 buffer | 1000 |
| `channels` | Allowed `channel` values, recorded as `resourceId` (R06) | `web`, `mobile-api`, `admin`, `sso` |
| `purposeId` | Required: your security-monitoring purpose in `purposeRegister` (13 D6) | none |

There is no on/off flag (R05), and no `rateLimiter` binding: turning lockout off in 12 changes nothing here.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/attempts/attempts.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/attempts/attempts.mjs`. If the deploy does not check out
submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/attempts.js (or .ts)
import { createAttemptRecorder, createIdentifierHasher } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";
import { createAuthThrottle, toHttp } from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md. auditRecorder is createAuditRecorder({ adapter, clockSource,
// alertSink }) with its defaults (13); secretStore is createSecretStore(...) (26) with "identifier-hmac-key" in its
// inventory (kind hmac-key, minBytes 32); rateLimiter and clientAddressResolver are 12's.
import { auditRecorder, auditContext, secretStore, rateLimiter, clientAddressResolver, captchaVerifier, notifier,
  authorizationGuard, redactionFilter, alertSink, clockSource } from "./bindings.js";

export const identifierHasher = createIdentifierHasher({ secretStore });          // ONE object: 12 counts on it, 14 records it
export const attempts = createAttemptRecorder(
  { auditRecorder, identifierHasher, alertSink, redactionFilter },
  { purposeId: "security-monitoring" },                                         // D1–D4 defaults; see the table above
);
export const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier,
  auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: "security-monitoring" });

// Sign-in. The route is on 07's D3 public list. Actor, request ID and address come from auditContext (the server
// session, clientAddressResolver), never from the body; the body gives only what the person typed.
app.post("/api/signin", async (req, res) => {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  const identifier = String(req.body.identifier ?? "");
  try {
    // 12 decides: counts the failure, locks at its limit and writes auth.lock; the same answer for every failure.
    const out = await authThrottle.signin(req, { identifier, captchaToken: req.body.captchaToken },
      () => verifyCredentials(identifier, req.body.password), ctx);             // { ok, accountId }; same timing if unknown
    // 14 records 12's result: the category 12 chose in code (R08), the account only when it exists, the count (R03).
    const base = { flow: "signin", channel: "web", identifier, userAgent: req.get("user-agent") };
    await attempts.record(ctx, out.status === 200
      ? { ...base, outcome: "success", accountId: out.accountId, priorFailures: out.priorFailures }
      : { ...base, outcome: "failure", category: out.failureCategory, accountId: out.accountId });
    if (out.status === 200) return startSession(req, res, out.accountId);       // 06, 09
    res.status(out.status).set(out.headers ?? {}).json(out.body);              // never out.failureCategory or accountId
  } catch (error) {
    const { status, headers, body } = toHttp(error);                           // 12's 503 when its store or CAPTCHA is down
    res.status(status).set(headers ?? {}).json(body);
  }
});

// Staff unlock (12 checks account:unlock, writes auth.unlock and tells the owner):
//   await authThrottle.unlock({ id: req.session.actorId, type: req.session.actorType }, typedIdentifier, accountId, auditContext.fromRequest(req));
// A rate-limited export (19) or a signed-out rights request (31) refused by 12's limit:
//   await attempts.recordRefusal(ctx, { eventType: "data.export", resourceType: "export", subjectId, category: "rate_limited" });
// Replay the D4 buffer on a timer and at start-up:
setInterval(() => attempts.replay().catch(() => {}), 30_000).unref();
```

Use the same `attempts` object on every channel (web, mobile API, admin, SSO callback) with its `channel` name (R06).
Other flows: `mfa` and `stepup` (`bad_otp`, `expired_otp`, `bad_second_factor`), `recovery` (`reset_refused`),
`refresh` (`token_refused`), `sso` (`sso_failed`), any flow with `account_locked` or `rate_limited` as a `denied`.

**Counting with 12.** 14 never calls `rateLimiter`: each failure is counted once, by 12's flow, under
`id:<identifierHash>`, the same hash 14 records. `priorFailures` on a success is 12's `signin` result
`priorFailures` (the count read before 12 resets it). 12's OTP checks (`otpVerify`) return a `failureCategory`
(`bad_otp`, `expired_otp`) to record the same way, under `flow: "mfa"` or `"stepup"`.

| Binding | Called as |
|---|---|
| `auditRecorder` | `write(event)`, outside any transaction (an attempt changes no personal data). The 13 recorder with its defaults fits as it is |
| `identifierHasher` | `hash(typed)`; build it with `createIdentifierHasher({ secretStore })` |
| `secretStore` | `read("identifier-hmac-key")` on every hash, so a rotation takes effect at once (and resets every counter: rotate outside busy hours) |
| `redactionFilter` | `text(string)` on the user agent. With none bound, the user agent is not recorded |
| `eventBuffer` | `push(event)`, `peek()`, `shift()`, `size()`; each may return a Promise. Default: in memory (below) |
| `alertSink` | `raise("attempt-event-buffered" \| "attempt-event-lost", { eventType, requestId, pending? })`, `raise("attempt-identifier-unhashed", { requestId })`. No identifier or account in any alert |

**ctx** is `auditContext.fromRequest(req, { publicRoute })` or `.forJob(serviceId, { requestId })` (13): only its
`actorId`, `actorType`, `requestId` and `sourceAddress` are read. `sourceAddress` is therefore always
`clientAddressResolver`'s, never a header (R11).

## Event buffer (D4)

The default buffer is in memory: a crash while the event store is down loses what it holds. A team that cannot
accept that binds a durable `eventBuffer`, which must not live in the database that is down. No `eventBuffer` method
runs inside a database transaction, so none takes `tx`. Replay writes the head, then removes it: a crash between the
two writes that event twice on the next replay (never zero times).

**SQLite** (a local spool file on the app host, its own connection, separate from the main database; better-sqlite3
is synchronous, so each call below is one statement and needs no transaction):

```sql
CREATE TABLE attempt_spool (seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL);  -- event: JSON, no personal data
-- push:  INSERT INTO attempt_spool (event) VALUES (?)
-- peek:  SELECT seq, event FROM attempt_spool ORDER BY seq LIMIT 1
-- shift: DELETE FROM attempt_spool WHERE seq = (SELECT MIN(seq) FROM attempt_spool)
-- size:  SELECT COUNT(*) FROM attempt_spool
```

**PostgreSQL** (only when the audit trail lives in a different database or cluster; one replay worker at a time):

```sql
CREATE TABLE attempt_spool (seq BIGSERIAL PRIMARY KEY, event JSONB NOT NULL);
-- push:  INSERT INTO attempt_spool (event) VALUES ($1)
-- peek:  SELECT seq, event FROM attempt_spool ORDER BY seq LIMIT 1
-- shift: DELETE FROM attempt_spool WHERE seq = (SELECT MIN(seq) FROM attempt_spool)
-- size:  SELECT COUNT(*) FROM attempt_spool
```

A replayed record's `at` is the replay time, because 13's recorder sets `at` itself (control §11).

## TypeScript

`attempts.d.mts` gives full types; no `allowJs` is needed. `createAuditRecorder(...)`, `createAuditContext(...)`
output and `createSecretStore(...)` fit the binding types with no cast, the hasher fits 12's `createAuthThrottle`, and
12's `signin` result fields (`failureCategory`, `accountId`, `priorFailures`) fit `AttemptInput`:

```ts
import { createAttemptRecorder, createIdentifierHasher, type AttemptInput } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `attempts.mjs` or `attempts.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/attempts/attempts.d.mts
node -e 'import("./skill/utilities/attempts/attempts.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/attempts/attempts.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

The kit-level check `../integration.check.mts` compiles this wiring with the real utilities (12's throttle and 14's
recorder sharing one hasher, `record` fed from 12's result) using the same `tsc` flags.

## Other stacks

Port `attempts.mjs` and every test in `attempts.test.mjs`, keeping the T-IDs. Keep the hash identical (NFKC, trim,
lowercase, 320-byte cut, HMAC-SHA256, base64url without padding) if 08 or 12 run in another service, so the counter
keys and the record hashes still match.
