# Attempts utility (control 14 Track Failed Attempts)

Reference implementation of the failed-attempt record and `identifierHasher` from
[`controls/14-track-failed-attempts.md`](../../controls/14-track-failed-attempts.md). Plain JavaScript, no
dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `attempts.mjs` | Flows, the fixed `failureCategory` list, `createIdentifierHasher`, `createAttemptRecorder`, in-memory `eventBuffer` (tests only) |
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
| `attempts.record(ctx, { flow, outcome, category?, channel, identifier?, identifierHash?, accountId?, userAgent?, priorFailures?, actorType?, rightsRequestId? }, { tx? })` | One `auth.signin` / `auth.mfa` / `auth.stepup` / `auth.recovery` / `token.refresh` / `request.update` event (`FLOWS`; `sso` is `auth.signin`, `identity-check` is `request.update`). Only these keys are read: a spread request body adds nothing. A failure or denial needs a category from `FAILURE_CATEGORIES` (12's `failureCategory` is one) and the outcome `outcomeFor(category)`; a success has none and names the account as actor, with `priorFailures` from 12's result. `identifierHash` from 12's result replaces `identifier` (no second hash). With `tx` the event is written in that transaction (below). Returns `{ status, identifierHash }`; it counts nothing | R01, R03, R06–R09, R11, R12, R14 |
| `outcomeFor(category)` | `denied` for `account_locked`, `rate_limited` and `captcha_required` (refused before any proof was checked), `failure` for every other category. `record` refuses any other pairing; 12 R27 defers to this | R07 |
| `attempts.recordRefusal(ctx, { eventType, resourceType, resourceId?, subjectId?, category })` | A rate-limit refusal (`rate_limited`) on any route, under the route's own event type (12's route table gives `eventType` and `resourceType` per route; default `eventTypeFor(method)`), `outcome: denied`; with D1 `all`, also `invalid_input`. Skipped when D1 is `identity` | R02 |
| `attempts.replay()`, `attempts.pending()` | Writes buffered events in order, each once, stopping at the first failure (D4) | R13 |
| `attempts.provisional` | `true` unless the `eventBuffer` declares `durable: true`; alerted at start as `attempt-buffer-not-durable` | R13 |

Lock and unlock records (R04) are 12's: `authThrottle.signin` writes `auth.lock` (actor: the `rate-limiter` service)
and `authThrottle.unlock` writes `auth.unlock` (actor: the staff member, after `account:unlock`).

**Actor.** A failure keeps the session's actor: `anonymous` on a public sign-in, recovery or token-refresh route, and
on a `rate_limited` refusal there (13 allows it), the signed-in person for `mfa` / `stepup` / `refresh`. A
second-factor or step-up failure after a correct password names the account the password proved (06 passes it as the
`ctx` actor), never `anonymous`. The account an attacker typed is `subjectId`, never the actor, because nothing proved
who was typing. A failure with no session
on a flow where 13 does not allow `anonymous` (a step-up with no session) is `system` / `unattributed`, which 13
alerts on. A success names the account (`actorType` `user`, or `staff` when you say so).

**One `auth.signin` per sign-in, and which failure rule applies.** A failure is recorded after 12's answer, without
a transaction, and follows D4 (buffer, alert, let the reply go out). A success is recorded **inside 09's session
transaction**: `sessionStore.create(actor, ctx, { onCreated: (tx) => attempts.record(ctx, success, { tx }) })`. There
the write is `auditRecorder.write(tx, event)` and 13 D2 applies (fails closed): if the record cannot be written, the
transaction rolls back and there is no session, and nothing is buffered. 09 writes no `auth.signin` of its own, so one
sign-in writes exactly one. With `tx`, pass 12's `identifierHash`, not the typed identifier: hashing reads
`secretStore`, which must not run inside a transaction (utilities README, rule 9).

**Identity checks for 31 (`identity-check`).** A signed-out rights request is checked by 31's `identityVerifier`
(`requests/README.md`, "Identity checks"); 12's `otpVerify` (without `check`) counts the attempt per identifier and
per code first. Record a failure as `{ flow: "identity-check", outcome: outcomeFor(category), category, identifierHash,
rightsRequestId }` with `bad_otp` or `expired_otp` (from 12's result) or `identity_unverified` (a check made outside
31's `verify`; when 31's `verify` refuses, 31 has already written that `request.update` failure, so do not record it
twice). The event is `request.update` like 31's own; with no session its actor is the desk's service actor
(`deskActorId`, default `rights-desk`, the same as 31's `serviceActorId`), because 13 accepts `anonymous` only on
sign-in, recovery and refresh failures; signed in, the person stays the actor.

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
| `deskActorId` | Actor of a signed-out `identity-check` failure: 31's `serviceActorId` | `rights-desk` |
| `purposeId` | Required: your security-monitoring purpose in `purposeRegister` (13 D6) | none |

There is no on/off flag (R05), and no `rateLimiter` binding: turning lockout off in 12 changes nothing here.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/attempts/attempts.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/attempts/attempts.mjs`. If the deploy does not check out
submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/attempts.js (or .ts)
import { createAttemptRecorder, createIdentifierHasher, outcomeFor } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";
import { createAuthThrottle, toHttp } from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md. auditRecorder is createAuditRecorder({ adapter, clockSource,
// alertSink }) with its defaults (13); secretStore is createSecretStore(...) (26) with "identifier-hmac-key" in its
// inventory (kind hmac-key, minBytes 32); rateLimiter and clientAddressResolver are 12's.
import { auditRecorder, auditContext, secretStore, rateLimiter, clientAddressResolver, captchaVerifier, notifier,
  authorizationGuard, redactionFilter, alertSink, clockSource } from "./bindings.js";
import { sessionStore } from "./session.js";                    // 09 (session/README.md)
import { attemptSpool } from "./attempt-spool.js";              // durable eventBuffer, its own SQLite file ("Event buffer")

export const identifierHasher = createIdentifierHasher({ secretStore });          // ONE object: 12 counts on it, 14 records it
export const attempts = createAttemptRecorder(
  { auditRecorder, identifierHasher, alertSink, redactionFilter, eventBuffer: attemptSpool },   // R13: survives a restart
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
    // 14 records 12's result: the category 12 chose in code (R08) with its outcome, the account only when it exists,
    // the count (R03), and the hash 12 counted on (no second hash).
    const base = { flow: "signin", channel: "web", identifierHash: out.identifierHash, userAgent: req.get("user-agent") };
    if (out.status !== 200) {
      await attempts.record(ctx, { ...base, outcome: outcomeFor(out.failureCategory), category: out.failureCategory, accountId: out.accountId });
      return res.status(out.status).set(out.headers).json(out.body);           // never failureCategory, accountId or the hash
    }
    const account = await accounts.byId(out.accountId);
    // The success inside 09's session transaction: one auth.signin, and no session without it (13 D2).
    const s = await sessionStore.create({ actorId: account.id, actorType: account.actorType }, ctx, {
      onCreated: (tx) => attempts.record(ctx, { ...base, outcome: "success", accountId: account.id, actorType: account.actorType,
        priorFailures: out.priorFailures }, { tx }),
    });
    res.set("Set-Cookie", s.cookie).json({ warnAt: s.warnAt });               // plus the CSRF token: session/README.md
  } catch (error) {
    const { status, headers, body } = toHttp(error, clockSource.now());        // 12's toHttp: 503 when its store or CAPTCHA is down
    res.status(status).set(headers).json(body);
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
`refresh` (`token_refused`), `sso` (`sso_failed`), `identity-check` (`bad_otp`, `expired_otp`,
`identity_unverified`), any flow with `account_locked`, `rate_limited` or `captcha_required` as a `denied`
(`outcomeFor`).

**Typed values and 10's schema (R12, T11).** On a route with a 10 schema (`validateInput`), an identifier over its
`maxBytes` (use `LIMITS.identifier`, 320) or an unknown field is refused with 400 by 10 before 12 or 14 see it; it is
recorded (as `invalid_input` through `recordRefusal`) only when D1 is `all`. Without a schema, 14 still cuts the
identifier to 320 bytes before hashing and the user agent to 512.

**Counting with 12.** 14 never calls `rateLimiter`: each failure is counted once, by 12's flow, under
`id:<identifierHash>`, the same hash 14 records. `priorFailures` on a success is 12's `signin` result
`priorFailures` (the count read before 12 resets it). 12's OTP checks (`otpVerify`) return a `failureCategory`
(`bad_otp`, `expired_otp`) and `identifierHash` to record the same way, under `flow: "mfa"`, `"stepup"` or
`"identity-check"`.

| Binding | Called as |
|---|---|
| `auditRecorder` | `write(event)` outside any transaction; `write(tx, event)` only for a success recorded with `tx` inside 09's session transaction. The 13 recorder with its defaults fits as it is |
| `identifierHasher` | `hash(typed)`; build it with `createIdentifierHasher({ secretStore })` |
| `secretStore` | `read("identifier-hmac-key")` on every hash, so a rotation takes effect at once (and resets every counter: rotate outside busy hours) |
| `redactionFilter` | `text(string)` on the user agent. With none bound, the user agent is not recorded |
| `eventBuffer` | `durable: true`, `push(event)`, `peek()`, `shift()`, `size()`; each method may return a Promise. Bind the durable spool below. Unbound, or not `durable: true`: the in-memory buffer, and the recorder is provisional |
| `alertSink` | `raise("attempt-event-buffered" \| "attempt-event-lost", { eventType, requestId, pending? })`, `raise("attempt-identifier-unhashed", { requestId })`, `raise("attempt-buffer-not-durable", { durable: false })` at start. No identifier or account in any alert |

**ctx** is `auditContext.fromRequest(req, { publicRoute })` or `.forJob(serviceId, { requestId })` (13): only its
`actorId`, `actorType`, `requestId` and `sourceAddress` are read. `sourceAddress` is therefore always
`clientAddressResolver`'s, never a header (R11).

## Event buffer (D4)

R13 asks for replay **without loss**, so bind a durable `eventBuffer`: a spool that survives a restart and does not
live in the database that is down. The in-memory buffer (`createMemoryEventBuffer`, also used when none is bound) is
for tests: a restart while the event store is down loses what it holds. A recorder whose buffer does not declare
`durable: true` raises `attempt-buffer-not-durable` at start and reports `attempts.provisional === true`; record that
as an R13 gap until the spool is bound.

**Contract.** `durable: true` (only for a store that survives a process restart), and `push(event)` (append),
`peek()` (the oldest event, or `undefined`), `shift()` (remove the oldest), `size()`; each may return a Promise.
Store the event as given: it holds ids, the category and `identifierHash`, never a typed identifier (14 hashes before
it buffers), so the spool is no more sensitive than the audit trail. No `eventBuffer` method runs inside a database
transaction, so none takes `tx`. Replay writes the head, then removes it: a crash between the two writes that event
twice on the next replay (never zero times).

**SQLite** (a local spool file on the app host, its own connection, separate from the main database; better-sqlite3
is synchronous, so each call below is one statement and needs no transaction):

```sql
CREATE TABLE attempt_spool (seq INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL);  -- event: JSON, no personal data
-- push:  INSERT INTO attempt_spool (event) VALUES (?)
-- peek:  SELECT seq, event FROM attempt_spool ORDER BY seq LIMIT 1
-- shift: DELETE FROM attempt_spool WHERE seq = (SELECT MIN(seq) FROM attempt_spool)
-- size:  SELECT COUNT(*) FROM attempt_spool
```

```js
// server/src/dpdp/attempt-spool.js: better-sqlite3 on its own file, never the app database
import Database from "better-sqlite3";
const db = new Database(process.env.ATTEMPT_SPOOL_PATH ?? "var/attempt-spool.db");
db.pragma("journal_mode = WAL"); db.pragma("synchronous = FULL");               // a pushed event survives a crash
// the table comes from a migration (the CREATE TABLE above), never from start-up code (SKILL.md "Database safety")
if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'attempt_spool'").get())
  throw new Error("attempt_spool missing: run the migrations first");
export const attemptSpool = {
  durable: true,
  push: (event) => { db.prepare("INSERT INTO attempt_spool (event) VALUES (?)").run(JSON.stringify(event)); },
  peek: () => { const r = db.prepare("SELECT event FROM attempt_spool ORDER BY seq LIMIT 1").get(); return r ? JSON.parse(r.event) : undefined; },
  shift: () => { db.prepare("DELETE FROM attempt_spool WHERE seq = (SELECT MIN(seq) FROM attempt_spool)").run(); },
  size: () => db.prepare("SELECT COUNT(*) AS n FROM attempt_spool").get().n,
};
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
