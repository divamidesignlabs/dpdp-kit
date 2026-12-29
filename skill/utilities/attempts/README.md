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

It keeps **no counters and no limits**: those are 12's `rateLimiter`. It keeps **no records of its own**: each event
goes to 13's `auditRecorder`. Authorisation refusals are recorded by 07's `authorizationGuard` (with its categories
`no_permission`, `out_of_scope`, ...); do not record them a second time here.

## What it does

| Call | Does | Control |
|---|---|---|
| `identifierHasher.hash(typed)` | NFKC, trim, lowercase, cut to 320 bytes, then HMAC-SHA256 with the key `identifier-hmac-key` from `secretStore` (at least 32 bytes), base64url. The same value is the counter key for 12 and the `identifierHash` in records | R09, R10, R12 |
| `attempts.record(ctx, { flow, outcome, category?, channel, identifier?, accountId?, userAgent?, priorFailures?, actorType? })` | One `auth.signin` / `auth.mfa` / `auth.stepup` / `auth.recovery` / `token.refresh` event (`FLOWS`; `sso` is `auth.signin`). Only these keys are read: a spread request body adds nothing. A failure or denial needs a category from `FAILURE_CATEGORIES`; a success has none and names the account as actor, with `priorFailures` from 12. A failure feeds 12 (`rateLimiter.consume(policy, identifierHash)`) and returns its verdict | R01, R03, R06–R09, R11, R12, R14 |
| `attempts.recordRefusal(ctx, { eventType, resourceType, resourceId?, subjectId?, category })` | A rate-limit refusal (`rate_limited`) on any route, under the route's own event type, `outcome: denied`; with D1 `all`, also `invalid_input`. Skipped when D1 is `identity` | R02 |
| `attempts.recordLock(ctx, { accountId, by })`, `recordUnlock(...)` | `auth.lock` / `auth.unlock`. The cause is the actor: `by: "automatic"` names `serviceActorId` as a `service`; `by: "staff"` names the staff member from the session (403 for anyone else) | R04 |
| `attempts.replay()`, `attempts.pending()` | Writes buffered events in order, each once, stopping at the first failure (D4) | R13 |

**Actor.** A failure keeps the session's actor: `anonymous` on a public sign-in or recovery route (13 allows it
there), the signed-in person for `mfa` / `stepup` / `refresh`. The account an attacker typed is `subjectId`, never the
actor, because nothing proved who was typing. A failure with no session on a flow where 13 does not allow `anonymous`
(a refresh token sent with no session) is `system` / `unattributed`, which 13 alerts on. A success names the account
(`actorType` `user`, or `staff` when you say so).

**Restrict on doubt.** The record is always written first; the security verdict is then fail closed:
- 12's counter throws, or the identifier could not be hashed (no key): `limited: true` and an alert
  (`attempt-counter-unavailable`, `attempt-identifier-unhashed`). Refuse as 12 says.
- `failures` unknown on a success: the success is recorded without `priorFailures` (under D2 `after-failures` it is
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
| `policies` | 12's policy per flow. `{}` when the team turns lockout off: recording does not change (R05), and `rateLimiter` may be left out | `DEFAULT_POLICIES`: `signin`, `otp-verify` (mfa, stepup), `password-reset` |
| `channels` | Allowed `channel` values, recorded as `resourceId` (R06) | `web`, `mobile-api`, `admin`, `sso` |
| `serviceActorId` | The lockout job's own service ID (see 08) | `account-lockout` |
| `purposeId` | Required: your security-monitoring purpose in `purposeRegister` (13 D6) | none |

There is no on/off flag (R05).

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/attempts/attempts.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/attempts/attempts.mjs`. If the deploy does not check out
submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/attempts.js (or .ts)
import { createAttemptRecorder, createIdentifierHasher, toHttp } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md. auditRecorder is createAuditRecorder({ adapter, clockSource,
// alertSink }) with its defaults (13); secretStore is createSecretStore(...) (26) with "identifier-hmac-key" in its
// inventory (kind hmac-key, minBytes 32); rateLimiter is 12's.
import { auditRecorder, auditContext, secretStore, rateLimiter, redactionFilter, alertSink } from "./bindings.js";

export const identifierHasher = createIdentifierHasher({ secretStore });          // 08 and 12 use this same object
export const attempts = createAttemptRecorder(
  { auditRecorder, identifierHasher, alertSink, rateLimiter, redactionFilter },
  { purposeId: "security-monitoring" },                                         // D1–D4 defaults; see the table above
);

// Sign-in. The route is on 07's D3 public list. Actor, request ID and address come from auditContext (the server
// session, clientAddressResolver), never from the body; the body gives only what the person typed.
app.post("/api/signin", async (req, res) => {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  const identifier = String(req.body.identifier ?? "");
  const base = { flow: "signin", channel: "web", identifier, userAgent: req.get("user-agent") };
  try {
    const account = await accounts.findByIdentifier(identifier);                 // your lookup; 12's pre-check runs first
    if (!account || !(await passwords.verify(account, req.body.password))) {
      const r = await attempts.record(ctx, { ...base, outcome: "failure", accountId: account?.id ?? null,
        category: account ? "bad_credential" : "unknown_account" });            // chosen in code (R08); same answer to the user (12)
      if (r.limited && account) await lockAccount(ctx, account.id);              // lock rules and numbers: 12
      return res.status(401).json({ error: "invalid_credentials" });
    }
    await attempts.record(ctx, { ...base, outcome: "success", accountId: account.id });   // priorFailures from 12
    await startSession(req, account);                                            // 06, 09
    res.status(204).end();
  } catch (error) {
    const { status, body } = toHttp(error);                                      // 503 only under D4 "closed"
    res.status(status).json(body);
  }
});

async function lockAccount(ctx, accountId) {
  await accounts.lock(accountId);                                                // 12 owns when and for how long
  await attempts.recordLock(ctx, { accountId, by: "automatic" });               // cause: the lockout service
}
// Staff unlock, after authorizationGuard.require(staff, "account:unlock", accountId, ctx) (07):
//   await attempts.recordUnlock(auditContext.fromRequest(req), { accountId, by: "staff" });
// A rate-limited export (19) or any other refused route:
//   await attempts.recordRefusal(ctx, { eventType: "data.export", resourceType: "export", subjectId, category: "rate_limited" });
// Replay the D4 buffer on a timer and at start-up:
setInterval(() => attempts.replay().catch(() => {}), 30_000).unref();
```

Use the same `attempts` object on every channel (web, mobile API, admin, SSO callback) with its `channel` name (R06).
Other flows: `mfa` and `stepup` (`bad_otp`, `expired_otp`, `bad_second_factor`), `recovery` (`reset_refused`),
`refresh` (`token_refused`), `sso` (`sso_failed`), any flow with `account_locked` or `rate_limited` as a `denied`.

**Counting with 12.** A `failure` calls `rateLimiter.consume(policy, key)` once, `key` being the identifier hash (or
the `accountId` when no identifier was typed). If 12's route also calls `consume` on the same policy for every attempt,
pass `policies: {}` for that flow, or each failure is counted twice. `priorFailures` on a success comes from
`rateLimiter.failures(policy, key)` when 12 provides it (proposed in the control's §11), or from the caller.

| Binding | Called as |
|---|---|
| `auditRecorder` | `write(event)`, outside any transaction (an attempt changes no personal data). The 13 recorder with its defaults fits as it is |
| `identifierHasher` | `hash(typed)`; build it with `createIdentifierHasher({ secretStore })` |
| `secretStore` | `read("identifier-hmac-key")` on every hash, so a rotation takes effect at once (and resets every counter: rotate outside busy hours) |
| `rateLimiter` | `consume(policyName, key)` returns `{ allowed, retryAfterSeconds? }`; a thrown 429 also means limited. Optional `failures(policyName, key)` returns a number |
| `redactionFilter` | `text(string)` on the user agent. With none bound, the user agent is not recorded |
| `eventBuffer` | `push(event)`, `peek()`, `shift()`, `size()`; each may return a Promise. Default: in memory (below) |
| `alertSink` | `raise("attempt-event-buffered" \| "attempt-event-lost", { eventType, requestId, pending? })`, `raise("attempt-counter-unavailable", { policy, requestId })`, `raise("attempt-identifier-unhashed", { requestId })`. No identifier or account in any alert |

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
output and `createSecretStore(...)` fit the binding types with no cast:

```ts
import { createAttemptRecorder, createIdentifierHasher, type RateLimiter } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `attempts.mjs` or `attempts.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/attempts/attempts.d.mts
node -e 'import("./skill/utilities/attempts/attempts.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/attempts/attempts.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

To check the wiring with the real utilities, compile a scratch `.mts` that passes `createAuditRecorder(...)`,
`createIdentifierHasher({ secretStore: createSecretStore(...) })` and a `{ consume }` limiter into
`createAttemptRecorder`, and calls `record`, `recordLock` and `recordRefusal` with `auditContext.fromRequest(req)`,
using the same `tsc` flags.

## Other stacks

Port `attempts.mjs` and every test in `attempts.test.mjs`, keeping the T-IDs. Keep the hash identical (NFKC, trim,
lowercase, 320-byte cut, HMAC-SHA256, base64url without padding) if 08 or 12 run in another service, so the counter
keys and the record hashes still match.
