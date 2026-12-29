# Requests utility (control 31 Run a Rights and Grievance Desk)

Reference implementation of `requestRegister` from
[`controls/31-rights-grievance-desk.md`](../../controls/31-rights-grievance-desk.md). Plain JavaScript, no
dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `requests.mjs` | Closed lists, deadline and escalation config, `createRequestRegister`, in-memory adapter |
| `requests.d.mts` | TypeScript types for `requests.mjs`: no `allowJs` and no hand-written types needed |
| `requests.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real `auditRecorder` |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/requests/requests.test.mjs`

## What it does

| Call | Does | Control |
|---|---|---|
| `open({ type, subjectId, channel, idempotencyKey?, consentManagerId?, nomineeId? }, ctx?, { verified? }?)` | One row, status `received`, `receivedAt` and `dueAt` from `clockSource` and the D1/D2 period; returns the `requestId`, the person's reference number (`RQ-` and 12 characters). The same `idempotencyKey` on the same channel returns the same row. Only these six fields are read: a complaint text or a name in the input is never stored. A request is the person's own when its `subjectId` is the actor's id, whatever the `actorType` (an employee filing about her own record is `staff`, and files for herself). The person's own signed-in request is verified at once when D4 asks only for the session; a caller that has just run a stronger check itself (19's step-up) passes `{ verified: { method, ref } }`, accepted only for the person's own request and only when `method` is the D4 level for the type | R01, R02, R05, R06, R08, R09, R10 |
| `verify(requestId, proof, ctx?, { session?, onVerified? }?)` | Calls `identityVerifier` at the D4 strength with the proof and, for a step-up, the server `session`. Keeps the method and an opaque reference, never the proof or session. Binds `subjectId` for a signed-out request. For `nominee_action` it checks the nominee. `onVerified(row, ctx)` then routes the row (see "Routing") | R05, R08, R12 |
| `update(requestId, { status?, handlerId? }, ctx?)` | Moves along the lifecycle (§7 of the control). `in_progress` needs a verified requester. Setting the current status again is a no-op, so a retried job does not fail | R02, R08, R09, R12 |
| `close(requestId, outcome, { reasonCode?, basis? }?, ctx?)` | Closes with a conventions outcome. `refused` and `partly_fulfilled` need `reasonCode` and `basis`; `fulfilled` and `partly_fulfilled` need a verified requester. Closed is final | R02, R08, R15, R17 |
| `checkDeadlines()` | Scheduled job: each D5 alert once per row, the due-date one included, while the row is open, on hold or not. Alerts carry the reference, not the person | R11 |
| `acknowledgement(requestId)`, `reply(requestId)` | The data for the acknowledgement and the reply: reference, due date or outcome, reason and basis, the contact from `contactSource`, and `boardRecourse: true` for a grievance. Send it with `notifier` | R10, R14, R15, R16 |
| `get`, `listOpen`, `listOverdue`, `listForSubject(subjectId)`, `periods()`, `provisional` | Reads for the desk and for "my requests" (authorise the reader first, 07). `periods()` is the value the register uses: publish it, not a copy. `provisional` lists the types running on a provisional period (below) | R04 |

Every `open`, `verify`, `update` and `close` writes `request.open`, `request.update` or `request.close` with
`auditRecorder.write(tx, event)` in the same transaction as the row: both are stored or neither (R13). Each record has
`resourceType: "request"`, `resourceId` = the register `requestId`, the `purposeId` you configured,
`changedFields` as field names, and the HTTP `requestId` and `sourceAddress` from `ctx`. A nominee without approved proof
and a person filing for someone else get a `denied` record and no row; a failed identity check gets a `failure`
record and leaves the row unverified. Each carries a `failureCategory` and is written best effort, so the refusal
still reaches the caller.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/requests/requests.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/requests/requests.mjs`. If the deploy does not check
out submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/requests.js (or .ts)
import { createRequestRegister, toHttp } from "../../../dpdp-kit/skill/utilities/requests/requests.mjs";
import { tooManyRequests } from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
import { outcomeFor } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";
import { authThrottle } from "./ratelimit.js";                // 12's flows (ratelimit/README.md)
import { attempts } from "./attempts.js";                     // 14's recorder (attempts/README.md)
// Bound helpers from .dpdp-kit/project-bindings.md:
import { clockSource, auditRecorder, auditContext, alertSink, identityVerifier, contactSource, nominationStore,
         purposeRegister, rateLimiter, notifier } from "./bindings.js";
import { requestAdapter } from "./request-adapter.js";       // your database, see "Adapter" below

export const requestRegister = createRequestRegister({
  adapter: requestAdapter, clockSource, auditRecorder, alertSink, identityVerifier, contactSource, nominationStore,
  purposeRegister,                       // refuses to start if purposeId is not in the register
  purposeId: "rights-requests",          // your purposeRegister id for handling rights requests and grievances
  serviceActorId: "rights-desk",         // the desk's own service ID (see 08)
  deadlines: { grievance: 30 },          // D1, days, at most 90. D2: other types use this unless set. Never a guess
});

// Public and in-app intake. The public route must be on 07's D3 public list.
app.post("/api/rights-requests", async (req, res) => {
  try {
    const ctx = auditContext.fromRequest(req, { publicRoute: true });          // no session: actorId "anonymous"
    const subjectId = ctx.actorId === "anonymous" ? null : ctx.actorId;        // from the server session, never the body
    const limit = await rateLimiter.consume("rights-request", subjectId ?? ctx.sourceAddress);   // numbers: 12
    if (limit.allowed === false) {
      await attempts.recordRefusal(ctx, { eventType: "request.open", resourceType: "request", category: "rate_limited" });   // 14
      const t = tooManyRequests(limit.retryAfterSeconds ?? 1, clockSource.now());            // 12: Retry-After and retryAt
      return res.status(t.status).set(t.headers).json(t.body);
    }
    const requestId = await requestRegister.open(
      { type: req.body.type, subjectId, channel: subjectId ? "in-app" : "web-form", idempotencyKey: req.body.formToken }, ctx,
      { onVerified: routeVerified });                                          // a session-level request is verified now: route it
    const ack = await requestRegister.acknowledgement(requestId);
    if (subjectId) await notifier.send(subjectId, "request-ack", ack);
    res.status(201).json(ack);                                                 // reference number and contact
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
});
```

`rateLimiter` is 12's `createRateLimiter(...)` (type `RateLimiter`, re-exported by `requests.d.mts` from
`../shared-bindings.d.mts`). A signed-out request is counted by `ctx.sourceAddress` (an IPv6 address by its /64).
When `clientAddressResolver` finds no usable address, `ctx.sourceAddress` is null and `consume` throws 400
(`rate_key_missing`), which `toHttp` passes through: such a request is refused, never counted in one shared bucket.
The 429 is recorded by 14's `attempts.recordRefusal` (above); 13 accepts it as `anonymous` on this public route.

The other steps, in order:

```js
// The identity check: see "Identity checks" below for the signed-out OTP route with 12 and 14.
await requestRegister.verify(requestId, { otp: req.body.otp }, ctx, { session: req.session, onVerified: routeVerified });
await requestRegister.update(requestId, { handlerId: staffId }, ctx);
// 17, 18 and 19 then call, with their own context (a job: auditContext.forJob(...)):
await requestRegister.update(requestId, { status: "in_progress" }, jobCtx);
await requestRegister.close(requestId, "partly_fulfilled", { reasonCode: "retention_minimum", basis: "s.12(3); r.8(3)" }, jobCtx);
// Reply, with the contact and, for a grievance, the Board line:
await notifier.send(subjectId, "request-reply", await requestRegister.reply(requestId));
```

### Identity checks (R08, with 12 and 14)

`identityVerifier` issues and checks the code; 31 never sees a code it could compare. 12 still limits the checks
(12 R13: a code is void after 5 checks or 5 minutes, counted per identifier across codes and per code), and 14
records the failures (14 R01). So the verify route calls 12's `otpVerify` **without** a `check` before 31's `verify`:

```js
// Signed-out verify of a rights request. The body gives the typed email and the code; the session only the server.
app.post("/api/rights-requests/:id/verify", async (req, res) => {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  const requestId = String(req.params.id);
  try {
    // 12: count this check per identifier (across codes) and per code (the row); a void code is refused before 31 runs
    const t = await authThrottle.otpVerify(req, { identifier: String(req.body.email ?? ""), codeRef: requestId });
    if (!t.ok) {                                                // 14: bad_otp (void) or expired_otp, as an identity-check
      await attempts.record(ctx, { flow: "identity-check", channel: "web", identifierHash: t.identifierHash, rightsRequestId: requestId,
        outcome: outcomeFor(t.failureCategory), category: t.failureCategory });
      return res.status(t.status).set(t.headers).json(t.body);
    }
    // 31: identityVerifier checks the code at the D4 strength. A refusal is 403 identity_unverified, already recorded
    // by 31 (request.update, failure): do not record it again through 14.
    const row = await requestRegister.verify(requestId, { otp: req.body.code, email: req.body.email }, ctx,
      { session: req.session, onVerified: routeVerified });
    res.json({ requestId: row.requestId, verified: true });
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
});
```

`otpVerify` without `check` returns `{ ok: true, checked: false }`: counted, now run the check. It does not reset the
count on a pass (12 cannot see the verifier's answer); the 15-minute window does. When the verifier tells you the code
has expired before 31 runs, record `expired_otp` the same way. A step-up with a password (signed in, no typed
identifier) is not an OTP: 31's `verify` records its failure.

### Routing (R12)

**Who routes:** the desk's own intake and verify routes, and only they. Pass the same `routeVerified` as
`onVerified` to `open` (a session-level request filed signed in is verified at once) and to `verify`. It runs once,
after the row is stored and verified, with the row and `ctx`. A throw raises `request-routing-failed` with the
reference; the row stays verified and open in `listOpen()`, and the desk routes it by hand. Controls that open their
own rows (19's download, 18's corrections, 03 through `rightsRequestId`) do not pass `onVerified`: they are already
handling the request.

| `row.type` | Route to | Call |
|---|---|---|
| `access` | 19 | `exportBuilder.exportFor(staffSession, row.subjectId, row.requestId)` from the desk's queue (a staff step-up), or tell the person to download in-app |
| `correction` | 18 | Queue it for the desk: staff call `corrections.submit(session, body, { rightsRequestId: row.requestId })` with the fields the person named |
| `erasure` | 17 | `erasureQueue.request({ subjectId: row.subjectId, classIds, trigger: "request", requestId: row.requestId })`; `classIds` from `purposeRegister.classesOnlyFor(subjectId, purposeId)` per consent or s.7(a) purpose (s.12(3)). 17 closes the row |
| `withdrawal` | 03 | `withdrawal.withdrawAll(personSession, { rightsRequestId: row.requestId })`, or `withdraw` for the named item |
| `objection` | 04 | `objections.object(personSession, { purposeId }, { rightsRequestId: row.requestId })` for the s.7(a) purpose the person named (the id goes on `objection.received`); then the desk closes the row: `requestRegister.close(row.requestId, "fulfilled", {}, ctx)` |
| `grievance`, `nomination`, `nominee_action` | The desk | Handled and closed here |

```js
async function routeVerified(row, ctx) {
  if (row.type === "erasure" && row.subjectId)                                // verified rows always carry the person
    await erasureQueue.request({ subjectId: row.subjectId, classIds: await erasableClasses(row.subjectId), trigger: "request", requestId: row.requestId });
  else await deskQueue.add(row.requestId, row.type);                          // access, correction, ...: a handler picks it up
}
```

### Periods and the provisional state (D1, D2)

`deadlines.grievance` is required. Until the owner decides, pass `"TBD — owner"`: the register starts, uses the
r.14(3) ceiling of 90 days for grievances and for every type that follows D1 (D2), marks each such row and
acknowledgement `provisional: true`, raises `request-period-provisional` once at start, and lists the types in
`requestRegister.provisional`. A type with its own `"TBD — owner"` entry (for example `erasure: "TBD — counsel"`) has
no ceiling in law, so only that type is refused, with 503 `period_not_set`. To refuse to run in production while a
period is provisional: `if (process.env.NODE_ENV === "production" && requestRegister.provisional.length) throw ...`.

Schedule `requestRegister.checkDeadlines()` at least hourly from a scheduler outside the web process (cron, a job
runner), so a stopped app does not stop the alerts.

| Binding | Called as |
|---|---|
| `clockSource` | `now()` returns a `Date` |
| `auditRecorder` | `write(tx, event)` inside the row's transaction; `write(event)` for refusal records. The 13 recorder with its defaults fits as it is (`AuditWriter`) |
| `alertSink` | `raise("request-due-soon" \| "request-overdue", { requestId, type, dueAt, to, handlerId, share })`, `raise("request-period-provisional", { provisional, refused })`, `raise("request-routing-failed", { requestId, type, code })` |
| `identityVerifier` | `verify({ subjectId, strength, proof, session? })` returns `{ verified, subjectId?, method?, ref? }` (the shared contract in conventions; `session` when the caller passed one). `strength` is the D4 level: `session`, `step-up`, `otp` or `assisted`. `subjectId` is the person the proof belongs to (needed when the request had none); `ref` is an opaque ID of the check. The proof is never stored |
| `contactSource` | `current()` returns `{ role, name, email, phone?, address?, isDpo }`, the contact block of 20 (`email` required); nothing returned is an error |
| `nominationStore` (for `nominee_action`) | `isActiveNominee(subjectId, nomineeId)` and `proofApproved(subjectId, nomineeId)`, both `true` before a nominee's row opens |
| `purposeRegister` (optional) | `get(purposeId)`. `loadRegisters(...).purposeRegister` (27) fits as it is |

**`ctx`** is the output of `auditContext.fromRequest(req)` or `.forJob(serviceId)` (13): `actorId`, `actorType`,
`requestId`, `sourceAddress`. With no `ctx`, or the `anonymous` actor of a public route, the record names
`serviceActorId` as a `service`: the intake service recorded a signed-out filing. Pass `ctx` on every staff action,
or the record names the desk instead of the person.

**Options:** `strengths` (D4, default `DEFAULT_STRENGTHS`: session, step-up for access, erasure, nomination and
nominee actions, `otp` when signed out or filed by staff from another channel, `assisted` for a request staff file
for a person on `ASSISTED_CHANNEL`, as 18's staff-assisted correction does), `escalation` (D5, default `DEFAULT_ESCALATION`: handler at
50%, DPO at 80% and at the due date; one point must be at 1 or later), `channels` (D3 allow-list, default
`INTAKE_CHANNELS`: `in-app`, `web-form`, `mailbox`, `email`, `assisted`, `self-service` (19), `consent-manager`,
`nominee`; every channel the kit's utilities open rows on is in it, so add yours with `[...INTAKE_CHANNELS, "kiosk"]`
rather than replacing it), `idFactory`.

**Periods are calendar days** from `receivedAt`, in UTC. `on_hold` does not stop the clock: r.14(3) sets a period to
respond, and the kit does not invent a pause the law does not give.

## TypeScript

`requests.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createRequestRegister, type RequestAdapter, type RequestRow } from "../../../dpdp-kit/skill/utilities/requests/requests.mjs";
const adapter: RequestAdapter<MyTx> = { /* seven methods, see below */ };
```

The result of `createAuditRecorder` (13) satisfies `AuditWriter`, `auditContext` output satisfies `ActorContext`,
and `loadRegisters(...).purposeRegister` (27) fits `purposeRegister`, with no cast. Requires `"moduleResolution":
"node16"`, `"nodenext"` or `"bundler"`.

After changing `requests.mjs` or `requests.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/requests/requests.d.mts
node -e 'import("./skill/utilities/requests/requests.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/requests/requests.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryAdapter()` in `requests.mjs` is the readable reference. A database adapter implements seven methods:

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN`; run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `get(requestId, tx?)` | `SELECT * FROM request_register WHERE request_id = $1`, plus `FOR UPDATE` when `tx` is given |
| `findByKey(tx, channel, key)` | `SELECT * FROM request_register WHERE channel = $1 AND idempotency_key = $2` |
| `insert(tx, row)` | `INSERT INTO request_register (...) VALUES (...)` |
| `update(tx, row)` | `UPDATE request_register SET status = $2, outcome = $3, ..., escalations = $n WHERE request_id = $1` |
| `listOpen()` | `SELECT * FROM request_register WHERE status <> 'closed' ORDER BY due_at` |
| `listForSubject(subjectId)` | `SELECT * FROM request_register WHERE subject_id = $1 ORDER BY received_at DESC` |

`get(requestId, tx)` with `FOR UPDATE` locks the row, so two handlers cannot both close it. Two submissions with the
same key at the same moment: the `UNIQUE (channel, idempotency_key)` constraint refuses the second insert, and the
caller retries `open`, which then returns the first row.

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous, and `db.transaction()` cannot take an
async function. Open the transaction yourself with `BEGIN IMMEDIATE`, and put **every** call on the shared connection
through one queue, reads included, and the audit adapter's inserts too when the audit table is on the same
connection. Otherwise a read can see another caller's uncommitted row:

```js
let queue = Promise.resolve();
const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };

const adapter = {
  transaction: (work) => queued(async () => {
    db.exec("BEGIN IMMEDIATE");                       // write lock for the whole read-check-write
    try { const out = await work(db); db.exec("COMMIT"); return out; }
    catch (e) { db.exec("ROLLBACK"); throw e; }
  }),
  get: (id, tx) => (tx ? Promise.resolve(fromRow(select.get(id))) : queued(async () => fromRow(select.get(id)))),
  listOpen: () => queued(async () => selectOpen.all().map(fromRow)),
  // findByKey, insert and update run inside transaction(), so they must not queue again (that would wait for itself)
};
```

`fromRow` maps columns back to the row shape: `signed_in` and `provisional` `0`/`1` to `false`/`true`, `escalations` from JSON text to
an array of numbers, `NULL` to `null`. Store times as the ISO text the utility gives you.

## Table (PostgreSQL)

```sql
CREATE TABLE request_register (
  request_id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('access', 'correction', 'erasure', 'withdrawal', 'objection', 'grievance',
    'nomination', 'nominee_action')),
  subject_id TEXT, channel TEXT NOT NULL, consent_manager_id TEXT, nominee_id TEXT, idempotency_key TEXT,
  status TEXT NOT NULL CHECK (status IN ('received', 'verifying', 'in_progress', 'on_hold', 'closed')),
  outcome TEXT CHECK (outcome IN ('fulfilled', 'partly_fulfilled', 'refused', 'withdrawn_by_requester')),
  reason_code TEXT, basis TEXT, handler_id TEXT, signed_in BOOLEAN NOT NULL,
  received_at TEXT NOT NULL, due_at TEXT NOT NULL, closed_at TEXT, updated_at TEXT NOT NULL,
  verified_at TEXT, verification_method TEXT, verification_ref TEXT,
  escalations JSONB NOT NULL DEFAULT '[]', provisional BOOLEAN NOT NULL DEFAULT false,
  UNIQUE (channel, idempotency_key),
  CHECK ((status = 'closed') = (outcome IS NOT NULL)),
  CHECK (outcome NOT IN ('refused', 'partly_fulfilled') OR (reason_code IS NOT NULL AND basis IS NOT NULL)),
  CHECK (type <> 'nominee_action' OR nominee_id IS NOT NULL),
  CHECK (channel <> 'consent-manager' OR consent_manager_id IS NOT NULL)
);
CREATE INDEX request_register_open ON request_register (due_at) WHERE status <> 'closed';
CREATE INDEX request_register_subject ON request_register (subject_id, received_at);
```

## Table (SQLite)

```sql
CREATE TABLE IF NOT EXISTS request_register (
  request_id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('access', 'correction', 'erasure', 'withdrawal', 'objection', 'grievance',
    'nomination', 'nominee_action')),
  subject_id TEXT, channel TEXT NOT NULL, consent_manager_id TEXT, nominee_id TEXT, idempotency_key TEXT,
  status TEXT NOT NULL CHECK (status IN ('received', 'verifying', 'in_progress', 'on_hold', 'closed')),
  outcome TEXT CHECK (outcome IN ('fulfilled', 'partly_fulfilled', 'refused', 'withdrawn_by_requester')),
  reason_code TEXT, basis TEXT, handler_id TEXT, signed_in INTEGER NOT NULL CHECK (signed_in IN (0, 1)),
  received_at TEXT NOT NULL, due_at TEXT NOT NULL, closed_at TEXT, updated_at TEXT NOT NULL,
  verified_at TEXT, verification_method TEXT, verification_ref TEXT,
  escalations TEXT NOT NULL DEFAULT '[]',                    -- JSON array of numbers
  provisional INTEGER NOT NULL DEFAULT 0 CHECK (provisional IN (0, 1)),
  UNIQUE (channel, idempotency_key),                         -- SQLite treats NULL keys as distinct, as PostgreSQL does
  CHECK ((status = 'closed') = (outcome IS NOT NULL)),
  CHECK (outcome NOT IN ('refused', 'partly_fulfilled') OR (reason_code IS NOT NULL AND basis IS NOT NULL)),
  CHECK (type <> 'nominee_action' OR nominee_id IS NOT NULL),
  CHECK (channel <> 'consent-manager' OR consent_manager_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS request_register_open ON request_register (due_at) WHERE status <> 'closed';
CREATE INDEX IF NOT EXISTS request_register_subject ON request_register (subject_id, received_at);
-- Existing table: ALTER TABLE request_register ADD COLUMN provisional INTEGER NOT NULL DEFAULT 0;
```

Rows are kept: a closed row is the person's proof that she used the desk before going to the Board (s.13(3)). Its
retention is a `retentionSchedule` decision (17); the row holds no complaint text, only IDs, codes and times.

## Other stacks

Port `requests.mjs` and every test in `requests.test.mjs`, keeping each T-ID in the test name.

Not included, built from the control file in the host: the intake screens and the D3 mailbox, the published means,
identifier and period (T04, read `periods()`), rate limiting (12), the `routeVerified` function and the desk queue
(T14 end to end; the `onVerified` hand-off itself is unit-tested), `nominationStore`
and its screens, the D6 proof review, and the message templates that `notifier` sends.
