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
| `open({ type, subjectId, channel, idempotencyKey?, consentManagerId?, nomineeId? }, ctx?, { verified? }?)` | One row, status `received`, `receivedAt` and `dueAt` from `clockSource` and the D1/D2 period; returns the `requestId`, the person's reference number (`RQ-` and 12 characters). The same `idempotencyKey` on the same channel returns the same row. Only these six fields are read: a complaint text or a name in the input is never stored. The person's own signed-in request is verified at once when D4 asks only for the session; a caller that has just run a stronger check itself (19's step-up) passes `{ verified: { method, ref } }`, accepted only for the person's own request and only when `method` is the D4 level for the type | R01, R02, R05, R06, R08, R09, R10 |
| `verify(requestId, proof, ctx?)` | Calls `identityVerifier` at the D4 strength. Keeps the method and an opaque reference, never the proof. Binds `subjectId` for a signed-out request. For `nominee_action` it checks the nominee | R05, R08 |
| `update(requestId, { status?, handlerId? }, ctx?)` | Moves along the lifecycle (§7 of the control). `in_progress` needs a verified requester. Setting the current status again is a no-op, so a retried job does not fail | R02, R08, R09, R12 |
| `close(requestId, outcome, { reasonCode?, basis? }?, ctx?)` | Closes with a conventions outcome. `refused` and `partly_fulfilled` need `reasonCode` and `basis`; `fulfilled` and `partly_fulfilled` need a verified requester. Closed is final | R02, R08, R15, R17 |
| `checkDeadlines()` | Scheduled job: each D5 alert once per row, the due-date one included, while the row is open, on hold or not. Alerts carry the reference, not the person | R11 |
| `acknowledgement(requestId)`, `reply(requestId)` | The data for the acknowledgement and the reply: reference, due date or outcome, reason and basis, the contact from `contactSource`, and `boardRecourse: true` for a grievance. Send it with `notifier` | R10, R14, R15, R16 |
| `get`, `listOpen`, `listOverdue`, `periods()` | Reads for the desk. `periods()` is the value the register uses: publish it, not a copy | R04 |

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
    const ctx = auditContext.fromRequest(req, { publicRoute: true });          // no session: the desk records it
    const subjectId = req.session?.actorType === "user" ? req.session.actorId : null;   // never from the body
    const limit = await rateLimiter.consume("rights-request", subjectId ?? ctx.sourceAddress);   // numbers: 12
    if (limit.allowed === false) return res.status(429).json({ error: "too_many_requests", retryAfterSeconds: limit.retryAfterSeconds });
    const requestId = await requestRegister.open(
      { type: req.body.type, subjectId, channel: subjectId ? "in-app" : "web-form", idempotencyKey: req.body.formToken }, ctx);
    const ack = await requestRegister.acknowledgement(requestId);
    if (subjectId) await notifier.send(subjectId, "request-ack", ack);
    res.status(201).json(ack);                                                 // reference number and contact
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
});
```

The other steps, in order:

```js
await requestRegister.verify(requestId, { session: req.session }, ctx);        // or { otp } when signed out (D4)
await requestRegister.update(requestId, { handlerId: staffId }, ctx);
// Route with the requestId: 19 access, 18 correction, 03 withdrawal; erasure through 17:
await erasureQueue.request({ subjectId, classIds, trigger: "request", requestId });  // classIds: purposeRegister.classesOnlyFor
// 17, 18 and 19 then call, with their own context (a job: auditContext.forJob(...)):
await requestRegister.update(requestId, { status: "in_progress" }, jobCtx);
await requestRegister.close(requestId, "partly_fulfilled", { reasonCode: "retention_minimum", basis: "s.12(3); r.8(3)" }, jobCtx);
// Reply, with the contact and, for a grievance, the Board line:
await notifier.send(subjectId, "request-reply", await requestRegister.reply(requestId));
```

Schedule `requestRegister.checkDeadlines()` at least hourly from a scheduler outside the web process (cron, a job
runner), so a stopped app does not stop the alerts.

| Binding | Called as |
|---|---|
| `clockSource` | `now()` returns a `Date` |
| `auditRecorder` | `write(tx, event)` inside the row's transaction; `write(event)` for refusal records. The 13 recorder with its defaults fits as it is (`AuditWriter`) |
| `alertSink` | `raise("request-due-soon" \| "request-overdue", { requestId, type, dueAt, to, handlerId, share })` |
| `identityVerifier` | `verify({ subjectId, strength, proof })` returns `{ verified, subjectId?, method?, ref? }` (the shared contract in conventions; 19 also passes `session`). `strength` is the D4 level: `session`, `step-up`, `otp` or `assisted`. `subjectId` is the person the proof belongs to (needed when the request had none); `ref` is an opaque ID of the check. The proof is never stored |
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
50%, DPO at 80% and at the due date; one point must be at 1 or later), `channels` (D3 allow-list), `idFactory`.

**Periods are calendar days** from `receivedAt`, in UTC. `on_hold` does not stop the clock: r.14(3) sets a period to
respond, and the kit does not invent a pause the law does not give.

## TypeScript

`requests.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createRequestRegister, type RequestAdapter, type RequestRow } from "../../../dpdp-kit/skill/utilities/requests/requests.mjs";
const adapter: RequestAdapter<MyTx> = { /* six methods, see below */ };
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

`createMemoryAdapter()` in `requests.mjs` is the readable reference. A database adapter implements six methods:

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN`; run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `get(requestId, tx?)` | `SELECT * FROM request_register WHERE request_id = $1`, plus `FOR UPDATE` when `tx` is given |
| `findByKey(tx, channel, key)` | `SELECT * FROM request_register WHERE channel = $1 AND idempotency_key = $2` |
| `insert(tx, row)` | `INSERT INTO request_register (...) VALUES (...)` |
| `update(tx, row)` | `UPDATE request_register SET status = $2, outcome = $3, ..., escalations = $n WHERE request_id = $1` |
| `listOpen()` | `SELECT * FROM request_register WHERE status <> 'closed' ORDER BY due_at` |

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

`fromRow` maps columns back to the row shape: `signed_in` `0`/`1` to `false`/`true`, `escalations` from JSON text to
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
  escalations JSONB NOT NULL DEFAULT '[]',
  UNIQUE (channel, idempotency_key),
  CHECK ((status = 'closed') = (outcome IS NOT NULL)),
  CHECK (outcome NOT IN ('refused', 'partly_fulfilled') OR (reason_code IS NOT NULL AND basis IS NOT NULL)),
  CHECK (type <> 'nominee_action' OR nominee_id IS NOT NULL),
  CHECK (channel <> 'consent-manager' OR consent_manager_id IS NOT NULL)
);
CREATE INDEX request_register_open ON request_register (due_at) WHERE status <> 'closed';
```

Rows are kept: a closed row is the person's proof that she used the desk before going to the Board (s.13(3)). Its
retention is a `retentionSchedule` decision (17); the row holds no complaint text, only IDs, codes and times.

## Other stacks

Port `requests.mjs` and every test in `requests.test.mjs`, keeping each T-ID in the test name.

Not included, built from the control file in the host: the intake screens and the D3 mailbox, the published means,
identifier and period (T04, read `periods()`), rate limiting (12), routing to 19, 18, 17 and 03, `nominationStore`
and its screens, the D6 proof review, and the message templates that `notifier` sends.
