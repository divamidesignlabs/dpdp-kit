# Withdrawal utility (control 03 Allow Easy Consent Withdrawal)

Reference implementation of [`controls/03-consent-withdrawal.md`](../../controls/03-consent-withdrawal.md).
Plain JavaScript, no dependencies, Node 18 or later. It sits on top of the consent utility (02): it appends
`withdrawn` records through the same `consentStore`, in the same way `capture()` appends grants.

| File | What it is |
|---|---|
| `withdrawal.mjs` | `withdraw()` / `withdrawAll()`, consequences, history, propagation tasks and retry, signed links, in-memory task adapter |
| `withdrawal.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `withdrawal.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real 02, 07, 13 and 27 utilities |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/withdrawal/withdrawal.test.mjs`

## What one withdrawal does

1. `authorizationGuard.require(actorId, "consent:write", subjectId, { requestId, sourceAddress })`: the **same**
   permission as giving consent, no step-up (R02).
2. Reads only `purposeId` and `channel` from the body. No channel: every channel of that purpose. No reason field.
3. Reads the newest record per item from `consentStore.latest`. Nothing granted: **409 `nothing_to_withdraw`**,
   nothing written (R10).
4. Checks who is acting: the person; a guardian with 32's `guardianVerifier.verify(...)` result for this person in
   `ctx.guardian` (R07; the result must name the session's actor as `guardianSubjectId` and the session's person as
   `subjectId`, as 02's `pickGuardian` requires, or 403 `guardian_mismatch`); or staff with an `identityVerifier`
   result for this person, if D6 allows it (R06). Anyone else: 403. Being named on the grant (`guardianSubjectId`) is
   not enough: a guardian is verified afresh for every withdrawal, so one whose order was revoked or whose ward has
   come of age is refused (403 `proxy_not_allowed`).
5. Builds each `withdrawn` record field by field. Identity and time come from the session and `clockSource`
   (`at` is an ISO string). From the grant it copies only the item and the notice that consent was given under
   (`noticeVersion`, `noticeHash`, `language`). Never its `id`, hashes, proxy or guardian fields, and never anything
   from the body (R09). `proxy` is `true` when the actor is not the person; a withdrawal with `ctx.guardian` carries
   its four guardian fields (`guardianSubjectId`, `verificationMethod`, `verificationRef`, `verifiedBy`), as 02's
   grant does; otherwise they are null.
6. One transaction through `consentStore.appendAll(rows, { onAppended })`: the records, a `consent.withdraw` audit
   event per record (`auditRecorder.write(tx, event)`), and the propagation tasks. If any part fails, nothing is
   stored (R12).
7. After commit it runs the tasks:
   - one `processorNotifier.stop(recipientId, { subjectId, purposeId, channel, noticeId })` per processor in
     `recipientRegister.list({ role: "processor", purposeIds: purposeId })`. Each attempt is audited
     (`consent.withdraw`, `resourceType: "processor"`). A confirmation is stored on the task. A failure or a missing
     confirmation raises `processor-stop-unconfirmed`, with `overdue: true` after the D1 period (R14–R16);
   - one erasure hand-over per purpose, after every processor of that purpose has confirmed the stop (stop, tell
     processors, then hand over), and only when no channel of the purpose is still granted:
     `erasureQueue.request({ subjectId, classIds: await purposeRegister.classesOnlyFor(subjectId, purposeId),
     trigger: "withdrawal", requestId? })`, with `requestId` the 31 row when there is one. 17 applies holds and the
     r.8(3) year (R22); its returned `jobIds` are stored on the task;
   - one `notifier.send(subjectId, "consent-withdrawn-confirmation", { items, continues })` (D4, R20).
8. Returns `201 { withdrawn, items, processors: { told, confirmed, open }, continues }` for the confirmation screen.

Open tasks stay open until done. `retryOpen(actor)` retries them; schedule it. A late confirmation from a processor
(webhook, closed ticket) goes to `confirmStop(noticeId, { ref }, actor)`. When the withdrawal came through the rights
desk with a `rightsRequestId`, the request is set to `in_progress`. If an erasure job carries it, 17 closes it once its
classes are restricted or erased; otherwise this utility closes it `fulfilled` once every task is done. Every
`consent.withdraw` record then carries `rightsRequestId` (the 31 row); `requestId` stays the HTTP or job trace ID.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/withdrawal/withdrawal.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/withdrawal/withdrawal.mjs`. Importing makes the running
app depend on the `dpdp-kit` submodule being present wherever it is built and deployed; otherwise copy the code files
and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/withdrawal.js (or .ts)
import { createWithdrawal, createWithdrawLinks, toHttp } from "../../../dpdp-kit/skill/utilities/withdrawal/withdrawal.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md. consentStore is the one built in ./consent.js (02).
import { consentStore } from "./consent.js";
import { clockSource, secretStore, alertSink, auditRecorder, auditContext, authorizationGuard, purposeRegister,
         recipientRegister, processorNotifier, erasureQueue, notifier, requestRegister, identityVerifier } from "./bindings.js";
import { withdrawalTaskAdapter } from "./withdrawal-adapter.js";    // your database, see "Adapter" below
import { guardianVerifier } from "./guardian.js";                    // 32's guardian.guardianVerifier (createGuardian in ../guardian/)
import { GUARDIAN_METHOD } from "../../../dpdp-kit/skill/utilities/guardian/guardian.mjs";
const PARENT_CHECK = "virtual_token";                                  // 32 D2: the one parent check this host offers

// authorizationGuard: the guard 02 takes. With 32 built, that is guardianConsentGuard(guard, ...), so a parent or
// guardian withdraws for her ward with the permission she gave it under (R02, R07).
const withdrawal = createWithdrawal({
  consentStore, auditRecorder, authorizationGuard, clockSource, alertSink, purposeRegister, recipientRegister,
  processorNotifier, erasureQueue, notifier, requestRegister, adapter: withdrawalTaskAdapter,
}, { confirmWithinHours: 72 });                                       // D1: your answer, not this number
const links = createWithdrawLinks({ secretStore, clockSource });     // D5, key "withdraw-link-hmac-key"

const send = (res, fn) => fn().then(({ status, body }) => res.status(status).json(body),
  (error) => { const { status, body } = toHttp(error); res.status(status).json(body); });
const sessionOf = (req) => {
  const { actorId, actorType, requestId, sourceAddress } = auditContext.fromRequest(req);   // 13: the server session
  return { subjectId: actorId, actorId, actorType, requestId, sourceAddress };              // own route: never the body
};

// Beside every grant and in privacy settings: same screen, same sign-in, one button (R01, R02).
app.get("/api/consents/:purposeId/withdrawal", (req, res) =>
  send(res, async () => ({ status: 200, body: withdrawal.consequences(req.params.purposeId, req.query.channel) })));
app.post("/api/consents/withdraw", (req, res) => send(res, () => withdrawal.withdraw(sessionOf(req), req.body)));
app.post("/api/consents/withdraw-all", (req, res) => send(res, () => withdrawal.withdrawAll(sessionOf(req))));
app.get("/api/consents/history", (req, res) => send(res, async () => ({ status: 200, body: await withdrawal.history(sessionOf(req)) })));

// Assisted channel (D6): staff session, identity checked first. Shape of the result: see "Bindings".
app.post("/api/staff/subjects/:subjectId/consents/withdraw", (req, res) => send(res, async () => {
  const session = { ...sessionOf(req), subjectId: req.params.subjectId };
  // checkedBy is the signed-in staff member from the session, never a body field: staff cannot claim another checked
  const proof = { ...req.body.verification, checkedBy: session.actorId };
  const verifiedIdentity = await identityVerifier.verify({ subjectId: session.subjectId, strength: "assisted", proof });
  return withdrawal.withdraw(session, req.body, { verifiedIdentity });       // the proof is never stored
}));
// A parent or guardian, for her ward (R07; 32 built). Same screens as her consent routes; 32 verifies her first.
// The verification method is fixed by the route, never read from the body; 32 checks it against the ward (a child
// needs a parent check, a guarded adult a reviewed order) and the record takes the method from 32's result only.
const guardianRoute = (method) => (req, res) => send(res, async () => {
  const session = { ...sessionOf(req), subjectId: req.params.subjectId };   // she acts; the ward is the subject
  const guardian = await guardianVerifier.verify(auditContext.fromRequest(req), { subjectId: session.subjectId, method, proof: req.body.proof });
  return withdrawal.withdraw(session, req.body, { guardian });             // 403 guardian_mismatch for another person
});
app.post("/api/parent/subjects/:subjectId/consents/withdraw", guardianRoute(PARENT_CHECK));      // a child (r.10)
app.post("/api/guardian/subjects/:subjectId/consents/withdraw", guardianRoute(GUARDIAN_METHOD)); // a guarded adult (r.11)
// Through the rights desk (31): pass the row. It must be this person's open "withdrawal" row (409 otherwise).
//   withdrawal.withdrawAll(session, { rightsRequestId: row.requestId })     -- see ../requests/README.md "Routing"

// Link in a message (D5): GET shows the page, never withdraws. The page's confirm button POSTs the token.
app.post("/api/consents/withdraw-by-link", (req, res) => send(res, async () => {
  const v = await links.verify(req.body.token);                             // 403 when changed, foreign or expired
  const { requestId, sourceAddress } = auditContext.fromRequest(req, { publicRoute: true });
  return withdrawal.withdraw({ subjectId: v.subjectId, actorId: v.subjectId, actorType: "user", requestId, sourceAddress },
    { purposeId: v.purposeId, channel: v.channel });
}));
```

Schedule the retry, and route processor callbacks:

```js
setInterval(() => withdrawal.retryOpen(auditContext.forJob("svc-withdrawal")), 15 * 60_000);   // or your scheduler
app.post("/hooks/processor-stop/:noticeId", verifyProcessorSignature, (req, res) =>
  send(res, () => withdrawal.confirmStop(req.params.noticeId, { ref: req.body.ref }, auditContext.forJob("svc-processor-hook"))));
```

Every dependent flow, queued job and retry calls `consentStore.hasConsent(subjectId, purposeId, channel?)` at the
moment of use (R13). That check, not this utility, is what makes the app stop.

| Binding | Called as |
|---|---|
| `consentStore` | `latest`, `hasConsent`, `history`, `appendAll(rows, { onAppended })`. `createConsentStore(...)` (02) as it is |
| `auditRecorder` | `write(tx, event)` inside the transaction; `write(event)` for processor notices. The 13 recorder with its defaults |
| `authorizationGuard` | `require(actorId, "consent:write" \| "consent:read", subjectId, { requestId, sourceAddress })`. The 07 guard. Add both permissions to the catalogue with `self: true, event: null`; give `consent:write` only to the D6 staff role. 02's assisted capture checks the same permission, so that role may also record a grant for a person when 02's `allowAssisted` is on: decide both together, or keep 02's `allowAssisted` off. Who counts as a child's guardian is the host guard's rule (32) |
| `purposeRegister` | `get(id)`, `list()`, `classesOnlyFor(subjectId, purposeId)`. `loadRegisters(..., { groundFor })` (27); `groundFor` should read `consentStore.hasConsent` for consent purposes |
| `recipientRegister` | `list({ role: "processor", purposeIds: purposeId })`. From `loadRegisters` (27) |
| `processorNotifier` | The shared `ProcessorNotifier` (`../shared-bindings.d.mts`); 03 calls only `stop(recipientId, { subjectId, purposeId, channel, noticeId })`, which returns `{ confirmed, ref? }`; it never throws for "not confirmed", only for a transport error. Send `noticeId` on, so the processor can ignore a repeat and confirm later through `confirmStop`. One object typed as the shared `ProcessorNotifier` serves 03, 17 and 18. Only processors are told: a recipient that is another fiduciary answers for its own processing (control 03, R15) |
| `erasureQueue` (17) | `request({ subjectId, classIds, trigger: "withdrawal", requestId? })` returns `{ jobIds, created }`. The 17 utility fits as it is; `jobIds` is stored on the task. Any other answer is a failed hand-over: it alerts and is retried. **Before 17 is built**, leave it out: each erasure hand-over stays open with `lastError: "erasure_not_wired"` and raises `withdrawal-handover-failed` on every retry, so the gap is visible; the consent is withdrawn and processors told as usual. Once 17 is wired, the next `retryOpen` hands every open task over. Do not pass a stub that pretends to succeed |
| `notifier` (optional) | `send(subjectId, "consent-withdrawn-confirmation", { items, continues })`. Leave it out for D4 "on screen only" |
| `requestRegister` (optional) | `get(requestId)`, `update(requestId, { status: "in_progress" }, actor)`, `close(requestId, "fulfilled", {}, actor)`, where `actor` is the withdrawing session's actor or the job actor. The 31 utility fits as it is. Needed when `ctx.rightsRequestId` is given: `get` must show this person's open `withdrawal` row, or the call is refused with 409 `bad_rights_request` before anything changes; `close` only when no erasure job carries the request |
| `identityVerifier` | Called by your route, not by this utility: `verify({ subjectId, strength: "assisted", proof })` (the shared contract). Pass its result as `ctx.verifiedIdentity`: `{ verified: true, subjectId? }`. A `subjectId` it returns must be the route's person; when it returns none, the check is taken as about the person you asked for |
| `alertSink` | `raise("processor-stop-unconfirmed", { noticeId, recipientId, purposeId, attempts, overdue })`, `raise("withdrawal-handover-failed", { taskId, kind, attempts })` |
| `secretStore` | `read("withdraw-link-hmac-key")` for links: at least 32 random bytes (`openssl rand -hex 32`). A hex string is decoded and its bytes are the HMAC key, as `keyBytes` counts them. Add the key to 26's `secretInventory` (`kind: "hmac-key"`, `minBytes: 32`, `encoding: "hex"`); a test suite of 26 that lists the required secrets then needs this one too |
| `clockSource` | `now()` returns a `Date` |

Options: `confirmWithinHours` (D1: s.6(6) sets no number, so it is **required** as soon as any consent purpose has a
processor in `recipientRegister`; with none, leave it out and processor `dueBy` stays null), `allowAssisted` (D6, default `true`),
`confirmationTemplate`, `idFactory`. `createWithdrawLinks` takes `ttlHours` (default 720, 30 days, policy).

## Transactions

The task table **must be in the same database** as `consent_records`. `adapter.insertAll(tx, tasks)` runs inside
`consentStore.appendAll`'s transaction with its `tx`, so the withdrawal, its audit events and its tasks commit or roll
back together. That needs the audit table in the same database too (as for 02).

- **PostgreSQL:** use the `tx` client the consent adapter passes (`BEGIN` plus the advisory lock). `insertAll` runs
  its `INSERT` on that client. The other four methods use the pool.
- **SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous. The consent adapter opens
  `BEGIN IMMEDIATE` itself and puts every statement on the shared connection through **one queue**
  (see `../consent/README.md`). `insertAll` is called inside that transaction, so it runs its statements directly and
  must not queue again. `get`, `open`, `forBatch` and `update` must go through the **same** queue as the consent
  adapter, or a read can see another caller's uncommitted rows.

## Adapter

`createMemoryAdapter()` in `withdrawal.mjs` is the readable reference. Store `items` as JSON. Map columns back to the
camelCase names in `withdrawal.d.mts`.

| Method | PostgreSQL |
|---|---|
| `insertAll(tx, tasks)` | On `tx`: `INSERT INTO withdrawal_tasks (...) VALUES (...), (...) RETURNING *` |
| `get(id)` | `SELECT * FROM withdrawal_tasks WHERE id = $1` |
| `open()` | `SELECT * FROM withdrawal_tasks WHERE status = 'open' ORDER BY id` |
| `forBatch(batchId)` | `SELECT * FROM withdrawal_tasks WHERE batch_id = $1 ORDER BY id` |
| `update(id, changes)` | `UPDATE withdrawal_tasks SET status = $2, attempts = $3, last_attempt_at = $4, last_error = $5, done_at = $6, ref = $7 WHERE id = $1`, only the columns in `changes` |

```sql
CREATE TABLE withdrawal_tasks (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  batch_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('processor', 'erasure', 'confirmation')),
  subject_id TEXT NOT NULL, purpose_id TEXT, channel TEXT, recipient_id TEXT, rights_request_id TEXT,
  items JSONB,
  status TEXT NOT NULL CHECK (status IN ('open', 'done')),
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, due_by TEXT, last_attempt_at TEXT, last_error TEXT, done_at TEXT, ref TEXT,
  CHECK (kind <> 'processor' OR (recipient_id IS NOT NULL AND due_by IS NOT NULL))
);
CREATE INDEX withdrawal_tasks_open ON withdrawal_tasks (status, id) WHERE status = 'open';
CREATE INDEX withdrawal_tasks_batch ON withdrawal_tasks (batch_id);
REVOKE ALL ON withdrawal_tasks FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON withdrawal_tasks TO app_rw;     -- no DELETE: the rows are the processor evidence
```

SQLite (better-sqlite3 or `node:sqlite`):

```sql
CREATE TABLE IF NOT EXISTS withdrawal_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  batch_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('processor', 'erasure', 'confirmation')),
  subject_id TEXT NOT NULL, purpose_id TEXT, channel TEXT, recipient_id TEXT, rights_request_id TEXT,
  items TEXT,                                                    -- JSON text
  status TEXT NOT NULL CHECK (status IN ('open', 'done')),
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, due_by TEXT, last_attempt_at TEXT, last_error TEXT, done_at TEXT, ref TEXT,
  CHECK (kind <> 'processor' OR recipient_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS withdrawal_tasks_open ON withdrawal_tasks (status, id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS withdrawal_tasks_batch ON withdrawal_tasks (batch_id);
CREATE TRIGGER IF NOT EXISTS withdrawal_tasks_kept BEFORE DELETE ON withdrawal_tasks
  BEGIN SELECT RAISE(ABORT, 'withdrawal tasks are processor evidence'); END;
```

Keep the rows for the consent records' retention period (02 D3). They are the stored processor confirmations (R15).

## TypeScript

`withdrawal.d.mts` gives full types. `ProcessorNotifier` is `Pick<>` of the shared type in `../shared-bindings.d.mts`
(copy that file beside this folder when copying the utility). The real `createConsentStore`, `createAuditRecorder`, `createAuthorizationGuard`
and `loadRegisters` results fit the binding types with no cast. The task adapter is generic over your transaction
type (`TaskAdapter<MyTx>`). Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `withdrawal.mjs` or `withdrawal.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/withdrawal/withdrawal.d.mts
node -e 'import("./skill/utilities/withdrawal/withdrawal.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/withdrawal/withdrawal.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

To check the wiring against the real utilities, compile a file that passes `createConsentStore(...)`,
`createAuditRecorder(...)`, `createAuthorizationGuard(...)` and `loadRegisters(...).purposeRegister` /
`.recipientRegister` into `createWithdrawal` with the same `tsc` flags (as `../integration.check.mts` does for 02).

## Limits

- **Two withdrawals of the same item at the same moment** can both pass the "is it granted" check and append two
  `withdrawn` rows and two sets of tasks. The state is the same and a second stop for the same person and purpose
  changes nothing at a processor, so the effect is harmless. The check runs before the transaction because
  `consentStore` exposes no read inside it.
- **Two retry workers at once** may send the same stop twice, with the same `noticeId`. Run one scheduler.
- **Consent Manager withdrawals (D7 of 02, R08)** are not included. Build intake from the control file and store
  `source: "consentManager"` through the same `consentStore`.
- **Restriction during the r.8(3) year and the erasure itself** belong to 17. This utility only hands over.

## Other stacks

Port `withdrawal.mjs` and every test in `withdrawal.test.mjs`, keeping each T-ID in the test name.
