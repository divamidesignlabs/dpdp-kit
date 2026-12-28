# Erasure utility (control 17 Enable Delete Pipeline)

Reference implementation of [`controls/17-enable-delete-pipeline.md`](../../controls/17-enable-delete-pipeline.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `erasure.mjs` | `erasureQueue` (request, job runner, scheduled run, replay), `legalHoldRegister`, the data-class side of `retentionSchedule`, in-memory adapters |
| `erasure.d.mts` | TypeScript types for `erasure.mjs`: no `allowJs` and no hand-written types needed |
| `erasure.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/erasure/erasure.test.mjs`

## What it does

`erasureQueue.request({ subjectId, classIds, trigger, requestId? })` (conventions) stores one job row per subject,
data class and trigger. A second request for the same open row adds its `requestId` and creates nothing. Only those
four fields are read.

For each class, the runner (`runErasure(job)` now, or `runDue()` on a schedule) does this, in order:

1. **Never erase on doubt (R07).** The row is `blocked` and `erasure-needs-decision` is raised when the class is not
   in `dataInventory`, a store has no eraser, `processingLog` cannot say when it was last processed, or
   `retentionSchedule` has no row or a `TBD — owner` for it. A blocked request goes `on_hold` in 31. Blocked rows are
   checked again on every run.
2. **Inactivity (R18).** The first run sends `notifier.send(subjectId, "inactivity-erasure-warning", { eraseAfter })`
   once per person, and nothing is erased until 48 hours later. `cancelInactivity(subjectId)` on a login, contact or
   use of rights cancels it.
3. **How long to keep (R05, R09).** Keep until the latest of: one year from the last processing (r.8(3), D8); the
   end of an active hold on **this** class; the date `retentionSchedule.needFor` returns for another law or the
   specified purpose.
4. **Inside that date (R06):** every store's `restrict`, then `processorNotifier.restrict(..., { eraseAfter })` for
   each processor that received the class, then `data.restrict`. The row is `restricted` with `notBefore`,
   `keptReason` (`minimum`, `hold`, `retention`, `purpose`) and `keptBasis`.
5. **After it (R11, R15):** every store's `erase`, database stores first and `stage: "after-database"` stores (files,
   caches, indexes) only if they all succeeded; then every store's `holds` (search again); then
   `processorNotifier.erase`; then `data.erase`. A failure, a leftover or an unconfirmed processor keeps the row open,
   raises `erasure-step-failed` and writes the event with `outcome: "failure"`. The next run retries it.
6. **The 31 row (R04).** `requestRegister.update(requestId, { status: "in_progress" })` at the start of
   `runErasure`. When every class of the request is `erased` or `restricted` with no error:
   `close(requestId, "partly_fulfilled", { reasonCode, basis: "s.12(3)" })` if any class is kept for a hold
   (`kept_under_hold`), a retention row (`kept_for_law`) or the purpose (`kept_for_purpose`), otherwise `"fulfilled"`.
   The r.8(3) minimum alone counts as fulfilled. A request that joins an open row that is already settled closes
   at once.

`runDue({ dryRun })` stops before doing anything and raises `erasure-abnormal-count` when more rows are due than the
D6 limit (default: the higher of 1,000 and twice the 30-day daily average). A dry run returns the due rows and
changes nothing.

`replay({ since })` runs after a backup restore (D4). It erases again every class erased since the backup was taken,
checks every store, and writes `data.erase`. Run it before the restored database takes traffic.

## Wire it up

**Import path:** relative from *your* file. From `server/src/dpdp/erasure.ts` it is
`../../../dpdp-kit/skill/utilities/erasure/erasure.mjs`. If the deploy does not check out submodules, copy the code
files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/erasure.ts
import { createErasureQueue, createLegalHoldRegister, createRetentionSchedule } from "../../../dpdp-kit/skill/utilities/erasure/erasure.mjs";
import { registers, auditRecorder, alertSink, clockSource, notifier, requestRegister, processorNotifier } from "./bindings.js";
import { queueAdapter, holdAdapter, processingLog, storeErasers } from "./erasure-adapters.js";   // yours, see below
import retentionRows from "../../../docs/dpdp/retention-schedule.json" with { type: "json" };

export const legalHoldRegister = createLegalHoldRegister({ adapter: holdAdapter, dataInventory: registers.dataInventory, clockSource });
export const retentionSchedule = createRetentionSchedule(retentionRows, {
  purposeNeed: async (subjectId, classId) => (classId === "orders.delivery" ? openOrderEndsAt(subjectId) : null),   // s.12(3)
});
export const erasureQueue = createErasureQueue({
  adapter: queueAdapter, dataInventory: registers.dataInventory, recipientRegister: registers.recipientRegister,
  legalHoldRegister, retentionSchedule, processingLog, storeErasers, processorNotifier, requestRegister, notifier,
  auditRecorder, alertSink, clockSource, erasurePurposeId: "retention-and-erasure", purposeRegister: registers.purposeRegister,
});

// 03 withdrawal (and 31 for a request, with its requestId): the caller resolves the classes.
await erasureQueue.request({ subjectId, classIds: await registers.purposeRegister.classesOnlyFor(subjectId, purposeId),
  trigger: "withdrawal", requestId });

// A worker: run new jobs now, and the schedule daily (cron outside the web process).
await erasureQueue.runDue();
```

`erasurePurposeId` must be a purpose in `purposeRegister` (for example kind `legal`, ground `s.7(…)` for the law
relied on). It is the `purposeId` of every `data.restrict` and `data.erase` record; the factory refuses to start if
it is missing.

| Binding | Called as |
|---|---|
| `dataInventory` | `byClass(classId)` returns the rows with `store.name`. `loadRegisters(...).dataInventory` (27) fits as it is |
| `recipientRegister` | `list({ role: "processor", dataClasses: classId })`. `loadRegisters(...).recipientRegister` fits as it is |
| `legalHoldRegister` | `activeFor(subjectId, classId, at)`. Use `createLegalHoldRegister` |
| `retentionSchedule` | `needFor(subjectId, classId, { trigger, lastProcessedAt, now })`. Use `createRetentionSchedule` |
| `processingLog` | `lastProcessedAt(subjectId, classId)`: last processing of that class other than the r.8(3) retention itself (D8), or `null` |
| `storeErasers` | `{ [storeName]: { stage?, restrict, erase, holds } }`, one per store in `dataInventory`. Each method idempotent |
| `processorNotifier` | `restrict(recipientId, { subjectId, classId, eraseAfter, noticeId })` and `erase(recipientId, { subjectId, classId, noticeId })`, each returning `{ confirmed, ref? }`. `noticeId` is `<jobId>:restrict` or `<jobId>:erase`, so a retried instruction can be de-duplicated |
| `requestRegister` | `update(requestId, { status }, ctx)` and `close(requestId, outcome, { reasonCode, basis }, ctx)`, with `ctx` the erasure service. The 31 utility's register fits as it is. A refused call raises `erasure-request-update-failed`, leaves the row unclosed, and is tried again when one of the request's classes runs again; until then the desk closes it by hand |
| `notifier` | `send(subjectId, "inactivity-erasure-warning", { eraseAfter })` |
| `auditRecorder` | `write(event)`. The 13 recorder with its defaults fits as it is. Each `data.restrict` / `data.erase` names the 31 row it serves in `rightsRequestId` (`requestId` is an HTTP trace ID; a job has none) |
| `alertSink` | `raise("erasure-needs-decision" \| "erasure-step-failed" \| "erasure-abnormal-count" \| "erasure-replay-failed" \| "erasure-request-update-failed", details)`; details hold job ids, class ids, store names and request references only |
| `clockSource` | `now()` returns a `Date` |

**retentionSchedule rows** (D3), one per data class:

```json
[
  { "classId": "contact.email", "retainDays": null, "owner": "DPO" },
  { "classId": "billing.invoice", "retainDays": "TBD — finance", "owner": "Finance lead" },
  { "classId": "consent.record", "retainDays": 1095, "basis": "see 02 D3", "owner": "Counsel" }
]
```

`retainDays` counts from the last processing. A number needs a `basis`. A class with no row, or a TBD, is kept and
blocked. Log retention rows belong to 15.

**storeErasers.** `restrict` moves the rows to the restricted store or role (D2). `erase` does the D1 method in every
copy: all object versions, cache keys, search documents, analytics and exports. `holds` searches the store again for
this person's data of this class, so a soft-delete flag is found as a leftover.

## Transactions

Each runner step is retried, so it need not be one transaction, but each eraser must be idempotent.

- **PostgreSQL:** a database eraser runs its deletes in one `BEGIN … COMMIT`. Run the runner for one row at a time per
  subject, or take `SELECT pg_advisory_xact_lock(hashtext('erasure:' || subject_id))` in the worker.
- **better-sqlite3 / `node:sqlite`:** synchronous. Open `BEGIN IMMEDIATE` yourself in the eraser, commit or roll back
  before returning, and put every adapter and eraser statement on the shared connection through one queue, as in
  `../consent/README.md` "Adapter".
- Files run only after every database store succeeded. A rolled-back database delete throws, and the files stay.

## Adapters

`createMemoryQueueAdapter()` and `createMemoryHoldAdapter()` in `erasure.mjs` are the readable reference.

| Queue method | PostgreSQL |
|---|---|
| `insertIfAbsent(row)` | `INSERT INTO erasure_jobs (...) VALUES (...) ON CONFLICT (subject_id, class_id, trigger) WHERE status IN ('pending','restricted','blocked') DO NOTHING RETURNING *`; if no row came back, `SELECT` the open one |
| `update(id, patch)` | `UPDATE erasure_jobs SET ... WHERE id = $1 RETURNING *` |
| `due(now)` | `... WHERE status IN ('pending','restricted','blocked') AND (not_before IS NULL OR not_before <= $1) ORDER BY id` |
| `forSubject(subjectId)` | `... WHERE subject_id = $1 ORDER BY id` |
| `forRequest(requestId)` | `... WHERE $1 = ANY(request_ids)` |
| `erasedSince(since)` / `countErasedSince(since)` | `... WHERE status = 'erased' AND erased_at >= $1` |
| `isRequestClosed(id)` / `markRequestClosed(id, outcome)` | `SELECT 1 FROM erasure_request_outcomes WHERE request_id = $1` / `INSERT ... ON CONFLICT DO NOTHING` |

| Hold method | PostgreSQL |
|---|---|
| `insert(hold)` | `INSERT INTO legal_holds (...) VALUES (...) RETURNING *` |
| `list(subjectId, classId)` | `SELECT * FROM legal_holds WHERE subject_id = $1 AND class_id = $2` |
| `update(id, patch)` | `UPDATE legal_holds SET released_at = $2, released_by = $3 WHERE id = $1 RETURNING *` |

```sql
CREATE TABLE erasure_jobs (
  id TEXT PRIMARY KEY, subject_id TEXT NOT NULL, class_id TEXT NOT NULL,
  trigger TEXT NOT NULL CHECK (trigger IN ('withdrawal','purpose_end','objection','field_removed','request','inactivity')),
  request_ids TEXT[] NOT NULL DEFAULT '{}',
  status TEXT NOT NULL CHECK (status IN ('pending','restricted','blocked','erased','cancelled')),
  not_before TEXT, kept_reason TEXT CHECK (kept_reason IN ('minimum','hold','retention','purpose')), kept_basis TEXT,
  blocked_reason TEXT, restricted_at TEXT, warned_at TEXT, erased_at TEXT,
  attempts INT NOT NULL DEFAULT 0, last_error TEXT, confirmations JSONB NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX erasure_jobs_open ON erasure_jobs (subject_id, class_id, trigger)
  WHERE status IN ('pending','restricted','blocked');
CREATE INDEX erasure_jobs_due ON erasure_jobs (status, not_before);

CREATE TABLE erasure_request_outcomes (
  request_id TEXT PRIMARY KEY, outcome TEXT NOT NULL CHECK (outcome IN ('fulfilled','partly_fulfilled'))
);

CREATE TABLE legal_holds (
  id TEXT PRIMARY KEY, subject_id TEXT NOT NULL, class_id TEXT NOT NULL,
  reason TEXT NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 200),
  ends_at TEXT NOT NULL, placed_by TEXT NOT NULL, placed_at TEXT NOT NULL, released_at TEXT, released_by TEXT
);
CREATE INDEX legal_holds_lookup ON legal_holds (subject_id, class_id);
```

Times are ISO-8601 UTC text, so `not_before <= $1` compares as the utility does. In SQLite, store `request_ids` and
`confirmations` as JSON text and use `json_each` in `forRequest`.

Only the pipeline's database role may `DELETE` from personal-data tables; no `ON DELETE CASCADE` reaches them (R16,
T14 in the host).

## TypeScript

`erasure.d.mts` gives full types; no `allowJs` is needed. `StoreEraser<InventoryRow>` types the row each eraser gets.
Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `erasure.mjs` or `erasure.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/erasure/erasure.d.mts
node -e 'import("./skill/utilities/erasure/erasure.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/erasure/erasure.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

To check the wiring, compile a file that passes `createAuditRecorder(...)`, `loadRegisters(...)` and
`createRequestRegister(...)` (31) results into `createErasureQueue` with no cast, with the same `tsc` flags.

## Other stacks

Port `erasure.mjs` and every test in `erasure.test.mjs`, keeping each T-ID in the test name.

Not included, and tested in the host: the 31 refusal for data held only on another ground (T03), app routes
returning nothing for restricted data (T04), real store deletes in file versions, caches and indexes (T05), a real
backup restore (T12), the grep for cascades and hand-run deletes (T14), and processor contracts.
