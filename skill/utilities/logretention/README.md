# Log retention utility (control 15 Retain Logs for 12 Months)

Reference implementation of [`controls/15-retain-logs-12-months.md`](../../controls/15-retain-logs-12-months.md):
the checked `logInventory` and log rows of `retentionSchedule`, `logExpiryJob`, `logIntegrity`, a log reader for named
roles, recorded setting and hold changes, and clock, capacity and review checks. It works on 13's audit records and
on app and security log entries. Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `logretention.mjs` | `loadLogPlan`, `checkAppliedSettings`, `checkOldestEntries`, `buildBatch`, `createLogIntegrity`, `createLogExpiryJob`, `createLogReader`, `checkReviewRoster`, `createLogAdmin`, `createLogMonitor`, in-memory adapter and log store |
| `logretention.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `logretention.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/logretention/logretention.test.mjs`

## What it guarantees

Each line is enforced in `logretention.mjs` and proved by the test named in brackets.

- `loadLogPlan` refuses to load (500 `bad_log_plan`, every problem listed) when: a store has no content, owner,
  location, kind, `periodDays` or D6 `disposal`; a log type names a store not in `logInventory`; a store has no log
  type; a row has no basis or owner (T01, T02).
- The minimum is never under 365 days (r.8(3)), the ceiling never before the minimum, each type has one store that
  keeps the whole minimum, and a store shorter than the minimum must be a declared D4 search tier (T03). No store
  keeps entries past the ceiling (T09).
- D1: `ceilingDays: null` is the minimum plus the job interval. A longer ceiling needs `ceilingBasis` naming the law
  (T02). `"TBD — owner"` is not an error: the type is listed in `plan.provisional`, the job keeps its entries and
  raises `log-retention-provisional` on every run (T18).
- A `processor` store names a processor in `recipientRegister` and has `contractClause: true` (T05).
- D2: when `certIn` is true (the default), each ICT log type has a store in India (`location.country: "IN"`) that
  keeps at least 180 days (T08).
- D6: `key-destroy` is accepted only with `keyCopies: "none"` (T16).
- `checkAppliedSettings` compares the exported setting of each store with `periodDays`. A missing setting, a different
  value or a store that is not listed is a finding (T01, T09). `checkOldestEntries` flags a full-period store whose
  oldest entry is under a year old when the store itself is older (T03).
- `logExpiryJob.run()` erases, per type and store, only entries older than the ceiling. It filters again on `at`, so
  a store that returns too much still erases nothing inside the period. It refuses with `inside_minimum` if a cutoff
  would fall inside the minimum (T18). It keeps an entry whose `subjectId` has an active hold in 17's
  `legalHoldRegister` on one of the entry's `dataClasses` or the type's `holdClasses`. A failed hold check keeps the
  entry and raises `log-expiry-hold-check-failed` (T18).
- After `erase`, the job searches the store again. Anything left (other than held entries) is `leftover` and raises
  `log-expiry-leftover`. A store with no eraser is `blocked` and raises `log-expiry-blocked`. Both write a
  `data.erase` failure (T06).
- Each run writes one disposal record per store: `runId`, date, store, method, cutoff, `from`/`to`, count, held and
  status. It also writes a `data.erase` record (actor `service` `svc-log-expiry`, the retention purpose, `requestId` =
  run id), both in one transaction. A dry run writes nothing (T18).
- Holds, alerts and keys are asked before or after the transaction, never inside it (Rule 9). A test whose hold
  store and secret store use the same connection finishes without deadlock (T18).
- `logIntegrity.seal(batch)` stores a manifest with the SHA-256 of the batch's canonical JSON lines, a `seq`, the
  previous manifest's hash and an HMAC signature (key from `secretStore`, at least 32 bytes). `verifyBatch` finds a
  changed or removed record, a changed manifest and a bad signature. `verifyChain` finds a removed batch (a gap or a
  broken link). Every failure raises `log-integrity-failed` (T11).
- `logIntegrity.shipped({ logType, store, digest })` is true only once the central store holds a sealed batch with
  that digest: the check before deleting a rotated file (T15).
- `logReader.read(ctx, query)` refuses a purpose that is not in `allowedPurposeIds`, or whose kind is analytics,
  profiling, marketing, tracking or advertising. That refusal is a 403 with a `purpose.denied` record (T07). It then
  calls 07's guard for `logs:read`, and refuses a role that is not in the type's `readers` with 403 and an
  `authz.denied` (T07, T12). Query fields are copied from an allow list. Every read writes `data.list` (filter keys,
  `rowCount`, `subjectIds`) with `onFailure: "closed"` before any record is returned: if the audit store is down, the
  read is refused with 503. App and security entries pass through 08's `redactionFilter.clean`; 13's records hold no
  values. The result counts `ownActions` (T12).
- `checkReviewRoster` flags a log reader with no second reviewer, or one who reviews themselves (T12).
- `logAdmin.applySetting(ctx, store)` needs `logs:configure`. It applies the inventory value (never a caller's
  number) and writes `config.change` (`resourceType: "log-retention"`, `changedFields: ["periodDays"]`). Hold changes
  `placeHold` and `releaseHold` need `legal-hold:manage` and write `config.change` (`resourceType: "legal-hold"`).
  `placedBy` and `by` always come from the session (T13).
- `isUtcMillis` and `buildBatch` refuse any time that is not UTC with milliseconds. `logMonitor.checkClocks` raises
  `log-clock-drift` past `maxDriftMs`. While `maxDriftMs` is `"TBD — owner"` it runs on 1000 ms, listed in
  `provisional`, with `log-clock-drift-provisional` (T14).
- `logMonitor.checkCapacity` raises `log-storage-high` at 80 percent or more, or when usage is unknown. A failed
  audit write is 13's D2: buffered and alerted, logging continues (T17).
- `logMonitor.checkReview(plan)` raises `log-review-due` when the inventory was never reviewed, the review is over a
  year old, or a store has an `addedAt` after it (T15).
- The store adapter, reader and disposal adapter have no update or delete for the application (T10).

## Wire it up

**Import path:** relative from *your* file to the kit. From `server/src/dpdp/logs.ts` it is
`../../../dpdp-kit/skill/utilities/logretention/logretention.mjs`; bound helpers come from `./bindings.js`.

```ts
// server/src/dpdp/logs.ts
import { loadLogPlan, createLogExpiryJob, createLogReader, createLogAdmin, createLogIntegrity, createLogMonitor,
  type LogStores } from "../../../dpdp-kit/skill/utilities/logretention/logretention.mjs";
import { createRetentionSchedule } from "../../../dpdp-kit/skill/utilities/erasure/erasure.mjs";
import { auditRecorder, authorizationGuard, registers, legalHoldRegister, redactionFilter, secretStore, alertSink,
  clockSource } from "./bindings.js";
import { logAdapter, auditDbStore, archiveStore, backupStore, siemLogStore, appLogStore } from "./log-adapters.js";   // yours
import logInventory from "../../../docs/dpdp/log-inventory.json" with { type: "json" };
import retentionRows from "../../../docs/dpdp/retention-schedule.json" with { type: "json" };

// One schedule file, in either shape: a flat list (rows with classId are 17's, rows with logType are 15's), or
// { "classes": [...17's rows], "logs": [...15's rows, each with logType] }. loadLogPlan takes both as they are;
// 17 takes the class rows: Array.isArray(retentionRows) ? retentionRows.filter((r) => "classId" in r) : retentionRows.classes.
export const retentionSchedule = createRetentionSchedule(retentionRows.filter((r) => "classId" in r));
export const logPlan = loadLogPlan({ logInventory, retentionSchedule: retentionRows },
  { certIn: true, jobIntervalDays: 1, recipientRegister: registers.recipientRegister, dataInventory: registers.dataInventory });
const logStores: LogStores = { "audit-db": auditDbStore, "audit-archive": archiveStore, "audit-backup": backupStore,
  siem: siemLogStore, "app-logs": appLogStore };   // siemLogStore reads the SIEM's copy (not 16's siemStore transport)
export const logExpiryJob = createLogExpiryJob({ logPlan, logStores, legalHoldRegister, adapter: logAdapter, auditRecorder,
  alertSink, clockSource, purposeId: "retention-and-erasure" });                    // daily scheduler only
export const logReader = createLogReader({ logPlan, logStores, authorizationGuard, purposeRegister: registers.purposeRegister,
  auditRecorder, redactionFilter }, { allowedPurposeIds: ["security-monitoring"] });
export const logAdmin = createLogAdmin({ logPlan, logStores, authorizationGuard, legalHoldRegister, auditRecorder, alertSink },
  { purposeId: "retention-and-erasure" });
export const logIntegrity = createLogIntegrity({ adapter: logAdapter, secretStore, alertSink, clockSource });
export const logMonitor = createLogMonitor({ alertSink, clockSource }, { maxDriftMs: "TBD — SRE lead" });
```

```ts
// server/src/routes/logs.ts: the actor comes from the server session (auditContext), never the body.
import { toHttp } from "../../../dpdp-kit/skill/utilities/logretention/logretention.mjs";
import { logReader } from "../dpdp/logs.js";
import { auditContext } from "../dpdp/audit.js";

app.get("/admin/logs/:logType", async (req, res) => {
  const ctx = { ...auditContext.fromRequest(req), purposeId: "security-monitoring" };
  try { res.json(await logReader.read(ctx, { logType: req.params.logType, from: req.query.from, subjectId: req.query.subjectId })); }
  catch (e) { const { status, body } = toHttp(e); res.status(status).json(body); }
});
```

Archive or forward a day of records: `const batch = buildBatch({ logType: "audit", store: "audit-archive", records })`,
write the batch, then `await logIntegrity.seal(batch)`. Run `verifyChain` daily, `logMonitor.checkClocks`,
`checkCapacity` and `checkReview` on a timer, and `logExpiryJob.run()` once a day (the D1 job interval).

| Binding | Called as |
|---|---|
| `auditRecorder` | 13's recorder, default options: `write(tx, event)` in the disposal transaction, `write(event, { onFailure: "closed" })` for reads and changes |
| `authorizationGuard` | 07's guard: `require(actor, "logs:read" \| "logs:configure" \| "legal-hold:manage", null, ctx)` returns `roles`; `recordDenial` |
| `legalHoldRegister` | 17's `createLegalHoldRegister`: `activeFor`, `place`, `release` |
| `purposeRegister`, `recipientRegister`, `dataInventory` | `loadRegisters(...)` (27) |
| `redactionFilter` | 08's `createRedactionFilter`: `clean(object)` on app and security entries returned to a reader |
| `secretStore` | 26: `read("log-integrity-key")`, at least 32 bytes |
| `alertSink` | `raise(name, details)`: `log-retention-provisional`, `log-expiry-blocked`, `log-expiry-failed`, `log-expiry-leftover`, `log-expiry-hold-check-failed`, `log-integrity-failed`, `log-config-changed`, `log-clock-drift`, `log-clock-drift-provisional`, `log-storage-high`, `log-review-due`. Details hold store names, log types and counts only |
| `clockSource` | `now()` returns a `Date` (NIC or NPL NTP where CERT-In applies) |

Catalogue permissions (07), each with `event: null`: `logs:read` (roles named in each type's `readers`),
`logs:configure`, `legal-hold:manage`.

## Registers

`docs/dpdp/log-inventory.json`:

```json
{ "reviewedAt": "2028-01-15", "stores": [
  { "store": "audit-db", "content": "13 audit records", "owner": "Security lead", "location": { "country": "IN", "region": "ap-south-1" },
    "kind": "live", "periodDays": 366, "disposal": "partition-drop" },
  { "store": "vendor-logs", "content": "request logs at the log SaaS", "owner": "Security lead", "location": { "country": "IN" },
    "kind": "processor", "periodDays": 366, "disposal": "lifecycle", "processorId": "logs-saas", "contractClause": true }
] }
```

Log rows in `retentionSchedule`:

```json
{ "logType": "audit", "kind": "audit", "stores": ["audit-db", "audit-archive", "siem"], "ceilingDays": null,
  "basis": "r.8(3)", "owner": "Security lead", "readers": ["security-admin", "auditor"], "integrity": "signed-digest",
  "holdClasses": ["contact.email"], "searchableDays": 90 }
```

## Adapters

`createMemoryLogAdapter()` and `createMemoryLogStore()` are the readable references. The log adapter serialises
transactions like one shared connection, and refuses `insertDisposal`, `insertManifest` and `lastManifest` outside
the open transaction.

| Log adapter method | SQL |
|---|---|
| `transaction(work)` | PostgreSQL: `BEGIN` / `COMMIT` on one client. better-sqlite3: `BEGIN IMMEDIATE` in the one queue every statement on the shared connection uses (13 README, "SQLite") |
| `insertDisposal(tx, r)` | `INSERT INTO log_disposals (...) VALUES (...)` on `tx` |
| `disposals()` | `SELECT * FROM log_disposals ORDER BY at` |
| `insertManifest(tx, m)` | `INSERT INTO log_manifests (...) VALUES (...)` on `tx` |
| `lastManifest(tx, logType, store)` | `SELECT * FROM log_manifests WHERE log_type = $1 AND store = $2 ORDER BY seq DESC LIMIT 1` on `tx` |
| `manifests(logType, store)` | `SELECT * FROM log_manifests WHERE log_type = $1 AND store = $2 ORDER BY seq` |

| Store method | Meaning (PostgreSQL audit table example) |
|---|---|
| `search(filter)` | `SELECT ... WHERE at >= $from AND at <= $to AND subject_id = $s ... LIMIT $n`, as the `log_reader` role |
| `expired(before)` | `SELECT event_id AS id, at, subject_id, data_classes FROM audit_records WHERE at < $1` |
| `erase(before, { keep })` | As the owner role, never the app's: copy the `keep` rows to `audit_records_held`, then `DROP TABLE` the monthly partitions wholly before `before` (D6), or `DELETE ... WHERE at < $1 AND event_id <> ALL($2)` with 13's trigger lifted for this job only. Archives and backups: lifecycle rule plus a check |
| `countBefore(before, { exclude })` | `SELECT count(*) ... WHERE at < $1 AND event_id <> ALL($2)` |
| `applyRetention(days)` | The store's setting: cloud log retention, lifecycle rule, partition policy, rotation config |

PostgreSQL:

```sql
CREATE TABLE log_disposals (
  run_id TEXT NOT NULL, log_type TEXT NOT NULL, store TEXT NOT NULL, method TEXT NOT NULL, cutoff TIMESTAMPTZ(3),
  from_at TIMESTAMPTZ(3), to_at TIMESTAMPTZ(3), count INTEGER NOT NULL, held INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('erased','kept-provisional','blocked','failed','leftover')),
  at TIMESTAMPTZ(3) NOT NULL, date DATE NOT NULL, PRIMARY KEY (run_id, log_type, store));
CREATE TABLE log_manifests (
  log_type TEXT NOT NULL, store TEXT NOT NULL, seq INTEGER NOT NULL, batch_id TEXT NOT NULL UNIQUE, format TEXT NOT NULL,
  from_at TIMESTAMPTZ(3) NOT NULL, to_at TIMESTAMPTZ(3) NOT NULL, count INTEGER NOT NULL, digest TEXT NOT NULL,
  prev_manifest_hash TEXT, key_id TEXT NOT NULL, sealed_at TIMESTAMPTZ(3) NOT NULL, manifest_hash TEXT NOT NULL,
  signature TEXT NOT NULL, PRIMARY KEY (log_type, store, seq));
REVOKE ALL ON log_disposals, log_manifests FROM PUBLIC;
GRANT INSERT, SELECT ON log_disposals, log_manifests TO log_retention_job;   -- never UPDATE or DELETE
GRANT SELECT ON log_disposals, log_manifests TO auditor;
CREATE TRIGGER log_manifests_no_change BEFORE UPDATE OR DELETE ON log_manifests FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER log_disposals_no_change BEFORE UPDATE OR DELETE ON log_disposals FOR EACH ROW EXECUTE FUNCTION audit_append_only();
```

SQLite (same columns, times as ISO text; run the triggers on every start, as 13 does):

```sql
CREATE TABLE IF NOT EXISTS log_disposals (run_id TEXT NOT NULL, log_type TEXT NOT NULL, store TEXT NOT NULL, method TEXT NOT NULL,
  cutoff TEXT, from_at TEXT, to_at TEXT, count INTEGER NOT NULL, held INTEGER NOT NULL, status TEXT NOT NULL, at TEXT NOT NULL,
  date TEXT NOT NULL, PRIMARY KEY (run_id, log_type, store));
CREATE TABLE IF NOT EXISTS log_manifests (log_type TEXT NOT NULL, store TEXT NOT NULL, seq INTEGER NOT NULL, batch_id TEXT NOT NULL UNIQUE,
  format TEXT NOT NULL, from_at TEXT NOT NULL, to_at TEXT NOT NULL, count INTEGER NOT NULL, digest TEXT NOT NULL, prev_manifest_hash TEXT,
  key_id TEXT NOT NULL, sealed_at TEXT NOT NULL, manifest_hash TEXT NOT NULL, signature TEXT NOT NULL, PRIMARY KEY (log_type, store, seq));
DROP TRIGGER IF EXISTS log_manifests_no_delete;
CREATE TRIGGER log_manifests_no_delete BEFORE DELETE ON log_manifests BEGIN SELECT RAISE(ABORT, 'append-only'); END;
DROP TRIGGER IF EXISTS log_manifests_no_update;
CREATE TRIGGER log_manifests_no_update BEFORE UPDATE ON log_manifests BEGIN SELECT RAISE(ABORT, 'append-only'); END;
```

Manifests hold counts, times, ids and digests, never personal data. They are never erased, so the chain runs
unbroken from `seq` 1 after old batches expire. Keep the integrity key readable by the sealing job only. Where the
platform has object lock, also store the batches write-once (D5 "both").

## TypeScript

`logretention.d.mts` gives full types; 13's recorder, 07's guard, 17's hold register, 27's registers and 08's
redaction filter fit with no cast. Run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/logretention/logretention.d.mts
node -e 'import("./skill/utilities/logretention/logretention.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/logretention/logretention.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Not in this utility (host-tested)

- Finding every log store in code and infrastructure and every processor that holds logs (T01). The real oldest
  entries (T03). Signed contract clauses (T05).
- Real deletes in the archive, backups and SIEM (T06). The India-region copy (T08). Exported cloud settings (T09).
- Database grants: the app role gets "permission denied" on UPDATE and DELETE, and no cascade or reset removes log
  rows (T10).
- NTP to NIC or NPL on hosts (T14). Rotation by time and size, and the dated review (T15). The key management record
  (T16). A real disk-full on the log host, and alerts from the app logger itself (T17).
- Holds are per person and data class (17). An incident evidence hold over a time range with no subject is 36's,
  outside this job: until it exists, stop the job for the affected stores.

## Other stacks

Port `logretention.mjs` and every test in `logretention.test.mjs`, keeping each T-ID in the test name.
