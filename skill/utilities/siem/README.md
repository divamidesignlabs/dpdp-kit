# SIEM utility (control 16 Forward Logs to a SIEM)

Reference implementation of [`controls/16-forward-logs-to-siem.md`](../../controls/16-forward-logs-to-siem.md).
Plain JavaScript, no dependencies, Node 18 or later. It is the library form of `logShipper` (D4 "library in each
service"), the checks a collector runs before it writes to `siemStore`, and the conventions "Detection alerts" defaults
as rules with owners.

| File | What it is |
|---|---|
| `siem.mjs` | `toSiemRecord`, `buildBatch` / `verifyBatch`, `createSiemShipper`, `createAlertForwarder`, `createHttpsSender`, `createCollector`, `createDetector`, `createMemoryOutbox` |
| `siem.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `siem.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real 13 recorder (default options), 08's redaction filter over 26's secret store, and 15's batch format and digest |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/siem/siem.test.mjs`

## What it does and what stays yours

| The utility | The host app and platform |
|---|---|
| Each record leaves as one JSON object with every canonical field (`null` when empty) and only the optional fields of conventions.md; any other key is dropped. The collector also returns one JSON line per record (R03) | Mapping the fields to the SIEM schema without dropping any (T02 end to end) |
| A `requestId` that fails `^[A-Za-z0-9-]{8,64}$` is replaced by a random one and marked `requestIdReplaced: true` (R05) | Assigning request IDs at the edge with 13's `auditContext` |
| JSON escaping plus `\u` escapes for DEL, C1 controls and U+2028/U+2029: no value can start, split or hide a record (R06) | |
| `redactionFilter` (08's `createRedactionFilter`) runs on every value at the source and again at the collector; a change at either end raises `siem-redaction-hit` (R07) | Putting the same filter in front of every other log writer (`eventLogger`, console, files) |
| `createHttpsSender` takes your `fetch`, refuses any URL but `https:` and every redirect (R08) | Certificates, mutual TLS (pass a `fetch` with an undici `Agent` holding the client certificate), and refusing plain TCP/UDP on the network (T07 end to end) |
| `createCollector` accepts only listed senders (403), checks each batch's digest and HMAC signature with the sender's key from its own list, refuses an unknown record shape (400) and alerts (R09, R21) | Running the collector behind TLS, writing the returned records to an append-only SIEM store, deduping on `outboxId` / `eventId` (delivery is at least once) |
| The shipper reads a durable outbox, sends signed batches, and deletes entries only after `acknowledged: true`; failures back off (1 s doubling to 300 s); a crashed shipper's lease expires and the batch is sent again (R10) | Sizing `capacity` for one day of peak volume (D6), running `drain()` on a timer and `check()` every minute |
| Nothing is dropped silently: an alert the outbox refuses or cannot take is counted and raises `siem-record-dropped`; a record that cannot be forwarded safely is kept as a dead letter with `siem-record-dead-lettered` (R11) | Reviewing dead letters |
| `guard(action)`: the D6 admin actions are refused with 503 while the buffer is full, the SIEM has been unreachable for the D8 time, forwarding is stopped, or the outbox cannot be read (R12) | Listing the actions and calling `guard` before the action's transaction |
| Health alerts: `siem-buffer-high` at 80%, `siem-buffer-full`, `siem-delivery-failed` after 3 failures in a row, one `log.pipeline.gap` record per outage past 300 s, `config.change` on `logging` plus `siem-forwarding-disabled` on `stop`; at the collector `siem-source-silent` (D8) and `siem-clock-drift` (R20) | Routing each alert to its owner |
| `createDetector`: every conventions default always loaded (thresholds may be overridden, never removed), each with its D7 owner and response; a rule without one is provisional and alerted (R17, R18, R19) | Translating the rules into the SIEM's own language, or running `evaluate` over a window of collected records; supplying 30-day baselines and the staff-account lookup |

**Not provided:** SIEM store grants and its access log (R13, T12), retention, region and erasure of the forwarded copy
(15, T13), the hosted SIEM's `recipientRegister` entry and contract (27, T14), the breach hand-over to 30 and the
quarterly path test (T21). Shipping files written by `eventLogger` is the node agent's job (D4).

**Restrict on doubt.** `guard` treats an unreadable outbox as full. `stop` writes its `config.change` with
`onFailure: "closed"`, so forwarding is not stopped without its record. A drift limit of `"TBD — owner"` (15) runs on
15's provisional 1000 ms with `siem-drift-limit-provisional`.

## How records reach the outbox

- **Audit records (13):** a database trigger on `audit_records` copies each inserted row into `siem_outbox` in the
  same transaction (SQL below). No code change, and a record cannot commit without its outbox entry. 13's table stays
  append-only; the outbox is deleted from only after the SIEM acknowledged.
- **Alerts:** `createAlertForwarder` wraps your `alertSink`: it calls your sink first and returns its result, then
  queues the outbox write without waiting for it. 13 may raise an alert from inside your transaction (rule 9), so give
  the forwarder an outbox on **its own connection** (PostgreSQL: a separate pool; SQLite: a separate database file).
  Pass the forwarder as `alertSink` to the other utilities; give the shipper and collector your plain on-call sink, so
  pipeline alerts still reach people while the SIEM is down.
- **One shipper for both:** `createSiemShipper({ outboxes: [siemOutbox, alertOutbox], ... })` reads each outbox in its own
  order (none waits on the other) and acks, retries and dead-letters each entry in the outbox it came from. With more
  than one outbox a record's `outboxId` is `<index>:<id>` (`0:17`, `1:17`), so the SIEM's dedupe never confuses two
  entries; with `outbox` (one) it is the plain id.
- **Non-production refresh (28):** create the trigger after the masked rows are loaded (28's `runRefresh` `postLoad`),
  or drop or disable it during the load; otherwise every loaded audit row is shipped as a new event.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/siem/siem.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/siem/siem.mjs`.

```ts
// server/src/dpdp/siem.ts
import { createAlertForwarder, createHttpsSender, createSiemShipper, toHttp } from "../../../dpdp-kit/skill/utilities/siem/siem.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md, all with their defaults:
import { auditContext, auditRecorder, clockSource, onCallAlertSink, redactionFilter, secretStore } from "./bindings.js";
import { alertOutbox, siemOutbox } from "./siem-outbox.js";      // your adapters, see "Adapter" below
type Req = Parameters<typeof auditContext.fromRequest>[0];

// Pass this as alertSink to 13 and the other utilities: every alert also reaches the SIEM.
export const alertSink = createAlertForwarder({ alertSink: onCallAlertSink, outbox: alertOutbox, clockSource }, { source: "api" });

export const shipper = createSiemShipper(
  { outboxes: [siemOutbox, alertOutbox], siemStore: createHttpsSender({ fetch }, { url: "https://siem-collector.internal/ingest" }),
    secretStore, redactionFilter, alertSink: onCallAlertSink, clockSource, auditRecorder },
  { source: "api", keyName: "siem-sender-key", capacity: 2_000_000,                 // D6: one day of peak volume
    securityPurposeId: "security-monitoring", failClosedActions: ["role:assign", "role:revoke"] },   // D6
);
setInterval(() => { shipper.drain().catch(() => {}); }, 5_000);   // errors are alerted by the shipper

// Staff switching forwarding off (route guarded by 07): the actor comes from the server session.
export async function stopForwarding(req: Req) {
  try { await shipper.stop(auditContext.fromRequest(req)); return { status: 204 }; } catch (e) { return toHttp(e); }
}
// Before a D6-listed action's transaction:
export async function assignRole(req: Req, run: () => Promise<void>) {
  try { await shipper.guard("role:assign"); await run(); return { status: 204 }; } catch (e) { return toHttp(e); }
}
```

`siem-sender-key` goes in 26's `secretInventory` (`kind: "hmac-key"`, `minBytes: 32`). The collector side:

```ts
import { createCollector, createDetector } from "../../../dpdp-kit/skill/utilities/siem/siem.mjs";
const collector = createCollector({ secretStore, redactionFilter, alertSink: onCallAlertSink, clockSource },
  { senders: { api: { keyName: "siem-sender-key" }, worker: { keyName: "siem-worker-key", maxGapSeconds: 60 } },
    maxDriftMs: "TBD — owner" });                                     // 15 owns the number
const detector = createDetector({ alertSink: onCallAlertSink }, { owners: ruleOwners });   // D7: { ruleId: { owner, response } }
// POST /ingest, sender from the client certificate, never from the body:
//   const { lines } = await collector.accept(senderFromCert, body); append lines to the SIEM store
// every minute: collector.checkSilence(); detector.evaluate(lastDayOfRecords, { now, baselines, isStaffAccount })
```

## Adapter

`createMemoryOutbox()` in `siem.mjs` is the readable reference. Every method except `transaction` runs inside
`transaction(work)` with its `tx`; the memory adapter throws outside one. The shipper opens short transactions of its
own (claim, ack, retry) and calls no other binding inside them (rule 9): the key is read and the batch sent between
them.

| Method | SQL |
|---|---|
| `transaction(work)` | `BEGIN` (SQLite: `BEGIN IMMEDIATE`); run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `enqueue(tx, entries)` | `INSERT INTO siem_outbox (kind, payload, enqueued_at) VALUES ($1, $2, $3)` per entry; return the count |
| `claim(tx, { limit, now, leaseUntil })` | `SELECT * FROM siem_outbox WHERE dead_reason IS NULL AND (next_attempt_at IS NULL OR next_attempt_at <= $now) AND (leased_until IS NULL OR leased_until <= $now) ORDER BY id LIMIT $limit` (PostgreSQL: `FOR UPDATE SKIP LOCKED`), then `UPDATE siem_outbox SET leased_until = $leaseUntil WHERE id = ANY($ids)` |
| `ack(tx, ids)` | `DELETE FROM siem_outbox WHERE id = ANY($1)` |
| `retry(tx, items)` | per item `UPDATE siem_outbox SET attempts = attempts + 1, next_attempt_at = $2, leased_until = NULL WHERE id = $1` |
| `deadLetter(tx, ids, reason)` | `UPDATE siem_outbox SET dead_reason = $2, leased_until = NULL WHERE id = ANY($1)` |
| `stats(tx)` | `SELECT count(*) FILTER (WHERE dead_reason IS NULL) AS pending, count(*) FILTER (WHERE dead_reason IS NOT NULL) AS dead FROM siem_outbox` |

Return rows as `{ id, kind, payload, attempts }` with `payload` parsed from JSON. Times are ISO-8601 UTC strings.

**PostgreSQL** (`pg`): take one client from the pool per transaction and pass it as `tx`; the alert outbox uses a
second pool, so an alert raised inside a business transaction never waits for it:

```js
transaction: async (work) => {
  const client = await pool.connect();
  try { await client.query("BEGIN"); const out = await work(client); await client.query("COMMIT"); return out; }
  catch (e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
},
```

**SQLite with better-sqlite3 or `node:sqlite`:** synchronous drivers. Open the transaction yourself and put every
transaction on the shared connection (this adapter's, 13's, ...) through one queue; methods inside `work` use `tx` (the
`db`) directly and never queue again. Keep the alert outbox in a separate database file with its own queue.

```js
let queue = Promise.resolve();                       // ONE queue for every statement on this connection
export const siemOutbox = {
  transaction(work) {
    const run = queue.then(async () => {
      db.exec("BEGIN IMMEDIATE");
      try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
    });
    queue = run.catch(() => {});
    return run;
  },
  ack: async (tx, ids) => { const del = tx.prepare("DELETE FROM siem_outbox WHERE id = ?"); for (const id of ids) del.run(id); },
  // the other methods the same way, from the SQL table above
};
```

## Tables

PostgreSQL (the trigger names every column of 13's table, so a new column needs a new line here):

```sql
CREATE TABLE siem_outbox (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('audit', 'alert')),
  payload JSONB NOT NULL,
  enqueued_at TIMESTAMPTZ(3),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ(3),
  leased_until TIMESTAMPTZ(3),
  dead_reason TEXT
);
CREATE INDEX siem_outbox_due ON siem_outbox (next_attempt_at) WHERE dead_reason IS NULL;

CREATE FUNCTION siem_outbox_from_audit() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  INSERT INTO siem_outbox (kind, payload) VALUES ('audit', jsonb_build_object(
    'eventId', NEW.event_id, 'eventType', NEW.event_type, 'outcome', NEW.outcome, 'actorId', NEW.actor_id,
    'actorType', NEW.actor_type, 'subjectId', NEW.subject_id, 'resourceType', NEW.resource_type,
    'resourceId', NEW.resource_id, 'purposeId', NEW.purpose_id, 'requestId', NEW.request_id,
    'sourceAddress', NEW.source_address,
    'at', to_char(NEW.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'changedFields', NEW.changed_fields, 'failureCategory', NEW.failure_category, 'priorFailures', NEW.prior_failures,
    'userAgent', NEW.user_agent, 'identifierHash', NEW.identifier_hash, 'exportManifestId', NEW.export_manifest_id,
    'filter', NEW.filter, 'rowCount', NEW.row_count, 'subjectIds', NEW.subject_ids, 'oldRoles', NEW.old_roles,
    'newRoles', NEW.new_roles, 'requestedBy', NEW.requested_by, 'rightsRequestId', NEW.rights_request_id,
    'dataClasses', NEW.data_classes, 'endReason', NEW.end_reason));
  RETURN NEW;
END $$;
CREATE TRIGGER audit_records_to_siem AFTER INSERT ON audit_records
  FOR EACH ROW EXECUTE FUNCTION siem_outbox_from_audit();

REVOKE ALL ON siem_outbox FROM PUBLIC;
GRANT SELECT, UPDATE, DELETE ON siem_outbox TO siem_shipper;     -- the shipper's role; the app role only inserts via the trigger
```

SQLite. 13's SQLite table (audit/README.md, "Table (SQLite)") has the canonical columns, `rights_request_id`, and every
other optional field as JSON in `details`; the trigger copies the columns and merges `details` over them, so every
optional field reaches the outbox. `rightsRequestId` comes from its column; where an adapter written before that column
existed still puts it in `details`, the merge picks it up from there. A table created before 13 added the column needs 13's
`ALTER TABLE audit_records ADD COLUMN rights_request_id TEXT;` first: SQLite refuses a trigger that names a missing
column. `siem.test.mjs` runs this block against 13's block (in `node:sqlite` where the runtime has it, otherwise it
checks that every `NEW.` column exists in 13's table).

```sql
CREATE TABLE IF NOT EXISTS siem_outbox (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK (kind IN ('audit', 'alert')),
  payload TEXT NOT NULL,                              -- JSON
  enqueued_at TEXT, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TEXT, leased_until TEXT, dead_reason TEXT
) STRICT;
DROP TRIGGER IF EXISTS audit_records_to_siem;          -- run on every start, like 13's triggers
CREATE TRIGGER audit_records_to_siem AFTER INSERT ON audit_records BEGIN
  INSERT INTO siem_outbox (kind, payload) VALUES ('audit', json_patch(json_object(
    'eventId', NEW.event_id, 'eventType', NEW.event_type, 'outcome', NEW.outcome, 'actorId', NEW.actor_id,
    'actorType', NEW.actor_type, 'subjectId', NEW.subject_id, 'resourceType', NEW.resource_type,
    'resourceId', NEW.resource_id, 'purposeId', NEW.purpose_id, 'requestId', NEW.request_id,
    'sourceAddress', NEW.source_address, 'at', NEW.at, 'rightsRequestId', NEW.rights_request_id),
    coalesce(NEW.details, '{}')));
END;
```

The alert outbox has the same `siem_outbox` table, in its own database (PostgreSQL: or the same database through a
separate pool) and without the trigger.

## The exported log batch

Each send is one batch in 15's format, so 15's `logIntegrity.seal(batch)` takes it as it is and its
`shipped({ digest })` matches: `format: "dpdp-log-batch/1"`, `batchId`, `logType` (`audit` or `alert`), `store`,
`from`, `to`, `count`, `records`, plus 16's `source`, `createdAt` (from `clockSource`), `digest` (sha256 of each
record's canonical JSON, one per line) and `signature` (HMAC-SHA256 over the header with the sender's key). The
collector picks the key from its own sender list, never from the batch. The type is the shared `LogBatch` of
`../shared-bindings.d.mts` (15 uses the same one); `SiemBatch` is that type with 16's transport fields always set.

## Alerts

`siem-buffer-high`, `siem-buffer-full`, `siem-delivery-failed`, `siem-record-dropped`, `siem-record-dead-lettered`,
`siem-forwarding-disabled`, `siem-sender-refused`, `siem-batch-forged`, `siem-redaction-hit`, `siem-clock-drift`,
`siem-drift-limit-provisional`, `siem-source-silent`, `siem-detection` (details `{ ruleId, owner, group, count }`),
`siem-rule-owner-missing`. Details hold IDs, counts and codes only.

## TypeScript

`siem.d.mts` gives full types; no `allowJs` is needed. 13's `createAuditRecorder(...)` and `auditContext` output,
08's `createRedactionFilter(...)`, 26's `createSecretStore(...)` and the global `fetch` fit the binding types with no
cast. Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `siem.mjs` or `siem.d.mts`, check that the types are valid and cover every export (run from the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/siem/siem.d.mts
node -e 'import("./skill/utilities/siem/siem.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/siem/siem.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `siem.mjs` and every test in `siem.test.mjs`, keeping each T-ID in the test name. The tests are the
specification: every canonical field, replaced request IDs, one line per record, redaction at both ends, https only,
listed and signed senders, nothing deleted before acknowledgement, every drop counted and alerted, the D6 guard, and
every conventions detection default with an owner.
