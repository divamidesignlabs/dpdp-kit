# Masking utility (control 28 Mask PII Outside Production)

Reference implementation of [`controls/28-mask-pii-non-prod.md`](../../controls/28-mask-pii-non-prod.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `masking.mjs` | Masking plan check and row masker, PII scanner and D4 sample, non-prod start-up guard, refresh run (staging, scan, publish) and record |
| `masking.d.mts` | TypeScript types for `masking.mjs`: no `allowJs` and no hand-written types needed |
| `masking.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/masking/masking.test.mjs`

## What it gives you, and what stays your job

| Part | Does | Control 28 |
|---|---|---|
| `checkMaskingPlan(plan, dataInventory)` | Every field of every `dataInventory` row (27) has a rule; `keep` on one needs the plan's `nonPersonal` reason; unknown rules are refused. Checked at run time: pass `JSON.parse(text)` as it is | R04 |
| `createMasker({ dataInventory }, { plan })` | Refuses to start on an incomplete plan. `maskRow` copies only planned columns and refuses a row with an unplanned column or store, or a value kept as non-personal that the scanner flags. Keyed HMAC with a 32-byte key made per run, never exposed, zeroed by `close()`. The output loads back into the same schema: `id` keeps keys joinable, integers integers and 13's fixed actor ids as they are, `shift` keeps timestamps in their format, `constant` fills a NOT NULL or CHECK-listed status, `json` keeps a JSON column valid | R04–R08 |
| `scanText`, `scanRows`, `sampleRows` | The `piiScanner` checks: real email domains, Indian mobiles, Aadhaar-like numbers (Verhoeff-valid 12 digits), PAN; hits carry kind and position, never the value. A uniform D4 sample | R11, R12, T03 |
| `createNonProdGuard(...).check(runtime)` | At start-up of a non-prod deployment: refuses when an endpoint names production, a key id is production's, a key's `keyFingerprint` matches a production key's, or outbound mail/SMS is not a sink or allow-list. A live D3 exception returns `treatAsProduction: true` with an alert; an ended one refuses. `allowsRecipient(address)` for your notifier | R09, R10, R14, R15 |
| `runRefresh({ mask, sample, publish, discard, scan?, postLoad?, alertSink, clockSource }, { sampleSize })` | Masked rows go to staging; the D4 sample of each **staged** table is scanned; only a full, clean sample of every table publishes. A hit, a short sample or a failing step discards the staging output, raises `nonprod-refresh-scan-failed` (tables, kinds, counts; never a value) and publishes nothing. `postLoad(staged)` runs once after a successful publish (create the target's triggers there); a throw raises `nonprod-refresh-postload-failed`. Returns `tables` and `scan` for the record | R12 |
| `createRefreshLog(...).record(actor, entry, ctx)` | One complete record per refresh: deletion of the unmasked copy after masking, D4 sample clean, scan hits ticketed, approver holds `nonprod-refresh:approve` and is not the operator. Stored with a `data.create` audit record in one transaction | R03, R12, R13 |

**Stays your job** (the tests list these as host-tested):
- **Where masking runs (R01, R02).** The utility cannot see which account a job runs in. Run the masking job inside
  production, on a restored snapshot there, and move only its output. No refresh script restores a raw dump into
  non-prod (T01 is a review).
- **Deleting the unmasked copy (R03).** Your job deletes it; the record refuses to be written without the time.
- **Synthetic seed data (D1).** Your `seedDataSource` factories; use D5 values (`@example.test`, `99999…`) so the
  scanner passes them, and run `scanText` on the seed files in CI.
- **Non-prod keys and sandboxes (R09, R10).** Provision them (26); the guard only refuses what it recognises from
  `productionMarkers` and `productionKeyIds`, so keep those lists complete. The mail and SMS sink is your notifier's
  configuration; `allowsRecipient` is the check it calls.
- **Masking in SQL or another tool.** Use control 28 §8.2's SQL shape or PostgreSQL Anonymizer; still run
  `checkMaskingPlan` on the tool's column list in CI, and record each refresh here.
- **Columns `dataInventory` misses.** The masker refuses columns the plan does not name, but a personal column
  wrongly planned as `keep` passes. Keep 27's inventory complete (its T01 schema walk) and scan the output (T03).
- **Whether a kept column identifies a person.** 27's inventory has no "identifies a person" marker, so the kit cannot
  decide it: a reviewer writes the `nonPersonal` reason in the plan, and the masker scans every kept value (any
  real-looking email, mobile, Aadhaar or PAN number stops the run). A status that is itself sensitive (a health
  condition, a caste) is personal data: mask it with `token` or `null`, never `keep`; where the column is NOT NULL or
  has a CHECK list those would break, use `{ "rule": "constant", "value": "<one valid value>" }`.

## Masking plan

```json
{
  "version": "mask-3",
  "stores": {
    "postgres-main": {
      "users.id": "id", "users.full_name": "name", "users.email": "email", "users.phone": "phone",
      "users.dob": "birthDate", "users.pincode": "pincode", "users.gov_id": "null", "users.customer_ref": "token",
      "users.plan": { "rule": "keep", "nonPersonal": "price plan name: gold, basic" }, "users.created_at": "shift",
      "orders.id": "id", "orders.user_id": "id", "orders.contact_email": "email", "tickets.body": "text",
      "documents.storage_key": "file", "users.health": { "rule": "constant", "value": "none" },
      "users.prefs": { "rule": "json", "keys": ["age"] },
      "audit_records.actor_id": { "rule": "id", "preserve": ["rights-desk"] }
    }
  }
}
```

Field names are matched exactly as written in `dataInventory` `fields`. Write them `table.column` and pass
`{ table }` to `maskRow`; without `table`, the plan key is the bare column name.

| Rule | Output | Why |
|---|---|---|
| `keep` | Unchanged | Columns holding no personal data only. A `dataInventory` field needs `{ "rule": "keep", "nonPersonal": "<reason>" }`, and each kept value is scanned (422 `kept_value_looks_personal`) |
| `id` | An integer stays a positive safe integer; a digit string stays digits; other text becomes `id_<24 letters>`. The fixed system ids in `PRESERVED_IDS` (`unattributed`, `anonymous`) stay as they are | Primary and foreign keys: keyed, the same input gives the same output in every table, so joins and `INTEGER PRIMARY KEY` columns survive (R06). Two inputs that land on one value stop the run (500 `id_collision`); run it again. 13's audit table ties `actor_id = 'unattributed'` to `actor_type = 'system'` in a CHECK, so those ids must survive. `{ "rule": "id", "preserve": ["rights-desk"] }` keeps more fixed ids (service actors such as 31's `serviceActorId`), added to the defaults; never digits, `id_...` or anything the scanner flags |
| `shift` | The same timestamp moved back by one whole number of days (30 to 395, picked per run) | Dates and times: format, precision, time of day and zone kept (`2026-03-01`, `2026-03-01T09:30:00.123Z`, `2026-03-01 09:30:00`, epoch seconds or milliseconds), so intervals between rows and `CHECK` constraints hold; unreadable → null. Not for birth dates: use `birthDate` |
| `name` | `User <8 letters>` | Keyed, stable within the run. Hash digits are written as letters (`0-9` → `g-p`) in `name`, `email` and `token`, so no masked value holds a digit run the scanner flags |
| `email` | `u<16 letters>@example.test` (D5 `emailDomain`) | Lowercased and trimmed first, so joins hold (R06) |
| `phone` | `99999` + 5 digits (D5 `phonePrefix`) | Valid 10-digit mobile format; last 10 digits keyed, so `+91`, `0` and spaces give one value. Values can collide: drop a unique index on phone in non-prod |
| `token` | `tok_<24 letters>` | Personal identifiers that other tables join on |
| `birthDate` | `YYYY-01-01` | Generalised to the year (R07); unreadable → null |
| `pincode` | First three digits + `000` | The sorting district (R07); unreadable → null |
| `null` | `null` | Government IDs, bank details, anything not needed |
| `text` / `file` | `[masked text]` / `placeholders/sample.pdf` | Replaced, never partly masked (R08) |
| `constant` | The plan's `value` in every row, nulls included: `{ "rule": "constant", "value": "none" }` | A sensitive status (a health condition, a caste) whose column is NOT NULL or has a CHECK list, where `token` or `null` would not load. Pick a value the CHECK allows; a string, number or boolean the scanner does not flag. The bare string `"constant"` is refused |
| `json` | The same JSON with every string leaf `[masked text]`, numbers, booleans and nulls kept; `{ "rule": "json", "keys": ["age"] }` also replaces the values under those keys | JSON columns: the text stays valid JSON with its structure, so `CHECK (json_valid(col))` holds and the app can parse the row (R06, R08). Text in, text out; a parsed object in, an object out; unparsable → null. A key or number the scanner flags (an email as a key, a mobile as a number) stops the run (422 `json_value_looks_personal`): name it in `keys` |

`null` and `undefined` values stay `null` for every rule except `constant`.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/masking/masking.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/masking/masking.mjs`. The actor comes from the server
session (or `auditContext.forJob` for a scheduled refresh), never from the request body.

```ts
// server/src/dpdp/masking.ts
import { createMemoryAdapter, createNonProdGuard, createRefreshLog, keyFingerprint, toHttp, type RefreshEntry } from "../../../dpdp-kit/skill/utilities/masking/masking.mjs";
import { alertSink, auditContext, auditRecorder, authorizationGuard, clockSource, secretStore } from "./bindings.js";

// 1. At start-up of every deployment, before the app listens.
export const nonProdGuard = createNonProdGuard({ clockSource, alertSink }, {
  productionMarkers: ["db.prod.example.in", "api.razorpay.com", "prod-uploads", ".prod.internal"],
  productionKeyIds: ["kms-prod-1"],
  // keyFingerprint(material) of each production key, computed once inside production and pasted here (safe to commit):
  //   node -e 'import("./dpdp-kit/skill/utilities/masking/masking.mjs").then(m => console.log(m.keyFingerprint(process.env.KEY)))'
  // It catches the production key loaded under another name, and tells apart secrets that share one name.
  productionKeyFingerprints: ["kfp1:HKRrk7KkoLiQbnE0_p7bag"],
  exceptions: [],                                   // D3: [{ environment, owner, endsOn: "YYYY-MM-DD", reason }]
  allowedRecipients: { addresses: ["qa-lead@company.in"] },
});
export async function checkDeployment(environment: string, databaseUrl: string, paymentsUrl: string): Promise<boolean> {
  const fieldKey = await secretStore.read("field-key-govid");          // the material this deployment loaded
  const result = await nonProdGuard.check({ environment, endpoints: { db: databaseUrl, payments: paymentsUrl },
    keyIds: { fieldEncryption: "kms-qa-1" }, keyFingerprints: { fieldEncryption: keyFingerprint(fieldKey) },
    outbound: "sink" });                            // throws 500 nonprod_unsafe: do not start
  return result.treatAsProduction;                  // true: apply every production control to this environment
}

// 2. Refresh records. Swap createMemoryAdapter() for your adapter (SQL below).
export const refreshLog = createRefreshLog({ adapter: createMemoryAdapter(), auditRecorder, authorizationGuard, alertSink,
  clockSource }, { purposeId: "security-monitoring", sampleSize: 20 });
export async function postRefresh(req: { session: { actorId: string }; body: RefreshEntry }) {
  const ctx = auditContext.fromRequest(req);
  try {
    return { status: 201, body: await refreshLog.record({ id: req.session.actorId, type: "staff" }, req.body,
      { requestId: ctx.requestId, sourceAddress: ctx.sourceAddress }) };
  } catch (error) {
    return toHttp(error);                            // 400 refresh_record_incomplete (problems), 403, 503 audit_unavailable
  }
}
```

The masking job itself runs inside production (control 28 §8.2), through `runRefresh`, so a failed scan stops the
export: nothing reaches the target until the staged output has passed.

```js
// scripts/nonprod-refresh.mjs: inside production, on a restored snapshot
import { createMasker, runRefresh, sampleRows } from "../dpdp-kit/skill/utilities/masking/masking.mjs";
const STAGING = "var/refresh-staging.db";                                     // never the file or bucket non-prod reads
const result = await runRefresh({
  alertSink, clockSource,
  mask: async () => {                                                          // write masked rows to staging only
    const masker = createMasker({ dataInventory }, { plan });
    try { for (const t of TABLES) await writeRows(STAGING, t, (await readSnapshot(t)).map((r) => masker.maskRow("postgres-main", r, { table: t }))); }
    finally { masker.close(); }
    return { file: STAGING, tables: Object.fromEntries(TABLES.map((t) => [t, countRows(STAGING, t)])) };
  },
  sample: async (staged, table, size) => readRows(staged.file, `SELECT * FROM ${table} ORDER BY random() LIMIT ${size}`),   // D4
  publish: async (staged) => moveToTarget(staged.file),                        // only after a clean scan
  discard: async () => rm(STAGING, { force: true }),                           // a failed scan leaves nothing behind
  postLoad: async () => createTriggers(TARGET),                                // 13's append-only and 16's outbox triggers: after the load
}, { sampleSize: 20 });
if (!result.published) process.exit(2);                                        // alerted; no refresh record
// else: refreshLog.record(actor, { ...entry, tables: result.tables, scan: { ...result.scan, tickets: [] } }, ctx)
```

Put the counts (`masker.counts()`), `result.tables` and `result.scan` into the refresh entry.

**Triggers after the load (13, 16).** Create the target's triggers after the masked rows are in, never before: 16's
`audit_records_to_siem` trigger would copy every loaded (masked) audit row into the SIEM outbox and ship it as if it
were a new event, and 13's append-only triggers refuse a reload that replaces rows. Load into tables without triggers
(or with them dropped or disabled for the load: PostgreSQL `ALTER TABLE ... DISABLE TRIGGER USER`, SQLite `DROP
TRIGGER`), then create or enable them in `postLoad`, which runs only after a successful publish.

**Fixtures in CI** (R11): scan every fixture, seed and snapshot file and fail on any hit:

```js
// scripts/scan-fixtures.mjs
import { readFileSync } from "node:fs";
import { scanText } from "../dpdp-kit/skill/utilities/masking/masking.mjs";
let failed = false;
for (const file of process.argv.slice(2))
  for (const hit of scanText(readFileSync(file, "utf8"))) { failed = true; console.error(`${file}:${hit.line}:${hit.column} real-looking ${hit.kind}`); }
process.exit(failed ? 1 : 0);
```

| Binding or option | Called as |
|---|---|
| `dataInventory` | `list()`: `loadRegisters(...).dataInventory` (27) as it is |
| `authorizationGuard` | `require(actor, "nonprod-refresh:record", null, ctx)` and `allows(approverId, "nonprod-refresh:approve")`, both before the transaction. Add both to 07's catalogue with `event: null` (this utility writes its own record) |
| `auditRecorder` | `write(tx, { eventType: "data.create", resourceType: "nonprod-refresh", ... })` inside the transaction; default options (13) |
| `alertSink` | `nonprod-unsafe-start` (a start refused), `nonprod-real-data-exception` (a D3 environment started), `nonprod-refresh-scan-failed` (`runRefresh` discarded a refresh: `reason` `scan_hits`, `scan_failed`, `mask_failed` or `discard_failed`), `nonprod-refresh-postload-failed` (published, but `postLoad` threw: fix the triggers before use) |
| `clockSource` | `now()`: the record's `at` and the D3 end-date check |
| `purposeId` | The `purposeRegister` id refresh records are kept under (for example your security-monitoring purpose) |

## Adapter

`createMemoryAdapter()` is the readable reference. Only `insert` runs inside `transaction`, with `tx`; the guard and the
approver check run before it opens (utilities README rule 9).

| Method | PostgreSQL | SQLite |
|---|---|---|
| `transaction(work)` | `BEGIN`; run `work(client)`; `COMMIT`, or `ROLLBACK` on a throw | `BEGIN IMMEDIATE` … `COMMIT` / `ROLLBACK`, in the queue below |
| `insert(tx, row)` | `INSERT INTO nonprod_refreshes (...) VALUES (...)` on `tx` | the same, inside the queued transaction |
| `list(since)` | `SELECT * FROM nonprod_refreshes WHERE ($1::text IS NULL OR at >= $1) ORDER BY at` | the same, through the queue |

```sql
-- PostgreSQL
CREATE TABLE nonprod_refreshes (
  id TEXT PRIMARY KEY, environment TEXT NOT NULL, source_snapshot TEXT NOT NULL, masking_version TEXT NOT NULL,
  approver_id TEXT NOT NULL, masked_at TEXT NOT NULL, unmasked_deleted_at TEXT NOT NULL,
  tables JSONB NOT NULL, scan JSONB NOT NULL, done_by TEXT NOT NULL, at TEXT NOT NULL,
  CHECK (unmasked_deleted_at >= masked_at), CHECK (approver_id <> done_by)
);
REVOKE ALL ON nonprod_refreshes FROM PUBLIC;
GRANT SELECT, INSERT ON nonprod_refreshes TO app_rw;          -- append-only for the app

-- SQLite
CREATE TABLE IF NOT EXISTS nonprod_refreshes (
  id TEXT PRIMARY KEY, environment TEXT NOT NULL, source_snapshot TEXT NOT NULL, masking_version TEXT NOT NULL,
  approver_id TEXT NOT NULL, masked_at TEXT NOT NULL, unmasked_deleted_at TEXT NOT NULL,
  tables TEXT NOT NULL, scan TEXT NOT NULL, done_by TEXT NOT NULL, at TEXT NOT NULL,   -- JSON text
  CHECK (unmasked_deleted_at >= masked_at), CHECK (approver_id <> done_by)
);
CREATE TRIGGER IF NOT EXISTS nonprod_refreshes_no_update BEFORE UPDATE ON nonprod_refreshes BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS nonprod_refreshes_no_delete BEFORE DELETE ON nonprod_refreshes BEGIN SELECT RAISE(ABORT, 'append-only'); END;
```

**better-sqlite3 or `node:sqlite`:** synchronous drivers; `db.transaction()` cannot take an async function. Open the
transaction yourself and send **every** statement on the shared connection (the audit adapter's too) through one queue:

```js
let queue = Promise.resolve();
const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };
const adapter = {
  transaction: (work) => queued(async () => {
    db.exec("BEGIN IMMEDIATE");
    try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
  }),
  insert: async (tx, r) => { tx.prepare("INSERT INTO nonprod_refreshes VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(r.id, r.environment,
    r.sourceSnapshot, r.maskingVersion, r.approverId, r.maskedAt, r.unmaskedDeletedAt, JSON.stringify(r.tables), JSON.stringify(r.scan), r.doneBy, r.at); },
  list: (since) => queued(async () => db.prepare("SELECT * FROM nonprod_refreshes WHERE (? IS NULL OR at >= ?) ORDER BY at").all(since, since).map(fromRow)),
};
```

`insert` runs inside `transaction`, so it must not queue again (it would wait for itself). `fromRow` parses `tables`
and `scan` back from JSON and maps the snake_case columns to the record's fields.

## TypeScript

`masking.d.mts` gives full types; no `allowJs` is needed. `loadRegisters(...).dataInventory`, `createAuditRecorder(...)`
and `createAuthorizationGuard(...)` fit the bindings with no cast. Requires `"moduleResolution": "node16"`,
`"nodenext"` or `"bundler"`.

After changing `masking.mjs` or `masking.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/masking/masking.d.mts
node -e 'import("./skill/utilities/masking/masking.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/masking/masking.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `masking.mjs` and every test in `masking.test.mjs`, keeping each T-ID in the test name. Keep the HMAC input
(`<rule>\0<normalised value>`, SHA-256) and the per-run random key that is never stored.
