# Audit utility (control 13 Enable CRUD Logs)

Reference implementation of [`controls/13-enable-crud-logs.md`](../../controls/13-enable-crud-logs.md): the
`auditRecorder` and `auditContext` bindings every other control writes through. Plain JavaScript, no dependencies,
Node 18 or later.

| File | What it is |
|---|---|
| `audit.mjs` | Closed event list, record validation, `createAuditRecorder`, `createAuditContext`, in-memory adapter |
| `audit.d.mts` | TypeScript types for `audit.mjs`: no `allowJs` and no hand-written types needed |
| `audit.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/audit/audit.test.mjs`

## What it guarantees

Each line is enforced in `audit.mjs` and proved by the test named in brackets.

- Every stored record has all twelve canonical fields; `eventId` (from `idFactory`) and `at` (UTC with milliseconds,
  from `clockSource`) are set by the recorder. A caller that passes `eventId` or `at` is refused (T01, T10).
- Only the canonical and optional fields from `reference/conventions.md` are accepted, copied one by one. Any other
  key is refused, with a specific message for keys that look like values (`old`, `new`, `email`, `phone`, ...) (T07).
- `actorId`, `subjectId`, `resourceId`, `purposeId`, `requestId`, `exportManifestId` and `rightsRequestId` must be opaque IDs: no
  spaces, no `@`, no line breaks (T07). `sourceAddress` must be an IP address (T11).
- `eventType` must be in `EVENT_TYPES`, the closed list (T08). A `data.update` with outcome `success` must list
  `changedFields`, and they must be field names (T07). An outcome of `failure` needs a `failureCategory` (T04).
- `userAgent` and filter values are passed through `redactionFilter.text`, then every control character (line breaks
  included) is encoded as `\uXXXX` and the result is cut to a byte limit (`LIMITS`) (T09).
- `actorType: "system"` is accepted only with `actorId: "unattributed"`, and every such write raises
  `audit-unattributed-write` (T12).
- `actorId: "anonymous"` (`ANONYMOUS`) is accepted only with `actorType: "user"`, an outcome of `failure` or `denied`,
  and `auth.signin`, `auth.recovery`, `token.refresh` (a refresh token sent with no session) or `data.create` whose
  `resourceType` is your account record (a refused sign-up; recorder option `signupResourceType`, default
  `"account"`); or on any event with outcome `denied` and `failureCategory` `rate_limited` (12) or `csrf_...` (10)
  (`ANONYMOUS_DENIAL_CATEGORIES`): a request with no session on a public route (07's D3 list). Any other failure with
  no actor is `system` / `unattributed` and alerts. It is not alerted and may carry `identifierHash` (T12). See
  "Public routes".
- `oldRoles` and `newRoles` (lists of at most `LIMITS.roles` role ids) and `requestedBy` (an opaque ID) are accepted on
  `role.assign` and `role.revoke` only (07). `oldValue`, `newEmail` and other value-like keys are still refused (T07).
- `rightsRequestId` (an opaque ID) is the 31 `requestRegister` id an action serves (17, 18, 19, 03). `requestId` is
  always the server's HTTP/trace request ID from `auditContext`; the two are never swapped (T07).
- `dataClasses` (a list of at most `LIMITS.dataClasses` data class ids from `dataInventory`) names the classes an
  action touched. 17's `processingLogFromAudit` reads it to find when a class was last processed; conventions.md,
  "Processing events", lists which events count (T07).
- `endReason` (a short lowercase code such as `idle`, `logout`, `account-change`) says why a session ended, on
  `session.expire`, `session.terminate` and `auth.signout` only (09) (T07).
- A `config.change` with `resourceType: "audit-config"` raises `audit-config-changed` (T06).
- `data.list` and `data.export` must carry `filter`, `rowCount`, and `subjectIds` or an `exportManifestId` (D1).
  Filter keys are kept; values are kept only for keys listed in `nonPersonalFilterKeys`, the rest are `[withheld]`.
  More than `LIMITS.inlineSubjectIds` subjectIds are moved to a manifest and replaced by its ID (T02, T07).
- Store failures follow D2 and always alert (T14); see "When the store is down".
- The adapter has no update or delete method (T13).

**`EVENT_TYPES` is a copy of the closed list in `skill/reference/conventions.md`.** Keep them in sync: add a new
type to conventions.md first, then to `EVENT_TYPES` here and to `EventType` in `audit.d.mts`.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/audit/audit.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/audit/audit.mjs`. If the deploy does not check out
submodules, copy the three code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/audit.js (or .ts)
import { createAuditRecorder, createAuditContext } from "../../../dpdp-kit/skill/utilities/audit/audit.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md:
import { clockSource, alertSink, redactionFilter, clientAddressResolver } from "./bindings.js";
import { auditAdapter } from "./audit-adapter.js";              // your database, see "Adapter" below

export const auditRecorder = createAuditRecorder({
  adapter: auditAdapter, clockSource, alertSink, redactionFilter,
  nonPersonalFilterKeys: ["courseId", "status", "createdFrom", "createdTo"],   // filter values safe to keep (D1)
});
export const auditContext = createAuditContext({ clientAddressResolver });   // reads req.session and req.requestId
```

```js
// server/src/routes/contacts.js: one route, the D3 default (same transaction) and the D2 default
import { auditRecorder, auditContext } from "../dpdp/audit.js";
import { toHttp } from "../../../dpdp-kit/skill/utilities/audit/audit.mjs";

app.patch("/api/contacts/:id", async (req, res) => {
  const ctx = auditContext.fromRequest(req);                    // actor from the session, never the body or headers
  const event = { ...ctx, subjectId: req.params.id, resourceType: "contact", resourceId: req.params.id,
                  purposeId: "account-management" };
  try {
    await db.transaction(async (tx) => {
      const changedFields = await contacts.update(tx, req.params.id, pick(req.body, ["phone", "city"]));
      await auditRecorder.write(tx, { ...event, eventType: "data.update", outcome: "success", changedFields });
    });
    res.status(204).end();
  } catch (error) {
    await auditRecorder.write({ ...event, eventType: "data.update", outcome: "failure", failureCategory: "write_failed" })
      .catch(() => {});                                         // the recorder has already alerted; keep the first error
    const { status, body } = toHttp(error);                     // 503 when the audit store is down (D2), else 4xx/500
    res.status(status).json(body);
  }
});
```

Always spread `ctx` **first** and never spread `req.body` into an event: later keys win, so `{ ...ctx, ...req.body }`
would let the client choose the actor.

| Binding | Called as |
|---|---|
| `clockSource` | `now()` returns a `Date` |
| `alertSink` | `raise(name, details)` with `audit-write-failed`, `audit-record-lost`, `audit-unattributed-write`, `audit-config-changed`. Details hold IDs and codes only |
| `redactionFilter` (optional) | `text(string)` returns the string with secrets and personal data removed. Without it, free text is still encoded and cut |
| `clientAddressResolver` | `resolve(req)` returns the client address behind trusted proxies only (see 12) |

`createAuditContext` options: `sessionOf(req)` (default `req.session`, which must hold `actorId` and `actorType`
set by your sign-in code), `requestIdOf(req)` (default `req.requestId`, set by your own middleware; a new ID is made
if it is missing).

| Option of `createAuditRecorder` | Default | Decision |
|---|---|---|
| `failurePolicy` | `"mixed"`: `data.read` fails open, everything else fails closed | D2 (`"closed"` or `"open"` for the other answers) |
| `requirePurposeId` | `true` | D6 (`false` for "only where known") |
| `nonPersonalFilterKeys` | `[]`: every filter value withheld | D1 |
| `maxBuffer` | 1000 buffered reads | D2 |
| `idFactory` | `crypto.randomUUID` | |

**Other controls' events.** `subjectId`, `resourceId`, `requestId` and `sourceAddress` may be `null` when they do not
apply (a `notice.published` has no subject, a job has no address). The record still has the key. Events written by
the consent utility (control 02) and the access utility (control 07) pass as they are, with the default options.

## Jobs, imports and queues (D4)

```js
// A scheduled job, import or hand-run script: actorType service under the job's own ID (see 08).
const ctx = auditContext.forJob("svc-nightly-import", { requestId: message.requestId });   // origin, if any

// Work handed to a queue that is still the user's action: carry the context and resume it on the other side.
await queue.add("resize-avatar", { userId, audit: auditContext.carry(auditContext.fromRequest(req)) });
// worker:
const ctx = auditContext.resume(job.data.audit);    // re-checks every field; same actorId and requestId
```

`resume` trusts the message, so use it only on queues your server writes to. A request with no session gives
`system` / `unattributed`, which raises an alert on write: for a successful sign-up, write with the new account's ID as
the actor instead.

## Public routes (sign-in, recovery, sign-up)

On a route in 07's D3 public list, a request has no session by design. Build its context with
`auditContext.fromRequest(req, { publicRoute: true })`: no session gives `actorType: "user"`, `actorId: "anonymous"`,
which is not alerted. Use it only for the failures there: a failed sign-in, recovery or token refresh, a refused or
duplicate sign-up, and a refusal by 12's rate limit (`rate_limited`) or 10's CSRF check (`csrf_...`) with outcome
`denied`.

```js
const ctx = auditContext.fromRequest(req, { publicRoute: true });
await auditRecorder.write({ ...ctx, eventType: "auth.signin", outcome: "failure", failureCategory: "bad_credential",
  resourceType: "session", purposeId: "account-security", identifierHash: identifierHasher.hash(req.body.email) });
```

A success names the real account. Any other write with no actor stays `system` / `unattributed` and alerts (R14).

## Lists, searches and exports (D1)

```js
await auditRecorder.write({ ...ctx, eventType: "data.export", outcome: "success", resourceType: "learner",
  purposeId: "course-reporting", filter: { courseId, status }, rowCount: rows.length,
  subjectIds: rows.map((r) => r.learnerId) });
```

Up to `LIMITS.inlineSubjectIds` (100) IDs are stored on the record. Above that, the recorder calls
`adapter.insertManifest` and stores only the `exportManifestId`; `auditRecorder.resolveManifest(id)` returns the IDs
(control 30 uses them to narrow a breach's affected set).

## When the store is down (D2)

| Call | Store fails | Result |
|---|---|---|
| `write(tx, event)` | always closed: an error inside a transaction aborts it anyway | throws `AuditError` 503 `audit_unavailable`; alert `audit-write-failed` |
| `write(event)`, any type but `data.read` (D2 default) | closed | throws 503; alert `audit-write-failed` |
| `write(event)`, `data.read` (D2 default) | open | returns `{ status: "buffered" }`; alert `audit-write-failed` |
| buffer full (`maxBuffer`) | open | returns `{ status: "lost" }`; alert `audit-record-lost` |
| `write(event, { onFailure: "closed" })` | closed | for a read that must not go unrecorded |
| invalid event (a bug) | always | throws 500 `invalid_audit_event`; alert `audit-write-failed` |

Call `auditRecorder.flush()` on a timer and at shutdown; it retries buffered records in order with their original
`eventId` and `at`. The buffer is in memory, so a crash loses it; that is why only single reads use it.

## TypeScript

`audit.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createAuditRecorder, type AuditAdapter, type AuditRecord } from "../../../dpdp-kit/skill/utilities/audit/audit.mjs";
const adapter: AuditAdapter<MyTx> = { insert(tx, record) { /* see below */ } };
const auditRecorder = createAuditRecorder<MyTx>({ adapter, clockSource, alertSink, redactionFilter });
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `audit.mjs` or `audit.d.mts`, check that the types are valid and cover every export (run from the kit
root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/audit/audit.d.mts
node -e 'import("./skill/utilities/audit/audit.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/audit/audit.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryAdapter()` in `audit.mjs` is the readable reference. A database adapter has at most three methods, and
**no update or delete**:

| Method | PostgreSQL |
|---|---|
| `insert(tx, record)` | `INSERT INTO audit_records (...) VALUES (...)` on `tx` when given, else on the pool. No `RETURNING` (the role has no SELECT) |
| `insertManifest(tx, m)` (for exports over 100 subjects) | `INSERT INTO audit_export_manifests (export_manifest_id, subject_ids, at) VALUES ($1, $2, $3)` |
| `manifest(id)` (for `resolveManifest`, run by an audit-reader role) | `SELECT subject_ids FROM audit_export_manifests WHERE export_manifest_id = $1` |

Store `changedFields`, `filter` and `subjectIds` as JSON. `tx` is whatever your code passed to `write(tx, event)`:
use it as the connection, so the record commits or rolls back with the change (D3).

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous, and `db.transaction()` cannot take an
async function. Open the transaction yourself (`BEGIN IMMEDIATE`, `COMMIT`, `ROLLBACK` on error) and put **every**
statement on the shared connection, reads included, through one queue, so another caller's statement never runs
inside your transaction. `insert(tx, record)` called with a `tx` is already inside that queued transaction and must
**not** queue again (it would wait for itself); called with `tx` undefined it must queue:

```js
let queue = Promise.resolve();
const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };
const insertStmt = db.prepare(`INSERT INTO audit_records (event_id, event_type, outcome, actor_id, actor_type, subject_id,
  resource_type, resource_id, purpose_id, request_id, source_address, at, rights_request_id, details) VALUES
  (@eventId, @eventType, @outcome, @actorId, @actorType, @subjectId, @resourceType, @resourceId, @purposeId,
   @requestId, @sourceAddress, @at, @rightsRequestId, @details)`);
const CANONICAL = ["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType",
  "resourceId", "purposeId", "requestId", "sourceAddress", "at"];
const run = (r) => insertStmt.run({
  ...Object.fromEntries(CANONICAL.map((f) => [f, r[f]])), rightsRequestId: r.rightsRequestId ?? null,
  details: JSON.stringify(Object.fromEntries(Object.entries(r).filter(([f]) => !CANONICAL.includes(f) && f !== "rightsRequestId"))),
});

export const auditAdapter = {
  insert: (tx, record) => (tx ? run(record) : queued(async () => run(record))),
};
// Your own transactions use the same queue:
export const transaction = (work) => queued(async () => {
  db.exec("BEGIN IMMEDIATE");
  try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
});
```

## Table (PostgreSQL)

Append-only by grants **and** by trigger (R15; integrity and who may read: see 15). Replace `app_rw` with the role the
application connects as and `audit_reader` with the role allowed to read the trail.

```sql
CREATE TABLE audit_records (
  seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  event_type TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
  actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service', 'system')),
  subject_id TEXT, resource_type TEXT NOT NULL, resource_id TEXT, purpose_id TEXT,
  request_id TEXT, source_address TEXT,
  at TIMESTAMPTZ(3) NOT NULL,
  changed_fields JSONB, failure_category TEXT, prior_failures INTEGER, user_agent TEXT, identifier_hash TEXT,
  export_manifest_id TEXT, filter JSONB, row_count INTEGER, subject_ids JSONB,
  old_roles JSONB, new_roles JSONB, requested_by TEXT, rights_request_id TEXT, data_classes JSONB, end_reason TEXT,
  CHECK ((actor_type = 'system') = (actor_id = 'unattributed')),
  CHECK (actor_id <> 'anonymous' OR actor_type = 'user')
);
CREATE INDEX audit_by_subject ON audit_records (subject_id, at);
-- Existing table: ALTER TABLE audit_records ADD COLUMN old_roles JSONB, ADD COLUMN new_roles JSONB,
--   ADD COLUMN requested_by TEXT, ADD COLUMN rights_request_id TEXT, ADD CONSTRAINT audit_anonymous_user CHECK (actor_id <> 'anonymous' OR actor_type = 'user');
--   Batch 3: ALTER TABLE audit_records ADD COLUMN end_reason TEXT;
-- SQLite cannot add a CHECK to an existing table: rebuild it (CREATE new, INSERT ... SELECT, rename) in one
-- transaction, or rely on the recorder's own check until the next schema rebuild.
CREATE INDEX audit_by_request ON audit_records (request_id);
CREATE INDEX audit_by_rights_request ON audit_records (rights_request_id);
CREATE TABLE audit_export_manifests (
  export_manifest_id TEXT PRIMARY KEY, subject_ids JSONB NOT NULL, at TIMESTAMPTZ(3) NOT NULL
);

REVOKE ALL ON audit_records, audit_export_manifests FROM PUBLIC;
GRANT INSERT ON audit_records, audit_export_manifests TO app_rw;          -- write, never read back or change
GRANT SELECT ON audit_records, audit_export_manifests TO audit_reader;

CREATE FUNCTION audit_append_only() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'audit records are append-only'; END $$;
CREATE TRIGGER audit_records_no_change BEFORE UPDATE OR DELETE ON audit_records
  FOR EACH ROW EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_records_no_truncate BEFORE TRUNCATE ON audit_records
  FOR EACH STATEMENT EXECUTE FUNCTION audit_append_only();
CREATE TRIGGER audit_manifests_no_change BEFORE UPDATE OR DELETE ON audit_export_manifests
  FOR EACH ROW EXECUTE FUNCTION audit_append_only();
```

Erasing old records at the end of the retention period (15) is done by a separate owner role that drops the trigger
for that job only, and that job is itself recorded as a `config.change` on `audit-config`.

## Table (SQLite)

```sql
CREATE TABLE IF NOT EXISTS audit_records (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')), actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service', 'system')),
  subject_id TEXT, resource_type TEXT NOT NULL, resource_id TEXT, purpose_id TEXT, request_id TEXT,
  source_address TEXT, at TEXT NOT NULL, rights_request_id TEXT,
  details TEXT,                                                     -- details: JSON of the other optional fields (dataClasses too)
  CHECK ((actor_type = 'system') = (actor_id = 'unattributed')),
  CHECK (actor_id <> 'anonymous' OR actor_type = 'user')
);
-- Run on every start: a dropped or edited trigger is put back as written here.
DROP TRIGGER IF EXISTS audit_records_no_update;
CREATE INDEX IF NOT EXISTS audit_by_rights_request ON audit_records (rights_request_id);
-- Existing table: ALTER TABLE audit_records ADD COLUMN rights_request_id TEXT;
CREATE TRIGGER audit_records_no_update BEFORE UPDATE ON audit_records
  BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;
DROP TRIGGER IF EXISTS audit_records_no_delete;
CREATE TRIGGER audit_records_no_delete BEFORE DELETE ON audit_records
  BEGIN SELECT RAISE(ABORT, 'audit records are append-only'); END;
```

SQLite has no roles: run the `DROP TRIGGER IF EXISTS` / `CREATE TRIGGER` pairs on every start, so a trigger that was
dropped or changed is re-created. The application's own connection can still drop a
trigger, so on SQLite the triggers stop mistakes, not an attacker with the app's access; ship records to a separate
store (16) for that.

## Not in this utility (host-tested)

- Hooking every write, read, list, export, job, import and script path (T01–T04 end to end), and the
  `dataInventory`-to-event map with its CI grep (T05).
- Proof that no route lets a client create, change or delete audit records (T13 end to end): there must be no such
  route at all; reading the trail is limited to the roles in 15.
- The trusted-proxy setup behind `clientAddressResolver` (T11 end to end, see 12).
- There is no switch to turn audit writing off. If a test build adds one, using it must write a `config.change` on
  `audit-config`, which alerts (T06).

## Other stacks

Port `audit.mjs` and every test in `audit.test.mjs`, keeping each T-ID in the test name, and keep `EVENT_TYPES` in
sync with conventions.md.
