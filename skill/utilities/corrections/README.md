# Corrections utility (control 18 Allow User Corrections)

Reference implementation of [`controls/18-allow-user-corrections.md`](../../controls/18-allow-user-corrections.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `corrections.mjs` | Field rules checked against `dataInventory`, `submit()`, `review()`, `history()`, `propagate()`, in-memory `correctionStore` |
| `corrections.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `corrections.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real audit, access and registers utilities |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/corrections/corrections.test.mjs`

## What it does

| Call | Who | What happens |
|---|---|---|
| `submit(session, body, ctx?)` | The person, or staff for them (D7) | Guard check (07). Only fields in `correctionFieldRules`, each value validated (R09). Sign-in details need `identityVerifier` at `contact-change` (D3). Staff acting for the person (D7) always get a 31 row on the `assisted` channel, and pass the proof they collected as `ctx.proof`: `requestRegister.verify(requestId, proof, ctx)` checks the person at the `assisted` strength on that row before anything changes (the proof is never stored; a failed check leaves the row open and unverified, retry with `ctx.rightsRequestId`). **Direct** fields: value, every inventory copy, history and `data.update` in one transaction, then recipients and a `correction.done` notice. **Review** fields: one rights request (opened here unless 31 passed `rightsRequestId`), stored encrypted, `correction.received` receipt. Nothing is refused because the app cannot edit a field (R04) |
| `review(session, requestId, body)` | Reviewer role | Never the requester or the person; D4 fields wait for a second, different reviewer (R10). A decline needs a reason code from `DECLINE_REASONS` (R03). Approved values, history, pending status and `data.update` commit together; then `requestRegister.close` (with `{ reasonCode, basis }` for a refusal or partial answer), recipients, the outcome notice with the contact, and D5 evidence to `erasureQueue` |
| `history(session, subjectId)` | Reviewer role | Decrypted entries. A value that fails to decrypt comes back as `UNREADABLE` and raises `correction-history-undecryptable`: never as empty (R11) |
| `propagate(subjectId, fields, { requestId, batchId })` | Retry job | Sends the correction again to every recipient that received the fields' classes (D8). Use it for rows recorded with `status: "failed"`, passing their `requestId` and `batchId`: each recipient gets the same `noticeId` as before, so a repeat is idempotent |

A value of `null` or `""` is refused with `empty_value`: removing data is an erasure request (17), not a correction.
Direct edits the person makes herself are ordinary profile updates: they open no register row and use no
`rights-request` count. A staff-assisted direct edit opens one row, verified by 31, and closes it `fulfilled`.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/corrections/corrections.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/corrections/corrections.mjs`. If the deploy does not
check out submodules, copy the code files into the project and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/corrections.js (or .ts)
import { createCorrections, loadFieldRules, toHttp } from "../../../dpdp-kit/skill/utilities/corrections/corrections.mjs";
import { auditRecorder, auditContext, authorizationGuard, registers, requestRegister, notifier, contactSource, clockSource,
         secretStore, alertSink, rateLimiter, processorNotifier, identityVerifier, erasureQueue, disclosureLog } from "./bindings.js";
import { correctionStore } from "./correction-store.js";     // your database, see "Adapter" below
import { fieldRules } from "./correction-field-rules.js";      // D1, D2, D4, D5, D6 per field

const correctionFieldRules = loadFieldRules(fieldRules, registers.dataInventory);   // throws at start-up on a gap
export const corrections = createCorrections({
  correctionFieldRules, correctionStore, authorizationGuard, auditRecorder, requestRegister, notifier, contactSource,
  clockSource, secretStore, alertSink, rateLimiter, recipientRegister: registers.recipientRegister, disclosureLog,
  processorNotifier, identityVerifier, erasureQueue,
}, { purposeId: "rights-requests", evidenceClassId: "correction.evidence" });

const send = (res, fn) => fn.then(({ status, body }) => res.status(status).json(body),
  (error) => { const { status, body } = toHttp(error); res.status(status).json(body); });
const sessionOf = (req, subjectId) => {
  const { actorId, actorType, requestId, sourceAddress } = auditContext.fromRequest(req);   // 13
  return { actorId, actorType, subjectId, requestId, sourceAddress };
};

app.post("/api/me/corrections", (req, res) => send(res, corrections.submit(sessionOf(req, req.session.actorId), req.body)));
app.post("/api/staff/people/:id/corrections", (req, res) =>       // D7: proof is what staff checked; 31 verifies it, never stores it
  send(res, corrections.submit(sessionOf(req, req.params.id), req.body.correction, { proof: req.body.identityProof })));
app.post("/api/staff/corrections/:requestId/review", (req, res) =>
  send(res, corrections.review(sessionOf(req), req.params.requestId, req.body)));
```

`subjectId` comes from the session for the person's own route, and from the URL only on the staff route, where the
guard decides whether that staff member may act for that person (on behalf, 07). The body's `subjectId`, if any, is
never read. Route every other write to a correctable field through `submit` too, or remove it (R09).

When 31 is the intake point, pass its row: `submit(session, body, { rightsRequestId, channel })`. The utility then
uses that row and never opens another.

### Field rules

One entry per field `dataInventory` lists, keyed by the field name there. `loadFieldRules` refuses a field the
inventory does not list, and an inventory field with no rule (route it to review, D2).

```js
export const fieldRules = {
  displayName: { classId: "profile.name", route: "direct", keyId: "corrections-key-1", validate: (v) => String(v).trim() },
  email: { classId: "contact.email", route: "review", signIn: true, keyId: "corrections-key-1",
    validate: (v) => { if (!/^[^@\s]+@[^@\s]+$/.test(v)) throw new Error("bad email"); return String(v).toLowerCase(); } },
  grade: { classId: "learning.grade", route: "review", editable: false, reviewersNeeded: 2, sourceOwner: "exams team",
    keyId: "corrections-key-1", validate: (v) => (/^[A-F]$/.test(v) ? v : undefined) },
  dateOfBirth: { classId: "identity.dob", route: "review", evidence: true, keyId: "corrections-key-1",
    validate: (v) => (/^\d{4}-\d{2}-\d{2}$/.test(v) ? v : undefined) },
};
```

A field that is direct cannot be `editable: false`, need two reviewers or need evidence. A copy of a field in another
store is listed in the inventory under the same field name; your adapter maps it to the real column.

### Catalogue entries (07)

```js
"correction:request": { self: true, event: null },          // the person on their own record; staff need a role
"correction:review": { event: null },                       // data.update by this utility, request.* by the register
"correction:history": { event: "data.read", purposeId: "rights-requests" },   // the guard audits each on-behalf read
```

Give `correction:review` and `correction:history` to a reviewer role only, and `correction:request` to roles that
may act for a person (D7).

### Bindings

| Binding | Called as |
|---|---|
| `authorizationGuard` | `require({ id, type }, "correction:request" \| "correction:review" \| "correction:history", subjectId?, { requestId, sourceAddress, purposeId })`. The access utility's guard (07) fits as it is |
| `auditRecorder` | `write(tx, event)` inside the correction transaction. The 13 recorder with its defaults fits as it is. It writes `data.update` only (`changedFields` names only, `purposeId` from `options.purposeId`, and for a change made under a rights request `rightsRequestId` = the 31 row; `requestId` stays the HTTP request ID); `request.open`, `request.update` and `request.close` are written by the register (31) |
| `requestRegister` | 31's `createRequestRegister` fits as it is: `open({ type: "correction", subjectId, channel }, ctx)`, `verify(requestId, proof, ctx)` (D7, on the `assisted` channel), `update(requestId, { status: "in_progress" }, ctx)`, `close(requestId, outcome, details, ctx)`. `ctx` is the actor (`actorId`, `actorType`, `requestId`, `sourceAddress`) on every call; `details` is `{ reasonCode, basis: "s.12(2)" }` for `refused` and `partly_fulfilled`, `{}` otherwise |
| `rateLimiter` | `consume("rights-request", subjectId)` before `open` returns `{ allowed, retryAfterSeconds? }`; `allowed: false`, or a thrown error with status 429, gives 429 (numbers: 12) |
| `identityVerifier` | `verify({ subjectId, strength: "contact-change", proof: { field, value, requestId, sourceAddress } })` for D3 returns `{ verified, subjectId?, method?, ref? }`; the change goes ahead only when `verified` is true for this `subjectId`. D7 (`assisted`) is run by 31's register, not here |
| `notifier` | `send(subjectId, templateId, data)`. Templates in `TEMPLATES`; `data` has `reference`, `fields`, `outcome`, `declined` (`field`, `reasonCode`, `note`) and `contact` |
| `contactSource` | `current()` returns `{ role, name, email, phone?, address?, isDpo }` (20); copied into every notice as `contact` (r.9) |
| `secretStore` | `read(keyId)` for each rule's `keyId`: at least 32 bytes (`keyBytes`), never in the database (26) |
| `recipientRegister` | `get(id)`, `list({ dataClasses })` (27). Needed for D8 "all" |
| `disclosureLog` (optional) | `forSubject(subjectId)` returns rows with `recipientId` and `classIds` (04): narrows D8 to recipients that received this person's data |
| `processorNotifier` | `correct(recipientId, { subjectId, classIds, fields, requestId, noticeId })` returns `{ confirmed, ref? }`; `confirmed: false` is recorded as failed and alerts, a throw means a transport error. Your notifier sends the current values of `fields` from your store; this utility never passes values to it. `noticeId` makes a repeat idempotent |
| `erasureQueue` | `request({ subjectId, classIds: [evidenceClassId], trigger: "purpose_end" })` for D5 uploads once decided (17). No `requestId`: the correction request is already closed, and 17 must not close it again |
| `alertSink` | `raise("correction-propagation-failed", { requestId, recipientId, noticeId, reason })` (`not_confirmed`, `send_failed`, `unknown_recipient`), `raise("correction-history-undecryptable", { entryId, keyId, requestId })` |
| `clockSource` | `now()` returns a `Date` |

| Option | Default | Decision |
|---|---|---|
| `purposeId` | required | The `purposeRegister` id rights requests are handled under |
| `allowAssisted` | `true` | D7 |
| `historyValues` | `"encrypted"` | D6. `"none"` stores field names and times only. Pending values are always encrypted: they are needed to apply the change |
| `propagateTo` | `"all"` | D8. `"internal"` writes every inventory copy and tells no recipient |
| `evidenceClassId` | none | D5. Required when a rule has `evidence: true` |

## Transactions

Each apply runs in one `correctionStore.transaction`: read the old value, write each inventory copy, append history,
then `auditRecorder.write(tx, ...)` and update the pending row. Any failure rolls back all of it (R11). The register,
recipients and notices come after the commit. A store the transaction cannot reach (a search index, a warehouse)
gets an outbox row from `writeValue` inside the transaction, and a worker applies it.

**PostgreSQL:** `BEGIN`; `getPending(requestId, tx)` is `SELECT ... FOR UPDATE`, so two reviewers cannot both count
as the first; `COMMIT` or `ROLLBACK`. The audit table must be in the same database for `write(tx, ...)` to join it.

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous and `db.transaction()` cannot take an
async function. Open it yourself with `BEGIN IMMEDIATE`, and put **every** statement on the shared connection,
reads included, through one queue (the audit adapter's too), as in `../consent/README.md` "Adapter". Methods called
with `tx` run inside `transaction` and must not queue again.

## Adapter

`createMemoryCorrectionStore()` is the readable reference.

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN`; run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `readValue(tx, subjectId, field)` | `SELECT <column> FROM <system of record> WHERE id = $1` (map `field` to the column) |
| `writeValue(tx, { store, subjectId, field, value })` | `UPDATE <store table> SET <column> = $2 WHERE id = $1`, or `INSERT INTO correction_outbox` for a store outside this database |
| `insertPending(tx, row)` | `INSERT INTO correction_requests (...) VALUES (...)` |
| `getPending(requestId, tx?)` | `SELECT * FROM correction_requests WHERE request_id = $1` (`FOR UPDATE` when `tx` is given) |
| `updatePending(tx, requestId, changes)` | `UPDATE correction_requests SET reviews = $2, status = $3, decided_at = $4 WHERE request_id = $1` (only these columns) |
| `appendHistory(tx, entry)` | `INSERT INTO correction_history (...) VALUES (...)` |
| `history(subjectId)` | `SELECT * FROM correction_history WHERE subject_id = $1 ORDER BY id` |
| `recordPropagation(row)` | `INSERT INTO correction_propagations (...) VALUES (...)` |

Store `at` as text exactly as given: it is part of each value's encryption context, and a changed `at` makes the
value unreadable.

```sql
CREATE TABLE correction_requests (
  request_id TEXT PRIMARY KEY, subject_id TEXT NOT NULL, requester_id TEXT NOT NULL, requester_type TEXT NOT NULL,
  reason TEXT, evidence_refs JSONB NOT NULL DEFAULT '[]', reviewers_needed SMALLINT NOT NULL CHECK (reviewers_needed IN (1, 2)),
  changes JSONB NOT NULL,                     -- [{ field, kind, keyId, value }], value encrypted
  reviews JSONB NOT NULL DEFAULT '[]',
  status TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'partly_applied', 'declined')),
  at TEXT NOT NULL, decided_at TEXT
);

CREATE TABLE correction_history (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  request_id TEXT, subject_id TEXT NOT NULL, field TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('correct', 'complete', 'update')),
  old_value TEXT, new_value TEXT, key_id TEXT,  -- encrypted values (D6) and the secretStore key name
  reason TEXT, requester_id TEXT NOT NULL, requester_type TEXT NOT NULL, reviewer_ids JSONB NOT NULL, at TEXT NOT NULL
);
CREATE INDEX correction_history_subject ON correction_history (subject_id, id);

CREATE TABLE correction_propagations (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, request_id TEXT, batch_id TEXT NOT NULL, notice_id TEXT NOT NULL,
  subject_id TEXT NOT NULL, recipient_id TEXT NOT NULL, fields JSONB NOT NULL, status TEXT NOT NULL CHECK (status IN ('confirmed', 'failed')),
  ref TEXT, at TEXT NOT NULL
);

-- History is append-only (R11, T13). Replace app_rw with the application's role; reviewers read through the app.
REVOKE ALL ON correction_history FROM PUBLIC;
GRANT SELECT, INSERT ON correction_history TO app_rw;
CREATE FUNCTION correction_history_append_only() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'correction_history is append-only'; END $$;
CREATE TRIGGER correction_history_no_change BEFORE UPDATE OR DELETE ON correction_history
  FOR EACH ROW EXECUTE FUNCTION correction_history_append_only();
CREATE TRIGGER correction_history_no_truncate BEFORE TRUNCATE ON correction_history
  FOR EACH STATEMENT EXECUTE FUNCTION correction_history_append_only();
```

SQLite: use `BEFORE UPDATE` and `BEFORE DELETE` triggers that `RAISE(ABORT, ...)` on `correction_history`.

## Keys (D6)

Each rule's `keyId` names a secret of at least 32 bytes (`openssl rand -hex 32`) in the secret manager behind
`secretStore` (26). Values are AES-256-GCM with a key derived by HKDF, and bound to the person, field, request and
time, so a value copied to another row does not decrypt. Keep a key for as long as history it encrypted is kept;
to rotate, add a new key ID for new rules and keep the old one readable. A missing or wrong key shows `UNREADABLE`
and alerts.

## TypeScript

`corrections.d.mts` gives full types; no `allowJs` is needed. The store adapter is generic over your transaction
type: `const correctionStore: CorrectionStore<MyTx> = { ... }`. Requires `"moduleResolution": "node16"`,
`"nodenext"` or `"bundler"`.

After changing `corrections.mjs` or `corrections.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/corrections/corrections.d.mts
node -e 'import("./skill/utilities/corrections/corrections.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/corrections/corrections.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

The real `createAuditRecorder(...)`, `createAuthorizationGuard(...)`, `loadRegisters(...).dataInventory` and
`.recipientRegister`, and `createSecretStore(...)` pass into `loadFieldRules` and `createCorrections` with no cast;
check that with a strict `.mts` file that wires them, compiled with the same `tsc` flags.

## Other stacks

Port `corrections.mjs` and every test in `corrections.test.mjs`, keeping each T-ID in the test name.

Not included: the screens, the identity step-up itself (06), the published request page (31), and each store's real
field write (your adapter's `writeValue`).
