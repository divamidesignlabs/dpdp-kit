# Consent utility (control 02 Capture Consent)

Reference implementation of [`controls/02-capture-consent.md`](../../controls/02-capture-consent.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `consent.mjs` | Record specification, keyed hash chain, `consentStore`, in-memory adapter, server-side `capture()` |
| `consent.d.mts` | TypeScript types for `consent.mjs`: no `allowJs` and no hand-written types needed |
| `consent.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/consent/consent.test.mjs`

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/consent/consent.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/consent/consent.mjs`. Importing makes the running app
depend on the `dpdp-kit` submodule being present wherever it is built and deployed. If the deploy does not check out
submodules, copy the three code files into the project instead (with `../shared-bindings.d.mts` beside the folder, for
`GuardianVerification`), and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/consent.js (or .ts)
import { createConsentStore, createConsentCapture, toHttp } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md:
import { clockSource, secretStore, alertSink, auditRecorder, auditContext, noticeRegistry, purposeRegister,
         authorizationGuard, subjectProfile } from "./bindings.js";
import { consentAdapter } from "./consent-adapter.js";       // your database, see "Adapter" below

const consentStore = createConsentStore({ adapter: consentAdapter, secretStore, alertSink, clockSource });
const { capture } = createConsentCapture({
  consentStore, noticeRegistry, purposeRegister, authorizationGuard, auditRecorder, clockSource, subjectProfile,
});

app.post("/api/consents", async (req, res) => {
  try {
    const { requestId, sourceAddress } = auditContext.fromRequest(req);   // 13: links the audit records to the request
    const { status, body } = await capture({ ...req.session, requestId, sourceAddress }, req.body);   // never the body
    res.status(status).json(body);
  } catch (error) {
    const { status, body } = toHttp(error);                          // 409, 400, 403, 404 or 500
    res.status(status).json(body);
  }
});
```

| Binding | Called as |
|---|---|
| `secretStore` | `read("consent-ledger-hmac-key")`: at least 32 random bytes (a Buffer, or 64 hex characters), never stored in the database |
| `alertSink` | `raise("consent-ledger-tampered", details)` |
| `clockSource` | `now()` returns a `Date` |
| `noticeRegistry` | `current(language)` returns `{ version, hash, language }` (control 01) |
| `purposeRegister` | `list({ ground: "consent" })` returns `[{ id, channels? }]`, or a promise of it (one item per purpose and channel, D1). `loadRegisters(...).purposeRegister` (27) fits as it is |
| `authorizationGuard` | `require(actorId, "consent:write", subjectId, { requestId, sourceAddress })`: throws, with a `status`, when refused. The access utility's guard (07) fits as it is |
| `auditRecorder` | `write(tx, event)`: inside the same transaction as the consent rows. The 13 recorder with its defaults fits as it is (`AuditWriter`) |
| `subjectProfile` (optional) | `get(subjectId)` returns `{ isChild?, guardedAdult? }`: turns on the guardian check |

**Guardian consent (R18, see 32).** For a child or guarded adult, run `guardianVerifier.verify(ctx, { subjectId, method,
proof? })` (32's `createGuardian(...).guardianVerifier`) first and pass its result as `capture(session, body, { guardian
})`; never build it from the request. Capture stores only the four guardian fields, and refuses with 403
`guardian_mismatch` unless the result's `guardianSubjectId` is the session's `actorId` **and** its `subjectId` is the
session's `subjectId`: a parent verified for one child cannot reuse that result for another. The shape is
`GuardianVerification` in `shared-bindings.d.mts`. The parent needs a role that grants `consent:write` on another
person's record; 32's link check is what limits it to their own dependants.

The session passed to `capture` holds `subjectId`, `actorId`, `actorType`, `language`, and the `shownNoticeVersion`
and `shownNoticeHash` the server recorded when it showed the notice. Add `requestId` and `sourceAddress` from
`auditContext.fromRequest(req)`: they are copied into every `consent.grant` / `consent.deny` record and the guard check.

Schedule the tamper check daily, at start-up and after every restore (D2):

```js
import { verifyAndAnchor } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";
const result = await verifyAndAnchor(consentStore, anchorStore);   // alerts on a changed row or a missing anchored row
```

`verifyAndAnchor` checks the chain against the last anchored head and saves the new head only if the check passed.
The links alone cannot show that the newest rows were deleted; comparing with the anchored head does.

`anchorStore` is yours to bind. It has two methods, `latest()` and `append(head)`, and must live where the
application cannot overwrite it:

| Environment | Anchor store |
|---|---|
| Production | A write-once bucket (object lock / retention mode) or an external append-only log |
| Development | An append-only local file, git-ignored. It shows the idea but is on the same host, so it proves nothing |
| Tests | `createMemoryAnchorStore()` from `consent.mjs` |

Run the check from a scheduler outside the web process too (cron, a scheduled job), so a stopped app does not stop
the check.

`hasConsent(subjectId, purposeId)` without a channel reads only the per-purpose record (channel `"any"`, D1 per
purpose, or a purpose with no channel such as partner sharing). Pass the channel for per-channel items: an email
grant never allows an SMS.

## The ledger key

| Where | How |
|---|---|
| Create | `openssl rand -hex 32` (32 random bytes as 64 hex characters). One key per environment |
| Production | In the secret manager behind `secretStore` (control 26). Refuse to start when it is missing or shorter than 32 bytes: use `keyBytes(key) < 32`, the same rule as the utility |
| Development | Generate one per developer into a git-ignored file or environment variable. Never share or commit it |
| Tests | A fixed test-only key in the test code is fine: it protects nothing real |
| Rotation | The chain is checked with one key, so rotating it breaks every existing row's check. Keep the key for as long as the records are kept (D3). To rotate anyway, add a `key_id` column, store it with each row and pick the key per row in `verifyChain`; this utility does not do that yet. In `secretInventory` (26) record it as `rotationDays: null` with `noRotationReason`, so the rotation check does not alert on it |

Never store the key in the database: that would let anyone who edits rows recompute the chain.

## TypeScript

`consent.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createConsentStore, type ConsentAdapter, type ConsentRow } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";
const adapter: ConsentAdapter<MyTx> = { /* six methods, see below */ };
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `consent.mjs` or `consent.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/consent/consent.d.mts
node -e 'import("./skill/utilities/consent/consent.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/consent/consent.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryAdapter()` in `consent.mjs` is the readable reference. A database adapter implements the same six
methods:

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN`; `SELECT pg_advisory_xact_lock(hashtext('consent_records'))`; run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `lastRow(tx)` | `SELECT * FROM consent_records ORDER BY id DESC LIMIT 1` |
| `insert(tx, row)` | `INSERT INTO consent_records (...) VALUES (...) RETURNING id` |
| `latest(subjectId, purposeId, channel?)` | `... WHERE subject_id = $1 AND purpose_id = $2 [AND channel = $3] ORDER BY id DESC LIMIT 1` |
| `history(subjectId)` | `... WHERE subject_id = $1 ORDER BY id` |
| `allRows()` | `SELECT * FROM consent_records ORDER BY id` (page it for large tables) |

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous, and `db.transaction()` cannot take an
async function. Open the transaction yourself, and put **every** adapter call, reads included, through one queue.
Otherwise a read on the shared connection can see another caller's rows before they are committed, or rolled back:

```js
let queue = Promise.resolve();
const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };

const adapter = {
  transaction: (work) => queued(async () => {
    db.exec("BEGIN IMMEDIATE");                       // write lock: serialises chain writers
    try { const out = await work(db); db.exec("COMMIT"); return out; }
    catch (e) { db.exec("ROLLBACK"); throw e; }
  }),
  lastRow: async () => fromRow(db.prepare("SELECT * FROM consent_records ORDER BY id DESC LIMIT 1").get()),  // inside tx
  latest: (s, p, ch) => queued(async () => fromRow(/* SELECT ... */)),
  history: (s) => queued(async () => /* SELECT ... */ []),
  allRows: () => queued(async () => /* SELECT ... */ []),
  // insert(tx, row): runs inside transaction(), so it is already queued
};
```

`lastRow` and `insert` are only called inside `transaction`, so they must **not** queue again (that would wait for
itself). Map rows back exactly as they were hashed: SQLite stores `proxy` as `0`/`1`, so `fromRow` must turn it back
into `true`/`false`, or every check fails with `reason: "hash"`.

Store `at` exactly as given, as text: turning it into a database timestamp and back can change it and break the
hash.

## Table (PostgreSQL)

Append-only by grants **and** by trigger (R10). Replace `app_rw` with the role the application connects as.

```sql
CREATE TABLE consent_records (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject_id TEXT NOT NULL, purpose_id TEXT NOT NULL, channel TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('granted', 'denied', 'withdrawn', 'expired')),
  notice_version TEXT NOT NULL, notice_hash TEXT NOT NULL, language TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('direct', 'consentManager')), consent_manager_id TEXT,
  proxy BOOLEAN NOT NULL, actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  guardian_subject_id TEXT, verification_method TEXT, verification_ref TEXT, verified_by TEXT,
  at TEXT NOT NULL, prev_hash TEXT NOT NULL, row_hash TEXT NOT NULL UNIQUE,
  CHECK (source <> 'consentManager' OR consent_manager_id IS NOT NULL)
);
CREATE INDEX consent_latest ON consent_records (subject_id, purpose_id, channel, id DESC);

REVOKE ALL ON consent_records FROM PUBLIC;
GRANT SELECT, INSERT ON consent_records TO app_rw;

CREATE FUNCTION consent_records_append_only() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'consent_records is append-only'; END $$;
CREATE TRIGGER consent_records_no_change BEFORE UPDATE OR DELETE ON consent_records
  FOR EACH ROW EXECUTE FUNCTION consent_records_append_only();
CREATE TRIGGER consent_records_no_truncate BEFORE TRUNCATE ON consent_records
  FOR EACH STATEMENT EXECUTE FUNCTION consent_records_append_only();
```

SQLite has no roles: use `BEFORE UPDATE` and `BEFORE DELETE` triggers that `RAISE(ABORT, ...)`, and re-create them
on every start. The application's own connection can still drop a trigger; the keyed chain and the anchor are what
detect that, so on SQLite T11 can only show the triggers refuse ordinary UPDATE and DELETE.

## Other stacks

Port `consent.mjs` and every test in `consent.test.mjs`, keeping each T-ID in the test name. Keep the
`HASHED_FIELDS` order and the canonical form (`JSON.stringify` of the values in that order, `null` when missing), so
chains stay verifiable across languages.

Not included: Consent Manager intake (D7, R20). Build it from the control file; store `source: "consentManager"` and
`consentManagerId` through the same `consentStore.append`.
