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
submodules, copy the three code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/consent.js (or .ts)
import { createConsentStore, createConsentCapture, toHttp } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md:
import { clockSource, secretStore, alertSink, auditRecorder, noticeRegistry, purposeRegister,
         authorizationGuard, subjectProfile } from "./dpdp/bindings.js";
import { consentAdapter } from "./dpdp/consent-adapter.js";       // your database, see "Adapter" below

const consentStore = createConsentStore({ adapter: consentAdapter, secretStore, alertSink, clockSource });
const { capture } = createConsentCapture({
  consentStore, noticeRegistry, purposeRegister, authorizationGuard, auditRecorder, clockSource, subjectProfile,
});

app.post("/api/consents", async (req, res) => {
  try {
    const { status, body } = await capture(req.session, req.body);   // session from the server, never the body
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
| `purposeRegister` | `list({ ground: "consent" })` returns `[{ id, channels? }]` (one item per purpose and channel, D1) |
| `authorizationGuard` | `require(actorId, "consent:write", subjectId)`: throws, with a `status`, when refused |
| `auditRecorder` | `write(tx, event)`: inside the same transaction as the consent rows |
| `subjectProfile` (optional) | `get(subjectId)` returns `{ isChild?, guardedAdult? }`: turns on the guardian check |

The session passed to `capture` holds `subjectId`, `actorId`, `actorType`, `language`, and the `shownNoticeVersion`
and `shownNoticeHash` the server recorded when it showed the notice.

Schedule the tamper check daily and after every restore (D2):

```js
const anchoredHead = await anchorStore.latest();                 // the head you copied out last time, if any
const result = await consentStore.verifyChain({ anchoredHead });  // alerts on a changed row or a missing anchored row
if (result.ok) await anchorStore.append(result.head);            // write-once bucket or external log
```

The links alone cannot show that the newest rows were deleted; comparing with `anchoredHead` does.

`hasConsent(subjectId, purposeId)` without a channel reads only the per-purpose record (channel `"any"`, D1 per
purpose, or a purpose with no channel such as partner sharing). Pass the channel for per-channel items: an email
grant never allows an SMS.

## TypeScript

`consent.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createConsentStore, type ConsentAdapter, type ConsentRow } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";
const adapter: ConsentAdapter<MyTx> = { /* six methods, see below */ };
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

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
async function. Open the transaction yourself, and queue callers so two transactions never interleave on the one
connection:

```js
let queue = Promise.resolve();
transaction(work) {
  const run = queue.then(async () => {
    db.exec("BEGIN IMMEDIATE");                       // write lock: serialises chain writers
    try { const out = await work(db); db.exec("COMMIT"); return out; }
    catch (e) { db.exec("ROLLBACK"); throw e; }
  });
  queue = run.catch(() => {});
  return run;
},
```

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
