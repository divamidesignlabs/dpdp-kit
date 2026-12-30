# Export utility (control 19 Provide Downloadable Data)

Reference implementation of [`controls/19-downloadable-data.md`](../../controls/19-downloadable-data.md): the s.11
access summary ("download my data"). Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `export.mjs` | `buildAccessSummary` (the three parts, contact and manifest), cell neutralising, `toSheets` / `toCsv` / `renderJson`, the download flow `createAccessExport`, in-memory link and file stores |
| `export.d.mts` | TypeScript types for `export.mjs`: no `allowJs` and no hand-written types needed |
| `export.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real 13 recorder, 07 guard and 27 registers |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/export/export.test.mjs`

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/export/export.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/export/export.mjs`. If the deploy does not check out
submodules, copy the code files into the project and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/export.js (or .ts)
import { createAccessExport, toHttp } from "../../../dpdp-kit/skill/utilities/export/export.mjs";
import { identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, auditContext, clockSource,
         alertSink, dataInventory, purposeRegister, recipientRegister, disclosureLog, contactSource } from "./bindings.js";
import { storeReaders } from "./export-readers.js";          // one per dataInventory store, see "Store readers"

export const exportBuilder = createAccessExport(
  { identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
    dataInventory, purposeRegister, recipientRegister, disclosureLog, contactSource, storeReaders },
  { purposeId: "rights-requests" },                          // D1 scope, D3 render, D4 delivery, D6 registerDown: see below
);

app.post("/api/me/data-export", async (req, res) => {        // no id in path, query or body (R01)
  try {
    const { actorId, actorType, requestId, sourceAddress } = auditContext.fromRequest(req);   // 13: from the session
    // R03: the step-up. Either your verifier reads a recent step-up from the session (06), or the route passes what
    // the person just typed (password, code) as proof; it reaches identityVerifier and is never stored.
    const out = await exportBuilder.exportMine({ actorId, actorType, requestId, sourceAddress, stepUpAt: req.session.stepUpAt },
      { proof: req.body?.stepUp });
    res.status(out.status).set(out.headers).send(out.body);  // 200 file, or 202 { token, expiresAt } for D4 links
  } catch (error) {
    const { status, body } = toHttp(error);                  // 401, 404, 429, 503, 500
    res.status(status).set("Cache-Control", "no-store").json(body);
  }
});
```

What `exportMine(session, { proof? })` does, in order: `authorizationGuard.require` (self) → `rateLimiter.consume` →
`identityVerifier.verify({ subjectId: actorId, strength: "step-up", session, proof? })` →
`requestRegister.open({ type: "access", subjectId, channel }, ctx, { verified: { method: "step-up", ref } })` →
Parts 1–3 → render → `auditRecorder.write(data.export, { onFailure: "closed" })` → `requestRegister.close(id,
"fulfilled")`. Anything that fails after the row is open sets it `on_hold`, writes `data.export` with outcome
`failure`, deletes any stored file and rethrows. The desk route (31) calls `exportFor(session, subjectId, requestId, { proof? })`:
it updates that row to `in_progress` instead of opening one, and skips the endpoint rate limit (see
`../requests/README.md`, "Routing").

Anyone signed in downloading their own data is self-service, staff included: 31 counts a request as the person's own
when `ctx.actorId === subjectId`, whatever the actor type, so the step-up verifies the row.

**Errors from 31 pass through.** A refusal from the register (4xx: a closed row, an unknown channel, an unverified
routed row) is the reply, with its own status and code. Only a failure of the register itself (no status, or 5xx) is
the D6 "register down" case below.

| Binding | Called as |
|---|---|
| `authorizationGuard` | `require({ id: actorId, type: actorType }, "personal-data:export", subjectId, { requestId, sourceAddress })`. The 07 guard fits as it is. Add the permission to the catalogue with `self: true` and grant it to the desk role: `"personal-data:export": { self: true, purposeId: "rights-requests" }` |
| `rateLimiter` | `consume("rights-request", actorId)` returns `{ allowed, retryAfterSeconds? }`; `allowed: false`, or a thrown error with `status: 429`, refuses with 429 (12) |
| `identityVerifier` | `verify({ subjectId: actorId, strength: "step-up", session, proof? })` returns `{ verified, subjectId?, method?, ref? }` (06). `proof` is what the route passed to `exportMine` / `exportFor`. The export goes ahead only when `verified` is true for that actor; neither the session nor the proof is stored |
| `requestRegister` | 31's `createRequestRegister` fits as it is. `open({ type: "access", subjectId, channel }, ctx, { verified: { method: "step-up", ref } })` returns the `requestId`: the step-up just made is the D4 check for an access request, so the row is verified; `update(id, { status }, ctx)` with `in_progress` / `on_hold`; `close(id, "fulfilled", {}, ctx)`. `ctx` is `{ actorId, actorType, requestId?, sourceAddress? }` on every call, so the register's own events name the real actor. A routed row must already be verified by 31 |
| `auditRecorder` | `write(event, { onFailure: "closed" })`. The 13 recorder with its defaults fits as it is |
| `dataInventory`, `purposeRegister`, `recipientRegister` | `list()`, `get(id)`, `get(id)` and `version`: `loadRegisters(...)` (27) as it is |
| `disclosureLog` | `forSubject(subjectId)` returns the shared `DisclosureRow` (`../shared-bindings.d.mts`): `{ subjectId, recipientId, purposeId, dataClasses, at, lawfulRequest?, suppressed? }` (04). The same object serves 18 |
| `contactSource` | `current()` returns `{ role, name, email, phone?, address?, isDpo }` (20); only those fields are copied. No `email`: the file is refused (r.9) |
| `clockSource` | `now()` returns a `Date` |
| `alertSink` | `raise("request-register-gap", { exportId, routedRequestId })`, only with `registerDown: "backfill"` |

`options.channel` (default `"self-service"`) is the 31 channel of a self-service row. It must be one of 31's D3
intake channels: `"self-service"` is in 31's default `INTAKE_CHANNELS`; if you set 31's `channels` yourself, keep it
there, or 31 refuses the row with 400 `unknown_channel`.

`options.purposeId` is the purposeRegister id the export runs under (the rights-request purpose); it must be in the
register, and it is the `purposeId` of every `data.export` event. Each `data.export` carries `rightsRequestId` (and
`resourceId`) = the 31 row it serves; its `requestId` is the HTTP request ID from `auditContext` (13).

## What goes in the file

`buildAccessSummary(deps, subjectId, options)` returns `{ personalData, processing, sharedWith, contact, manifest }`:

- **Part 1** (`personalData`): for each store in `dataInventory.list()` with a purpose in the D1 scope, the reader is
  called with the inventory's fields for that store minus secret names and `excludeFields[store]`. A secret name is
  one whose column part (after the last `.`), split into words (`passwordHash` → `password_hash`), contains a word of
  `SECRET_FIELD_PATTERN`: password, passwd, passphrase, pwd, hash, salt, otp, token, secret, api key, totp, mfa,
  recovery code, nonce, cookie, session id/token/key/secret (`isSecretField`). So `sessions.created_at` and
  `passport_number` are exported, `sessions.token` is not. Keys with such names inside a JSON value (an object, or
  JSON stored as text) are removed too. Only the allowed keys are copied out of what the reader returns; anything else
  in the row is dropped. A store with no reader refuses the file.
- **Sealed values** in the kit's own format (`v1:<base64url>`, 18's correction history and pending values) are
  withheld, also when they sit inside a JSON column (18's pending `changes`): the file shows `{ "withheld": "reviewer-only" }`
  in their place and `manifest.withheld` names each `store.field`. 18 R11
  keeps that history for reviewers, so 19 neither decrypts nor exports it. To leave those columns out entirely, list
  them in `excludeFields`.
- **Part 2** (`processing`): one row per data class and purpose, with purpose text, ground, kind, operations and the
  row's `retentionClass`.
- **Part 3** (`sharedWith`): `disclosureLog.forSubject` rows for this subject only, minus `lawfulRequest` (s.11(2))
  and `suppressed` (r.23(2)), grouped per recipient with name, role and country from `recipientRegister`. A recipient
  missing from the register refuses the file: s.11(1)(b) needs its identity. Omitted rows leave no count or hint.
- **Manifest**: export id, time, scope, register versions, stores and fields included, row counts, `withheld`. Its `exportId` is
  the audit event's `exportManifestId`; keep `result.manifest` with the register row (31). `rowCount` in the event is
  the number of Part 1 records; `subjectIds` is `[subjectId]`.

**Refusals (500, the row goes `on_hold`):** a value that looks like ciphertext (binary, or 40+ unbroken base64
characters; replace with `ciphertextCheck`, or `false` to turn off; the kit's sealed `v1:` values are withheld, above), an unknown record status, no contact, a store
with no reader, an unregistered recipient, and the date-only rule below. Error messages name the store and field,
never the value.

**Conditional rules.** These depend on fields a stack may not have, and never break the builder when absent:
- **Date-only fields (R13, T10):** off unless you pass `dateOnlyFields: { "<store>": ["dateOfBirth"] }`. Then the value
  must be `YYYY-MM-DD` text and is written unchanged; a `Date` refuses the file, because a driver that turned a DATE
  into local midnight has already shifted it. A listed field the store does not have is ignored.
- **Restricted records (R10, T08):** a reader returns `{ data, status }` with `status` one of `RECORD_STATUSES`; no
  status means `active`. A stack with no soft delete or hold simply never returns one. **17's placeholders:** when 17
  restricts a class it may leave a placeholder in a required column (an empty name, `restricted-<id>@erased.invalid`).
  Return such a record with `status: "restricted"` and leave the placeholder out of `data`, so the file never shows it
  as the person's current data; the real values, if still held, belong in the restricted record.

## Store readers

One function per `dataInventory` store: `(subjectId, fields, ctx) => [{ data, status? }]`. It selects **only** `fields`, for
this person only, through the normal data layer so encrypted fields come back decrypted (R11). D2: return what this
person supplied, including about dependants; never what others supplied about them.

```js
// server/src/dpdp/export-readers.js
const ident = (f) => `"${f.replace(/"/g, '""')}"`;            // field names come from the register, quoted anyway
export const storeReaders = {
  "postgres-main": async (subjectId, fields) => {
    const { rows } = await pool.query(`SELECT ${fields.map(ident).join(", ")}, deleted_at FROM users WHERE id = $1`, [subjectId]);
    return rows.map(({ deleted_at, ...data }) => ({ data: decryptFields(data), status: deleted_at ? "soft_deleted" : "active" }));
  },
};
```

**05's sealed high-risk fields** (the `fieldCipher`, `../minimise/README.md`) are the person's own data: open them in
the reader, or 19 withholds them as reviewer-only like 18's history. The third argument is the reader context
`{ actorId, actorType, requestId?, sourceAddress?, purposeId, rightsRequestId }` (`ReaderContext`): the actor, 19's
rights purpose and the 31 row. List that purpose in 05's `rightsPurposeIds`; each open writes its own `data.read`
naming the row. 18's sealed history sits in other fields and is still withheld.

```js
storeReaders["postgres-main"] = async (subjectId, fields, ctx) => {
  const { rows } = await pool.query(`SELECT ${fields.map(ident).join(", ")} FROM users WHERE id = $1`, [subjectId]);
  const sealed = fieldCipher.highRiskFields("postgres-main").filter((f) => fields.includes(f));
  return Promise.all(rows.map(async (row) => ({ data: sealed.length && ctx?.rightsRequestId
    ? await fieldCipher.open(ctx, { store: "postgres-main", subjectId, purposeId: ctx.purposeId,
        rightsRequestId: ctx.rightsRequestId, resourceType: "access-request" }, row, sealed)
    : row })));                                               // no 31 row (D6 back-fill): left sealed, so withheld
};
```

**A store with many tables** (one SQLite file, one schema): list its fields in the inventory as `table.column`, and use
`multiTableReader`. Every table needs its person column, or `null` for a table not keyed by person (read for nobody);
a field naming an unmapped table refuses the file, so a new table is never left out silently.

```js
import { multiTableReader } from "../../../dpdp-kit/skill/utilities/export/export.mjs";
storeReaders["app-sqlite"] = multiTableReader({
  tables: { users: "id", orders: "user_id", sessions: "user_id", notice_versions: null },
  // table and columns are checked identifiers; quote them anyway
  select: (table, columns, subjectColumn, subjectId) =>
    db.prepare(`SELECT ${columns.map((c) => `"${c}"`).join(", ")} FROM "${table}" WHERE "${subjectColumn}" = ?`).all(subjectId),
  status: (table, row) => "active",                          // or read a deleted_at column you also select
});
```

**Keep the reader in step with `dataInventory`.** Every schema change touches three lists: the inventory's
`table.column` fields, the reader's `tables` map (the person column per table, the "SUBJECT_COLUMN" map hosts keep),
and `excludeFields`. A new table in the inventory with no entry in `tables` refuses the file (above), so add it in the
same change; a new column is exported as soon as the inventory lists it, so decide then whether it belongs in
`excludeFields`. Find a table's store with 27's `storeForTable(dataInventory, table)`.

**06's secrets never go in the file.** 06 stores sealed TOTP seeds and hashed recovery codes and reset tokens (the
`mfa_factor.data` and `mfa_token` columns of its tables). Their column names (`data`, `key`) do not match
`SECRET_FIELD_PATTERN`; the sealed seed would be withheld and keys such as `secret` or `codeHash` dropped, but the
recovery-code hashes sit under `codes`, which no rule catches. List `mfa_factor.data` and the `mfa_token` columns in
`excludeFields` for that store (or keep `mfa_token` out of the export's scope): the file may say that a factor exists,
its kind and dates, never a seed or a code hash.

PostgreSQL: make DATE columns come back as text: `import pg from "pg"; pg.types.setTypeParser(1082, (v) => v);`.
SQLite stores dates as text already; keep them that way.

## Format (D3)

The default renderer is JSON (`renderJson`), machine-readable; this is control 19's D3 default too. For a spreadsheet pass `render`: `toSheets(summary)` gives one
sheet per part plus the contact, as rows of text with every formula start already neutralised (R12), ready for your
xlsx writer. `toCsv(rows)` writes one sheet as RFC 4180 CSV with a UTF-8 BOM. JSON keeps raw values (no spreadsheet
runs it). A renderer returns `{ bytes, contentType, extension }`.

```js
import { toSheets } from "../../../dpdp-kit/skill/utilities/export/export.mjs";
const render = async (summary) => ({ bytes: await yourXlsxWriter(toSheets(summary)), extension: "xlsx",
  contentType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" });
```

## Delivery (D4) and register outage (D6)

**Sync** (default): `{ status: 200, headers, body }` with `Cache-Control: no-store` and a file name built from the
export id only.

**Link** (`delivery: "link"`, `linkTtlMinutes` 1–1440, default 60, plus `linkStore` and `fileStore`): returns `202 {
token, expiresAt }`. The token is 32 random bytes (base64url); only its SHA-256 is stored and it holds no personal
data. `redeem(session, token)` works once, only for the person it was made for, before expiry; reuse, another person,
expiry and a malformed token all get the same 404, and a found link's file is deleted. Run `purgeExpired()` on a schedule. Put the token in the URL path or a POST
body, and keep it out of access logs.

| Link store method | PostgreSQL |
|---|---|
| `insert(link)` | `INSERT INTO export_links (token_hash, export_id, subject_id, expires_at) VALUES ($1, $2, $3, $4)` |
| `take(tokenHash)` | `DELETE FROM export_links WHERE token_hash = $1 RETURNING *` (atomic: single use) |
| `takeExpired(at)` | `DELETE FROM export_links WHERE expires_at <= $1 RETURNING *` |

```sql
CREATE TABLE export_links (                     -- PostgreSQL
  token_hash TEXT PRIMARY KEY, export_id TEXT NOT NULL, subject_id TEXT NOT NULL, expires_at TEXT NOT NULL
);
CREATE INDEX export_links_expiry ON export_links (expires_at);

CREATE TABLE IF NOT EXISTS export_links (       -- SQLite
  token_hash TEXT PRIMARY KEY, export_id TEXT NOT NULL, subject_id TEXT NOT NULL, expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS export_links_expiry ON export_links (expires_at);
```

SQLite 3.35+ supports the same `DELETE ... RETURNING`. With better-sqlite3 (synchronous), each method is one
statement, so no `BEGIN` is needed; if the connection is shared with code that uses manual `BEGIN IMMEDIATE`
transactions, put these calls through the same queue (see `../consent/README.md`, "SQLite").

`fileStore` (`put`, `get`, `delete` by export id) is yours: private storage, encrypted at rest (see 42), never public
(see 44). `createMemoryLinkStore()` and `createMemoryFileStore()` are for tests.

**D6:** `registerDown: "refuse"` (default) answers 503 `register_unavailable` before anything is read.
`"backfill"` builds the file, raises `request-register-gap` with the export id, returns `backfill: true` and writes
the audit event with `resourceId: null`; your job back-fills the row from the alert and that event.

## TypeScript

`export.d.mts` gives full types; `DisclosureRow` and `DisclosureLog` are the shared ones of `../shared-bindings.d.mts`
(copy that file beside this folder when copying the utility). The real `loadRegisters`, `createAuthorizationGuard` and `createAuditRecorder` results
fit the bindings with no cast. Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `export.mjs` or `export.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/export/export.d.mts
node -e 'import("./skill/utilities/export/export.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/export/export.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

For the wiring check, compile a scratch `.mts` that passes `loadRegisters(...)`, the 07 guard and the 13 recorder into
`createAccessExport` (as `../integration.check.mts` does for the other utilities) with the same `tsc` flags.

## Other stacks

Port `export.mjs` and every test in `export.test.mjs`, keeping each T-ID in the test name.

Not included: the screen with the contact (T11), the xlsx writer, file storage and its encryption, the back-fill job
for D6, and the desk's intake (31).
