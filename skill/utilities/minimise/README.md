# Minimise utility (control 05 Remove Unnecessary Fields)

Reference implementation of [`controls/05-remove-unnecessary-fields.md`](../../controls/05-remove-unnecessary-fields.md):
field lists for every write, response, outbound payload and stored snapshot, checked against the registers, and
field-level encryption of the D3 high-risk classes in the kit's sealed `v1:` format. Plain JavaScript, no
dependencies, Node 18 or later. It stores nothing and opens no transaction.

| File | What it is |
|---|---|
| `minimise.mjs` | `loadFieldLists` (the `fieldAllowList`: `bind`, `shape`, `check`), `inventoryGaps`, `createFieldCipher` (the `fieldCipher`: `seal`, `open`, `findPlaintext`, `checkKeys`), `queueRemovedClass`, `toHttp` |
| `minimise.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `minimise.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real 27 registers, 13 recorder (default options), 26 secret store and 17 retention schedule |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/minimise/minimise.test.mjs`

## What it does

| Call | Rule | What it guarantees |
|---|---|---|
| `loadFieldLists(spec, { dataInventory, purposeRegister, recipientRegister?, retentionSchedule? })` | R01, R02, R05, R09, R15 | Refuses to start if a list names a field that is not in `dataInventory` for its store, a field whose inventory row does not list the list's purpose, a "non-personal" field that is in the inventory, an outbound list whose recipient is not in `recipientRegister`, not allowed for the purpose or not agreed for a class it sends, or a snapshot list with a class that has no `retentionSchedule` entry |
| `fieldAllowList.bind(name, body)` | R06, R07 (D6) | Reads API names, returns inventory names. Only the listed fields come back. Any other key (`role`, `status`, `__proto__`) is a 400 `unknown_fields` and nothing is returned, so nothing is changed. A non-object body is 400 `bad_body`. Missing `required` fields are 400 `missing_fields`; every other field is optional |
| `fieldAllowList.shape(name, record)` | R08, R09, R10, R15 | Reads inventory names, returns API names. A response, payload or snapshot built from the list, never from the record: a new column changes nothing. `partial` fields carry only their last n characters. A sealed value is refused (open it first, or leave it out) |
| `fieldAllowList.check(name, payload)` | R19 | `{ ok, extra }` for the CI test, on API names: `ok` is false when the payload has a key the list does not |
| `fieldAllowList.schemaKeys(name)` / `.checkSchema(name, schema)` | R07 | The list's API names, to build 10's `validateInput` schema from (one list, not two); `checkSchema` returns `{ ok, missing, extra }`: listed fields the schema lacks (10 would refuse them first) and schema keys the list lacks. Run it in CI for every write list |
| `inventoryGaps(dataInventory, columns, nonPersonal?)` | R01, R18 | Schema columns that are neither inventoried nor declared non-personal: a non-empty result fails the release review |
| `fieldCipher.seal({ store, subjectId }, record)` | R13 (D3, D4) | Every high-risk field sealed (AES-256-GCM, key from `secretStore`), bound to its store, field and person |
| `fieldCipher.open(ctx, ref, record, fields)` | R13, R14 | Opens only the named high-risk fields, only for a purpose on their inventory row (or a rights-desk purpose with a `rightsRequestId`). Writes one `data.read` with `dataClasses` and `onFailure: "closed"` **before** returning: no record, no plaintext (503). A value that does not decrypt alerts and throws, never comes back empty. A plaintext high-risk value alerts and throws (backfill not done) |
| `fieldCipher.findPlaintext(store, rows)` | R13 | `{ index, field }` for high-risk values that are not sealed: the backfill list and the T13 database check |
| `fieldCipher.checkKeys()` | R13 | Start-up: every current and previous key exists and has at least 32 bytes (counted in bytes: hex decoded, UTF-8 otherwise) |
| `queueRemovedClass({ fieldAllowList, erasureQueue }, classId, subjectIds, { requestId? })` | R16 | 409 while any list still carries the class; otherwise one `erasureQueue.request({ subjectId, classIds: [classId], trigger: "field_removed" })` per person |

Errors carry an HTTP status and field **names** only (`error.fields`), never values (R12); `toHttp(error)` maps them.

**Inventory names and API names.** `dataInventory` names fields as the store does (`users.display_name` under 27 D2);
requests and responses use API names (`displayName`). A list entry may map one to the other:
`{ "field": "users.display_name", "as": "displayName" }`. A bare name is both. `bind` reads the API names from the body
and returns the inventory names (what `fieldCipher.seal` and your SQL use); `shape` reads inventory names from the
record and returns API names; `check`, `required`, `partial`, `schemaKeys` and error `fields` use API names.

**05 and 10 both refuse unknown fields.** Run 10's `validateInput(body, schema)` first (types, sizes, no nested
objects), then 05's `bind` (necessity, and the inventory names). Build the schema from `fieldAllowList.schemaKeys(name)`
so the two never drift, and put `checkSchema` in CI for schemas written by hand.
Unknown keys that do not look like field names are counted, not echoed, because a key can itself be personal data.

**What stays the host's job:** keeping personal data out of URLs and browser storage (R11), routing log lines through
`redactionFilter` (R12), the notice list (01, R04), the D2 decisions (R03), masking outside production (28, R17), and
the network capture of forms and SDKs (T05).

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/minimise/minimise.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/minimise/minimise.mjs`.

```ts
// server/src/dpdp/minimise.ts
import { readFileSync } from "node:fs";
import { loadFieldLists, createFieldCipher, toHttp } from "../../../dpdp-kit/skill/utilities/minimise/minimise.mjs";
import { validateInput } from "../../../dpdp-kit/skill/utilities/webguard/webguard.mjs";
import { db, registers, retentionSchedule, secretStore, auditRecorder, auditContext, alertSink } from "./bindings.js";

// docs/dpdp/field-lists.json, reviewed like a register. Checked at run time: no type assertion needed.
const fieldListFile: unknown = JSON.parse(readFileSync(new URL("../../../docs/dpdp/field-lists.json", import.meta.url), "utf8"));
export const fieldAllowList = loadFieldLists(fieldListFile, { ...registers, retentionSchedule });
const taxIdSchema = Object.fromEntries(fieldAllowList.schemaKeys("kyc.submit").map((k) => [k, { type: "string" as const, maxBytes: 20 }]));
export const fieldCipher = createFieldCipher(
  { dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink },
  { highRiskClasses: { "identity.govid": "field-key-govid" },           // D3: class -> secretStore key name
    rightsPurposeIds: ["rights-requests"] });                            // 19's readers and 18 open with a rightsRequestId
await fieldCipher.checkKeys();                                           // at start-up

type Req = { body: unknown };
type Reply = { status: number; body: unknown };

// PUT /api/me/tax-id: the actor and person come from the server session, never the body.
export async function putTaxId(req: Req): Promise<Reply> {
  try {
    const ctx = auditContext.fromRequest(req);
    const bound = fieldAllowList.bind("kyc.submit", validateInput(req.body, taxIdSchema));   // 10 first, then 05 (D6)
    const row = await fieldCipher.seal({ store: "main", subjectId: ctx.actorId }, bound);   // before BEGIN
    db.transaction(() => { db.prepare("UPDATE users SET tax_id = ? WHERE id = ?").run(row.taxId, ctx.actorId); })();
    return { status: 204, body: {} };
  } catch (e) { return toHttp(e); }
}

// GET /api/kyc/:id for the KYC team (the guard, 07, has already allowed it): open only what the screen needs.
export async function getKyc(req: Req, subjectId: string): Promise<Reply> {
  try {
    const ctx = auditContext.fromRequest(req);
    const stored = db.prepare<[string], { displayName: string; taxId: string | null }>(
      "SELECT display_name AS displayName, tax_id AS taxId FROM users WHERE id = ?").get(subjectId);
    if (!stored) return { status: 404, body: { error: "not_found" } };
    const opened = await fieldCipher.open(ctx, { store: "main", subjectId, purposeId: "kyc-check", resourceType: "customer" },
      stored, ["taxId"]);                                                // after the read; never inside a transaction
    return { status: 200, body: fieldAllowList.shape("kyc.review", opened) };
  } catch (e) { return toHttp(e); }
}
```

`field-lists.json` (one entry per write, response per caller, outbound payload and snapshot):

```json
{
  "profile.update": { "kind": "write", "store": "main", "purposeId": "profile-service", "fields": ["displayName", "phone", "city"], "required": ["displayName"] },
  "kyc.submit": { "kind": "write", "store": "main", "purposeId": "kyc-check", "fields": ["taxId"], "required": ["taxId"] },
  "profile.self": { "kind": "response", "store": "main", "purposeId": "profile-service", "fields": ["displayName", "phone"], "nonPersonal": ["id"], "partial": { "phone": { "keepLast": 4 } } },
  "kyc.review": { "kind": "response", "store": "main", "purposeId": "kyc-check", "fields": ["displayName", "taxId"] },
  "kyc.bureau": { "kind": "outbound", "store": "main", "purposeId": "kyc-check", "recipientId": "kyc-bureau", "fields": ["displayName", "taxId"] },
  "profile.snapshot": { "kind": "snapshot", "store": "main", "purposeId": "profile-service", "fields": ["displayName", "city"] }
}
```

Where the inventory names fields `table.column`, map each to its API name, for example
`"fields": [{ "field": "users.display_name", "as": "displayName" }, { "field": "users.phone", "as": "phone" }]`.

A response per caller is a list per caller (`profile.self`, `profile.staff`): pick the name from the session's role,
never from the request. Lists are shallow: a JSON column is one field, so list it only if all of it is needed.

### With the other utilities

- **19 (export):** a store reader that returns a sealed value has it withheld as reviewer-only, so readers open the
  high-risk fields first with the reader context 19 passes as their third argument: `fieldCipher.open(ctx, { store,
  subjectId, purposeId: ctx.purposeId, rightsRequestId: ctx.rightsRequestId }, row, fieldCipher.highRiskFields(store)
  .filter((f) => f in row))` (`../export/README.md`, "Store readers"). Each export then has its `data.read` records.
- **18 (corrections):** pass this `fieldCipher` to `createCorrections`: a corrected high-risk value is sealed with
  `fieldCipher.seal` before the correction transaction opens (rule 9), and `correctionStore.writeValue` stores the
  sealed value (`../corrections/README.md`).
- **17 (erasure):** `queueRemovedClass` uses the conventions call; 17 applies holds and the r.8(3) minimum. A snapshot
  row stores `fieldAllowList.classesOf(name)` so 17's eraser for that store finds it per class.
- **13 (audit):** `open` writes with the default recorder (purposeId required, `dataClasses` set), so 17's
  `processingLogFromAudit` counts it as processing.

### Bindings

| Binding | Used for |
|---|---|
| `dataInventory`, `purposeRegister`, `recipientRegister` | `loadRegisters(...)` (27), as they are |
| `retentionSchedule` | `createRetentionSchedule(...)` (17), for snapshot lists |
| `secretStore` | `read(keyId)`: the D3 keys (26). Inventory them as `kind: "encryption-key"`, `minBytes: 32`, with a rotation period |
| `auditRecorder` | `write(event, { onFailure: "closed" })`: the `data.read` per open |
| `alertSink` | `field-cipher-no-high-risk` (D3 empty, `provisional`), `field-cipher-undecryptable` `{ store, field, keyIds }`, `field-cipher-plaintext` `{ store, fields }` |
| `erasureQueue` | `request(...)` with `trigger: "field_removed"` (17) |

## Transactions

The utility opens none. `seal` reads `secretStore`; `open` reads it and writes the audit trail. So both run outside
the database transaction (utilities rule 9): seal **before** `BEGIN`, open **after** the read has returned.

- **better-sqlite3:** synchronous and one queue for every statement on the shared connection. Seal first, then run the
  write in `db.transaction(...)` (or a manual `BEGIN IMMEDIATE` ... `COMMIT`). Never `await` inside it.
- **PostgreSQL:** seal first, then `BEGIN` ... `COMMIT` on a pooled client. Open after the `SELECT`, outside the
  transaction; if the read must be consistent with other rows, commit first and then open.

## Sealed format and keys (D4)

The kit's one format, shared with 18 and recognised by 19's `isSealedValue`: `v1:<base64url(iv 12 bytes | GCM tag 16
bytes | ciphertext)>`, AES-256-GCM over `JSON.stringify(value)`. The key is HKDF-SHA256 of the `secretStore` value with
info `dpdp-kit field v1` (18 uses `dpdp-kit corrections v1`: the same secret never gives the same key to both). The
additional data is `dpdp-kit field v1\n<store>\n<field>\n<subjectId>`, so a value copied to another person or column
does not decrypt. Keys never enter the database or the repo.

**Rotation:** give the class `{ keyId: "<new>", previousKeyIds: ["<old>"] }`. New values seal with the new key; old
ones still open. Re-seal old rows in a batch (open, then seal) and drop the old key once `findPlaintext` and a
re-seal run are clean. **Backfill:** `findPlaintext(store, rows)` lists the rows to seal; `open` refuses plaintext so
an unfinished backfill shows up as an alert, not as silent plaintext.

**Columns:** a sealed value is text, roughly `4/3 × (28 + length of the JSON)` + 3 characters. SQLite: `TEXT`.
PostgreSQL: `text`. Example DDL for a high-risk column and a reduced snapshot (D5):

```sql
-- SQLite
ALTER TABLE users ADD COLUMN tax_id TEXT CHECK (tax_id IS NULL OR tax_id LIKE 'v1:%');
CREATE TABLE partner_snapshots (id INTEGER PRIMARY KEY, subject_id TEXT NOT NULL, list_name TEXT NOT NULL,
  class_ids TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL);
-- PostgreSQL
ALTER TABLE users ADD COLUMN tax_id text CHECK (tax_id IS NULL OR tax_id LIKE 'v1:%');
CREATE TABLE partner_snapshots (id bigserial PRIMARY KEY, subject_id text NOT NULL, list_name text NOT NULL,
  class_ids text[] NOT NULL, data jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
```

The `CHECK` makes the database refuse plaintext in the column once the backfill is done.

## TypeScript

`minimise.d.mts` gives full types; no `allowJs` is needed. The real `loadRegisters`, `createAuditRecorder`,
`createSecretStore`, `createRetentionSchedule` and `createErasureQueue` results pass in with no cast. Requires
`"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `minimise.mjs` or `minimise.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/minimise/minimise.d.mts
node -e 'import("./skill/utilities/minimise/minimise.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/minimise/minimise.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `minimise.mjs` and every test in `minimise.test.mjs`, keeping the T-IDs. Keep the sealed format byte for byte
so 18 and 19 recognise the values.
