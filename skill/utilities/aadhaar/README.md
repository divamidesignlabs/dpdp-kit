# Aadhaar utility (control 39 Aadhaar Handling)

Reference implementation of [`controls/39-aadhaar-handling.md`](../../controls/39-aadhaar-handling.md): refuse
Aadhaar unless D1 and a purpose with a recorded legal basis allow it, keep a full number only in the vault (sealed by
05's `fieldCipher`), show and log it masked, refuse biometric data, check uploaded images are masked, and let only
the D4 service role reveal a number, with a `data.read` record. Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `aadhaar.mjs` | `createAadhaarHandling` (`collect`, `acceptOffline`, `reveal`, `checkDocument`, `storeEraser`), number helpers (`isAadhaarNumber`, `last4`, `maskAadhaar`, `verhoeffValid`), `findAadhaar`, `assertNoAadhaar`, `redactAadhaar`, `withAadhaarRedaction`, `checkDocument`, `createMemoryVaultAdapter`, `toHttp` |
| `aadhaar.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `aadhaar.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real 27 registers, 13 recorder (default options), 26 secret store, 05 field cipher, 07 guard, 08 redaction filter and 28 scanner |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/aadhaar/aadhaar.test.mjs`

**What this utility does not decide.** Who may lawfully collect, keep or verify Aadhaar is set by the Aadhaar Act 2016,
its regulations and UIDAI, and the control leaves it to the legal owner (D1). Each purpose's legal basis is an input
(`legalBasis`); a `"TBD — legal owner"` value makes the handler `provisional`, raises `aadhaar-basis-undecided` at
start-up, and refuses collection for that purpose (403 `aadhaar_basis_undecided`) until it is decided. The same holds
for the vault key: the utility cannot see an HSM, so `keyProtection` is the host's statement, and `"TBD — counsel"`
refuses storing (503 `vault_key_unconfirmed`, alert `aadhaar-vault-key-unconfirmed`).

## What it does

| Call | Rule | What it guarantees |
|---|---|---|
| `createAadhaarHandling(deps, options)` | R01, R02, R04, R09 | Refuses to start on a bad D1-D4 combination; with D1 "no Aadhaar" and the class still in the registers; with a purpose that lists the Aadhaar class but has no `legalBasis` entry, or a `legalBasis` purpose that does not list it; with only Aadhaar in `identityDocuments` and no law cited in `aadhaarMandatoryBy` (a TBD is not a citation); and for D2 vault, unless `dataInventory` lists the class only in the vault store, the vault store holds only that class, `fieldCipher` treats it as high-risk (05 D3), and `keyProtection` is `"hsm-fips-140-2-level-3"` (or TBD, provisional). `"software"` refuses to start |
| `collect(ctx, { subjectId, purposeId, number })` | R01, R03, R04, R11, R12 | 403 under D1 "none" (`aadhaar_not_collected`) or "offline" (`aadhaar_number_refused`); 403 for a purpose without a decided legal basis; 400 unless 12 digits, first 2-9, Verhoeff valid; any other key 400, a biometric key 422. D2 "none": returns `{ referenceKey: null, last4, masked }` and keeps nothing. D2 "vault": seals with `fieldCipher.seal` before the vault transaction, inserts, then writes `data.create` with `onFailure: "closed"`; no record, the row is deleted again and 503. Returns `{ referenceKey, last4, masked }`, never the number |
| `acceptOffline(ctx, { subjectId, purposeId, method, verificationRef, last4? })` | R01, R03, R11 | D1 offline verification (`masked-xml`, `qr`, `digilocker`): returns only those fields plus `verifiedAt`, for the host to keep. A reference holding a full number (checksum or not) is 422; biometric keys 422; anything else 400 |
| `reveal(ctx, { referenceKey, purposeId })` | R08 | D4 "nobody": 403. Only `actorType: "service"` (no screen reveals a number), then `authorizationGuard.require(actor, "aadhaar:reveal", null, ctx)`, then the vault read in its own transaction, then `fieldCipher.open`, which writes `data.read` with the purpose and `dataClasses` before returning (audit store down: 503, no value). Missing and restricted references are the same 404 |
| `checkDocument({ ocrText })` (also on the handler) | R07 | D3 "masked": 422 `document_not_masked` when the OCR text of the stored image shows any Aadhaar-shaped number (checksum or not); 400 with no OCR text. D3 "none": 403, nothing kept |
| `storeEraser` | (see 17) | 17's `storeErasers` entry for the vault store: `restrict` hides the person's rows from `reveal`, `erase` deletes them, `holds` searches again. Other classes are ignored |
| `maskAadhaar(numberOrLast4)`, `last4(number)` | R05 | `XXXX XXXX 1234`, the only display form; 400 for anything else |
| `withAadhaarRedaction(redactionFilter)` | R06 | 08's `createRedactionFilter` (the kit's one filter) already masks every Aadhaar-shaped number (checksum or not) as `[aadhaar]`, keys starting `aadhaar` and 12-digit number leaves. This thin wrapper adds biometric keys, and gives the same masking to a project filter that is not 08's |
| `findAadhaar(value, { checksum? })`, `assertNoAadhaar(value)` | R03, R06 | Hits `{ kind: "aadhaar" \| "biometric", where }` (a JSON path, never the value) in a log line, URL, analytics event or outbound payload; `assertNoAadhaar` throws 422. Default `checksum: true` counts Verhoeff-valid numbers only, like 28's scanner |
| `isAadhaarNumber`, `verhoeffValid` | R10, R12 | The same shape and check digit as 28's `scanText`: the test compares both on 3000 numbers |

Errors carry an HTTP status and a code; messages never carry a number, and `toHttp(error)` masks one if a host error
does. Audit records and alerts carry ids only.

**What stays the host's job:** removing Aadhaar fields where D1 is "no Aadhaar" (with 17 for existing data); the
identity screen that offers `identityDocuments()` (R02); OCR and the masking of images itself (R07: this utility checks
the result); keeping the vault in its own database with its own credentials and the key in an HSM (R04, examine);
using only `last4` in responses and screens (R05, with 05's `partial`); routing every log, trace and error through
the wrapped filter and `assertNoAadhaar` on outbound payloads and analytics (R06); 28's scan of non-production data
(R10). Do not give 19's export a reader on the vault store: the person's download shows the last 4 digits.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/aadhaar/aadhaar.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/aadhaar/aadhaar.mjs`.

```ts
// server/src/dpdp/aadhaar.ts
import { createAadhaarHandling, withAadhaarRedaction, maskAadhaar, toHttp } from "../../../dpdp-kit/skill/utilities/aadhaar/aadhaar.mjs";
import { createRedactionFilter } from "../../../dpdp-kit/skill/utilities/ids/ids.mjs";
import { db, vaultAdapter, registers, fieldCipher, authorizationGuard, auditRecorder, auditContext, alertSink, clockSource,
  secretStore } from "./bindings.js";

export const aadhaar = createAadhaarHandling(
  { adapter: vaultAdapter, fieldCipher, authorizationGuard, auditRecorder, alertSink, clockSource,
    purposeRegister: registers.purposeRegister, dataInventory: registers.dataInventory },
  { need: "number", storage: "vault", documents: "masked", reveal: "service-role",          // D1-D4 as recorded
    legalBasis: { "kyc-check": "TBD — legal owner" },                                       // refused until decided
    identityDocuments: ["aadhaar", "passport", "voter-id", "driving-licence"],
    keyProtection: "hsm-fips-140-2-level-3" });                                             // R04: the security lead's statement
export const redactionFilter = withAadhaarRedaction(createRedactionFilter({ secretStore }));  // 08's one filter + biometric keys: give it to 13, 14, 15, 16 and the logger
if (aadhaar.provisional) console.warn("aadhaar provisional:", aadhaar.provisionalReasons.join(", "));

type Req = { body: unknown };
type Reply = { status: number; body: unknown };

// POST /api/me/aadhaar: the person and actor come from the server session, never the body.
export async function postAadhaar(req: Req): Promise<Reply> {
  try {
    const ctx = auditContext.fromRequest(req);
    const number = typeof req.body === "object" && req.body !== null && "number" in req.body ? String(req.body.number) : "";
    const saved = await aadhaar.collect(ctx, { subjectId: ctx.actorId, purposeId: "kyc-check", number });   // seals before BEGIN
    db.prepare("UPDATE users SET aadhaar_ref = ?, aadhaar_last4 = ? WHERE id = ?").run(saved.referenceKey, saved.last4, ctx.actorId);
    return { status: 201, body: { aadhaar: saved.masked } };                                // XXXX XXXX 1234
  } catch (e) { return toHttp(e); }
}

// GET /api/me: the screen shows the masked form only.
export function showAadhaar(last4: string | null): string | null { return last4 ? maskAadhaar(last4) : null; }

// The KYC job (D4 service role) that must send the number to the authority named in the legal basis.
export async function revealForKyc(referenceKey: string): Promise<string> {
  const { number } = await aadhaar.reveal(auditContext.forJob("kyc-svc"), { referenceKey, purposeId: "kyc-check" });
  return number;                                                                            // use, send, drop: never log it
}
```

The vault row and the `users` update are two stores, so they are two steps: if the `UPDATE` fails, the vault row is
orphaned (no reference points to it). Run `storeEraser.erase(subjectId, "identity.aadhaar")` before a retry, or
reconcile orphans in a job.

**Registers (27).** The vault is its own store with only the Aadhaar class, and the main table holds a different class
for the reference key and last 4:

```yaml
- { class: identity.aadhaar, store: { name: aadhaar-vault, country: IN, region: ap-south-1, encrypted: true },
    fields: [aadhaarNumber], purposeIds: [kyc-check], ... }
- { class: identity.aadhaar-ref, store: { name: main, ... }, fields: [aadhaarRef, aadhaarLast4], purposeIds: [kyc-check], ... }
```

**05:** `createFieldCipher(..., { highRiskClasses: { "identity.aadhaar": "aadhaar-vault-key" } })`, with the key in
`secretStore` (26, `kind: "encryption-key"`, `minBytes: 32`). **07:** add `"aadhaar:reveal": { event: null }` to the
catalogue (05's `open` writes the one `data.read`) and grant it to the KYC service account's role only.
**17:** `storeErasers: { "aadhaar-vault": aadhaar.storeEraser }`.

### Bindings

| Binding | Used for |
|---|---|
| `adapter` (`aadhaarVault`) | The vault store (below). Needed for D2 vault |
| `fieldCipher` | 05: `seal` before the vault transaction, `open` after its read (writes the `data.read`) |
| `authorizationGuard` | 07: `require(actor, "aadhaar:reveal", null, ctx)` before the vault read. Needed for D4 service-role |
| `auditRecorder` | 13: `write(event, { onFailure: "closed" })`, the `data.create` after the vault insert |
| `purposeRegister`, `dataInventory` | `loadRegisters(...)` (27), as they are |
| `redactionFilter` | Not a dependency: 08's filter masks Aadhaar numbers; `withAadhaarRedaction` wraps it (or yours) for biometric keys |
| `alertSink` | `aadhaar-basis-undecided` `{ purposeIds }`, `aadhaar-vault-key-unconfirmed`, `aadhaar-vault-row-unrecorded` `{ resourceId }` |
| `clockSource` | `createdAt`, `verifiedAt` |

## Transactions

Inside `adapter.transaction` the utility calls only the vault adapter (rule 9). `fieldCipher.seal` (which reads
`secretStore`) runs before; the guard runs before the read; `fieldCipher.open` and the `data.create` record run after
commit. The vault is a separate database, so 13's table is never inside its transaction: the record is written after
the insert with `onFailure: "closed"`, and if it fails the row is deleted again (alert if that fails too).

- **better-sqlite3** (a separate database file for the vault): synchronous; open `BEGIN IMMEDIATE` yourself, and put
  every statement on the vault connection through one queue, as `createMemoryVaultAdapter` does. Never call another
  binding inside `work`.
- **PostgreSQL** (a separate database or cluster, its own role): take one client from the vault pool, `BEGIN` ...
  `COMMIT`, release.

## Vault adapter

`createMemoryVaultAdapter()` is the readable reference. Every method except `transaction` runs inside it with `tx`;
the memory adapter throws when called outside it, and rolls back a failed transaction.

| Method | SQL |
|---|---|
| `transaction(work)` | `BEGIN` (SQLite: `BEGIN IMMEDIATE`); run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `insert(tx, row)` | `INSERT INTO aadhaar_vault (reference_key, subject_id, purpose_id, sealed, created_at, restricted) VALUES ($1, $2, $3, $4, $5, false)` |
| `get(tx, referenceKey)` | `SELECT * FROM aadhaar_vault WHERE reference_key = $1` |
| `deleteRef(tx, referenceKey)` | `DELETE FROM aadhaar_vault WHERE reference_key = $1` |
| `restrictSubject(tx, subjectId)` | `UPDATE aadhaar_vault SET restricted = true WHERE subject_id = $1` |
| `deleteSubject(tx, subjectId)` | `DELETE FROM aadhaar_vault WHERE subject_id = $1` |
| `countSubject(tx, subjectId)` | `SELECT count(*) FROM aadhaar_vault WHERE subject_id = $1` |

PostgreSQL (in the vault database; the app's main role has no grant on it):

```sql
CREATE TABLE aadhaar_vault (
  reference_key uuid PRIMARY KEY,
  subject_id    text NOT NULL,
  purpose_id    text NOT NULL,
  sealed        text NOT NULL CHECK (sealed LIKE 'v1:%'),   -- 05's sealed format, never the number
  created_at    timestamptz NOT NULL,
  restricted    boolean NOT NULL DEFAULT false
);
CREATE INDEX aadhaar_vault_subject ON aadhaar_vault (subject_id);
-- main database: only the reference and last 4
ALTER TABLE users ADD COLUMN aadhaar_ref uuid, ADD COLUMN aadhaar_last4 char(4) CHECK (aadhaar_last4 ~ '^[0-9]{4}$');
```

SQLite (a separate file, for example `vault.db`):

```sql
CREATE TABLE aadhaar_vault (
  reference_key TEXT PRIMARY KEY,
  subject_id    TEXT NOT NULL,
  purpose_id    TEXT NOT NULL,
  sealed        TEXT NOT NULL CHECK (sealed LIKE 'v1:%'),
  created_at    TEXT NOT NULL,
  restricted    INTEGER NOT NULL DEFAULT 0 CHECK (restricted IN (0, 1))
);
CREATE INDEX aadhaar_vault_subject ON aadhaar_vault (subject_id);
-- main database
ALTER TABLE users ADD COLUMN aadhaar_ref TEXT;
ALTER TABLE users ADD COLUMN aadhaar_last4 TEXT CHECK (aadhaar_last4 GLOB '[0-9][0-9][0-9][0-9]');
```

Map `restricted` back to a boolean.

## TypeScript

`aadhaar.d.mts` gives full types; no `allowJs` is needed. The real `loadRegisters`, `createAuditRecorder`,
`createFieldCipher`, `createAuthorizationGuard` and `createRedactionFilter` results pass in with no cast, and
`storeEraser` fits 17's `StoreEraser`. Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `aadhaar.mjs` or `aadhaar.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/aadhaar/aadhaar.d.mts
node -e 'import("./skill/utilities/aadhaar/aadhaar.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/aadhaar/aadhaar.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `aadhaar.mjs` and every test in `aadhaar.test.mjs`, keeping the T-IDs. Keep the Verhoeff tables and the number
shape identical to 28's scanner, and seal with 05's `v1:` format.
