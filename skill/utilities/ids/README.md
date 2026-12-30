# IDs utility (control 08 Unique IDs Only)

Reference implementation of [`controls/08-unique-ids-only.md`](../../controls/08-unique-ids-only.md).
Plain JavaScript, no dependencies, Node 18 or later. It provides `actorRegistry` and `identifierIssuer` (one object),
`identityMappingStore`, a `redactionFilter`, the checkers that T10–T12 need, and a store eraser for 17.

| File | What it is |
|---|---|
| `ids.mjs` | `newPublicId`, `requireActor`, `checkIdSample`, `findPersonalData`, `checkUrl`, `createRedactionFilter`, `createActorRegistry`, `createIdentityMap`, `createIdentityEraser`, in-memory adapter |
| `ids.d.mts` | TypeScript types for `ids.mjs`: no `allowJs` and no hand-written types needed |
| `ids.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real 13 recorder, 07 guard, 09 session store, 14 hasher over 26's secret store, and 27 registers |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/ids/ids.test.mjs`

## What it does and what stays yours

| The utility | The host app |
|---|---|
| `requireActor(session)`: 401 for no actor, `0`, `-1`, `"system"`, `"anonymous"` and other special values (R06) | Calling it (or 13's `auditContext`) on every authenticated route; never reading an actor from a header or body (R12, T05, T09) |
| `register` issues a random UUIDv4 actor ID; any `id`, `actorId`, `userId`, ... in the input is refused with 400, other unknown fields too (R02, R09) | Asking 07's guard who may create staff and service accounts, before calling it |
| Login names, contact details and business codes are kept only as 14's keyed hash (`identifierHasher`), so the registry holds no personal data, and are refused while claimed, retired or soft-deleted, for the D2 period (R10) | Keeping the person's details (name, email, phone) in its own store, keyed by the issued `actorId`, encrypted where 05 says |
| `changeIdentifier` keeps the actor ID; the old value stops signing in but stays claimed (R11) | Verifying the new email or phone (06) before calling it |
| Person logins made only of generic words (`admin`, `support-desk`, `test.user1`, `qa@...`) are refused (R03, R04) | Searching the production user store for shared, seeded and vendor accounts that predate it (T03) |
| `actorForSignIn(typed)`: one login name, one account, any letter case; service identities refused and alerted; break-glass only while checked out, every sign-in alerted (R02, R03, R05) | Calling it from the sign-in route before checking the password, and answering every refusal the same way (12) |
| `checkOut` / `checkIn` of break-glass accounts: one staff holder at a time, recorded and alerted (D4) | The review of each use |
| `disableInactive(ctx)`: staff and service accounts unused for D8 days are disabled; `markUsed` on each use; sessions ended through 09 (R07) | Running it daily as a job (`auditContext.forJob("job-inactive-sweep")`); calling `markUsed` on sign-in and on each service-credential use; the access review (07) |
| Every create, change, disable and delete writes `data.create` / `data.update` / `data.delete` with `resourceType: "account"` in the same transaction: no change without its record (R08) | |
| `publicIdFor(namespace, internalKey)`: a random public ID for an existing key (a sequential integer stays inside, D1), stored and stable; 409 `restricted` for a person 17 restricted. `internalKeyFor` reverses it; a malformed, unknown or restricted ID gets exactly 07's out-of-scope answer (404, `NOT_FOUND_BODY`, the same bytes) (R14, R20) | Using only public IDs in URLs, file names, cache keys and messages; 07's object check on every access (R15, R20) |
| `displayIdFor(namespace, internalKey)`: the same public ID for output (a CSV, a list, a change history), or the literal `"restricted"` for a restricted person, never the internal key; other errors still throw | Using `publicIdFor` for decisions and `displayIdFor` for formatting |
| `recipientIdFor(recipientId, subjectId)`: a different ID per recipient in `recipientRegister` (D6) (R18) | Sending recipients only that ID |
| `whoIs(ctx, namespace, id)`: 07's guard (`identity:lookup`) first, then the lookup and its `data.read` commit together, or 503 and no answer (R19) | Granting `identity:lookup` to the D7 role only |
| `findPersonalData`, `checkUrl`, `checkIdSample` for the T10–T12 checks; hits carry the kind and place, never the value | Running them over the access log, URLs, file names, cache keys and queue of a test run |
| `createRedactionFilter`, the kit's one filter (13, 14, 15, 16 take it): 26's loaded secrets, key formats never loaded (`KEY_FORMATS`: PEM private keys, `sk_live_`/`sk_test_`/`rk_` keys, `AKIA`/`ASIA` keys), emails, Aadhaar-shaped numbers (`[aadhaar]`, 39 R06, run before the phone rule) and phone numbers out of text, then your `extraPatterns`; personal fields and keys starting `aadhaar` out of objects (an external ID token's `email`, `name`), opaque IDs kept (R16, R17) | Putting every log writer through it, and passing it to 13's `createAuditRecorder`; adding `extraPatterns` for its own identifier formats |
| `createIdentityEraser`: 17's store eraser for this store: restrict, then erase the mapping and claims; audit records are never touched (R21, R22) | Listing the store in `dataInventory` and `storeErasers` |

**Restrict on doubt.** If the identity store fails, every call is refused with 503 `store_unavailable` and
`ids-store-unavailable` is raised; nothing is half-written. If the audit store fails during a change or a lookup, the
transaction rolls back: no account change and no lookup answer without its record. A session-end failure after a
disable is alerted (`ids-session-end-failed`); the account stays disabled.

**Not provided:** the cryptographic check of the generator (T10 examines the code for `Math.random` and counters),
claims in tokens (11), password and MFA rules (06), retention of the audit trail (15).

**Why public IDs are stored, not encrypted.** R14 asks for IDs from a secure random generator. An encrypted integer is
deterministic and depends on one key forever, so `publicIdFor` stores a random UUIDv4 per key instead. Per-recipient
IDs work the same way, so erasing the rows unlinks them for good (a keyed hash could be recomputed while the key lives).

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/ids/ids.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/ids/ids.mjs`.

```ts
// server/src/dpdp/ids.ts
import { createActorRegistry, createIdentityEraser, createIdentityMap, createRedactionFilter, requireActor, toHttp }
  from "../../../dpdp-kit/skill/utilities/ids/ids.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md, all with their defaults:
import { alertSink, auditRecorder, auditContext, authorizationGuard, clockSource, registers, secretStore, sessionStore } from "./bindings.js";
import { identifierHasher } from "./attempts.js";              // 14's createIdentifierHasher: ONE object for 08, 12 and 14
import { idsAdapter } from "./ids-adapter.js";                 // your database, see "Adapter" below
type Req = Parameters<typeof auditContext.fromRequest>[0];

export const redactionFilter = createRedactionFilter({ secretStore });   // also pass it to 13's createAuditRecorder
export const actorRegistry = createActorRegistry(
  { adapter: idsAdapter, identifierHasher, auditRecorder, clockSource, alertSink, sessionStore, purposeRegister: registers.purposeRegister },
  { purposeId: "account-admin", reuse: "after-erasure", inactiveDays: 90 },          // D2, D8
);
export const identityMappingStore = createIdentityMap(
  { adapter: idsAdapter, auditRecorder, clockSource, alertSink, authorizationGuard, recipientRegister: registers.recipientRegister },
  { purposeId: "customer-support", recipientIds: "per-recipient", lookup: "role" },  // D6, D7
);
export const identityEraser = createIdentityEraser({ adapter: idsAdapter }, { classIds: ["account.identifiers"] });   // into 17's storeErasers

// Sign-up (public route): the anonymous context becomes the new account in the record.
export async function signUp(req: Req, loginName: string) {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  return actorRegistry.register(ctx, { actorType: "user", loginName });   // copy allow-listed fields only, never spread req.body
}
// Support looks up who is behind a processor's ID: the actor comes from the server session.
export async function lookup(req: Req, recipientId: string, id: string) {
  const ctx = auditContext.fromRequest(req);
  requireActor(ctx);
  try { return { status: 200, body: await identityMappingStore.whoIs(ctx, `recipient:${recipientId}`, id) }; }
  catch (e) { return toHttp(e); }
}
```

**The redaction filter's options.** `createRedactionFilter({ secretStore }, { extraPatterns, phones, fields })`:

| Option | Default | What it does |
|---|---|---|
| `extraPatterns` | `[]` | `[{ name: "employee-id", pattern: /EMP-\d{6}/ }]`: applied after every built-in rule, in order; each match becomes `[employee-id]` (the built-ins write `[email]`, `[phone]`, ...). Every match is replaced, with or without the `g` flag. A name is lowercase `a-z`, `0-9`, `-` and not a built-in name |
| `phones` | `"india"` | `"india"`: Indian mobile numbers (`+91`, `0` or no prefix, first digit 6-9). `"e164"`: also any international number written E.164 style (`+`, country code, 8 to 15 digits, single spaces or hyphens allowed), for hosts with users outside India. A number without `+` is masked only if it is an Indian mobile |
| `fields` | `PERSONAL_FIELDS` | Object keys `clean` replaces with `[redacted]` |

Key formats are built in because 26 §8 step 8 names them; a process that never loaded the key still masks it. Formats
of other vendors' keys go in `extraPatterns`.

**Errors.** Answer an `IdError` with this utility's `toHttp`: its 404 is 07's out-of-scope answer, the same bytes as
07's `toHttp` gives for an `AccessError` 404 (07's `toHttp` maps only its own errors; anything else is a 500 there). The
two `NOT_FOUND_BODY` constants are pinned to one literal type (`NotFoundBody` in `shared-bindings.d.mts`), since
utilities import nothing at run time.

In 07's catalogue give the lookup permission `event: null` (the utility writes the one `data.read`):
`"identity:lookup": { event: null, purposeId: "customer-support" }`, granted to the D7 role only.

## Where the identity tables live in `dataInventory`

One store name per physical store. If `actors`, `identifier_claims` and `public_ids` are tables in the same SQLite file
or PostgreSQL database as the rest of the app, they belong to that database's store (`main-db`), not to a store of
their own: write the mapping's columns as fields of that store and give them their own class.

```yaml
- class: account.identifiers          # 08's mapping: one class, the main database's store
  store: { name: main-db, country: IN, region: ap-south-1, encrypted: true }
  fields: [public_ids.public_id, public_ids.subject_id, identifier_claims.hash]
  deletion: restricted, then erased by 08's identity eraser (17)
```

Use a separate store name only for a separate database, file or service. The other utilities then find the tables
with 27's `storeForTable(registers.dataInventory, "public_ids")` (the store whose `table.column` fields name the
table): 28's masker takes that store name for each table (`masker.maskRow(storeForTable(inventory, table), row, { table })`),
05's `inventoryGaps` takes `{ store, field }` columns read from the schema, and 19 builds one reader per store, so the
identity tables are read with the rest of that database. 17's `storeErasers` is keyed by store name: if the mapping
shares `main-db`, compose 08's eraser with the main one (call both for `account.identifiers`), since there is one
entry per store.

## TypeScript

`ids.d.mts` gives full types; no `allowJs` is needed. `createAuditRecorder(...)`, `createAuditContext(...)` output,
07's guard, 09's `sessionStore`, 14's hasher over 26's `createSecretStore(...)`, 27's registers and 28's `scanText`
fit the binding types with no cast, and `createIdentityEraser(...)` fits 17's `StoreEraser`. Requires
`"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `ids.mjs` or `ids.d.mts`, check that the types are valid and cover every export (run from the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/ids/ids.d.mts
node -e 'import("./skill/utilities/ids/ids.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/ids/ids.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryAdapter()` in `ids.mjs` is the readable reference. Every method except `transaction` runs inside
`transaction(work)` and receives its `tx`; the memory adapter throws when called outside it. Inside a transaction the
utility calls only this adapter and `auditRecorder.write(tx, ...)`: hashing, the guard, the recipient register and
`sessionStore` are called before it opens or after it commits (rule 9). Times are ISO-8601 UTC strings.

| Method | SQL |
|---|---|
| `transaction(work)` | `BEGIN` (SQLite: `BEGIN IMMEDIATE`); run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `insertActor(tx, row)` | `INSERT INTO actors (actor_id, actor_type, kind, owner, status, status_reason, break_glass, held_by, held_since, created_at, last_used_at) VALUES (...)` |
| `actor(tx, id)` | `SELECT * FROM actors WHERE actor_id = $1` (PostgreSQL: `FOR UPDATE`) |
| `updateActor(tx, id, changes)` | `UPDATE actors SET <changed columns> WHERE actor_id = $1`; return `rowCount === 1` |
| `actors(tx, filter)` | `SELECT * FROM actors WHERE` the given `actor_type`, `status`, `kind` |
| `claim(tx, hash)` | `SELECT * FROM identifier_claims WHERE hash = $1` |
| `insertClaim(tx, row)` | `INSERT INTO identifier_claims (hash, kind, actor_id, retired_at) VALUES (...)` |
| `retireClaim(tx, hash, at)` | `UPDATE identifier_claims SET retired_at = $2 WHERE hash = $1` |
| `deleteClaim(tx, hash)` / `deleteClaimsOf(tx, actorId)` | `DELETE FROM identifier_claims WHERE hash = $1` / `WHERE actor_id = $1` |
| `countClaims(tx, actorId)` | `SELECT count(*) FROM identifier_claims WHERE actor_id = $1` |
| `byKey(tx, ns, key)` | `SELECT * FROM public_ids WHERE namespace = $1 AND internal_key = $2` |
| `byPublicId(tx, ns, id)` | `SELECT * FROM public_ids WHERE namespace = $1 AND public_id = $2` |
| `insertMapping(tx, row)` | `INSERT INTO public_ids (namespace, internal_key, public_id, subject_id, restricted) VALUES (...)` |
| `restrictMappings(tx, subjectId)` | `UPDATE public_ids SET restricted = true WHERE subject_id = $1` |
| `deleteMappings(tx, subjectId)` | `DELETE FROM public_ids WHERE subject_id = $1` |
| `countMappings(tx, subjectId)` | `SELECT count(*) FROM public_ids WHERE subject_id = $1` |

Map rows back to the camelCase fields of `ids.d.mts` (`breakGlass` and `restricted` as booleans, unset values as `null`).

**PostgreSQL** (`pg`): take one client from the pool for the transaction and pass it as `tx`:

```js
transaction: async (work) => {
  const client = await pool.connect();
  try { await client.query("BEGIN"); const out = await work(client); await client.query("COMMIT"); return out; }
  catch (e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
},
```

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous and `db.transaction()` cannot take an
async function. Open the transaction yourself and put every transaction on the shared connection (this adapter's,
13's, 09's, ...) through one queue; the methods inside `work` use `tx` (the `db`) directly and never queue again:

```js
let queue = Promise.resolve();                       // ONE queue for every statement on this connection
const idsAdapter = {
  transaction(work) {
    const run = queue.then(async () => {
      db.exec("BEGIN IMMEDIATE");
      try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
    });
    queue = run.catch(() => {});
    return run;
  },
  claim: async (tx, hash) => fromClaim(tx.prepare("SELECT * FROM identifier_claims WHERE hash = ?").get(hash)),
  // the other methods the same way, from the SQL table above
};
```

`publicIdFor` and `internalKeyFor` take `{ tx }` to run inside a transaction the host already holds on the same
connection (for example while writing the row that gets the public ID).

## Tables

PostgreSQL:

```sql
CREATE TABLE actors (
  actor_id TEXT PRIMARY KEY,                          -- random UUIDv4, never reassigned; the row is kept after erasure
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  kind TEXT CHECK (kind IN ('service', 'job', 'integration')),
  owner TEXT,                                         -- owning role of a service actor
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'deleted', 'restricted', 'erased')),
  status_reason TEXT,
  break_glass BOOLEAN NOT NULL DEFAULT false,
  held_by TEXT,
  held_since TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  last_used_at TIMESTAMPTZ,
  CHECK ((actor_type = 'service') = (kind IS NOT NULL))
);
CREATE TABLE identifier_claims (
  hash TEXT PRIMARY KEY,                              -- 14's keyed hash; never the login name, email, phone or code
  kind TEXT NOT NULL CHECK (kind IN ('loginName', 'contact', 'businessCode')),
  actor_id TEXT NOT NULL REFERENCES actors (actor_id),
  retired_at TIMESTAMPTZ                              -- still blocks reuse for the D2 period
);
CREATE INDEX identifier_claims_actor ON identifier_claims (actor_id);
CREATE TABLE public_ids (
  namespace TEXT NOT NULL,                            -- e.g. order, customer, recipient:mailer
  internal_key TEXT NOT NULL,
  public_id TEXT NOT NULL UNIQUE,
  subject_id TEXT,                                    -- the person, so 17 can restrict and erase the rows
  restricted BOOLEAN NOT NULL DEFAULT false,
  PRIMARY KEY (namespace, internal_key)
);
CREATE INDEX public_ids_subject ON public_ids (subject_id);
```

SQLite:

```sql
CREATE TABLE IF NOT EXISTS actors (
  actor_id TEXT PRIMARY KEY,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  kind TEXT CHECK (kind IN ('service', 'job', 'integration')),
  owner TEXT,
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'deleted', 'restricted', 'erased')),
  status_reason TEXT,
  break_glass INTEGER NOT NULL DEFAULT 0,
  held_by TEXT,
  held_since TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  CHECK ((actor_type = 'service') = (kind IS NOT NULL))
) STRICT;
CREATE TABLE IF NOT EXISTS identifier_claims (
  hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('loginName', 'contact', 'businessCode')),
  actor_id TEXT NOT NULL REFERENCES actors (actor_id),
  retired_at TEXT
) STRICT;
CREATE INDEX IF NOT EXISTS identifier_claims_actor ON identifier_claims (actor_id);
CREATE TABLE IF NOT EXISTS public_ids (
  namespace TEXT NOT NULL,
  internal_key TEXT NOT NULL,
  public_id TEXT NOT NULL UNIQUE,
  subject_id TEXT,
  restricted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (namespace, internal_key)
) STRICT;
CREATE INDEX IF NOT EXISTS public_ids_subject ON public_ids (subject_id);
```

Rotating 14's `identifier-hmac-key` changes every claim hash: plan it with 12 and 14, and re-hash or keep the old key
for lookups until the claims are migrated. Phone numbers: normalise to one form (E.164) before passing them in.

## Other stacks

Port `ids.mjs` and every test in `ids.test.mjs`, keeping each T-ID in the test name. The tests are the specification:
random IDs, refused caller IDs, hashed claims that outlive soft deletes, guarded and recorded lookups, and erasure that
never touches the audit trail.
