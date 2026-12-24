# Consent adapters

`src/consent-store.js` stores records through this interface. Write one adapter per database.

| Method | Must do |
|---|---|
| `transaction(work)` | Run `work(tx)` in one database transaction. **Serialise chain writers** before reading the last row: `BEGIN IMMEDIATE` in SQLite, `SELECT pg_advisory_xact_lock(hashtext('consent_records'))` in PostgreSQL, `SELECT ... FOR UPDATE` on a one-row chain-head table elsewhere. Roll back if `work` throws. |
| `lastRow(tx)` | Newest row by insertion order, inside the transaction. |
| `insert(tx, row)` | `INSERT` only. Return the row with its `id`. |
| `latest(subjectId, purposeId, channel?)` | Newest row for that item. Without `channel`, newest row for the purpose on any channel. |
| `history(subjectId)` | All rows for the person, oldest first. |
| `allRows()` | All rows, insertion order, for `verifyChain`. Stream or page for large tables. |

Store `at` exactly as given (an ISO-8601 string). Converting it to a database timestamp and back can change its
text and break the hash.

## Prove your adapter

```js
// test/my-adapter.test.js in the host project
import { runAdapterContract } from "../dpdp-kit/skill/utilities/consent/test/adapter-contract.js";
import { createMyPostgresAdapter } from "../src/dpdp/consent-adapter.js";

runAdapterContract("postgres adapter", async () => createMyPostgresAdapter(await freshTestDatabase()));
```

The contract checks order, `latest`, rollback on failure, chain verification and concurrent appends.
