# Consent utility (control 02 Capture Consent)

Reference implementation of `controls/02-capture-consent.md`. Plain JavaScript, no dependencies, Node 18 or later.

| File | Purpose | Control |
|---|---|---|
| `src/record-spec.js` | Field names, allowed values, required fields: the one source of truth | §6 |
| `src/ledger.js` | Keyed hash chain: `computeRowHash`, `verifyChain` | D2, R14 |
| `src/consent-store.js` | `consentStore`: `append`, `appendAll`, `latest`, `hasConsent`, `history`, `verifyChain` | R10–R15 |
| `src/capture-consent.js` | Server-side capture: session identity, notice check, item check, one transaction, audit events | R01–R19 |
| `src/consent-manager-intake.js` | Grants and denials from registered Consent Managers | D7, R20 |
| `src/errors.js` | `ConsentError` with an HTTP status, `toHttp(error)` | — |
| `adapters/memory-adapter.js` | In-memory adapter for tests and as the readable reference | — |
| `adapters/sqlite-adapter.js` | SQLite adapter (`node:sqlite` or `better-sqlite3`) | — |
| `schema/postgres.sql`, `schema/sqlite.sql` | Tables that enforce append-only themselves | R10 |
| `test/` | One test per verification case a unit test can prove, plus the adapter contract test | §9 |

## Use it in a JavaScript or TypeScript project

```js
import { DatabaseSync } from "node:sqlite";
import { createConsentStore, createConsentCapture, toHttp } from "../dpdp-kit/skill/utilities/consent/src/index.js";
import { createSqliteAdapter } from "../dpdp-kit/skill/utilities/consent/adapters/sqlite-adapter.js";

// Bound helpers from .dpdp-kit/project-bindings.md
import { clockSource, secretStore, alertSink, auditRecorder, noticeRegistry, purposeRegister,
         authorizationGuard, subjectProfile } from "./dpdp/bindings.js";

const consentStore = createConsentStore({
  adapter: createSqliteAdapter(new DatabaseSync("app.db"), { applySchema: true }),
  secretStore, alertSink, clockSource,                   // HMAC key read as "consent-ledger-hmac-key"
});
const { capture } = createConsentCapture({
  consentStore, noticeRegistry, purposeRegister, authorizationGuard, auditRecorder, clockSource, subjectProfile,
});

// Express example: the session comes from the server-side session store, never from the body.
app.post("/api/consents", async (req, res) => {
  try {
    const { status, body } = await capture(req.session, req.body);
    res.status(status).json(body);
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
});
```

What each binding must provide:

| Binding | Called as | Notes |
|---|---|---|
| `secretStore` | `read("consent-ledger-hmac-key")` | At least 32 random bytes. Never stored in the database. Rotation: see below |
| `alertSink` | `raise(name, details)` | Receives `consent-ledger-tampered` |
| `clockSource` | `now()` returns a `Date` | Trusted, synchronised time |
| `noticeRegistry` | `current(language)` returns `{ version, hash, language }` | Owner 01 |
| `purposeRegister` | `list({ ground: "consent" })` returns `[{ id, channels? }]` | One item per purpose and channel (D1) |
| `authorizationGuard` | `require(actorId, "consent:write", subjectId)` | Throws (with `status`) when not allowed |
| `auditRecorder` | `write(tx, event)` | Same transaction as the consent rows |
| `subjectProfile` | `get(subjectId)` returns `{ isChild?, guardedAdult? }` | Optional; triggers the guardian check |
| `consentManagerGateway` | `verify(message)` returns `{ consentManagerId, actorId }` or `null` | Only for Consent Manager intake (D7) |

The session passed to `capture` must hold `subjectId`, `actorId`, `actorType`, `language`, and the
`shownNoticeVersion` and `shownNoticeHash` recorded by the server when it showed the notice (control 01).

## Run the checks

```bash
npm test                                         # in this folder
```

Schedule `consentStore.verifyChain()` (for example daily) and after every restore from backup. Copy the returned
`head` hash to storage the application cannot overwrite (write-once bucket or an external log): this is the
"daily external anchor" in D2, and it also detects someone deleting the newest rows.

## Porting to another stack

Port `src/` file by file and port every test, keeping the T-ID in each name. Keep `HASHED_FIELDS` order and the
canonical form (`JSON.stringify` of the values in that order, `null` for missing) so chains stay verifiable across
languages.

## Key rotation

The chain is verified with one key. To rotate, add a `keyId` column, store it with each row, and let `verifyChain`
pick the key per row. Until then, keep the key in `secretStore` for as long as the records are kept (D3).
