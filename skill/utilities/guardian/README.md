# Guardian utility (control 32 Protect Children's Data)

Reference implementation of [`controls/32-children-and-guardians.md`](../../controls/32-children-and-guardians.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `guardian.mjs` | The age step, `guardianVerifier` (r.10 parent, r.11 guardian), `guardianConsentGuard` (the guardian's consent role), the D3 order review, the SDK gate, child-data recipients, the r.10 back-fill check, an in-memory order adapter |
| `guardian.d.mts` | TypeScript types for `guardian.mjs`: no `allowJs` and no hand-written types needed |
| `guardian.test.mjs` | One test per verification case a unit test can prove, named by T-ID, on the real 13, 07, 27 and 02 utilities |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/guardian/guardian.test.mjs`

What it does **not** do: block tracking, profiling or targeted-ad purposes for a child. That is 04's purpose check,
which reads the same `isChild` flag with `purpose.kind` and `purpose.exemption` (control 32 R11). The sign-up screen,
the s.9(2) product review and the D4 legal answer are the host's (T01, T16, T17).

## Two modes (D8)

| | `mode: "children"` | `mode: "adults-only"` |
|---|---|---|
| Age step, under 18 | `{ isChild: true, parentRequired: true }`: start the parent flow; process nothing else until a parent consents | 403 `adults_only`: no account; keep nothing (D5) |
| Parent check (r.10) | `held_details`, `provided_details`, `virtual_token` through `ageVerifier` (D2) | Refused with 403 `adults_only`, and the alert `child-profile-in-adults-only-mode`: a child profile means the age step leaked |
| Guardian of a person with disability (r.11) | Reviewed appointment order (D3) | **The same.** An adults-only product still has adults with a lawful guardian |
| `ageVerifier` binding | Required | Not needed |
| SDK gate | Only `isChild: false` loads trackers | The same |

An adults-only product is not "N/A" for control 32: its age step, the r.11 guardian rule and the SDK gate apply.
Record the mode as D8 in `.dpdp-kit/project-bindings.md`.

## Wire it up

**Import path:** relative from *your* file. From `server/src/dpdp/` it is
`../../../dpdp-kit/skill/utilities/guardian/guardian.mjs`. Importing makes the running app depend on the `dpdp-kit`
submodule being present wherever it is built; otherwise copy `guardian.mjs` and `guardian.d.mts` (and
`../shared-bindings.d.mts`, whose `GuardianVerification` type it uses) into the project and record that.

```ts
// server/src/dpdp/guardian.ts
import { createGuardian, guardianConsentGuard, toHttp, type VerificationMethod } from "../../../dpdp-kit/skill/utilities/guardian/guardian.mjs";
import { createConsentCapture } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md (13 auditRecorder and auditContext, 07 guard, 27 registers, 01 notices, 02 consent):
import { app, auditRecorder, auditContext, authorizationGuard, clockSource, alertSink, registers, subjectProfile,
         ageVerifier, consentStore, noticeRegistry } from "./bindings.js";
import { guardianOrderAdapter } from "./guardian-adapter.js";   // your database, see "Adapter" below

export const guardian = createGuardian({ subjectProfile, ageVerifier, adapter: guardianOrderAdapter, authorizationGuard,
  auditRecorder, clockSource, alertSink, purposeRegister: registers.purposeRegister, consentStore },
  { mode: "children", purposeId: "guardian-verification" });   // adults only: mode "adults-only" and no ageVerifier
export const { guardianVerifier } = guardian;                    // the binding 02 takes its guardian fields from

// The guardian's consent role: consent:write and consent:read on her own ward only; everything else is 07's guard.
// Give the same wrapped guard to 01's createNoticeRegistry (markShown asks for consent:write on an assisted session).
export const consentGuard = guardianConsentGuard(authorizationGuard, { subjectProfile, adapter: guardianOrderAdapter });
export const consent = createConsentCapture({ consentStore, noticeRegistry, authorizationGuard: consentGuard, auditRecorder,
  clockSource, purposeRegister: registers.purposeRegister, subjectProfile });

app.post("/api/signup/age", (req, res) => {
  try {
    const { isChild, parentRequired, adultOn } = guardian.declareAge(req.body);   // reads dateOfBirth or isAdult only
    res.status(200).json({ isChild, parentRequired, adultOn });                  // store isChild and adultOn, never the date of birth
  } catch (error) {
    const { status, body } = toHttp(error);                                      // 400 no answer, 403 adults_only
    res.status(status).json(body);
  }
});

app.post("/api/dependants/:subjectId/consents", async (req, res) => {
  try {
    const ctx = auditContext.fromRequest(req);                  // the parent or guardian, from the server session
    const method: VerificationMethod = req.body.method;         // checked again inside verify
    const verified = await guardianVerifier.verify(ctx, { subjectId: String(req.params.subjectId), method, proof: req.body.proof });
    const { status, body } = await consent.capture({ subjectId: verified.subjectId, actorId: ctx.actorId, actorType: "user",
      language: req.session.language, shownNoticeVersion: req.session.shownNoticeVersion, shownNoticeHash: req.session.shownNoticeHash,
      requestId: ctx.requestId, sourceAddress: ctx.sourceAddress }, req.body, { guardian: verified });
    res.status(status).json(body);
  } catch (error) {
    const { status, body } = toHttp(error);                     // 401, 403, 409 not_guarded, 503 on a store or verifier failure
    res.status(status).json(body);
  }
});
```

Pass `verified.subjectId`, not a second copy from the request, as the consent subject. 02's capture refuses (403
`guardian_mismatch`) a result whose `guardianSubjectId` is not the person acting or whose `subjectId` is not the
consent subject, so a check made for one child cannot be reused for another.

| Binding | Called as |
|---|---|
| `subjectProfile` | `get(subjectId)` returns `{ isChild, guardedAdult?, guardianSubjectId? }` or null. Every account and dependant carries `isChild` as a boolean (04 refuses an unknown flag too); `guardianSubjectId` is set only from the parent's own declaration in the D2/D7 flow, or from an approved order |
| `ageVerifier` (children mode) | `verify({ subjectId, method, proof? })` returns `{ adult, ref, verifiedBy? }`: `subjectId` is the parent. `held_details` checks reliable identity and age details already held (r.10(1)(a)); `provided_details` and `virtual_token` check what the parent provides, for example a DigiLocker age token (r.10(1)(b)). Never store `proof`; return only a `ref` |
| `authorizationGuard` | `require({ id, type }, "guardian:review", subjectId, { requestId, sourceAddress })` before a review. 07's guard fits as it is |
| `auditRecorder` | `write(event, { onFailure: "closed" })` for a passed check, `write(event)` for a refusal, `write(tx, event)` inside the order transaction. 13's recorder with its defaults fits as it is |
| `clockSource` | `now()` returns a `Date` |
| `alertSink` | `raise("child-profile-in-adults-only-mode", { subjectId, requestId })` |
| `purposeRegister` (optional) | `get(purposeId)`: start-up refuses a `purposeId` that is not registered |
| `consentStore` (backfill) | `latest(subjectId, purposeId, channel?)`. 02's store fits as it is |

Add to 07's catalogue: `"guardian:review": { event: null }` (this utility writes its own `guardian.verify`) for the
staff role that reviews orders, and `"guardian:submit": { event: null }` for staff who submit an order on a guardian's
behalf. A parent or guardian needs **no role**: `guardianConsentGuard(authorizationGuard, { subjectProfile, adapter })`
grants `consent:write` and `consent:read` on a subject only to that subject's recorded guardian (a child's
`guardianSubjectId`, who must be a known adult; a guarded adult's, with an approved order), and sends every other call
and every other person to 07 unchanged. If the profile or order store fails, 07 decides, so a parent with no role is
refused. Pass the wrapped guard to 01's notice registry (`markShown`) and 02's capture; it decides only who may ask,
and 02 still needs the `guardianVerifier` result for each consent.

### What each call returns

| Call | Result |
|---|---|
| `declareAge({ dateOfBirth } or { isAdult })` | `{ isChild, parentRequired, adultOn }`. Exactly one answer; no answer is 400 (silence is not "adult"). `adultOn` (the 18th birthday, for a child who gave a date) is what the D6 job needs instead of the date of birth |
| `guardianVerifier.verify(ctx, { subjectId, method, proof? })` | `{ guardianSubjectId, verificationMethod, verificationRef, verifiedBy, subjectId }`, or a thrown `GuardianError`. Every call writes one `guardian.verify` |
| `submitOrder(ctx, { subjectId, appointedBy, orderRef, issuer, documentRef?, guardianId? })` | 201 `{ orderId, status: "pending" }`. `appointedBy` is `court`, `designated_authority` or `local_level_committee` (r.11). The guardian submits her own order (no `guardianId`, or her own); a `guardianId` naming someone else needs `guardian:submit` (07 refuses otherwise). Other body fields are ignored |
| `reviewOrder(ctx, orderId, { decision, reasonCode? })` | `{ orderId, status, subjectId, guardianId }`. The reviewer needs `guardian:review` and is never the guardian or the person. On approval set `guardedAdult: true` and `guardianSubjectId` in `subjectProfile` |
| `allowsTrackers(subjectId)` | `true` only for a profile with `isChild: false`. Load ad and analytics SDKs only then (R12); a store error, no profile or no session gives `false` |
| `backfill(subjectIds, [{ purposeId, channel? }])` | Per child or guarded person: `verified`, `pending` (before `commencement`, default 13 May 2027) or `stop` with the missing items. Run it over your list of child profiles; stop processing for `stop` rows, apart from 17's retention |
| `childDataRecipients(registers)` | Recipients that receive a class marked `child: true` (or still `TBD`) in `dataInventory` |

**Restrict on doubt.** A profile store, order store or `ageVerifier` that fails refuses the check with 503; the SDK
gate answers `false`; a passed check whose `guardian.verify` cannot be written is refused with 503.

## TypeScript

`guardian.d.mts` gives full types; no `allowJs` is needed. Requires `"moduleResolution": "node16"`, `"nodenext"` or
`"bundler"`. After changing `guardian.mjs` or `guardian.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/guardian/guardian.d.mts
node -e 'import("./skill/utilities/guardian/guardian.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/guardian/guardian.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

The real `createAuditRecorder`, `createAuthorizationGuard`, `loadRegisters` and `createConsentStore` results pass into
`createGuardian` with no cast, and its `guardianVerifier` result passes into 02's `capture` as `{ guardian }`.
`guardianConsentGuard(guard, ...)` returns `GuardianConsentGuard<typeof guard>`: the guard it wraps, so it goes wherever
07's guard goes, with `require` typed to return `GuardianGrant<Decision>`, so `grant.guardian === true` (granted by the
guardian rule, not a role) reads with no cast.
`options.mode` is required by the types: control 32 T18's "no mode" case can only happen in plain JavaScript, so it is a
unit test of the kit, not something a TypeScript host can hit.

## Adapter

`createMemoryOrderAdapter()` in `guardian.mjs` is the readable reference. `insert`, `lockForReview` and `update` run
only inside `transaction` and take its `tx`; `get` and `findApproved` run outside one.

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN`; run `work(client)`; `COMMIT`, or `ROLLBACK` if it throws |
| `insert(tx, order)` | `INSERT INTO guardian_orders (...) VALUES (...) RETURNING id` |
| `lockForReview(tx, id)` | `SELECT * FROM guardian_orders WHERE id = $1 FOR UPDATE` |
| `update(tx, id, changes)` | `UPDATE guardian_orders SET status = $2, reviewed_by = $3, reviewed_at = $4, reason_code = $5 WHERE id = $1` |
| `get(id)` | `SELECT * FROM guardian_orders WHERE id = $1` |
| `findApproved(guardianId, subjectId)` | `... WHERE guardian_id = $1 AND subject_id = $2 AND status = 'approved' ORDER BY reviewed_at DESC LIMIT 1` |

Return `id` as a string. Inside `reviewOrder`'s transaction only the adapter and `auditRecorder.write(tx, ...)` run;
the guard is asked before it opens (utilities README, rule 9).

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous. Open the transaction yourself with
`BEGIN IMMEDIATE`, and put **every** call on the shared connection through one queue: this adapter's, and the audit
recorder's and the other utilities' on the same connection. `insert`, `lockForReview` and `update` are only called
inside `transaction`, so they must not queue again (that would wait for itself). `FOR UPDATE` does not exist in SQLite:
`BEGIN IMMEDIATE` already holds the write lock.

```js
let queue = Promise.resolve();
const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };
export const guardianOrderAdapter = {
  transaction: (work) => queued(async () => {
    db.exec("BEGIN IMMEDIATE");
    try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
  }),
  insert: async (tx, o) => ({ ...o, id: String(tx.prepare("INSERT INTO guardian_orders (guardian_id, subject_id, appointed_by, order_ref, issuer, document_ref, status, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .run(o.guardianId, o.subjectId, o.appointedBy, o.orderRef, o.issuer, o.documentRef, o.status, o.submittedAt).lastInsertRowid) }),
  lockForReview: async (tx, id) => fromRow(tx.prepare("SELECT * FROM guardian_orders WHERE id = ?").get(id)),
  update: async (tx, id, c) => { tx.prepare("UPDATE guardian_orders SET status = ?, reviewed_by = ?, reviewed_at = ?, reason_code = ? WHERE id = ?")
    .run(c.status, c.reviewedBy, c.reviewedAt, c.reasonCode, id); },
  get: (id) => queued(async () => fromRow(db.prepare("SELECT * FROM guardian_orders WHERE id = ?").get(id))),
  findApproved: (g, s) => queued(async () => fromRow(db.prepare("SELECT * FROM guardian_orders WHERE guardian_id = ? AND subject_id = ? AND status = 'approved' ORDER BY reviewed_at DESC LIMIT 1").get(g, s))),
};
// fromRow maps snake_case columns to the GuardianOrder fields, with id as a string, and undefined to null.
```

## Tables

The order table holds the order's reference and issuer, and where the host keeps the uploaded file for the reviewer
(`document_ref`), never the file itself. Delete the file once the order is reviewed unless the team decides to keep it.

```sql
-- PostgreSQL
CREATE TABLE guardian_orders (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  guardian_id TEXT NOT NULL, subject_id TEXT NOT NULL,
  appointed_by TEXT NOT NULL CHECK (appointed_by IN ('court', 'designated_authority', 'local_level_committee')),
  order_ref TEXT NOT NULL, issuer TEXT NOT NULL, document_ref TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
  submitted_at TEXT NOT NULL, reviewed_by TEXT, reviewed_at TEXT, reason_code TEXT,
  CHECK (guardian_id <> subject_id),
  CHECK (status = 'pending' OR (reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND reviewed_by <> guardian_id)),
  CHECK (status <> 'rejected' OR reason_code IS NOT NULL)
);
CREATE INDEX guardian_orders_approved ON guardian_orders (guardian_id, subject_id, status, reviewed_at DESC);

-- SQLite
CREATE TABLE IF NOT EXISTS guardian_orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  guardian_id TEXT NOT NULL, subject_id TEXT NOT NULL,
  appointed_by TEXT NOT NULL CHECK (appointed_by IN ('court', 'designated_authority', 'local_level_committee')),
  order_ref TEXT NOT NULL, issuer TEXT NOT NULL, document_ref TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
  submitted_at TEXT NOT NULL, reviewed_by TEXT, reviewed_at TEXT, reason_code TEXT,
  CHECK (guardian_id <> subject_id),
  CHECK (status = 'pending' OR (reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND reviewed_by <> guardian_id)),
  CHECK (status <> 'rejected' OR reason_code IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS guardian_orders_approved ON guardian_orders (guardian_id, subject_id, status, reviewed_at);
```

The child flags live in your profile or users table (`subjectProfile`), for example
`is_child BOOLEAN NOT NULL, guarded_adult BOOLEAN NOT NULL DEFAULT false, guardian_subject_id TEXT, adult_on TEXT`
(SQLite: `INTEGER NOT NULL` with 0/1, mapped back to `true`/`false`).

## Other stacks

Port `guardian.mjs` and every test in `guardian.test.mjs`, keeping each T-ID in the test name.
