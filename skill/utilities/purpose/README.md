# Purpose restriction: reference utility for control 04

Working code for [control 04](../../controls/04-enforce-purpose-restriction.md): one server-side purpose check in front
of every use of personal data, the `disclosureLog` that 18 and 19 read, and the objection to s.7(a) uses.

| File | What it is |
|---|---|
| `purpose.mjs` | The code: `loadFlowPurposeMap`, `checkFlowCoverage`, `createPurposeCheck`, `createDisclosureLog`, `createObjections`, `endPurpose`, `createMemoryAdapter`, `toHttp` |
| `purpose.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `purpose.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/purpose/purpose.test.mjs`

## What it does

| Call | What happens | R-IDs |
|---|---|---|
| `loadFlowPurposeMap(def, { purposeRegister })` | Loads the versioned flow map at start-up. Each flow names ONE purpose from the register and the 07 permission that runs it (or, for staff reports, `reasons`: purpose id -> permission, D6), the data classes it uses (inside the purpose) and, for a consent purpose with channels, its channel. A wrong map stops the app (500 `flow_map_invalid`, every problem listed) | R03, R05 |
| `checkFlowCoverage(map, uses)` | For CI: `uses` is your route and job inventory (`[{ name, flowId }]`). Fail the build when `unmapped` is not empty | R04, R05 |
| `purposeCheck.check(actor, flowId, { subjectId, dataClasses?, reason? })` | Before every use. In order: unclassified flow (D4) -> D6 reason -> classes inside the purpose -> ground recorded (TBD refuses, or runs provisionally: see below) -> s.7(b)–(i) names its law -> the 07 permission for the flow (`authorizationGuard.require`, with the purpose as `ctx.purposeId`) -> consent (`consentStore.hasConsent` with the flow's channel) or no objection (s.7(a)) -> child limit for tracking, profiling and advertising unless the purpose records an exemption. An allowed on-behalf use writes the one `data.read` (see "One record per use") | R02, R06–R10, R14, R15, R18 |
| `purposeCheck.disclose(actor, flowId, { subjectId, recipientId, dataClasses?, reason?, lawfulRequest?, suppressed? })` | The same check, plus: the recipient is in `recipientRegister`, allowed by the purpose, has a contract reference that is not `TBD — owner` (`recipient_contract_undecided`, never provisional) and is registered for every class sent. Then ONE `disclosureLog` row and its `data.disclose` record (with `dataClasses`) in one transaction. `lawfulRequest` and `suppressed` are always stored as booleans | R11–R13 |
| `createDisclosureLog({ adapter })` | The `disclosureLog` binding: `record(row, { onRecorded? })` and `forSubject(subjectId)`, in the shared `DisclosureRow` shape. Pass the same object to 18 and 19 | R12 |
| `objections.choices(session)` / `.object(session, { purposeId })` | One entry per s.7(a) purpose for the privacy settings screen, beside the consents. Listing is a read: the person always lists her own; staff need `consent:read` (`CHOICES_PERMISSION`). Objecting is one call needing `consent:write`, the same permission as giving or withdrawing a consent (`OBJECT_PERMISSION`). Only `purposeId` is read from the body. A repeat answers 200 `alreadyObjected` | R16 |
| (inside `object`) | The objection row, `objection.received` and the processor and erasure tasks commit in one transaction. Then `processorNotifier.stop` per processor of the purpose (`channel: "any"`, `noticeId` = task id); once every processor confirmed, `endPurpose(..., { trigger: "objection" })` | R17, R19 |
| `objections.has(subjectId, purposeId)` | The `objectionRegister` binding: what the check and your `groundFor` (27) read | R08 |
| `objections.retryOpen()` / `.confirmStop(noticeId, { ref })` | A scheduled job retries open tasks; a processor's late confirmation (webhook) closes its task and releases the hand-over. Task rows hold each confirmation `ref` and 17's job ids: the audit evidence | R17 |
| `endPurpose({ purposeRegister, erasureQueue }, subjectId, purposeId)` | A purpose is served: `classesOnlyFor` to `erasureQueue.request({ trigger: "purpose_end" })`. Returns `{ jobIds, classIds }` or `{ skipped: "no-classes" }` | R19 |

**Refusals.** Every purpose refusal answers the same 403 `purpose_denied` body, so a caller cannot learn a person's
consent or objection state from it, and writes `purpose.denied` with `outcome: denied`, the actor, `subjectId`,
`purposeId` (the security purpose when the flow has none), `resourceType: "flow"`, `resourceId` (the flow id),
`requestId`, `sourceAddress` and a `failureCategory` from `DENIAL_CATEGORIES`; no values. A role refusal passes 07's
own 401 / 403 / 404 through unchanged (07 has also written `authz.denied`). If the audit store is down the refusal
still stands.

**When a lookup fails (D3).** Default `undecided: "mixed"`: a consent, disclosure or child-restricted use is refused
with 503 `purpose_check_unavailable` (and `purpose.denied` with `check_error`); a core service flow (purpose kind
`service`, an s.7 ground, no recipient) runs with `degraded: true`. Both raise `purpose-check-undecided` with the mode.
`undecided: "closed"` refuses every one. A person whose `isChild` flag is unknown is never assumed to be an adult.
A role check is never opened on doubt: the guard refuses on its own errors.

**A ground still `TBD — owner` (D2).** Default `undecidedGround: "refuse"`: the use is refused (`ground_undecided`).
`undecidedGround: "provisional"` lets an internal `use` run while counsel decides: the result has `provisional: true`
and `degraded: true`, `purpose-ground-provisional` is raised (at most once per purpose per hour), and every other
step (classes, the 07 permission, the child flag, the use record) still runs. A disclosure, a purpose with consent
channels and a child-restricted purpose are never provisional. `purposeCheck.provisional` lists the purposes that run
this way: refuse to start production while it is not empty
(`if (isProduction && purposeCheck.provisional.length) throw ...`).

**Law basis (s.7(b)–(i), R18).** 27's `loadRegisters` already refuses such a purpose without `groundBasis`, so with
27's registers the `ground_basis_missing` refusal is not reachable. It stays as defence in depth for a host that
builds `purposeRegister` without 27's loader.

**Unclassified flows (D4).** Default `unclassified: "block"`. `"alert"` lets an unknown `check` flow run with
`unclassified: true` and raises `purpose-flow-unclassified`; an unknown `disclose` flow is always refused.

**Analytics and AI (D5).** An analytics or AI provider is a recipient: register a purpose with its own ground and the
provider in `recipientRegister`, and send through `disclose`. A provider not in the register is refused.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/purpose/purpose.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/purpose/purpose.mjs`.

```ts
// server/src/dpdp/purpose.ts
import { readFileSync } from "node:fs";
import {
  createDisclosureLog, createObjections, createPurposeCheck, loadFlowPurposeMap, toHttp,
} from "../../../dpdp-kit/skill/utilities/purpose/purpose.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md (registers from 27's loadRegisters, 13's recorder, 07's guard, ...):
import { registers, auditRecorder, auditContext, authorizationGuard, consentStore, subjectProfile, processorNotifier,
         erasureQueue, alertSink, clockSource } from "./bindings.js";
import { purposeAdapter } from "./purpose-adapter.js";   // your database, see "Adapter" below

const { purposeRegister, recipientRegister } = registers;
const flowDef = JSON.parse(readFileSync(new URL("../../../docs/dpdp/flow-purpose-map.json", import.meta.url), "utf8"));
export const flowPurposeMap = loadFlowPurposeMap(flowDef, { purposeRegister });
export const disclosureLog = createDisclosureLog({ adapter: purposeAdapter });     // the one log: pass it to 18 and 19
export const objections = createObjections({ adapter: purposeAdapter, purposeRegister, recipientRegister,
  authorizationGuard, auditRecorder, processorNotifier, erasureQueue, alertSink, clockSource });
export const purposeCheck = createPurposeCheck({ flowPurposeMap, purposeRegister, recipientRegister, consentStore,
  objectionRegister: objections, subjectProfile, authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog },
  { securityPurposeId: "security-monitoring" });                                  // D3 "mixed", D4 "block" by default

// A route: the actor comes from the server session (auditContext), never from the body.
// Order: 07's findInScope resolves the person (silent 404), then 04's check, then the read.
app.get("/api/learners/:id/notes", async (req, res) => {
  try {
    const actor = auditContext.fromRequest(req);
    const { requestId, sourceAddress } = actor;
    const learner = await authorizationGuard.findInScope(actor.actorId, "note:read", req.params.id, {   // event: null
      findOne: (filter) => learners.findOne(filter), exists: (id) => learners.exists(id),
      subjectOf: (l) => l.id, requestId, sourceAddress });            // missing or out of scope: the same 404, no record
    await purposeCheck.check(actor, "support-note-read", { subjectId: learner.id });   // the one data.read, or 403
    res.json(await notes.forLearner(learner.id));
  } catch (error) {
    const { status, body } = toHttp(error);                 // 403 purpose_denied, 07's 403/404, 503, 401
    res.status(status).json(body);
  }
});

// A send to a processor: check, log, then send.
export async function sendOffer(jobActor: ReturnType<typeof auditContext.forJob>, subjectId: string) {
  const { dataClasses } = await purposeCheck.disclose(jobActor, "offers-mailer-send", { subjectId, recipientId: "mailer" });
  await mailer.send(subjectId, dataClasses);                // send only the classes the check returned
}

// The objection route (privacy settings, beside the consents).
app.post("/api/objections", async (req, res) => {
  try {
    const { requestId, sourceAddress } = auditContext.fromRequest(req);
    const { status, body } = await objections.object({ ...req.session, requestId, sourceAddress }, req.body);
    res.status(status).json(body);
  } catch (error) { const { status, body } = toHttp(error); res.status(status).json(body); }
});
```

A flow map (`docs/dpdp/flow-purpose-map.json`, reviewed like the registers):

```json
{ "version": "2026-12-29", "flows": {
  "support-note-read": { "purposeId": "learner-support", "permission": "note:read", "dataClasses": ["learning.notes"] },
  "offers-mailer-send": { "purposeId": "course-offers", "permission": "offers:send", "channel": "email", "kind": "disclose" },
  "staff-report": { "reasons": { "learner-support": "report:support", "security-monitoring": "report:security" } } } }
```

Add each flow's permission to 07's catalogue **with `event: null`**. 27's `groundFor` reads `objections.has` for
s.7(a) purposes (`../registers/README.md`): bind it to the same `objections` object.

**One record per use.** One read writes exactly one `data.read`, and 04 writes it: for an allowed `use` where the
actor is not the person (on behalf, as 07 D8 records), `check` writes `data.read` with the flow's `dataClasses`,
`resourceType: "flow"`, `resourceId` the flow id and `onFailure: "closed"` (no record, no use: 503). A `disclose`
writes `data.disclose` instead. Because the flow's permission has `event: null`, the route may then read the record
with `authorizationGuard.findInScope(actor, <the same permission>, id, { ..., purposeId })`: the guard still applies
the scope and the same 404, and writes nothing more. `createPurposeCheck` refuses to start when the guard's catalogue
gives a flow permission an event, because each read would then be recorded twice. Use a flow's permission only on
routes that run this check; a person's own use writes no record (07's default).

**Order on a route.** (1) Resolve the record id or its person with 07's `findInScope` and the flow's permission: a
missing or out-of-scope id gets 07's silent 404 and nothing is written. (2) Then `check` with the subject `findInScope`
returned (never one taken from the URL): it writes the one `data.read`, or the 403 and its `authz.denied`. (3) Only then
read the data. Running `check` first would write an `authz.denied` (or a `data.read`) for every id that does not exist,
and break 07's silent 404.

| Binding | Called as |
|---|---|
| `purposeRegister`, `recipientRegister` | `get`, `list`, `classesOnlyFor`; `get`, `allowed`, `list({ role: "processor", purposeIds })`. `loadRegisters(...)` (27) fits as it is |
| `consentStore` | `hasConsent(subjectId, purposeId, channel?)` (02) |
| `objectionRegister` | `has(subjectId, purposeId)`: `createObjections(...)` here |
| `subjectProfile` | `get(subjectId)` returns `{ isChild }` (32); only asked for child-restricted kinds |
| `authorizationGuard` | `require({ id, type }, permission, subjectId, { requestId, sourceAddress, purposeId })` (07) |
| `auditRecorder` | `write(event)` for refusals, `write(tx, event)` for `data.disclose` and `objection.received` (13, defaults) |
| `processorNotifier` | `stop(recipientId, { subjectId, purposeId, channel: "any", noticeId })` returns `{ confirmed, ref? }` (shared) |
| `erasureQueue` | `request({ subjectId, classIds, trigger: "objection" \| "purpose_end" })` returns `{ jobIds, created }` (17). Optional until 17 is built: the hand-over stays open and raises `objection-handover-failed` |
| `alertSink`, `clockSource` | `raise(name, details)`; `now()` |

A desk-routed objection (31's `objection` row) calls `object(personSession, { purposeId }, { rightsRequestId })`; the
id goes on `objection.received`, and the desk closes the row itself (`../requests/README.md`, "Routing").

## Transactions (Rule 9)

Inside `adapter.transaction` this utility calls only the adapter with `tx` and `auditRecorder.write(tx, ...)`. The
guard, `consentStore`, `objectionRegister.has`, `subjectProfile` and the registers are asked before the transaction
opens; `processorNotifier` and `erasureQueue` after it commits. Tests T10 and T15 prove there is no deadlock when
those bindings use the same connection, and that an audit failure rolls back the row.

- **PostgreSQL:** `transaction(work)` checks out one client, `BEGIN`, runs `work(client)`, `COMMIT` (or `ROLLBACK`).
  Methods with `tx` run on that client; the others use the pool. The audit insert must use the same client.
- **SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous. `transaction` runs
  `BEGIN IMMEDIATE` ... `COMMIT` and every statement on the shared connection (the audit adapter's too) goes through
  **one queue**, so a read never sees another caller's uncommitted rows. Methods with `tx` run their statement
  directly inside the open transaction and must not queue again.

## Adapter

`createMemoryAdapter()` in `purpose.mjs` is the readable reference: it serialises transactions like one connection and
refuses a `tx` method outside the open transaction. Map columns to the camelCase names in `purpose.d.mts`.

| Method | SQL |
|---|---|
| `insertDisclosure(tx, row)` | `INSERT INTO disclosure_log (subject_id, recipient_id, purpose_id, data_classes, at, lawful_request, suppressed) VALUES (...) RETURNING *` |
| `disclosuresFor(subjectId)` | `SELECT * FROM disclosure_log WHERE subject_id = $1 ORDER BY id` |
| `insertObjection(tx, row)` | `INSERT INTO objections (subject_id, purpose_id, at, actor_id, actor_type, rights_request_id) VALUES (...) RETURNING *` |
| `objectionFor(tx, s, p)` | `SELECT * FROM objections WHERE subject_id = $1 AND purpose_id = $2` |
| `hasObjection(s, p)` | `SELECT 1 FROM objections WHERE subject_id = $1 AND purpose_id = $2` |
| `objectionsFor(s)` | `SELECT * FROM objections WHERE subject_id = $1 ORDER BY id` |
| `insertTasks(tx, tasks)` | `INSERT INTO objection_tasks (...) VALUES (...) RETURNING *`, in the given order |
| `getTask(id)`, `tasksFor(objectionId)`, `openTasks()` | `SELECT * FROM objection_tasks WHERE id = $1` / `WHERE objection_id = $1 ORDER BY id` / `WHERE status = 'open' ORDER BY id` |
| `updateTask(id, changes)` | `UPDATE objection_tasks SET <only TASK_UPDATE_FIELDS> WHERE id = $1` |

PostgreSQL:

```sql
CREATE TABLE disclosure_log (
  id BIGSERIAL PRIMARY KEY,
  subject_id TEXT NOT NULL, recipient_id TEXT NOT NULL, purpose_id TEXT NOT NULL,
  data_classes TEXT[] NOT NULL CHECK (cardinality(data_classes) BETWEEN 1 AND 50),
  at TIMESTAMPTZ NOT NULL, lawful_request BOOLEAN NOT NULL, suppressed BOOLEAN NOT NULL
);
CREATE INDEX disclosure_log_subject ON disclosure_log (subject_id);
CREATE TABLE objections (
  id BIGSERIAL PRIMARY KEY,
  subject_id TEXT NOT NULL, purpose_id TEXT NOT NULL, at TIMESTAMPTZ NOT NULL,
  actor_id TEXT NOT NULL, actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  rights_request_id TEXT, UNIQUE (subject_id, purpose_id)
);
CREATE TABLE objection_tasks (
  id BIGSERIAL PRIMARY KEY,
  objection_id BIGINT NOT NULL REFERENCES objections(id),
  kind TEXT NOT NULL CHECK (kind IN ('processor', 'erasure')),
  subject_id TEXT NOT NULL, purpose_id TEXT NOT NULL, recipient_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('open', 'done')), attempts INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL, last_attempt_at TIMESTAMPTZ, last_error TEXT, done_at TIMESTAMPTZ, ref TEXT
);
-- The app's role: INSERT and SELECT on disclosure_log and objections (no UPDATE or DELETE); UPDATE only on objection_tasks.
```

SQLite (better-sqlite3 or `node:sqlite`):

```sql
CREATE TABLE IF NOT EXISTS disclosure_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_id TEXT NOT NULL, recipient_id TEXT NOT NULL, purpose_id TEXT NOT NULL,
  data_classes TEXT NOT NULL,                                    -- JSON array text
  at TEXT NOT NULL, lawful_request INTEGER NOT NULL CHECK (lawful_request IN (0, 1)),
  suppressed INTEGER NOT NULL CHECK (suppressed IN (0, 1))
);
CREATE INDEX IF NOT EXISTS disclosure_log_subject ON disclosure_log (subject_id);
CREATE TABLE IF NOT EXISTS objections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subject_id TEXT NOT NULL, purpose_id TEXT NOT NULL, at TEXT NOT NULL,
  actor_id TEXT NOT NULL, actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service')),
  rights_request_id TEXT, UNIQUE (subject_id, purpose_id)
);
CREATE TABLE IF NOT EXISTS objection_tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  objection_id INTEGER NOT NULL REFERENCES objections(id),
  kind TEXT NOT NULL CHECK (kind IN ('processor', 'erasure')),
  subject_id TEXT NOT NULL, purpose_id TEXT NOT NULL, recipient_id TEXT,
  status TEXT NOT NULL CHECK (status IN ('open', 'done')), attempts INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL, last_attempt_at TEXT, last_error TEXT, done_at TEXT, ref TEXT
);
CREATE TRIGGER IF NOT EXISTS disclosure_log_no_update BEFORE UPDATE ON disclosure_log BEGIN SELECT RAISE(ABORT, 'append-only'); END;
CREATE TRIGGER IF NOT EXISTS disclosure_log_no_delete BEFORE DELETE ON disclosure_log BEGIN SELECT RAISE(ABORT, 'append-only'); END;
```

Return `data_classes` as an array and `lawful_request` / `suppressed` as booleans.

## What stays the host's job

- Building the route and job inventory for `checkFlowCoverage`, and the CI job that fails on `unmapped` (T04).
- Recording a register or flow-map change: both are reviewed files; have the deploy write `config.change` with the new
  version (T20). This utility does not.
- The settings screen: show `choices()` beside the consents, with no more steps than a withdrawal (T14).
- Whether the entity is a Third Schedule class, and any inactivity erasure job (17, T18).
- For lists over many people, call `check` per person or filter the query by consent and objection first.

## TypeScript

`purpose.d.mts` gives full types; `DisclosureRow` and the `processorNotifier` shape are the shared ones of
`../shared-bindings.d.mts` (copy that file beside the folder if you copy the utility). The adapter is generic over your
transaction type: `const purposeAdapter: PurposeAdapter<MyTx> = { ... }`. Requires `"moduleResolution": "node16"`,
`"nodenext"` or `"bundler"`.

After changing `purpose.mjs` or `purpose.d.mts`, check that the types are valid and cover every export (from the kit
root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/purpose/purpose.d.mts
node -e 'import("./skill/utilities/purpose/purpose.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/purpose/purpose.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

The real 02, 07, 13, 17 and 27 utilities pass into `createPurposeCheck` and `createObjections` with no cast, and 04's
`disclosureLog` is assignable to the shared `DisclosureLog` that 18 and 19 take.
