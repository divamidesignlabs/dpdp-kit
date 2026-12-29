# Breach notices (control 30)

Reference utility for [control 30 Notify Users of a Breach](../../controls/30-notify-breach.md): from an incident's
scope to a list of affected people, an approved notice to each through the in-app inbox and a registered channel,
and a per-person delivery report for the Board.

| File | What it is |
|---|---|
| `breach.mjs` | The code: `createBreachNotices`, `checkNoticeText`, `toCsv`, `createMemoryAdapter`, `toHttp` |
| `breach.d.mts` | TypeScript types for `breach.mjs`: no `allowJs` and no hand-written types needed |
| `breach.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real audit (13), access (07), registers (27) and request register (31) |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/breach/breach.test.mjs`

## What it does and what stays yours

The flow is: **open** an incident (scope: data classes, optional stores and recipients, a time window) → **resolve**
the affected set → **approve** (D1) → **send** → **report**. Follow-up notices (D6) repeat approve and send.

| Call | Who | What it does |
|---|---|---|
| `open(ctx, { scope, templateId, awareAt?, facts?, dryRun? })` | `breach:manage` | Reads only these fields. Stores from `dataInventory.byClass` (R01). Sets `noticeDueAt` (D8) and `boardReportDueAt` (awareness + 72 hours, r.7(2)). Writes `data.create` |
| `resolveAffected(ctx, incidentId)` | `breach:manage` | Calls each store's `storeScanners[store].subjectsWith(...)`, then `auditLogReader.reach(...)` to narrow only (R02). Saves the set, each store's query and the parameters on the incident. Writes `data.list` with the `subjectIds` (13 makes a manifest over 100). Frozen once approved |
| `updateFacts(ctx, incidentId, facts)` | `breach:manage` | Replaces the four facts. After the first send it is a follow-up (`seq + 1`) to the same set, needing its own approval (R17) |
| `approve(ctx, incidentId)` | `breach:approve` | Refuses (422) a notice with an empty, over-long or unsafe field in any D4 language, and (409) a template that is not stored, versioned and approved with all five slots. Two different approvers when `approvals: 2` (R12) |
| `preview(ctx, incidentId, language)` | `breach:manage` | The data a notice would carry now, with today's contact: the samples for review (T05, T06, T08) |
| `send(ctx, incidentId)` | `breach:manage` | Needs the approval of the current notice. Per person: hold on a suppressed disclosure (R08), else inbox plus the D2 channels, guardian per D5. Safe to run again: skips what went, resends queued rows, tries the next registered channel after a failure |
| `receipt({ incidentId, recipientId, subjectId?, channel, status, ref? })` | your webhook | A provider's `delivered` or `failed`; the next `send` retries a failure on another channel. Name `subjectId` (whom the notice is about) when the recipient got more than one notice, or it is 409 `ambiguous_delivery` |
| `report(ctx, incidentId)` / `toCsv(report)` | `breach:report` | One row per recipient, per person the notice is about, per notice: a guardian affected herself and told about her ward has two rows. Each channel's status, held reasons, and people not yet sent. Writes `data.export` |
| `checkDeadlines()` | a schedule | Alerts `breach-notice-overdue` (no notice by `noticeDueAt`) and `breach-delivery-failed` |
| `checkReadiness()` | release check | Templates in every language for each `templateIds` entry; the last dry run within D7 (`dry-run-overdue`) |
| `raiseQuestion(ctx, incidentId)` | the notified person | Opens one 31 `grievance` row for her questions (R18); the desk's reply carries the same contact |

**Stays yours:** the incident runbook and the CERT-In 6-hour report (36, R16); the Board report itself (this gives its
r.7(2)(b)(vi) part); the store queries behind `storeScanners`; the evidence behind `auditLogReader`; the template
texts and their legal approval; the notifier and the provider webhook; the plain-language review of each language
(T08); who holds `breach:approve` (D1, in 07's catalogue); the legal decision on held notices (R08).

### The bindings it needs

| Binding | Shape | Notes |
|---|---|---|
| `dataInventory` | `loadRegisters(...).dataInventory` (27) | `classes()`, `byClass(id)` |
| `storeScanners` | `{ [storeName]: { subjectsWith({ classIds, from, to }) → { subjectIds, query } } }` | One per store that holds the classes. `query` is the statement text with placeholders, saved on the incident; the parameters are saved beside it. A store with no scanner stops `resolveAffected` (409 and `breach-scope-unresolved`): the kit never guesses that a store is clean |
| `auditLogReader` | `reach({ incidentId, classIds, stores, from, to, subjectIds }) → { provenNotReached?, confirmedReached?, basis }` | Optional. Built on 13's records (`resolveManifest` for an export's `exportManifestId`). Ids outside the scanned set are ignored; no `basis`, or a throw, keeps everyone in (D3) |
| `subjectProfile` | `get(subjectId) → { preferredLanguage, isChild, guardedAdult, guardianSubjectId, registeredChannels }` | `isChild`: a boolean on every profile (32). `registeredChannels`: the channels the person registered, primary first (for example `["email", "sms"]`) |
| `disclosureLog` | `DisclosureLog` (`shared-bindings.d.mts`) | A row with `suppressed: true` whose `recipientId` is in the incident's `scope.recipientIds` holds that person's notice |
| `breachTemplates` | `get(templateId, language) → { templateId, language, version, approvedBy, approvedAt, slots }` or null | Written and approved before any incident (R11). Checked at run time, so an entry of `JSON.parse(file)` can be returned as it is (typed `unknown`) |
| `notifier` | `send(subjectId, templateId, data, { channels: [channel] })` | One channel per call; the notifier finds the address. A throw, `{ ok: false }` or `{ status: "failed" }` is a failure; `{ status: "delivered", ref }` is recorded as delivered |
| `contactSource` | `current()` (20) | Read at approval and at every send; never stored in the facts |
| `auditRecorder`, `alertSink`, `clockSource`, `authorizationGuard` | 13, 07 | Default options |
| `requestRegister` | 31's register | Optional; only `raiseQuestion` uses it |

### Decisions as options

| Decision | Option | Default |
|---|---|---|
| D1 approver | `approvals: 1 \| 2`, plus who holds `breach:approve` in 07's catalogue | `1` (the DPO or a named deputy) |
| D2 channels | `channels: "in-app" \| "in-app-primary" \| "in-app-all"` | `"in-app-primary"` |
| D3 uncertain scope | `scopeRule: "cannot-rule-out" \| "confirmed-only"` | `"cannot-rule-out"` |
| D4 languages | `languages`, `defaultLanguage` | `["en"]`; set every language the notice offers (01) |
| D5 guardians | `guardians: "account-holder" \| "also-guardian"` | `"also-guardian"` |
| D6 follow-ups | `updateFacts` | always available |
| D7 dry runs | `dryRunDays`, `testSubjectIds` | `365` |
| D8 first-notice time | `deadlines: { noticeHours }` | `"TBD — owner"`: provisional at 72 hours |

**Provisional (D8).** The law says "without delay" and sets no hours for the notice to people. Until the owner sets
`noticeHours` (at most 72), it runs provisionally at 72 hours, the Board's r.7(2) deadline, whose report must cover
the notices: an alert `breach-deadline-provisional` at start and `provisional: ["noticeHours"]` on the object. A host
may refuse to run in production while it is not empty. The 72-hour Board deadline itself is law; if the Board allows
longer on a written request, record that in the runbook (36).

**On doubt it includes, or refuses.** A failing `auditLogReader` keeps everyone in (D3 default; `confirmed-only`
refuses with 503 instead). A store with no scanner refuses. A child with no guardian on file is still notified and
`breach-guardian-missing` is raised. A profile whose `isChild` is not a boolean is never read as an adult (as in 04
and 32): the guardian on file is told too, and with none on file it counts in `breach-guardian-missing`. A notice that went out but whose record failed returns 503 and
`breach-delivery-unrecorded`, and the queued row is resent on the next run: a person may get the notice twice, never
not at all.

**Notice text.** The incident owner writes four facts per language (`description`, `consequences`, `mitigation`,
`safetySteps`), each at most 1200 bytes (UTF-8, not characters). `checkNoticeText` refuses links outside
`allowedOrigins` (https only), wording that asks the reader to enter or share a password, OTP, PIN or CVV, and the
shapes of breached values (emails, numbers of nine or more digits, PANs). It is a guard against the common mistakes,
not a review: T08 stays a person's job.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/breach/breach.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/breach/breach.mjs`. This compiles in strict TypeScript.

```ts
// server/src/dpdp/breach.ts
import { createBreachNotices, toCsv, toHttp, type StoreScanners } from "../../../dpdp-kit/skill/utilities/breach/breach.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md (13's recorder and context, 07's guard, 27's registers, 31's desk):
import { auditRecorder, auditContext, authorizationGuard, alertSink, clockSource, registers, contactSource, requestRegister,
  disclosureLog, subjectProfile, notifier, breachTemplates, db } from "./bindings.js";
import { breachAdapter } from "./breach-adapter.js";          // your database, see "Adapter" below

const storeScanners: StoreScanners = {
  "postgres-main": { async subjectsWith({ from, to }) {          // one per store that holds the scoped classes
    const query = "SELECT DISTINCT user_id FROM users WHERE updated_at <= $2 OR created_at BETWEEN $1 AND $2";
    const rows: { user_id: string }[] = await db.all(query, [from, to]);
    return { subjectIds: rows.map((r) => r.user_id), query };
  } },
};

export const breach = createBreachNotices(
  { adapter: breachAdapter, dataInventory: registers.dataInventory, storeScanners, subjectProfile, disclosureLog, breachTemplates,
    notifier, contactSource, auditRecorder, alertSink, clockSource, authorizationGuard, requestRegister,
    purposeRegister: registers.purposeRegister },
  { purposeId: "breach-notification", languages: ["en", "hi"], allowedOrigins: ["https://app.example.in"],
    templateIds: ["account-takeover", "export-leak"], testSubjectIds: ["test-user-1"], deadlines: { noticeHours: "TBD — DPO" } },
);

// Staff routes: the actor is the server session, through auditContext; never from the body.
app.post("/api/incidents/:id/send", async (req, res) => {
  try { res.json(await breach.send(auditContext.fromRequest(req), req.params.id)); }
  catch (e) { const { status, body } = toHttp(e); res.status(status).json(body); }   // 409 approval_required, 422 problems
});
app.get("/api/incidents/:id/report.csv", async (req, res) => {
  try { res.type("text/csv").send(toCsv(await breach.report(auditContext.fromRequest(req), req.params.id))); }
  catch (e) { const { status, body } = toHttp(e); res.status(status).json(body); }
});
```

Add the permissions to 07's catalogue with `event: null` (this utility writes its own records):
`"breach:manage"`, `"breach:approve"` (the D1 role only) and `"breach:report"`, each with
`purposeId: "breach-notification"`, a purpose in `purposeRegister`. Schedule `breach.checkDeadlines()` hourly and run
`breach.checkReadiness()` in the release check.

## TypeScript

`breach.d.mts` gives full types; no `allowJs` is needed. Requires `"moduleResolution": "node16"`, `"nodenext"` or
`"bundler"`. The results of `createAuditRecorder` (13), `createAuthorizationGuard` (07), `loadRegisters(...)` (27) and
`createRequestRegister` (31) fit `createBreachNotices` with no cast, and `auditContext` output fits `ActorContext`.

After changing `breach.mjs` or `breach.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/breach/breach.d.mts
node -e 'import("./skill/utilities/breach/breach.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/breach/breach.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

To check the wiring, compile a scratch `.mts` that passes the real `createAuditRecorder(...)`,
`createAuthorizationGuard(...)`, `loadRegisters(...)` lookups and `createRequestRegister(...)` into
`createBreachNotices`, with the same `tsc --strict` flags.

## Adapter

`createMemoryAdapter()` in `breach.mjs` is the readable reference. Every method takes the open transaction's `tx`; the
in-memory one throws when called outside it, as a single SQLite connection would hang. Inside a transaction the
utility calls only this adapter, `auditRecorder.write(tx, ...)` and the clock: scanners, `auditLogReader`,
`subjectProfile`, `disclosureLog`, templates, `contactSource`, `notifier` and alerts run before or after.

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN` (SQLite: `BEGIN IMMEDIATE`); run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `insertIncident(tx, row)` | `INSERT INTO breach_incident (incident_id, status, seq, aware_at, ..., body) VALUES (...)` |
| `getIncident(tx, id)` | `SELECT * FROM breach_incident WHERE incident_id = $1 FOR UPDATE` |
| `updateIncident(tx, row)` | `UPDATE breach_incident SET status = $2, seq = $3, approved_seq = $4, first_sent_at = $5, body = $6 WHERE incident_id = $1` |
| `listIncidents(tx)` | `SELECT * FROM breach_incident WHERE status <> 'closed'` |
| `putAffected(tx, id, ids)` | `DELETE FROM breach_affected WHERE incident_id = $1`, then `INSERT INTO breach_affected (incident_id, subject_id) SELECT $1, unnest($2::text[])` |
| `affected(tx, id)` | `SELECT subject_id FROM breach_affected WHERE incident_id = $1 ORDER BY subject_id` |
| `putDelivery(tx, row)` | `INSERT INTO breach_delivery (...) VALUES (...) ON CONFLICT (incident_id, seq, recipient_id, subject_id, channel) DO UPDATE SET status = EXCLUDED.status, ref = EXCLUDED.ref, at = EXCLUDED.at` |
| `deliveries(tx, id)` | `SELECT * FROM breach_delivery WHERE incident_id = $1` |

**PostgreSQL:** one client per transaction from the pool (`const client = await pool.connect()`; `BEGIN`; `work(client)`;
`COMMIT` or `ROLLBACK`; `release()`).

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous, and `db.transaction()` cannot take an
async function. Open the transaction yourself and put every transaction on the shared connection through one queue,
so two requests never interleave statements; methods inside `work` use `tx` directly and never queue again:

```js
let queue = Promise.resolve();
const breachAdapter = {
  transaction(work) {
    const run = queue.then(async () => {
      db.exec("BEGIN IMMEDIATE");
      try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
    });
    queue = run.catch(() => {});
    return run;
  },
  getIncident: async (tx, id) => fromRow(tx.prepare("SELECT * FROM breach_incident WHERE incident_id = ?").get(id)),
  // the other methods the same way, from the tables below
};
```

The 13 recorder writes with the same `tx` (`write(tx, ...)`), so its table must be on the same connection or its
adapter must ignore `tx` without waiting on this one.

## Tables

The incident's nested fields (scope, facts, approvals, query, template versions) are kept as one JSON document in
`body`; the columns the queries filter on are copied out.

```sql
-- PostgreSQL
CREATE TABLE breach_incident (
  incident_id   text PRIMARY KEY,
  status        text NOT NULL CHECK (status IN ('draft','scoped','approved','sending','sent','closed')),
  seq           integer NOT NULL,
  approved_seq  integer NOT NULL DEFAULT 0,
  dry_run       boolean NOT NULL,
  aware_at      timestamptz NOT NULL,
  notice_due_at timestamptz NOT NULL,
  first_sent_at timestamptz,
  body          jsonb NOT NULL
);
CREATE TABLE breach_affected (
  incident_id text NOT NULL REFERENCES breach_incident,
  subject_id  text NOT NULL,
  PRIMARY KEY (incident_id, subject_id)
);
CREATE TABLE breach_delivery (
  incident_id   text NOT NULL REFERENCES breach_incident,
  seq           integer NOT NULL,
  recipient_id  text NOT NULL,
  subject_id    text NOT NULL,
  role          text NOT NULL CHECK (role IN ('subject','guardian')),
  channel       text NOT NULL,
  status        text NOT NULL CHECK (status IN ('queued','sent','delivered','failed','held')),
  held_reason   text,
  language      text,
  language_fallback boolean NOT NULL DEFAULT false,
  template_version text,
  ref           text,
  at            timestamptz NOT NULL,
  PRIMARY KEY (incident_id, seq, recipient_id, subject_id, channel)   -- a guardian told about herself and her ward: two rows
);
```

```sql
-- SQLite
CREATE TABLE breach_incident (
  incident_id TEXT PRIMARY KEY, status TEXT NOT NULL CHECK (status IN ('draft','scoped','approved','sending','sent','closed')),
  seq INTEGER NOT NULL, approved_seq INTEGER NOT NULL DEFAULT 0, dry_run INTEGER NOT NULL, aware_at TEXT NOT NULL,
  notice_due_at TEXT NOT NULL, first_sent_at TEXT, body TEXT NOT NULL CHECK (json_valid(body))
) STRICT;
CREATE TABLE breach_affected (
  incident_id TEXT NOT NULL REFERENCES breach_incident, subject_id TEXT NOT NULL, PRIMARY KEY (incident_id, subject_id)
) STRICT;
CREATE TABLE breach_delivery (
  incident_id TEXT NOT NULL REFERENCES breach_incident, seq INTEGER NOT NULL, recipient_id TEXT NOT NULL, subject_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('subject','guardian')), channel TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued','sent','delivered','failed','held')), held_reason TEXT, language TEXT,
  language_fallback INTEGER NOT NULL DEFAULT 0, template_version TEXT, ref TEXT, at TEXT NOT NULL,
  PRIMARY KEY (incident_id, seq, recipient_id, subject_id, channel)
) STRICT;
```

The tables hold opaque ids, statuses and the approved facts; never addresses, message bodies or breached values.
Keep them for the period 36 sets for incident records.

## Other stacks

Port `breach.mjs` and every test in `breach.test.mjs`, keeping each T-ID in the test name. Keep the rules that are easy
to lose in a port: the set only narrows on proof (R02), a store with no scanner refuses, the notifier is called
outside every transaction, and the delivery row and its `breach.notice.sent` record are written together.
