# Control 13: Enable CRUD Logs (a trustworthy record of who created, read, changed or deleted personal data)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 13 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, logging |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(c), r.8(3). See `../reference/dpdp-law.md` |
| Also | OWASP Logging Cheat Sheet; OWASP ASVS 5.0 V16 (security logging) |
| Commencement | r.6 and r.8: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data keeps these records |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `auditRecorder`, `auditContext`, `clientAddressResolver`, `dataInventory`, `redactionFilter`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/audit/` (`audit.mjs`, types in `audit.d.mts`, tests in `audit.test.mjs` named by T-ID) |
| Related controls | 08 Unique IDs, 12 Rate Limits, 14 Failed Attempts, 15 Log Retention, 16 SIEM Forwarding, 17 Delete Pipeline, 18 User Corrections |

## 1. Objective

Every create, read, update, delete and export of personal data, on every path, leaves one record with the canonical
fields, giving the "visibility on the accessing of such personal data" that r.6(1)(c) asks for. The actor comes from
the server, never the client. Records carry no personal values, cannot be written by the client, and a lost record
raises an alert.

## 2. Scope

**In scope:** every write and read path for personal data: ordinary saves, bulk and raw queries, lists, searches,
exports, scheduled jobs, imports, hand-run scripts and async steps.

**Owned elsewhere:** retention, integrity, clock sync and who may read the trail (see 15); shipping to a separate
store and alerts on silent sources (see 16); failed-attempt events and `failureCategory` (see 14); records about
erased people (see 08).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | r.6(1)(c) | "Visibility on the accessing of such personal data, through appropriate logs, monitoring and review, for enabling detection of unauthorised access, its investigation and remediation" | Rule |
| L2 | r.6(1)(b) | Access control to computer resources | Rule |
| L3 | r.6(1)(a) | Securing personal data through encryption, obfuscation, masking or virtual tokens | Rule |
| L4 | r.8(3) | "Logs of the processing" kept for at least one year (see 15) | Rule |
| L5 | s.8(4), s.8(5); Schedule item 1 | Appropriate measures and reasonable security safeguards; failing s.8(5) can cost up to ₹250 crore | Law |
| L6 | r.6(1)(d) | Continued processing after a compromise | Rule |
| S1 | OWASP Logging Cheat Sheet | Event content, injection-safe encoding, failure handling, protection of logs | Standard |
| S2 | OWASP ASVS 5.0 V16 | Security logging: what is logged, from where, and that logging failures are handled | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Read granularity | One record per record viewed / one per screen or query with filter and row count / both | One per single-record view or field reveal, and one per list, search or export with the filter, row count and the returned subjectIds (inline or as an `exportManifestId` pointing to a stored list): 30 needs an affected set, and it answers "who saw this person's data" (L1) without one row per refresh | Security lead and product owner |
| D2 | When a record cannot be written | Refuse the action (fail closed) everywhere / allow and alert (fail open) / fail closed for writes, deletes and exports, fail open with a buffer and alert for single reads | The third: a silent change is the worst case, and blocking every read on a log outage hurts availability (L6) | Security lead |
| D3 | Where the record is written | Same database transaction as the change / transactional outbox shipped later / separate store after commit | Same transaction or outbox, so a committed change always has its record; refused or rolled-back attempts are written separately | Engineering lead |
| D4 | Actor for staff and jobs | Staff as `actorId` with the person as `subjectId`, jobs as `actorType: service` under their own ID (see 08) / the triggering user as actor for jobs | The first, plus the triggering `requestId` for jobs, so every action traces to its origin | Security lead |
| D5 | Client-reported events | Never / allow-listed events kept outside the audit trail and marked client-reported | Never in the audit trail; if product analytics needs them, a separate store: the facts of a change must come from the server | Security lead |
| D6 | `purposeId` on records | Required on every record / only where known | Required; jobs use the purpose registered for the job: r.8(3) data may be used only for its listed purposes, and the log is how you show it | DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Coverage

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every create, update, delete, soft delete and restore of personal data produces an audit record, written as D3 decides | MUST | L1 | T01 |
| R02 | Every read, list, search and export of personal data produces a record at the D1 granularity; exports, lists and bulk reads carry the filter, row count and the returned subjectIds or an `exportManifestId` pointing to them | MUST | L1 | T02 |
| R03 | Every write path is covered: ordinary saves, bulk and raw queries, scheduled jobs, imports and hand-run scripts | MUST | L1 | T03 |
| R04 | A refused, failed or rolled-back attempt to change personal data leaves a record with `outcome` `failure` or `denied` | MUST | L1 | T04 |
| R05 | Each class of personal data in `dataInventory` is mapped to the audit events that cover it; a new data class or write path does not ship without that mapping | MUST | P1 | T05 |
| R06 | A change to audit settings, or switching audit writing off, itself produces a record and an alert | MUST | S1 | T06 |

### 5.2 Content

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R07 | Every record carries the canonical fields from `../reference/conventions.md`: `eventId`, `eventType`, `outcome`, `actorId`, `actorType`, `subjectId`, `resourceType`, `resourceId`, `purposeId`, `requestId`, `sourceAddress`, `at` | MUST | P1 | T01 |
| R08 | An update record lists the names of the changed fields and holds no old or new values | MUST | P1 | T07 |
| R09 | Records hold no names, emails, phone numbers, tokens, passwords, OTPs or field values | MUST | L3 | T07 |
| R10 | `eventType` comes from the closed list in `../reference/conventions.md`; a new type is added there first. Failures use the base type with `outcome: failure` and a `failureCategory` (see 14) | MUST | P1 | T08, T04 |
| R11 | Free text in a record is encoded and size-limited so that it cannot forge or split records | MUST | S1 | T09 |

### 5.3 Actor, source and failure

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R12 | `actorId` comes from the server-side session or service credential, never from any value the client sends | MUST | L1 | T10 |
| R13 | `sourceAddress` comes from `clientAddressResolver` (trusted proxy hops only) | MUST | S1 | T11 |
| R14 | A write with no actor is recorded with `actorType: system` and `actorId` `unattributed`, and raises an alert; this is the only use of `system`. Jobs are `service` under their own ID | MUST | P1 | T12, T03 |
| R15 | The client cannot create, change or delete audit records through any endpoint | MUST | L2 | T13 |
| R16 | When a record cannot be written, the system follows D2 and raises an alert; a failure is never silent | MUST | S1 | T14 |

## 6. Audit record specification

Field names and the closed `eventType` list are owned here and kept in `../reference/conventions.md`.
Machine-readable copy: `CANONICAL_FIELDS`, `OPTIONAL_FIELDS`, `LIST_FIELDS` and `EVENT_TYPES` in
`../utilities/audit/audit.mjs`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `eventId` | Yes | `auditRecorder` | Unique; a caller cannot set it |
| `eventType` | Yes | Server code | Closed list only (R10) |
| `outcome` | Yes | Server code | `success`, `failure` (with `failureCategory`) or `denied` |
| `actorId`, `actorType` | Yes | `auditContext`, from the session or service credential | `user`, `staff`, `service`; `system` only with `unattributed` (R14). On a public route (07's D3 list), a failed sign-in, recovery or token refresh, a refused sign-up, or a rate-limit or CSRF refusal (`denied`) with no session is `user` / `anonymous`, not alerted (see conventions) |
| `subjectId` | Yes, `null` when no person | Server code | Opaque ID (see 08) |
| `resourceType`, `resourceId` | Yes (`resourceId` may be `null` for lists) | Server code | Opaque ID, never a name or email |
| `purposeId` | Yes (D6) | Server code, from `purposeRegister` | Jobs use the job's registered purpose |
| `requestId` | Yes | `auditContext` | Carried into async steps and jobs (D4) |
| `sourceAddress` | Yes, `null` for jobs | `auditContext`, from `clientAddressResolver` | Never from a raw header (R13) |
| `at` | Yes | `auditRecorder`, from `clockSource` | UTC with milliseconds |
| `changedFields` | On `data.update` | Server code | Field names only (R08) |
| `filter`, `rowCount`, `subjectIds` or `exportManifestId` | On `data.list` and `data.export` | Server code | D1; filter values withheld unless the key is non-personal |
| `failureCategory`, `priorFailures`, `userAgent`, `identifierHash` | When relevant | Server code | `userAgent` encoded and cut (R11); see 14 |

## 7. Write flow

```mermaid
sequenceDiagram
    participant R as Route or job
    participant C as auditContext
    participant A as auditRecorder
    participant S as Audit store
    participant L as alertSink
    R->>C: fromRequest(req) or forJob(serviceId, origin)
    C-->>R: actorId, actorType, requestId, sourceAddress
    R->>A: write(tx, event) inside the change's transaction (D3)
    A->>A: allow-list fields, closed eventType, encode text, fill eventId and at
    A->>S: insert (append only)
    alt store fails
        A->>L: raise audit-write-failed
        A-->>R: writes refused (503); single reads buffered (D2)
    end
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report every write and read path for personal data (ORM, raw SQL, jobs, imports,
   scripts), existing audit tables, how the actor and address are found, and how request context reaches async work.
   Resolve the bindings, then ask D1–D6.
2. **Map** each class in `dataInventory` to the events that cover it, using only the closed `eventType` list.
3. **Context:** build `auditContext` from the server session, `clientAddressResolver` and the request ID; carry it
   into jobs and async steps (D4).
4. **Recorder:** build `auditRecorder` with the canonical fields, filling `eventId` and `at` (from `clockSource`)
   itself, changed-field names only, and `redactionFilter` on any free text. Table SQL: `../utilities/audit/README.md`.
5. **Hook** every write path (D3) and every read, list and export path (D1). Remove client-supplied actor fields.
6. **Failure:** wire write failures to `alertSink` following D2.
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met,
   with file and line.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/audit/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path is relative to your file; from server/src/dpdp/ it is ../../../
import { createAuditRecorder, createAuditContext, toHttp } from "../../../dpdp-kit/skill/utilities/audit/audit.mjs";

const auditRecorder = createAuditRecorder({ adapter, clockSource, alertSink, redactionFilter }); // D2 mixed, D6 on
const auditContext = createAuditContext({ clientAddressResolver });

async function updateContact(req, subjectId, patch) {
  const ctx = auditContext.fromRequest(req);           // actorId from the session; sourceAddress via the resolver
  const event = { ...ctx, subjectId, resourceType: "contact", resourceId: subjectId, purposeId: "account-management" };
  try {
    await db.transaction(async (tx) => {
      const changedFields = await contacts.update(tx, subjectId, patch);   // returns changed field names
      await auditRecorder.write(tx, { ...event, eventType: "data.update", outcome: "success", changedFields });
    });                                                // same transaction (D3); eventId and at filled by the recorder
  } catch (err) {
    await auditRecorder.write({ ...event, eventType: "data.update", outcome: "failure", failureCategory: "write_failed" })
      .catch(() => {});                                // outside the rolled-back transaction; recorder already alerted
    throw err;                                         // writes fail closed (D2): toHttp gives 503 if audit is down
  }
}
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `const actor = req.headers["x-user-id"]` | The caller chooses who they are | R12 |
| `await db.query("UPDATE contacts SET phone = $1", [p])` with no audit write | A raw write leaves no record | R01, R03 |
| `audit.insert({ actor, field: "phone", old: before.phone, new: p })` | Personal values copied into logs | R08, R09 |
| `try { await audit.insert(rec); } catch { /* ignore */ }` | A lost record, and nobody is told | R16 |
| `return db.contacts.find(id)` with no audit write | A read of personal data leaves no trace | R02 |
| `auditRecorder.write({ ...ctx, ...req.body })` | The body can replace the actor and add value fields | R09, R12 |
| `POST /api/audit` for the browser to report events | The client writes the trail (D5) | R15 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/audit/audit.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R07 | Create, update, delete, soft delete and restore a test record of each class | Each produces one record with every canonical field and a server-set `eventId` and `at` | T unit, end to end |
| T02 | R02 | View a test record, run a search and an export; then write a list without `rowCount` and without subjectIds or a manifest | Each produces a record; search and export carry filter, row count and subjectIds or an `exportManifestId` that resolves to them; the incomplete list is refused | T unit, end to end |
| T03 | R03, R14 | Run a bulk update, a raw-query change, a scheduled job and an import; make a change after a queue or async step | Each produces records with the right `actorType`; the job is `service` under its own ID; the async change keeps the originating `actorId` and `requestId` | T unit, end to end |
| T04 | R04, R10 | Force a rollback, and send a request the user is not allowed to make; write a `failure` with no `failureCategory` | Records with `outcome` `failure` (with a category) and `denied` exist; the uncategorised failure is refused | T unit, end to end |
| T05 | R05 | Compare every class in `dataInventory` with the event map; grep for write calls outside the mapped paths | Every class has mapped events; the grep finds none | E, T (CI) |
| T06 | R06 | Change an audit setting, and switch audit writing off in a test build | A `config.change` record and an alert appear each time | T unit, end to end |
| T07 | R08, R09 | Update a record; write events with value keys (`old`, `email`), an email as an ID, a typed email in a search filter; query all audit records for test data | The update lists field names only; the bad events are refused; the filter value is withheld; no test email, phone, name, token or OTP is found | T unit, database |
| T08 | R10 | Write an event with an `eventType` outside the closed list | Refused | T, unit |
| T09 | R11 | Write a value with a line break, and a 10 000-character value | Both encoded and cut to the byte limit; no extra record appears | T, unit |
| T10 | R12 | Send a request carrying `x-user-id`, an `actorId` in the body, and an `eventId` or `at` in the event | The recorded actor, `eventId` and `at` are the server's | T unit, end to end |
| T11 | R13 | Send a request with a forged `X-Forwarded-For` | `sourceAddress` is the resolver's value, unchanged | T unit, end to end |
| T12 | R14 | Write with no actor at all; write `system` with another ID | `system` / `unattributed` recorded with an alert; the other is refused | T, unit |
| T13 | R15 | Try POST, PUT and DELETE on every audit route; inspect the audit adapter and database grants | All refused or absent; the adapter has no update or delete; the app role cannot UPDATE or DELETE | T unit, end to end, database |
| T14 | R16 | With the audit store down, make a change, an export and a single read; fill the read buffer | Change and export refused (503); the read is buffered; an alert fires for each, and for the lost read | T unit, end to end |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D6 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Map of `dataInventory` classes to audit events, and the closed `eventType` list | Repo, reviewed with each data class change | Life of the product |
| Sample records (test data) for a create, update, delete, read, search and export | Test fixtures | Retention period in 15 |
| Test report mapping T01–T14 to R01–R16, including the forged-actor and store-down tests | CI artefact | Retention period in 15 |
| The alert rule for failed audit writes and one fired test alert | `alertSink` configuration and history | Retention period in 15 |

## 11. Known limitations and decisions for counsel

1. **Single-read buffer (D2):** the reference buffer is in memory, so a crash loses buffered read records. Teams that
   cannot accept that choose fail closed for reads, or a durable local spool.
2. **Filter values (D1):** a search term typed into a personal field is itself a field value, so it is withheld; the
   record shows which fields were searched, not for what.
3. **Ancillary events:** other controls' events (`notice.published`, `config.change`) may have no subject, resource ID
   or address; the key is present with `null`.
