# Control 17: Enable Delete Pipeline (erase personal data when the law says, after the one-year minimum, everywhere)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 17 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Retention and erasure |
| DPDP | Act s.8(7), s.8(8), s.12(3); Rules r.8(1)–(3), Third Schedule, Seventh Schedule. Penalty: up to ₹50 crore (Schedule, item 7). Official text: `../reference/dpdp-law.md` |
| Commencement | Rules r.8: 13 May 2027. Build to it now (`../reference/dpdp-law.md`) |
| Applies when | Always: s.8(7) is not limited to a ground. Erasure on request (s.12(3)) covers data given with consent or under s.7(a). Inactivity erasure (§5.5) applies only to the Third Schedule classes |
| Not applicable when | Never as a whole. §5.5 is N/A when D7 is "does not apply", recorded in `.dpdp-kit/project-bindings.md` |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `erasureQueue`, `dataInventory`, `retentionSchedule`, `legalHoldRegister`, `recipientRegister`, `processorNotifier`, `requestRegister`, `notifier`, `auditRecorder`, `alertSink`, `clockSource`; control-local: `processingLog`, `storeErasers`, `erasureLedger` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/erasure/` (`erasure.mjs`, types in `erasure.d.mts`, tests in `erasure.test.mjs` named by T-ID) |
| Related controls | 02 Capture consent, 03 Consent withdrawal, 04 Purpose restriction, 05 Remove unnecessary fields, 13 Enable CRUD logs, 15 Retain logs, 27 Document data flows, 31 Run a rights and grievance desk |

## 1. Objective

Every trigger runs one pipeline. Per data class it stops use at once, keeps the data restricted while the r.8(3)
minimum, a hold or another law runs, then erases it everywhere, including at processors (s.8(7), s.12(3), r.8(3)),
leaving a record with no personal data.

## 2. Scope

**In scope:** every store, copy and processor `dataInventory` and `recipientRegister` list for a data class; every
trigger: 03 withdrawal, 04 end of purpose and objection, 05 removed fields, 31 requests, D7 inactivity.

**Owned elsewhere:** intake, identity check and refusals of requests (see 31); which classes a purpose uses alone
(`purposeRegister.classesOnlyFor`, see 04 and 27); consent record retention (see 02); log retention (see 15); audit
record fields (see 13).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(7)(a) | Unless a law requires retention, erase when consent is withdrawn or when "it is reasonable to assume that the specified purpose is no longer being served" | Law |
| L2 | s.8(7)(b) | Cause each processor to erase the data | Law |
| L3 | s.12(3) | On request, erase "unless retention of the same is necessary for the specified purpose or for compliance with any law"; data given with consent or under s.7(a) | Law |
| L4 | r.8(3), Seventh Schedule | Keep personal data, traffic data and processing logs "for a minimum period of one year from the date of such processing" for the Seventh Schedule purposes, then erase unless another law needs more; even after account deletion (Case 1) and at the processor (Case 2) | Rule |
| L5 | s.8(8), r.8(1), Third Schedule | Purpose deemed ended after three years without contact or use of rights (from the last contact or the Rules' commencement, whichever is later); erase, except what is needed to access the account or stored value | Law, Rule |
| L6 | r.8(2) | Warn the person "at least forty-eight hours" before that erasure; logging in stops it | Rule |
| L7 | s.2(x) | Processing includes storage: basis of the kit's reading of when the r.8(3) year starts (D8) | Law |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Erasure method | Hard delete / irreversible anonymisation / per-subject key destruction | Hard delete; anonymisation only for named classes with a written re-identification test, because a reversible pseudonym is still personal data. Key destruction counts only if no backup or escrow copy of the key exists | Engineering lead and DPO |
| D2 | Restricted state | Move to a restricted store / flag in place | A restricted store readable only by a named role, because an in-place flag leaks through every query that forgets the filter | Engineering lead |
| D3 | Retention ceilings and other laws | End-of-purpose point per class, and any sector law (tax, RBI, IRDAI) that needs longer | No period is assumed: each class's `retainDays` is `TBD — owner` (not yet decided) until the owner records it in `retentionSchedule` with its legal basis. `null` is a decision ("nothing needs it past the minimum"), not the default. While TBD the class is restricted at once and never erased | Counsel and each class owner |
| D4 | Backups | Let backups expire and replay erasures after restore / edit backups | Expire on a documented schedule no longer than the ceiling, and replay the erasure list after any restore | Engineering lead |
| D5 | Processor instruction | One instruction carrying the erase-after date / two instructions (restrict now, erase later) | Two instructions through `processorNotifier`, each confirmed, because a processor cannot be trusted to keep a date for a year | DPO |
| D6 | Purge safety limit | The count above which a scheduled run stops | Twice the trailing 30-day daily average, or 1,000, whichever is higher (policy) | Engineering lead |
| D7 | Inactivity erasure | Applies (name the class and user count) / does not apply | Does not apply unless the entity meets a Third Schedule threshold; recheck every year | DPO |
| D8 | Start of the one-year minimum | Last processing other than the r.8(3) retention itself / first collection / account deletion | The first, because storage is processing (s.2(x)) and the year runs "from the date of such processing"; this is the kit's reading, `TBD — legal owner` | Legal owner |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Triggers

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Personal data is erased when consent is withdrawn or the purpose is no longer served, unless a law requires retention. Each trigger arrives as an `erasureQueue.request({ subjectId, classIds, trigger, requestId? })` job (from 03, 04, 05, 31) and never ends in a review queue or a flag alone | MUST | L1 | T01 |
| R02 | On a verified request for data given with consent or under s.7(a), the data is erased, except a class still needed for the specified purpose or by law; each kept class has its reason recorded | MUST | L3 | T02 |
| R03 | A request for data held only on another ground (for example s.7(i)) is refused through 31 with the reason and ground, unless the team chose to honour it; s.8(7) erasure at the purpose's end still applies (see 31) | MUST | L3 | T03 |
| R04 | Requests arrive from 31 with a `requestId`; 17 only calls `requestRegister.update` and `.close`, with outcome `fulfilled`, or `partly_fulfilled` when a class is kept for the purpose, a hold or another law (see 31) | MUST | L3 | T02 |

### 5.2 The one-year minimum

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R05 | Before erasing a class, the pipeline computes its minimum as one year from the last processing of that class other than the r.8(3) retention itself (D8), even after account deletion. Processing logs: see 15 | MUST | L4, L7 | T04 |
| R06 | When the trigger means use must stop, all use stops at once and the class moves to the D2 restricted state, used only for the Seventh Schedule purposes. This happens first and is never delayed by doubt: a `TBD` retention, an unknown last processing or a hold delays only the erasure | MUST | L4 | T04, T06 |
| R07 | When the minimum and every hold have passed, the class is erased unless another law needs more; nothing is kept with no end date. An unknown class, unknown last processing or a `TBD` retention keeps the data (restricted, R06) and alerts until a person decides | MUST | L4, P1 | T05, T06 |
| R08 | Consent records keep the period set in 02 (never under one year); this pipeline never shortens it (see 02) | MUST | L4 | T09 |

### 5.3 Holds and processors

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | A hold in `legalHoldRegister` names one data class, a reason and an end date, and never blocks erasure of other classes | MUST | L1, P1 | T07 |
| R10 | Each processor that received the class is told to restrict it now and to erase it only when the minimum ends (never sooner, Case 2); each confirmation is recorded | MUST | L2, L4 | T08 |

### 5.4 Carrying it out

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | A soft-delete flag never counts as erasure; erasure covers every store `dataInventory` lists: databases, files with all versions, caches, search indexes, analytics and exports | MUST | L1 | T05, T11 |
| R12 | Backups expire per D4, and a restore replays the erasure list before the data is used. The list (`erasureLedger`) is kept outside the backed-up database, so a restore cannot roll it back | MUST | P1 | T12 |
| R13 | Each step writes an `auditRecorder` event with the canonical fields and no personal data (see 13) | MUST | P1 | T13 |
| R14 | A scheduled run stops and alerts when its count exceeds the D6 limit, supports a dry run, and is idempotent so it can resume | MUST | P1 | T15 |
| R15 | After erasing, the pipeline searches every `dataInventory` store for the subject; a failed store step or a leftover is retried, alerts to `alertSink`, and the job is not marked done. Files are removed only after the database commit | MUST | L1, P1 | T10, T11 |
| R16 | Database cascades, support tools and hand-run delete scripts do not erase personal data outside this pipeline; a one-off script needs a dry run, a second person's approval and an audit event | MUST | P1 | T14 |

### 5.5 Inactivity erasure (Third Schedule classes only)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R17 | After three years without contact or use of rights (or from Rules commencement, whichever is later), the data is erased through the same pipeline, except what the person needs to access the account or stored virtual tokens | MUST | L5 | T16 |
| R18 | The person is warned through `notifier` at least 48 hours before, and a login, contact or use of rights cancels the erasure | MUST | L6 | T16, T17 |

## 6. Erasure job record

One row per subject, data class and trigger; held by `erasureQueue`. Machine-readable copy: `ErasureRow` in
`../utilities/erasure/erasure.d.mts`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `subjectId`, `classId`, `trigger` | Yes | Caller, checked | `trigger`: `withdrawal`, `purpose_end`, `objection`, `field_removed`, `request`, `inactivity` |
| `requestIds` | When from 31 | Caller | Each rights request waiting on the row |
| `status` | Yes | Pipeline | `pending`, `restricted`, `blocked`, `erased`, `cancelled` |
| `notBefore` | When restricted | Pipeline | Latest of the minimum, the hold's end and the `retentionSchedule` need |
| `keptReason`, `keptBasis` | When kept | Pipeline | `minimum` (r.8(3)), `hold` (hold id), `retention` (legal basis), `purpose` |
| `blockedReason` | When blocked | Pipeline | `unknown_class`, `no_eraser`, `processing_unknown`, `retention_tbd` |
| `restrictedAt` | Once use stopped | Pipeline | Also set on a row blocked for `processing_unknown` or `retention_tbd`: those block the erase step, not the restriction (R06) |
| `confirmations` | Per processor | `processorNotifier` | Recipient, step (`restrict` / `erase`), reference, time |
| `attempts`, `lastError` | Yes | Pipeline | A failed step keeps the row open |

A hold row: `subjectId`, one `classId` from `dataInventory`, `reason` (a reference, no personal data), `endsAt`,
`placedBy`, `releasedAt`. A `retentionSchedule` data-class row: `classId`, `retainDays` (number, `null` or
`TBD — owner`), `basis`, `owner`.

## 7. Job lifecycle

```mermaid
stateDiagram-v2
    [*] --> Pending: erasureQueue.request
    Pending --> Blocked: unknown class or no eraser
    Pending --> Blocked: unknown processing or TBD retention (restricted first, R06)
    Blocked --> Pending: a person decides
    Pending --> Restricted: minimum, hold or other law still runs
    Pending --> Erased: every store erased and re-searched, processors confirmed
    Restricted --> Erased: notBefore passed
    Pending --> Cancelled: inactivity only, login in the 48 hours
```

A failed step leaves the row where it was, with `lastError`, and the next run retries it.

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. List each data class's stores, copies and processors, and every soft delete, cascade and
   delete script. Resolve the bindings and ask D1–D8.
2. **Registers:** fill `dataInventory` (27) and the data-class rows of `retentionSchedule` (D3); build
   `legalHoldRegister` (class, reason, end date). Table SQL: `../utilities/erasure/README.md`.
3. **Erasers:** one `storeErasers` entry per store with `restrict` (D2), `erase` (D1, every copy and version) and
   `holds` (search again); files, caches and indexes run after the database stores.
4. **Processing log:** `processingLog.lastProcessedAt(subjectId, classId)` gives the last processing other than the
   r.8(3) retention itself (D8). The utility's `processingLogFromAudit` reads it from 13's records that carry
   `dataClasses` (which events count: conventions.md, "Processing events").
5. **Queue:** 03, 04, 05 and 31 call `erasureQueue.request`; a worker runs `runDue()` with time from `clockSource`,
   alerts to `alertSink`, a dry run, and the D6 limit. After a restore, run `replay({ since })` before traffic (D4).
6. **Processors:** `processorNotifier` restrict and erase instructions, each confirmed (D5).
7. **Inactivity (D7):** track last contact, enqueue `trigger: "inactivity"` without the account-access and token
   classes, and call `cancelInactivity` on login, contact or use of rights.
8. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/erasure/README.md).
import { createErasureQueue, createLegalHoldRegister, createRetentionSchedule } from "../../../dpdp-kit/skill/utilities/erasure/erasure.mjs";

const legalHoldRegister = createLegalHoldRegister({ adapter: holdAdapter, dataInventory, clockSource });
const retentionSchedule = createRetentionSchedule(retentionRows);           // D3: TBD restricts and keeps the class
const erasureQueue = createErasureQueue({
  adapter: queueAdapter, dataInventory, recipientRegister, legalHoldRegister, retentionSchedule, processingLog,
  storeErasers, processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource,
  erasurePurposeId: "retention-and-erasure", purposeRegister,
  erasureLedger,                     // R12: completed erasures, ids only, on a database that is NOT in the backup set
});

// 03, 31: the caller resolves the classes no other live purpose uses.
await erasureQueue.request({ subjectId, classIds: await purposeRegister.classesOnlyFor(subjectId, purposeId),
  trigger: "withdrawal", requestId });
await erasureQueue.runDue();                                                 // worker and daily schedule

// Per class, in order: keep until max(lastProcessedAt + 1 year, this class's hold, retention need)
// -> before then, or while that date is unknown (TBD, unknown processing): restrict every store,
//    processorNotifier.restrict({ eraseAfter }) (null when unknown), data.restrict; an unknown date then blocks the erase
// -> after: erase database stores, then files; search every store again; processorNotifier.erase;
//    erasureLedger.append per store (a failure keeps the row open, erasure-ledger-failed); data.erase
// After a restore: await erasureQueue.replay({ since: backupTakenAt }) reads the ledger, never the restored queue
// -> close the 31 row: fulfilled, or partly_fulfilled when kept for a hold, a law or the purpose.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (await legalHoldRegister.anyFor(subjectId)) return;` | One hold blocks every class | R09 |
| Erasing every class at once on account deletion | Inside the r.8(3) one-year minimum | R05, R06 |
| `processorNotifier.erase(...)` on the day of the request | The processor must also keep the minimum (Case 2) | R10 |
| `user.deleted = true` | A flag is not erasure; every query that forgets it leaks | R11 |
| Unknown class or `TBD` retention treated as "erase" | Data a law may need is gone for good | R07 |
| `if (retention === "TBD") return;` before restricting | The class stays in ordinary use while the owner decides | R06 |
| `ON DELETE CASCADE` from `users` to personal-data tables | Erases outside the pipeline: no minimum, hold, audit or processor step | R16 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/erasure/erasure.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Withdraw consent, and separately end a test purpose; repeat the same request | Each class restricted or erased at once, none left pending or only flagged; the repeat creates no new job | T, unit |
| T02 | R02, R04 | Submit an erasure request with one class past the minimum, one needed by a law, one needed for the purpose | First erased; others kept with reason and basis; the 31 row goes `in_progress` then closes `partly_fulfilled` (`fulfilled` when only the minimum applies) | T, unit |
| T03 | R03 | Request erasure of data held only under s.7(i) | Refused through 31 with the reason and ground | T, end to end |
| T04 | R05, R06 | Delete a test account with data processed 30 days ago; then call the normal app routes | Restricted, not erased; erasure due exactly one year from that processing (Case 1); routes return none of it | T unit, end to end |
| T05 | R07, R11 | Move the clock to one day before, then to, the end of the minimum | Nothing due the day before; then erased from every store in `dataInventory`, files after the database, including file versions, caches and the search index | T unit, end to end |
| T06 | R06, R07 | Run a job for an unknown class, a store with no eraser, a class with no known last processing, and a class with `TBD` retention (with a hold on it too) | Each kept and `blocked`, one alert each, nothing erased; the last two restricted at once in every store, processors told to restrict with no erase date; the 31 row goes `on_hold`, not closed | T, unit |
| T07 | R09 | Put a hold on one class and run a request; try a hold with no class, no end date or a past end date | That class kept to the hold's end and erased after it; the other classes erased; bad holds refused | T, unit |
| T08 | R10 | Run a job for a class a processor received, inside the minimum and after it; make the processor not confirm | Restrict instruction now with the erase-after date, erase instruction only when due; both confirmations stored; unconfirmed: alert, job open | T, unit |
| T09 | R08 | Erase a test person; compare the configured consent retention with 02 D3 | Consent records stay, kept with basis "see 02"; configuration matches | T unit, E |
| T10 | R15 | Make the database store fail during erasure; run again | Job open with `store_failed`, alert raised, file store untouched; retried on the next run | T, unit |
| T11 | R11, R15 | Make one store keep the data (soft delete) after `erase` | The re-search finds it: job open with `leftover`, alert raised | T, unit |
| T12 | R12 | Restore a test backup taken before an erasure (data and queue tables), run the replay | The class is erased again from the ledger alone and checked before use | T unit, end to end |
| T13 | R13 | Run restrict and erase with the real `auditRecorder`; grep the records for the test person's name, email and phone | Every record has the canonical fields, the erasure `purposeId` and actor `service`; none found | T, unit |
| T14 | R16 | Grep for `ON DELETE CASCADE` and `DELETE FROM` on personal-data tables; review a one-off script's record | Only pipeline code; the script has a dry run, a second approval and an audit event | E |
| T15 | R14 | Seed a run above the D6 limit; run a dry run; stop a run part-way and run again | Stops, erases nothing, alerts; dry run changes nothing; the rerun finishes without repeating erased rows | T, unit |
| T16 | R17, R18 | If D7 applies: run inactivity erasure for a person inactive three years; check the excepted classes | Warning sent once; nothing erased for 48 hours; then erased; account-access and stored-token classes not enqueued | T unit, E |
| T17 | R18 | If D7 applies: log in during the warning window | The erasure is cancelled and the data stays | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| `dataInventory`, `retentionSchedule` per class, `legalHoldRegister` entries with reasons and end dates | Register files and the hold table | Life of the product |
| Sample `data.restrict` and `data.erase` records (no personal data), processor instructions with confirmations | Audit store, `erasure_jobs.confirmations` | Per 15 |
| Purge job configuration, a dry-run output, a safety-limit test alert, backup expiry and replay procedure | CI artefact, runbook | Life of the product |
| If D7 applies: a sample 48-hour warning and a cancellation record | Test fixtures | Life of the product |
| Test report mapping T01–T17 to R01–R18 | CI artefact | Life of the product |

## 11. Known limitations and decisions for counsel

1. **D8 start of the minimum** is the kit's reading of r.8(3) with s.2(x); the legal owner confirms it.
2. **D3 retention per class** and each other-law basis are `TBD — owner` until set; the pipeline restricts such
   classes at once and keeps them, unerased, until the owner decides.
3. **Purpose need (s.12(3))** is answered by the host per class (`purposeNeed`); the utility cannot know an open order.
4. **Restricted inactivity jobs** cannot be cancelled by `cancelInactivity`; a login after restriction needs a person.
