# Control 15: Retain Logs for 12 Months (keep processing and security logs for at least a year, protected, then erase them on schedule)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 15 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Infra |
| Category | Security safeguards, logging and retention |
| DPDP | Act s.8(5), s.8(7); Rules r.6(1)(b), r.6(1)(c), r.6(1)(e), r.6(1)(f), r.8(3), Seventh Schedule. See `../reference/dpdp-law.md` |
| Also | CERT-In Directions of 28 Apr 2022, directions (i) and (iv) (not DPDP); NIST SP 800-92; OWASP Logging Cheat Sheet |
| Commencement | r.6 and r.8: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data keeps logs of that processing. Only §5.1 R07 depends on D2 |
| Owner (control) | Security lead |
| Owner (implementation) | Platform or infrastructure lead |
| Bindings | `logInventory`, `retentionSchedule`, `legalHoldRegister`, `recipientRegister`, `logExpiryJob`, `logIntegrity`, `auditRecorder`, `authorizationGuard`, `redactionFilter`, `secretStore`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/logretention/` (`logretention.mjs`, types in `logretention.d.mts`, tests in `logretention.test.mjs` named by T-ID) |
| Related controls | 13 CRUD Logs, 14 Failed Attempts, 16 SIEM Forwarding, 17 Delete Pipeline, 27 Data Flows |

## 1. Objective

Every log of the processing of personal data is kept for at least one year from that processing, then erased on
schedule unless another law or a hold needs it (r.8(3)). While kept, logs are protected from change, tampering is
detectable, and only named roles read them, for security and the Seventh Schedule purposes (r.6(1)(b), (c), (e)).

## 2. Scope

**In scope:** every store that holds logs: app, database audit tables, cloud log services, files, archives, backups,
the SIEM and processors; their retention settings, integrity, readers, clocks, capacity and the expiry job.

**Owned elsewhere:** what is logged and the record fields (see 13); shipping to the SIEM and alert thresholds (see
16); retention and erasure of personal data itself under r.8(3), and `legalHoldRegister` (see 17); the register
format (see 27); the CERT-In 6-hour report and incident evidence holds (see 36).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | r.8(3), Seventh Schedule | Retain "such personal data, associated traffic data and other logs of the processing for a minimum period of one year from the date of such processing", then "cause such personal data and logs to be erased" unless another law needs them longer; even after the account is deleted (Illustration Case 1) and at processors (Case 2) | Rule |
| L2 | r.6(1)(e) | Keep logs and personal data for one year to detect, investigate and remediate unauthorised access | Rule |
| L3 | r.6(1)(c) | "Visibility on the accessing of such personal data, through appropriate logs, monitoring and review" | Rule |
| L4 | r.6(1)(b) | Access control to computer resources | Rule |
| L5 | r.6(1)(f) | Security clauses in processor contracts | Rule |
| L6 | s.8(5), s.8(7) | Reasonable security safeguards; erase when the purpose ends unless a law needs retention | Law |
| L7 | CERT-In Directions of 28 Apr 2022, (i) and (iv) | ICT system logs kept for a rolling 180 days within Indian jurisdiction; clocks synchronised to NIC or NPL NTP servers. Not DPDP | Other law |
| S1 | NIST SP 800-92 | Log rotation, central storage, integrity protection of logs | Standard |
| S2 | OWASP Logging Cheat Sheet | Protection of logs, failure handling, alerting when logging fails | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Ceiling after the one-year minimum | Erase at the minimum plus the expiry job's interval / a longer period required by another law (for example RBI, IRDAI, SEBI), named with its basis | The minimum plus the job interval, because r.8(3) says erase after the year "unless further retention is required" by law; any longer ceiling is `TBD — legal owner` and must cite that law | Legal owner |
| D2 | Does CERT-In apply? | Yes / no, with the reason recorded | Yes, because the Directions cover service providers, intermediaries, data centres, body corporates and government bodies, which includes most companies operating in India | Legal owner |
| D3 | Logs in scope | Audit and security logs only / every log that records processing of personal data (audit, security events, access and request logs, processor logs) / everything | The second, because r.8(3) covers "logs of the processing"; pure metrics with no personal data may follow a shorter policy period | Security lead and DPO |
| D4 | Storage tiers | One searchable store for the full period / searchable for a window, then archive | Searchable for 90 days, then archive with a stated retrieval time (policy), because cost grows with search volume and investigations mostly look at recent data | Platform lead |
| D5 | Integrity method | Append-only permissions plus signed per-batch digests / write-once (object lock) storage / both | Append-only plus signed digests, because it works on any store; add object lock where the platform offers it | Security lead |
| D6 | Disposal method | Drop whole time partitions or archive objects / delete rows / destroy per-period encryption keys | Drop partitions and use storage lifecycle rules, because row deletion leaves copies and misses archives. Key destruction counts as erasure only if no backup or escrow copy of the key exists | Platform lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Periods

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every store that holds logs (app, database audit tables, cloud log service, files, archives, backups, SIEM, processors) is in `logInventory` with content, owner, location and period | MUST | L3 | T01 |
| R02 | Each log type has a row in `retentionSchedule` with minimum, ceiling (D1), basis and owner | MUST | L1 | T02 |
| R03 | Logs of processing are kept for at least one year from the date of the processing they record, including after the person's account is deleted | MUST | L1, L2 | T03, T04, T18 |
| R04 | Processors that hold logs of processing done for the product keep them for at least one year, under a contract clause, and erase them after | MUST | L1, L5 | T01, T05 |
| R05 | After the ceiling, logs are erased from every copy, including archives, backups and the SIEM, unless another law or a legal hold requires more; key destruction counts only with no backup or escrow copy of the key (D6) | MUST | L1, L6 | T06, T16, T18 |
| R06 | While retained, logs are used only for security investigation and the Seventh Schedule purposes, not for analytics or marketing | MUST | L1 | T07 |
| R07 | Where D2 says CERT-In applies, ICT system logs are also kept for a rolling 180 days with a copy within Indian jurisdiction | MUST | L7 | T08 |
| R08 | The period configured in each store equals the `retentionSchedule` value; a store with no setting counts as non-compliant | MUST | P1 | T09 |
| R09 | Local log files rotate by time and size, and a rotated file reaches the central store before it is removed from the host | MUST | S1 | T15 |
| R10 | `logInventory`, `retentionSchedule` and open holds are reviewed at least yearly and whenever a log store is added | MUST | P1 | T15 |

### 5.2 Protection

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | The application and ordinary users cannot update or delete retained logs; no cascade, reset or cleanup action removes them | MUST | L4 | T10 |
| R12 | Alteration or removal of a log record is detectable through `logIntegrity` (D5) | MUST | S1 | T11 |
| R13 | Only named roles can read retained logs, and every read is itself recorded through `auditRecorder`; nobody is the only reviewer of logs of their own actions | MUST | L4, L3 | T12 |
| R14 | A change to a retention setting or a hold is made by a named administrator and recorded | MUST | P1 | T13 |

### 5.3 Clock, capacity and expiry

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R15 | Log times are UTC with milliseconds from `clockSource`, synchronised to NIC or NPL NTP servers where D2 says CERT-In applies | MUST | L7 | T14 |
| R16 | Storage at 80 percent and failed log writes raise an alert; logging does not stop silently | MUST | P1, S2 | T17 |
| R17 | Expired logs are erased only by `logExpiryJob` on a schedule, never by hand, and the job skips anything in `legalHoldRegister` | MUST | P1 | T18 |
| R18 | Each run writes a disposal record: date, store, time range, count, method | MUST | P1 | T18 |

## 6. Configuration baseline

Deliverable: `.dpdp-kit/log-retention.yaml` (or the register files in `docs/dpdp/`), the applied settings and the
expiry job with its disposal records.

| Setting | Required value | Where |
|---|---|---|
| Minimum per log type | At least 365 days from the processing (R03) | `retentionSchedule` log row `minimumDays` |
| Ceiling | Minimum plus job interval; longer only with `ceilingBasis` naming the law; `TBD — owner` keeps the logs (D1) | `retentionSchedule` `ceilingDays` |
| Store period | Equals the applied setting; full-period copy for each type; only a D4 search tier is shorter | `logInventory` `periodDays`, store config |
| India copy (D2 yes) | A store in India keeping at least 180 days for each ICT log type | `logInventory` `location`, `periodDays` |
| Readers | Named roles per log type; `logs:read` in 07's catalogue | `retentionSchedule` `readers` |
| Integrity | Signed, hash-chained manifest per exported batch; object lock where offered (D5) | `logIntegrity`, storage |
| App database account | INSERT only on log tables; no UPDATE, DELETE, TRUNCATE (R11) | Database grants, 13's triggers |
| Clocks | UTC, NTP to NIC or NPL where D2 yes, alert on drift | Hosts, `clockSource` |
| Capacity | Alert at 80 percent of log storage | Monitoring, `alertSink` |

```yaml
log_types:
  - type: audit            # from 13
    stores: [app-db.audit_events, siem]
    minimum: "1 year from processing"   # r.8(3)
    ceiling: "minimum + job interval"   # D1; longer only with a named law
    cert_in_india_copy: true            # D2
    searchable_days: 90                 # D4
    integrity: append-only + signed digest   # D5
    readers: [security-admin, auditor]
    owner: <role>
processors:
  - name: <processor>
    contract_clause: "keep logs ≥ 1 year, erase after, confirm"
disposal_records:
  - { date: <date>, store: <name>, range: <from–to>, count: <n>, method: partition-drop }
```

## 7. Expiry flow

```mermaid
sequenceDiagram
    participant J as logExpiryJob (schedule)
    participant P as logInventory and retentionSchedule
    participant H as legalHoldRegister (17)
    participant S as Each log store (live, archive, backup, SIEM)
    participant D as Disposal records and auditRecorder
    J->>P: cutoff = now - ceiling (TBD: keep, alert)
    J->>S: entries older than the cutoff
    J->>H: active hold on the subject for the entry's classes?
    J->>S: erase older than the cutoff, keep held entries
    J->>S: search again: anything left?
    J->>D: one disposal record and one data.erase per store, in one transaction
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and its infrastructure; list every log store in `logInventory`, including processors from
   `recipientRegister`. Resolve the bindings, then ask D1–D6.
2. Fill `retentionSchedule` per log type (D1, D3), marking the ceiling `TBD — owner` if not decided. Load both with
   `loadLogPlan` at start-up.
3. Apply the period in each store (cloud retention setting, rotation, partitions, lifecycle rules) through
   `logAdmin.applySetting`, and check it with `checkAppliedSettings` against an export of the real settings.
4. Set up tiers (D4) and integrity (D5) with `logIntegrity` (seal each exported batch; 16 forwards the same batch
   shape); remove update and delete rights from the application account.
5. Restrict read access to named roles through `authorizationGuard` and record reads through `auditRecorder`
   (`logReader`); keep a review roster with a second reviewer for each reader.
6. Configure clock sync on every host from `clockSource`, and alerts on drift, capacity and failed writes to
   `alertSink` (`logMonitor`).
7. Build `logExpiryJob` (D6) with the `legalHoldRegister` check and disposal records; test it on dated sample data.
8. Add the retention and erasure clause to each processor contract in `recipientRegister`; if D2 is yes, configure the
   180-day India copy.
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/logretention/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/logretention/README.md).
import { loadLogPlan, createLogExpiryJob, createLogReader, createLogIntegrity, buildBatch }
  from "../../../dpdp-kit/skill/utilities/logretention/logretention.mjs";

const logPlan = loadLogPlan({ logInventory, retentionSchedule: retentionRows },   // R01–R05, R07: refuses a bad plan
  { certIn: true, recipientRegister, dataInventory });                             // D2; TBD ceiling -> provisional
const logExpiryJob = createLogExpiryJob({ logPlan, logStores, legalHoldRegister, adapter: logAdapter, auditRecorder,
  alertSink, clockSource, purposeId: "retention-and-erasure" });
await logExpiryJob.run();          // daily: past the ceiling only, holds skipped, re-searched, one disposal record per store

const logReader = createLogReader({ logPlan, logStores, authorizationGuard, purposeRegister, auditRecorder,
  redactionFilter }, { allowedPurposeIds: ["security-monitoring"] });              // R06: never analytics or marketing
const out = await logReader.read({ ...auditContext.fromRequest(req), purposeId: "security-monitoring" },
  { logType: "audit", subjectId });                                                // R13: named role, data.list written first

const logIntegrity = createLogIntegrity({ adapter: logAdapter, secretStore, alertSink, clockSource });
const batch = buildBatch({ logType: "audit", store: "audit-archive", records });   // UTC ms times only (R15)
await logIntegrity.seal(batch);                                                    // R12: digest, chain, signature
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `DELETE FROM audit_records WHERE at < now() - interval '90 days'` in the app's cleanup cron | Inside the one-year minimum, by the app account, with no hold check or record | R03, R11, R17 |
| Erasing the live table only | Archive, backup and SIEM copies stay past the ceiling | R05 |
| Cloud log retention left at the provider default ("never expire") | The setting differs from the register and the ceiling is never applied | R05, R08 |
| `ON DELETE CASCADE` from `users` to log tables | Deleting an account removes its processing logs (Case 1) | R03, R11 |
| Giving the analytics team read access to the log bucket | Logs used outside the Seventh Schedule purposes | R06, R13 |
| `cron: rm /var/log/app/*.gz` after rotation | Files removed before they reach the central store | R09 |
| Host clocks in local time with no NTP | Records cannot be ordered or matched to CERT-In reports | R15 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/logretention/logretention.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R04 | Search code and infrastructure for log stores; load an inventory with a store missing owner or period, a store with no row, a row naming an unlisted store; compare applied settings that include an unlisted store | Every store found is in `logInventory`, and every processor in `recipientRegister` that holds logs is listed; each bad input is refused; the unlisted store is a finding | T unit, E |
| T02 | R02 | Load rows missing owner or basis, a ceiling past the minimum with no law named, and a `TBD — owner` ceiling | Each log type has minimum, ceiling, basis and owner in `retentionSchedule`; the bad rows are refused; the TBD type is listed as provisional | T, unit |
| T03 | R03 | Load a minimum under 365 days, a ceiling under the minimum and a short store that is not a search tier; read the oldest entry in each store | Refused; the oldest entry in each store is at least one year old, or the store is younger than a year | T unit, E |
| T04 | R03 | Delete a test account; run the expiry job during the following year; read its logs as an auditor | Its processing logs are still present and readable by an auditor role | T unit, end to end |
| T05 | R04 | Load a processor log store with no contract clause, and one naming a recipient that is not a processor; review each contract | Both refused; each processor contract has the retention and erasure clause | T unit, E |
| T06 | R05 | Seed entries past the ceiling in the live store, archive, backups and SIEM; run the job; make one store keep the data and remove another's eraser | Entries older than the ceiling are gone from the live store, archive, backups and SIEM after the job runs; the store that kept them and the one with no eraser alert and record a failure | T unit, end to end |
| T07 | R06 | Read retained logs for an analytics purpose, and as a marketing role | Both refused (403) and recorded | T unit, end to end |
| T08 | R07 | If D2 is yes: load a type with no India store keeping 180 days; run the job; read a 179-day-old entry from the India-region copy | Refused; the entry from 179 days ago is present in the India-region copy | T unit, E |
| T09 | R08, R05 | Compare an export of each store's applied setting with the register; leave one store unset; load a store keeping more than the ceiling | Each store's applied setting equals the register value (export attached); the unset store and the over-ceiling store are findings | T unit, E |
| T10 | R11 | As the application database account, UPDATE and DELETE a log row; run a reset and an account-delete cascade; inspect the adapters | "Permission denied" on UPDATE and DELETE; log rows intact; the adapters have no update or delete | T unit, database |
| T11 | R12 | Seal batches; change one archived record, remove one, change a manifest digest, remove a middle batch | Each change is detected by the integrity check and alerts | T, unit |
| T12 | R13 | Read as a user without a named role; read as a permitted role with the audit store up, then down; check the review roster | The first is refused; a permitted read creates a record, and with the store down it is refused; the review roster shows a second reviewer for each log reader's own actions | T unit, end to end |
| T13 | R14 | Change a retention setting and place a hold without the admin role, then with it | Refused without; with it, a record names the administrator | T unit, end to end |
| T14 | R15 | Write records; check a batch with a non-UTC time; compare host clocks with `clockSource` | Timestamps are UTC with milliseconds; the bad time is refused; host clocks agree within the documented drift, and drift alerts | T unit, E |
| T15 | R09, R10 | Replace a host after a rotation; check a rotated file's digest before removal; check the review date and stores added since | Its rotated files are already in the central store; the last yearly review is dated, and a store added since appears in `logInventory` and makes the review due | T unit, E |
| T16 | R05 | If D6 uses key destruction: load a key-destroy store without "no copies"; read the key management record | Refused; the record shows no backup or escrow copy of destroyed keys | T unit, E |
| T17 | R16 | Report storage at 80 percent; force a log write failure | Each raises an alert, and logging continues | T unit, end to end |
| T18 | R03, R05, R17, R18 | Seed one entry just inside the period, one just outside, one under a hold; run the job, a dry run, a TBD ceiling and a failed hold check | The entry just inside survives, the one just outside is erased, the held one is skipped, and a disposal record is written; the dry run, TBD and failed check erase nothing | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| `logInventory` and `retentionSchedule`, with owners and review dates | `docs/dpdp/` registers | Life of the product |
| Exports of the applied retention setting in each store, and the `checkAppliedSettings` result | Cloud and database configuration | Life of the product |
| The oldest retained entry per store, and the deleted-account test result | `checkOldestEntries`, test report | Retention period |
| Integrity configuration, manifests and the tamper-detection test result | `log_manifests`, CI artefact | Life of the product |
| Expiry job configuration, test output, disposal records and the hold register | `log_disposals`, `legalHoldRegister` | Life of the product |
| Processor contract clauses; if CERT-In applies, the India-region copy configuration | Contracts, infrastructure | Life of the contract |
| The answers to D1–D6 | `.dpdp-kit/project-bindings.md` | Life of the product |

## 11. Known limitations and decisions for counsel

1. **Ceiling (D1):** a ceiling longer than the minimum needs a named law; until the legal owner decides, the ceiling
   is `TBD — legal owner`, the job keeps those logs and alerts on every run.
2. **When the year starts:** the minimum counts from the processing each entry records (its `at`); the kit does not
   restart it for later reads of the log itself.
3. **Holds:** 17's holds are per person and data class. A log entry is kept when its subject has a hold on one of the
   entry's `dataClasses` or the type's `holdClasses`. An incident evidence hold over a time range with no subject is
   36's; until it exists, stop the job for the affected stores.
4. **Integrity key:** signed digests detect change by anyone without the key. Keep it readable by the sealing job only,
   and add object lock (D5 "both") where an insider with that key is in the threat model.
5. **CERT-In (D2):** the Directions are not DPDP; whether they apply is a legal decision recorded with its reason.
