# Control 28: Mask PII Outside Production (no real personal data in dev, test, UAT or demo)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 28 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Process (data handling for non-production environments) |
| Category | Security safeguards, test data |
| DPDP | Act s.8(5); Rules r.6(1)(a) "obfuscation, masking", r.6(1)(b), r.6(1)(g) |
| Also | NIST SP 800-188 (de-identification); ISO/IEC 20889; OWASP ASVS 5.0 V14 (data protection) |
| Commencement | Security safeguards (r.6): 13 May 2027. s.8(5): from its notified date. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every project has at least a developer machine and test fixtures |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead, with the data owner for D2 approvals |
| Bindings | `nonProdEnvironments`, `dataInventory`, `maskingTool`, `seedDataSource`, `refreshProcedure`, `piiScanner`, `secretStore`, `authorizationGuard`, `auditRecorder`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/masking/` (`masking.mjs`, types in `masking.d.mts`, tests in `masking.test.mjs` named by T-ID) |
| Related controls | 05 Remove Unnecessary Fields (on-screen masking for users is not this control), 23 Vulnerability scans, 24 Security UAT, 26 Secrets, 27 Data-flow map, 43 Network segmentation |

## 1. Objective

Dev, QA, UAT, demo and pre-prod hold no real personal data (s.8(5), r.6(1)(a)). They use synthetic data, or a copy of
production that was irreversibly masked inside the production boundary before it moved. An environment that must hold
real data is treated as production for every control.

## 2. Scope

**In scope:** every environment in `nonProdEnvironments`, how each is filled (seeds, refreshes, restores), and its
logs, backups, analytics, test fixtures, screenshots and bug reports.

**Owned elsewhere:** on-screen masking and field minimisation for users (see 05); secret storage and key separation
rules (see 26); the field list itself (see 27); network separation of environments (see 43).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(5) | Reasonable security safeguards to prevent personal data breach | Law |
| L2 | r.6(1)(a) | Securing personal data through encryption, obfuscation, masking | Rule |
| L3 | r.6(1)(b) | Access control over the computer resources that process personal data | Rule |
| L4 | r.6(1)(g) | Effective organisational measures for the safeguards | Rule |
| S1 | NIST SP 800-188 | De-identification: keyed, irreversible pseudonyms; generalise quasi-identifiers | Standard |
| S2 | ISO/IEC 20889 | De-identification techniques, including generalisation and masking | Standard |
| S3 | OWASP ASVS 5.0 V14 | Data protection: sensitive data does not leak into logs, caches and non-production copies | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Synthetic or masked copy? | Synthetic seed data / masked copy of production | Synthetic seed data (`seedDataSource`) for dev and QA; a masked copy only for pre-prod performance or migration tests, because synthetic data cannot leak anyone | Engineering lead |
| D2 | Who approves a masked refresh? | Data owner per refresh / standing approval | The data owner, per refresh; pre-prod only. The kit adds that the person who runs the refresh cannot approve it (P1) | Data owner |
| D3 | Can a non-prod environment hold real data? | Never / allowed as a recorded exception | Never. If the business insists (for example client acceptance on live data), that environment gets production access control, logging and retention, and the exception is recorded with an owner and end date | Security lead |
| D4 | Sample size for checks | A number of rows per personal-data table per refresh | 20 random rows per personal-data table per refresh (policy) | Security lead |
| D5 | Which values mark data as synthetic? | Reserved names and a phone prefix / the team's own list | Email domains reserved by RFC 2606 and RFC 6761 (`example.test`, `.invalid`); mobile prefix `99999`. India has no reserved fictional mobile range, so any prefix hides real numbers that share it from the scanner (P1) | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Where non-production data comes from

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | A raw production dump or snapshot is never restored into a non-production environment | MUST | L2 | T01 |
| R02 | Masking runs inside the production boundary; only the masked output leaves it | MUST | L2 | T02 |
| R03 | The unmasked working copy inside production is deleted as soon as masking finishes, and the time is recorded | MUST | L1 | T02 |
| R14 | An environment holding real data is treated as production for every control, under a D3 exception with an owner and end date | MUST | L1, L3 | T14 |
| R15 | A non-production deployment refuses to start when a connection string, endpoint or key id names production | SHOULD | L1, P1 | T15 |

### 5.2 How masking works

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R04 | Every personal-data field in `dataInventory` (27) is masked: names, emails, phones, dates of birth, government IDs, addresses, bank details, health data, free text, uploaded files. A column the masking plan does not name is refused | MUST | L2 | T03, T04 |
| R05 | Masking is irreversible: deterministic values use a keyed HMAC whose key is generated per run and thrown away; never a plain hash, base64 or reversible encryption | MUST | S1 | T05 |
| R06 | Masked values keep format and referential integrity: same input, same output across tables; valid email and phone formats; the masked rows still meet the schema's constraints (fixed system ids such as 13's `unattributed` kept, a NOT NULL or CHECK-listed sensitive status set to one valid value, JSON columns still valid) | SHOULD | P1 | T06 |
| R07 | Quasi-identifiers are generalised (birth date to year, pin code to district) so rows cannot be re-linked | MUST | S1, S2 | T07 |
| R08 | Free text and uploaded files are replaced with placeholders, not partly masked; in a JSON column every string value is replaced and the JSON stays valid | MUST | L2 | T08 |

### 5.3 Around the environment

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | Non-production uses its own encryption keys and secrets; production keys never leave production (see 26) | MUST | L1 | T09 |
| R10 | Non-production integrations point at vendor sandboxes; mail and SMS go to a sink or an allow-list of test addresses | MUST | L1 | T10 |
| R11 | Non-production logs, backups, analytics and test fixtures follow the same rules; no real data in fixtures, screenshots or bug reports | MUST | L4, S3 | T11 |
| R12 | `piiScanner` runs after every refresh and weekly, looking for real-looking IDs, phone numbers and email domains; each hit gets a ticket. A refresh is masked into staging and published only when the D4 sample of the staged output is clean: a hit deletes the staged output and nothing is published | MUST | P1 | T12 |
| R13 | Each refresh is recorded: date, source, masking version, approver (D2), row counts, sample check result (D4), scan result | MUST | P1 | T13 |

## 6. Refresh record specification

One record per masked refresh, append-only (`createRefreshLog` in `../utilities/masking/`). The operator sends the
entry; the server sets `id`, `doneBy` and `at`. Synthetic-only environments (D1) have no refresh record.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `id` | Yes | Server | Never from the request |
| `environment`, `sourceSnapshot`, `maskingVersion` | Yes | Operator | `maskingVersion` is the masking plan's `version` |
| `approverId` | Yes | Operator, checked | Holds the approve permission (D2) and is not `doneBy` |
| `maskedAt`, `unmaskedDeletedAt` | Yes | Operator | ISO-8601 UTC; deletion not before masking finished (R03) |
| `tables` | Yes | Operator | Per table: `rows`, `sampled` (at least D4 or the whole table), `sampleHits` (must be 0) |
| `scan` | Yes | Operator, from `piiScanner` | `at`, `hits`, one ticket per hit |
| `doneBy`, `at` | Yes | Server, from the session and `clockSource` | Audited as `data.create` on `nonprod-refresh` in the same transaction |

## 7. Refresh flow

```mermaid
flowchart LR
  S[Snapshot inside production] --> M[Mask with per-run key: maskingTool] --> D[Delete unmasked copy] --> X[Move masked copy out]
  X --> K[Re-encrypt with non-prod keys from secretStore] --> C[piiScanner and D4 sample] --> R[Refresh record, approved by data owner]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. List `nonProdEnvironments` and how each was filled; check DB names, refresh scripts,
   buckets, backups and fixtures. Resolve the bindings and ask D1–D5.
2. Take the field list from `dataInventory` (27) and write the masking plan: one rule per field, `keep` only for
   columns that hold no personal data. Where the inventory lists keys, statuses and timestamps too, mask keys so joins
   survive (fixed system ids such as 13's `unattributed` stay as they are), shift timestamps by one offset per run,
   keep a status only with a reviewed reason that it identifies no one (a sensitive one that is NOT NULL or
   CHECK-listed gets one fixed valid value), and mask JSON columns leaf by leaf, so the masked copy still loads into
   the same schema.
3. Build `seedDataSource` (factories that produce D5 synthetic values) for dev and QA.
4. Configure `maskingTool` to run inside production: a SQL job, PostgreSQL Anonymizer, a commercial tool, or the
   utility's `createMasker` in a JavaScript job.
5. Write `refreshProcedure`: snapshot → mask into staging → scan the staged D4 sample (a hit deletes the staging
   output and stops) → delete unmasked copy → move → re-encrypt with non-prod keys from `secretStore` → weekly
   scan → record (`createRefreshLog`, which asks `authorizationGuard` and writes through
   `auditRecorder`).
6. Point integrations at sandboxes; set the mail and SMS sink; run `createNonProdGuard(...).check` at start-up of
   every non-prod deployment; schedule `piiScanner` weekly and run it on fixtures in CI.
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: a masking job inside production, then the start-up check of a non-prod deployment.
// Path is relative to your file; from server/src/dpdp/ it is ../../../ (see ../utilities/masking/README.md).
import { createMasker, createNonProdGuard, runRefresh } from "../../../dpdp-kit/skill/utilities/masking/masking.mjs";
// readSnapshot, writeStaged, countStaged, sampleStaged, moveToTarget and dropStaging are the job's own I/O; the rest
// are bindings and settings from project-bindings.md.

const result = await runRefresh({ alertSink, clockSource,
  mask: async () => {                                                      // masked rows go to STAGING, never the target
    const masker = createMasker({ dataInventory }, { plan: maskingPlan }); // refuses a plan missing any inventory field
    try {
      for await (const batch of readSnapshot("users")) await writeStaged("users", batch.map((r) => masker.maskRow("postgres-main", r, { table: "users" })));
    } finally {
      masker.close();                                                      // the HMAC key is gone: no way back
    }
    return { tables: { users: await countStaged("users") } };
  },
  sample: (staged, table, size) => sampleStaged(table, size),              // D4 sample of the staged output
  publish: () => moveToTarget(),                                           // only after every sample is clean
  discard: () => dropStaging(),                                            // a hit: staging deleted, nothing published, alerted
});
if (!result.published) throw new Error("refresh stopped: real-looking values in the masked output");

const nonProdGuard = createNonProdGuard({ clockSource, alertSink }, { productionMarkers, productionKeyIds });
await nonProdGuard.check({ environment, endpoints: { db: databaseUrl, payments: paymentsUrl }, keyIds, outbound: "sink" });
```

```sql
-- PostgreSQL (shape) when masking in SQL: runs on a restored snapshot INSIDE production. :mask_key is random per run, never stored.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
UPDATE users SET
  full_name = 'User ' || id,
  email     = 'u' || translate(left(encode(hmac(lower(email), :'mask_key', 'sha256'), 'hex'), 16), '0123456789', 'ghijklmnop')
              || '@example.test',                                  -- letters only: no digit run for the scanner
  phone     = '99999' || lpad((id % 100000)::text, 5, '0'),
  dob       = make_date(extract(year FROM dob)::int, 1, 1),        -- generalise to year
  gov_id    = NULL,
  pincode   = left(pincode, 3) || '000';
UPDATE tickets SET body = '[masked text]';
UPDATE documents SET storage_key = 'placeholders/sample.pdf';        -- files replaced, not copied
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `pg_dump prod \| psql staging` in a refresh script | Real data leaves production unmasked | R01 |
| Masking job run in the staging account on a copied snapshot | The unmasked copy already left production | R02 |
| `email = md5(email)` or `encode(email::bytea, 'base64')` | Anyone with a list of emails can recompute or decode it | R05 |
| A fixed masking key kept in the repo "so refreshes match" | Whoever has the key can rebuild the mapping | R05 |
| Copying `notes` with digits replaced by `X` | Names and addresses in free text remain | R08 |
| Staging `.env` holding the production KMS key id or the live payment URL | Production keys and vendors reached from non-prod | R09, R10 |
| A test fixture with a teammate's real phone number | Real data in the repository and every clone | R11 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/masking/masking.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Read every refresh, restore and seed script and job | No restore of a raw production snapshot into a non-prod account | E |
| T02 | R02, R03 | Check the masking job's run location; submit a refresh record with no deletion time, then one with deletion before masking finished | Runs in the production account; both records refused | E, T unit |
| T03 | R04 | Sample D4 rows per personal-data table in each environment and scan them | No real-looking values; the same scan on raw rows finds them | T, unit and database |
| T04 | R04 | Check the masking plan against `dataInventory`; drop one field, mark one `keep` without a reason; mask a row with a column not in the plan, and a kept column holding an email | Complete plan passes; each gap is named and the masker refuses to start; both rows are refused | T, unit |
| T05 | R05 | Mask the same value twice in one run and once in another; compare with an unkeyed hash and base64; use the masker after `close()`; grep the masking script for `md5(`, unkeyed `sha256(`, `encode(...,'base64')`, reversible encryption | Same within a run, different across runs, matches neither; refused after close; no match in the script | T unit, E |
| T06 | R06 | Mask one email and customer ref in two tables; check formats; load the masked rows into the original schema with its constraints, including audit rows by `unattributed` and a sensitive NOT NULL status with a CHECK list; run the host's join tests and form validators on masked data | Same masked value in both tables; valid email and 10-digit mobile; fixed system ids kept; the rows load and joins match; validators pass | T unit, end to end |
| T07 | R07 | Mask birth dates and pin codes, including unreadable values | Year only (`YYYY-01-01`); three digits then `000`; unreadable values become null | T, unit |
| T08 | R08 | Mask free text, a JSON column and file keys; load the JSON into a `CHECK (json_valid(...))` column; open 5 random uploaded files in non-prod | All are placeholders; the JSON loads with its structure and no original string | T unit, E |
| T09 | R09 | Start a non-prod deployment configured with a production key id, then with production key material under a non-prod name (keyed fingerprint); compare non-prod key ids and secret fingerprints with production | Start refused each time, naming the setting; all differ | T unit, E |
| T10 | R10 | Start non-prod with a live vendor endpoint and with live outbound mail; trigger a password-reset email in non-prod | Start refused; the email lands in the sink or allow-list only | T unit, end to end |
| T11 | R11 | Scan test fixtures, logs and bug-report attachments for real email domains, 10-digit mobiles, Aadhaar-like 12-digit and PAN numbers | No hits; synthetic D5 values pass | T, unit and CI |
| T12 | R12 | Check the latest `piiScanner` run date; submit a refresh record with fewer tickets than hits, and with no scan; run a refresh whose staged output holds one planted real-looking value | Within a week, zero hits or each hit ticketed; both records refused; the planted refresh publishes nothing and its staging output is deleted | T unit, E |
| T13 | R13 | Record a complete refresh; then one approved by its operator, one by a non-owner, one with a short or dirty sample, one by someone without the record permission, one with the audit store down; review the last year's records | First stored with server-set id, operator and time and a `data.create` record; the rest refused (403 for the permission, 503 for audit); every refresh has a complete record | T unit, E |
| T14 | R14 | Start an environment under a live D3 exception, and one whose exception has ended | First treated as production with an alert; second refused | T unit, I |
| T15 | R15 | Start a non-prod deployment whose database URL names a production host | Start refused, naming the setting but never the value; production itself starts | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D5 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Environments and whether each holds synthetic or masked data, with any D3 exception | `nonProdEnvironments` | Life of the product |
| Masking plan with version, and the plan check against `dataInventory` | Repo and CI artefact | Life of the product |
| Refresh records with approver, deletion time, scan and sample results | `createRefreshLog` store | At least one year (r.8(3), see 15) |
| `piiScanner` reports and fixture scans | CI artefact | At least one year |
| Test report mapping T01–T15 to R01–R15 | CI artefact | At least one year |

## 11. Known limitations and decisions for counsel

1. **Masked is not anonymous.** A masked copy can still be personal data if rows can be re-linked; the law does not
   define a de-identification standard, so the kit follows NIST SP 800-188 and keeps masked environments under
   access control (L3).
2. **Phone prefix (D5).** No Indian mobile range is reserved for fiction; masked numbers are format-valid and may
   collide in a 10-digit space. Mail and SMS sinks (R10) stop them reaching anyone.
3. **The scanner is a heuristic.** It finds formats (emails, mobiles, Aadhaar-like, PAN), not names or addresses in
   free text; R08 placeholders, not scanning, protect free text.
