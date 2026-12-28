# Control 27: Document Data Flows (data-flow map, recipient register, transfers outside India)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 27 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Process (documentation kept in the repo) |
| Category | Records of processing, processors, cross-border transfer |
| DPDP | Act s.8(1), s.8(2), s.8(4), s.11(1)(b), s.16; Rules r.6(1)(f), r.6(1)(g), r.13(4), r.15. The register lookups also serve s.4, s.8(7) and s.9(3) (see 04, 17, 32) |
| Also | ISO/IEC 27701 (records of processing); sectoral localisation rules where they apply (for example RBI payment data) |
| Commencement | Rules r.6, r.13 and r.15: 13 May 2027. Act sections: by notification under s.1(2). Build now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data has data flows to document |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `dataInventory`, `recipientRegister`, `purposeRegister`, `flowMapLocation`, `prTemplate` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/registers/` (`registers.mjs`, types in `registers.d.mts`, tests in `registers.test.mjs` named by T-ID) |
| Related controls | 04 Purpose restriction, 05 Data minimisation, 17 Erasure, 19 Downloadable data, 21 Secure SDLC, 28 No real data outside production, 29 CAPTCHA, 32 Children's data |

## 1. Objective

One maintained map shows, for every data class, where it is collected, which services process it, where (which
country and region) it is stored, who receives it and in which country, on what ground, why, and for how long. The
recipient register lists every processor and fiduciary with its contract, so the fiduciary can answer for its
processors (s.8(1)) and tell people who their data was shared with (s.11(1)(b), see 19).

## 2. Scope

**In scope:** the format and location of the registers `dataInventory` and `recipientRegister`, and the file format
of `purposeRegister`: versioned files under `docs/dpdp/`, changed only by reviewed PRs, and loaded by the app as
read-only lookups. The flow map at `flowMapLocation`. Transfers outside India.

**Owned elsewhere:** what each purpose means, its ground and the purpose check at use (see 04; this control links
rows to `purposeRegister` and does not build it); retention per class in `retentionSchedule` (see 17); the access
summary (see 19); processor and sub-processor approval (see 33); watching for s.16 notifications (see 34).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(1) | The fiduciary is responsible for processing done by its processors | Law |
| L2 | s.8(2) | A processor is engaged "only under a valid contract" | Law |
| L3 | r.6(1)(f) | The contract with a processor carries security clauses | Rule |
| L4 | s.8(4), r.6(1)(g) | "Appropriate technical and organisational measures" | Law, Rule |
| L5 | s.11(1)(b) | People can ask who their data was shared with, and what was shared (see 19) | Law |
| L6 | s.16(1) | The government may restrict, by notification, transfer to a country or territory outside India | Law |
| L7 | s.16(2) | A law giving a higher degree of protection or restriction, for example RBI rules, still applies | Law |
| L8 | r.15 | A transferring fiduciary meets any government order on making that data available to a foreign State or an entity it controls | Rule |
| L9 | r.13(4) | Only a Significant Data Fiduciary may have to keep notified data in India. DPDP has no general localisation duty | Rule |
| L10 | s.4 | Processing only for a lawful purpose, on consent or a legitimate use (see 04) | Law |
| L11 | s.8(7) | Erase when the purpose is no longer served or consent is withdrawn (see 04, 17) | Law |
| L12 | s.9(3) | No tracking, behavioural monitoring or targeted advertising directed at children (see 32) | Law |
| S1 | ISO/IEC 27701 | Records of processing | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Location and format of the registers and the map | YAML / JSON, under `docs/dpdp/` or another reviewed folder | YAML: `docs/dpdp/data-inventory.yaml`, `docs/dpdp/recipient-register.yaml`, and `docs/dpdp/purpose-register.yaml` for 04's register; the readable map at `docs/dpdp/data-flow-map.md` (`flowMapLocation`) with a Mermaid diagram generated or checked from them, because YAML diffs in PRs and the app can load it. JSON is equal if the app has no YAML parser. Either way the loader validates it | Engineering lead and DPO |
| D2 | Granularity | One row per data class per store or recipient / per column | One row per data class per store or recipient, not per column (`dataInventory` holds the columns in `fields`) | Engineering lead |
| D3 | Purposes, grounds and retention | Filled by the organisation now / filled progressively | Link to `purposeRegister` (see 04) and `retentionSchedule` (see 17); never invent them; mark unknowns `TBD — owner` | DPO and purpose owners |
| D4 | Review period | Every 6 months / other period; always on a flow change | Re-verify against code every 6 months and on every flow change, because integrations drift | DPO |
| D5 | Transfer check owner | A named role | Who checks each foreign store and recipient against s.16(1) notifications, s.16(2) stricter laws and r.15 orders, and keeps the restricted-country list current. Default: the privacy owner, `TBD — owner` | DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 The map and the registers

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The map is built from code, not memory: entities and migrations, request DTOs and forms, outbound HTTP clients and SDKs, queues, mail, SMS, AI, storage, analytics and logs | MUST | L4 | T01, T12 |
| R02 | The registers are versioned files at the D1 location, YAML or JSON, validated by the loader, changed only by reviewed PRs, and loaded by the app read-only | MUST | P1 | T02, T15 |
| R03 | Every `dataInventory` row names: data class, principal type, child data yes/no, collection point, services, fields, store, store country and region, encrypted yes/no, purpose ids, retention class, deletion method, code reference | MUST | L4 | T03 |
| R04 | Indirect copies are included: logs, backups, caches, search indexes, exports, email copies, analytics, non-production environments | MUST | L4 | T04 |
| R05 | Every `recipientRegister` row names: recipient and its identity, role (processor or fiduciary), data classes, purpose ids, ground (consent or the s.7 clause), country and region, contract and date, security clauses yes/no, erasure on instruction yes/no | MUST | L2, L5 | T05 |
| R06 | Every processor has a valid contract with security clauses before data flows to it | MUST | L2, L3 | T06 |
| R12 | Third-party scripts and widgets (CAPTCHA, analytics, chat, error tracking) are recipients too (see 29) | MUST | L1 | T12 |
| R13 | The register is detailed enough for 19 to list this person's actual recipients | MUST | L5 | T13, T14 |
| R14 | A PR that adds a field, store or recipient updates the map and registers in the same PR (see 21) | MUST | P1 | T15 |
| R15 | The map shows a "last verified against code" date within D4 | SHOULD | P1 | T16 |

### 5.2 Transfers outside India

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R07 | Each store and recipient outside India is checked against the current s.16(1) notifications, and the check date and result are recorded | MUST | L6 | T07 |
| R08 | A store or recipient in a notified restricted country blocks the flow until the owner decides | MUST | L6 | T08 |
| R09 | Stricter laws that restrict transfer (for example RBI payment data) are recorded per data class and followed | MUST | L7 | T09 |
| R10 | Any government order on making data available to a foreign State, or an entity it controls, is recorded and met for the affected recipients | MUST | L8 | T10 |
| R11 | If the organisation is a Significant Data Fiduciary, data classes notified under r.13(4) are marked and stay in India | MUST | L9 | T11 |

### 5.3 Consistency and lookups

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R16 | Cross-references hold: every class a purpose or recipient names is in `dataInventory`; every purpose named exists; a purpose and its recipients list each other; a recipient gets only classes its purposes use. Otherwise the load fails | MUST | L2, L10 | T17 |
| R17 | The loader refuses unknown keys, repeated ids or class-and-store pairs, and malformed values, and lists every problem | SHOULD | P1 | T03, T18 |
| R18 | Purposes of an s.9(3) kind (tracking, profiling, advertising) with no recorded exemption are flagged at load, with the child-data rows linked to them (see 32) | SHOULD | L12 | T19 |
| R19 | `purposeRegister.classesOnlyFor` returns only classes no other purpose the person still has a ground for uses, and fails rather than guesses (see 04) | MUST | L11 | T20 |

## 6. Register specification

Every field is required unless marked optional. `TBD — owner` is allowed where D3 allows unknowns, except in ids, a
processor's contract, a transfer check and a localisation basis. Machine-readable copy: `SPECS` in
`../utilities/registers/registers.mjs`. Each file is a list, or `{ version, <list key> }` with list key
`inventory`, `purposes` or `recipients`.

| Register | Field | Notes |
|---|---|---|
| `dataInventory` | `class`, `principal`, `child`, `collectedAt`, `services`, `fields` | One row per class per store (D2); `fields` are the columns |
| | `store`: `name`, `country`, `region`, `encrypted`, `transferCheck` | Country as ISO 3166 two letters (`IN`); `transferCheck` required outside India |
| | `purposeIds`, `retentionClass`, `deletion`, `codeRef` | Purpose ids from `purposeRegister`; retention class from `retentionSchedule` (17) |
| | `localisation` (optional): `basis`, `indiaOnly` | The s.16(2) law or `r.13(4)`; `indiaOnly: true` forbids any store or recipient outside India for the class |
| `purposeRegister` | `id`, `description`, `ground`, `kind`, `dataClasses`, `recipients`, `exemption`, `owner` | Meaning owned by 04. `ground` is `consent` or one exact s.7 clause; `exemption` is null or the Fourth Schedule item |
| | `label`, `channels`, `groundBasis` (optional) | `channels` for 02's per-channel items; `groundBasis` required for s.7(b)–(i) (see 04) |
| `recipientRegister` | `id`, `name`, `role`, `dataClasses`, `purposeIds`, `ground`, `country`, `region`, `codeRef` | `name` is the identity 19 shows; `role` is `processor` or `fiduciary` |
| | `contract`: `ref`, `date`, `securityClauses`, `eraseOnInstruction` | A processor needs a real date and `securityClauses: true` |
| | `transferCheck`: `date`, `s16_1`, `s16_2`, `r15`, `by` (optional) | Required outside India. `s16_1` is `clear` or `restricted`; `s16_2` and `r15` are `none` or the law or order |

## 7. Flow map skeleton

````markdown
# Personal data flow map: <app>
Last verified against code: <date> · Owner: <role> · Transfer check: <date>

```mermaid
flowchart LR
  U[User browser] -->|HTTPS| GW[API gateway] --> S1[Profile service] --> DB[(Postgres, India region, encrypted)]
  U -->|IP, device signals| CAP[CAPTCHA provider: processor, US]
  S1 -->|ticket text| AI[AI provider: processor, region?]
  S1 -->|order details| P[Delivery partner: fiduciary, India]
```

Registers: `docs/dpdp/data-inventory.yaml`, `docs/dpdp/recipient-register.yaml`. Purposes: see 04.
````

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Collect existing architecture docs as hints and verify each against code. Resolve the
   bindings and ask D1–D5.
2. Enumerate stores and personal-data fields into `dataInventory` (entities, migrations, encrypted-field markers),
   with a row for every indirect copy.
3. Enumerate outbound flows and third-party scripts into `recipientRegister`; get contract details from the owner.
4. Link each row to a `purposeRegister` id (see 04); mark unknown purposes, grounds and retention `TBD — owner`.
5. Run the transfer check for every foreign store and recipient; record the date and result (D5).
6. Load the registers at start-up with `loadRegisters` and run `checkRegisters` in CI on every PR that touches
   `docs/dpdp/` (`../utilities/registers/README.md`).
7. Draw the diagram at `flowMapLocation`; add the flow question to `prTemplate`.
8. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: load the registers once at start-up. Parse YAML (or JSON) yourself; the utility has no dependencies.
// Path is relative to your file; from server/src/dpdp/ it is ../../../ (see ../utilities/registers/README.md).
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { loadRegisters } from "../../../dpdp-kit/skill/utilities/registers/registers.mjs";

const read = (f) => parse(readFileSync(new URL(`../../../docs/dpdp/${f}`, import.meta.url), "utf8"));
export const { dataInventory, purposeRegister, recipientRegister, report } = loadRegisters(
  { dataInventory: read("data-inventory.yaml"), purposeRegister: read("purpose-register.yaml"),
    recipientRegister: read("recipient-register.yaml") },
  { restrictedCountries: [], groundFor },   // s.16(1) list kept by the D5 owner; groundFor: consent or s.7 still applies
);
// A wrong register throws RegisterError with every problem listed, so the app does not start.
// report.transfers and report.childRestricted go to the reviewer; report.tbd lists the open D3 items.
recipientRegister.get("captcha-provider");             // identity, role, country, contract (19)
await purposeRegister.classesOnlyFor(subjectId, "course-offers");  // for erasureQueue (03, 04, 17)
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| A wiki page of flows written from memory | Drifts from code; misses SDKs and scripts | R01, R12 |
| An admin screen that edits purposes or recipients in the database | No review, no history | R02 |
| A processor row with `securityClauses: TBD` while data already flows | No valid contract | R06 |
| `country: EU` or no country for a SaaS processor | No transfer check is possible | R07 |
| Unquoted `country: NO` in YAML 1.1 | Parses as `false`; Norway disappears | R07, R17 |
| A recipient that gets `contact.email` though its purposes do not use it | Data goes beyond the purpose | R16 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/registers/registers.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Walk entities, migrations, DTOs and forms; call `dataInventory.field(store, field)` for each personal-data field | Every field maps to a row | T host, E |
| T02 | R02 | Load the registers; change an entry, a list and a lookup; change the input after loading; load the same content from YAML and JSON; grep the app for writes under `docs/dpdp/` | All changes throw or have no effect; both formats load the same; no runtime write path | T unit, E |
| T03 | R03, R17 | Remove each inventory column in turn; blank one; set some to `TBD — owner` | Each removal or blank refused; TBD accepted and listed in `report.tbd` | T, unit |
| T04 | R04 | List logs, backups, caches, search, analytics, exports and non-prod copies; look each up with `dataInventory.byStore` | Each has rows | E |
| T05 | R05 | Remove each recipient column and contract field in turn; use an unknown role or ground | Each refused | T, unit |
| T06 | R06 | Give a processor `securityClauses: false`, then TBD, then a TBD contract date | Load refused each time | T, unit |
| T07 | R07 | Remove a foreign recipient's transfer check; move a store abroad; drop each check field; make the date TBD | Load refused each time; a valid check appears in `report.transfers` with its date | T, unit |
| T08 | R08 | Load with the recipient's country on `restrictedCountries`; again with a check result `restricted` | Load refused with `transfer_blocked` | T, unit |
| T09 | R09 | Mark a class India-only under a stricter law, with a foreign recipient or a store of unknown country | Load refused; India-only false is accepted and recorded | T, unit |
| T10 | R10 | Drop `r15` from a transfer check; record an order; interview the D5 owner about current orders | Refused; the order is shown in the report; each order is met | T unit, I |
| T11 | R11 | Mark a class `r.13(4)` India-only and add a foreign store for it | Load refused | T, unit |
| T12 | R01, R12 | Grep outbound HTTP clients, SDK imports and `<script src>`; check the CAPTCHA, analytics and error-tracking providers | Each that sends personal data is a recipient | E |
| T13 | R13 | Look up a recipient; list recipients by data class and by role and purpose | Name, role, country and classes returned; lists exact | T, unit |
| T14 | R13 | For a test user, compare 19's "shared with" part with the register rows linked to that user | Match | T, end to end |
| T15 | R02, R14 | Open a recent PR that added a field or integration; check the CI job that runs `checkRegisters` | The map and registers changed in the same PR; the job passed | E |
| T16 | R15 | Read "Last verified" on the map | Within D4 | E |
| T17 | R16 | Break each cross-reference in turn: unknown class, unknown purpose, unknown recipient, one-sided recipient link, class outside purpose, s.7(b) with no basis | Load refused each time; every problem listed | T, unit |
| T18 | R17 | Add an unknown key at top, entry and nested level; repeat an id and a class-and-store pair; use a wrong file shape; allow a key through `extraKeys` | Refused each time; the allowed key loads and filters | T, unit |
| T19 | R18 | Make a purpose `advertising` with no exemption and link a child-data row; add a `profiling` purpose with an exemption | Only the first is in `report.childRestricted`, with its row | T, unit |
| T20 | R19 | Call `classesOnlyFor` with grounds on and off for a purpose sharing a class; with no `groundFor`, a failing one, a non-boolean, and a current purpose with TBD classes | Shared classes kept only while a ground remains; refused or empty when unsure | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D5 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| The map and registers with version history | `docs/dpdp/` in git | Life of the product |
| Processor contracts list with dates; the transfer-check record | `recipientRegister`, `transferCheck` entries | Life of each contract |
| `checkRegisters` output on each PR touching `docs/dpdp/` | CI artefact | Life of the product |
| A recent PR showing the map updated alongside a data change | Git history | D4 period |
| Test report mapping T01–T20 to R01–R19 | CI artefact | Life of the product |

## 11. Known limitations and decisions for counsel

1. **s.16(1) list:** no country list ships with the kit; `restrictedCountries` defaults to empty and is `TBD` until
   the D5 owner sets it from current notifications (34 watches for them).
2. **r.15 orders and s.16(2) laws** are recorded as text; whether a recorded order is met is an interview item (T10).
3. **Purpose fields** beyond those in §6 belong to 04; a project adds its own through `extraKeys`, unvalidated.
4. **The flow map diagram** is not generated by the utility; D1 asks only that it is generated or checked from the
   registers.
