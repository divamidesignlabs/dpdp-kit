# Control 19: Provide Downloadable Data (right to access a summary of my data)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 19 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature (backend + frontend) |
| Category | Rights of the person, access |
| DPDP | Act s.11(1)(a)–(c), s.11(2), s.8(5); Rules r.9, r.14(1), r.23(2) |
| Also | OWASP ASVS 5.0 (V8 authorisation, V1 output encoding for CSV/formula injection) |
| Commencement | r.9, r.14 and r.23: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | The product holds personal data given with consent or under s.7(a) (s.11). For data held only on other s.7 grounds (for example s.7(i)), the control is recommended practice: build it by choice and its rules are then (policy) |
| Not applicable when | All personal data rests on s.7(b)–(i) grounds, recorded per purpose in `purposeRegister` (see 04); Assess mode reports N/A (law) or built by choice |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `identityVerifier`, `dataInventory`, `purposeRegister`, `recipientRegister`, `disclosureLog`, `exportBuilder`, `requestRegister`, `contactSource`, `rateLimiter`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/export/` (`export.mjs`, types in `export.d.mts`, tests in `export.test.mjs` named by T-ID) |
| Related controls | 06 SSO and MFA, 07 Access control, 10 Injection and XSS, 12 Rate limits, 13 CRUD logs, 20 DPO details, 27 Data-flow map, 31 Rights and grievance desk |

## 1. Objective

On request, the person gets (a) "a summary of personal data which is being processed" and "the processing activities
undertaken" on it, (b) "the identities of all other Data Fiduciaries and Data Processors with whom the personal data
has been shared", with a description of what was shared, and (c) any other prescribed information, none prescribed
yet (s.11(1)). In the app: a signed-in person downloads one file with three parts (their data, what is done with it
and why, who it was shared with), and each download is a rights request recorded in the register (see 31).

## 2. Scope

**In scope:** the "download my data" endpoint and screen, the file it builds, async download links, and requests the
desk (31) routes here for a person who cannot sign in.

**Owned elsewhere:** how to make the request is published (r.14(1), see 31); the contact in every reply (r.9, see
20); the register, intake and deadlines (see 31); step-up (see 06); the rights-request limit (see 12); formula
neutralising (see 10); the registers themselves (see 27); `disclosureLog` rows (see 04).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.11(1)(a) | A summary of the personal data processed and the processing activities on it | Law |
| L2 | s.11(1)(b) | Identities of all fiduciaries and processors it was shared with, and a description of what was shared | Law |
| L3 | s.11(1)(c) | Any other prescribed information (none prescribed yet) | Law |
| L4 | s.11(2) | (b) and (c) do not cover sharing with a "Data Fiduciary authorised by law" that asked in writing to prevent, detect or investigate offences or cyber incidents, or for prosecution or punishment | Law |
| L5 | r.23(2) | A government direction may forbid telling the person about a disclosure | Rule |
| L6 | s.8(5) | Reasonable security safeguards to prevent a personal data breach | Law |
| L7 | r.9 | Every reply carries the business contact (see 20) | Rule |
| L8 | r.14(1) | How to make a rights request is published (see 31) | Rule |
| S1 | OWASP ASVS 5.0 V8 | Server-side authorisation; a user reaches only their own records | Standard |
| S2 | OWASP ASVS 5.0 V1 | Output encoding, including CSV/formula injection | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

The right covers data given with consent, including under s.7(a). The law does not name a file format, a delivery
channel or a reply period for access requests.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Scope by ground | Only data processed on consent or s.7(a) / everything the person can be linked to | Everything, labelled with its ground from `purposeRegister`: one export is simpler and over-disclosure of a person's own data carries little risk. Data held only on other s.7 grounds is outside s.11; including it is policy | DPO |
| D2 | Data about others | Include data the person supplied about others (dependants, nominees) / exclude | Include what this person supplied, because it is "their" submission; never include data others supplied about them unless counsel agrees | DPO and counsel |
| D3 | File format | xlsx / csv in a zip / pdf / json | JSON with every part, the contact and the manifest (machine-readable, the utility's `renderJson`); add a spreadsheet (one sheet per part through `toSheets`, xlsx or CSV) when people need to read it without tools | Product owner |
| D4 | Delivery | Synchronous download / async job with a link | Synchronous unless the build takes over about 10 s; async links are single-use and expire within 24 h (policy) | Engineering lead |
| D5 | Reply period for the offline route | Not set by law | The grievance period from 31, `TBD — owner` | DPO |
| D6 | Register unavailable | Refuse the download and point to the desk (31) / build the file, log an error and back-fill the row | Refuse: an access request with no register row cannot be proved or tracked. Teams that put availability first pick back-fill and alert on every gap (policy) | DPO and engineering lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Who may download

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The subject comes only from the verified session or token; the endpoint takes no user id in path, query or body (see 07) | MUST | S1 | T01 |
| R02 | Self-service is allowed when `actorId == subjectId`, whatever the `actorType`; staff acting for someone else go through 31 with a role that permits it (see 07) | MUST | S1 | T02 |
| R03 | A fresh re-authentication or step-up (`identityVerifier.verify({ subjectId, strength: "step-up", session })`) is required before the file is built (see 06) | MUST | L6 | T03 |
| R04 | The endpoint is rate-limited with the `rights-request` limit from 12 (see 12) | MUST | L6, P1 | T04 |

### 5.2 What the file contains

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R05 | Part 1 lists the person's personal data from `dataInventory`, read through an explicit field allow-list; secrets, hashes, OTPs, tokens and internal flags are never exported | MUST | L1, L6 | T06 |
| R06 | Part 2 lists the processing activities: for each data class, the purposes and ground from `purposeRegister`, the operations (collect, store, share, profile) and the retention | MUST | L1 | T05 |
| R07 | Part 3 lists every fiduciary and processor that received this person's data, from `disclosureLog.forSubject`, with identity and role from `recipientRegister` and the data classes shared | MUST | L2 | T07 |
| R08 | Rows with `lawfulRequest` (a written request from a fiduciary authorised by law) are left out of Part 3 | MUST | L4 | T07 |
| R09 | Rows with `suppressed` (a government direction not to tell the person) are left out of Part 3 and of every screen, with no count or hint | MUST | L5 | T07 |
| R10 | Data still held but restricted (soft-deleted, held under r.8(3) or a legal hold) is included and labelled with its status | MUST | L1 | T08 |
| R11 | Encrypted fields are decrypted through the normal data layer; the file never contains ciphertext. Values that another control keeps for a reviewer only (18's encrypted correction history, R11 of 18) are not decrypted: they are withheld, and the manifest names the field | MUST | L1 | T06 |
| R12 | Every spreadsheet cell (xlsx or CSV) that starts with `=`, `+`, `-`, `@`, tab or CR is neutralised before writing (see 10); JSON keeps raw values, since no spreadsheet evaluates it | MUST | S2 | T09 |
| R13 | Date-only fields are written without a timezone shift. Applies only when the inventory has date-only fields | SHOULD | P1 | T10 |
| R14 | The file and the download screen show the contact from `contactSource` | MUST | L7 | T11 |

### 5.3 Handling

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R15 | The response sends `Cache-Control: no-store`; async files sit in private storage and are deleted after the link expires; a link holds no personal data | MUST | L6 | T12 |
| R16 | Self-service opens exactly one `requestRegister` row (19 is an intake point); a request routed from 31 uses its `requestId`. It closes as `fulfilled`, or a failed build sets `on_hold` for the desk (see 31) | MUST | L8, P1 | T13 |
| R17 | If the register cannot be written, the endpoint follows D6; it never silently serves an unrecorded request | MUST | P1 | T14 |
| R18 | Each download writes one `data.export` audit event with `purposeId`, `rowCount`, `subjectIds` and `exportManifestId`; logs and audit events carry ids and counts only, never field values (see 13) | MUST | L6 | T15 |

## 6. File specification

| Part | Content | Source |
|---|---|---|
| 1 Your data | Per store: each record's allow-listed fields, its data class and its status (`active`, `restricted`, `soft_deleted`, `retained`, `legal_hold`) | `dataInventory` rows (store, fields, purposeIds) and one allow-listed reader per store |
| 2 How it is used | Per data class and purpose: purpose, ground, kind, operations, retention class | `dataInventory`, `purposeRegister.get` |
| 3 Shared with | Per recipient: name, role, country, data classes, purposes, first and last date shared | `disclosureLog.forSubject` minus `lawfulRequest` and `suppressed` rows; `recipientRegister.get` |
| Contact | The business contact | `contactSource.current()` |
| Manifest | Export id, time, D1 scope, register versions, stores and fields included, row counts. Lists only what was included, never what was left out | Built with the file; its id is the audit event's `exportManifestId` |

Operations are derived from the registers: collect and store always, share when the purpose lists recipients,
profile when its kind is `profiling`. Retention is the inventory row's `retentionClass` (see 17 for its period).

## 7. Flow

```mermaid
sequenceDiagram
    participant P as Person
    participant A as App
    participant R as requestRegister
    P->>A: Download my data (signed in, no id in the request)
    A->>A: authorizationGuard (self), rateLimiter, identityVerifier step-up
    A->>R: open({ type: access }) or update(routed requestId)
    A->>A: build Parts 1 to 3 from registers, readers, disclosureLog; neutralise cells
    A->>A: auditRecorder data.export (fail closed)
    A->>R: close(fulfilled), or update(on_hold) if anything failed
    A-->>P: file (no-store), or a single-use link that expires
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report any existing export, the stores holding personal data, how encrypted fields are
   read, and whether `dataInventory`, `purposeRegister` and `recipientRegister` exist (27 builds them). Resolve the
   bindings and ask D1–D6.
2. **Readers:** one function per `dataInventory` store that selects only the fields it is given for one person,
   through the normal data layer (decrypted), returning each record's status. Date-only columns come back as
   `YYYY-MM-DD` text.
3. **Builder:** `exportBuilder = createAccessExport(...)` from the utility, with the D1, D3, D4 and D6 answers.
4. **Endpoint:** `exportBuilder.exportMine(session)` for self-service; `exportFor(session, subjectId, requestId)` for
   the desk route (31). Send the returned headers and body.
5. **Screen:** a "Download my data" entry on the privacy or profile page with the `contactSource` contact beside it;
   make sure 31 publishes this route among the means to exercise rights (r.14(1)).
6. **Async (D4):** schedule `purgeExpired()`; keep files in private, encrypted storage (see 42, 44).
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createAccessExport, toHttp } from "../../../dpdp-kit/skill/utilities/export/export.mjs";

const exportBuilder = createAccessExport({
  identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
  dataInventory, purposeRegister, recipientRegister,            // loadRegisters(...) from 27
  disclosureLog, contactSource, storeReaders,                   // one allow-listed, decrypting reader per store
}, { purposeId: "rights-requests", scope: "all", delivery: "sync", registerDown: "refuse", render: toXlsx });

export async function downloadMyData(req, res) {
  try {
    const { requestId, sourceAddress } = auditContext.fromRequest(req);              // 13
    const out = await exportBuilder.exportMine({ ...req.session, requestId, sourceAddress }); // subject = session actor
    res.status(out.status).set(out.headers).send(out.body);                          // no-store
  } catch (error) {
    const { status, body } = toHttp(error);   // 401 step-up, 404, 429, 503 register down (D6), 500 build failed
    res.status(status).set("Cache-Control", "no-store").json(body);
  }
}
// What exportMine does: guard (self) -> rateLimiter.consume("rights-request") (429 when allowed is false)
// -> identityVerifier.verify({ subjectId, strength: "step-up", session }) -> requestRegister.open({ type: "access" },
// ctx, { verified: { method: "step-up", ref } }) -> Parts 1-3 -> data.export audit (closed, rightsRequestId) -> close("fulfilled").
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `app.get("/data-export/:userId", ...)` | Id from the URL: anyone can download anyone (IDOR) | R01 |
| `SELECT * FROM users WHERE id = $1` written straight to the file | Secrets, hashes and ciphertext leave the system | R05, R11 |
| `res.send(toCsv(rows))` with raw cells | `=HYPERLINK(...)` in a name runs when opened in Excel | R12 |
| Only the user table, no processing or recipients | Not the s.11 summary | R06, R07 |
| `disclosureLog.forSubject(id)` shown as it is | Reveals lawful-request and suppressed disclosures | R08, R09 |
| No `requestRegister` row; failures swallowed | The request cannot be proved or followed up | R16, R17 |
| `/download?user=asha@example.in&file=...` | Personal data in a URL and in access logs | R15, R18 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/export/export.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Request with another user's id in path, query, body or session fields | The file still contains only the caller's data | T, unit and end to end |
| T02 | R02 | A staff token downloads its own data; then the same staff reaches another person's data without a role, then with the desk role and a routed `requestId` | Own data; 404; then the person's data with both ids in the audit event | T, unit |
| T03 | R03 | Request without a fresh step-up | Challenge (401), no file, no register row | T, unit |
| T04 | R04 | More requests than the limit set in 12 | 429, no register row for the refused one | T, unit |
| T05 | R06 | Open the file; for each data class and purpose in the inventory find its Part 2 row | Three parts; each row shows purpose, ground and retention matching the registers | T, unit |
| T06 | R05, R11 | Grep Part 1 for password, hash, otp, token, secret; grep the whole file for seeded secret values and base64 ciphertext; seed a ciphertext value | No hits (a field such as `sessions.created_at` or `passport_number` is still exported); the seeded ciphertext refuses the file (500) and the row goes `on_hold`; a sealed `v1:` value is withheld and listed in the manifest | T, unit |
| T07 | R07, R08, R09 | Seed disclosures for this user (one plain, one `lawfulRequest`, one `suppressed`) and one for another user | Part 3 lists only the plain recipient with name, role and classes; no trace of the others anywhere in the file | T, unit |
| T08 | R10 | Seed a soft-deleted (or r.8(3)-held) record. N/A when the stack has no restricted state | It appears with its status label | T, unit |
| T09 | R12 | Store a name as `=1+1`; render it with `toSheets` and `toCsv` (and the xlsx writer, if D3 adds one); open the file | It appears as text, not 2, in every sheet and CSV cell; the JSON file holds the raw value | T unit, opened in Excel |
| T10 | R13 | When the inventory has a date-only field (for example a date of birth): store `2000-01-01`, export with the server in UTC and the user in IST | `2000-01-01`; a driver returning a `Date` refuses the file. N/A when there is no date-only field | T, unit |
| T11 | R14 | Look for the `contactSource` contact in the file and on the download screen | Present in both; no contact refuses the file | T unit, rendered UI |
| T12 | R15 | Check the response headers; use an async link twice, from another account, and after expiry; run `purgeExpired` | `no-store`; second use, another account and expiry all 404 and the file is gone from storage; the link holds a random token only | T unit, end to end |
| T13 | R16 | Download once; force a build failure; send a routed request from 31 | One row per attempt closed `fulfilled`; `on_hold` after the failure; the routed row is updated, none opened | T, unit |
| T14 | R17 | Take the register down and download | As D6 says: refused (503) with the desk route, or built with an alert and the gap flagged for back-fill | T, unit |
| T15 | R18 | Read the audit events, alerts, errors and log lines for a download and a failed one | `data.export` with `purposeId`, `rowCount`, `subjectIds` and `exportManifestId`; no field values anywhere | T unit, E |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D6 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Screenshot of the entry point and the contact beside it; a sample file for a test user | Captured per release | Retention period in 15 |
| The register rows and `data.export` events for that download | `requestRegister`, audit store | Retention period in 15 |
| Test report mapping T01–T15 to R01–R18 | CI artefact | Retention period in 15 |

## 11. Known limitations and decisions for counsel

1. **D2 data about others:** what counts as data this person supplied is a product decision with counsel; the
   utility exports what each reader returns.
2. **s.11(1)(c):** no other information is prescribed yet. Revisit §6 if the government prescribes some.
3. **D5 reply period** for the offline route is not set by law, `TBD — owner`.
4. **Operations in Part 2** are derived from the registers (§6). If the team records operations per purpose, show
   those instead.
