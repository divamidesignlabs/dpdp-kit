# Control 18: Allow User Corrections (let a person correct, complete and update their data, and pass it on)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 18 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Rights of the person, accuracy |
| DPDP | Act s.12(1)–(2), s.8(3); Rules r.9, r.14(1)–(2). Official text: `../reference/dpdp-law.md` |
| Also | OWASP ASVS 5.0 |
| Commencement | Rules r.9 and r.14: 13 May 2027. Act s.8(3) and s.12: from the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Data given with consent or under s.7(a) (s.12). The s.8(3) accuracy duty applies always. For data held only on other s.7 grounds (for example s.7(i)), the request route is recommended practice: build it by choice and its rules are then (policy) |
| Not applicable when | Never for s.8(3). The s.12 request route is N/A (law) only when every purpose rests on an s.7 ground other than s.7(a), recorded per purpose in `purposeRegister` (see 04) |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `correctionFieldRules`, `correctionStore`, `dataInventory`, `recipientRegister`, `disclosureLog`, `processorNotifier`, `identityVerifier`, `authorizationGuard`, `rateLimiter`, `requestRegister`, `notifier`, `contactSource`, `auditRecorder`, `secretStore`, `erasureQueue`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/corrections/` (`corrections.mjs`, types in `corrections.d.mts`, tests in `corrections.test.mjs` named by T-ID) |
| Related controls | 06 SSO and MFA, 07 Role-based access, 12 Rate limits, 13 CRUD logs, 17 Delete pipeline, 20 DPO details, 26 Secrets, 27 Data flows, 31 Rights and grievance desk |

## 1. Objective

A person can correct inaccurate or misleading data, complete incomplete data and update it (s.12(1)–(2)), at once or
through a reviewed request. Every change leaves a protected history, reaches every copy and recipient (s.8(3)), and the
person is told, with the contact (r.9).

## 2. Scope

**In scope:** every field holding personal data in `dataInventory`, every route that changes one (self-service screens,
APIs, staff tools, imports), the review queue, the history, and passing corrections to copies and recipients.

**Owned elsewhere:** the request intake, identity check strength, reply period and published wording (see 31); the
contact block (see 20); step-up and contact-change codes (see 06); limit numbers (see 12); erasure, including removing
a value rather than correcting it (see 17); keys (see 26); event fields (see 13).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.12(1)–(2) | The right to correction, completion and updating; on request the fiduciary "shall" correct inaccurate or misleading data, complete incomplete data and update it | Law |
| L2 | s.8(3) | Data likely to be used for a decision that affects the person, or disclosed to another fiduciary, must be "complete, accurate and consistent" | Law |
| L3 | r.9 | Every reply to the exercise of a right names the contact person | Rule |
| L4 | r.14(1)–(2) | Publish how to make a request and the identifier needed; the person uses those means | Rule |
| S1 | OWASP ASVS 5.0 | Server-side validation and allow-lists; a user reaches only their own records; re-authentication for sensitive account changes | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

Penalty: up to ₹50 crore (Schedule, item 7). No reply period is set by law.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Route per field | At once / by reviewed request | Profile fields at once; identity, contact and any field used in a decision about the person by request, because s.8(3) puts accuracy of decision data on the fiduciary | Product owner and DPO |
| D2 | Fields the app cannot edit directly (held by a source system, derived, or verified from a document) | Route to the source owner / recalculate / record a dispute note | Route to a reviewer who has the source owner correct it at the source or recalculate (the app records the approved decision and history and writes nothing itself), and if the data is accurate, declines with a reason; never refuse at intake. Only correctable classes need a written rule per field; every other inventory field gets an automatic review rule with its source owner | Product owner |
| D3 | Sign-in and recovery details | Code to the current and the new contact / current password plus code to the new contact | Code to both, because a stolen session must not be able to move the account (see 06) | Security lead |
| D4 | Review | One reviewer / two reviewers for named fields | One reviewer other than the requester, and two distinct reviewers for fields used in decisions about the person (policy) | DPO |
| D5 | Evidence | Document required for named fields / never | Only for fields verified from a document; the upload is erased through 17 once decided | DPO |
| D6 | History content | Old and new values encrypted with a key ID / field names and times only | Encrypted values with a key ID, because a dispute needs the old value | DPO and security lead |
| D7 | Staff acting for the person | Allowed with identity check and reason / not allowed | Allowed after 31's `requestRegister.verify` confirms the person through `identityVerifier` at strength `assisted`, on a request row opened on the `assisted` channel, with the reason recorded; a nominee acts only on death or incapacity (see 31) | DPO |
| D8 | Who receives corrections | Every copy and recipient / internal copies only | Every store in `dataInventory` and every recipient in `recipientRegister` that received the field, other fiduciaries as well as processors, because s.8(3) covers disclosed data | DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Scope

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The person can ask to correct inaccurate or misleading data, complete incomplete data, and update data | MUST | L1 | T01 |
| R02 | The request route and the identifier it needs are published; the published wording is owned by 31 | MUST | L4 | T02 |
| R03 | A request is declined only when review finds the data already accurate, complete and current, and the reason is recorded and shown to the person | MUST | L1 | T03 |
| R04 | A field the app cannot edit directly goes to review (D2), never to a refusal; every `dataInventory` field has a route | MUST | L1 | T03, T08 |

### 5.2 Who may act

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R05 | A person changes only their own data; identity comes from the session through `authorizationGuard`, never from the request body (see 07) | MUST | S1 | T04 |
| R06 | Staff act for a person only with a role that permits it (see 07) and after `identityVerifier` confirms the person at strength `assisted` through `requestRegister.verify` on the request's row (D7; see 31), with a recorded reason and both IDs audited | MUST | P1 | T05 |
| R07 | A change to a sign-in or recovery detail is confirmed through the current and the new contact (D3) | MUST | S1 | T06 |
| R08 | Request creation is rate-limited per person with `rateLimiter` policy `rights-request`; the numbers are owned by 12 | MUST | P1 | T07 |

### 5.3 Fields and review

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | The server accepts only fields in `correctionFieldRules`, validates every value, and applies the same checks on every route | MUST | S1 | T08, T09 |
| R10 | A reviewer never decides their own request or one about their own data, and D4 fields need two distinct reviewers | MUST | P1 | T10 |

### 5.4 Apply and pass on

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | An approved change and its history entry are written in one transaction; the entry holds the §6 fields, values encrypted with a key ID (D6, keys see 26). History is append-only and readable only by the reviewer role; a value that fails to decrypt raises an alert to `alertSink` and is never shown as empty | MUST | P1 | T11, T12, T13, T14, T15 |
| R12 | Each applied change writes an `auditRecorder` `data.update` event with the canonical fields and a `purposeId`, field names only, never values (see 13); request state changes are audited by `requestRegister` (see 31) | MUST | P1 | T16 |
| R13 | A correction reaches every D8 copy and recipient that received the field; each confirmation or failure is recorded and a failure alerts | MUST | L2 | T17 |

### 5.5 Telling the person

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R14 | The person gets a receipt with a reference, then the outcome with any reason, through `notifier` | MUST | P1 | T18 |
| R15 | Every reply includes the contact from `contactSource` | MUST | L3 | T18 |
| R16 | 18 takes the `requestId` from 31, or calls `requestRegister.open` once if it is the intake point, and uses only the conventions statuses and outcomes; the reply period: see 31 | MUST | P1 | T19 |
| R17 | D5 fields need evidence, and the upload is handed to 17 (`erasureQueue`) once decided | SHOULD | P1 | T20 |

## 6. Record specification

`correctionStore` holds pending requests, history and propagation results. Field names are the utility's
(`../utilities/corrections/README.md` has the SQL).

| Field (history entry) | Required | Set by | Notes |
|---|---|---|---|
| `id` | Yes | Database | Insertion order |
| `requestId` | For reviewed changes | Server | The `requestRegister` row; null for a direct edit outside a request |
| `subjectId`, `field` | Yes | Server, from the session and `correctionFieldRules` | Never from the body |
| `kind` | Yes | Server | `correct`, `update`, or `complete` when the field was empty |
| `oldValue`, `newValue` | D6 | Server | Encrypted with `keyId`, bound to person, field, request and time; null when empty or D6 is names only |
| `keyId` | D6 | `correctionFieldRules` | `secretStore` key name (see 26) |
| `reason` | When given | Person or staff | Required for staff acting for a person (D7) |
| `requesterId`, `requesterType`, `reviewerIds` | Yes | Server, from the session | Who asked and every approving reviewer |
| `at` | Yes | `clockSource` | ISO-8601 UTC text |

A pending request holds the same identity fields, the requested values encrypted, `reviewersNeeded` (D4),
`evidenceRefs` (D5), each review (`reviewerId`, approve or decline, reason code, note, time) and a status:
`pending`, `applied`, `partly_applied` or `declined`.

## 7. Flow

```mermaid
stateDiagram-v2
    [*] --> Submitted: person or staff (guard, D3, D7 checks)
    Submitted --> Applied: direct field (D1)
    Submitted --> Pending: review field, requestRegister row
    Pending --> Pending: first of two reviewers approves (D4)
    Pending --> Applied: approved by enough distinct reviewers
    Pending --> PartlyApplied: some fields declined with a reason
    Pending --> Declined: data already accurate, complete and current
    Applied --> [*]: copies and recipients (D8), outcome notice
    PartlyApplied --> [*]: copies and recipients (D8), outcome notice
    Declined --> [*]: outcome notice with reason
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report every route that changes personal data, where copies live (search, warehouse,
   caches), who receives data, and any existing history. Resolve the bindings and ask D1–D8.
2. **Field rules:** from `dataInventory`, write `correctionFieldRules` for the classes a person corrects here: route,
   validation, reviewers needed, source owner, evidence, key ID per field (D1, D2, D4, D5, D6). `loadFieldRules`
   refuses a gap in those classes at start-up, and gives every other inventory field an automatic review rule
   (`editable: false`) with its source owner, so nothing is refused at intake.
3. **Intake:** take the `requestId` from 31, or, if 18 is the intake point, `rateLimiter.consume("rights-request",
   subjectId)` (refuse with 429 when `allowed` is false) and `requestRegister.open({ type: "correction", subjectId,
   channel }, ctx)` once; receipt through `notifier` with `contactSource`.
4. **Identity:** `identityVerifier.verify({ subjectId, strength: "contact-change", proof })` for sign-in details (D3).
   A staff-assisted request (D7) opens its 31 row on the `assisted` channel, and `requestRegister.verify(requestId,
   proof, ctx)` checks the person at strength `assisted` before any change, so the row is verified when review closes it.
5. **Review queue** behind `authorizationGuard` (`correction:review`), with the separation and two-reviewer checks.
6. **Apply:** value, every inventory copy, history and the `auditRecorder` event in one `correctionStore`
   transaction, time from `clockSource`; then `processorNotifier.correct(recipientId, { subjectId, classIds, fields,
   requestId, noticeId })` for each recipient from `disclosureLog` or `recipientRegister` (D8), which returns `{ confirmed,
   ref? }`; evidence to `erasureQueue.request({ subjectId, classIds, trigger: "purpose_end" })` (D5). Remove any second edit route that skips these checks.
7. **History:** readable by the reviewer role only; decrypt failures to `alertSink`; keys in `secretStore` (26).
8. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/corrections/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/corrections/README.md).
import { createCorrections, loadFieldRules, toHttp } from "../../../dpdp-kit/skill/utilities/corrections/corrections.mjs";

const correctionFieldRules = loadFieldRules(fieldRules, dataInventory, { sourceOwners });   // every inventory field has a route (R04)
const corrections = createCorrections({ correctionFieldRules, correctionStore, authorizationGuard, auditRecorder,
  requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter, recipientRegister,
  disclosureLog, processorNotifier, identityVerifier, erasureQueue }, { purposeId: "rights-requests" });

export async function postReview(req, res) {
  try {
    const { actorId, actorType, requestId, sourceAddress } = auditContext.fromRequest(req);
    const { status, body } = await corrections.review({ actorId, actorType, requestId, sourceAddress },
      req.params.requestId, req.body);                       // { decision, reasonCode?, note?, declineFields? }
    res.status(status).json(body);                           // 202 awaiting second reviewer, or 200 with the outcome
  } catch (error) {
    const { status, body } = toHttp(error);                  // 403 own request, 404, 409 decided, 400 bad reason
    res.status(status).json(body);
  }
}
// review(): guard "correction:review" -> not requester, not the person, not twice -> D4 count -> in one transaction:
// values, copies, history (encrypted), pending status, eventType "data.update" -> requestRegister.close with reason
// code and basis (31 writes request.close) -> recipients (D8) -> outcome notice with the contact -> erasureQueue (D5).
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (req.requesterId !== session.userId) throw new NotFound()` in the approve handler | Only self-approval can pass | R10 |
| `if (rule.mode === "immutable") throw new Forbidden()` at intake | Refuses an s.12(2) request instead of reviewing it | R04 |
| `await db.users.update(id, req.body)` | Any field, any value, any person; no history | R05, R09, R11 |
| `correctionStore.apply(req)` with no reason, requester or key ID in history, outside the value's transaction | A dispute cannot be resolved; a failure leaves a value with no history | R11 |
| `auditRecorder.write({ ..., oldEmail, newEmail })` | Values in logs | R12 |
| Updating the main table and not the search index, warehouse or recipients | Copies and recipients keep the wrong data | R13 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/corrections/corrections.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Submit a correction, a completion (fill an empty field) and an update | Each is applied and tracked; history kinds `correct`, `complete`, `update` with old and new values | T, unit |
| T02 | R02 | Open the published privacy or help page | It shows how to request a correction and which identifier to give | E |
| T03 | R03, R04 | Request a change to a source-held or derived field; decline with no reason code, with an unlisted one, then with `data_accurate` and a note | Enters review (202), not a refusal; both bad declines 400; the decline closes `refused` and the notice carries the reason and note; an approval is recorded as corrected at the source (`atSource`), with history and no write | T, unit |
| T04 | R05 | As person A, submit a correction for person B's ID and for a missing ID; send another `subjectId` in the body | Both 404 with the same body; the body's ID is ignored | T, unit |
| T05 | R06 | Staff submit for a person with the identity check failing, with no reason, then with both; a user submits for another person | Refused, the row left open and unverified; 400; then 31 verifies the row at strength `assisted` and the change is applied with `actorType` staff and both IDs in the audit event and the reason in history; the user gets 404 | T, unit |
| T06 | R07 | Change an email without the codes to the current and new contacts, then with them | Refused, no request opened; then accepted with the new value verified | T, unit |
| T07 | R08 | Submit requests past the limit set in 12 (default 5 per day) | The extra one gets 429; no row opened | T, unit |
| T08 | R04, R09 | Send an unlisted field, an invalid, empty, oversized or object value, a duplicate field; load rules missing an inventory field | Each 400 and nothing stored; rule loading fails naming the field of a correctable class; a field of any other class gets an automatic review rule | T, unit |
| T09 | R09 | List every route that writes a correctable field | Each goes through the same checks; no second edit route | E |
| T10 | R10 | Approve your own request; approve as the person; approve a D4 field once, again as the same reviewer, then as a second reviewer | 403, 403; stays in review (`in_progress`), 403, then applied with both reviewer IDs | T, unit |
| T11 | R11 | Apply a reviewed correction and read the stored history row | Request ID, field, kind, encrypted old and new values, key ID, reason, requester, reviewers and time present; no plain value in the row | T, unit |
| T12 | R11 | Force the history write to fail; make the audit store unavailable during a direct change and a review | Value, copies, history and pending row unchanged each time | T, unit |
| T13 | R11 | Run UPDATE, DELETE and TRUNCATE on a history row as the application's database user | All rejected | T, database |
| T14 | R11 | Read history as the person, as staff without the reviewer role, then as a reviewer | 403, 403; then decrypted entries and a `data.read` audit event | T, unit |
| T15 | R11 | Give a history row a key ID that is missing, and move an encrypted value to another row | Each value shows as unreadable, not blank; `correction-history-undecryptable` alert per row | T, unit |
| T16 | R12 | Run direct, reviewed and declined changes; search every audit event for the values | None found; every event has a `purposeId`; `data.update` lists field names | T, unit |
| T17 | R13 | Approve a correction; make one recipient fail; repeat with a `disclosureLog` and with D8 internal only | Every inventory copy and each receiving recipient gets it, confirmations recorded; a `{ confirmed: false }` or a transport failure is recorded and alerts, and the retry (`retryPropagations`) sends the same `noticeId` to the failed recipient only; only logged recipients; none for internal | T, unit and end to end |
| T18 | R14, R15 | Submit a reviewed request, decide it partly, and make a direct change | Receipt with reference, partly-done and done notices, each with the `contactSource` contact and declined reasons | T, unit |
| T19 | R16 | Run requests with and without a 31 `requestId` | Exactly one register row per request, opened once; conventions statuses; outcome `fulfilled`, `partly_fulfilled` or `refused` | T, unit |
| T20 | R17 | Submit a D5 field without evidence, then with an upload, and decide it | 400; then the upload is queued for erasure with trigger `purpose_end` and no request ID (the request is already closed) | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| `correctionFieldRules` with route, reviewers, source owner and key ID per field | Repo file, loaded at start-up | Life of the product |
| A sample history record (values redacted) and its audit event | Test fixtures | Log retention period (see 15) |
| Sample receipt and outcome notices showing the contact | Captured per release | Log retention period (see 15) |
| Test report mapping T01–T20 to R01–R17 (ownership, separation, two reviewers, staff-assisted, propagation) | CI artefact | Log retention period (see 15) |
| `requestRegister` extract for corrections, with decline reasons | 31 | Per 31 |

## 11. Known limitations and decisions for counsel

1. **Reply period:** not set by law; set in 31 (`TBD — owner`).
2. **"Misleading" data** is corrected like inaccurate data; removing a value is an erasure request (17), not a
   correction.
3. **s.8(3) "decision" fields:** the law does not list which fields are "likely to be used for a decision"; the DPO
   names them under D1 and D4.
4. **Recipients outside the product's control** may confirm late or not at all; failures are recorded and retried, and
   persistent failures are a contract matter (see 33).
