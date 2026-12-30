# Control 03: Allow Easy Consent Withdrawal (let a person take back a consent as easily as they gave it, and make the software and its processors stop)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 03 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Lawful basis, consent |
| DPDP | Act s.6(4)–(6), s.6(7), s.6(10), s.8(1), s.8(7); Rules r.3(c)(i), r.8(3) |
| Also | WCAG 2.2 AA for the withdrawal screen |
| Commencement | Act sections: by MeitY notification under s.1(2). Notice and retention rules (r.3, r.8): 13 May 2027. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Any processing relies on consent (s.6) |
| Not applicable when | No purpose in `purposeRegister` has the ground `consent` (see 04) |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `consentStore`, `purposeRegister`, `recipientRegister`, `processorNotifier`, `notifier`, `identityVerifier`, `authorizationGuard`, `erasureQueue`, `requestRegister`, `auditRecorder`, `alertSink`, `secretStore`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/withdrawal/` (`withdrawal.mjs`, types in `withdrawal.d.mts`, tests in `withdrawal.test.mjs` named by T-ID) |
| Related controls | 01 Privacy Notice, 02 Capture Consent, 04 Purpose Restriction, 07 Role-Based Access, 13 CRUD Logs, 15 Log Retention, 17 Delete Pipeline, 27 Data Flows, 31 Rights Desk, 32 Children's Data |

## 1. Objective

A person can withdraw any consent at any time, "with the ease of doing so being comparable to the ease with which such
consent was given" (s.6(4)). Within a reasonable time the fiduciary ceases, and causes its processors to cease,
processing on that consent (s.6(6)), then hands the data to erasure (s.8(7)) subject to the r.8(3) one-year minimum.

## 2. Scope

**In scope:** every place a consent is given (screen, API, assisted channel, message link) and its withdraw control;
every flow, job and processor that depends on a consent; the hand-over to erasure.

**Owned elsewhere:** the notice's withdraw link and other means (r.3(c)(i), see 01); the consent record and its fields
(see 02); purpose checks at use (see 04); erasure, legal holds and the r.8(3) minimum (see 17); rights-desk intake
(see 31); who is a child's guardian (see 32).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.6(4) | Withdraw at any time, as easily as consent was given | Law |
| L2 | s.6(5) | The person bears the consequences; processing before withdrawal stays lawful; contracted orders are still fulfilled (illustration) | Law |
| L3 | s.6(6) | Within a reasonable time, cease and cause processors to cease processing, unless a law requires or allows it. No number is set | Law |
| L4 | s.8(1) | The fiduciary is responsible for processing by its processors | Law |
| L5 | s.6(10) | The fiduciary proves that notice was given and consent obtained | Law |
| L6 | s.8(7) | Erase when consent is withdrawn, unless a law requires keeping it; cause processors to erase | Law |
| L7 | r.8(3) | Keep personal data, traffic data and logs for at least one year from processing, even after account deletion | Rule |
| L8 | r.3(c)(i) | The notice gives the link and other means to withdraw (owned by 01) | Rule |
| L9 | s.6(7)–(9) | Consent given, managed or withdrawn through a registered Consent Manager | Law |
| L10 | s.9(1) | Verifiable consent of a parent or lawful guardian for a child or a person with a disability | Law |
| L11 | s.6(1) | Consent is limited to the specified purpose | Law |
| L12 | r.6(1)(c) | Logs and monitoring of access to personal data | Rule |
| S1 | WCAG 2.2 AA | Labelled, keyboard-operable controls that expose their state | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Time to stop | At next use in the app plus N hours for processors / N days overall | At next use for anything the app runs; processor confirmation within `TBD — owner` hours. s.6(6) sets no number and a live check costs nothing. The utility refuses to start without this value when any consent purpose has a processor (with none there is nothing to time) | DPO and product owner |
| D2 | How are processors told? | API call with acknowledgement / ticket / contract only | API call or ticket through `processorNotifier`, with a stored confirmation, because the fiduciary answers for processors (L4) | Engineering and DPO |
| D3 | Grain | Per purpose / per purpose and channel, plus "withdraw all" | The same grain as 02's D1, plus "withdraw all", because ease is judged against how consent was given | Product owner |
| D4 | Confirmation | On screen only / on screen plus a message | Both, stating what stopped and what continues, because it helps prove the effect | Product owner |
| D5 | Withdrawal from a message | None / a signed link that opens the withdrawal page / one-click | A signed link to the page, because one-click links are triggered by mail scanners | Product owner and security lead |
| D6 | Assisted channel (phone, desk) | None / allowed with an identity check | Allowed with `identityVerifier.verify({ subjectId, strength: "assisted", proof })` and the same effect, because some people cannot use the app | DPO |
| D7 | Withdrawal of a consent the service depends on | Disable the dependent features / close the account (see 17, 31) | Disable the dependent features and show the consequence: L2 puts the consequence on the person but does not require closing the account | Product owner and counsel |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Ease

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every consent has a withdraw control in the same interface where it was given, and in the account's privacy settings | MUST | L1, S1 | T01 |
| R02 | Withdrawing takes no more steps and no stronger authentication than giving, and asks for no reason | MUST | L1, P1 | T02 |
| R03 | Each item can be withdrawn on its own at the D3 grain | MUST | L1 | T03 |
| R04 | No feature flag or build setting can remove the withdraw route while consents exist | MUST | L1 | T04 |
| R05 | A withdraw link in a message is signed, tied to the person and purpose, and expires | MUST | P1 | T05 |
| R06 | An assisted withdrawal passes `identityVerifier`, records the actor and has the same effect as the in-app route; no other staff role may withdraw or grant for a person (see 07) | MUST | P1 | T06 |
| R07 | For a child or guarded adult, the parent or guardian can withdraw once 32's `guardianVerifier` verifies her now for this person (including consent the person gave herself). Being named on the consent row (`guardianSubjectId`) is not enough: a guardian whose status has ended (a revoked order) is refused. Recorded as the actor with `proxy: true` and the guardian fields (see 32) | MUST | L1, L10 | T07 |
| R08 | Withdrawals from a registered Consent Manager are accepted as in 02 D7 (see 02) | MUST | L9 | T08 |

### 5.2 Record

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | A withdrawal appends a `withdrawn` record to `consentStore` with the fields in 02 §6, all set by the server; earlier records stay unchanged | MUST | L5 | T02, T09 |
| R10 | Withdrawing a consent that is not currently `granted` is refused without writing | MUST | P1 | T10 |
| R11 | The person can see their history of grants, denials and withdrawals | MUST | P1 | T11 |
| R12 | The `withdrawn` records, their audit events and the propagation tasks are saved in one transaction (see 02 R13) | MUST | L5, P1 | T12 |

### 5.3 Effect

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R13 | Every dependent flow, including queued, scheduled and retried jobs, checks `consentStore` at the moment of use, never a cache or copy that can lag | MUST | L3 | T13 |
| R14 | Processing in the app stops at its next use; processors confirm within the D1 period | MUST | L3 | T13, T14 |
| R15 | Each processor in `recipientRegister` for the purpose is told through `processorNotifier`, and its confirmation is stored. A recipient that is another fiduciary is not sent a processor stop: it is responsible for its own processing (s.8(1)) and needs its own ground for it. Record in D2 how the person's withdrawal reaches it (the sharing purpose stops, so 04 shares nothing more), and 18 still tells it of corrections (s.8(3)) | MUST | L3, L4 | T14 |
| R16 | A failed or unconfirmed processor notice raises an alert, is retried, and stays open until confirmed | MUST | L3 | T15 |
| R17 | Processing that continues because a law requires or allows it is listed with its basis and shown to the person | MUST | L3 | T16 |
| R18 | Orders, payments and services contracted before the withdrawal are completed; earlier processing is not undone | MUST | L2 | T17 |
| R19 | The consequence of withdrawing is shown in neutral words before the person confirms; withdrawal disables nothing that does not depend on that consent | MUST | L2, P1 | T03, T18 |
| R20 | The person receives the confirmation chosen in D4 | MUST | P1 | T19 |
| R21 | Data from the withdrawn purpose is not reused for another purpose without its own ground (see 04) | MUST | L11 | T20 |

### 5.4 Erasure hand-over and audit

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R22 | A withdrawal puts the data classes used only by that purpose (`purposeRegister.classesOnlyFor`) into `erasureQueue`; 17 erases them once the r.8(3) minimum and any legal hold end. Before 17 is built the hand-over stays open and alerts, and goes when it is wired | MUST | L6, L7 | T21 |
| R23 | Until then the data is restricted to the r.8(3) purposes (see 17) | MUST | L7 | T22 |
| R24 | The consent records themselves are kept as proof (see 02 D3) | MUST | L5 | T23 |
| R25 | Each withdrawal and each processor notice is written to `auditRecorder`, with no personal data (retention: see 15) | MUST | L12 | T24 |

## 6. Withdrawal record and tasks

The `withdrawn` record has every field of 02 §6. The person chooses only `purposeId` and, where the item has one,
`channel`.

| Field | Set by | Notes |
|---|---|---|
| `subjectId`, `actorId`, `actorType` | Server, from the session | Never from the body. `proxy` is `true` when the actor is not the person |
| `purposeId`, `channel` | Person, checked against `purposeRegister` | No channel: every granted channel of the purpose |
| `state` | Server | `withdrawn` |
| `noticeVersion`, `noticeHash`, `language` | Server, from the grant being withdrawn | The notice that consent was given under. Copied field by field, never by spreading the grant |
| `source`, `consentManagerId` | Server | `direct`, null; `consentManager` only through intake (R08) |
| guardian fields | Server, from 32's `guardianVerifier` result | Copied when a verified guardian withdraws (R07), as 02 does on a grant; otherwise null |
| `at` | Server, from `clockSource` | ISO-8601 UTC string |
| `id`, `prevHash`, `rowHash` | `consentStore` | New values; never the grant's |

Propagation tasks are saved in the same transaction (R12), one per processor and item, one erasure hand-over per
purpose, and one D4 message per withdrawal. Each is open until done. Processor tasks hold the confirmation reference
and a due time (D1). Table SQL: `../utilities/withdrawal/README.md`.

## 7. Flow

```mermaid
sequenceDiagram
    participant P as Person
    participant A as App
    participant C as consentStore
    participant Q as Processors
    participant E as erasureQueue (17)
    P->>A: Withdraw (same screen, one step)
    A->>C: appendAll(withdrawn) + consent.withdraw audit + tasks, one transaction
    A-->>P: 201: what stopped, what continues
    A->>Q: processorNotifier.stop (each processor)
    Q-->>A: confirmation, or alert and retry until confirmed
    A->>E: request(classesOnlyFor, trigger "withdrawal")
    A->>P: notifier.send confirmation (D4)
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report: every consent and where it is given; every flow, job and processor that depends
   on each; whether jobs re-check consent at use; how processors are contacted; current withdraw routes and their step
   counts. Resolve the bindings and ask D1–D7.
2. **Inventory** from `purposeRegister`: consent → dependent flows → processors (from `recipientRegister`) →
   continuing legal basis.
3. **Screens:** a withdraw control beside each grant and in privacy settings, the consequence text before the confirm
   button (D7), and the history.
4. **Endpoint:** identity from the session, `authorizationGuard` with the same permission as capture, the `withdrawn`
   records, audit events and propagation tasks in one transaction.
5. **At use:** make every dependent flow and job call `consentStore.hasConsent(subjectId, purposeId, channel?)` (02).
6. **Propagation:** `processorNotifier.stop(recipientId, { subjectId, purposeId, channel, noticeId })` per processor,
   returning `{ confirmed, ref? }`, with stored confirmations, `alertSink` and retry; once the purpose's processors have
   confirmed, the `erasureQueue.request({ subjectId, classIds, trigger: "withdrawal", requestId? })` hand-over, storing
   the returned `jobIds`; `notifier` confirmation. When the withdrawal came through 31, the `requestRegister` row goes
   `in_progress`; 17 closes it when an erasure job carries it, otherwise 03 closes it `fulfilled`.
7. **Other routes:** D5 signed links (key from `secretStore`) and the D6 assisted route with `identityVerifier`.
8. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/withdrawal/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. consentStore is the one built from ../utilities/consent/ (02).
// Path is relative to your file; from server/src/dpdp/ it is ../../../ (see ../utilities/withdrawal/README.md).
import { createWithdrawal, toHttp } from "../../../dpdp-kit/skill/utilities/withdrawal/withdrawal.mjs";

const withdrawal = createWithdrawal({
  consentStore, auditRecorder, authorizationGuard, clockSource, alertSink, purposeRegister, recipientRegister,
  processorNotifier, erasureQueue, notifier, requestRegister, adapter: withdrawalTaskAdapter,
}, { confirmWithinHours: 72 });                                     // D1: your answer

export async function postWithdraw(req, res) {
  try {
    const { requestId, sourceAddress } = auditContext.fromRequest(req);
    const { subjectId, actorId, actorType } = req.session;          // never the body
    const { status, body } = await withdrawal.withdraw({ subjectId, actorId, actorType, requestId, sourceAddress }, req.body);
    res.status(status).json(body);                                  // 201 { withdrawn, items, processors, continues }
  } catch (error) {
    const { status, body } = toHttp(error);                         // 409 nothing granted, 400, 403, 404, 500
    res.status(status).json(body);
  }
}
// withdraw(): guard "consent:write" -> newest record per item (409 if not granted) -> actor check (self, guardian
// verified now by 32's guardianVerifier in ctx.guardian, staff with identity check) -> consentStore.appendAll(withdrawn rows) with auditRecorder.write(tx, { eventType:
// "consent.withdraw" }) and the tasks in the same transaction -> processorNotifier.stop, erasureQueue.request,
// notifier.send after commit; open tasks retried by withdrawal.retryOpen(auditContext.forJob(...)).
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `user.marketingOptIn = false` | One flag flipped; queued jobs, partners and exports never see it; no record | R09, R13, R15 |
| `for (const m of batchPreparedYesterday) mailer.send(m)` | No consent check at send time | R13 |
| `consentStore.append({ ...current, state: "withdrawn" })` | Carries the grant's id, hashes, proxy and guardian fields into the new record | R09 |
| `auditRecorder.write(event)` after the append, outside the transaction | A failed audit leaves a withdrawal with no trace, or the reverse | R12, R25 |
| Withdraw behind a password prompt or a "why are you leaving?" form | Harder than giving | R02 |
| `await db.delete("users", { id: subjectId })` on withdrawal | Ignores r.8(3), legal holds and the paid order still in delivery | R18, R22, R23 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/withdrawal/withdrawal.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | For each consent, look for a withdraw control next to the grant and in privacy settings; run an accessibility check on it | Present in both places; labelled and keyboard-operable | T, rendered UI |
| T02 | R02, R09 | Count actions to grant and to withdraw; send a withdrawal whose body adds `reason`, `subjectId`, `at`, `noticeVersion`, `proxy`; compare the permission checked for capture and for withdrawal | Withdraw ≤ grant; no reason field, no extra password prompt; body extras ignored; same permission | T unit, rendered UI |
| T03 | R03, R19 | Withdraw one channel of a purpose; then a purpose with no channel named; then "withdraw all" | Only that item is withdrawn, others stay `granted`; then every channel of it; then every item | T, unit |
| T04 | R04 | Turn every feature flag off and call the withdraw route | 200 or 201; the route is still listed | T, end to end |
| T05 | R05 | Use a valid link; then one with a changed payload, a changed signature, another key's signature, and an expired one | Valid link withdraws; every other link 403 and nothing changes | T, unit |
| T06 | R06 | Withdraw as staff without an identity check, with one for another person, with one for this person; as an HR role; with D6 off | Refused; refused; stored with the staff actor and `proxy: true`; refused by the guard; refused | T, unit |
| T07 | R07 | The guardian named on a child's consent row withdraws with no current guardian result, then with one; another adult tries; a guardian verified by 32 for person A withdraws A's consent, then tries B's with A's result; a proxy with no guardian result tries | The named guardian without a result is refused and nothing changes; with it, stored with the guardian as actor, `proxy: true` and the guardian fields; the other adult, the B attempt and the plain proxy are refused | T, unit |
| T08 | R08 | Send a withdrawal from a registered Consent Manager | A `withdrawn` record with `source: consentManager` and the manager's id | T, end to end |
| T09 | R09 | Withdraw a granted item, then read both records and run `verifyChain` | A new record; the `granted` one byte-for-byte unchanged; new id and hashes linked to it; `at` from the clock; chain valid | T, unit |
| T10 | R10 | Withdraw an item that is denied, never given, already withdrawn; "withdraw all" with nothing granted | 409 each time; no record, no audit event, no task | T, unit |
| T11 | R11 | Grant, withdraw, open the history; request another person's history | Grant and withdrawal listed without hashes; the other person's refused (see 07) | T, unit |
| T12 | R12 | Make the audit write fail; separately make the task insert fail | Nothing stored in either case; an error is shown, never success | T, unit |
| T13 | R13, R14 | Queue a job, withdraw, then run the job, with a warm consent cache | The job does not process; `hasConsent` is false | T unit, end to end for each real job |
| T14 | R14, R15 | Withdraw a purpose with processors and a fiduciary recipient | Each processor told once with a notice id; confirmation stored; due time is D1 after the withdrawal; the fiduciary is not sent a processor stop | T, unit |
| T15 | R16 | Make one processor fail and another not confirm; run the retry after the D1 period; confirm one late | Alerts fire (overdue after D1); tasks stay open; retries run; tasks close on confirmation; the rights request closes once all are done | T, unit |
| T16 | R17 | Withdraw a purpose whose data an s.7 purpose also uses | The response and the confirmation list that purpose with its ground | T, unit |
| T17 | R18 | Place and pay for an order, withdraw, run delivery | The order is delivered | T, end to end |
| T18 | R19 | Read the consequences before confirming; withdraw; use a feature of another purpose | Consequences name what stops, the processors and what continues, and write nothing; the text appears before the button; the other feature works | T unit, rendered UI |
| T19 | R20 | Withdraw with D4 "plus a message"; make the message fail once; repeat with "on screen only" | One message per withdrawal; a failure alerts and is retried; none sent for screen only | T, unit |
| T20 | R21 | Call a flow of another purpose for data collected only for the withdrawn purpose | Refused (see 04) | T, end to end |
| T21 | R22 | Withdraw one of two channels; then the other; make the hand-over fail once | No erasure while a channel is granted; then one `erasureQueue` request with only the classes no other ground uses; a failure alerts and is retried; with no `erasureQueue` yet the task stays open (`erasure_not_wired`) and goes once it is wired; a `rightsRequestId` that is not this person's open withdrawal row is refused | T, unit |
| T22 | R23 | After a withdrawal, read the purpose's data as a normal app role before one year has passed | 404, and the data is not yet erased (see 17) | T, end to end |
| T23 | R24 | Erase the purpose's data, then read the consent records | The records remain | T, database |
| T24 | R25 | Withdraw and read the audit store | One `consent.withdraw` per record and per processor notice, with `purposeId` and `requestId` (the HTTP trace ID; `rightsRequestId` when the withdrawal came through 31), canonical fields only, no names or emails | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D7 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Consent → flow → processor inventory with continuing legal bases | `purposeRegister`, `recipientRegister` | Life of the product |
| Recording of grant and withdrawal for one consent, with step counts | Captured per release | 02 D3 period |
| Sample `consentStore` records (granted then withdrawn) and their audit events | Test fixtures, audit store | 02 D3 period |
| Processor stop notices with confirmations, and one failed-then-retried example with its alert | `withdrawal_tasks`, alert log | 02 D3 period |
| The `erasureQueue` entry for a test withdrawal and 17's scheduled erase date | 17's queue | 02 D3 period |
| Test report mapping T01–T24 to R01–R25 | CI artefact | 02 D3 period |

## 11. Known limitations and decisions for counsel

1. **D1 "reasonable time":** s.6(6) sets no number; the processor confirmation period is the owner's decision.
2. **Continuing processing (R17):** the utility lists s.7 purposes that share the withdrawn purpose's data. Whether
   each still applies to this person, and any other law that requires keeping data, is for counsel to confirm.
3. **Notice on the withdrawn record:** the kit records the notice the withdrawn consent was given under. If counsel
   wants the notice current at withdrawal instead, take it from `noticeRegistry` (see 01).
4. **Concurrent withdrawals** of the same item may append two `withdrawn` records; the state and effect are the same.
