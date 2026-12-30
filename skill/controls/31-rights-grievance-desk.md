# Control 31: Run a Rights and Grievance Desk (one place to receive, check, track and answer rights requests, grievances and nominations on time)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 31 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Rights of the person, grievance redressal |
| DPDP | Act s.8(9), s.8(10), s.11–s.14; Rules r.9, r.14(1)–(4). See `../reference/dpdp-law.md` |
| Commencement | r.9 and r.14: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always for grievances (s.13) and nomination (s.14). Access, correction and erasure requests (s.11–s.12) cover data given with consent or under s.7(a); for data held only on another s.7 ground the desk still records and answers the request (policy) |
| Not applicable when | Never: every Data Fiduciary needs grievance redressal (s.8(10), s.13) |
| Owner (control) | DPO or the authorised privacy contact (see 20) |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `requestRegister`, `identityVerifier`, `nominationStore`, `purposeRegister`, `erasureQueue`, `contactSource`, `notifier`, `alertSink`, `rateLimiter`, `auditRecorder`, `auditContext`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/requests/` (`requests.mjs`, types in `requests.d.mts`, tests in `requests.test.mjs` named by T-ID) |
| Related controls | 02 Capture Consent, 03 Consent Withdrawal, 12 Rate Limits, 13 CRUD Logs, 17 Erasure, 18 Correction, 19 Access, 20 Contact Details |

## 1. Objective

Every rights request and grievance, from any channel, gets one register row, a reference number and a due date, and
is answered on time with the contact and, for a refusal, the reason. This is the "effective mechanism to redress the
grievances" (s.8(10)) and the "readily available means of grievance redressal" (s.13(1)) the person must use before
going to the Board (s.13(3)); the reference number is her proof that she did.

## 2. Scope

**In scope:** every intake channel (in-app, public web form, the role mailbox from 20, Consent Manager, nominee),
the identity check, `requestRegister` (this control owns it), deadlines and escalation, replies, and nomination.

**Owned elsewhere:** the access summary and download (see 19); correction (see 18); erasure, holds and the r.8(3)
minimum (see 17); withdrawal (see 03); the published contact (see 20); every rate-limit number (see 12); the event
list and canonical log fields (see 13).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(10) | "an effective mechanism to redress the grievances" | Law |
| L2 | s.13(1) | "readily available means of grievance redressal" | Law |
| L3 | s.13(3) | The person must exhaust the grievance route before approaching the Board | Law |
| L4 | r.14(1) | Prominently publish "the details of the means" for rights requests and "the username or other identifier" needed | Rule |
| L5 | r.14(3) | Publish a grievance response period "not exceeding ninety days" and run measures so the system meets it | Rule |
| L6 | s.8(9), r.9 | The contact is mentioned "in every response to a communication for the exercise of the rights" | Law, Rule |
| L7 | s.12(3) | Erase on request "unless retention of the same is necessary for the specified purpose or for compliance with any law" | Law |
| L8 | s.11(1), s.12(1) | Access and correction cover data given with consent or under s.7(a) | Law |
| L9 | s.14(1)–(2), r.14(4) | One or more nominees exercise the rights "in the event of death or incapacity" | Law, Rule |
| P1 | policy | Kit default or team decision; not law | Policy |
| P2 | see 12, 13 | Rule owned by another control; restated here only to wire it | Policy |

No law sets a reply period for access, correction or erasure requests.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Grievance response period | Any value up to 90 days | None: `TBD — owner`. The kit enforces ≤ 90 days (r.14(3)). While D1 is `TBD`, the desk runs **provisionally** at the 90-day ceiling: each row it dates is marked provisional and an alert is raised at start, so the team can refuse to run that way in production | Owner (DPO) |
| D2 | Period for access, correction and erasure | Same as D1 / shorter | The same as D1 (`TBD — owner`): one period is simpler to publish and track (policy). A type whose own period is `TBD` has no ceiling in law, so only that type is refused until it is set | Owner (DPO) |
| D3 | Intake channels | In-app form only / in-app and public web form / plus the role mailbox from 20 | All three into one register: people who cannot sign in still need a way in. The utility's default list (`INTAKE_CHANNELS`) also holds the channels other controls open rows on: `assisted` (18, 03), `self-service` (19), `consent-manager` (R06) and `nominee` (R19) | Product owner and DPO |
| D4 | Identity check strength | Session only / session plus step-up / OTP to a registered channel | Session for low-risk requests; step-up via `identityVerifier` for access, erasure and nomination; OTP to a registered channel for signed-out requests; `assisted` (staff checked the person) for a request staff file for a person on the `assisted` channel: the check matches the harm of acting for the wrong person. Each level is the `strength` passed to `identityVerifier.verify({ subjectId, strength, proof })` | DPO and security lead |
| D5 | Escalation points | On due date only / at fixed shares of the period | Alert the handler at 50%, the DPO at 80% and on the due date (policy) | DPO |
| D6 | Nominee proof | Document upload with manual review / an official registry check where one exists | Manual review of the nominee's identity plus a death certificate, or a medical certificate or court order for incapacity (s.14(2)), with the outcome recorded | DPO and counsel |
| D7 | Number of nominees | One / more than one | More than one allowed, any one may act: r.14(4) says "one or more individuals" | Product owner |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Intake

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every D3 channel opens exactly one row with `requestRegister.open({ type, subjectId, channel })`; a repeated submission opens no second row; no request lives only in a mailbox | MUST | L1 | T01, T02 |
| R02 | Types, statuses and outcomes use only the conventions values; status moves only as in §7; closed is final | MUST | P1 | T03 |
| R03 | The app and website prominently publish the means to make a request and the identifier needed | MUST | L4 | T04 |
| R04 | The grievance period (D1) is published, is at most 90 days and is the value the register uses | MUST | L5 | T04, T05 |
| R05 | A person who cannot sign in can still file a request or grievance | MUST | L2 | T06 |
| R06 | Requests made through a registered Consent Manager enter the same intake, tagged with the Consent Manager (see 02) | MUST | P1 | T07 |
| R07 | Intake is rate-limited with the numbers from 12 (`rights-request`) | MUST | P2 | T08 |

### 5.2 Check and track

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R08 | Before acting, the requester's identity is checked through `identityVerifier` at the D4 strength; no new data is collected or kept beyond what the check needs | MUST | P1 | T09 |
| R09 | Each row records type, received date, due date, status, outcome and handler, with times from `clockSource`; due = received + D1/D2 | MUST | L5 | T10 |
| R10 | On receipt the person gets an acknowledgement with a reference number | MUST | L3, P1 | T11 |
| R11 | Open rows raise alerts through `alertSink` at the D5 points, also while on hold | MUST | L5 | T12 |
| R12 | Requests route to the owning control with the `requestId`: access to 19, correction to 18, withdrawal to 03, erasure to 17 through `erasureQueue.request({ subjectId, classIds, trigger, requestId })`. The desk's intake and verify routes do the routing, once the requester is verified; those controls update and close the same row; the desk does not reimplement them | MUST | P1 | T13, T14 |
| R13 | Every state change is an audit event (`request.open`, `request.update`, `request.close`) with the canonical fields, written in the same transaction as the row; neither row nor event holds complaint text or other personal values | MUST | P2 | T15 |

### 5.3 Respond

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R14 | Every response, including a refusal, carries the contact from `contactSource` (see 20) | MUST | L6 | T16 |
| R15 | A refusal or partial answer states the reason and its legal basis, for example erasure delayed by the r.8(3) floor or by another law (see 17) | MUST | L7 | T17 |
| R16 | A grievance reply says the person may approach the Board if not satisfied | MUST | L3, P1 | T18 |
| R17 | An access, correction or erasure request about data held only on another s.7 ground (for example employment, s.7(i)) is closed `refused` with that reason, unless the team chose to serve it | MUST | L8, P1 | T19 |

### 5.4 Nomination

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R18 | The person can add, change and revoke nominees at any time, and each change is recorded in `nominationStore` | MUST | L9 | T20 |
| R19 | A nominee can act only after proof of death or incapacity and a check of the nominee's identity; a nomination is not a general power to act on her behalf | MUST | L9 | T21 |
| R20 | Actions taken by a nominee are recorded in the register with the nominee as actor and the person as subject | MUST | P1 | T22 |

## 6. Request register specification

`requestRegister` in `../reference/conventions.md`; machine-readable copy: `RequestRow` in
`../utilities/requests/requests.d.mts`. The requester chooses only `type`; the server sets every other field.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `requestId` | Yes | Server | The reference number given to the person; opaque, not guessable |
| `type` | Yes | Requester, validated | Conventions types only |
| `subjectId` | Yes, once verified | Server, from the session or the identity check | `null` only for a signed-out request until `identityVerifier` binds it |
| `channel` | Yes | Server | A D3 channel |
| `consentManagerId` | For Consent Manager requests | Server | R06 |
| `nomineeId` | For `nominee_action` | Server, from the session | The nominee is the actor (R20) |
| `idempotencyKey` | No | Server (form token, mail Message-ID) | Unique per channel (R01) |
| `status`, `outcome` | Yes | Register, 03, 17, 18, 19 | Conventions values; outcome only when closed |
| `reasonCode`, `basis` | For `refused` and `partly_fulfilled` | Handler or owning control | A code and a citation, never free text (R15) |
| `handlerId` | Once assigned | Desk lead | Opaque staff ID |
| `receivedAt`, `dueAt`, `closedAt` | Yes | Server, from `clockSource` | `dueAt` = `receivedAt` + D1/D2 days |
| `verifiedAt`, `verificationMethod`, `verificationRef` | Before acting | Server, from `identityVerifier` | Never the proof itself (R08) |
| `escalations` | Yes | Escalation job | D5 points already alerted |

## 7. Request lifecycle

```mermaid
stateDiagram-v2
    [*] --> received: open (one row per request)
    received --> verifying
    received --> in_progress: requester verified
    received --> on_hold
    verifying --> in_progress: requester verified
    verifying --> on_hold
    in_progress --> on_hold
    on_hold --> verifying
    on_hold --> in_progress: requester verified
    received --> closed: close(outcome)
    verifying --> closed: close(outcome)
    in_progress --> closed: close(outcome)
    on_hold --> closed: close(outcome)
    closed --> [*]
```

`fulfilled` and `partly_fulfilled` need a verified requester. `closed` is final. `on_hold` does not pause the due date.

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report every place a request or complaint arrives (forms, mailboxes, support tools), what
   is stored, how deadlines are tracked, and any nomination feature. Resolve the bindings and ask D1–D7.
2. **Register:** create `requestRegister` with the §6 fields, the reference-number generator and the due date from
   D1/D2. Table SQL and adapter: `../utilities/requests/README.md`.
3. **Intake:** build the signed-in and public forms, connect the D3 mailbox, apply `rateLimiter.consume("rights-request",
   key)`, and publish the means, identifier and period on the privacy page and in the app (see 20 for the contact).
4. **Check:** wire `identityVerifier` at the D4 strength; route verified requests to 19, 18 or 03 with the
   `requestId`; for erasure, resolve `classIds` with `purposeRegister.classesOnlyFor` and call `erasureQueue.request` (17).
5. **Escalate:** schedule the job that reads open rows and calls `alertSink` at the D5 points.
6. **Reply** with `notifier`: contact from `contactSource`, reason code and basis for refusals, the Board line for
   grievances.
7. **Nominate:** build the nomination screens and `nominationStore`, and the nominee claim flow with D6 review.
8. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/requests/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createRequestRegister, toHttp } from "../../../dpdp-kit/skill/utilities/requests/requests.mjs";

const requestRegister = createRequestRegister({ adapter, clockSource, auditRecorder, alertSink, identityVerifier,
  contactSource, nominationStore, purposeRegister, purposeId: "rights-requests", serviceActorId: "rights-desk",
  deadlines: { grievance: D1_DAYS } });                         // D1 from project-bindings.md; ≤ 90, or "TBD — owner" (provisional)

export async function receive(req, res) {
  try {
    const ctx = auditContext.fromRequest(req, { publicRoute: true });          // signed out: the desk records it
    const subjectId = ctx.actorId === "anonymous" ? null : ctx.actorId;          // from the server session only
    const limit = await rateLimiter.consume("rights-request", subjectId ?? ctx.sourceAddress);   // numbers from 12
    if (limit.allowed === false) return res.status(429).json({ error: "too_many_requests", retryAfterSeconds: limit.retryAfterSeconds });
    const requestId = await requestRegister.open({ type: req.body.type, subjectId,
      channel: subjectId ? "in-app" : "web-form", idempotencyKey: req.body.formToken }, ctx, { onVerified: routeVerified });
    const ack = await requestRegister.acknowledgement(requestId);              // reference, due date, contact (r.9)
    if (subjectId) await notifier.send(subjectId, "request-ack", ack);
    res.status(201).json(ack);
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
}
// Then: verify(requestId, proof, ctx, { session, onVerified: routeVerified }) at D4 -> routeVerified sends the row to
// 17, 18, 19 or 03 with the requestId (routing table: the utility README) -> they call
// update(requestId, { status }, ctx) and close(requestId, outcome, { reasonCode, basis }, ctx) -> notifier.send(reply(requestId)).
// Staff filing for a person (18 D7): channel "assisted", then verify(requestId, proof, staffCtx) checks at strength "assisted".
// Nominee: open({ type: "nominee_action", subjectId, nomineeId, channel: "nominee" }, nomineeCtx) checks nominationStore.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `await mailbox.forward("privacy@", req.body)` and nothing else | No row, no reference number, no due date; the request is lost when the mailbox is cleaned | R01, R09, R10 |
| `return res.status(400).send("Request rejected")` | Refusal with no reason, no basis and no contact | R14, R15 |
| `if (user.nominees.includes(callerId)) return exportData(user.id)` | Nominee treated as a general proxy while the person is alive and able | R19 |
| Storing the complaint text or the OTP on the register row or in the audit event | Personal values in records that should hold IDs and codes | R08, R13 |
| Pausing the due date while a request is `on_hold` | The r.14(3) period keeps running; the alert comes too late | R11 |
| 17, 18 or 19 opening a second row for a request the desk already opened | Two rows, two deadlines, one answer | R01, R12 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/requests/requests.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Open the same request twice with the same channel and key; then reuse the key for another type; then send a 129-byte key | One row and one `request.open`; same reference; 409; 400 | T, unit |
| T02 | R01 | Submit one request through each D3 channel | Exactly one register row per submission | T, end to end, one case per channel |
| T03 | R02 | Open with an unknown type; update to an unknown status and to `closed`; close with an unknown outcome; move `on_hold` back to `received`; change a closed row | 400, 400, 400, 400; 409; 409 each time | T, unit |
| T04 | R03, R04 | Open the privacy page and the in-app help | The means, the identifier needed and the period are shown; the period equals the register's configured value and is ≤ 90 | T, rendered UI |
| T05 | R04 | Start the register with no grievance period and with 91 days; then with 90 and read the due date of a grievance; then with `TBD — owner` for D1 and for one other type | Refuses to start twice; then due = received + 90 days; then it starts with an alert, a grievance row due in 90 days marked provisional, and the type with its own `TBD` refused | T, unit |
| T06 | R05 | With no session, file a grievance on the public form; verify by OTP | A reference number is returned; the row is recorded by the desk's service ID; the check is at OTP strength and binds the subject | T, unit and end to end |
| T07 | R06 | Send a Consent Manager request without and with the manager's id | 400; then stored with `consentManagerId` | T, unit |
| T08 | R07 | Send one more `rights-request` than the 12 limit for one person | Refused with the response 12 defines | T, end to end |
| T09 | R08 | Try to start or fulfil an erasure before verification; verify with a wrong proof; verify with step-up; search rows and events for the proof; open an erasure claiming a session-only check, and one filed by staff claiming a check | 409, 409; 403 and a `failure` event; then it proceeds; proof not found; no extra fields asked; 403 twice | T, unit |
| T10 | R09 | Open an access request and assign a handler; read the row | Type, received, due (received + D2), status, outcome and handler present; times from `clockSource` | T, unit |
| T11 | R10 | Open a request and build its acknowledgement | The acknowledgement holds the reference number, due date and contact | T, unit |
| T12 | R11 | Move `clockSource` to 50%, 80% (with the row on hold) and 100% of the period; run the job twice more | One alert each: handler, DPO, overdue; no repeats; no person in the alert | T, unit |
| T13 | R12 | Open and verify an erasure; as the 17 job, set `in_progress` twice and close `partly_fulfilled` with reason and basis | One row; the job's events are on the same `requestId`; the retry is a no-op | T, unit |
| T14 | R12 | Submit access, correction, erasure and withdrawal requests through the desk | They reach 19, 18, 17 and 03 with the `requestId` once verified, and only once; the erasure job in `erasureQueue` carries it, and 17 closes that same row | T, unit (the hand-off) and end to end |
| T15 | R13 | Open (with a complaint text and server fields in the body), verify and close; read the audit records; repeat with the audit store down; send the extra fields to an intake route with a 10 schema | Three events with canonical fields, `resourceType` request and the purpose; body values never trusted (ignored and absent); with a schema bound the extras are refused with `400` (10 R05) before a row is opened; with the store down nothing is opened or changed (503) | T, unit |
| T16 | R14 | Build the reply to a refused correction; build an acknowledgement with no contact configured; render a sample reply of each type | Contact present; error; every sample shows the current contact | T, unit and rendered |
| T17 | R15 | Close an erasure inside the r.8(3) year as `refused` with no reason, no basis, a free-text basis; then with `retention_minimum` and `s.12(3); r.8(3)` | 400 three times; then the reply names the reason and basis | T, unit |
| T18 | R16 | Close a grievance and build its reply | The reply carries the Board line | T, unit and rendered |
| T19 | R17 | Submit an access request about data held only under s.7(i) | Closed `refused` with `ground_not_covered` and the basis, unless the team chose to serve it | T, unit and end to end |
| T20 | R18 | Add, change and revoke a nominee | Each change is in `nominationStore` | T, end to end |
| T21 | R19 | As a non-nominee, as a nominee without approved proof, and as someone signed in as another nominee, file a nominee request; as a user, file for another person; then as an approved nominee, verify | Refused each time with no row; then the nominee (not the person) is checked at step-up and the request proceeds | T, unit |
| T22 | R20 | File an approved nominee request; read the row and the `request.open` record | Nominee as actor, the person as subject | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D7 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Screenshots of the published means, identifier and period | Captured per release | While published, plus the retention set in 17 |
| Register export with sample rows of each type, one escalated and one refused | `requestRegister` | Retention set in 17 |
| A sample acknowledgement and reply of each type | Test fixtures | Retention set in 17 |
| A nomination record and a reviewed nominee claim | `nominationStore`, D6 review record | Retention set in 17 |
| Test report mapping T01–T22 to R01–R20 | CI artefact | Retention set in 17 |

## 11. Known limitations and decisions for counsel

1. **D1 period:** the owner sets it; the kit only enforces the 90-day ceiling of r.14(3), and runs at that ceiling,
   marked provisional, while D1 is `TBD`. Whether to run provisionally in production is the team's choice. The kit counts calendar
   days from receipt; whether a shorter published period should count working days is for counsel.
2. **On hold:** the kit never pauses the due date. If counsel finds a lawful pause (for example while waiting for the
   person's identity proof), record it as a decision and change the escalation job, not the due date.
3. **D6 proof:** which documents prove death or incapacity, and who reviews them, is for counsel.
4. **s.7-only grounds (R17):** serving those requests is a team decision (policy); refusing them is lawful only where
   s.11(1) and s.12(1) do not apply.
