# Control 04: Enforce Purpose Restriction (use personal data only for a registered purpose on a recorded ground, and make the server refuse anything else)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 04 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Lawful basis, purpose limitation |
| DPDP | Act s.2(za), s.4, s.6(1), s.7, s.8(2), s.8(7), s.8(8), s.9(3), s.11(1)(b), s.11(2); Rules r.6(1)(c), r.8(1) and Third Schedule, r.12, r.23(2) |
| Also | OWASP ASVS 5.0 V2 (business logic) and V8 (authorisation) |
| Commencement | Fiduciary duties (s.4–s.9, r.6, r.8, r.12): 13 May 2027 (`../reference/dpdp-law.md`). Build to them now |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data has purposes to enforce |
| Owner (control) | DPO or the authorised privacy contact; each purpose has its own owner in `purposeRegister` |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `purposeRegister`, `flowPurposeMap`, `purposeCheck`, `consentStore`, `objectionRegister`, `subjectProfile`, `disclosureLog`, `recipientRegister`, `processorNotifier`, `authorizationGuard`, `erasureQueue`, `auditRecorder`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/purpose/` (`purpose.mjs`, types in `purpose.d.mts`, tests in `purpose.test.mjs` named by T-ID) |
| Related controls | 01 Privacy Notice, 02 Capture Consent, 03 Consent Withdrawal, 05 Remove Unnecessary Fields, 07 Role-Based Access, 13 CRUD Logs, 17 Delete Pipeline, 27 Data Flows, 32 Children's Data |

## 1. Objective

Personal data is processed only for a lawful purpose, on consent or a legitimate use (s.4), and only for the
"specified purpose" stated in the notice (s.2(za), s.6(1)). A register read by code records each purpose with its
data, ground and recipients; every flow declares its purpose, and one server-side check refuses a use whose purpose,
ground, role or recipient does not match. People can object to s.7(a) uses.

## 2. Scope

**In scope:** every route, job, message, report, export, partner payload and AI or analytics call that reads, sends,
exports or shares personal data; the objection to s.7(a) uses; the hand-over to erasure when a purpose ends.

**Owned elsewhere:** notice text (see 01); consent capture and `hasConsent` (see 02); withdrawal (see 03); field
minimisation (see 05); roles and scope (see 07); audit fields (see 13); erasure, the r.8(3) minimum and inactivity
erasure (see 17); register format and recipients (see 27); children and guardians (see 32).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.4 | Process only for a lawful purpose, on consent or for a legitimate use | Law |
| L2 | s.2(za), s.6(1) | The "specified purpose" is the one in the notice; consent is limited to it | Law |
| L3 | s.7 | Legitimate uses. Under s.7(a), data the person "voluntarily provided" may be used for that purpose until she indicates she does not consent, and then processing stops (Illustration II). s.7(d) covers only disclosure to the State. There is no general "legal obligation" or "legitimate interest" ground | Law |
| L4 | s.8(2) | A processor acts only under a valid contract | Law |
| L5 | s.8(7) | Erase when the purpose is no longer served, unless a law requires keeping it | Law |
| L6 | s.8(8), r.8(1), Third Schedule | A fixed "deemed ended" period exists only for e-commerce entities with at least 2 crore users in India, online gaming intermediaries with at least 50 lakh, and social media intermediaries with at least 2 crore | Law, Rule |
| L7 | s.9(3), r.12 | No tracking, behavioural monitoring or targeted advertising directed at children, unless exempted (Fourth Schedule, see 32) | Law, Rule |
| L8 | s.11(1)(b), s.11(2), r.23(2) | The person can learn who her data was shared with, except a lawful-request disclosure (s.11(2)) or one the government directs be kept from her (r.23(2)) | Law, Rule |
| L9 | r.6(1)(c) | Logs of access and processing to detect and investigate unauthorised use | Rule |
| S1 | OWASP ASVS 5.0 V2 | Business logic enforced on the server; deny by default | Standard |
| S2 | OWASP ASVS 5.0 V8 | Authorisation checked on the server for every function and object | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Grain of a purpose | Broad ("account administration") / per service (sign-up, orders, support, marketing) / per flow | Per service, with data uses listed under each: broad purposes cannot be enforced and per-flow ones are costly to keep current | Product owner and DPO |
| D2 | Ground per purpose | Consent (s.6) / a named s.7 clause (for example s.7(a), or s.7(i) employment) | None: each ground is `TBD — owner` (legal), because choosing a ground is a legal judgement (L3) | Counsel |
| D3 | When the check cannot decide | Fail closed everywhere / fail closed for consent-based and outbound uses, open with an alert for core service flows | The second, because outage cost differs by flow | Engineering and DPO |
| D4 | Unclassified flow | Block / allow and alert | Block, because deny by default is the safer pattern (S1) | Engineering lead |
| D5 | Analytics, AI and model training | Not allowed / de-identified data only / its own purpose and ground | Its own registered purpose and ground, with the provider in `recipientRegister`, because it is a new use and often a new processor | DPO |
| D6 | Reason for staff reports and reveals | None / a purpose chosen from the register and checked against the role | A purpose from the register, because free text cannot be checked | DPO and engineering lead |
| D7 | Objection to s.7(a) | Per purpose / one "stop using my data" switch | Per purpose, shown in the same privacy settings as consents, because s.7(a) is purpose-specific | Product owner and DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Register

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Each purpose is in `purposeRegister` with id, plain description, `ground` (consent or an s.7 clause), `kind`, data classes, allowed recipients, `exemption` (a Fourth Schedule item if claimed, see 32) and owner | MUST | L1 | T01 |
| R02 | The ground is the one recorded under D2; code never assumes a ground, and a purpose whose ground is still TBD is refused. While D2 is pending, a team may opt to run internal uses provisionally (marked `provisional`, alerted, and the app refuses to start in production); a disclosure, a consent-based or child-restricted use is never provisional | MUST | L1 | T02 |
| R03 | The same purpose id is used in the notice (01), consent items (02) and `flowPurposeMap` | MUST | L2 | T03 |
| R04 | A new use of existing data is added to the register and reviewed before release | MUST | L2 | T04 |

### 5.2 Check at use

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R05 | Every flow that reads, sends, exports or shares personal data declares one purpose in `flowPurposeMap`; CI fails on a route or job without one | MUST | L1 | T04, T05 |
| R06 | `purposeCheck` runs on the server before the use and compares the flow's purpose with the data classes, the ground and the actor's role | MUST | L1, S2 | T06, T12 |
| R07 | A consent-based purpose requires a current grant from `consentStore.hasConsent(subjectId, purposeId, channel?)` (02) | MUST | L2 | T07 |
| R08 | An s.7(a) purpose requires no objection on record | MUST | L3 | T08 |
| R09 | An unclassified flow follows D4 | MUST | S1 | T05 |
| R10 | If the register, consent or objection data cannot be read, the flow follows D3 and raises an alert | MUST | P1 | T09 |
| R11 | Data goes only to recipients allowed by the purpose and listed in `recipientRegister`, with a contract reference (see 27); a reference still `TBD — owner` is refused like a TBD ground | MUST | L4 | T10 |
| R12 | Each disclosure to a recipient writes `disclosureLog.record(row)` at sharing time, with `lawfulRequest` and `suppressed` set (18 and 19 read it) | MUST | L8 | T10 |
| R13 | Personal data is not sent to an analytics or AI service unless D5 registered it | MUST | L1 | T11 |
| R14 | Staff reports, exports and reveals are tied to a purpose permitted for the role, as decided in D6 (see 07) | MUST | L1, S2 | T12 |
| R15 | For a person with `subjectProfile.isChild`, a purpose of `kind` tracking, profiling or advertising is refused unless its `exemption` records a Fourth Schedule item (see 32) | MUST | L7 | T13 |

### 5.3 Legitimate use (s.7)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R16 | The person can object to each s.7(a) purpose; doing so is as easy as withdrawing a consent | MUST | L3, P1 | T14 |
| R17 | Each objection is audited as `objection.received`; the purpose then stops at next use and processors are told through `processorNotifier`, as in 03 | MUST | L3 | T15 |
| R18 | Uses under s.7(b)–(i) name the clause and the law, order or duty that supports them; s.7(d) is used only for a disclosure to the State. 27's register loader already refuses a missing law; the check at use repeats it as defence in depth, for a host that builds the register without that loader | MUST | L3 | T16 |

### 5.4 End of purpose and logging

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R19 | When a purpose is served or objected to, its `purposeRegister.classesOnlyFor(subjectId, purposeId)` is sent to `erasureQueue`; 17 applies the r.8(3) one-year floor | MUST | L5 | T17 |
| R20 | Inactivity erasure with the 48-hour warning is built only by Third Schedule entities (see 17); others set their own end-of-purpose rule, `TBD — owner` | MUST | L6 | T18 |
| R21 | Every refusal is written to `auditRecorder` as `purpose.denied` with `outcome: denied`, `actorType`, `actorId`, `purposeId`, `resourceType`, `at`, and no personal data | MUST | L9 | T19 |
| R22 | Each change to the register or to `flowPurposeMap` is audited | MUST | L9 | T20 |

## 6. Record specification

**`flowPurposeMap`** (a versioned file, reviewed like the registers): per flow id, `purposeId` and the 07
`permission` that runs it, or `reasons` (purpose id -> permission, D6); optional `dataClasses` (inside the purpose),
`channel` (required for a consent purpose with channels) and `kind` (`use` or `disclose`).

**`disclosureLog`** (runtime, append-only; the shared `DisclosureRow` of `../utilities/shared-bindings.d.mts`):

| Field | Required | Set by | Notes |
|---|---|---|---|
| `subjectId` | Yes | Server | Opaque id |
| `recipientId` | Yes | Server, checked against `recipientRegister` | Allowed by the purpose |
| `purposeId` | Yes | `purposeCheck` | From the flow, never the caller |
| `dataClasses` | Yes | `purposeCheck` | Class ids from `dataInventory`, inside the purpose and the recipient's classes |
| `at` | Yes | `clockSource` | ISO-8601 UTC |
| `lawfulRequest` | Yes | Server, boolean | s.11(2); never shown to the person |
| `suppressed` | Yes | Server, boolean | r.23(2); never shown, never counted |

**`objectionRegister`** (runtime, append-only): `subjectId`, `purposeId`, `at`, `actorId`, `actorType`,
`rightsRequestId` (when routed from 31), one row per person and purpose; with its processor and erasure tasks.

## 7. Check order

```mermaid
flowchart TD
    A[Flow called with actor and subject] --> B{Flow in flowPurposeMap?}
    B -- no --> X[D4: refuse, purpose.denied]
    B -- yes --> C{Classes inside purpose, ground recorded, s.7 law named?}
    C -- no --> X
    C -- yes --> D{Outbound: recipient allowed and registered for the classes?}
    D -- no --> X
    D -- yes --> E{07 permission for the role}
    E -- no --> X
    E -- yes --> F{Consent granted / no objection / not a restricted child use}
    F -- no --> X
    F -- lookup failed --> G[D3: refuse 503 or run degraded, alert]
    F -- yes --> H[Allowed; outbound: disclosureLog row and data.disclose in one transaction]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report: every store of personal data, every flow that reads, sends, exports or shares
   it (jobs, messages, reports, partner payloads, AI or analytics calls), the roles that reach it, and any existing
   purpose list. Resolve the bindings and ask D1–D7.
2. **Register:** write `purposeRegister` (D1, D2), each entry signed off by its owner (format: 27).
3. **Flow map:** build `flowPurposeMap` from the flow inventory; add a CI check that fails when a new route or job
   lacks an entry (D4).
4. **Check:** build `purposeCheck` in the server layer: `authorizationGuard` for the role, `consentStore.hasConsent()`
   or `objectionRegister` for the ground, `subjectProfile` for the child limit, `recipientRegister` for outbound
   targets, and `disclosureLog` for each disclosure.
5. **Coverage:** put the check in front of every flow from step 1, including generic send routes and reports (D6).
6. **Objection** (D7): append to `objectionRegister`, write `objection.received` to `auditRecorder`, stop at use,
   `processorNotifier`, then `erasureQueue.request({ subjectId, classIds, trigger: "objection" })`.
7. **Logging:** refusals and register changes to `auditRecorder`; alerts for check failures to `alertSink`.
8. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met,
   with proof.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/purpose/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/purpose/README.md).
import { createDisclosureLog, createObjections, createPurposeCheck, loadFlowPurposeMap, toHttp }
  from "../../../dpdp-kit/skill/utilities/purpose/purpose.mjs";

const flowPurposeMap = loadFlowPurposeMap(flowMapFile, { purposeRegister });       // a wrong map stops start-up
const disclosureLog = createDisclosureLog({ adapter });                            // the one log 18 and 19 read
const objectionRegister = createObjections({ adapter, purposeRegister, recipientRegister, authorizationGuard,
  auditRecorder, processorNotifier, erasureQueue, alertSink, clockSource });
const purposeCheck = createPurposeCheck({ flowPurposeMap, purposeRegister, recipientRegister, consentStore,
  objectionRegister, subjectProfile, authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog },
  { securityPurposeId: "security-monitoring" });                                   // D3 mixed, D4 block

app.get("/api/learners/:id/notes", async (req, res) => {
  try {
    const actor = auditContext.fromRequest(req);                                   // from the session, never the body
    await purposeCheck.check(actor, "support-note-read", { subjectId: req.params.id });
    res.json(await notes.forLearner(req.params.id));
  } catch (error) { const { status, body } = toHttp(error); res.status(status).json(body); }   // 403, 404, 503
});
// Outbound: purposeCheck.disclose(actor, "offers-mailer-send", { subjectId, recipientId: "mailer" }) writes the
// disclosureLog row and data.disclose in one transaction; send only the classes it returns.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `app.post("/send", (req) => mailer.send(req.body.to, req.body.subject, req.body.body))` | A generic send route with no purpose, no ground check and any recipient | R05, R06, R11 |
| `await llm.summarise(JSON.stringify(customer))` | The whole record goes to an AI service that is in no register | R13 |
| `if (purpose.ground === undefined) purpose.ground = "s.7(a)"` | Code assumes a ground | R02 |
| A purpose check only in the browser or in the report UI | The server still serves the data | R06 |
| `GET /reports?reason=<free text>` | A free-text reason cannot be checked against the role | R14 |
| Writing the disclosure row after the send, or outside the audit transaction | A failure leaves a disclosure 19 cannot show | R12 |
| One "stop using my data" switch that also stops core service | Not per purpose (D7), and harder than a withdrawal | R16 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/purpose/purpose.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Read every register entry; compare each ground with the signed D2 record | Description, ground, kind, data classes, recipients, exemption (or none) and owner present; grounds match | E; T unit (27's `loadRegisters`) |
| T02 | R02 | Check a flow whose purpose ground is `TBD — owner`; repeat in provisional mode for an internal use, a disclosure and a child-restricted use | Refused with `ground_undecided`; in provisional mode the internal use runs marked `provisional` with an alert and is listed for the production start check, the other two are still refused | T, unit |
| T03 | R03 | Grep notice, consent items and `flowPurposeMap` for purpose ids; load a map naming an unknown purpose, a class outside its purpose, or a consent purpose without its channel | One set of identical strings; the load fails | T unit, E |
| T04 | R04, R05 | On a test branch add a route or job with no flow entry, then run the CI coverage check | The check lists it and CI fails; the register change needs review | T unit, CI |
| T05 | R05, R09 | Call a flow missing from `flowPurposeMap` under D4 block, then under "allow and alert", and as a disclosure | Refused and logged under the security purpose; then runs with an alert; a disclosure is still refused | T, unit |
| T06 | R06 | Check a flow reading a data class outside its purpose | Refused; `purpose.denied` with `class_outside_purpose` | T, unit |
| T07 | R07 | Run a consent-based flow for a person with no grant, then with a grant | Refused; then runs | T, unit |
| T08 | R08 | Run an s.7(a) flow, record an objection, run it again | Runs; then refused with `objected` | T, unit |
| T09 | R10 | Make the consent store fail, then the objection store; repeat with D3 closed | Consent flow 503 with alert; core service flow runs degraded with alert; with D3 closed both 503 | T, unit |
| T10 | R11, R12 | Send to a recipient the purpose does not allow, to one not registered for a class sent, to one whose contract reference is TBD, then to an allowed one; make the audit write fail; read 19's access summary | Refused three times; then one `disclosureLog` row with `lawfulRequest` and `suppressed` booleans and `data.disclose` in the same transaction; no row when the audit fails; 19 shows it and never a suppressed row | T, unit |
| T11 | R13 | Call an AI or analytics endpoint that is not in `recipientRegister` | Refused; no disclosure row | T, unit |
| T12 | R06, R14 | Request a report or export with a reason the role does not permit, with no reason, with a reason outside the flow, and as a staff member with no role | 403 each time; `purpose.denied` with the category | T, unit |
| T13 | R15 | For a child profile run tracking, profiling or advertising purposes with and without an exemption; repeat with the child flag unknown | Refused without exemption; runs with it; unknown flag refused | T, unit |
| T14 | R16 | List the objection choices; object with the person's session, as another user, to a consent purpose; count the steps against a consent withdrawal | One choice per s.7(a) purpose; same permission as a withdrawal; refused for another user and for a consent purpose; no more steps | T unit, rendered UI |
| T15 | R17 | Object, then run the flow; repeat with an unconfirmed processor; force an audit failure | `objection.received` exists, the next run is refused, the processor has a stop confirmation; unconfirmed alerts and holds erasure; nothing stored on audit failure | T, unit |
| T16 | R18 | Check an s.7(b)–(i) purpose with no supporting law; use an s.7(d) purpose other than as a disclosure to a non-processor; read every s.7(b)–(i) entry | Refused twice; each entry names its clause and law | T unit, E |
| T17 | R19 | Object to a purpose, and end a served purpose | An `erasureQueue` entry with the `classesOnlyFor` classes and trigger `objection` or `purpose_end` | T, unit |
| T18 | R20 | Compare the recorded Third Schedule class decision with the jobs that exist | An inactivity erasure job exists only if the entity is in the Third Schedule | E |
| T19 | R21 | Trigger a refusal with an email in the input; read the record | Canonical fields present, `failureCategory` the only extra; no names, emails or field values | T, unit |
| T20 | R22 | Change the register and the flow map on a test branch and deploy | Reviewed change; a `config.change` event with the new version | T end to end, E |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| `purposeRegister` with grounds, owners and change history; answers to D1–D7 | Repo history; `.dpdp-kit/project-bindings.md` | Life of the product |
| `flowPurposeMap` and the CI coverage run | Repo; CI artefact | Life of the product |
| Test output for allowed and refused cases per purpose, including objection and recipient tests | CI artefact (T02–T19) | At least 1 year (r.8(3)) |
| Sample refusal, disclosure and register-change audit events | `auditRecorder` | Per 15 |
| A sample objection with its processor confirmation and `erasureQueue` entry | Objection task rows; 17's queue | Per 15 |
| The recorded decision on whether the entity is a Third Schedule class | `.dpdp-kit/project-bindings.md` | Life of the product |

## 11. Known limitations and decisions for counsel

1. **D2 grounds** are a legal judgement; the kit refuses a TBD ground rather than guess, unless the team opts into the
   provisional mode for internal uses (R02), which is alerted and blocked in production.
2. **s.7(d) "disclosure to the State"**: code checks only that the use is a disclosure to a non-processor recipient;
   whether that recipient is the State is examined (T16).
3. **End-of-purpose rule for non-Third Schedule entities** is `TBD — owner` (R20); the law does not name a period.
4. **Lifting an objection**: the Act does not describe it; the utility records objections only. Restarting the use
   needs a fresh consent or a decision by counsel.
5. **Register and flow-map change audit** (R22) is the host's deploy step, not the reference utility.
