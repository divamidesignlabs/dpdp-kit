# Control 30: Notify Users of a Breach (tell each affected person what happened, what it means for them and what to do)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 30 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Breach notification |
| DPDP | Act s.8(6); Rules r.7(1)(a)–(e), r.7(2)(b)(vi), r.23(2). See `../reference/dpdp-law.md` |
| Also | CERT-In Directions 2022 (6-hour incident report to CERT-In, a separate duty; see 36) |
| Commencement | r.7 and r.23: 13 May 2027. Act s.8(6): per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every Data Fiduciary must be able to notify affected people (s.8(6)) |
| Owner (control) | DPO or the authorised privacy contact (see 20) |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `dataInventory`, `storeScanners`, `auditLogReader`, `subjectProfile`, `disclosureLog`, `incidentRegister`, `breachTemplates`, `notifier`, `contactSource`, `requestRegister`, `authorizationGuard`, `auditRecorder`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/breach/` (`breach.mjs`, types in `breach.d.mts`, tests in `breach.test.mjs` named by T-ID) |
| Related controls | 01 Privacy Notice, 07 Role-Based Access, 13 CRUD Logs, 16 SIEM and alerts, 20 Contact details, 27 Data-flow map, 31 Rights and grievance desk, 32 Children, 36 Incident response |

## 1. Objective

On becoming aware of a breach, the fiduciary tells "each affected Data Principal, in a concise, clear and plain manner
and without delay, through her user account or any mode of communication registered by her" (r.7(1)) what happened,
what it means for her, what was done, what she can do and whom to ask, and can show the Board a per-person report of
those notices (r.7(2)(b)(vi)).

## 2. Scope

**In scope:** the affected-set query from an incident's scope; breach notice templates; approval; sending through the
app inbox and registered channels; notices to parents and guardians; follow-up notices; per-person delivery records
and the Board's delivery report; questions from notified people; dry runs.

**Owned elsewhere:** the incident runbook, the CERT-In 6-hour report and its point of contact, evidence hold and
the Board's 72-hour report as a whole (see 36); the contact details (see 20); the notice languages (see 01); who is a
child or guarded adult (see 32); the audit fields (see 13); detection and alerts (see 16).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(6) | On a breach, inform the Board and "each affected Data Principal" | Law |
| L2 | r.7(1) | Tell each affected person "to the best of its knowledge", concise, clear and plain, without delay, through her user account or a mode of communication she registered | Rule |
| L3 | r.7(1)(a)–(e) | The notice gives (a) description, nature, extent, timing; (b) likely consequences; (c) mitigation done and under way; (d) safety measures she can take; (e) a business contact who can answer her questions | Rule |
| L4 | r.7(2)(b)(vi) | The 72-hour Board report includes "a report regarding the intimations given to affected Data Principals" | Rule |
| L5 | r.23(2) | The government may direct that the person is not told of a disclosure; such a disclosure is never revealed | Rule |
| L6 | Schedule item 2 | Failing to notify the Board or affected people: penalty up to ₹200 crore | Law |
| L7 | CERT-In Directions 2022 | A separate 6-hour report to CERT-In; this control does not satisfy it | Law (other) |
| S1 | OWASP ASVS 5.0 V8 | Authorisation checked on the server for every function | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Who approves sending? | Incident owner / DPO / both | The DPO or a named deputy: one approver avoids delay, and the DPO answers the r.7(1)(e) queries | DPO |
| D2 | Which channels? | In-app only / in-app plus primary registered channel / in-app plus every registered channel | In-app plus the primary registered channel (email, else SMS): r.7(1) allows either, and two routes reach people who no longer sign in | Product owner and DPO |
| D3 | Uncertain scope? | Notify only confirmed cases / notify everyone who cannot be ruled out | Everyone who cannot be ruled out, with the reason recorded: r.7(1) asks for each affected person "to the best of its knowledge", and a dump or bulk read leaves no per-person trail; over-inclusion is preferred when unsure | DPO |
| D4 | Languages? | English only / every language the privacy notice offers | Every language the notice offers (see 01), because the person already chose one | Product owner |
| D5 | Child and guarded-person records? | Notify the account holder / also the parent or guardian | Also the person in `subjectProfile.guardianSubjectId` (see 32), because they act for the child or guarded person | DPO |
| D6 | Follow-up notices? | One notice / updates when facts change | Updates linked to the same incident, because (a)–(c) often change after the first notice | DPO |
| D7 | Dry-run frequency? | Yearly / twice a year | Yearly and after any change to the flow (policy) | Engineering lead |
| D8 | Target time from awareness to the first notice? | Hours, at most 72 | `TBD — DPO`. The law says "without delay" and sets no hours; until decided the kit runs provisionally at 72 hours (the r.7(2) Board deadline, whose report covers the notices), with an alert | DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Who is told, and when

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The affected set starts from `dataInventory`: every subject with data in the scoped stores and data classes during the window. The query and its parameters are saved on the incident | MUST | L1, L2 | T01 |
| R02 | 13's events and `exportManifestId` only narrow the set where they prove a subject was not reached; when unsure, the subject stays in (D3) and the reason is recorded | MUST | L2, P1 | T01 |
| R03 | Every affected person is notified without delay once the set is approved; sending does not wait for the Board report or the end of the investigation. A notice not sent by the D8 time raises an alert | MUST | L2 | T15 |
| R04 | Each notice fills all five fields (a)–(e); a notice with an empty field cannot be sent | MUST | L3 | T05 |
| R05 | Field (e) comes from `contactSource`, never typed into the template (see 20) | MUST | L3 | T06 |
| R06 | Notices go to the in-app inbox and to channels the person registered; never to a channel she did not register | MUST | L2 | T07 |
| R07 | For a child or guarded person, the notice also goes to `subjectProfile.guardianSubjectId` per D5 (see 32) | MUST | P1 | T02 |
| R08 | A notice never reveals a disclosure suppressed under r.23(2) (`disclosureLog.suppressed`). If the breach cannot be described without it, that person's notice is held for a legal decision (r.7(1) still applies), and the hold is recorded on the incident; `TBD — legal owner` | MUST | L5, L2 | T03 |

### 5.2 What the notice says

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | The text is concise and plain and in the person's chosen language (see 01) | MUST | L2 | T08 |
| R10 | The notice contains no breached data values, no secrets and no link that asks for a password or OTP | MUST | P1 | T09 |
| R11 | Templates for the likely breach types are written and approved before any incident, and stored in `breachTemplates` with version and approval date | MUST | P1 | T10 |
| R12 | Sending needs a recorded approval by the D1 approver | MUST | P1 | T04 |
| R17 | Changed facts are sent as follow-up notices to the same set, each with its own approval (D6) | SHOULD | L3, P1 | T16 |
| R18 | A notified person's question about the breach is recorded as a 31 grievance with a reference number, answered with the same contact | SHOULD | L3, P1 | T17 |

### 5.3 Records, practice and access

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R13 | Delivery status (queued, sent, delivered, failed) is recorded per person, failures are retried on another registered channel, and a delivery report can be exported for the Board | MUST | L4 | T11 |
| R14 | Each send is a `breach.notice.sent` audit event with the canonical fields and no message content (see 13) | MUST | L4, P1 | T12 |
| R15 | The full flow is tested in a dry run against test accounts, at the D7 frequency | MUST | P1 | T13 |
| R16 | The incident runbook keeps the CERT-In 6-hour report as its own track (see 36) | MUST | L7 | T14 |
| R19 | Only staff with the breach permissions open incidents, approve, send and export reports; each refusal is recorded (see 07) | MUST | S1 | T18 |

## 6. Record specification

`incidentRegister` holds 30's part of the incident (36 owns the rest). Field names follow
`../utilities/breach/breach.d.mts` (`Incident`, `Delivery`); table SQL in `../utilities/breach/README.md`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `incidentId` | Yes | Server | Opaque; the reference in every notice and record |
| `scope` (`classIds`, `stores`, `recipientIds`, `from`, `to`) | Yes | Incident owner; stores from `dataInventory` | `recipientIds`: where the breach happened, for the R08 check |
| `awareAt`, `noticeDueAt`, `boardReportDueAt` | Yes | Server | Due times: awareness + D8 hours; awareness + 72 hours (r.7(2)) |
| `affectedQuery` | Yes, once resolved | Server | Each store's query text, the parameters, the D3 rule and the narrowing basis |
| affected set | Yes, once resolved | Server | Opaque `subjectId`s; frozen at approval |
| `facts` per D4 language | Yes | Incident owner | (a)–(d) only; (e) is never stored here |
| `templateId`, `templateVersions` | Yes | Incident owner; server at approval | |
| `approvals` | Yes before sending | Server, from the session | Who and when, per notice `seq` |
| `seq` | Yes | Server | 1, then one more per follow-up (D6) |
| Delivery rows | Per person and channel | Server | `recipientId`, `subjectId`, role (`subject` / `guardian`), channel, status, held reason, language, template version, time |

## 7. Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Draft: open (scope, template, facts)
    Draft --> Scoped: resolve affected set (R01, R02)
    Scoped --> Approved: D1 approval (R12)
    Approved --> Sent: send to each person (R03); held where r.23(2) applies (R08)
    Sent --> Sent: retry failures on another channel (R13)
    Sent --> Scoped: facts change, follow-up notice (D6)
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report how a breach would be scoped today, which stores hold which classes, how people
   are reached, and whether templates exist. Resolve the bindings and ask D1–D8.
2. **Scope:** add a `storeScanners` entry per store in `dataInventory` that lists the subjects with data of given
   classes in a window; add `auditLogReader` over 13's records (`exportManifestId`) only to narrow.
3. **Templates:** write `breachTemplates` with the five fields as required slots, per D4 language; get legal approval
   and store versions.
4. **Flow:** wire `../utilities/breach/` with `notifier`, `contactSource`, `subjectProfile` (with registered channels),
   `disclosureLog`, `authorizationGuard`, `auditRecorder` and `clockSource`; add the `breach:*` permissions to 07's
   catalogue.
5. **Report:** expose the per-person CSV export for the Board; schedule `checkDeadlines()`.
6. **Dry run:** run the flow on test accounts; record the result on a test incident; add `checkReadiness()` to the
   release check.
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/breach/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see ../utilities/breach/README.md).
import { createBreachNotices, toCsv, toHttp } from "../../../dpdp-kit/skill/utilities/breach/breach.mjs";

const breach = createBreachNotices(
  { adapter, dataInventory, storeScanners, auditLogReader, subjectProfile, disclosureLog, breachTemplates, notifier,
    contactSource, requestRegister, authorizationGuard, auditRecorder, alertSink, clockSource },
  { purposeId: "breach-notification", languages: ["en", "hi"], deadlines: { noticeHours: "TBD — DPO" } },
);

const ctx = auditContext.fromRequest(req);                    // the actor from the server session, never the body
const inc = await breach.open(ctx, { scope: { classIds: ["contact.email"], from, to }, templateId: "export-leak", facts });
await breach.resolveAffected(ctx, inc.incidentId);            // stores from dataInventory; logs only narrow (D3)
await breach.approve(dpoCtx, inc.incidentId);                 // D1; refuses empty or unsafe fields, unapproved templates
await breach.send(ctx, inc.incidentId);                       // inbox + registered channel; guardians (D5); r.23(2) holds
const csv = toCsv(await breach.report(ctx, inc.incidentId));  // per-person statuses for the Board (r.7(2)(b)(vi))
// Each send writes auditRecorder.write(tx, { eventType: "breach.notice.sent", ... }) with its delivery row.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `await cms.publish("security-update", draftedTonight)`: one blog post instead of a notice to each person | Not "each affected Data Principal"; no per-person record | R01, R06, R13 |
| `mailer.send(allEmails, "Your data (" + leakedRow.pan + ") may be exposed. Log in here: " + link)` | A bought or scraped list; leaked values in the text; a sign-in link | R06, R10 |
| Affected set = only the people with 13 read events | People reached by a dump or bulk read leave no events | R01, R02 |
| The DPO's email typed into the template | Goes stale when 20 changes | R05 |
| Waiting for the forensic report before telling anyone | r.7(1) asks for "without delay" | R03 |
| Telling a person about a disclosure under a r.23(2) direction | Breaks the direction | R08 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/breach/breach.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R02 | Scope a test incident; include subjects with no 13 events; rerun the saved query; give the log reader proof for one subject, extra ids, no basis, and a failure; leave one store without a scanner | Every subject with data in the scoped stores and classes; same set on rerun; only the proven subject leaves, with the basis saved; otherwise nobody leaves; a store without a scanner refuses with an alert | T, unit |
| T02 | R07 | Send for a test child with a `guardianSubjectId`, and for one without | The guardian's account also gets the notice; without one, the child is told and an alert is raised | T, unit |
| T03 | R08 | Send for a subject with a `suppressed` disclosure to a recipient tied to the incident | No notice to that person; a legal hold is on the incident; no sent notice mentions the disclosure | T, unit |
| T04 | R12 | Send without an approval; approve as a non-approver; approve and send; with D1 both, approve twice as one person | Refused; 403; sent with the approver recorded; second approval by the same person refused | T, unit |
| T05 | R04 | Approve with each of (a)–(d) empty; send with an empty contact; preview a sample | Refused each time, naming the field; nothing sent; the sample shows all five fields | T, unit |
| T06 | R05 | Preview a notice; change `contactSource`; preview and send again; put a contact in the facts | The contact equals the current `contactSource` value each time; the typed one is dropped | T, unit |
| T07 | R06 | Send to people with one, two and no registered channels, for each D2 option; use a notifier on the app's one database connection | An inbox message plus registered channels only; no address passed; no deadlock | T, unit |
| T08 | R09 | Send to people with each D4 language and one with an unsupported language; approve text over 1200 bytes; review a sample per language | Each in her language, the other flagged as a fallback; overlong text refused; reviewers confirm plain language | T unit, I |
| T09 | R10 | Check notice text with emails, long numbers, PANs, an outside link and an OTP prompt; grep rendered notices | Each refused at approval; rendered notices contain none | T, unit |
| T10 | R11 | Approve with a missing, unversioned, unapproved or later-dated template, or one missing a slot; run the readiness check; inspect the template store | Refused; listed by the readiness check; each approved template has a version and approval date | T unit, E |
| T11 | R13 | Force a channel failure; send a provider failure receipt; export the report | Retried on the next registered channel; every person listed with a status per channel; the CSV is formula-safe | T, unit |
| T12 | R14 | Inspect the audit records of a send; take the audit store down mid-send | One `breach.notice.sent` per send with the canonical fields and no message body; 503, the row stays queued and is resent after recovery | T, unit |
| T13 | R15 | Check readiness before any dry run; dry-run on test accounts; check again now and after the D7 period | Overdue; only test accounts reached; ready; overdue again | T unit, E |
| T14 | R16 | Read the incident runbook | It names the CERT-In report track and its owner | E |
| T15 | R03 | With D8 `TBD`, open an incident and run the deadline check before and after 72 hours; send with only an approval | Provisional alert and flag; overdue alert only after 72 hours; the send needs no Board report | T, unit |
| T16 | R17 | Change the facts after sending; send; approve; send | A follow-up notice number; refused until approved; the same people get it | T, unit |
| T17 | R18 | As a notified person raise a question twice; as a person not notified | One grievance row in 31's register; 404 | T, unit |
| T18 | R19 | Open, send and export as staff without the permissions, and with no session | 403 with an `authz.denied` record; 401 | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| The approved template set with versions and approval dates | `breachTemplates` | Life of the product |
| The last dry-run record | A test incident in `incidentRegister` | Until the next dry run, plus 36's period |
| For a real or test incident: the scope, the affected-set query, the approvals and the delivery report | `incidentRegister`, `report()` CSV | 36's period for incident records |
| Sample rendered notices (inbox and channel) in each language | `preview()` output | 36's period |
| Test report mapping T01–T18 to R01–R19 | CI artefact | Life of the product |

## 11. Known limitations and decisions for counsel

1. **D8 first-notice time:** the law sets no hours for notices to people. The kit runs at 72 hours, marked provisional,
   until the DPO decides; whether to run provisionally in production is the team's choice.
2. **r.23(2) holds (R08):** the kit holds a notice when a suppressed disclosure is tied to the incident; whether and how
   the person is then told is `TBD — legal owner`.
3. **"Affected" and D3:** the kit reads "to the best of its knowledge" as including everyone who cannot be ruled out;
   counsel may confirm a narrower reading for a specific incident.
4. **Text checks are a heuristic.** They block common leaks and credential prompts; the plain-language review stays
   with people (T08).
5. **The Board report and the CERT-In report** are organisational processes (see 36); this control supplies the
   per-person notice report only.
