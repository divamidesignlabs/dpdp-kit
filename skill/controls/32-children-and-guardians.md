# Control 32: Protect Children's Data (verifiable parent or guardian consent, and no tracking, profiling or targeted ads for under-18s)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 32 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Children and persons with disability |
| DPDP | Act s.9(1)–(4); Rules r.10, r.11, r.12 with Fourth Schedule Parts A and B. See `../reference/dpdp-law.md` |
| Commencement | s.9 by MeitY notification under s.1(2); r.10–r.12: 13 May 2027, eighteen months after the Rules were published (`../reference/dpdp-law.md`). Build to both now |
| Applies when | The product can collect data about anyone under 18 (including dependants an adult adds) or about a person with disability who has a lawful guardian |
| Not applicable when | Never wholly for a product whose users may include an adult with a lawful guardian. A product for adults only declares D8 `adults-only`: the parent flows are then N/A, but the age step (R01, R02, R16), the r.11 guardian rule (R05) and the SDK gate (R12) still apply. Record the reason in `.dpdp-kit/project-bindings.md` |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `guardianVerifier`, `ageVerifier`, `subjectProfile`, `consentStore`, `purposeRegister`, `dataInventory`, `recipientRegister`, `authorizationGuard`, `auditRecorder`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/guardian/` (`guardian.mjs`, types in `guardian.d.mts`, tests in `guardian.test.mjs` named by T-ID) |
| Related controls | 01 Privacy notice, 02 Capture consent, 04 Purpose restriction, 05 Minimisation, 07 Role-Based Access, 13 CRUD Logs, 17 Erasure, 27 Data-flow map, 30 Breach notice |

## 1. Objective

Every account and dependant record knows whether it belongs to a child or a guarded person, no data is processed for
it before a verified parent or guardian consents (s.9(1)), and child records never reach tracking, profiling, ad or
analytics code unless a recorded exemption covers that exact use (s.9(3), r.12).

## 2. Scope

**In scope:** the sign-up age step; parent flows (both Illustration paths: the child starts, or the parent starts,
with or without the parent already registered); dependants an adult adds; guardian appointment orders; the child
flags in `subjectProfile`; ad and analytics SDK loading; the r.10 back-fill of existing child accounts; the s.9(2)
product review question.

**Owned elsewhere:** storing consent and its guardian fields (see 02); the per-use purpose check that refuses
tracking, profiling and targeted ads for a child and honours `purpose.exemption` (see 04); the data-flow map and
child-data columns (see 27); erasure and retention (see 17); audit records (see 13).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.9(1) | Before processing a child's data (anyone under 18) or that of a person with disability who has a lawful guardian, obtain "verifiable consent of the parent of such child or the lawful guardian" | Law |
| L2 | s.9(2) | No processing "likely to cause any detrimental effect on the well-being of a child" | Law |
| L3 | s.9(3) | No "tracking or behavioural monitoring of children or targeted advertising directed at children" | Law |
| L4 | r.10(1) | Check that the person claiming to be the parent is an identifiable adult: (a) reliable identity and age details already held, or (b) details provided voluntarily, by the individual or as a virtual token from an authorised entity such as a DigiLocker service provider. Illustration Cases 1–4 cover a child or a parent starting the sign-up, with or without the parent already registered | Rule |
| L5 | r.11 | A guardian of a person with disability must be appointed by a court, a designated authority or a local level committee; check it | Rule |
| L6 | r.12, Fourth Schedule Parts A and B | s.9(1) and s.9(3) do not apply to the Part A classes or the Part B purposes, within their conditions. Part B item 6: processing to confirm that a user is not a child and to carry out the r.10 checks | Rule |
| L7 | s.6(10) | The fiduciary proves that consent was obtained | Law |
| L8 | Schedule item 3 | Penalty for breach of the s.9 duties: up to ₹200 crore | Law |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | How is age established? | Neutral self-declaration plus signals (for example a stated school or a parent-added profile), for products unlikely to reach children / age estimation / verified age (for example a DigiLocker age token), for products directed at or likely used by children | `TBD — legal owner`; the kit picks no level. r.10(1) asks for measures that "ensure" verifiable parent consent before any child's data is processed, so this is a risk-based age-assurance choice | Legal owner |
| D2 | Parent verification method | Details already held (r.10(1)(a)) / details the parent provides (r.10(1)(b)(i)) / virtual token from an authorised entity (r.10(1)(b)(ii)) | (a) if the parent is a registered user with verified age, else (b)(ii), because self-provided details are the weakest evidence. The utility's `parentMethods` lists the ones allowed | Product owner and DPO |
| D3 | Guardian proof | Upload of the appointment order with manual review / check with the issuing authority | Upload plus manual review by staff who are not the guardian, recording the order reference and issuer (r.11) | DPO |
| D4 | Fourth Schedule exemption (s.9(1) and s.9(3) do not apply, within the condition) | First ask legal whether a Part A class applies. **Part A**, each only within its condition: (1) a clinical establishment, mental health establishment or healthcare professional: provision of health services to the child, to the extent necessary for the protection of her health; (2) an allied healthcare professional: supporting a healthcare treatment and referral plan recommended by such professional for the child, to the extent necessary for the protection of her health; (3) an educational institution: tracking and behavioural monitoring for its educational activities, or in the interests of safety of children enrolled with it; (4) an individual to whose care infants and children in a crèche or child day-care centre are entrusted: tracking and behavioural monitoring in the interests of safety of those children; (5) one engaged by an educational institution, crèche or child care centre to transport its enrolled children: tracking their location, in the interests of their safety, during travel to and from it. **Part B**, each only to the extent necessary: (1) exercising a power, function or duty in the interests of a child under any law in force in India; (2) providing or issuing a subsidy, benefit, service, certificate, licence or permit, under law or policy or using public funds, in the interests of a child, under s.7(b); (3) creating a user account whose use is limited to communication by email; (4) determining a child's real-time location, restricted to tracking it in the interest of her safety and protection or security; (5) ensuring that information, a service or an advertisement likely to harm a child's well-being is not accessible to her; (6) confirming that the user is not a child, and observing due diligence under r.10 | A health or education product claims the matching Part A item for its core service and does not block it; others claim none. Claims are recorded as `purpose.exemption` in `purposeRegister` (see 04), with the condition. `TBD — legal owner` | Legal owner |
| D5 | A child declares and no parent consents | No account / limited account | No account, and only the declaration outcome is kept (policy) | Product owner |
| D6 | Turning 18 | Keep the parent's consent / ask the person | On the 18th birthday clear the child flag and ask the person for her own consent (see 02), because the parent's consent was given for a child. Keep the day she turns 18 (`adultOn`), not the date of birth | Product owner and DPO |
| D7 | Dependants added by a parent (an employee or account holder adds a child) | Reliable identity and age details already held for that adult (r.10(1)(a)) / a fresh D2 check | Details already held, if they show an identifiable adult, plus the adult's declaration of being the parent, recorded as `verificationMethod: "held_details"`. s.9(1) is not tied to the ground, so when the main processing runs on another ground (for example a benefit under s.7(i)), the parent's verified consent for the child's data is still recorded unless a D4 item applies (kit reading, `TBD — legal owner`) | Legal owner |
| D8 | Who is the product for? | Children may use it (`children`) / adults only (`adults-only`) | `TBD — product owner`; the utility has no default mode and refuses to start without one. Adults only: an under-18 declaration creates no account (D5), and the parent flows are N/A; guarded adults are still served through D3 | Product owner |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Age and consent

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Sign-up asks for age neutrally: no pre-filled date, no pre-ticked "I am 18+" and no wording that nudges a false answer; no answer is never taken as "adult" | MUST | L1 | T01, T02 |
| R02 | Processing for the age check is limited to what is needed to confirm the user is not a child | MUST | L6 | T03 |
| R03 | No personal data of a child is processed, beyond the declaration and the parent's details, before verified parent consent is recorded | MUST | L1 | T04 |
| R04 | The parent is checked as an identifiable adult by a D2 method, and is the person recorded as the child's parent, before consent is accepted | MUST | L4 | T05 |
| R05 | A guardian of a person with disability is accepted only with proof of appointment by a court, designated authority or local level committee, reviewed per D3 | MUST | L5 | T06 |
| R06 | An adult who adds a dependant under 18 passes the parent or guardian check by a D2 method or held details per D7 | MUST | L4 | T07 |
| R07 | The consent row holds `guardianSubjectId`, `verificationMethod`, `verificationRef` and `verifiedBy`, never a copy of the identity document or proof (see 02) | MUST | L7 | T08 |
| R08 | Each parent or guardian check writes `guardian.verify` (failures with `outcome: failure` and a `failureCategory`); a check whose record cannot be written does not pass (see 13) | MUST | L7, P1 | T09 |
| R09 | Children already on the platform when r.10 commences (13 May 2027) get verified parent consent by then, or processing of their data stops, apart from retention 17 requires | MUST | L1 | T10 |
| R16 | A product that declares D8 `adults-only` refuses an under-18 declaration with no account, runs no parent flow, alerts when a child profile is found, and still applies R05 to guarded adults | MUST | L1, L5, P1 | T18 |

### 5.2 No tracking or targeting

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R10 | Child flags live in `subjectProfile`: `isChild` (a boolean on every profile), `guardedAdult` and `guardianSubjectId`, set for accounts and dependants alike | MUST | L1, L3 | T11 |
| R11 | For a child, tracking, behavioural monitoring, profiling and targeted ads are blocked server-side by 04's purpose check, which reads these flags with `purpose.kind` and `purpose.exemption`; this control does not re-implement it (see 04) | MUST | L3 | T12 |
| R12 | Third-party ad and analytics SDKs are not loaded for child sessions, nor while age is unknown, and `recipientRegister` with `dataInventory` shows which recipients may receive child data | MUST | L3, P1 | T13, T14 |
| R13 | A use that would otherwise be blocked runs only if its `purpose.exemption` records a D4 item and condition, and processing stays inside that condition | MUST | L6 | T15, T16 |

### 5.3 Well-being

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R14 | Product review asks, for every feature that reaches children, whether it is likely to harm their well-being, and records the answer | MUST | L2 | T17 |
| R15 | Blocks are `purpose.denied` events written by 04's check; consent events follow 02 (see 04) | MUST | L3, P1 | T15 |

## 6. Record specification

**`subjectProfile` fields (owner 32).** The host stores them in its profile or users table.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `isChild` | Yes, a boolean on every profile | Server, from the age step or a parent adding a dependant | 04 and the SDK gate refuse an unknown value; 30 tells the guardian on file too |
| `adultOn` | For a child who gave a date of birth | Server, from `declareAge` | The 18th birthday, for the D6 job; the date of birth itself is not kept |
| `guardedAdult` | For a person with disability under guardianship | Server, after an approved D3 order | |
| `guardianSubjectId` | For a child or guarded adult | Server, from the parent's own declaration (D2, D7) or an approved order | Never from a body field naming someone else |

**Guardian order (D3).** Field names are the utility's (`GuardianOrder` in `../utilities/guardian/guardian.d.mts`).

| Field | Required | Set by | Notes |
|---|---|---|---|
| `id`, `guardianId`, `subjectId` | Yes | Server; the guardian from the session | Opaque ids |
| `appointedBy` | Yes | Guardian, validated | `court`, `designated_authority` or `local_level_committee` (r.11) |
| `orderRef`, `issuer` | Yes | Guardian, byte-limited | What the reviewer checked |
| `documentRef` | No | Guardian | Where the host keeps the upload; never the file itself |
| `status`, `reviewedBy`, `reviewedAt`, `reasonCode` | Yes | Server, on review | Reviewer is never the guardian or the person; a rejection has a reason code |

Consent rows carry the four guardian fields as in 02 §6.

## 7. Flow

```mermaid
flowchart TD
    A[Age step: date of birth or yes/no, no default] -->|adult| B[Own consent, see 02]
    A -->|under 18, D8 adults-only| X[403 adults_only, no account]
    A -->|under 18, D8 children| C[Link parent: guardianSubjectId]
    C --> D[guardianVerifier.verify: r.10 adult check, guardian.verify written]
    G[Guarded adult: order uploaded] --> H[Staff review, guardian.verify written] --> D2[guardianVerifier.verify: approved order]
    D -->|pass| E[02 capture with the guardian fields]
    D2 -->|pass| E
    D -->|fail| F[Refused; nothing processed beyond the declaration]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report the sign-up age step, any dependant or family flows, how parents and guardians
   act today, which SDKs load and when, and which registers mark child data. Resolve the bindings and ask D1–D8.
2. **Flags:** add `isChild`, `adultOn`, `guardedAdult` and `guardianSubjectId` to `subjectProfile` for accounts and
   dependants; add the D1 age step to sign-up through `declareAge`.
3. **Parent flow** (both Illustration paths) on `guardianVerifier` with the D2 methods through the host's
   `ageVerifier`; **guardian flow** with `submitOrder` and `reviewOrder` (D3). Add `guardian:review` to 07's catalogue.
4. **Consent:** pass the `guardianVerifier` result to 02's `capture` as `{ guardian }`, with its `subjectId` as the
   consent subject. Each check writes `guardian.verify` through `auditRecorder`.
5. **Exemptions and SDKs:** record D4 claims as `purpose.exemption` (04 owns the register and the check); load ad and
   analytics SDKs only when `allowsTrackers(subjectId)` is true.
6. **Back-fill:** list existing child profiles and run `backfill` daily until 13 May 2027; stop processing for
   `stop` rows, apart from 17's retention.
7. **Registers:** mark child-data classes in `dataInventory` and review `childDataRecipients` with `recipientRegister`
   (see 27).
8. Add the s.9(2) question to the product review checklist; add the D6 birthday job (`adultOn`).
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/guardian/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/guardian/README.md).
import { createGuardian, toHttp } from "../../../dpdp-kit/skill/utilities/guardian/guardian.mjs";

const guardian = createGuardian({ subjectProfile, ageVerifier, adapter: guardianOrderAdapter, authorizationGuard,
  auditRecorder, clockSource, alertSink, purposeRegister, consentStore },
  { mode: "children", purposeId: "guardian-verification" });   // D8; adults only: "adults-only", no ageVerifier
export const { guardianVerifier } = guardian;

export async function postDependantConsent(req, res) {
  try {
    const ctx = auditContext.fromRequest(req);                   // the parent, from the server session
    const verified = await guardianVerifier.verify(ctx, { subjectId: req.params.subjectId, method: req.body.method,
      proof: req.body.proof });                                  // r.10 adult check or r.11 order; writes guardian.verify
    const { status, body } = await capture({ ...req.session, subjectId: verified.subjectId, actorId: ctx.actorId },
      req.body, { guardian: verified });                         // 02 stores the four guardian fields
    res.status(status).json(body);
  } catch (error) {
    const { status, body } = toHttp(error);                      // 403 not linked or unverified, 409, 503
    res.status(status).json(body);
  }
}
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `<Checkbox checked label="I am over 18" />`, and the "child" answer ignored afterwards | Pre-ticked, nudges a false answer | R01, R03 |
| `analytics.init({ userId, trackScreens: true }); ads.enablePersonalised(userId);` for everyone | Tracking and targeted ads for children | R12 |
| `consentStore.append({ subjectId: childId, state: "granted", parentName: form.name })` | A typed name is not verifiable consent; no check, no evidence | R04, R07 |
| A guardian picks the child from a body field and no link to `guardianSubjectId` is checked | Any adult can consent for any child | R04 |
| Storing the DigiLocker token or a scan of the parent's ID on the consent row | A copy of the identity proof | R07 |
| "Adults only" marked N/A and no guardian flow | Adults with a lawful guardian are still covered by s.9(1) and r.11 | R16, R05 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/guardian/guardian.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Render the sign-up age step; review its copy | The date field is empty, no age box is pre-ticked, "yes" and "no" are equal; no nudging wording | T rendered UI, I |
| T02 | R01 | Call the age step with no answer, an empty object, a string or number for `isAdult`, and two answers at once | 400 each time; nothing defaulted to adult | T, unit |
| T03 | R02 | Call the age step with a date of birth plus extra fields (name, school); inspect what is returned and stored | Only `isChild`, `parentRequired` and `adultOn`; no date of birth or other profile data | T unit, database |
| T04 | R03 | Through the real 02 capture: submit a child's consent as the child, as an unverified parent, after a failed check, then after a passed check | Refused three times with nothing stored; then stored | T unit, end to end |
| T05 | R04 | Verify as an unlinked adult, a linked child, a parent the age check says is not an adult or gives no evidence ref, with a method D2 does not allow, with the profile store or age verifier failing; then a linked verified adult; ask for `consent:write` as the parent of one child on another child | Refused (403, 400 or 503) each time; then the four guardian fields with the evidence ref; the parent's consent role covers only her own ward | T, unit |
| T06 | R05 | For a guarded adult: verify with no order, a pending order, a rejected order; submit an order with a bad `appointedBy` or client `status`, or for another guardian without `guardian:submit`; review as the guardian, as staff without `guardian:review`, twice; then verify with an approved order | Refused each time; client fields ignored; then the order id as `verificationRef` and the reviewer as `verifiedBy` | T, unit |
| T07 | R06 | A parent adds a dependant; verify with held details; then for an adult with no held details, with held details and with a token | `held_details` recorded; then refused, then the token check passes | T unit, end to end |
| T08 | R07 | Verify with a proof value, capture consent, search the consent row and audit records for the proof | Four guardian fields present, `proxy: true`; the proof appears nowhere | T, unit |
| T09 | R08 | Run failing and passing parent and guardian checks and an order review; then pass a check with the audit store down | One `guardian.verify` per check with canonical fields and `purposeId`, failures with a `failureCategory` from 14's list; the check with no record is refused (503) | T, unit |
| T10 | R09 | Run the back-fill over a child with guardian-backed consent, a child with a plain pre-existing grant and a child with none, before and on 13 May 2027 | `verified`; `pending` before, `stop` from commencement | T unit, E |
| T11 | R10 | Inspect `subjectProfile` for accounts and dependants; verify for a profile with no child or guardian flag | Flags present on both; `not_guarded` refusal | E, T unit |
| T12 | R11 | Ask 04's purpose check for a tracking purpose for a test child | Refused (see 04) | T, 04's tests |
| T13 | R12 | Capture the network log of a child session; ask `allowsTrackers` for a child, an adult, an unknown age, no session and an unreadable profile | No request to ad or analytics domains; true only for the adult | T network log, unit |
| T14 | R12 | List recipients of child-data classes from the registers, with a `TBD` child flag | Every recipient of a child or `TBD` class is listed | T, unit |
| T15 | R13, R15 | Run a blocked purpose for a child with a recorded `purpose.exemption`, then without | Runs; then 04 denies it and writes `purpose.denied` | T, 04's tests |
| T16 | R13 | Check D4 for legal's answer on Part A, and a health or education core service | Answer recorded; the core service is not blocked by default | E |
| T17 | R14 | Open the product review checklist and its records | The s.9(2) question with recorded answers for each child-reaching feature | E |
| T18 | R16 | In `adults-only` mode: declare under 18 both ways; verify a parent for a child profile; verify a guardian with an approved order and capture consent; start with no mode | 403 `adults_only` with no account; refused with an alert; guardian consent stored; start-up refused (plain JavaScript only: TypeScript requires the mode) | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Screenshots of the age step and the parent and guardian flows | Captured per release | While child accounts exist |
| A sample consent record with verification reference, and its `guardian.verify` record | Test fixtures, audit trail | Consent record period (02 D3) |
| Reviewed guardian orders: reference, issuer, reviewer, decision | `guardian_orders` table | While the guardianship is relied on |
| A network capture of a child session showing no ad or analytics calls | Captured per release | One year |
| Exemption entries in `purposeRegister`, if any; `childDataRecipients` output | Registers (27), CI artefact | Life of the product |
| Product review records for s.9(2) | Review checklist | Life of the product |
| Back-fill report up to 13 May 2027 | `backfill` output | One year after commencement |
| Test report mapping T01–T18 to R01–R16 | CI artefact | One year |

## 11. Known limitations and decisions for counsel

1. **D1 age assurance level** is `TBD — legal owner`; the kit picks none. Self-declaration may not "ensure" verifiable
   consent for a product likely used by children.
2. **D4 exemptions** need legal's answer; the kit lists the Fourth Schedule items but claims none.
3. **D7 kit reading:** verified parent consent is recorded for a dependant even when the main processing runs on an
   s.7 ground, unless a D4 item applies (`TBD — legal owner`).
4. **r.10 commencement:** the kit uses 13 May 2027; confirm against the gazette before relying on it.
5. **Guardian of a child:** the kit routes a lawful guardian of a child through the r.10 adult check, and uses
   appointment orders only for guarded adults (r.11). Counsel may want orders for a court-appointed guardian of a child too.
6. **The law does not name** a verification provider; DigiLocker is the Rules' example of an authorised entity.
