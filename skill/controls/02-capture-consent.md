# Control 02: Capture Consent (ask for a free, specific, purpose-level yes inside the product and keep proof that cannot be quietly changed)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 02 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Lawful basis, consent |
| DPDP | Act s.6(1)–(3), s.6(7)–(10); Rules r.4 and First Schedule. Parent and guardian checks (s.9, r.10, r.11): see 32 |
| Also | ISO/IEC 29184:2020; ISO/IEC TS 27560:2023; OWASP ASVS 5.0; WCAG 2.2 AA |
| Commencement | Consent and notice duties (r.3, r.5–16): 13 May 2027. Consent Manager registration (r.4): 13 Nov 2026. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Any processing relies on consent (s.6) rather than only on a legitimate use (s.7) |
| Not applicable when | All processing rests on an s.7 ground, recorded per purpose in `purposeRegister` (see 04) |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `consentStore`, `noticeRegistry`, `purposeRegister`, `subjectProfile`, `authorizationGuard`, `contactSource`, `guardianVerifier`, `consentManagerGateway`, `auditRecorder`, `alertSink`, `secretStore`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/consent/` (`consent.mjs`, types in `consent.d.mts`, tests in `consent.test.mjs` named by T-ID) |
| Related controls | 01 Privacy Notice, 03 Consent Withdrawal, 04 Purpose Restriction, 05 Remove Unnecessary Fields, 07 Role-Based Access, 13 CRUD Logs, 15 Log Retention, 20 DPO Details, 32 Children's Data |

## 1. Objective

Every consent the product relies on is free, specific, informed, unconditional and unambiguous (s.6(1)), given by a
clear action after the notice, for one purpose. The fiduciary can prove it later (s.6(10)) with a record that cannot
be changed without detection.

## 2. Scope

**In scope:** every screen, API, import, assisted channel (staff, call centre) and Consent Manager message that
creates a consent decision.

**Owned elsewhere:** notice text and versions (see 01); withdrawal, which must be as easy as giving consent
(s.6(4), see 03); verifying a parent or guardian (see 32); using consent to allow processing (see 04).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.6(1) | Free, specific, informed, unconditional, unambiguous, clear affirmative action; limited to necessary data | Law |
| L2 | s.6(2) | A term that infringes the Act, such as a waiver of the right to complain, is invalid | Law |
| L3 | s.6(3) | Clear plain language; English or an Eighth Schedule language; DPO or contact details | Law |
| L4 | s.5(1), r.3 | Notice before or with the consent request | Law, Rule |
| L5 | s.6(10) | The fiduciary proves that notice was given and consent obtained | Law |
| L6 | s.6(7)–(9), r.4 | Consent through a Consent Manager registered with the Board | Law, Rule |
| L7 | r.8(3) | At least one year of retention for related data and logs | Rule |
| L8 | s.9, r.10, r.11 | Verifiable consent of a parent or lawful guardian | Law, Rule |
| S1 | ISO/IEC 29184 §5.4 | Each consent independent; necessary and optional elements asked separately | Standard |
| S2 | ISO/IEC TS 27560 | Consent record structure: header, processing, notice reference, state | Standard |
| S3 | OWASP ASVS 5.0 | Decisions on the server; a user reaches only their own records | Standard |
| S4 | WCAG 2.2 AA | Labelled, keyboard-operable controls that expose their state | Standard |
| G1 | MeitY BRD, Consent Management (June 2025) | Lifecycle: collect, validate, update, renew, withdraw | Guidance, non-binding |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | How fine-grained is each consent item? | Per purpose / per purpose and channel | Per purpose and channel: people choose differently per channel, and L1 asks for "specific" | Product owner |
| D2 | How are consent records protected from change? | Database rules only / plus keyed hash chain / plus keyed chain and daily external anchor | Database rules, keyed hash chain (HMAC, key in `secretStore`) and a daily copy of the chain head outside the database. A plain hash chain can be rebuilt by anyone who can edit rows | Engineering and DPO |
| D3 | How long are consent records kept? | While consent is the basis plus a limitation period / fixed years | While the basis lasts plus a period counsel sets, `TBD — counsel`; never under one year (L7; see 15 and 17) | Counsel |
| D4 | What does "skip" or no answer do? | Store `denied` / store nothing and ask later | Store nothing and ask again after a set interval: silence is not consent, and a `denied` the person never gave misstates them | Product owner |
| D5 | Does consent expire? | Never / re-ask after an interval per purpose | Never, unless a purpose owner sets one; expiry appends `expired` | Purpose owner |
| D6 | Can someone record a choice for another person? | Not allowed / allowed with the actor recorded | Only recorded staff on an assisted channel, or a guardian verified by `guardianVerifier`; marked as proxy | DPO |
| D7 | Are Consent Manager messages accepted? | No / yes, from registered managers | Yes, where the product's users use one; stored with the manager as source (L6) | Product owner and DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Valid consent

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | A consent item is shown only after the current notice version has been shown (see 01) | MUST | L4 | T01 |
| R02 | Consent needs a clear action. No pre-selected choice; silence, scrolling or continued use never count | MUST | L1 | T02 |
| R03 | Each item covers one purpose and only the data that purpose needs (see 05), at the D1 grain | MUST | L1, S1 | T03 |
| R04 | Refusing an optional purpose does not block the service or a purpose that does not need it | MUST | L1, S1 | T04 |
| R05 | No term waives a right or otherwise infringes the Act | MUST | L2 | T05 |
| R06 | Plain language; English or an Eighth Schedule language as set in 01; the contact from `contactSource` is shown | MUST | L3 | T05, T06 |
| R07 | "No" is as visible as "Yes" and takes no more steps | SHOULD | P1 | T07 |
| R08 | "Skip" follows D4 and is never stored as `granted` | MUST | L1 | T07 |
| R09 | A new purpose gets a new item; an existing grant is never stretched to cover it | MUST | L1 | T08 |

### 5.2 Record and proof

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R10 | Every decision appends a new record to `consentStore`. Records are never updated or deleted | MUST | L5 | T09, T11 |
| R11 | Each record holds every field marked Required in §6 | MUST | L5, S2 | T10 |
| R12 | The server sets identity, time, notice version and language. Client values for them are ignored | MUST | S3 | T10 |
| R13 | Saving several items is all-or-nothing, audit events included. A failed save shows an error, never success | MUST | P1 | T13 |
| R14 | A changed record is detected by the D2 method and raises an alert through `alertSink` | MUST | L5 | T12 |
| R15 | Consent checks read the newest record at the moment of use. No record means no consent | MUST | L1 | T14 |
| R16 | A person reads and changes only their own records (see 07) | MUST | S3 | T15 |
| R17 | Records are kept for the D3 period, and the configured value matches it | MUST | L5, L7 | T16 |

### 5.3 Other people and channels

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R18 | Consent for a child or a guarded adult is not recorded until `guardianVerifier` passes (see 32) for this person, with the person acting as the verified guardian | MUST | L8 | T17 |
| R19 | Proxy or assisted capture follows D6 and records both the actor and the person | MUST | P1 | T18 |
| R20 | Consent Manager messages are accepted only from registered managers and stored with that source | MUST | L6 | T19 |
| R21 | Every capture channel writes the same required fields as the main screen | MUST | L5 | T20 |
| R22 | Each item is labelled with its purpose, works by keyboard, and exposes its state to assistive technology | MUST | S4 | T21 |

## 6. Consent record specification

Structure follows ISO/IEC TS 27560; the field names are the kit's (`consentStore` in `../reference/conventions.md`).
The person chooses only `purposeId`, `channel` and `state`; the server validates those and sets every other field.
Machine-readable copy: `REQUIRED_FIELDS` and `HASHED_FIELDS` in `../utilities/consent/consent.mjs`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `id` | Yes | Database | Insertion order; never reused |
| `subjectId` | Yes | Server, from the session | Never from the URL or body |
| `purposeId` | Yes | Person, validated against `purposeRegister` | One purpose per record |
| `channel` | Yes | Person, validated | `email`, `sms`, `push`, ...; `any` when D1 is per purpose |
| `state` | Yes | Person (`granted` / `denied`); 03 (`withdrawn`); expiry job (`expired`) | Only `granted` permits processing |
| `noticeVersion`, `noticeHash` | Yes | Server, from `noticeRegistry` | Binds the record to the exact text shown |
| `language` | Yes | Server | Language the notice was shown in |
| `source` | Yes | Server | `direct` or `consentManager` |
| `consentManagerId` | When source is `consentManager` | Server, from `consentManagerGateway` | Registered manager's id |
| `proxy` | Yes | Server | `true` when the actor is not the person |
| `actorId`, `actorType` | Yes | Server, from the session | `actorType` is `user`, `staff` or `service` |
| `guardianSubjectId`, `verificationMethod`, `verificationRef`, `verifiedBy` | For guardian consent | Server, from `guardianVerifier` | All four or none |
| `at` | Yes | Server, from `clockSource` | ISO-8601 UTC string, stored exactly as hashed |
| `prevHash`, `rowHash` | Yes | `consentStore` | `rowHash = HMAC(key, prevHash + canonical(record))`; key from `secretStore`, never in the database |

## 7. Consent lifecycle

```mermaid
stateDiagram-v2
    [*] --> NoRecord
    NoRecord --> Granted: person chooses Yes and saves
    NoRecord --> Denied: person chooses No and saves
    NoRecord --> NoRecord: skip or close (D4)
    Granted --> Withdrawn: withdraw (see 03)
    Granted --> Expired: interval passes (D5)
    Denied --> Granted: person changes their mind
    Withdrawn --> Granted: fresh consent
    Expired --> Granted: asked again and granted
```

Only `Granted` permits processing. Every arrow appends a record; none edits an earlier one.

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report every consent screen and what it stores, whether records are overwritten, how the
   server learns that consent exists, proxy and guardian flows, other channels, and any Consent Manager integration.
   Resolve the bindings and ask D1–D7.
2. **Items:** read consent-based purposes from `purposeRegister`; create one item per purpose and D1 grain.
3. **Store:** build `consentStore` append-only. The application's database role gets INSERT and SELECT only, a
   trigger blocks UPDATE and DELETE for everyone, and the D2 keyed chain uses a key from `secretStore`. Table SQL:
   `../utilities/consent/README.md`.
4. **Capture endpoint:** identity from the session, notice check against `noticeRegistry`, scope checked by
   `authorizationGuard`, time from `clockSource`, records and `auditRecorder` events in one transaction.
5. **Screens:** nothing pre-selected, equal Yes and No, D4 handling, labels naming each purpose, keyboard support.
6. **Other channels:** guardian consent through `guardianVerifier` (see 32), proxy marking (D6), Consent Manager intake
   through `consentManagerGateway` (D7).
7. **One check:** expose `consentStore.hasConsent(subjectId, purposeId, channel?)` for 03 and 04. Omit `channel` only
   for per-purpose items (channel `any`); a grant on one channel never allows another.
8. **Tamper check:** schedule `verifyAndAnchor(consentStore, anchorStore)` daily, at start-up and after a restore. It
   checks against the head copied out last time and anchors the new one (D2); the anchor is what catches deletion of
   the newest rows. The key and the anchor store: `../utilities/consent/README.md`.
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met,
   with proof.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/consent/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Every dependency is a binding from project-bindings.md.
// Path is relative to your file; from server/src/dpdp/ it is ../../../ (see ../utilities/consent/README.md).
import { createConsentStore, createConsentCapture, toHttp } from "../../../dpdp-kit/skill/utilities/consent/consent.mjs";

const consentStore = createConsentStore({ adapter, secretStore, alertSink, clockSource });
const { capture } = createConsentCapture({
  consentStore, noticeRegistry, purposeRegister, authorizationGuard, auditRecorder, clockSource, subjectProfile,
});

export async function postConsents(req, res) {
  try {
    const { status, body } = await capture(req.session, req.body); // session from the server, never the body
    res.status(status).json(body);                                // 201 { saved }
  } catch (error) {
    const { status, body } = toHttp(error);                       // 409 notice not shown, 400 bad item, 403, 500
    res.status(status).json(body);
  }
}

// What capture() does, in order: authorizationGuard.require -> proxy and guardian checks -> notice check (409)
// -> keep only purposeId, channel, state -> items checked against purposeRegister -> at from clockSource
// -> consentStore.appendAll(rows) with auditRecorder.write(tx, { eventType: "consent.grant" | "consent.deny" })
//    in the same transaction.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `<input type="checkbox" checked>` for a consent item | Pre-selected is not a clear action | R02 |
| One box for terms, marketing and partner sharing | Not specific; ties optional purposes to the service | R03, R04 |
| "I waive any claim about how my data is used" | An invalid term | R05 |
| `if (req.body.consented) { user.marketingConsent = true; await user.save(); }` | The client decides; no proof; history overwritten | R10, R12 |
| `PUT /api/users/:id/consent` with no ownership check | Anyone can change anyone's consent | R16 |
| Saving each item in its own write, or the audit event outside the transaction | A partial save can look like success | R13 |
| `sha256(prevHash + row)` with no secret key | Can be recomputed after an edit, so tampering is not detected | R14 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/consent/consent.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Call capture before the notice is shown, and after an older notice text was shown | 409; no record | T, unit |
| T02 | R02 | Render the consent screen; close, scroll and continue without choosing | Nothing pre-selected; no `granted` record | T, rendered UI |
| T03 | R03 | Submit an item that is not a consent purpose and channel in `purposeRegister`; compare each item's data list with the register and 05 | 400, nothing stored; data lists match | T unit, E |
| T04 | R04 | Deny every optional item, then use the core service | The service works | T, end to end |
| T05 | R05, R06 | Search all consent texts for waiver wording; check the `contactSource` contact is on the screen | No match; contact shown | T |
| T06 | R06 | Switch language on the consent screen and save | Text changes; stored `language` matches | T, end to end |
| T07 | R07, R08 | Count the steps for Yes and for No; submit no choices; choose "decide later" | No ≤ Yes; no record either way | T unit, rendered UI |
| T08 | R09 | With only older grants, call `hasConsent` for a newly added purpose | false | T, unit |
| T09 | R10 | Grant, then deny the same item | Two records; the first byte-for-byte unchanged; second links to the first | T, unit |
| T10 | R11, R12 | Save with `subjectId`, `at`, `noticeVersion`, `proxy`, `source` in the body; read the record | Every §6 required field present; server values stored; body values ignored | T, unit |
| T11 | R10 | Run UPDATE, DELETE and TRUNCATE as the application's database user, and UPDATE as the owner | All rejected | T, database |
| T12 | R14 | Edit a record directly, recompute the chain **without** the key, run `verifyChain`; repeat with a wrong key; delete the newest row and check against the anchored head | Detected each time; `consent-ledger-tampered` alert raised | T, unit |
| T13 | R13 | Save two items with one invalid; force a database failure on the second insert; force the audit write to fail | Nothing stored in each case; the screen shows an error | T unit, rendered UI |
| T14 | R15 | `hasConsent` with no record, and after `denied`, `withdrawn`, `expired`; and for another channel than the one granted | false each time | T, unit |
| T15 | R16 | Request or change another person's records with your own session | 404 (see 07) | T, unit and end to end |
| T16 | R17 | Compare the configured retention for consent records with D3 | Match | E |
| T17 | R18 | Submit consent for a child before guardian verification; with a guardian verified for another child; as someone other than the verified guardian; then with a guardian verified for this child | Refused (403) three times; then stored with all four guardian fields and `proxy: true` | T, unit |
| T18 | R19 | Record a choice as staff for a person; then as another user; then as staff with assisted capture turned off | Stored with actor, person and `proxy: true`; then refused twice | T, unit |
| T19 | R20 | Send a message from an unregistered Consent Manager, then from a registered one | Refused; then stored with `source: consentManager` and the manager's id | T, end to end |
| T20 | R21 | For **each** capture channel, save one decision and check the stored record against the §6 required list | Every channel's record has every required field | T, one case per channel (unit for screen, staff and guardian) |
| T21 | R22 | Run an automated accessibility check (for example axe) on the consent screen, plus one manual screen-reader pass | No violations; each label and state is announced | T and I |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D7 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Consent item list: purpose, grain, owner | `purposeRegister` | Life of the product |
| Screenshots of each consent screen, per language, with nothing selected and with the No path | Captured per release | D3 period |
| Store schema, database grants and triggers, `verifyChain` output on clean and altered samples | CI artefact | D3 period |
| Daily chain-head copies | External write-once store (D2) | D3 period |
| Sample records: granted, denied, withdrawn, expired, proxy, guardian, Consent Manager | Test fixtures | D3 period |
| Test report mapping T01–T21 to R01–R22 | CI artefact | D3 period |

## 11. Known limitations and decisions for counsel

1. **D3 retention period:** set by counsel; the kit sets only the one-year floor (L7).
2. **Tamper-evidence strength (D2):** decide whether low-risk products may drop the external anchor, and whether
   high-risk products need a third-party log.
3. **MeitY BRD (G1) is non-binding.** If binding consent-management standards are notified, revisit §6 and §9.
4. **ISO/IEC TS 27560 is used for structure only.** Claiming conformance needs a field-by-field mapping against the
   standard's text.
