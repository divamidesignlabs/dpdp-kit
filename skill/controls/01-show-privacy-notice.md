# Control 01: Show Privacy Notice (tell people what data is used, why, and how to withdraw, use their rights and complain, before or when it is collected)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 01 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Notice and transparency |
| DPDP | Act s.5(1)–(3), s.6(3), s.6(10); Rules r.3(a)–(c). Contact and rights-request details: s.8(9), r.9, r.14(1) (owned by 20 and 31) |
| Also | WCAG 2.2 AA for the notice screens |
| Commencement | Act sections: by MeitY notification under s.1(2). Notice rule (r.3): 13 May 2027. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Any processing relies on consent (the s.5 notice attaches to consent requests). For products that process only on s.7 grounds the notice is recommended practice; if built, its rules are `(policy)` |
| Not applicable when | All processing rests on an s.7 ground, recorded per purpose in `purposeRegister` (see 04), and the team chose not to build it |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `noticeRegistry`, `purposeRegister`, `recipientRegister`, `retentionSchedule`, `subjectProfile`, `contactSource`, `notifier`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/notice/` (`notice.mjs`, types in `notice.d.mts`, tests in `notice.test.mjs` named by T-ID) |
| Related controls | 02 Capture Consent, 03 Consent Withdrawal, 04 Purpose Restriction, 10 SQLi/XSS Protection, 17 Delete Pipeline, 20 DPO Details, 27 Data Flows, 31 Rights and Grievance Desk |

## 1. Objective

One versioned notice, generated from the registers, is shown before every consent request and at each collection
point (s.5(1)). It stands on its own, lists data item by item per purpose, links to working withdraw, rights and
complaint routes (r.3), and an auditor can pick any consent record and see the exact notice text shown (s.6(10)).

## 2. Scope

**In scope:** every consent request, every collection point, the public notice page, notice versions and their
language variants, re-notice of existing users, and the release check against the registers.

**Owned elsewhere:** the consent record and its notice fields (see 02); withdrawal (see 03); `purposeRegister` (see
04); `dataInventory` and `recipientRegister` (see 27); retention periods (see 17); the contact block (see 20); the
rights and grievance desk (see 31); output encoding (see 10).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.5(1) | Every consent request "accompanied or preceded by a notice": the data and purpose, how to withdraw (s.6(4)) and seek grievance redress (s.13), how to complain to the Board | Law |
| L2 | s.5(2) | People who consented before the Act commenced get the notice "as soon as it is reasonably practicable" | Law |
| L3 | s.5(3), s.6(3) | The option to access the notice and the consent request in English or any Eighth Schedule language | Law |
| L4 | r.3(a) | The notice is "understandable independently of any other information" | Rule |
| L5 | r.3(b) | Clear and plain language; an "itemised description" of the data; the specified purpose and a "specific description of the goods or services to be provided or uses to be enabled" | Rule |
| L6 | r.3(c) | "The particular communication link" and other means to withdraw, exercise rights and complain to the Board | Rule |
| L7 | s.6(10) | The fiduciary proves that notice was given and consent obtained | Law |
| L8 | s.8(9), r.9 | DPO or authorised contact published and given (see 20) | Law, Rule |
| L9 | r.6(1)(b), r.6(1)(c) | Access control; visibility through logs | Rule |
| S1 | WCAG 2.2 AA | Keyboard, zoom, language of parts, link purpose | Standard |
| S2 | OWASP, see 10 | Untrusted text rendered as text, never as script | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Shape | One full notice / short layer at collection plus the full notice | Short layer plus full notice: it reads better. The full notice is the r.3 notice and must stand alone; the layer only links to it | Product owner and DPO |
| D2 | Retention in the notice | Period per data class / the event that decides it / omit | The period of each data class, read from 17's class-keyed `retentionSchedule` (the schedule erasure runs by, one source) into the editor's wording frame: people expect it; r.3 does not require it. Periods: `TBD — owner` (see 17). A TBD period refuses the publish unless the editor publishes it as provisional, which says "being decided by <owner>" and flags the version | DPO |
| D3 | Recipients in the notice | Categories / named processors / link to a live list | Categories, with names in the access view (see 19): r.3 does not require names and s.11(1)(b) gives them on request | DPO |
| D4 | Languages | The option of English or any Eighth Schedule language is law (L3). Decide only which are pre-translated and how fast any other is produced on request | English plus the languages the audience uses pre-translated; others on request within `TBD — owner` | Product owner and DPO |
| D5 | What counts as a material change | Any edit / change of data, purpose, recipient or rights route | The second: wording fixes should not re-prompt. New consent-based purposes still need new consent (see 02) | DPO |
| D6 | People whose data others enter (for example dependants added by an employee) | No notice / a notice sent to them via `notifier` | Send a notice where a contact is held: they are Data Principals too | DPO |
| D7 | Re-notice channel, for pre-commencement consents (L2) and, by choice, consents under an older version | Email / in-app at next sign-in / both | Both: the Act's illustration names email and in-app notification | Product owner |
| D8 | When the server records "shown" (R23) | When the person presses "Continue" on the full notice / when the server serves the full notice for display | "Continue" on the full notice, not gated on scrolling: the strongest proof that it was displayed and seen, at the cost of one step | Product owner and DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Content (r.3)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The full notice is complete on its own: no required item lives only in another document | MUST | L4 | T01 |
| R02 | The notice itemises the personal data for each purpose, generated from `purposeRegister` and its data classes | MUST | L1, L5 | T02 |
| R03 | The notice states each specified purpose and the specific goods, services or uses it enables | MUST | L5 | T01 |
| R04 | The notice is in clear and plain language | MUST | L5 | T10 |
| R05 | The notice gives a direct link, and any other means, to withdraw consent | MUST | L6, P1 | T03 |
| R06 | The notice gives a direct link, and any other means, to exercise rights and to raise a grievance (see 31) | MUST | L6, P1 | T03 |
| R07 | The notice says how to complain to the Data Protection Board | MUST | L1, L6 | T04 |
| R08 | The notice shows the DPO or authorised contact read from `contactSource` (see 20), in each language variant's wording (`current(language)`, 20 D5) | MUST | L8 | T05 |
| R09 | Recipient lists are generated from `recipientRegister`, and retention periods are read per data class from `retentionSchedule` (17); neither is typed per purpose by hand, and a changed period fails the release check until republished | MUST | P1 | T06 |
| R10 | The notice names no right, route, recipient or retention rule the system does not implement | MUST | P1 | T07 |

### 5.2 Timing, language, reach

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | A consent request does not render, and nothing is recorded, until the current notice version has loaded and been shown (R23) | MUST | L1 | T08 |
| R12 | Every collection point shows the short layer (D1) with a link to the full notice; every page links to the full notice | MUST | P1 | T09 |
| R13 | The person can read the notice and the consent request in English or any Eighth Schedule language; one not pre-translated is produced on request as decided in D4 | MUST | L3 | T11, T12 |
| R14 | The chosen language is stored in `subjectProfile.preferredLanguage`, which 02 and `notifier` read | MUST | P1 | T11 |
| R15 | People who consented before the Act commenced are sent the notice as soon as reasonably practicable, by the D7 channel, and each send is recorded | MUST | L2 | T13 |
| R16 | People whose consent cites an older notice version are sent the current one by the D7 channel | MUST | P1 | T13 |
| R17 | A material change (D5) is shown to existing users with what changed; a wording fix does not re-prompt | MUST | P1 | T14 |
| R24 | People whose data others enter are sent the notice as decided in D6, and each send is recorded | SHOULD | P1 | T21 |

### 5.3 Version, proof, security

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R18 | Each published version is immutable, with a version id, publish date (shown on the notice) and a text hash fixed at publish and checked on every load; it is kept for as long as any consent record cites it | MUST | L7 | T15 |
| R19 | The app and the public page read the same `noticeRegistry` version | MUST | P1 | T16 |
| R20 | Only the editor role can publish, and each publish is audited (`notice.published`) | MUST | L9 | T17 |
| R21 | Notice text is rendered as text, never as script; links are same-site paths or https | MUST | S2 | T18 |
| R22 | The notice works by keyboard and at 200% zoom, sets the language of each part, and every link names its target; an accept control is never gated on scrolling | MUST | S1 | T19 |
| R23 | "Shown" means: the full notice of that version and language was displayed before or with the consent items, and the server recorded it for that signed-in session (D8) only if the version and hash are current, with a `notice.shown` record. 02 refuses consent otherwise | MUST | L1, L7 | T20 |

## 6. Notice version specification

Machine-readable copy: `NoticeDocument` and `StoredNotice` in `../utilities/notice/notice.d.mts`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `version` | Yes | Server, on publish | Increasing; one per publish, shared by every language variant |
| `publishedAt` | Yes | Server, from `clockSource` | Shown on the notice |
| `publishedBy` | Yes | Server, from the session | Editor's opaque ID |
| `material` | Yes | Server | D5, computed by comparing data, purposes, recipients and routes with the previous version |
| `variants[language].document` | Yes, per D4 language | Editor text, server structure | Purposes, data items, retention, recipients from the registers; contact from `contactSource`; route links from configuration |
| `variants[language].hash` | Yes | Server, on publish | SHA-256 of the canonical document; 02 stores it as `noticeHash` |
| `changeSummary` | On a material change | Editor | "What changed", per language |

## 7. Notice lifecycle

```mermaid
sequenceDiagram
    participant E as Editor
    participant N as noticeRegistry
    participant P as Person
    participant C as Consent (02)
    E->>N: publish(contents) - guard, registers, contact, hash, notice.published
    P->>N: current(language) - hash checked
    N-->>P: full notice, version, hash
    P->>N: markShown(version, hash) on "Continue" (D8)
    N-->>P: notice.shown recorded; session holds shownNoticeVersion and hash
    P->>C: capture(choices) - 409 unless the shown version is current
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report every collection point, every consent request, where notice text lives, how it
   is versioned, which languages exist, and which withdraw, rights and complaint routes really work. Resolve the
   bindings and ask D1–D8.
2. **Registers:** `purposeRegister` (see 04) is the source of purposes and data classes; `retentionSchedule` (17)
   each class's period; `recipientRegister` the recipients (see 27). A notice published before the kit is imported
   first (`importVersion`), so consent records citing it keep their proof.
3. **Language:** store the chosen language in `subjectProfile.preferredLanguage`; serve pre-translated languages and
   track requests for others (D4).
4. **Registry:** bind `noticeRegistry` to the reference utility with an append-only store; editor text per language
   lives in the repo and publishing goes through `authorizationGuard` with `notice:publish`.
5. **Shown:** add the full-notice step before or on the consent screen; on "Continue" call `markShown` and keep the
   result in the server session (R23). Gate every consent screen (02) on it.
6. **Collection points:** add the short layer and the full-notice link to each point from step 1.
7. **Re-notice:** send the notice to pre-commencement consents, older versions and D6 people through `notifier`;
   show "what changed" in-app after a material change.
8. **Release check:** run `checkCoverage()` in CI; it fails when a register or the contact changed and the notice
   did not.
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/notice/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the path is ../../../ (see its README).
import { createNoticeRegistry, toHttp } from "../../../dpdp-kit/skill/utilities/notice/notice.mjs";

export const noticeRegistry = createNoticeRegistry(
  { adapter, purposeRegister, recipientRegister, retentionSchedule, contactSource, authorizationGuard, auditRecorder,
    alertSink, clockSource, notifier },
  { noticePurposeId: "privacy-compliance", languages: ["en", "hi"], channels: ["email", "inapp"],
    links: { notice: "/privacy", withdraw: "/privacy/consents", rights: "/privacy/requests",
             grievance: "/privacy/grievance", board: "/privacy#complain-to-board" } },
);

app.post("/api/privacy-notice/shown", async (req, res) => {      // the notice screen's "Continue" (D8)
  try {
    const { requestId, sourceAddress } = auditContext.fromRequest(req);
    Object.assign(req.session, await noticeRegistry.markShown({ ...req.session, requestId, sourceAddress }, req.body));
    res.status(204).end();                                       // notice.shown recorded; 02 can now capture
  } catch (error) { const { status, body } = toHttp(error); res.status(status).json(body); }   // 409 stale, 503
});

// Editor: await noticeRegistry.publish(actorId, { en, hi }, ctx)  -> 403 unless notice:publish; notice.published
// Job:    await noticeRegistry.sendNotice(auditContext.forJob("renotice-job"), subjectId, "older-version")
// CI:     const { ok, problems } = await noticeRegistry.checkCoverage()
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `"We use your data as described in our Terms."` | Points elsewhere for the data list | R01, R02 |
| Notice text typed by hand per purpose, separate from the registers | Drifts from what the system does | R09, R10 |
| `try { await noticeRegistry.current(lang); } catch { /* ignore */ } renderConsentBoxes();` | The consent box renders when the notice failed to load | R11 |
| Counting a background fetch of the notice as "shown", or taking `shownNoticeVersion` from the request body | Nothing proves the person saw it | R23 |
| `await db.update("notice", { id: current.id }, { body: newText });` | Old consent records point at text nobody can recover | R18 |
| Computing the hash when the notice is loaded instead of at publish | An edited file silently gets a new hash | R18 |
| `<div dangerouslySetInnerHTML={{ __html: notice.body }} />` | Notice text runs as script | R21 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/notice/notice.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R03 | Publish, then read every variant with the terms page unreachable; publish again with a purpose's uses and a route missing | Every r.3 item (data list, purposes, goods or uses, withdraw, rights, Board, contact) present; then 400 listing each gap, nothing stored | T, unit |
| T02 | R02 | For each purpose in `purposeRegister`, compare its data classes with the notice; add a data class to the register without republishing and run the release check; publish with a `TBD` data class | Every class itemised; release check fails naming the class; publish refused | T, unit |
| T03 | R05, R06 | Read the withdraw, rights and grievance links of every variant; open each | Present in every variant; each opens a working screen (not a 404, not a mailbox only) | T unit, end to end |
| T04 | R07 | Publish with the Board route missing in one D4 language | Refused; when published, the Board text is in every variant | T, unit |
| T05 | R08 | Compare the contact shown with `contactSource`; change it there and run the release check | Equal, only the contact fields; the check fails until republished | T, unit |
| T06 | R09 | Compare recipients and retention in the notice with `recipientRegister` and `retentionSchedule`; change a period; publish with a TBD period, with and without `allowProvisional` | Match exactly; the changed period fails the release check; TBD refused, or published flagged provisional with "being decided by" the owner | T unit, E |
| T07 | R10 | Remove a recipient from the register and run the release check; grep the notice for each right and route it names | Reported stale; each named right and route has a working implementation | T unit, E |
| T08 | R11 | Capture consent before the notice is shown; take the notice store down and load the notice, mark it shown and capture | 409; then 503 each time, no consent record, no audit record | T, unit |
| T09 | R12 | Visit every collection point in the inventory; crawl the site | Each shows the short layer and the link; no page lacks the full-notice link | T, end to end |
| T10 | R04 | A reviewer outside the legal team reads the notice | Recorded as clear and plain; the review is filed | I |
| T11 | R13, R14 | Switch to each D4 language, then save consent | Notice and consent request change; the variant has its own hash; consent stores that language; `preferredLanguage` saved and the next `notifier` message uses it | T unit, end to end |
| T12 | R13 | Request an Eighth Schedule language that is not pre-translated | English served with `translationOwed`; the request is tracked to the D4 period | T unit, E |
| T13 | R15, R16 | Send the notice to a pre-commencement consent and to a consent citing an older version; make the send fail | Sent by the D7 channels; `notice.sent` recorded; a failure recorded and retried | T, unit |
| T14 | R17 | Publish a wording fix, then a change of data with and without "what changed" | Wording fix not material and not listed; the change is refused without a summary, then listed for existing users with it | T, unit |
| T15 | R18 | Try to change a published version; edit a stored document; edit it and recompute its hash, then check a consent record citing it; run UPDATE and DELETE on the notice tables; import a pre-kit notice and check a consent record citing it | Refused; load refused and alert; consent check refused and alert; database refuses; the imported version proves the old record and its id is never reused | T unit, database |
| T16 | R19 | Open the public page and the in-app notice | Same version id and publish date | T, end to end |
| T17 | R20 | Publish as a non-editor; publish as an editor; publish with the audit store down | 403 with `authz.denied` outcome `denied`, nothing stored; `notice.published` with the version; refused, nothing stored | T, unit |
| T18 | R21 | Publish text containing `<script>`; configure a `javascript:` link | Stored and rendered as text; start-up refused | T unit, rendered UI |
| T19 | R22 | Keyboard-only and 200% zoom runs; check `lang` on each language part and each link's name; accept without scrolling | All pass | T rendered UI, I |
| T20 | R23 | Mark shown with an invented hash, with none, signed out; mark the current one; capture; publish a new version and capture; mark shown with the audit store down; as staff without `consent:write` | 409, 400, 401 and no record; `notice.shown` with version and language, capture 201; 409; refused; refused | T, unit |
| T21 | R24 | Send the notice to a person whose data someone else entered | Sent; `notice.sent` recorded with both IDs | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| Every published version, per language, with id, date and hash | `noticeRegistry.versions()` and the notice tables | While any consent record cites it |
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Collection-point inventory with screenshots of the short layer and the full notice | Captured per release | While the version is cited |
| Release-check output comparing registers and notice | CI artefact | Per release |
| `notice.shown`, `notice.sent` and `notice.published` records, and the editor-role list | `auditRecorder` (13), permission catalogue (07) | Log retention (see 15) |
| Accessibility report (keyboard, screen reader, zoom, language) and the plain-language review | Test report, filed review | Per release |
| Test report mapping T01–T21 to R01–R24 | CI artefact | Per release |

## 11. Known limitations and decisions for counsel

1. **"Shown" (D8, R23)** is the kit's reading of "accompanied or preceded by" (L1) and of proof (L7): the full
   notice displayed and recorded by the server. Counsel may accept a short layer with a link for consent requests;
   the kit does not, by default.
2. **Board link:** the kit does not track the Board's complaint address; the team keeps it current.
3. **Retention text:** the periods come from `retentionSchedule` (17); the editor writes only the frame around them
   ("Kept for {days} days after we last use it"), checked by examination in T06. A provisional notice (a TBD period)
   is honest about the gap but is still a gap: counsel decides whether to publish one.
4. **Hash strength:** the notice hash is a plain SHA-256. An edit that recomputes it is caught only against 02's
   keyed consent chain (T15).
5. **D4 period and D2 periods** are `TBD — owner`.
