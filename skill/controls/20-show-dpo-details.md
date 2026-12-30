# Control 20: Show DPO Details (publish who answers questions about personal data)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 20 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature (frontend + content + message templates) |
| Category | Transparency, rights of the person |
| DPDP | Act s.8(9), s.8(10), s.10(2)(a); Rules r.9, r.7(1)(e). See `../reference/dpdp-law.md` |
| Also | OWASP ASVS 5.0 (V1 output encoding for links) |
| Commencement | r.9 and r.7: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every Data Fiduciary publishes a business contact (s.8(9)) |
| Owner (control) | DPO or the authorised privacy contact |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `contactSource`, `contactDisplayPages`, `rightsResponseTemplates`, `eventLogger`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/contact/` (`contact.mjs`, types in `contact.d.mts`, tests in `contact.test.mjs` named by T-ID) |
| Related controls | 01 Privacy notice, 07 Role-Based Access, 13 CRUD Logs, 18 Corrections, 19 Downloadable data, 30 Breach notice, 31 Rights and grievance desk |

## 1. Objective

Anyone, signed in or not, can find the contact from every page, and every message the product sends in reply to a
rights request or grievance, including refusals and errors, carries the same contact, read from one source (s.8(9),
r.9).

## 2. Scope

**In scope:** the contact record (`contactSource`, this control owns it), its changes and their history, the contact
block on every page in `contactDisplayPages`, the contact in every template in `rightsResponseTemplates`, and the
copies other controls take: the privacy notice (01), the access file (19), the breach notice (30) and the desk's
replies (31).

**Owned elsewhere:** the grievance mechanism itself (s.8(10), s.13) and the published means, identifier and grievance
period (r.14) (see 31); the notice text (see 01); breach notices (see 30); the roles that may change the contact (see
07); the event list and canonical log fields (see 13).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(9) | Publish the business contact information of the Data Protection Officer, if applicable, or of a person who can answer the person's questions about the processing | Law |
| L2 | r.9 | "Prominently publish on its website or app, and mention in every response to a communication for the exercise of the rights" that contact | Rule |
| L3 | r.7(1)(e) | A breach notice gives a business contact (see 30) | Rule |
| L4 | s.10(2)(a) | A Significant Data Fiduciary appoints a DPO based in India, who is the point of contact for grievances | Law |
| S1 | OWASP ASVS 5.0 V1 | Output encoding; links only with safe schemes | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |
| P2 | see 01, 31 | Rule owned by another control; restated here only to wire it | Policy |

The law does not name the fields of the contact, its languages or how often it is reviewed: D3 and D5 decide them.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Who is the contact | DPO / grievance officer / privacy team role | A DPO if the organisation is a Significant Data Fiduciary (then based in India, s.10(2)(a)), otherwise a named role. The organisation decides; never invent a person: `TBD — owner`. While D1 is `TBD`, the source runs **provisionally** on the D4 fallback with an alert (R14) | Owner (DPO or management) |
| D2 | One contact or per tenant | One fiduciary-level contact / per tenant | One, because per-tenant only makes sense when each tenant is a separate fiduciary | Product owner and DPO |
| D3 | Fields | Role + email / role + name + email + phone + postal address | Role, name, business email and postal address, because email alone fails people without email access | DPO |
| D4 | Where it appears | Footer link / privacy page / every template | Footer link "Privacy and grievance contact" on every page including sign-in, the privacy notice, the in-app privacy page and every template in `rightsResponseTemplates`. The fallback is the fiduciary-level privacy mailbox from configuration | Product owner and DPO |
| D5 | Languages of the contact block | Default language only / every notice language | Every language the notice offers (01 D4): the role, and the address if written differently, per language; email and phone are the same (policy) | DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Publishing and replies

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The contact is reachable from every public page, including sign-in, without signing in | MUST | L2 | T01 |
| R02 | The contact is shown inside the app on the privacy or profile page | MUST | L2 | T02 |
| R03 | All pages and messages read the contact from `contactSource`; no page or template hard-codes it | MUST | P1 | T03 |
| R04 | If `contactSource` is empty, unreadable or invalid, the fiduciary-level fallback is shown and `eventLogger` records a warning; an empty block never renders | MUST | L2, P1 | T04 |
| R05 | Every reply to a rights request or grievance carries the contact, whatever the outcome: accepted, completed, refused, needs more information, or failed | MUST | L2 | T05 |
| R06 | The breach notice in 30 reads the contact from the same `contactSource` | MUST | L3 | T06 |
| R07 | The contact is a business role mailbox or role phone, not a person's private address or number | MUST | L1, P1 | T07 |
| R08 | If the organisation is a Significant Data Fiduciary, the published contact is its DPO, who is based in India | MUST | L4 | T08 |
| R09 | Contact text renders as plain text; links are only `mailto:`, `tel:` or `https:` (or a same-site path for the desk) | MUST | S1 | T09 |
| R10 | The contact block sits beside the link to the rights and grievance desk (see 31) | SHOULD | P2 | T10 |

### 5.2 Managing the source

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | Only a role with `contact:manage` (07) changes the contact; each change is a new version with who and when, kept append-only, and one `config.change` record (13) naming the changed fields, never their values, in the same transaction; with the audit store down nothing changes | MUST | P1 | T11 |
| R12 | A change is validated before it is saved: D3 fields present, a valid email, no control characters, lengths in bytes; only allow-listed fields are copied; a refused change leaves the published contact as it was | MUST | L1, P1 | T12 |
| R13 | The contact is published in every D5 language; a language not offered gets the default one | SHOULD | P1 | T13 |
| R14 | While no contact is decided (D1 `TBD`), the source publishes the fallback, marks itself provisional and raises an alert at start; it never invents a person. The fallback's postal address may itself still be `TBD`: it is then left out of what is published, never shown as an address | MUST | L1, P1 | T14 |
| R15 | After a change, every stored copy that embeds the contact is republished: the notice of 01, whose release check reports a stale contact until then; replies read the contact when they are built | MUST | L2, P2 | T15 |
| R16 | `contactSource.current()` returns exactly `{ role, name, email, phone?, address?, isDpo }` with `email` set (conventions); internal fields never leave it, and 01, 19, 30 and 31 take it unchanged | MUST | P2 | T16 |

## 6. Record specification

`contactSource` in `../reference/conventions.md`; machine-readable copy: `ContactVersion` in
`../utilities/contact/contact.d.mts`. One row per version; rows are never updated or deleted.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `version` | Yes | Server | 1, 2, 3 ... |
| `contact.role`, `contact.name`, `contact.email` | Yes | Contact admin, validated | Business role mailbox (R07); `name` may equal the role |
| `contact.phone`, `contact.address` | Per D3 | Contact admin, validated | Role phone; postal address |
| `contact.isDpo` | Yes | Contact admin | `true` for a DPO |
| `basedInIndia` | When a Significant Data Fiduciary | Contact admin | R08; never published |
| `translations` | Per D5 | Contact admin | Per language: role, name, address |
| `changedAt`, `changedBy`, `changedFields` | Yes | Server, from `clockSource` and the guard's decision | Field names only |

## 7. Flow

```mermaid
sequenceDiagram
    participant Admin as Contact admin (07 contact:manage)
    participant CS as contactSource
    participant N as 01 notice
    participant R as 19 / 30 / 31 replies
    Admin->>CS: update(actor, contact, ctx)
    CS->>CS: guard, validate, new version + config.change (one transaction)
    CS-->>Admin: { version, republish: ["notice"] }
    Admin->>N: publish (release check stale until then)
    R->>CS: current() when each reply is built
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project: report every place a contact, DPO or grievance address appears (pages, footers, emails,
   PDFs, config). Resolve the bindings and ask D1–D5.
2. **Source:** create `contactSource` with the §6 fields and the D4 fallback. Table SQL and adapter:
   `../utilities/contact/README.md`. Add `contact:manage` to 07's catalogue for the contact admin role.
3. **Pages:** build one contact component from `current(language)` and place it on every page in
   `contactDisplayPages`, beside the 31 desk link.
4. **Templates:** add the contact block to every template in `rightsResponseTemplates`, refusal and error templates
   included; 19, 30 and 31 already read `contactSource` when they build a reply.
5. **Changes:** route admin edits through `update` with `auditContext.fromRequest(req)`; republish the 01 notice when
   it returns `republish: ["notice"]`. Wire `eventLogger` and `alertSink` (fallback warning, provisional alert).
6. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/contact/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createContactSource, renderContactHtml, toHttp } from "../../../dpdp-kit/skill/utilities/contact/contact.mjs";

export const contactSource = createContactSource({ adapter, authorizationGuard, auditRecorder, alertSink, clockSource,
  eventLogger, purposeRegister }, { fallback: FALLBACK_CONTACT, purposeId: "privacy-duties", languages: ["en", "hi"] });
// Pass the same object as contactSource to 01, 18, 19, 30 and 31.

export async function footer(req) {                                   // every page in contactDisplayPages (R01, R02, R10)
  return renderContactHtml(await contactSource.current(req.language), { deskHref: "/privacy/requests" });
}

export async function saveContact(req, res) {                         // admin screen (R11, R12, R15)
  const ctx = auditContext.fromRequest(req);                          // actor from the server session, never the body
  try {
    const result = await contactSource.update(ctx.actorId, req.body, ctx);
    if (result.republish.includes("notice")) await republishNotice(ctx);   // 01: release check is stale until then
    res.json(result);
  } catch (error) { const { status, body } = toHttp(error); res.status(status).json(body); }
}
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `{settings.dpo && <DpoSection dpo={settings.dpo} />}` | Silently absent when unset | R04 |
| `<a href={contact.website}>Contact us</a>` | Unvalidated href (`javascript:`) | R09 |
| `if (outcome === "refused") return renderPlain(reason);` | Refusals skip the contact | R05 |
| `Write to dpo@company.in` typed into an email template | A second copy that goes stale when the contact changes | R03, R15 |
| `UPDATE contact SET email = $1` with no history or audit record | Nobody can show who changed the contact or when | R11 |
| The DPO's personal phone or a free-mail address as the contact | Not a business contact; breaks when the person leaves | R07 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/contact/contact.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Signed out, open the home, sign-in and privacy pages | The contact link is visible on each | T, rendered UI |
| T02 | R02 | Signed in, open the privacy or profile page | The page shows the contact | T, rendered UI |
| T03 | R03 | Grep pages and templates for the contact email literal (`findHardCoded`) | Only the `contactSource` seed or config holds it | T, unit (the check) and CI over the host's files |
| T04 | R04 | Read the contact with the store empty, with a tampered invalid row, and with the store down; start with an invalid fallback | The fallback each time and an `eventLogger` warning with a reason and no contact values; the app refuses to start | T, unit |
| T05 | R05 | Render every kind × outcome (including refused and failed) with `checkReplies`; build a 31 acknowledgement and a refusal reply | Each output contains the contact; a template that drops it or fails is named; the 31 texts carry `current()` | T, unit and rendered |
| T06 | R06 | Open a 30 incident and preview its notice; change the contact; preview again | The notice carries `current()`, then the changed contact | T, unit |
| T07 | R07 | Save a free-mail address; save one outside `emailDomains`; review the configured mailbox against D3 | 400 twice; the reviewer confirms a role mailbox | T, unit; E |
| T08 | R08 | As a Significant Data Fiduciary, save a contact with `isDpo` false, with `basedInIndia` missing or false, then a DPO based in India; start with a non-DPO fallback | 400 three times; then saved, and `basedInIndia` absent from `current()`; the app refuses to start | T, unit |
| T09 | R09 | Render the block with markup in the role and address and a desk link set to `javascript:alert(1)`; check `safeHref` cases | Text escaped; the unsafe link renders as plain text, not a link; only `mailto:`, `tel:`, `https:` and same-site paths pass | T, unit |
| T10 | R10 | Render the contact block | It holds the mail and phone links and the link to the desk from 31; without a desk link it is refused | T, unit |
| T11 | R11 | Change the contact as a user without `contact:manage`, then twice as the admin, then again with no change; read the history and the audit records; change it with the audit store down; run with the guard, alerts and logger on the store's one connection | 403 and nothing saved; versions 1 and 2 with who and when; no third version; one `config.change` each with field names and no values; 503 and the old contact kept; no deadlock | T, unit |
| T12 | R12 | Save a contact missing a D3 field, with a bad email, a control character, a line break in the name, a 41-character 123-byte name, a bad phone, a non-boolean `isDpo`, and extra server fields | 400 each with the field named; extra fields ignored; the published contact unchanged | T, unit |
| T13 | R13 | With D5 `en`, `hi`: save without a Hindi role, with an unknown language, then with Hindi; read in `hi`, `ta` and the default | 400 twice; Hindi role and address with the same email and phone; `ta` gets the default | T, unit |
| T14 | R14 | Start with no saved contact; read status and the contact; save one; restart | Provisional, one `contact-provisional` alert, the fallback served; then not provisional; no alert after the restart | T, unit |
| T15 | R15 | Publish the 01 notice; change the contact; run 01's release check; republish | Check passes, then reports a stale contact, then passes with the new contact | T, unit |
| T16 | R16 | Read `current()`; pass the source to the real 01, 19 and 31 utilities on default options | Exactly the conventions fields; the notice, the access file and the acknowledgement carry it unchanged | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D5 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Screenshots: a public page, the sign-in page, the in-app privacy page, a refusal email | Captured per release | While published, plus the retention set in 17 |
| Export of the contact history with each version's change date and who made it | `contactSource.history` | Retention set in 17 |
| The `config.change` records for the contact | `auditRecorder` (13) | Retention set in 15 |
| Test report mapping T01–T16 to R01–R16, including the template run | CI artefact | Retention set in 17 |

## 11. Known limitations and decisions for counsel

1. **D1 contact:** the organisation names the contact; the kit only refuses a free-mail address and, for a
   Significant Data Fiduciary, a non-DPO or one not based in India. Whether a mailbox is a role mailbox is reviewed by a
   person (T07).
2. **Fallback while `TBD`:** publishing the fiduciary-level privacy mailbox while D1 is open is a kit default
   (policy); whether that meets s.8(9) before a DPO or named role is appointed is for counsel.
3. **Languages:** the law does not say the contact must be translated; D5 follows the notice's languages (01) as
   policy.
4. **Per-tenant contacts (D2):** the utility holds one fiduciary-level contact; a product whose tenants are separate
   fiduciaries runs one source per tenant.
