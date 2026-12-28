# Control 20: Show DPO Details (publish who answers questions about personal data)

**DPDP:** Act s.8(9), s.8(10), s.10(2)(a); Rules r.9, r.7(1)(e)
**Also:** OWASP ASVS 5.0 (V1 output encoding for links)
**Type:** Feature (frontend + content + message templates)
**Applies when:** Always.
**Bindings:** `contactSource`, `contactDisplayPages`, `rightsResponseTemplates`, `eventLogger`
**Related controls:** 01 Privacy notice, 19 Downloadable data, 30 Breach notice, 31 Rights and grievance desk

## Requirement

What the law asks: publish the business contact of the Data Protection Officer, if applicable, or of a person who
can answer the person's questions about the processing (s.8(9)). "Prominently publish on its website or app, and
mention in every response to a communication for the exercise of the rights" that contact (r.9). A breach notice
also gives a business contact (r.7(1)(e), see 30). A Significant Data Fiduciary must appoint a DPO based in India
who is the point of contact for grievances (s.10(2)(a)). The grievance mechanism itself (s.8(10), s.13) and the
published means, identifier and grievance period (r.14) belong to 31.
What the control means in the app: anyone, signed in or not, can find the contact from every page. Every message
the product sends in reply to a rights request or grievance, including refusals and errors, carries the same
contact, read from one source.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Who is the contact** — options: DPO / grievance officer / privacy team role. Default: a DPO if the organisation is a Significant Data Fiduciary (then based in India, s.10(2)(a)), otherwise a named role. The organisation decides; never invent a person: `TBD — owner`.
- **D2 One contact or per tenant** — options: one fiduciary-level contact / per tenant. Default: one, because per-tenant only makes sense when each tenant is a separate fiduciary.
- **D3 Fields** — options: role + email / role + name + email + phone + postal address. Default: role, name, business email and postal address, because email alone fails people without email access.
- **D4 Where it appears** — Default: footer link "Privacy and grievance contact" on every page including sign-in, the privacy notice, the in-app privacy page and every template in `rightsResponseTemplates`.

## Rules

- The contact is reachable from every public page, including sign-in, without signing in. (r.9)
- The contact is shown inside the app on the privacy or profile page. (r.9)
- All pages and messages read the contact from `contactSource`; no page or template hard-codes it. (policy)
- If `contactSource` is empty or invalid, the fiduciary-level fallback is shown and `eventLogger` records a warning; an empty block never renders. (r.9; policy)
- Every reply to a rights request or grievance carries the contact, whatever the outcome: accepted, completed, refused, needs more information, or failed. (r.9)
- The breach notice in 30 reads the contact from the same `contactSource`. (r.7(1)(e))
- The contact is a role mailbox or role phone, not a person's private address or number. (policy)
- If the organisation is a Significant Data Fiduciary, the published contact is its DPO, who is based in India. (s.10(2)(a))
- Contact text renders as plain text; links are only `mailto:`, `tel:` or `https:`. (OWASP)
- The contact block sits beside the link to the rights and grievance desk. (see 31)

## Implementation steps

1. Settle D1–D4 and get the real details from the organisation.
2. Create `contactSource` (config table, CMS entry or settings) with role, name, email, phone, address, isDpo.
3. Build one contact component and place it on every page in `contactDisplayPages`.
4. Add the contact block to every template in `rightsResponseTemplates`, including refusal and error templates.
5. Wire the empty-source fallback and the `eventLogger` warning.
6. Write the tests under Verify.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
const SAFE_SCHEMES = ["mailto:", "tel:", "https:"];

async function loadContact(): Promise<Contact> {
  const c = await contactSource.current();
  if (c?.email) return c;
  eventLogger.warn("contactSource empty or invalid; fallback shown");  // operational, not an audit event
  return FALLBACK_CONTACT;                                // fiduciary-level contact from configuration, never empty
}

function contactLink(href: string): string | null {
  return SAFE_SCHEMES.some((s) => href.startsWith(s)) ? href : null;
}

async function renderRightsReply(kind: RightsReplyKind, outcome: ReplyOutcome, body: string) {
  const contact = await loadContact();
  return rightsResponseTemplates.render(kind, { outcome, body, contact });  // every outcome
}
```

## Bad pattern

```typescript
{settings.dpo && <DpoSection dpo={settings.dpo} />}           // BAD: silently absent when unset
<a href={contact.website}>Contact us</a>                      // BAD: unvalidated href (javascript:)
if (outcome === "refused") return renderPlain(reason);          // BAD: refusals skip the contact
```

## Verify

- [ ] Signed out, open the home, sign-in and privacy pages: the contact link is visible on each.
- [ ] Signed in, the privacy or profile page shows the contact.
- [ ] Grep pages and templates for the contact email literal: only `contactSource` holds it.
- [ ] Empty `contactSource` → fallback rendered and an `eventLogger` warning logged.
- [ ] Template test renders every kind × outcome (including refused and failed): each output contains the contact.
- [ ] The breach-notice template from 30 renders the same contact.
- [ ] The configured email is a role mailbox (review against D3).
- [ ] If the organisation is a Significant Data Fiduciary, `contactSource` has `isDpo` set and names the India-based DPO.
- [ ] A contact link set to `javascript:alert(1)` renders as plain text, not a link.
- [ ] The contact block links to the desk from 31.

## Evidence for audit

- Screenshots: a public page, the sign-in page, the in-app privacy page, a refusal email.
- Export of the `contactSource` record with its last-changed date.
- The template test run.
