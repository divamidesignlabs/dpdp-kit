# Control 01: Show Privacy Notice (tell people what data is used, why, and how to withdraw, use their rights and complain, before or when it is collected)

**DPDP:** Act s.5(1)–(3), s.6(3), s.6(10); Rules r.3(a)–(c). Contact and rights-request details: s.8(9), r.9, r.14(1) (owned by 20 and 31).
**Also:** WCAG 2.2 AA for the notice screens.
**Type:** Feature
**Applies when:** Any processing relies on consent (the s.5 notice attaches to consent requests). For products that process only on s.7 grounds the notice is recommended practice; if built, its rules are `(policy)`.
**Bindings:** `noticeRegistry`, `purposeRegister`, `subjectProfile`, `retentionSchedule`, `recipientRegister`, `contactSource`, `notifier`, `authorizationGuard`, `auditRecorder`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 02 Capture Consent, 03 Consent Withdrawal, 04 Purpose Restriction, 10 SQLi/XSS Protection, 17 Delete Pipeline, 20 DPO Details, 27 Data Flows, 31 Rights and Grievance Desk

## Requirement

What the law asks: every consent request is "accompanied or preceded by a notice" giving the personal data and purpose, how to withdraw (s.6(4)) and seek grievance redress (s.13), and how to complain to the Board (s.5(1)). The notice is "understandable independently of any other information", gives an "itemised description" of the data, the specified purpose and a "specific description of the goods or services to be provided or uses to be enabled", in clear and plain language, and the "particular communication link" and other means to withdraw, exercise rights and complain (r.3). The person must have the option to access it in English or any Eighth Schedule language (s.5(3)). People who consented before the Act commenced get the notice "as soon as it is reasonably practicable" (s.5(2)). The fiduciary must prove notice was given (s.6(10)).
What the control means in the app: one versioned notice, generated from the purpose register, is shown before every consent request and at each collection point. It stands on its own, lists data item by item per purpose, and links to working withdraw, rights and complaint routes. An auditor can pick any consent record and see the exact notice text shown.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Shape** — options: one full notice / short layer at collection plus the full notice. Default: short layer plus full notice, because it reads better; the full notice is the r.3 notice and must stand alone, the layer only links to it.
- **D2 Retention in the notice** — options: period per data class / the event that decides it / omit. Default: the event and the period from `retentionSchedule`, because people expect it; r.3 does not require it. Periods: `TBD — owner` (see 17).
- **D3 Recipients in the notice** — options: categories / named processors / link to a live list. Default: categories, with names in the access view (see 19), because r.3 does not require names and s.11(1)(b) gives them on request.
- **D4 Languages** — the option of English or any Eighth Schedule language is law (s.5(3)). Decide only which languages are pre-translated and how fast any other is produced on request. Default: English plus the languages the audience uses pre-translated; others on request within a period `TBD — owner`.
- **D5 What counts as a material change** — options: any edit / change of data, purpose, recipient or rights route. Default: the second, because wording fixes should not re-prompt; new consent-based purposes still need new consent (see 02).
- **D6 People whose data others enter** (for example dependants added by an employee) — options: no notice / a notice sent to them via `notifier`. Default: send a notice where a contact is held, because they are Data Principals too.
- **D7 Re-notice channel** — for consents given before the Act commenced (s.5(2)) and, by choice, for consents given under an older notice version: options: email / in-app at next sign-in / both. Default: both, because the Act's illustration names email and in-app notification.

## Rules

**Content (r.3)**
- The full notice MUST be complete on its own: no required item may live only in another document. (r.3(a))
- The notice MUST give an itemised list of the personal data for each purpose, generated from `purposeRegister`. (r.3(b)(i), s.5(1)(i))
- The notice MUST state each specified purpose and the specific goods, services or uses it enables. (r.3(b)(ii))
- The notice MUST be in clear and plain language. (r.3(b))
- The notice MUST give a direct link, and any other means, to withdraw consent. (r.3(c); policy)
- The notice MUST give a direct link, and any other means, to exercise rights and to raise a grievance (see 31). (r.3(c); policy)
- The notice MUST say how to complain to the Data Protection Board. (r.3(c)(iii), s.5(1)(iii))
- The notice MUST show the DPO or authorised contact read from `contactSource` (see 20). (s.8(9), r.9)
- Retention and recipient text MUST be generated from `retentionSchedule` and `recipientRegister`, never typed by hand. (policy)
- The notice MUST NOT name a right, route, recipient or retention rule the system does not implement. (policy)

**Timing, language, reach**
- A consent request MUST NOT render until the current notice version has loaded and been shown. (s.5(1))
- Every collection point MUST show the short layer (D1) with a link to the full notice, and every page MUST link to the full notice. (policy)
- The person MUST have the option to access the notice and the consent request in English or any Eighth Schedule language; a language not pre-translated MUST be produced on request as decided in D4. (s.5(3), s.6(3))
- The chosen language MUST be stored in `subjectProfile.preferredLanguage`, which 02 and `notifier` read. (policy)
- People who consented before the Act commenced MUST be sent the notice as soon as reasonably practicable, by the D7 channel, and the send MUST be recorded. (s.5(2))
- People whose consent cites an older notice version MUST be sent the current one by the D7 channel. (policy)
- A material change (D5) MUST be shown to existing users with what changed. (policy)

**Version, proof, security**
- Each published version MUST be immutable, with a version id, publish date (shown on the notice) and text hash, kept for as long as any consent record cites it. (s.6(10))
- The app and the public page MUST read the same `noticeRegistry` version. (policy)
- Only the editor role MUST be able to publish, and each publish MUST be audited. (r.6(1)(b), r.6(1)(c))
- Notice text MUST be rendered as text, never as script. (see 10)
- The notice MUST work by keyboard, at 200% zoom, with the language of each part set for screen readers and every link naming its target; an accept control MUST NOT be gated on scrolling. (WCAG 2.2)

## Implementation steps

1. Inspect the project and report: every collection point, every consent request, where notice text lives, how it is versioned, which languages exist, and which withdraw/rights/complaint routes really work. Resolve each binding and ask D1–D7.
2. Make `purposeRegister` (see 04) the source of purposes, data items and goods or services per purpose.
3. Store the chosen language in `subjectProfile.preferredLanguage`. Build `noticeRegistry`: versions with language variants, text hash, publish date, status; publishing goes through `authorizationGuard` and writes an `auditRecorder` event.
4. Build the renderer: full notice plus short layer, filling data items from `purposeRegister`, retention from `retentionSchedule`, recipients from `recipientRegister`, contact from `contactSource`, and the withdraw, rights and complaint links.
5. Gate every consent screen (02) on the loaded notice version, and pass that version into the consent record.
6. Add the short layer and the notice link to every collection point from step 1.
7. Send the notice to older consents and to people in D6 through `notifier`; record each send with `auditRecorder` and `clockSource`.
8. Add a release check that fails when the register has a purpose, data item or recipient the notice lacks.
9. Turn each Verify line into a test; report each Rule as Met / Partly met / Not met with the file that proves it.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
async function buildNotice(lang: string) {
  const purposes = await purposeRegister.list({ status: "active" });
  return noticeRegistry.render(lang, {
    purposes: purposes.map((p) => ({
      id: p.id,
      dataItems: p.dataItems,                    // r.3(b)(i): itemised, from the register
      goodsOrUses: p.goodsOrUses,                // r.3(b)(ii)
      retention: retentionSchedule.textFor(p.dataClasses),
      recipients: recipientRegister.list({ purposeIds: p.id }).map((r) => r.name),
    })),
    contact: await contactSource.current(),      // s.8(9), r.9 (see 20)
    links: { withdraw: "/privacy/consents", rights: "/privacy/requests", board: "/privacy#complain-to-board" },
  });
}

async function publishNotice(actorId: string, draftId: string) {
  await authorizationGuard.require(actorId, "notice:publish");
  const v = await noticeRegistry.publish(draftId);   // immutable: id, hash, date
  await auditRecorder.write({ eventType: "notice.published", actorId, actorType: "staff", resourceType: "notice",
    resourceId: v.id, outcome: "success" });     // auditRecorder fills eventId and at
  return v;
}
```

## Bad pattern

```typescript
// BAD: the notice points elsewhere for the data list (fails r.3(a)) and is typed by hand.
const notice = "We use your data as described in our Terms. We keep it as long as needed.";
// BAD: the consent box renders even when the notice failed to load.
try { await noticeRegistry.current(lang); } catch { /* ignore */ } renderConsentBoxes();
// BAD: the notice is edited in place, so old consent records point at text nobody can recover.
await db.update("notice", { id: current.id }, { body: newText });
```

## Verify

- [ ] Remove the link to the terms page from the notice: every r.3 item (data list, purposes, goods or uses, withdraw, rights, Board) is still present.
- [ ] For each purpose in `purposeRegister`, every data item appears in the notice; adding a data item without a notice update fails the release check.
- [ ] Each withdraw, rights and grievance link opens a working screen (not a 404, not a mailbox only).
- [ ] The Board complaint text is present in every language variant.
- [ ] The contact shown equals the `contactSource` value; changing it there changes the notice.
- [ ] Retention and recipient text match `retentionSchedule` and `recipientRegister` exactly.
- [ ] Grep the notice for each right and route it names; each has a working implementation.
- [ ] With the notice service down, the consent screen does not render and nothing is recorded.
- [ ] Every collection point in the inventory shows the short layer and the link; a crawl finds no page without the full-notice link.
- [ ] A reviewer outside the legal team reads the notice and records it as clear and plain; the review is filed.
- [ ] Switch to each D4 language: notice and consent request change, `subjectProfile.preferredLanguage` is saved, and the next `notifier` message uses it.
- [ ] Request an Eighth Schedule language that is not pre-translated: the request is accepted and tracked to the D4 period.
- [ ] A test user with a pre-commencement consent, and one with a consent citing an older version, each receive the notice by the D7 channel, and an audit event exists.
- [ ] Publish a material change: existing users see it with a "what changed" summary; a wording fix does not re-prompt.
- [ ] An attempt to update a published version is refused; its hash still matches.
- [ ] The public page and the app show the same version id and publish date.
- [ ] A non-editor publish attempt returns 403 and an audit event with `outcome: denied`.
- [ ] Notice text containing `<script>` renders as text.
- [ ] Keyboard-only and 200% zoom runs pass; the `lang` attribute is set on each language part; each link names its target; the accept control works without scrolling.

## Evidence for audit

- Every published notice version, per language, with id, date and hash.
- The collection-point inventory with screenshots of the short layer and full notice.
- Recorded answers to D1–D7.
- Release-check output showing the register-to-notice comparison.
- A sample of s.5(2) and re-notice sends for test users, with audit events.
- Publish audit events and the editor-role list.
- Accessibility test report (keyboard, screen reader, zoom, language).
