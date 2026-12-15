# Control 34: Exemptions, Notifications and Regulator Orders (record what the law lets you skip, and track what the government and the Board say)

**DPDP:** Act s.10(1), s.17, s.27, s.32, s.36; Rules r.16, r.23. See `../reference/dpdp-law.md`; s.17 and the Board sections are summarised in `../reference/dpdp-act-and-rules.md`
**Also:** IT Act 2000 s.43A and the SPDI Rules 2011, in force until 13 May 2027
**Type:** Process
**Applies when:** Always. The exemption rules apply only when the team relies on an s.17 exemption.
**Bindings:** `exemptionRegister`, `lawWatchLog`, `regulatorOrderRegister`, `privacyPolicyPage`, `securityPolicy`, `dataInventory`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 01 Privacy notice, 19 Downloadable data, 33 Accountability, 35 Significant Data Fiduciary

## Requirement

What the law asks: s.17(1) lifts most of Chapter II, Chapter III and s.16 for processing that is necessary to
enforce a legal right or claim, by courts and regulators, to prevent or investigate offences, of non-residents'
data under a contract with a foreign person, for court-approved mergers, or to find a loan defaulter's assets.
Security (s.8(5)) and responsibility for processors (s.8(1)) still apply. s.17(2)(b) exempts studies, archiving and
statistics not used for decisions about a person, if done to the Second Schedule standards (r.16). The government
notifies Significant Data Fiduciaries (s.10(1)), transfer restrictions (s.16) and further exemptions (s.17(3),
s.17(5)). The Board issues directions (s.27) and may accept a voluntary undertaking; breaking one is itself a breach
(s.32). Until 13 May 2027, IT Act s.43A and the SPDI Rules 2011 still apply.
What the control means in the app: every exemption relied on is written down and signed off; someone checks for new
notifications on a schedule; every Board order or undertaking is tracked to closure; and the SPDI duties are met
until they lapse.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Watch owner and frequency** — options: monthly / on each MeitY, Board or Gazette release. Default: monthly plus on each release, by the DPO or privacy owner.
- **D2 Exemption sign-off** — options: legal owner / DPO. Default: the legal owner signs each entry. `TBD — legal owner`.
- **D3 SPDI privacy policy** — options: separate page / one page with the DPDP notice linked. Default: one privacy policy page that links the DPDP notice (01), because one page is easier to keep current.
- **D4 Order tracking** — options: `findingTracker` only / a separate register. Default: `regulatorOrderRegister`, with each action also in `findingTracker`.

## Rules

- Every s.17 exemption relied on is in `exemptionRegister`: clause, the processing and data classes it covers, why it applies, the duties it lifts, legal sign-off per D2, and a review date. (s.17)
- An exemption never lifts security safeguards or responsibility for processors; controls 05–29 still apply to exempt processing. (s.17(1))
- Data classes processed under an exemption are marked in `dataInventory` with the register entry. (s.17; policy)
- Processing under s.17(2)(b) is never used for a decision about a person and follows the Second Schedule standards; otherwise it is not exempt. (s.17(2)(b), r.16)
- `lawWatchLog` records each check: date, sources, and any new SDF notification, s.16 restriction, s.17(3) or s.17(5) exemption, Board format, commencement notice or court outcome. (policy)
- Each new item is assessed against the kit within the D1 period, and the work goes to `findingTracker`. (policy)
- If the client is notified as a Significant Data Fiduciary, 35 starts the same day. (s.10(1))
- Every Board direction, interim order and voluntary undertaking is in `regulatorOrderRegister` with each required action, owner, due date and closure evidence. (s.27, s.32)
- Each term of an accepted undertaking maps to a control or a check, so a breach of it is caught. (s.32)
- Government calls for information, including a direction not to tell the person, follow 19. (see 19)
- Until 13 May 2027: a published privacy policy on `privacyPolicyPage`, written consent before collecting sensitive personal data or information, and documented reasonable security practices in `securityPolicy`. (IT Act s.43A; SPDI Rules 2011)

## Implementation steps

1. Ask legal which s.17 clauses the client relies on; fill `exemptionRegister` and mark `dataInventory`.
2. Start `lawWatchLog` with the sources in `../reference/dpdp-act-and-rules.md` ("Official sources to monitor").
3. Create `regulatorOrderRegister`; load any existing Board correspondence.
4. Check `privacyPolicyPage` and sensitive-data consent against the SPDI Rules; record gaps in `findingTracker`.

## Deliverable

```yaml
# docs/dpdp/exemptions.yaml
- id: EX-1
  clause: s.17(1)(a)            # enforce a legal right or claim
  processing: <what, which data classes>
  lifts: [s.11 access summary for this data]
  stillApplies: [s.8(1), s.8(5)]
  signedOffBy: <legal owner>
  signedOffOn: <date>
  reviewBy: <date>
# docs/dpdp/law-watch.md row: | <date> | <sources checked> | <new item or "none"> | <assessment> | <ticket> |
# docs/dpdp/regulator-orders.yaml: { ref, type: direction|interim|undertaking, actions: [{ what, owner, due, closedBy }] }
```

## Verify

- [ ] Each exemption entry has a clause, scope, lifted duties, legal sign-off and a future review date.
- [ ] Exempt data classes in `dataInventory` link to a register entry, and their stores still pass controls 05–29.
- [ ] Any s.17(2)(b) dataset is shown not to feed a decision about a person.
- [ ] Every exempt data class still has its security controls (05–29) marked Implemented or with a ticket.
- [ ] `lawWatchLog` has an entry within the D1 period, and each new item links an assessment or ticket.
- [ ] Every Board order or undertaking has all actions with owners; closed actions have evidence.
- [ ] Each term of an accepted undertaking links a control or check.
- [ ] A test government request with a no-tell direction is handled as 19 says and hidden from the access summary.
- [ ] If an SDF notification is logged, `sdf.yaml` (35) exists with the same date.
- [ ] Until 13 May 2027: the privacy policy page is live and sensitive data has a written-consent record.

## Evidence for audit

- The exemption register with sign-offs.
- The law-watch log and resulting tickets.
- The regulator order register with closure evidence.
