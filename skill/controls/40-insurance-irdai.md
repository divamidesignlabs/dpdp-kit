# Control 40: Insurance Sector Duties (IRDAI cyber and record rules that run beside DPDP)

**DPDP:** Act s.8(7), s.12(3), s.16(2), s.38(1); Rules r.8(3). See `../reference/dpdp-law.md`; sector overlap is summarised in `../reference/dpdp-act-and-rules.md`
**Also:** IRDAI Information and Cyber Security Guidelines 2023 and later IRDAI circulars; CERT-In Directions 2022
**Type:** Process
**Applies when:** the client is an insurer or an IRDAI-regulated intermediary (for example a broker, TPA, corporate agent or web aggregator), or the product processes data for one
**Bindings:** `sectorRuleRegister`, `incidentRunbook`, `retentionSchedule`, `legalHoldRegister`, `forensicPartner`, `clockSource`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 15 Log retention, 17 Delete pipeline, 30 Breach notice, 36 Incident response, 41 Other sectors

## Requirement

What the law asks: DPDP adds to other laws (s.38(1)) and keeps stricter transfer rules (s.16(2)). Erasure yields to
retention a law requires (s.8(7), s.12(3)), so insurance record-keeping periods override erasure requests. IRDAI's
cyber security guidelines require insurers and intermediaries to report cyber incidents to IRDAI and CERT-In within
6 hours, keep ICT logs for a rolling 180 days, sync clocks to NTP, keep a cyber crisis management plan, have
forensic experts empanelled in advance, and report to their board.
What the control means in the app: every IRDAI instrument that applies is listed with the control that meets each
duty; the incident runbook has an IRDAI track; logs are kept for the longer of IRDAI's period and the r.8(3) year;
and insurance record periods are entered as legal retention.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Instruments** — options: the 2023 guidelines only / the guidelines plus every later circular. Default: the guidelines plus later circulars, each with its version in `sectorRuleRegister`. `TBD — compliance owner`.
- **D2 Record periods** — options: none assumed / the periods the compliance owner names per record type. Default: none assumed; each period comes from the named instrument. `TBD — compliance owner`.
- **D3 Who files with IRDAI** — options: the client's CISO / the delivery team. Default: the client's CISO, with the delivery team supplying facts within 36's processor window.

## Rules

- `sectorRuleRegister` lists each IRDAI instrument that applies, its version and date, its duties, and the control that meets each. (IRDAI)
- Cyber incidents reach IRDAI and CERT-In within 6 hours; `incidentRunbook` has an IRDAI track beside the CERT-In track (see 36). (IRDAI)
- ICT and application logs are kept in India for a rolling 180 days and for the r.8(3) year, whichever is longer (see 15). (IRDAI)
- Clocks sync to the NTP servers of NIC or NPL, or servers traceable to them, using `clockSource` (see 15). (IRDAI)
- A cyber crisis management plan is approved; it is tested at least yearly. (IRDAI; policy)
- A `forensicPartner` from an empanelled list is on retainer before any incident, and is not the SOC, red-team, attack-surface or annual-audit vendor (see 36). (IRDAI)
- Insurance record periods are in `retentionSchedule` as retention required by law; erasure requests for those classes close as partly fulfilled with the reason (see 17). (IRDAI; s.12(3))
- Policy- or claim-level holds go in `legalHoldRegister` per data class (see 17). (IRDAI)
- The client's board receives cyber security reports as the guidelines require; the delivery team's input is recorded. (IRDAI)
- Gaps against the register go to `findingTracker`. (policy)

## Implementation steps

1. With the compliance owner, list the instruments (D1) in `sectorRuleRegister` (default `docs/dpdp/sector-rules.yaml`).
2. Add the IRDAI track to `incidentRunbook` (36).
3. Set log retention to the longer of 180 days and the r.8(3) year in 15's schedule.
4. Enter record periods (D2) in `retentionSchedule`; add holds to `legalHoldRegister`.
5. Confirm the crisis plan, forensic retainer and board reporting; track gaps.

## Deliverable

```yaml
# docs/dpdp/sector-rules.yaml
sector: insurance
instruments:
  - name: IRDAI Information and Cyber Security Guidelines
    version: <year / circular ref>
    duties:
      - { duty: report cyber incidents to IRDAI and CERT-In within 6 hours, control: 36 }
      - { duty: ICT logs 180 days rolling, control: 15 }
      - { duty: NTP sync, control: 15 }
      - { duty: cyber crisis management plan, owner: <name>, lastTest: <date> }
      - { duty: empanelled forensic experts, control: 36 }
recordPeriods:            # D2, from the compliance owner
  - { recordType: <policy records>, period: TBD, instrument: <ref> }
```

## Verify

- [ ] Every instrument in the register has a version and each duty maps to a control or owner.
- [ ] The runbook has an IRDAI track with a 6-hour deadline and an owner.
- [ ] Log retention is at least the longer of 180 days and one year.
- [ ] Servers report NTP sync to the named sources.
- [ ] The crisis plan has an approval and a test within 12 months.
- [ ] The forensic retainer names an empanelled firm.
- [ ] A test erasure request for an insurance record class closes as partly fulfilled with the reason.
- [ ] Holds exist per data class for open claims.
- [ ] The last board report includes the delivery team's input.

## Evidence for audit

- `sector-rules.yaml`, the runbook's IRDAI track and the retention settings.
- The crisis plan with its last test, and the forensic retainer.
