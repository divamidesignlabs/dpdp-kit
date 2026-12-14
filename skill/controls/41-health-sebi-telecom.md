# Control 41: Health, Securities and Telecom Sector Rules (sector consent, retention and localisation beside DPDP)

**DPDP:** Act s.8(7), s.12(3), s.16(2), s.38(1); Rules r.8(3), r.15. See `../reference/dpdp-law.md`; sector overlap is summarised in `../reference/dpdp-act-and-rules.md`
**Also:** sector law, for example the Health Data Management Policy and ABDM consent artefacts (health), SEBI regulations and circulars (securities intermediaries), licence conditions under telecom law (telecom). Record the exact instruments per project.
**Type:** Process
**Applies when:** the client is in health, securities markets (SEBI-regulated) or telecom, or the product processes data for such a client
**Bindings:** `sectorRuleRegister`, `consentStore`, `purposeRegister`, `retentionSchedule`, `legalHoldRegister`, `dataInventory`, `recipientRegister`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 02 Consent, 04 Purpose restriction, 17 Delete pipeline, 27 Data-flow map, 36 Incident response, 40 Insurance

## Requirement

What the law asks: DPDP adds to other laws (s.38(1)). Erasure yields to retention a law requires (s.8(7), s.12(3)),
and a law with stricter transfer rules still applies (s.16(2)). Sector rules add their own duties: health records
exchanged through ABDM use its consent artefacts; SEBI-regulated entities have record-keeping, outsourcing and cyber
security duties; telecom licences restrict where some subscriber data may be held. The exact periods and locations
come from the instruments, not from this kit.
What the control means in the app: each sector duty is written down with its source and mapped to the kit
mechanism that meets it: consent records (02), purposes (04), retention and holds (17), locations (27) and incident
reporting (36).

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Sector and instruments** — options: health / securities / telecom / more than one. Default: none assumed; the compliance owner names each instrument and version. `TBD — compliance owner`.
- **D2 Health consent artefacts** — options: ABDM consent flow / own consent records only. Default: the ABDM flow wherever records are exchanged through ABDM, because that exchange runs on its own artefacts.
- **D3 Localisation** — options: keep restricted classes in India / per 27's default. Default: no copy outside India for classes a sector rule restricts; others per 27.
- **D4 Review cycle** — options: yearly / on each instrument change. Default: both.

## Rules

- `sectorRuleRegister` lists each sector instrument, its version, the duties it adds (consent, retention, localisation, security, reporting) and the control that meets each. (s.38(1); sector rules)
- Sector consent artefacts are captured as the sector requires and linked to the DPDP consent record in `consentStore` (see 02). (sector rules)
- Uses a sector rule forbids or limits are blocked or limited in `purposeRegister` (see 04). (sector rules)
- Sector retention periods are in `retentionSchedule` as retention required by law, with the instrument cited; erasure follows them (see 17). (s.8(7), s.12(3); sector rules)
- Holds a sector authority requires go to `legalHoldRegister` per data class (see 17). (sector rules)
- Data classes a sector rule keeps in India are marked in `dataInventory`, and no store or recipient in `recipientRegister` outside India holds them (see 27). (s.16(2); sector rules)
- Incident reports to a sector regulator are a track in the incident runbook (see 36). (sector rules)
- The register is reviewed per D4. (policy)
- Gaps go to `findingTracker`. (policy)

## Implementation steps

1. With the compliance owner, list the instruments (D1) in `sectorRuleRegister`; if 40 also applies, use the same file.
2. Map each duty to a control; add consent-artefact handling (02), purpose limits (04) and retention or holds (17).
3. Mark restricted classes in `dataInventory`; check regions and recipients (27).
4. Add any sector reporting track to the incident runbook (36); track gaps.

## Deliverable

```yaml
# docs/dpdp/sector-rules.yaml
sector: <health | securities | telecom>
instruments:
  - name: <instrument>
    version: <date / circular ref>
    duties:
      - { duty: <consent artefact>, control: 02 }
      - { duty: <records kept N years>, control: 17, period: TBD }
      - { duty: <data held in India>, control: 27, classes: [<class>] }
      - { duty: <report incidents to regulator>, control: 36, deadline: TBD }
reviewedOn: <date>
```

## Verify

- [ ] Each instrument has a version, and each duty maps to a control or owner.
- [ ] A test health record exchange stores the sector artefact and links the DPDP consent record.
- [ ] A forbidden use is refused by the purpose check.
- [ ] Sector periods appear in `retentionSchedule` with the instrument cited; a test erasure request keeps those classes.
- [ ] Sector holds exist per data class.
- [ ] No restricted class has a store or recipient outside India.
- [ ] The incident runbook has each sector reporting track.
- [ ] The register's review date is within the D4 cycle.

## Evidence for audit

- `sector-rules.yaml` with the instrument list and duty mapping.
- The inventory extract for restricted classes, the retention settings and the runbook tracks.
