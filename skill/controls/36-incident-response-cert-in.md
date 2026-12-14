# Control 36: Incident Response and CERT-In Reporting (report within 6 hours, keep the evidence, practise)

**DPDP:** Act s.2(u), s.8(1), s.8(5), s.8(6); Rules r.6(1)(f), r.7(2)(b). See `../reference/dpdp-law.md`
**Also:** CERT-In Directions, 28 April 2022 (IT Act s.70B)
**Type:** Process
**Applies when:** Always. The CERT-In rules apply where the organisation is covered by the CERT-In Directions (almost every Indian body corporate).
**Bindings:** `incidentRunbook`, `incidentRegister`, `certInContact`, `recipientRegister`, `forensicPartner`, `drillRecord`, `clockSource`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 15 Log retention, 16 SIEM and alerts, 27 Data-flow map, 30 Breach notice, 40 Insurance, 41 Other sectors

## Requirement

What the law asks: a personal data breach is any unauthorised processing or loss of confidentiality, integrity or
availability (s.2(u)). The fiduciary tells the Board and each affected person (s.8(6), r.7; see 30). The Board's
72-hour report includes the facts, causes and "findings regarding the person who caused" the breach (r.7(2)(b)), so
evidence must survive. Processors are bound by security clauses (r.6(1)(f)) and the fiduciary answers for them
(s.8(1)). Separately, the CERT-In Directions require reportable cyber incidents to reach CERT-In within 6 hours of
noticing them, and a designated point of contact.
What the control means in the app: one runbook runs the reporting tracks in parallel (CERT-In 6 hours, Board and
users per 30, a sector regulator per 40 or 41); processors must tell the fiduciary fast; logs and images are
preserved before cleanup; a forensic partner is ready; the team practises once a year.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 CERT-In point of contact** — options: client security lead / delivery team lead. Default: the client's security lead with a named deputy, because the fiduciary reports.
- **D2 Processor notice window** — options: 6 hours / 24 hours. Default: 6 hours from awareness, so the fiduciary can meet its own CERT-In clock (policy).
- **D3 Forensic partner** — options: retainer with an external firm / in-house team. Default: an external retainer, CERT-In empanelled if a regulator or contract asks.
- **D4 Drill frequency** — options: yearly / twice a year. Default: yearly and after a major architecture change.
- **D5 Severity scale** — options: three levels / four levels. Default: three (personal data affected / service affected / suspected only), because each maps to a reporting decision.

## Rules

- `incidentRunbook` defines roles, the D5 severity scale, the "is this a personal data breach" test (including loss of availability), and each reporting track with its deadline. (s.2(u), s.8(6))
- The clock starts when anyone in the team or a processor notices the incident; that time, from `clockSource`, is the first entry in `incidentRegister`. (CERT-In)
- A reportable incident reaches CERT-In within 6 hours of noticing it, through the channel and format CERT-In publishes; the send time is recorded. (CERT-In)
- A point of contact for CERT-In is designated and current in `certInContact`. (CERT-In)
- Board reports and user notices follow 30; the runbook links to them and does not restate them. (see 30)
- Every processor contract in `recipientRegister` requires notice to the fiduciary within the D2 window, the facts known so far, and cooperation with the investigation. (s.8(6), r.6(1)(f); policy)
- On a suspected breach, logs, snapshots and access records of the affected systems are put on hold before any cleanup or rebuild, and their hashes recorded. (r.7(2)(b); policy)
- The hold blocks log expiry until the incident is closed; retention otherwise follows 15. (see 15)
- A `forensicPartner` is under contract or named before any incident, and its contact route was tested within the last year. (r.7(2)(b); policy)
- Alerts from 16 that meet the D5 scale page the incident lead through `alertSink`. (see 16)
- A tabletop drill covering every track runs at the D4 frequency; it is recorded in `drillRecord` and its gaps go to `findingTracker`. (policy)

## Implementation steps

1. Write `incidentRunbook` (default `docs/dpdp/incident-runbook.md`) from the Deliverable.
2. Register the D1 contact with CERT-In; record it in `certInContact`.
3. Add the D2 clause to every processor row in `recipientRegister`; list contracts still missing it.
4. Add an evidence-hold step and script (snapshot, export logs, hash) to the runbook.
5. Sign the D3 forensic retainer; run the first drill and record it.

## Deliverable

```markdown
# Incident runbook
Roles: incident lead | CERT-In contact (D1) | DPO (Board, users: see 30) | sector contact (40/41) | scribe
Clock: T0 = first noticed (incidentRegister, clockSource time)
| Track | Deadline | Owner | Template |
|---|---|---|---|
| CERT-In | T0 + 6 h | CERT-In contact | CERT-In incident form |
| Board, first intimation | without delay | DPO | see 30 |
| Users | without delay | DPO | see 30 |
| Board, detailed report | T0 + 72 h | DPO | see 30 |
| Sector regulator | per 40/41 | sector contact | per instrument |
Evidence hold: snapshot <systems>, export logs <range>, record SHA-256, owner, time
Forensic partner: <firm, contact, retainer ref>  ·  Last drill: <date>
```

## Verify

- [ ] The runbook has every track with an owner and deadline, and treats loss of availability as a breach.
- [ ] A test incident's first register entry carries a `clockSource` time.
- [ ] The last drill or real incident shows the CERT-In report sent within 6 hours of T0.
- [ ] `certInContact` names a person and deputy, updated within 12 months.
- [ ] Every processor in `recipientRegister` has the D2 notice clause, or a ticket to add it.
- [ ] The evidence-hold script runs in a drill and produces hashes before any cleanup step.
- [ ] Log expiry is suspended for systems under an incident hold.
- [ ] The forensic retainer is current and its contact route was tested within 12 months.
- [ ] A drill record exists within the D4 period and its gaps have tickets.

## Evidence for audit

- The runbook, the CERT-In contact registration and the forensic retainer.
- Incident register entries with T0 and the CERT-In send time.
- Drill records and the processor contract clause list.
