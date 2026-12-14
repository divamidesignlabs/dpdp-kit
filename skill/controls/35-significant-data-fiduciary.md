# Control 35: Significant Data Fiduciary Duties (the extra duties once the government notifies the client)

**DPDP:** Act s.10(2); Rules r.13(1)–(4). See `../reference/dpdp-law.md`; s.10 and r.13 are summarised in `../reference/dpdp-act-and-rules.md`
**Type:** Process
**Applies when:** the client is notified as a Significant Data Fiduciary under s.10(1) (34 tracks this)
**Bindings:** `sdfRecord`, `dpiaReport`, `dataAuditReport`, `algorithmReview`, `dataInventory`, `recipientRegister`, `contactSource`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 20 Contact details, 27 Data-flow map, 31 Rights and grievance desk, 33 Accountability, 34 Regulator tracking

## Requirement

What the law asks: a Significant Data Fiduciary appoints a Data Protection Officer who is based in India,
responsible to its board of directors and the point of contact for grievances (s.10(2)(a)); appoints an independent
data auditor (s.10(2)(b)); and carries out periodic Data Protection Impact Assessments and audits (s.10(2)(c)).
r.13 makes these yearly from notification, with significant observations reported to the Data Protection Board
(r.13(1)–(2)); requires due diligence that its technical measures, including algorithmic software, are not likely
to put Data Principals' rights at risk (r.13(3)); and keeps personal data the government specifies, with its
traffic data, inside India (r.13(4)). The penalty for breaching s.10 is up to ₹150 crore.
What the control means in the app: once notified, the client has a named DPO in India, a yearly DPIA and audit by
an independent auditor, a review of every algorithmic system, and (when categories are specified) no copy of those
data classes outside India.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Auditor** — options: external firm / internal audit independent of the project. Default: an external firm with no build role on the project, because s.10(2)(b) asks for independence. `TBD — legal owner`.
- **D2 DPIA method** — options: ISO/IEC 29134 / own template. Default: ISO/IEC 29134 structure, because auditors know it.
- **D3 What counts as algorithmic** — options: automated decisions only / any ranking, recommendation, scoring, moderation or automated decision using personal data. Default: the wider list (policy).
- **D4 Localisation scope** — options: none until specified / the specified categories. Default: none until the government specifies categories, then exactly those. `TBD — legal owner`.
- **D5 Who reports to the Board** — options: DPO / compliance head. Default: the DPO.

## Rules

- `sdfRecord` holds the notification reference and date, the DPO's name, India location and reporting line to the board of directors, and the auditor's appointment. (s.10(2)(a), s.10(2)(b))
- The DPO is the published contact and the grievance point of contact: `contactSource` returns the DPO (see 20). (s.10(2)(a))
- A DPIA covering every processing in `dataInventory` is completed within 12 months of notification and every 12 months after: description, purpose, risks to rights, and mitigations. (s.10(2)(c), r.13(1))
- An independent data audit by the D1 auditor runs on the same cycle and its report is kept in `dataAuditReport`. (s.10(2)(b), r.13(1))
- Significant observations from the DPIA and the audit are reported to the Data Protection Board; the report and its date are recorded. (r.13(2))
- Every algorithmic system (D3) has an `algorithmReview` before launch and yearly: data used, risks to rights, tests run, result. (r.13(3))
- Once categories are specified, those data and their traffic data stay in India: their `dataInventory` regions and `recipientRegister` countries show no copy outside India. (r.13(4))
- Findings from the DPIA, audit and reviews go to `findingTracker` with owners and due dates. (policy)

## Implementation steps

1. On notification (from 34), create `sdfRecord`; appoint the DPO and auditor.
2. Point `contactSource` at the DPO (20) and update published contact pages.
3. Build the processing list for the DPIA from `dataInventory`; write `dpiaReport` per D2.
4. List algorithmic systems per D3; write an `algorithmReview` for each.
5. When categories are specified, tag them in `dataInventory` and move or block any copy outside India.
6. Commission the audit; file significant observations with the Board; track findings.

## Deliverable

```yaml
# docs/dpdp/sdf.yaml
notification: { ref: <S.O. number>, date: <date> }
dpo: { name: <name>, location: <city, India>, reportsTo: board of directors }
auditor: { firm: <name>, appointedOn: <date>, independent: true }
cycle: { dpiaDue: <date>, auditDue: <date>, boardReportFiledOn: <date> }
localisedClasses: []            # filled once the government specifies categories (D4)
```

```markdown
# DPIA <year>: <processing>
Description and purpose | Data classes and volume | Risks to rights | Mitigations | Residual risk | Owner
```

## Verify

- [ ] `sdf.yaml` has a DPO in India reporting to the board and an independent auditor with an appointment date.
- [ ] The published contact and the grievance contact equal the DPO.
- [ ] The latest DPIA is dated within 12 months and covers every processing in `dataInventory`.
- [ ] The latest audit report is dated within 12 months and names the D1 auditor.
- [ ] A filed Board report of significant observations exists for the last cycle.
- [ ] Every D3 system has a review dated within 12 months.
- [ ] No localised class has a store or recipient outside India.
- [ ] Each DPIA and audit finding has a tracker entry with an owner.

## Evidence for audit

- `sdf.yaml`, the DPO appointment and the auditor's engagement letter.
- The DPIA, audit report and Board filing for each cycle.
- Algorithm reviews, and the inventory extract showing localised classes in India.
