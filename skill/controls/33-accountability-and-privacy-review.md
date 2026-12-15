# Control 33: Accountability and Privacy Review (know who is responsible, review new features, prove it on demand)

**DPDP:** Act s.2(i), s.2(k), s.6(10), s.8(1), s.8(2), s.8(4), s.28; Rules r.6(1)(f), r.6(1)(g). See `../reference/dpdp-law.md`; s.28 is summarised in `../reference/dpdp-act-and-rules.md`
**Type:** Process
**Applies when:** Always
**Bindings:** `accountabilityRecord`, `recipientRegister`, `privacyReviewRecord`, `dataInventory`, `purposeRegister`, `securityPolicy`, `evidencePackExporter`, `consentStore`, `noticeRegistry`, `requestRegister`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 04 Purpose restriction, 17 Delete pipeline, 21 Secure SDLC, 27 Data-flow map, 35 Significant Data Fiduciary

## Requirement

What the law asks: the Data Fiduciary decides the purpose and means (s.2(i)) and is responsible for processing done
on its behalf by Data Processors (s.2(k), s.8(1)), which it may engage "only under a valid contract" (s.8(2)) with
security clauses (r.6(1)(f)). It takes "appropriate technical and organisational measures" (s.8(4), r.6(1)(g)) and
must prove that notice was given and consent obtained (s.6(10)). The Board may inspect data, books and registers
(s.28). Outside a Significant Data Fiduciary (see 35), the law names no DPIA; a privacy review is how a team shows
s.8(4) measures were thought through.
What the control means in the app: each project has a written record of who is fiduciary and who are processors.
Sub-processors are approved. Every change that adds personal data, a purpose, a store or a recipient gets a short
privacy review before merge. A written security policy maps each r.6(1) safeguard to the control that meets it, and
one command exports the evidence an auditor or the Board will ask for.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Roles** — options: client is fiduciary, delivery team is processor / joint fiduciaries / delivery team is fiduciary. Default: client is fiduciary and the delivery team is processor, because the client decides purpose and means; confirm against the contract. `TBD — legal owner`.
- **D2 Sub-processor approval** — options: prior written approval for each / general approval with notice and a right to object. Default: prior written approval for each, because the fiduciary carries the liability (s.8(1)).
- **D3 Review trigger** — options: every change touching personal data / a new field, data class, purpose, store, recipient or transfer. Default: the second, because those are the changes that alter the inventory.
- **D4 Review approver** — options: tech lead / DPO or privacy owner. Default: the tech lead writes it and the DPO or privacy owner approves.
- **D5 Security policy basis** — options: ISO/IEC 27001 Annex A / a short policy mapped to r.6(1)(a)–(g). Default: the short mapped policy, with an ISO 27001 cross-reference if the client is certified.
- **D6 Evidence pack format** — options: zip with manifest / read-only folder per audit date. Default: zip with a manifest and checksums.

## Rules

- `accountabilityRecord` names the Data Fiduciary, every Data Processor and any joint fiduciary for the project, each with a contract reference. (s.2(i), s.2(k), s.8(1))
- No personal data goes to a processor before its contract with security clauses is recorded in `recipientRegister` (see 27). (s.8(2), r.6(1)(f))
- A sub-processor is used only after approval per D2, recorded with date and approver, and is bound by the same security terms. (s.8(1); policy)
- A change that meets the D3 trigger has an approved `privacyReviewRecord` before merge: data classes, purpose and ground, why each field is needed, recipients, transfers, retention class, children, risks and mitigations. (s.8(4); policy)
- The same change updates `dataInventory` and `purposeRegister`, or the review records why not. (see 27)
- `securityPolicy` is written, maps each of r.6(1)(a)–(g) to the control or setting that meets it, names an owner and is reviewed at least yearly. (r.6(1)(g); policy)
- `evidencePackExporter` produces a dated pack on demand: inventory, purposes, notice versions from `noticeRegistry`, a consent summary from `consentStore`, rights requests from `requestRegister`, retention schedule, log-retention proof, recipient register with contracts, security policy and the latest test reports. (s.6(10), s.28; policy)
- The pack holds no raw personal data beyond a named sample the auditor asked for. (r.6(1)(a); policy)
- Risks a review leaves open go to `findingTracker` with an owner and due date. (policy)

## Implementation steps

1. Fill `accountabilityRecord` (default `docs/dpdp/accountability.yaml`) from the contracts, per D1.
2. Add approver and date to every sub-processor row in `recipientRegister`.
3. Add the privacy-review section to the PR template (see 21) and keep reviews under `docs/dpdp/reviews/`.
4. Write `securityPolicy`, mapping r.6(1)(a)–(g) to controls 05–29 and the DB controls.
5. Script `evidencePackExporter`; run it once and keep the manifest.

## Deliverable

```yaml
# docs/dpdp/accountability.yaml
project: <name>
fiduciary: { name: <client legal name>, contract: <ref> }
jointFiduciaries: []
processors:
  - { name: <delivery team>, role: build-and-operate, contract: <ref>, securityClauses: true }
  - { name: <cloud provider>, role: hosting, contract: <ref>, approvedBy: <name>, approvedOn: <date> }
reviewedOn: <date>
```

```markdown
# Privacy review: <change> (<PR link>)
Data classes added or changed: | Purpose and ground (04): | Why each field is needed (05):
Recipients or transfers (27): | Retention class (17): | Children or guardians (32):
Risks and mitigations: | Decision: approved / changes needed — <approver>, <date>
```

## Verify

- [ ] `accountability.yaml` names the fiduciary and every processor in `recipientRegister`, each with a contract reference.
- [ ] For one processor, the contract has security clauses and is dated before its first data flow.
- [ ] Every sub-processor row has an approver and a date.
- [ ] Five merged PRs that added a field or recipient each link an approved privacy review.
- [ ] Those PRs changed `dataInventory` or `purposeRegister`, or the review says why not.
- [ ] `securityPolicy` covers each of r.6(1)(a)–(g) and its review date is within 12 months.
- [ ] Running the exporter gives every listed item, a manifest with checksums and no raw personal data beyond the sample.
- [ ] Each open review risk has a tracker entry with an owner.

## Evidence for audit

- `accountability.yaml` and the sub-processor approvals.
- Sample privacy reviews linked from merged PRs.
- The security policy with its review date, and the last evidence pack manifest.
