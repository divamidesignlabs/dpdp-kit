# Control 38: Consent Manager Operator (registration and First Schedule duties when the product is a Consent Manager)

**DPDP:** Act s.2(g), s.6(7)–(9); Rules r.4, First Schedule. See `../reference/dpdp-law.md`; the First Schedule is summarised in `../reference/dpdp-act-and-rules.md`
**Type:** Process
**Applies when:** the product is, or will register as, a Consent Manager. A product that only integrates a Consent Manager uses 02.
**Bindings:** `cmRegistration`, `consentStore`, `dataSharingChannel`, `retentionSchedule`, `recipientRegister`, `auditRecorder`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 02 Consent, 03 Withdrawal, 13 Audit logs, 17 Delete pipeline, 26 Secrets, 27 Data-flow map

## Requirement

What the law asks: a Consent Manager is registered with the Board and lets Data Principals give, manage, review and
withdraw consent through an accessible, transparent, interoperable platform (s.2(g), s.6(7)–(9)). It is accountable
to the Data Principal. Registration under r.4 has been open since November 2026. The First Schedule sets the
conditions (an Indian company, net worth of at least ₹2 crore, conflict-of-interest safeguards, an independently
certified platform) and the duties: data shared through it is not readable by it; it records consents given, denied
or withdrawn, notices and sharing; gives the person access and a machine-readable export; keeps records at least 7
years; does not subcontract its obligations; publishes its ownership; is audited; and changes control only with the
Board's approval.
What the control means in the app: the product does not act as a Consent Manager before registration; it relays
consent and pointers, never readable personal data; it keeps a complete, append-only record for at least 7 years;
and the person can see and export it.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Record period** — options: 7 years / longer by agreement or another law. Default: 7 years. `TBD — legal owner`.
- **D2 Sharing design** — options: pointer only (data flows fiduciary to fiduciary) / relay of encrypted payloads. Default: pointer only, because the Consent Manager then never holds the data; a relay holds no key.
- **D3 Audit cycle** — options: yearly / as the Board directs. Default: yearly until the Board sets one. `TBD — legal owner`.
- **D4 Export format** — options: JSON / CSV. Default: JSON with a published schema.

## Rules

- `cmRegistration` records the Board registration number, date and accepted conditions; no Consent Manager function goes live before it. (s.6(9), r.4)
- Evidence of the company conditions (Indian company, net worth of at least ₹2 crore, conflict-of-interest safeguards, platform certification) is kept in `cmRegistration` and re-checked yearly. (r.4, First Schedule)
- Personal data passing through `dataSharingChannel` cannot be read by the Consent Manager: it carries pointers or encrypted payloads, and the platform holds no decryption key. (r.4, First Schedule)
- Every consent given, denied or withdrawn, every notice shown and every sharing event is an append-only row in `consentStore`. (r.4, First Schedule)
- The Data Principal can view her full record and download it in the D4 format. (r.4, First Schedule)
- Records are kept at least 7 years, or per D1, in `retentionSchedule`; 17 does not erase them earlier. (r.4, First Schedule)
- Consent Manager obligations are not subcontracted; vendors in `recipientRegister` only host or run infrastructure under its control. Whether a given vendor counts is `TBD — legal owner`. (r.4, First Schedule)
- Shareholding and control above the First Schedule threshold are published on the website. (r.4, First Schedule)
- No change of control happens without the Board's prior approval. (r.4, First Schedule)
- Audits run per D3; findings go to `findingTracker`. (r.4, First Schedule)
- Each record write is audited by `auditRecorder` with the canonical fields. (see 13)

## Implementation steps

1. Build `cmRegistration` (default `docs/dpdp/consent-manager.yaml`) with the registration and condition evidence.
2. Design `dataSharingChannel` per D2; keep keys only with the fiduciaries (see 26).
3. Make `consentStore` append-only for the record types above; add the person's view and export.
4. Set the record period in `retentionSchedule`; exclude these records from 17's earlier erasure.
5. Publish ownership; add the change-of-control check to the company process; schedule the audit.

## Deliverable

```yaml
# docs/dpdp/consent-manager.yaml
registration: { boardRef: <number>, date: <date>, status: active }
conditions:
  indianCompany: { cin: <number> }
  netWorth: { amountInr: <amount>, certifiedOn: <date> }     # at least ₹2 crore
  conflictSafeguards: <articles clause ref>
  platformCertification: { by: <certifier>, on: <date> }
recordPeriodYears: 7          # D1
sharing: pointer-only         # D2
lastAudit: { by: <auditor>, on: <date>, findings: <tracker ref> }
ownershipPublishedAt: <URL>
```

## Verify

- [ ] `consent-manager.yaml` has a Board registration dated before go-live.
- [ ] Condition evidence is present and re-checked within 12 months.
- [ ] Inspect a sharing event: the platform stored a pointer or ciphertext, and no platform key decrypts it.
- [ ] Give, deny and withdraw a test consent: three append-only rows; an update or delete on them is refused.
- [ ] A test user can view and export her record in the D4 format.
- [ ] `retentionSchedule` shows at least 7 years, and an erasure run leaves these records.
- [ ] No vendor in `recipientRegister` performs a Consent Manager function.
- [ ] The ownership page is live.
- [ ] The last audit is within the D3 cycle and its findings have tickets.

## Evidence for audit

- The registration and condition evidence.
- A sample person's record and export.
- The retention setting, the ownership page and the last audit report.
