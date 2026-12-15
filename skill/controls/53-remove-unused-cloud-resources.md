# Control 53: Remove Unused Cloud Resources (no forgotten snapshots, volumes or buckets holding personal data)

**DPDP:** Act s.8(7); Rules r.6(1)(g), r.8(3). See `../reference/dpdp-law.md`
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `cloudAccounts`, `iacRepo`, `dataInventory`, `retentionSchedule`, `legalHoldRegister`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 17 Delete pipeline, 27 Data-flow map, 28 No real data outside production, 52 Infrastructure as code

## Requirement

What the law asks: erase personal data when the purpose is no longer served (s.8(7)), but keep it, and its logs, for
at least one year from processing (r.8(3)); keep safeguards effective (r.6(1)(g)). Forgotten snapshots, detached
volumes and old buckets are copies nobody erases and nobody protects.
What the control means in the app: every storage resource has an owner and a retention class; unowned and unused
resources are found on a schedule; those holding personal data are deleted only through 17's rules (the one-year
minimum and holds), and the rest are deleted.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Scan frequency** — options: weekly / monthly. Default: monthly (policy).
- **D2 Unused threshold** — options: 30 days / 90 days unattached or not read. Default: 30 days for volumes, 90 days for buckets and snapshots outside a backup plan (policy).
- **D3 Required tags** — options: owner only / owner, data class and retention class. Default: owner, data class and retention class.

## Rules

- Every storage resource carries the D3 tags; untagged resources are findings. (r.6(1)(g); policy)
- A scan per D1 lists unattached volumes, snapshots outside a backup plan, empty buckets, buckets not read in that period, and resources not in `iacRepo`. (r.6(1)(g); policy)
- A resource that may hold personal data is deleted only after 17 confirms that the r.8(3) minimum has passed and no `legalHoldRegister` entry applies. (r.8(3); see 17)
- Once those checks pass, the resource is deleted rather than kept "just in case". (s.8(7))
- Resources with no personal data and past D2 are deleted after the owner is told. (policy)
- Each deletion is recorded with what, why and who in `findingTracker`. (policy)
- Every store kept is listed in `dataInventory`. (see 27)

## Implementation steps

1. Add the D3 tags to resources through `iacRepo`; tag-policy enforcement for new ones.
2. Write the scan for every account in `cloudAccounts`.
3. Route personal-data candidates to 17's checks against `retentionSchedule` and `legalHoldRegister`.
4. Delete approved resources; record each one.

## Deliverable

```markdown
# Unused resource scan <date>
| Resource | Type | Owner | Data class | Unused since | r.8(3) minimum passed | Hold | Action |
|---|---|---|---|---|---|---|---|
| snap-0abc | snapshot | team-a | profiles | <date> | yes (<date>) | none | deleted <date> |
| vol-0def | volume | none | unknown | <date> | check | check | owner asked, review <date> |
```

## Verify

- [ ] A tag report shows every storage resource with owner, data class and retention class.
- [ ] The last scan is within D1 and lists every unattached volume and unplanned snapshot.
- [ ] A test snapshot with personal data under a hold is not deleted.
- [ ] A test snapshot past the minimum with no hold is deleted after the scan.
- [ ] Every deletion has a record with reason and approver.
- [ ] Every remaining store appears in `dataInventory`.

## Evidence for audit

- The last scan report and the deletion records.
- The tag policy and its compliance report.
