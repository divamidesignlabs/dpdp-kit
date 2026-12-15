# Control 56: High Availability Across Zones (production keeps serving when one zone fails)

**DPDP:** Rules r.6(1)(d); Act s.2(u), s.8(5). See `../reference/dpdp-law.md`
**Type:** Infra
**Applies when:** the product runs in production on cloud infrastructure the team or the client controls
**Bindings:** `haTopology`, `iacRepo`, `cloudAccounts`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 36 Incident response, 43 Network segmentation, 52 Infrastructure as code

## Requirement

What the law asks: "appropriate measures for continued processing of such personal data in the event of
confidentiality, integrity or availability of such personal data being compromised", for example through backups
(r.6(1)(d)). Loss of availability is itself a personal data breach (s.2(u)). Backups, restore tests and the DR plan
are DB-02, DB-14 and DB-25; this control keeps the service running through the common case of a zone failure.
What the control means in the app: every production tier runs in at least two availability zones, data stores
replicate across zones, and a zone failure is tested.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Targets** — options: the team sets RTO and RPO per service / one target for the product. Default: per service. `TBD — owner`.
- **D2 Zones** — options: two / three. Default: at least two for every tier; three for clusters that need a quorum.
- **D3 Failover test** — options: yearly / twice a year. Default: yearly and after major architecture changes (policy).

## Rules

- `haTopology` lists each production tier, its zones, its D1 targets and how it fails over. (r.6(1)(d); policy)
- Load balancers, application tiers and clusters span at least two zones per D2. (r.6(1)(d); policy)
- Databases and stateful stores replicate synchronously across zones, with automatic failover where the service offers it. (r.6(1)(d); policy)
- Capacity in the remaining zones can carry the load if one zone fails. (r.6(1)(d); policy)
- Health checks remove unhealthy instances and alert through `alertSink`. (r.6(1)(d); policy)
- A zone-failure test runs per D3; results against D1 are recorded and gaps go to `findingTracker`. (r.6(1)(d); policy)
- Losing a zone in a way that stops access to personal data follows the incident runbook (see 36). (s.2(u); see 36)

## Implementation steps

1. Write `haTopology` from the current deployment in `cloudAccounts`; set D1 targets.
2. Spread subnets, autoscaling groups and node pools across zones in `iacRepo`.
3. Turn on multi-zone replication for databases and caches.
4. Size for one-zone loss; add health checks and alerts.
5. Run the failover test; record results.

## Deliverable

```hcl
resource "aws_db_instance" "main" {
  identifier = "app-db"
  multi_az   = true
}
resource "aws_autoscaling_group" "app" {
  name                = "app"
  vpc_zone_identifier = [aws_subnet.app_a.id, aws_subnet.app_b.id]
  min_size            = 2
  max_size            = 6
}
```

## Verify

- [ ] `haTopology` covers every production tier with zones and D1 targets.
- [ ] Each load balancer, application group and cluster spans at least two zones.
- [ ] Each production database shows multi-zone replication with failover.
- [ ] Load tests show the remaining zones carry peak load with one zone removed.
- [ ] Stopping an instance removes it from service and raises an alert.
- [ ] The last zone-failure test is within D3 and met D1, or its gaps are tracked.

## Evidence for audit

- `haTopology` and the infrastructure code for multi-zone settings.
- The last failover test report.
