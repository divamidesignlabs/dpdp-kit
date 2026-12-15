# Control 43: Network Segmentation (data stores in private subnets, only the needed ports open between tiers)

**DPDP:** Rules r.6(1)(b); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks; NIST SP 800-41 (firewall policy)
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `networkLayout`, `dataInventory`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 25 TLS, 27 Data-flow map, 44 No public storage, 46 No SSH or RDP, 52 Infrastructure as code

## Requirement

What the law asks: "appropriate measures to control access to the computer resources" holding personal data
(r.6(1)(b)), as part of reasonable security safeguards (s.8(5)). The law names no network design; segmentation is
the standard way to limit who can reach a data store.
What the control means in the app: public traffic reaches only the load balancer or CDN; application servers and
data stores sit in private subnets; each tier accepts traffic only from the tier above, on the ports it needs.
Production and non-production are separate networks. The database side is DB-18 and DB-19.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Environment separation** — options: separate accounts or projects per environment / separate networks in one account. Default: separate accounts per environment, because one account's mistake cannot reach another.
- **D2 Outbound traffic** — options: open egress / egress through a NAT with an allow-list or egress proxy. Default: NAT for patching and APIs, with an allow-list for data-store subnets (policy).
- **D3 Service-to-service rules** — options: security groups only / security groups plus a service mesh policy. Default: security groups referencing each other, not CIDR ranges.

## Rules

- Only the load balancer, CDN or API gateway has a public address; application servers and data stores do not. (r.6(1)(b); policy)
- Data stores sit in private subnets with no route to the internet gateway. (r.6(1)(b); policy)
- Each security group allows only the source tier and ports it needs; no rule allows `0.0.0.0/0` or `::/0` inbound except on the public entry point's 443 (and 80 for redirect). (CIS)
- The default security group and default network allow nothing. (CIS)
- Production is separated from non-production per D1, with no peering that lets non-production reach production data. (r.6(1)(b); policy)
- Outbound traffic from data-store subnets is limited per D2. (policy)
- `networkLayout` documents subnets, tiers and allowed flows and matches `iacRepo`. (see 27)
- Rule changes go through `iacRepo` review (see 52). (policy)

## Implementation steps

1. Draw `networkLayout` for every account in `cloudAccounts`: public, application and data subnets per environment; mark the subnets that hold stores listed in `dataInventory`.
2. Move data stores and application servers into private subnets; put public entry behind a load balancer.
3. Replace CIDR-based rules with group-to-group rules; remove wide inbound rules.
4. Lock the default security group; check peering and transit routes between environments.
5. Run a scan for open inbound rules and public addresses; track findings in `findingTracker`.

## Deliverable

```hcl
resource "aws_security_group" "db" {
  name   = "db"
  vpc_id = aws_vpc.main.id
}
resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.app.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}
resource "aws_default_security_group" "locked" {
  vpc_id = aws_vpc.main.id
}
```

## Verify

- [ ] An inventory of public addresses shows only the entry points.
- [ ] Data-store subnets have no route to the internet gateway.
- [ ] A scan finds no inbound rule from `0.0.0.0/0` or `::/0` other than the entry point's web ports.
- [ ] The default security group in every network has no rules.
- [ ] From a non-production host, a connection to a production data store fails.
- [ ] Outbound from a data-store subnet to an arbitrary internet host fails.
- [ ] `networkLayout` matches the deployed networks.

## Evidence for audit

- `networkLayout` and the scan report for open rules and public addresses.
