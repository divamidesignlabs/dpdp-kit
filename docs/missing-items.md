# Missing skills (control files) in dpdp-kit

As of 2026-12-14, commit `4c85d36`.

PR #4 added `skill/master-checklist.md`: 203 DPDP items, each pointing to the control file (skill) that implements
it. The repo now has 84 control files: 01–56 for the application and DB-01–28 for the database. 38 product items had
no control file. 23 of them now have one (controls 33–41); the 15 cloud infrastructure items are done as controls 42–56 (see `docs/missing-items-2.md`).
The 17 ORG items (office IT, endpoints, people) are left out: the kit treats them as outside the product.

## Done: application and process items (23 items, 9 skills)

Added on 2026-12-14 as controls 33–41. The master checklist's Kit column now points to them.

| Skill | Items |
|---|---|
| `33-accountability-and-privacy-review.md` | ACC-01, ACC-04, ACC-05, ACC-06, ACC-07 |
| `34-exemptions-and-regulator-tracking.md` | ACC-08, ACC-12, ACC-14, ACC-15, ACC-16 |
| `35-significant-data-fiduciary.md` | ACC-09, ACC-10, ACC-11, XFR-05 |
| `36-incident-response-cert-in.md` | BRC-06, BRC-10, BRC-11, BRC-12 |
| `37-compliance-tests-in-ci.md` | SDL-07 |
| `38-consent-manager-operator.md` | CNS-15 |
| `39-aadhaar-handling.md` | SCT-04 |
| `40-insurance-irdai.md` | SCT-01 (also SCT-02 with 17) |
| `41-health-sebi-telecom.md` | SCT-05 |

## Done later: cloud infrastructure (15 items, controls 42–56)

### Cloud infrastructure (15 items, 15 skills)

| # | Item | Requirement (from the master checklist) | Level | Source | Applies when |
|---|---|---|---|---|---|
| 1 | INF-01 | Encryption at rest for all cloud storage (block, object, file, queues) with managed keys and rotation | MUST | r.6(1)(a) | All |
| 2 | INF-03 | Network segmentation: private subnets, security groups, network ACLs | MUST | r.6(1)(b) | All |
| 3 | INF-04 | Public access blocked on storage buckets and snapshots | MUST | r.6(1)(b) | All |
| 4 | INF-05 | SSO and MFA on all human cloud access (console and CLI), conditional policies, no root use | SHOULD | r.6(1)(b) | All |
| 5 | INF-06 | No inbound SSH or RDP; server access through a session manager with IAM and MFA, sessions logged | SHOULD | r.6(1)(b), r.6(1)(c) | All |
| 6 | INF-07 | Least-privilege IAM roles, no long-lived access keys, reviewed every month | MUST | r.6(1)(b) | All |
| 7 | INF-08 | Cloud audit trail in every region, VPC flow logs, WAF and load balancer logs enabled | MUST | r.6(1)(c) | All |
| 8 | INF-09 | Threat detection (for example GuardDuty, Security Hub, WAF managed rules); findings exported beyond the tool's own retention | SHOULD | r.6(1)(c), r.6(1)(e) | All |
| 9 | INF-10 | OS, images and Kubernetes patched; no end-of-life versions | SHOULD | r.6(1)(g) | All |
| 10 | INF-11 | CIS hardening baselines for hosts, containers and Kubernetes | SHOULD | r.6(1)(g) | All |
| 11 | INF-12 | Infrastructure as code, reviewed changes, drift detection | SHOULD | r.6(1)(g) | All |
| 12 | INF-13 | Unused snapshots, volumes and buckets deleted | SHOULD | s.8(7), r.6(1)(g) | All |
| 13 | INF-14 | Legacy auth disabled in the cloud (instance metadata v1, password SSH, basic auth) | SHOULD | r.6(1)(b) | All |
| 14 | INF-15 | Domain that sends user notices has SPF, DKIM and DMARC | SHOULD | r.7(1); policy | All |
| 15 | BCK-08 | High availability across zones for production | SHOULD | r.6(1)(d) | All |

INF-02 (TLS) is not listed: control 25 covers it.

## Summary

| Group | Items | Skills | Status |
|---|---|---|---|
| Application and process | 23 | 9 (controls 33–41) | Done |
| Cloud infrastructure | 15 | 15 (controls 42–56) | Done |
