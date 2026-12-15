# Control 48: Cloud Audit Trail and Network Logs (record every cloud API call and network flow, in every region)

**DPDP:** Rules r.6(1)(c), r.6(1)(e); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CERT-In Directions 2022 (log retention in India); CIS cloud foundations benchmarks
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `cloudAuditTrail`, `dataInventory`, `retentionSchedule`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 13 Audit logs, 15 Log retention, 16 SIEM and alerts, 46 No SSH or RDP, 49 Cloud threat detection

## Requirement

What the law asks: "visibility on the accessing of such personal data, through appropriate logs, monitoring and
review" (r.6(1)(c)), with those logs kept for one year (r.6(1)(e)). Application audit logs are 13; this control
covers the cloud layer: who changed what in the cloud, and which network flows reached data stores.
What the control means in the app: cloud API activity is logged in every account and region, including data-access
events on stores with personal data; network flows, WAF and load-balancer logs are on; all of them land in a
protected central store and follow 15's retention.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Data events** — options: management events only / plus data-access events on personal-data stores. Default: plus data-access events on stores listed in `dataInventory`, because r.6(1)(c) asks for visibility of access.
- **D2 Central log account** — options: same account / a separate log account with write-only delivery. Default: a separate log account, so an attacker in production cannot delete the trail.
- **D3 Flow log scope** — options: rejected traffic only / all traffic. Default: all traffic for networks holding data stores (policy).

## Rules

- A cloud audit trail covers every account and every region, including global services, in `cloudAuditTrail`. (r.6(1)(c); CIS)
- Data-access events are logged for personal-data stores per D1. (r.6(1)(c); policy)
- Network flow logs, WAF logs and load-balancer access logs are on per D3. (r.6(1)(c); policy)
- Logs are delivered to the D2 store, encrypted, with integrity validation on, and no production role can delete them. (r.6(1)(c); policy)
- Retention follows 15 (at least one year; 180 days in India where CERT-In applies), recorded in `retentionSchedule`. (see 15)
- Logs are shipped to the SIEM and alerts follow 16. (see 16)
- Turning off or changing the trail raises an alert through `alertSink`. (r.6(1)(c); CIS)

## Implementation steps

1. Create the D2 log account and bucket with write-only delivery and object lock or equivalent.
2. Create an organisation-wide, multi-region trail with log-file validation covering every account in `cloudAccounts`.
3. Add data events for personal-data stores.
4. Turn on flow, WAF and load-balancer logs in `iacRepo`.
5. Set retention per 15; connect to the SIEM per 16; add the trail-change alert; track gaps in `findingTracker`.

## Deliverable

```hcl
resource "aws_cloudtrail" "org" {
  name                          = "org-trail"
  s3_bucket_name                = "<log-account-bucket>"
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
}
resource "aws_flow_log" "data_vpc" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = "<log-account-bucket-arn>"
}
```

## Verify

- [ ] The trail status shows logging on, multi-region and organisation-wide.
- [ ] Reading a test object in a personal-data bucket appears as a data event.
- [ ] Flow, WAF and load-balancer logs arrive for the data network.
- [ ] A production admin role cannot delete or overwrite delivered logs; integrity validation passes.
- [ ] Retention on the log store matches `retentionSchedule` and 15.
- [ ] Trail events reach the SIEM.
- [ ] Stopping the trail in a test account raises an alert.

## Evidence for audit

- The trail configuration and a validation report.
- Log-store retention and delete-protection settings, and a sample data-access event.
