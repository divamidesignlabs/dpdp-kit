# Control 49: Cloud Threat Detection (managed detection on, findings triaged and kept beyond the tool's own window)

**DPDP:** Rules r.6(1)(c), r.6(1)(e); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `cloudAccounts`, `threatDetector`, `iacRepo`, `alertSink`, `retentionSchedule`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 15 Log retention, 16 SIEM and alerts, 36 Incident response, 48 Cloud audit trail

## Requirement

What the law asks: logs, "monitoring and review" of access to personal data (r.6(1)(c)), with the records kept to
"detect, investigate and remediate" (r.6(1)(e)). Managed threat detection reads the cloud trail, flow and DNS logs
and flags compromise patterns that hand-written rules miss.
What the control means in the app: the cloud's threat detection and posture services are on in every account and
region; findings reach on-call by severity, are triaged to closure, and are exported so they outlive the tool's
short retention. Alert thresholds are owned by 16.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Services** — options: threat detection only / threat detection plus posture management plus WAF managed rules. Default: all three.
- **D2 Paging threshold** — options: high only / medium and high. Default: high pages on-call; medium goes to the next-day queue (policy).
- **D3 Triage time** — options: high within 24 hours / within 4 hours. Default: high within 4 hours, medium within 7 days (policy).

## Rules

- `threatDetector` is on in every account and region in use, managed centrally. (r.6(1)(c); policy)
- Posture checks and WAF managed rules are on per D1. (r.6(1)(c); CIS)
- Findings reach `alertSink` per D2 and are triaged per D3; each triage is recorded in `findingTracker`. (r.6(1)(c); policy)
- A finding that may involve personal data starts the incident runbook. (see 36)
- Findings are exported to the log store and kept for at least one year, recorded in `retentionSchedule` (see 15). (r.6(1)(e); see 15)
- Suppression rules are reviewed and each has an owner and reason. (policy)
- Disabling a detector raises an alert. (r.6(1)(c); policy)

## Implementation steps

1. Enable `threatDetector` with a delegated admin account for every account in `cloudAccounts`.
2. Enable posture management and WAF managed rules on public entry points, defined in `iacRepo`.
3. Route findings by severity to `alertSink`; create tracker items automatically.
4. Export findings to the log store; set retention per 15.
5. Review suppressions; add the detector-disabled alert.

## Deliverable

```hcl
resource "aws_guardduty_detector" "main" {
  enable = true
}
resource "aws_securityhub_account" "main" {}
resource "aws_cloudwatch_event_rule" "high_findings" {
  name = "guardduty-high"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", 7] }] }
  })
}
```

## Verify

- [ ] The detector shows enabled in every account and region in use.
- [ ] Posture management and WAF managed rules are on.
- [ ] A sample finding reaches on-call per D2 and has a tracker item.
- [ ] High findings from the last quarter were triaged within D3.
- [ ] Findings older than the tool's own retention are found in the log store.
- [ ] Every suppression rule has an owner and a reason.
- [ ] Disabling a detector in a test account raises an alert.

## Evidence for audit

- The detector status across accounts and the finding export settings.
- A quarter of triaged findings with times.
