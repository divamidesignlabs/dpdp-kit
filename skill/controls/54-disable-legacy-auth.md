# Control 54: Disable Legacy Authentication in the Cloud (instance metadata v2 only, no password SSH, no basic auth)

**DPDP:** Rules r.6(1)(b); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS benchmarks
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `hardeningBaseline`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 45 SSO and MFA for cloud, 46 No SSH or RDP, 47 Cloud IAM, 51 Hardening baselines

## Requirement

What the law asks: control of access to computer resources (r.6(1)(b)) as part of reasonable safeguards (s.8(5)).
Legacy methods (instance metadata v1, password SSH, HTTP basic auth on admin tools, legacy mail protocols) bypass MFA
or leak credentials through request forgery.
What the control means in the app: hosts require the session-token metadata service, SSH accepts no passwords,
admin endpoints and tools do not accept basic auth over the internet, and the account defaults enforce this for new
resources.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Metadata hop limit** — options: 1 / 2 (needed by some containers). Default: 1, and 2 only for nodes that need it, recorded.
- **D2 Internal tools** — options: basic auth behind VPN / SSO in front of every tool. Default: SSO in front of every internal tool (dashboards, admin panels, CI), because basic auth has no MFA.

## Rules

- Every instance and launch template requires metadata v2 (session tokens), with the hop limit per D1; the account default enforces it. (r.6(1)(b); CIS)
- SSH password authentication and root login are off on every host, set in `hardeningBaseline`. (CIS)
- Internal tools and admin endpoints sit behind SSO per D2; none accepts basic auth from the internet. (r.6(1)(b); policy)
- Legacy protocols on cloud services (for example basic auth for mail or legacy API keys where a token option exists) are turned off. (r.6(1)(b); policy)
- Findings from the scan go to `findingTracker`. (policy)

## Implementation steps

1. Set the account default for metadata v2 in every account in `cloudAccounts`; update launch templates in `iacRepo`.
2. Set SSH settings in the base image; rebuild hosts.
3. Put SSO in front of every internal tool; remove basic-auth configs.
4. Scan for metadata v1, password SSH and basic-auth endpoints.

## Deliverable

```hcl
resource "aws_ec2_instance_metadata_defaults" "account" {
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}
resource "aws_launch_template" "app" {
  name = "app"
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}
# sshd_config in the base image:
#   PasswordAuthentication no
#   PermitRootLogin no
```

## Verify

- [ ] An instance report shows metadata v2 required on every instance and as the account default.
- [ ] A metadata v1 request from a test host fails.
- [ ] Password SSH to a sample host is refused; root login is refused.
- [ ] Every internal tool redirects to SSO; a basic-auth request is refused.
- [ ] The scan finds no legacy protocol enabled where a token option exists.

## Evidence for audit

- The metadata report, the base-image SSH settings and the internal-tool list with SSO status.
