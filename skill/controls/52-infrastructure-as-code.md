# Control 52: Infrastructure as Code (every cloud change reviewed in code; drift detected)

**DPDP:** Rules r.6(1)(b), r.6(1)(g); Act s.8(4). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `ciSystem`, `securityGate`, `driftDetector`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 21 Secure SDLC, 22 SAST, 26 Secrets, 42–51 Infrastructure controls

## Requirement

What the law asks: "appropriate technical and organisational measures" (s.8(4), r.6(1)(g)) and control of access to
computer resources (r.6(1)(b)). Infrastructure changed by hand cannot be reviewed or proven; infrastructure as code
makes every safeguard in 42–51 a reviewed, repeatable setting.
What the control means in the app: cloud resources are defined in `iacRepo`, changed only through reviewed pull
requests and a pipeline, scanned for misconfiguration before apply, and checked daily for drift.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Tool** — options: Terraform or OpenTofu / the cloud's own templates / Pulumi. Default: Terraform or OpenTofu, because one tool covers several clouds.
- **D2 Who applies** — options: engineers from laptops / the pipeline only. Default: the pipeline only, with a role people cannot assume (policy).
- **D3 Drift check** — options: daily / weekly. Default: daily (policy).
- **D4 IaC scanner** — options: Checkov / tfsec or Trivy config / the cloud's own. Default: one of the open scanners, pinned to a version.

## Rules

- Every production cloud resource is defined in `iacRepo`; resources created outside it are imported or removed. (r.6(1)(g); policy)
- Changes merge only after review and a passing plan, as for application code (see 21). (r.6(1)(g); see 21)
- The D4 scanner runs on every pull request and blocks high findings through `securityGate`. (r.6(1)(g); policy)
- Apply runs only from the pipeline per D2; people have no standing write access to production. (r.6(1)(b); policy)
- Remote state is encrypted, access-limited and locked; it holds no plaintext secrets (see 26). (r.6(1)(a); see 26)
- `driftDetector` runs per D3; drift raises an alert and a ticket in `findingTracker`. (r.6(1)(g); policy)

## Implementation steps

1. Import existing resources from every account in `cloudAccounts` into `iacRepo`; list what cannot be imported.
2. Move state to an encrypted, locked remote backend.
3. Add plan, scan and apply jobs to `ciSystem`; mark plan and scan required.
4. Remove people's standing write access; give the pipeline its apply role.
5. Schedule the drift check and connect it to `alertSink`.

## Deliverable

```yaml
# CI job sketch (any CI)
plan:
  steps:
    - run: terraform init -input=false
    - run: terraform plan -input=false -out=plan.bin
    - run: checkov -d . --compact          # pinned version (D4)
drift:
  schedule: daily
  steps:
    - run: |
        set +e
        terraform plan -input=false -detailed-exitcode
        rc=$?
        if [ "$rc" -eq 2 ]; then echo "DRIFT"; exit 1; fi   # 2 = changes found
        exit "$rc"
```

## Verify

- [ ] A cloud resource inventory compared with state shows no unmanaged production resources.
- [ ] A recent production change has a reviewed PR and a passing plan.
- [ ] A PR adding a public bucket fails the scanner and cannot merge.
- [ ] A person's role cannot write to production; the pipeline role can.
- [ ] The state backend is encrypted and locked; grep of state finds no plaintext secrets.
- [ ] A manual test change is reported as drift within D3.

## Evidence for audit

- The IaC repository, branch protection and pipeline runs.
- The scanner report and the drift alert history.
