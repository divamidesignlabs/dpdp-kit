# Control 50: Patch Hosts, Images and Kubernetes (no known-exploited or end-of-life software in production)

**DPDP:** Rules r.6(1)(g); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CISA Known Exploited Vulnerabilities catalogue; CIS benchmarks
**Type:** Infra
**Applies when:** the product runs on virtual machines, container images or Kubernetes clusters the team or the client manages
**Bindings:** `patchBaseline`, `iacRepo`, `cloudAccounts`, `ciSystem`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 23 Vulnerability scans, 51 Hardening baselines, 52 Infrastructure as code

## Requirement

What the law asks: "appropriate technical and organisational measures" to keep safeguards effective (r.6(1)(g)) and
reasonable security safeguards (s.8(5)). Unpatched and end-of-life systems are a leading cause of breaches.
Application dependency and image scanning, and their fix deadlines, are owned by 23; database patching is DB-16.
What the control means in the app: operating systems, base images, runtimes and Kubernetes versions are patched on a
schedule, rebuilt rather than patched by hand where possible, and nothing past end of life runs in production.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Patch method** — options: rebuild images and replace hosts / patch in place with a patch manager. Default: rebuild and replace, because every host then matches a scanned image.
- **D2 Routine cadence** — options: weekly / monthly. Default: monthly rebuild for all images, sooner per 23's deadlines (policy).
- **D3 End-of-life warning** — options: 90 days / 180 days before end of life. Default: 180 days, so upgrades are planned (policy).

## Rules

- `patchBaseline` lists every OS, base image, runtime and Kubernetes version in production with its end-of-life date. (r.6(1)(g); policy)
- Critical and known-exploited vulnerabilities are fixed within 23's deadlines. (see 23)
- Routine patches are applied per D1 and D2. (r.6(1)(g); policy)
- Nothing past its end-of-life date runs in production; items within D3 of end of life have an upgrade ticket. (r.6(1)(g); policy)
- Kubernetes control plane and nodes stay on a version the provider supports. (r.6(1)(g); policy)
- Base images are pinned by digest and rebuilt by `ciSystem`, not edited on running hosts. (r.6(1)(g); policy)
- Exceptions have an owner, a compensating measure and an expiry in `findingTracker`. (policy)

## Implementation steps

1. Build `patchBaseline` from the inventory of hosts, images and clusters in `cloudAccounts`.
2. Add end-of-life dates; open tickets for anything within D3.
3. Set up the D1 pipeline in `ciSystem`, with image definitions in `iacRepo`: rebuild, scan (23), roll out.
4. Schedule cluster upgrades within the provider's support window.
5. Report patch status monthly.

## Deliverable

```markdown
# Patch baseline <date>
| Component | Version in prod | End of life | Last patched | Open critical | Action |
|---|---|---|---|---|---|
| Ubuntu base image | 24.04 | 2029-05 | <date> | 0 | monthly rebuild |
| Node.js runtime | 20 | 2026-04 | <date> | 0 | upgrade ticket <ref> |
| Kubernetes | 1.31 | <provider date> | <date> | 0 | upgrade planned <date> |
```

## Verify

- [ ] `patchBaseline` covers every production host image, runtime and cluster.
- [ ] No component past its end-of-life date runs in production.
- [ ] Critical and known-exploited items from the last scan were fixed within 23's deadlines.
- [ ] The last routine rebuild is within the D2 cadence.
- [ ] Cluster versions are within the provider's supported range.
- [ ] Images are pinned by digest; a host shows no manual package changes since build.
- [ ] Every exception has an owner and expiry.

## Evidence for audit

- The patch baseline and the last monthly patch report.
- Scan results before and after the last rebuild.
