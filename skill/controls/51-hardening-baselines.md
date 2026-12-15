# Control 51: Hardening Baselines (hosts, containers and Kubernetes built to CIS benchmarks and checked)

**DPDP:** Rules r.6(1)(g); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS Benchmarks (operating systems, Docker, Kubernetes); NIST SP 800-190 (containers)
**Type:** Infra
**Applies when:** the product runs on virtual machines, containers or Kubernetes clusters the team or the client manages
**Bindings:** `hardeningBaseline`, `iacRepo`, `ciSystem`, `securityGate`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 23 Vulnerability scans, 50 Patching, 52 Infrastructure as code, 54 Disable legacy auth

## Requirement

What the law asks: technical measures that keep safeguards effective (r.6(1)(g)) and reasonable security safeguards
(s.8(5)). A default install leaves services, permissions and settings an attacker can use; a hardening benchmark is
the standard fix. Database hardening is DB-17.
What the control means in the app: images, nodes and clusters are built from a hardened baseline, checked
automatically against the CIS benchmark, and deviations are recorded with a reason.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Benchmark level** — options: CIS Level 1 / Level 2. Default: Level 1 everywhere and Level 2 for hosts that hold personal data, because Level 2 can break workloads.
- **D2 Check point** — options: in CI on image build / also on running hosts. Default: both: CI blocks a failing image, and a weekly scan checks running hosts.

## Rules

- `hardeningBaseline` names the CIS benchmark and level per component, per D1. (CIS)
- Images are built from the hardened baseline and checked in `ciSystem`; a failing check blocks release through `securityGate`. (CIS)
- Containers run as non-root, with a read-only root filesystem where the app allows, no privileged mode, and dropped capabilities. (NIST; CIS)
- Kubernetes enforces pod security at the "restricted" level for application namespaces, with network policies between namespaces. (CIS)
- Unused services, packages and ports are removed from images. (CIS)
- Running hosts are scanned per D2; drift from the baseline is a finding. (CIS)
- Each accepted deviation has a reason, owner and review date in `findingTracker`. (policy)

## Implementation steps

1. Choose benchmarks and levels per D1; write `hardeningBaseline`.
2. Harden the base images; add the benchmark check (for example kube-bench, docker-bench or an OS scanner) to `ciSystem`.
3. Set pod security and network policies in `iacRepo`.
4. Schedule the weekly running-host scan; record deviations.

## Deliverable

```yaml
# Kubernetes namespace: restricted pod security
apiVersion: v1
kind: Namespace
metadata:
  name: app
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
# Container settings in the deployment
securityContext:
  runAsNonRoot: true
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop: ["ALL"]
```

## Verify

- [ ] `hardeningBaseline` names a benchmark and level for every component.
- [ ] A deliberately non-compliant image fails the CI check and cannot release.
- [ ] Running pods show non-root, no privileged mode and dropped capabilities.
- [ ] Application namespaces enforce "restricted" pod security and have network policies.
- [ ] An image listing shows no unused services or open ports.
- [ ] The latest weekly host scan is within 7 days and its failures are tracked.
- [ ] Every deviation has an owner and review date.

## Evidence for audit

- The baseline document and the last CI and host benchmark reports.
- The deviation list with reasons.
