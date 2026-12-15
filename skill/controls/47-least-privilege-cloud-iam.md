# Control 47: Least-Privilege Cloud IAM (each role gets only what it needs; no long-lived keys; regular review)

**DPDP:** Rules r.6(1)(b); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks; NIST SP 800-53 AC-6
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `identityProvider`, `accessReviewLog`, `secretStore`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 07 Role-based access, 26 Secrets, 42 Encrypt cloud storage, 45 SSO and MFA for cloud, 52 Infrastructure as code

## Requirement

What the law asks: "appropriate measures to control access to the computer resources" (r.6(1)(b)). Cloud
permissions decide who and what can read every store, so over-broad roles are an access-control failure.
Application roles are 07; database accounts are DB-03.
What the control means in the app: people and workloads get roles scoped to their task. Workloads use attached
roles, not stored keys. Admin rights are few and reviewed. Unused permissions are found and removed on a schedule.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Review frequency** — options: monthly / quarterly. Default: monthly for all roles (policy).
- **D2 Admin rights** — options: standing for a few people / just-in-time with approval. Default: just-in-time with approval and an expiry (policy).
- **D3 Unused permission threshold** — options: 90 days / 180 days. Default: remove permissions unused for 90 days (policy).

## Rules

- Workloads use roles attached to the compute (instance, task, pod identity), never stored access keys. (r.6(1)(b); policy)
- No person or workload has long-lived access keys; any that must exist are in `secretStore`, rotated, and listed with an owner (see 26). (r.6(1)(b); CIS)
- Policies name the actions and resources needed; no wildcard actions on wildcard resources outside break-glass. (r.6(1)(b); CIS)
- Admin rights are granted per D2. (r.6(1)(b); policy)
- Roles that can read personal data stores are listed separately and limited to the services and people that need them. (r.6(1)(b); policy)
- Every role is reviewed per D1; each review is recorded in `accessReviewLog` with what was removed. (r.6(1)(b); policy)
- Permissions unused for D3 are removed. (policy)
- Changes to IAM go through `iacRepo` review (see 52); a console change raises an alert through `alertSink`. (r.6(1)(c); policy)

## Implementation steps

1. Export all users, roles, groups and policies from every account in `cloudAccounts`.
2. Replace workload access keys with attached roles; delete the keys.
3. Rewrite wildcard policies using access-analyzer or last-used data.
4. Set up just-in-time admin through `identityProvider`.
5. Schedule the review; record each run in `accessReviewLog`; track removals still open in `findingTracker`.

## Deliverable

```markdown
# Access review <date> (account: <name>)
| Principal | Type | Can read personal data | Last used | Unused permissions | Action | Reviewer |
|---|---|---|---|---|---|---|
| role/app-api | workload | yes (orders, profiles) | today | s3:DeleteBucket | removed | <name> |
| group/cloud-prod-admin | people (3) | yes | 12 days | — | kept, JIT | <name> |
Long-lived keys found: <none / list with owner and rotation date>
```

## Verify

- [ ] No workload uses stored access keys; a credential report shows no human access keys.
- [ ] Any remaining key has an owner, a `secretStore` entry and a rotation date within 90 days.
- [ ] A policy scan finds no `*` action on `*` resource outside break-glass.
- [ ] Admin access needs an approval and expires.
- [ ] The list of roles that can read personal data matches the services and people that need them.
- [ ] `accessReviewLog` has a review within the D1 period with actions recorded.
- [ ] A test console change to IAM raises an alert.

## Evidence for audit

- The latest access review and the credential report.
- The policy scan and the just-in-time admin configuration.
