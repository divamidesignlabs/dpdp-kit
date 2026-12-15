# Control 44: Block Public Storage Access (no bucket, share or snapshot readable by the internet)

**DPDP:** Rules r.6(1)(b); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `dataInventory`, `alertSink`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 19 Downloadable data, 42 Encrypt cloud storage, 43 Network segmentation, 48 Cloud audit trail

## Requirement

What the law asks: control of access to the computer resources that hold personal data (r.6(1)(b)), as part of
reasonable safeguards (s.8(5)). A public bucket or a publicly shared snapshot is the most common cause of large
personal data leaks.
What the control means in the app: public access is blocked at account level for object storage and snapshots, so
a single bucket setting cannot open data to the internet. Files users download are served through signed,
short-lived links, never through public buckets.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Public website assets** — options: separate public-assets account / CDN with origin access control on a private bucket. Default: CDN with origin access control, because the bucket itself stays private.
- **D2 Signed link lifetime** — options: 5 minutes / 1 hour. Default: 5 minutes for files with personal data (policy).

## Rules

- Account-level public-access blocks for object storage are on in every account. (r.6(1)(b); policy)
- Account-level blocks on public snapshot and image sharing are on in every region in use. (r.6(1)(b); policy)
- No bucket policy, ACL or file share grants access to anonymous or all-authenticated principals. (CIS)
- Public web assets are served per D1 and the bucket holds no personal data. (policy)
- Files with personal data are served through signed links with the D2 lifetime, issued after the permission check (see 19). (r.6(1)(b); policy)
- A config rule or scheduled scan alerts through `alertSink` when any storage becomes public. (r.6(1)(c); policy)
- Exceptions are recorded with owner, reason and review date in `findingTracker`. (policy)

## Implementation steps

1. Turn on account-level public-access blocks for storage and snapshots in every account in `cloudAccounts`, through `iacRepo`.
2. List all buckets, shares and snapshots with their policies; remove public grants; mark which hold classes in `dataInventory`.
3. Move public assets behind the CDN per D1.
4. Replace any public file links with signed links.
5. Add a config rule for public storage that alerts.

## Deliverable

```hcl
resource "aws_s3_account_public_access_block" "all" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_ebs_snapshot_block_public_access" "all" {
  state = "block-all-sharing"
}
```

## Verify

- [ ] Account-level storage blocks show all four settings on in every account.
- [ ] Snapshot and image public-sharing blocks are on in every region in use.
- [ ] A scan of bucket policies, ACLs and shares finds no anonymous or all-users grant.
- [ ] The public-assets bucket holds no personal data (sample listing).
- [ ] A signed download link expires after the D2 lifetime and is refused after it.
- [ ] Making a test bucket public raises an alert.
- [ ] Every exception has an owner and a review date.

## Evidence for audit

- The account-level block settings and the public-storage scan report.
- The alert configuration and a test alert.
