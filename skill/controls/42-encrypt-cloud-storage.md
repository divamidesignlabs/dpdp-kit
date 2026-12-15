# Control 42: Encrypt Cloud Storage at Rest (every disk, bucket, file share and queue encrypted with managed, rotated keys)

**DPDP:** Rules r.6(1)(a); Act s.8(5). See `../reference/dpdp-law.md`
**Also:** CIS cloud foundations benchmarks; NIST SP 800-57 (key management)
**Type:** Infra
**Applies when:** the product runs on cloud infrastructure the team or the client controls
**Bindings:** `iacRepo`, `cloudAccounts`, `kmsKeys`, `dataInventory`, `secretStore`, `findingTracker` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 26 Secrets, 27 Data-flow map, 47 Cloud IAM, 52 Infrastructure as code

## Requirement

What the law asks: "reasonable security safeguards" (s.8(5)), including at least "encryption, obfuscation, masking
or virtual tokens" (r.6(1)(a)). The rule lets the fiduciary choose among these; encryption at rest is the measure
cloud platforms make cheapest, so the kit makes it the default.
What the control means in the app: no cloud store that can hold personal data (block volumes, snapshots, object
buckets, file shares, queues, caches, search indexes) is left unencrypted; keys are managed by a key service, access
to them is limited, and they rotate. Database encryption is DB-01.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Key type** — options: provider-managed keys / customer-managed keys in the cloud key service / external HSM. Default: customer-managed keys in the key service, because access can be limited and audited per key.
- **D2 Key scope** — options: one key per account / one key per data class or service. Default: one key per environment and service, so one leaked grant exposes less.
- **D3 Rotation** — options: yearly automatic / shorter. Default: yearly automatic rotation (policy).

## Rules

- Every storage resource that can hold personal data is encrypted at rest; account-level "encrypt by default" is on wherever the cloud offers it. (r.6(1)(a); policy)
- Keys come from the cloud key service per D1, are listed in `kmsKeys`, and key material is never in code, images or `iacRepo`. (r.6(1)(a); policy)
- Key use is limited to the service roles that need it and named key administrators; nobody holds both key-admin and data-read rights (see 47). (r.6(1)(b); policy)
- Customer-managed keys rotate per D3. (NIST)
- Key deletion needs a waiting period and an approval, because deleting a key destroys the data it protects. (policy)
- Snapshots and backups copied to another account or region are re-encrypted with a key that account controls. (r.6(1)(a); policy)
- Each store in `dataInventory` records its encryption and key. (see 27)
- Unencrypted resources found by a scan go to `findingTracker` and are fixed or replaced. (policy)

## Implementation steps

1. Turn on encrypt-by-default for volumes and buckets in every account in `cloudAccounts`.
2. Create keys per D2 in `iacRepo`; enable rotation; write key policies limited to service roles.
3. Keep any key-service credentials the pipeline needs in `secretStore` (see 26).
4. Set the key on every bucket, file share, queue, cache and index resource.
5. Scan for unencrypted resources (cloud config rules or a script); fix or replace them.
6. Add encryption and key to each store row in `dataInventory`.

## Deliverable

```hcl
# AWS example; Azure and GCP have the same settings (disk encryption sets, CMEK).
resource "aws_ebs_encryption_by_default" "on" {
  enabled = true
}
resource "aws_kms_key" "app_data" {
  description             = "app data, prod"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}
resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.app_data.arn
    }
  }
}
resource "aws_sqs_queue" "jobs" {
  name              = "jobs"
  kms_master_key_id = aws_kms_key.app_data.id
}
```

## Verify

- [ ] Encrypt-by-default is on in every account and region in use.
- [ ] A config scan lists no unencrypted volume, snapshot, bucket, file share, queue, cache or index.
- [ ] `kmsKeys` lists every key; a grep of `iacRepo` finds no key material.
- [ ] Each key policy names only service roles and key administrators; no principal has both admin and decrypt.
- [ ] Every customer-managed key shows rotation enabled.
- [ ] Key deletion has a waiting period of at least 7 days and needs approval.
- [ ] A cross-account backup copy uses a key owned by the target account.
- [ ] Every store in `dataInventory` names its encryption and key.

## Evidence for audit

- The config-scan report showing no unencrypted storage.
- The key list with rotation status and key policies.
