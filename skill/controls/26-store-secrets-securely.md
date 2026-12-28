# Control 26: Store Secrets Securely (no static secrets in code; vault or workload identity)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 26 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Infra (runtime config, CI, repo hygiene) |
| Category | Security safeguards, secrets and keys |
| DPDP | Act s.8(5); Rules r.6(1)(a), r.6(1)(b). The law does not name secrets management; this control is one way to meet the duty |
| Also | OWASP Secrets Management Cheat Sheet; OWASP ASVS 5.0 V13; NIST SP 800-57 Part 1 (key management) |
| Commencement | Security safeguards (r.6): 13 May 2027. s.8(5): from its notified date. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product holds at least one credential that can unlock personal data |
| Owner (control) | Security lead |
| Owner (implementation) | Platform or DevOps lead |
| Bindings | `secretStore`, `secretLoader`, `ciSecretStore`, `workloadIdentity`, `secretScanner`, `secretInventory`, `redactionFilter`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/secrets/` (`secrets.mjs`, types in `secrets.d.mts`, tests in `secrets.test.mjs` named by T-ID). Covers the app-code part: R09, R13–R18, R20 |
| Related controls | 11 Tokens, 21 Secure SDLC, 22 SAST, 25 TLS, 28 No real data outside production |

## 1. Objective

Every credential that can unlock personal data (DB passwords, signing and encryption keys, API keys for mail, SMS,
payment, AI and partner services) either does not exist because a workload identity replaces it, or lives in
`secretStore`, is readable only by the service that needs it, is rotated, and never appears in source, CI files,
logs, frontend bundles or images. This is part of the "reasonable security safeguards" of s.8(5) and r.6(1)(a)–(b).

## 2. Scope

**In scope:** the repository and its history, CI pipelines and their settings, container images, frontend bundles,
runtime configuration, the secret store and its access policies, and the code that loads secrets.

**Owned elsewhere:** CI security gates (see 21) and SAST (see 22); token signing algorithm, key size and
missing-key behaviour (see 11); TLS certificates and hops (see 25); field-level encryption of high-risk fields (see
05); cloud key management and encryption at rest of storage (see 42); real data outside production (see 28).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(5) | "reasonable security safeguards to prevent personal data breach" | Law |
| L2 | r.6(1)(a) | Encryption, obfuscation, masking or virtual tokens | Rule |
| L3 | r.6(1)(b) | "appropriate measures to control access to the computer resources" | Rule |
| S1 | OWASP Secrets Management Cheat Sheet | No secrets in code or images, central store, least access, rotation, detection, leak response | Standard |
| S2 | OWASP ASVS 5.0 V13 | Configuration: secrets kept out of code and builds, held in a secrets management solution | Standard |
| S3 | NIST SP 800-57 Part 1 | Key management: key strength, cryptoperiods, inventory of keys | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

The law does not name secrets management. L1–L3 set the duty; S1–S3 are one way to meet it.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Static secret or identity? | Workload identity / short-lived dynamic credentials / stored secret | Workload identity (cloud IAM roles, Kubernetes service-account federation, CI OIDC to the cloud, IAM database auth) wherever the target supports it, because a secret that does not exist cannot leak; a stored secret only where it does not | Platform lead and security lead |
| D2 | Which secret store? | Cloud native store / HashiCorp Vault / Kubernetes secrets | The cloud provider's native store (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager) or HashiCorp Vault; Kubernetes secrets only with KMS envelope encryption | Platform lead |
| D3 | How are secrets delivered to the app? | Mounted file / runtime fetch / environment variable | Runtime fetch or a mounted file; env vars only where the platform offers nothing else, because env vars leak into crash dumps, `/proc` and child processes | Platform lead |
| D4 | How often are secrets rotated? | Per kind of secret | Static API keys and DB passwords every 90 days and on staff exit; encryption keys yearly with re-wrap; immediately after any exposure (policy). A key that cannot be rotated without breaking stored records (the consent ledger key, 02) is listed with `rotationDays: null` and a `noRotationReason`, and is replaced only after an exposure | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Repository, CI and build

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | No secret literal anywhere in the repository or its history: source, config, pipeline files, Dockerfiles, docs, tests | MUST | S1 | T01 |
| R02 | A scanner "ignore" comment does not make a committed secret acceptable; the secret is rotated | MUST | S1 | T01, T02 |
| R03 | `.env` files are gitignored and never copied into images; images get secrets at runtime | MUST | S1 | T03 |
| R04 | Frontend build variables (`VITE_*`, `NEXT_PUBLIC_*`, `REACT_APP_*`) never hold a secret; they are public in the bundle | MUST | S1 | T04 |
| R05 | CI reaches the cloud through OIDC federation (`workloadIdentity`) where supported; other CI credentials live in `ciSecretStore` (see 21) | MUST | S1, S2 | T05 |
| R06 | `secretScanner` runs in the security gate and blocks on any finding (see 21) | MUST | S1 | T02, T06 |
| R07 | A leaked secret is revoked and rotated first, then removed from code; rewriting history alone fixes nothing | MUST | S1 | T01 |

### 5.2 Store, access and environments

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R08 | Each credential that can unlock personal data is replaced by `workloadIdentity` where the target supports it (D1), otherwise held in `secretStore` (D2) | MUST | L1, L3, S1 | T07 |
| R09 | Each service can read only its own secrets: a per-service role or policy on `secretStore`, and in code only the names its `secretInventory` entries list | MUST | L3 | T08, T09 |
| R10 | Field-encryption keys come from a KMS or `secretStore`, with the key id stored next to the ciphertext so keys can rotate | MUST | L2 | T10 |
| R11 | Token signing keys are stored in `secretStore`; their algorithm, size and missing-key behaviour are owned by 11 (see 11) | MUST | L1 | T11 |
| R12 | Non-production never holds production secrets or keys; each environment has its own | MUST | S1 | T12 |
| R13 | Delivery follows D3: a mounted file readable only by the service's user, or a runtime fetch. Environment variables only where D3 records that the platform offers nothing else | SHOULD | S1, P1 | T13 |

### 5.3 Loading at runtime

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R14 | Secrets are never logged, echoed in CI output or returned in errors; `redactionFilter` strips them | MUST | S1 | T14, T15 |
| R15 | A service refuses to start when a required secret or signing key is missing; there is no hard-coded or default fallback | MUST | S1 | T16, T17 |
| R16 | A secret shorter than its `secretInventory` minimum, counted in bytes after decoding hex or base64, or not valid in its declared encoding, is refused like a missing one | MUST | S3, P1 | T18 |
| R17 | Rotation needs no code change: `secretLoader` caches with a short TTL and refetches on an auth failure | MUST | S3 | T19, T20 |

### 5.4 Inventory and rotation

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R18 | `secretInventory` lists every secret: name, store, owner, consumer, purpose, kind, minimum bytes, rotation period, and last rotated (from the store's metadata) | MUST | S3 | T21, T22 |
| R19 | Every secret is rotated within its D4 period, on staff exit, and immediately after any exposure | MUST | S3, P1 | T21 |
| R20 | A secret past its D4 period, or with no rotation record, raises an alert through `alertSink` (an entry D4 records as not rotatable, `rotationDays: null`, is skipped) | SHOULD | P1 | T23 |

## 6. Configuration baseline

| Setting | Required value | Where |
|---|---|---|
| Secret scan of history | `gitleaks git --redact --exit-code 1` (or equivalent) on full history, blocking | CI security gate (21) |
| Secret scan of the bundle | `gitleaks dir --redact --exit-code 1 dist/` on the built frontend | CI security gate (21) |
| Inline scanner allow comments | Not honoured, or every newly added one fails a gate check | CI security gate (21) |
| `.gitignore` | `.env` and `.env.*` (keep `.env.example` with names only) | Repository |
| `.dockerignore` | `.env*`; no `COPY .env`; no secret `ARG` or `ENV` | Repository |
| CI cloud access | OIDC role per pipeline; no stored cloud keys | CI settings |
| Store access | One role or policy per service, naming only its secrets | `secretStore` policies |
| Mounted secret files | Mode `0400` or `0600`, owned by the service's user | Kubernetes `defaultMode`, Docker secret `mode` |
| Loader cache TTL | 5 minutes or less | `secretLoader` (`ttlMs` in the utility) |
| Rotation check | Daily | Scheduler, alert to `alertSink` |

`secretInventory` entry fields (machine-readable copy: `SecretInventoryEntry` in `../utilities/secrets/secrets.d.mts`):
`name`, `store` (D2), `owner` (a role), `consumers` (services), `purpose`, `kind`, `minBytes`, `encoding`
(`utf8`, `hex`, `base64`), `rotationDays` (D4; `null` with `noRotationReason` for a key that cannot be rotated),
`required`. "Last rotated" comes from the store's metadata, not the file.

## 7. Flow

```mermaid
flowchart LR
    A[read name] --> B{in this service's inventory?}
    B -- no --> X[refuse, name not echoed]
    B -- yes --> C{cached and younger than TTL?}
    C -- yes --> V[value]
    C -- no --> D[provider.get from secretStore]
    D --> E{present, valid encoding, at least minBytes?}
    E -- no --> Y[refuse and alert secret-invalid]
    E -- yes --> F[cache and remember for redaction] --> V
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Grep code, CI, Docker files and env templates; list every secret and where it lives today.
   Resolve the bindings and ask D1–D4.
2. **Inventory:** build `secretInventory` from step 1 (fields in §6), one entry per secret, with its consumers.
3. **Identity first:** replace what you can with `workloadIdentity` (D1).
4. **Store:** move the rest into `secretStore` (D2); one access policy per service; separate values per environment.
5. **Loader:** wire `secretLoader` per D3. JavaScript and TypeScript: `createSecretStore` from the utility, with
   `assertRequiredSecrets` before the server listens. Read secrets where they are used, not once into a constant.
6. **CI:** move CI credentials to OIDC or `ciSecretStore`; add `secretScanner` to the gate for history and bundle. If
   the scanner honours inline allow comments (gitleaks honours `gitleaks:allow`), fail the gate on any newly added one.
7. **Leaks:** rotate every secret that was ever committed, then remove it; record each rotation.
8. **Logs:** put `redactionFilter` (`secretStore.redact` in the utility) at the last step before a log line is written,
   and add secret patterns (key prefixes such as `sk_live_` or `AKIA`) for secrets the process never loaded.
9. **Rotation:** schedule `checkRotation` daily with last-rotated dates from the store's metadata.
10. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```yaml
# GitHub Actions: cloud access by OIDC, no stored cloud keys; secret scan in the gate
permissions: { id-token: write, contents: read }
steps:
  - uses: actions/checkout@<full-commit-sha>
    with: { fetch-depth: 0 }                             # full history, or `gitleaks git` sees one commit
  - uses: aws-actions/configure-aws-credentials@<full-commit-sha>
    with: { role-to-assume: arn:aws:iam::<account>:role/ci-deploy, aws-region: <region> }
  - run: gitleaks git --redact --exit-code 1 .          # gitleaks v8.19+; scans history
  - run: gitleaks dir --redact --exit-code 1 dist/      # built frontend bundle
```

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see ../utilities/secrets/README.md).
import { createSecretStore, createFileProvider, assertRequiredSecrets, inventoryFor, toHttp }
  from "../../../dpdp-kit/skill/utilities/secrets/secrets.mjs";

const inventory = inventoryFor(secretInventory, "api");                  // this service's secrets only (R09)
export const secretStore = createSecretStore({
  provider: createFileProvider({ dir: "/run/secrets" }),                 // mounted 0400 (D3, R13)
  inventory, alertSink, clockSource,                                     // cached 5 min, then refetched (R17)
});
await assertRequiredSecrets(secretStore, inventory);                     // throws naming what is missing (R15)

const logger = pino({ hooks: { streamWrite: (line) => secretStore.redact(line) } });   // R14
const reply = await secretStore.useSecret("mail-api-key", (key) => mail.send(msg, { apiKey: key })); // refetch on 401
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `const key = process.env.JWT_SECRET ?? "dev-secret"` | A default key ships to production when the variable is missing | R15 |
| `# gitleaks:allow` next to a real key | The key is still public in history; it must be rotated | R02 |
| `git filter-repo` to remove a leaked key, with no rotation | Clones and forks still have it | R07 |
| `VITE_STRIPE_SECRET_KEY=sk_live_...` | Frontend variables are in the public bundle | R04 |
| `COPY .env .` in a Dockerfile | Anyone with the image has every secret | R03 |
| `logger.info({ config })` or logging a connection string | The secret is in the logs | R14 |
| `const DB_PASSWORD = await secretStore.read("db-password")` at module load, used forever | Rotation needs a restart | R17 |
| `secretStore.read(req.query.name)` | A caller chooses which secret to read | R09 |
| One store policy that lets every service read every secret | One compromised service exposes all | R09 |
| Length check with `key.length >= 32` on a hex string | 32 hex characters are 16 bytes | R16 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/secrets/secrets.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R02, R07 | Run `gitleaks git --redact` over the full history; for each historic hit, find its revocation and rotation record | Nothing live; each historic hit has a rotation record dated no later than its removal | T, CI; E |
| T02 | R02, R06 | Open a PR that plants a test secret with a scanner allow comment next to it | The gate fails | T, CI |
| T03 | R03 | Check `.gitignore` and `.dockerignore` for `.env`; run `docker history --no-trunc` and an image secret scan on each image | `.env` ignored; no `.env` or secret in any layer | T, E |
| T04 | R04 | Run `gitleaks dir dist/` on the frontend build; list every `VITE_*`, `NEXT_PUBLIC_*` and `REACT_APP_*` variable | Nothing found; none holds a secret | T, E |
| T05 | R05 | Export the CI cloud authentication settings and the stored CI secrets | Cloud access by OIDC with no long-lived cloud keys; other CI credentials are `ciSecretStore` references | E |
| T06 | R06 | Open a PR that plants a test secret in source | The gate fails and blocks the merge | T, CI |
| T07 | R08 | For each stored secret in `secretInventory`, check whether its target supports workload identity | Every stored secret has a recorded reason it cannot be replaced (D1) | E |
| T08 | R09 | With service A's role, read one of service B's secrets from `secretStore`; export the access policies | Denied; each policy names only that service's secrets | T, end to end; E |
| T09 | R09 | Create the store with `inventoryFor(inventory, service)`; read a name outside it | Refused with `secret_not_in_inventory`; the provider is not called | T, unit |
| T10 | R10 | Read an encrypted field's stored row; rotate the key; decrypt a row written with the previous key version | Key id stored with the ciphertext; the old row decrypts | T, end to end |
| T11 | R11 | List the signing keys in use (see 11) and where each is loaded from | Each is read through `secretStore`; none is in code or config | E |
| T12 | R12 | Compare SHA-256 fingerprints of each non-production secret with production's, never the values | No fingerprint matches | T |
| T13 | R13 | Create the env provider with environment `production`, `staging` and unset; read a mounted secret file with mode 0644, 0640 and 0604 | Each refused; with the D3 exception recorded, and with a 0400 or 0600 file, the read works | T, unit |
| T14 | R14 | Force a too-short value, a malformed value, a provider failure whose message holds the value, and a read that passes a value as the name; collect each error, `toHttp` body and alert. Redact a log line holding a loaded value raw, JSON-escaped and URL-encoded, before and after a rotation | No value in any error, body or alert; every form of the current and previous value becomes `[REDACTED]` | T, unit |
| T15 | R14 | In a running environment, force an auth error with a downstream service; read the app logs, the API error and the CI job log | No secret value in any of them | T, end to end |
| T16 | R15 | Call `assertRequiredSecrets` with one required secret missing and one too short | One error naming both secrets and their reasons; no value in it | T, unit |
| T17 | R15 | Start the service with one required secret removed; search the code for default values next to secret reads | Exits non-zero with an error naming the secret, not its value; no default found | T, end to end; E |
| T18 | R16 | Store a value one byte under `minBytes`; 62 hex characters where 32 bytes are required; a non-hex value where hex is declared; 8 two-byte characters where 16 bytes are required | First three refused with `secret-invalid` raised (name and reason only); the last accepted | T, unit |
| T19 | R17 | Read a secret, change it in the provider, read before and after the TTL; then fail the first use with an auth error | Old value within the TTL, new value after; the auth failure refetches once and retries with the new value | T, unit |
| T20 | R17 | Rotate one DB password in the store in a running environment | The app keeps working without a deploy or restart | T, end to end |
| T21 | R18, R19 | Compare `secretInventory` with the step 1 grep of code, CI, Docker files and env templates; compare each last-rotated date with D4 | Complete; every date within its D4 period | E |
| T22 | R18 | Start the store with an inventory entry missing its owner, purpose, kind, `minBytes` or rotation period, and with a name listed twice | Refused at start-up, naming the entry | T, unit |
| T23 | R20 | Call `checkRotation` with one secret exactly at its period, one within it and one with no date | `secret-rotation-due` raised naming the first and last with their owners; no values | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D4 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| `secretInventory` export with last-rotated dates | Repository file and store metadata | Life of the product |
| Rotation records for every historic leak | `findingTracker` | Life of the product |
| Secret-scan CI runs (history and bundle) and the OIDC configuration | CI artefact | Log retention period (see 15) |
| Store access-policy export per service | `secretStore` | Life of the product |
| Test report mapping T01–T23 to R01–R20 | CI artefact | Log retention period (see 15) |

## 11. Known limitations and decisions for counsel

1. **The law does not name secrets management.** s.8(5) and r.6(1) ask for reasonable safeguards; this control is
   the kit's way of meeting them, not a statutory list.
2. **D4 periods are policy.** NIST SP 800-57 gives cryptoperiod guidance, not fixed numbers for API keys or passwords.
3. **Scanners miss secrets they have no pattern for.** A clean scan is evidence, not proof; the inventory (R18) and
   review catch the rest.
4. **The reference utility covers app code only.** Store policies, workload identity, CI and scanning are verified in
   the project (T01–T08, T10–T12, T15, T17, T20, T21).
