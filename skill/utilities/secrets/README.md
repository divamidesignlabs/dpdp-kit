# Secrets utility (control 26 Store Secrets Securely)

Reference implementation of the app-code part of
[`controls/26-store-secrets-securely.md`](../../controls/26-store-secrets-securely.md). Plain JavaScript, no
dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `secrets.mjs` | `createSecretStore` (the `secretStore` binding, with the `secretLoader` cache inside), inventory checks, start-up check, rotation check, redaction filter, memory, file and env providers |
| `secrets.d.mts` | TypeScript types for `secrets.mjs`: no `allowJs` and no hand-written types needed |
| `secrets.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/secrets/secrets.test.mjs`

**Not in this utility**, because they are configuration rather than app code (see the control file): secret-manager
access policies per service (R09, T08), workload identity and CI OIDC (D1, R05), the CI secret store, secret scanning
in CI and of history (R01, R02, R06), `.env` and image hygiene (R03), frontend variables (R04), field-encryption key
versions (R10) and separate values per environment (R12).

## What it guarantees

| Behaviour | R-ID | Test |
|---|---|---|
| `read(name)` refuses a name that is not in the inventory it was given, without calling the provider and without echoing the name | R09 | T09, T14 |
| A missing value, a value not in the inventory's `encoding`, or one shorter than `minBytes` (counted in bytes after decoding) is refused and raises `secret-invalid` | R15, R16 | T16, T18 |
| Errors, `toHttp` bodies and alerts never hold a value; the provider's own error message is not copied | R14 | T14 |
| `redact(text)` strips every value the store has loaded, current and the one rotated out, raw, JSON-escaped and URL-encoded | R14 | T14 |
| Values are cached for `ttlMs` (default 5 minutes), then fetched again, so a rotation is picked up without a restart | R17 | T19 |
| `useSecret` refetches once and retries when the use fails with an auth error | R17 | T19 |
| `assertRequiredSecrets` throws one error naming every missing or invalid required secret and why | R15 | T16 |
| `checkRotation` raises `secret-rotation-due` with names and owners for secrets past their period or with no record | R20 | T23 |
| A bad inventory (no owner, purpose, kind, `minBytes` or `rotationDays`, `rotationDays: null` without `noRotationReason`, or a duplicate name) stops start-up | R18 | T22 |
| The env provider refuses any environment but `development`, `local` and `test` unless D3 records the exception | R13 | T13 |
| The file provider refuses a secret file that group or others can read beyond `maxMode` (default `0600`) | R13 | T13 |

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/secrets/secrets.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/secrets/secrets.mjs`. Importing makes the running app
depend on the `dpdp-kit` submodule being present wherever it is built and deployed. If the deploy does not check out
submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/secrets.js (or .ts)
import { createSecretStore, createFileProvider, createEnvProvider, assertRequiredSecrets, inventoryFor }
  from "../../../dpdp-kit/skill/utilities/secrets/secrets.mjs";
import { alertSink, clockSource } from "./bindings.js";
import { secretInventory } from "./secret-inventory.js";      // names and rules only, never values

const environment = process.env.APP_ENV;                       // the app reads its environment, not the utility
const provider = environment === "development" || environment === "test"
  ? createEnvProvider({ env: process.env, environment })       // local only: refused anywhere else (D3)
  : createFileProvider({ dir: "/run/secrets" });               // mounted 0400 by Kubernetes or Docker (D3)

const inventory = inventoryFor(secretInventory, "api");        // only this service's secrets (R09)
export const secretStore = createSecretStore({ provider, inventory, alertSink, clockSource });

// Start-up, before the server listens (R15): exit if anything required is missing. The message names, never values.
try { await assertRequiredSecrets(secretStore, inventory); }
catch (error) { console.error(error.message); process.exit(1); }
```

Other kit utilities take this `secretStore` as is, for example
`createConsentStore({ adapter, secretStore, alertSink, clockSource })` (control 02).

| Binding | Called as |
|---|---|
| `provider` | `get(name)` returns the value (a string, or bytes), or `null` when it does not exist. It is the backing store from D2, delivered per D3 |
| `alertSink` | `raise("secret-invalid", { name, reason, at })` and `raise("secret-rotation-due", { secrets: [{ name, owner, reason, dueAt }], at })` |
| `clockSource` | `now()` returns a `Date`; used for the cache and rotation (required, like every binding) |

## The inventory

`secretInventory` is a reviewed file in the repo that lists every secret, never its value (R18). Each service reads
only the entries whose `consumers` name it.

```js
// server/src/dpdp/secret-inventory.js
export const secretInventory = [
  { name: "db-password", purpose: "app database", owner: "platform-lead", kind: "db-password",
    store: "aws-secrets-manager", consumers: ["api", "worker"], minBytes: 24, rotationDays: 90 },
  { name: "consent-ledger-hmac-key", purpose: "consent record chain (02)", owner: "security-lead", kind: "hmac-key",
    store: "aws-secrets-manager", consumers: ["api"], minBytes: 32, encoding: "hex", rotationDays: null,
    noRotationReason: "consent rows carry no key id, so a new key breaks every existing row's check (02)" },
  { name: "mail-api-key", purpose: "transactional mail", owner: "platform-lead", kind: "api-key",
    store: "aws-secrets-manager", consumers: ["worker"], minBytes: 20, rotationDays: 90, required: false },
];
```

| Field | Required | Notes |
|---|---|---|
| `name` | Yes | Unique. The provider's key; the file provider also needs it to be a plain file name |
| `purpose`, `owner`, `kind` | Yes | `owner` is a role. `kind`: `db-password`, `api-key`, `signing-key`, `encryption-key`, `hmac-key`, ... |
| `minBytes` | Yes | Counted after decoding: 64 hex characters are 32 bytes; `é` is 2 bytes |
| `encoding` | No | `utf8` (default), `hex` or `base64` (standard or URL-safe). A value that is not valid in it is refused |
| `rotationDays` | Yes | D4 period in days. `null` only for a secret that cannot be rotated, with `noRotationReason` |
| `noRotationReason` | When `rotationDays` is `null` | Why it cannot be rotated, and what replaces rotation. Refused on any other entry. Rotation checks skip the entry (control 26, D4) |
| `consumers` | For `inventoryFor` | Services that may read it. An entry without `consumers` is readable by none |
| `required` | No | Default `true`: `assertRequiredSecrets` refuses to start without it |
| `store` | No | Where it lives (D2), for the register |

"Last rotated" is not in the file: it changes with every rotation. Read it from the secret manager's metadata and
pass it to `checkRotation`.

## Providers

`get(name)` is the whole interface. Three come with the utility; wrap any secret manager the same way.

| Provider | Use for | Notes |
|---|---|---|
| `createMemoryProvider(values)` | Tests | `set` and `delete` simulate rotation. Typed for string values; pass `Uint8Array` seeds for bytes |
| `createFileProvider({ dir, maxMode? })` | Kubernetes secret volumes, Docker secrets, Vault Agent or CSI driver files | One file per secret; one trailing newline removed; group or world access beyond `maxMode` refused |
| `createEnvProvider({ env, environment })` | Local development only | Names map to `UPPER_SNAKE` (`db-password` to `DB_PASSWORD`). Refused unless `environment` is `development`, `local` or `test`, including when it is unset. Pass `allowInProduction: true` only when D3 records that the platform offers nothing else |

**File mode.** Kubernetes mounts secrets `0644` unless told otherwise, so set `defaultMode: 0400` on the secret volume.
With `fsGroup`, Kubernetes adds group read; pass `maxMode: 0o640` then. Docker Swarm takes `mode: 0400` on the service's
secret. Docker Compose without Swarm bind-mounts the host file, so `chmod 400` it on the host.

```yaml
volumes:
  - name: app-secrets
    secret: { secretName: api-secrets, defaultMode: 0400 }   # mounted at /run/secrets
```

**A cloud secret manager.** Wrap its SDK; the SDK authenticates with the workload's identity (D1), so there is no
key to bootstrap. Example for AWS Secrets Manager (`@aws-sdk/client-secrets-manager`, your dependency, not the
kit's):

```js
import { SecretsManagerClient, GetSecretValueCommand } from "@aws-sdk/client-secrets-manager";
const client = new SecretsManagerClient({});                  // IAM role of the task or pod, no access keys
export const awsProvider = {
  kind: "aws-secrets-manager",
  async get(name) {
    try {
      const out = await client.send(new GetSecretValueCommand({ SecretId: `prod/api/${name}` }));
      return out.SecretString ?? out.SecretBinary ?? null;
    } catch (e) {
      if (e.name === "ResourceNotFoundException") return null;  // missing: refused as secret_missing
      throw e;                                                   // anything else: 503 secret_provider_failed
    }
  },
};
```

GCP Secret Manager (`accessSecretVersion` on `.../versions/latest`), Azure Key Vault (`getSecret`) and HashiCorp
Vault (KV v2 read) wrap the same way. The store does not copy a provider's error message into its own error: SDK
messages can carry paths or request details. It keeps only the error's `code` or `name`.

## Rotation without a restart (R17, D4)

Reads are cached for `ttlMs` (default `DEFAULT_TTL_MS`, 5 minutes) and then fetched again. Read the secret where you
use it, not once into a module constant, or the cache cannot help.

For a credential that a downstream service can refuse, wrap the use in `useSecret`: on an auth error it drops the
cached value, fetches again and retries once. The default `isAuthFailure` matches HTTP 401 or 403 (`status` or
`statusCode`), PostgreSQL `28P01` and MySQL `ER_ACCESS_DENIED_ERROR`; pass your own as the third argument.

```js
const reply = await secretStore.useSecret("mail-api-key", (key) => mail.send(message, { apiKey: key }));
```

For a database pool, give the driver a function so each new connection reads the current value. node-postgres
accepts one for `password`; check your driver:

```js
const pool = new pg.Pool({ ...config, password: () => secretStore.read("db-password") });
```

Schedule the rotation check daily. `lastRotated` comes from the secret manager's metadata (for example AWS
`DescribeSecret` `LastRotatedDate`, or the `updated_time` of the current Vault KV v2 version):

```js
await secretStore.checkRotation({ "db-password": "2026-10-01T00:00:00Z", "mail-api-key": mailKeyRotatedAt });
// raises secret-rotation-due for anything past rotationDays, or with no date; skips rotationDays: null

**A secret that cannot be rotated.** The consent ledger key (02) signs a chain whose rows carry no key id, so a new
key would break the check of every existing row. Its entry says `rotationDays: null` and `noRotationReason`, and it is
rotated only after an exposure, together with a re-chain the team plans. Any other entry needs a period.
```

## Keep values out of logs (R14)

`secretStore.redact(text)` is a `redactionFilter` for anything the store has loaded. Put it at the last step before
a log line is written, so every logger call is covered. With pino:

```js
const logger = pino({ hooks: { streamWrite: (line) => secretStore.redact(line) } });
```

`redactSecrets(text, values)` does the same for values from elsewhere. Redaction is a backstop: also never log
configuration objects, connection strings or request headers whole.

`toHttp(error)` turns a `SecretError` into a 500 (or 503 when the provider failed) with a generic body: neither the
secret's name nor the error message reaches the client. Log `error.message` and `error.code` on the server; they
name the secret at most, never its value.

## No storage

This utility stores nothing, so it has no adapter, table or transaction. The secret manager is the store.

## TypeScript

`secrets.d.mts` gives full types; no `allowJs` is needed. `read` returns `Promise<string>` for the bundled providers.
A provider that returns bytes types the store as bytes: `createSecretStore<Uint8Array>({ ... })`.

```ts
import { createSecretStore, type SecretInventoryEntry, type SecretProvider } from "../../../dpdp-kit/skill/utilities/secrets/secrets.mjs";
const inventory: SecretInventoryEntry[] = [/* ... */];
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `secrets.mjs` or `secrets.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/secrets/secrets.d.mts
node -e 'import("./skill/utilities/secrets/secrets.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/secrets/secrets.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `secrets.mjs` and every test in `secrets.test.mjs`, keeping each T-ID in the test name. Keep the byte-counting
rule (decode hex and base64 before comparing with `minBytes`) and the rule that no error, alert or HTTP body holds a
value or an unknown name.
