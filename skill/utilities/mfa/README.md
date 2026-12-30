# MFA utility (control 06 Integrate SSO/MFA)

Reference implementation of `authPolicy` and `secondFactorService` from
[`controls/06-integrate-sso-mfa.md`](../../controls/06-integrate-sso-mfa.md): the second step after 12's password
check, TOTP, passkeys (through your WebAuthn library), SMS fallback, recovery codes, step-up, password rules, reset
links, support reset and federated sign-in with issuer+subject linking. Plain JavaScript, Node 18 or later,
`node:crypto` only.

| File | What it is |
|---|---|
| `mfa.mjs` | `loadAuthPolicy`, `createMfa`, password helpers, RFC 6238 TOTP, `verifyIdToken`, in-memory adapter |
| `mfa.d.mts` | TypeScript types: no `allowJs` and no hand-written types needed |
| `mfa.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real 13 recorder, 07 guard, 09 sessions, 12 limiter, 14 recorder and 26 secret store |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/mfa/mfa.test.mjs`

## What it does

| Call | Does | Control |
|---|---|---|
| `loadAuthPolicy({ routes, ...D1-D8 })` | Validates the sign-in route inventory (each route with its kind and factors) and the decisions. Email, PIN and security questions are refused as factors; SMS alone is refused; D3 "required" needs passkeys. `checkRoutes(found)` lists routes a code search found that the inventory lacks | R01, R04, R06 |
| `mfa.afterPassword(ctx, { route, accountId, identifierHash, priorFailures, channel })` | Call after 12's `authThrottle.signin` returned 200. Only these keys are read. Unlisted route: 500. The second step is decided from 07's live roles (D1: staff, any role; D3: a privileged or unknown role needs a passkey), never from the request. An account with factors always gets the second step. SSO-enforced accounts (D4) get the same 401 as a wrong password. Returns a 09 session (`200`) or a single-use 256-bit challenge (`202`, no session); writes 14's `auth.signin` in the same transaction | R01-R04, R11, R15, R18 |
| `mfa.complete(ctx, { challenge, method, code / credentialId + assertion })` | Counts the check on 12's `otp-verify` (`mfa:<accountId>`, across codes), checks the proof, consumes the challenge, and creates a new 09 session whose transaction writes 14's `auth.mfa` (or `auth.recovery` for a recovery code). Every failure is `SIGN_IN_FAILED`, 12's body | R04, R05, R07, R11, R15, R19 |
| `mfa.sendCode(ctx, { challenge })` | SMS code (D2 fallback) on 12's `otp-send`, bound to its challenge, never longer-lived than it; a new code keeps the check count | R06, R07 |
| `mfa.beginStepUp` / `completeStepUp` / `requireStepUp(session, action)` | D7: a challenge bound to the session; success marks the session fresh for D7's minutes (with 14's `auth.stepup` in the same transaction); `requireStepUp` throws 401 `step_up_required`. An MFA sign-in counts as fresh | R14 |
| `mfa.identityVerifier` | The conventions `identityVerifier`: `strength: "step-up"` is checked here (pass it to 18, 19 and 31, no wrapper needed); other strengths go to your own `identityVerifier`. A second factor (`proof: { challenge, method, code... }` from `beginStepUp`) answers `method: "step-up"`, `assurance: "multi"`. An account with no factor whose role D1 does not require one (a learner) proves step-up with `proof: { method: "password", password }`: checked against `credentialStore.passwordHash`, counted on 12's `otp-verify`, recorded by 14 as `auth.stepup`, and answered `method: "password"`, `assurance: "single"`. An account whose role requires a factor and holds none, or that holds a factor, is refused the password route (fail closed) | R14 |
| `startEnrolment` / `confirmEnrolment(auth, ctx, ...)` | `auth` is `{ session }` (fresh step-up once the account has a factor) or `{ challenge }` (first factor at sign-in, only when the account has none; a passkey for D3 accounts; it finishes the sign-in). TOTP seeds sealed in the kit's `v1:` format; passkey origin and RP ID re-checked; SMS only beside TOTP or a passkey; recovery codes shown once and stored as hashes. Writes `auth.factor.change`, sends `mfa-factor-changed`, ends the account's other 09 sessions | R05-R07, R12, R14 |
| `revokeFactor(session, ctx, { accountId, factorId })` | The person or staff with `mfa:revoke`, after a fresh step-up | R12, R14 |
| `supportReset(session, ctx, { accountId, proof })` | D6: staff with `mfa:reset` and a fresh step-up; the person checked by your `identityVerifier` at `assisted`; every factor revoked, sessions ended, a notice; never a session | R12 |
| `changePassword(session, ctx, { newPassword, currentPassword? })` | An account with a factor needs a fresh step-up (401 `step_up_required`); one with none whose role D1 does not require one passes `currentPassword` (401 `reauth_failed` when wrong or missing, counted on 12's `otp-verify`); one whose role requires a factor and holds none: 409 `no_second_factor` | R08, R14 |
| `changePassword`, `requestReset`, `redeemReset` | Length (15 alone, 8 with MFA, up to 256 characters), breached list, scrypt with a salt per password; reset links of 256 random bits, single-use, `resetLinkMinutes`; the same answer whether the account exists; a reset ends every session and never signs in | R08-R10, R12, R15 |
| `federatedSignIn(ctx, { issuer, idToken, nonce })` | `verifyIdToken`: allowed algorithm (never `none` or HMAC), signature against the issuer's JWKS, `iss`, `aud`/`azp`, `exp`, `iat`, `nonce`; one use per token; linked by issuer+subject only (D5 link-only); `amr`/`acr` checked, otherwise the app's own second step | R16-R18 |
| `link(session, ...)`, `preLink(staffSession, ...)` | Link an identity (fresh step-up), or staff with `mfa:link` link a pre-created account; `auth.link` | R17, R19 |
| `checkPassword`, `hashPassword`, `verifyPassword(stored, pw)` | Use `verifyPassword(null, pw)` for an unknown account, so every check costs one scrypt | R08, R10, R15 |
| `purgeExpired()` | Deletes expired challenges, reset links, step-up marks and seen ID tokens; run on a schedule | |

**What stays the host's job:** the password check itself inside 12's `signin` (`verifyPassword`, equal timing for
unknown accounts), the WebAuthn library (`webauthnVerifier`), fetching and caching the issuer's JWKS, the OIDC
redirect, `state` and PKCE (11), the breached-password list, contact changes (T10: the code goes to a contact
`notifier` cannot reach yet; gate the change with `requireStepUp(session, "contact.change")`), and the cookies.

**D8 and D5.** The utility offers no "remember this device" and no automatic account creation on first SSO sign-in:
`loadAuthPolicy` accepts only `rememberDevice: "never"` and `firstSsoSignIn: "link-only"`.

## Wire it up

**Import path:** from a file in `server/src/dpdp/`, the kit is `../../../dpdp-kit/skill/utilities/mfa/mfa.mjs`.
Siblings come from `./bindings.js`. Build it after 07, 09, 12, 13, 14 and 26 (utilities README, "Order").

```js
// server/src/dpdp/mfa.ts
import { createMfa, loadAuthPolicy, verifyPassword, toHttp } from "../../../dpdp-kit/skill/utilities/mfa/mfa.mjs";
import { auditRecorder, auditContext, authorizationGuard, roleStore, secretStore, notifier, alertSink, clockSource,
  sessionStore, rateLimiter, attempts, authThrottle, credentialStore, identityVerifier, webauthnVerifier,
  identityProviderClient, mfaAdapter } from "./bindings.js";

export const authPolicy = loadAuthPolicy({
  routes: [{ method: "POST", path: "/api/login", kind: "password", factors: ["password"] },
           { method: "POST", path: "/api/login/second", kind: "second-factor", factors: ["passkey", "totp", "sms", "recovery"] },
           { method: "GET", path: "/api/sso/callback", kind: "sso", factors: ["sso"] },
           { method: "POST", path: "/api/reset", kind: "recovery", factors: ["reset-link"] }],   // every route (R01)
  identityProviders: { "https://login.example.in": { clientId: "app" } },                       // D4 enforced by default
});
export const mfa = createMfa({ adapter: mfaAdapter, authPolicy, sessionStore, rateLimiter, attempts, auditRecorder,
  authorizationGuard, roleStore, secretStore, notifier, alertSink, clockSource, credentialStore, identityVerifier,
  webauthnVerifier, identityProviderClient },
  { securityPurposeId: "security-monitoring", origin: "https://app.example.in", rpId: "example.in", totpIssuer: "Example" });

app.post("/api/login", async (req, res) => {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  try {
    const out = await authThrottle.signin(req, { identifier: req.body.identifier, captchaToken: req.body.captchaToken },
      async () => { const a = await accounts.byIdentifier(req.body.identifier);                 // your users table
        return { ok: await verifyPassword(a?.passwordHash ?? null, String(req.body.password ?? "")), accountId: a?.id ?? null }; }, ctx);
    if (out.status !== 200) { /* 14 records the failure: attempts/README.md */ return res.status(out.status).set(out.headers).json(out.body); }
    const next = await mfa.afterPassword(ctx, { route: { method: req.method, path: req.path }, accountId: out.accountId,
      identifierHash: out.identifierHash, priorFailures: out.priorFailures });
    if (next.status === 200) return res.set("Set-Cookie", next.session.cookie).json({ warnAt: next.session.warnAt });
    res.status(202).json({ challenge: next.challenge, methods: next.methods, enrolRequired: next.enrolRequired, webauthnChallenge: next.webauthnChallenge });
  } catch (e) { const { status, headers, body } = toHttp(e); res.status(status).set(headers).json(body); }
});
app.post("/api/login/second", async (req, res) => {
  try {
    const { session } = await mfa.complete(auditContext.fromRequest(req, { publicRoute: true }),
      { challenge: req.body.challenge, method: req.body.method, code: req.body.code, credentialId: req.body.credentialId, assertion: req.body.assertion });
    res.set("Set-Cookie", session.cookie).json({ warnAt: session.warnAt });                    // new session ID (R11)
  } catch (e) { const { status, headers, body } = toHttp(e); res.status(status).set(headers).json(body); }
});
// A D7 action: the session comes from 09's sessionGuard.check, never the body.
//   await mfa.requireStepUp(req.session, "export.bulk");          // 401 step_up_required -> client runs begin/completeStepUp
// 18, 19 and 31: pass mfa.identityVerifier as their identityVerifier (it checks "step-up", forwards the rest to yours).
// 14's records carry the User-Agent when ctx has it: mfa.afterPassword({ ...ctx, userAgent: req.get("user-agent") }, ...),
// and the same for complete, the step-up calls and changePassword (14 needs its redactionFilter to record it).
```

Add to 07's catalogue, each with `event: null` (this utility writes its records): `mfa:revoke` (`self: true`),
`mfa:reset` and `mfa:link` (staff). Add `mfa-seal-key` (32+ bytes, kind encryption key) to 26's inventory.

### Bindings

| Binding | Called as |
|---|---|
| `adapter` | Below. Every call inside `transaction(work)` with its `tx` |
| `authPolicy` | `loadAuthPolicy(...)`'s result |
| `sessionStore` | 09: `create(actor, ctx, { onCreated })` (14's success record inside it), `terminateAllFor(accountId, { ctx, exceptSessionRef?, reason? })` |
| `rateLimiter` | 12: `consume("otp-verify", "mfa:<accountId>")` per check, `consume("otp-send", ...)` per SMS; `policy("otp-verify").codeLifetimeSeconds` is the challenge life |
| `attempts` | 14: `record(ctx, { flow, outcome, category?, userAgent?, ... }, { tx? })` for `auth.signin`, `auth.mfa`, `auth.stepup`, `auth.recovery`. A second-step failure names the account the password proved as actor. `userAgent` is `ctx.userAgent` when the host put it there, on success and failure records |
| `auditRecorder` | 13: `auth.factor.change`, `auth.recovery` (support reset), `auth.password.change`, `auth.link`; inside the transaction with `write(tx, event)` |
| `authorizationGuard`, `roleStore` | 07: `require(actor, "mfa:...", accountId, ctx)`; `catalogue.role(id).privileged` and `rolesFor(accountId)` for D1/D3 |
| `secretStore` | 26: `read("mfa-seal-key")` before a transaction opens |
| `notifier` | `send(accountId, "mfa-code", { code }, { channels: ["sms"] })`, `"mfa-factor-changed" { kind, change }`, `"password-changed" {}`, `"password-reset" { resetToken, expiresAt }` (build the link from the token), `"identity-linked" { issuer }` |
| `credentialStore` | Host: `isBreached(password)` (true/false; a throw refuses with 503), `setPasswordHash(accountId, hash)`, and `passwordHash(accountId)` (the stored `hashPassword` string or null; a throw is 503) for the password step-up of accounts with no factor. Without `passwordHash` that step-up is refused with 409 `password_check_unavailable` |
| `identityVerifier` | Host: `verify({ subjectId, strength: "assisted", proof })` for support reset |
| `webauthnVerifier` | Host over a WebAuthn library: `verifyAssertion` / `verifyRegistration` returning `verified`, `origin`, `rpId`, `userVerified`, `counter`, `credentialId`, `publicKey` |
| `identityProviderClient` | Host: `jwks(issuer)` returns `{ keys }` (cached from discovery). A throw is 503 |
| `alertSink`, `clockSource` | `mfa-provisional`, `mfa-notice-failed`, `mfa-audit-failed`, `mfa-step-up-unrecorded` |

### Restrict on doubt

- Roles cannot be read: 503 `policy_unavailable`, no session. A role not in the catalogue counts as privileged.
- Breached-password list down: 503, the reset link stays usable. A 12 counter error is not caught here (12 D4).
- IdP keys cannot be fetched: 503.
- A step-up mark that could not be written after sign-in: alert, and the next D7 action asks again.
- `resetLinkMinutes` defaults to `"TBD — owner"`: it runs at 15 minutes, is listed in `mfa.provisional` and raises
  `mfa-provisional`. Refuse production on it if you must: `if (prod && mfa.provisional.length) throw ...`.

## Adapter

Three tables. Tokens are stored only as SHA-256 hashes inside `key`; TOTP seeds only sealed (`v1:`); recovery codes
only as hashes.

**PostgreSQL:**

```sql
CREATE TABLE mfa_factor (factor_id text PRIMARY KEY, account_id text NOT NULL, kind text NOT NULL, status text NOT NULL,
  data jsonb NOT NULL, created_at bigint NOT NULL, updated_at bigint NOT NULL);
CREATE INDEX mfa_factor_account ON mfa_factor (account_id);
CREATE TABLE mfa_token (key text PRIMARY KEY, kind text NOT NULL, account_id text, expires_at bigint NOT NULL,
  used_at bigint, data jsonb NOT NULL);
CREATE INDEX mfa_token_expires ON mfa_token (expires_at);
CREATE TABLE mfa_link (issuer text NOT NULL, subject text NOT NULL, account_id text NOT NULL, created_at bigint NOT NULL,
  PRIMARY KEY (issuer, subject));
CREATE INDEX mfa_link_account ON mfa_link (account_id);
-- transaction:   BEGIN ... COMMIT on one pooled client
-- factorsFor:    SELECT * FROM mfa_factor WHERE account_id = $1 FOR UPDATE
-- putFactor:     INSERT ... ON CONFLICT (factor_id) DO UPDATE SET status = excluded.status, data = excluded.data, updated_at = excluded.updated_at
-- token:         SELECT * FROM mfa_token WHERE key = $1 FOR UPDATE
-- putToken:      INSERT ... ON CONFLICT (key) DO UPDATE SET used_at = excluded.used_at, data = excluded.data, expires_at = excluded.expires_at
-- deleteExpired: DELETE FROM mfa_token WHERE expires_at <= $1
-- link:          SELECT * FROM mfa_link WHERE issuer = $1 AND subject = $2
-- linksFor:      SELECT * FROM mfa_link WHERE account_id = $1
-- putLink:       INSERT ... ON CONFLICT DO NOTHING  (false when no row was inserted)
```

**SQLite (better-sqlite3):** the same tables with `TEXT`/`INTEGER` and `data TEXT` (JSON), `WITHOUT ROWID` on
`mfa_token` and `mfa_link`; `INSERT ... ON CONFLICT(...) DO UPDATE` as above, no `FOR UPDATE`. better-sqlite3 is
synchronous but the utility awaits between statements, so open each transaction with `BEGIN IMMEDIATE` and run
**every** statement on the shared connection through one queue (09's and 13's too), exactly as
`ratelimit/README.md` shows for its store. The utility calls nothing but this adapter and `auditRecorder.write(tx,
...)` (or 14's `record` with `tx`) inside a transaction, so the shared connection cannot deadlock (utilities rule 9);
the no-deadlock test proves it.

## TypeScript

`mfa.d.mts` gives full types. The real `createSessions(...).sessionStore`, `createRateLimiter(...)`,
`createAttemptRecorder(...)`, `createAuditRecorder(...)`, `createAuthorizationGuard(...)`, `createMemoryRoleStore(...)`
and `createSecretStore(...)` fit the bindings with no cast; `afterPassword` returns 09's own session type. Requires
`"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `mfa.mjs` or `mfa.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/mfa/mfa.d.mts
node -e 'import("./skill/utilities/mfa/mfa.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/mfa/mfa.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `mfa.mjs` and every test in `mfa.test.mjs`, keeping the T-IDs. Keep TOTP as RFC 6238 (SHA-1, 6 digits, 30 s),
the sealed `v1:` format (AES-256-GCM, HKDF info `dpdp-kit mfa v1`, additional data `info\naccountId\nfactorId`) and the
scrypt string format if another service reads the same rows.
