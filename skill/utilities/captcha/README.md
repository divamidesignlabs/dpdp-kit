# CAPTCHA utility (control 29 Add CAPTCHA)

Reference implementation of `captchaVerifier` from [`controls/29-add-captcha.md`](../../controls/29-add-captcha.md):
the object 12's `createAuthThrottle` calls as `verify(token, action, ip?)`. Plain JavaScript, no dependencies, Node 18
or later.

| File | What it is |
|---|---|
| `captcha.mjs` | `createCaptchaVerifier`, the provider adapters (`PROVIDERS`), the in-memory token store, `CaptchaError`, `toHttp` |
| `captcha.d.mts` | TypeScript types for `captcha.mjs`: no `allowJs` and no hand-written types needed |
| `captcha.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real `auditRecorder` (13), registers (27), `createAuthThrottle` (12) and `identifierHasher` (14) on default options |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/captcha/captcha.test.mjs`

## What it does, and what it leaves to 12

**29 answers one question: did a human solve this challenge, for this site and this action?** Which endpoints need
CAPTCHA, when it triggers, the "CAPTCHA required" reply and what an outage means (12 D7) are 12's. The utility holds
no endpoint list and no attempt numbers (R06): 12's policy table (`captcha: "always" | "after" | "never"`) is the
`captchaPolicy`.

| Call | Does | Control |
|---|---|---|
| `verify(token, action, ip?)` | `true` on a pass. `false` for a missing, empty, malformed or oversized token (bytes, not characters; the provider is not called), a reused token, `success: false` (including `timeout-or-duplicate`), a hostname outside `hostnames`, a wrong action (providers that return one), a score under D3 (score providers), or a challenge older than the provider's token lifetime. **Throws `CaptchaError` 503** when the provider is unreachable or times out, answers non-2xx or non-JSON or without a boolean `success`, reports a server-side fault (`invalid-input-secret`, `internal-error`, ... in `PROVIDER_FAULT_CODES`), or when `secretStore` or the token store fails: one `eventLogger.warn` and one alert each, never a pass | R01–R04, R14 |
| `widget(action)` | `{ provider, siteKey, scriptSrc, action }` for the form: the site key and the action name the widget must set (`null` for providers with no action). Never the secret | R08 |
| `purgeExpired()` | Deletes single-use records past the token lifetime; run it on a schedule | R03 |
| `.ready` | Settles once start-up alerts and the kill-switch record are written | R09, R14 |
| `.provisional` | A score provider with no D3 answer (running on the provider's documented start value) | R14 |
| `.disabled` | The kill switch is on (never in production) | R09 |

**Single use (R03).** Before asking the provider, `verify` claims the token's SHA-256 in the token store. A second
claim while the record is live returns `false` without a provider call, and two concurrent requests with one token
get one `true`. The record lives for the provider's token lifetime (Turnstile 300 s, hCaptcha and reCAPTCHA 120 s),
and a reply whose `challenge_ts` is older than that is refused, so a purged record cannot reopen a replay. A token is
used up even if the provider then turns out to be down; the user solves a new one.

**What the provider gets (R13).** The form is built field by field, nothing spread from the request: `secret`,
`response` (the token), `sitekey` for hCaptcha only, and `remoteip` only with `sendRemoteIp: true` (D4) and a value
that is a valid IP address. Never the identifier, form fields or account ids. Warnings and alerts carry the provider
name, a reason code and the action: never the token, the address or the secret.

**Fail closed (R04).** An outage is a throw, never `true`. 12 then refuses with its own 503 (`captchaDown: "closed"`,
the default) or, under D7 degraded, halves its limits and raises `captcha-degraded`. A malformed action name (a coding
error) returns `false`, not a throw, so it can never put 12 into degraded mode.

**Recipient (R12).** The factory refuses to start unless `recipientRegister.get(recipientId)` exists and
`recipientRegister.allowed(recipientId, securityPurposeId)` is true: the provider receives addresses and device
signals, so 27 must list it (country, contract, transfer check) as a recipient of the security-monitoring purpose.

**Self-hosted (D1, R12).** A custom provider with `selfHosted: true` runs on your own infrastructure, so nothing goes to
a recipient and no `recipientRegister` entry (or `recipientId`) is needed. The factory checks that it really is yours,
and needs `environment` to do so:

| Self-hosted provider | Outside production | Production |
|---|---|---|
| `verifyUrl` on one of your `hostnames` (https) | allowed | allowed with `software` set |
| `verifyUrl` on loopback (`localhost`, `127.x`, `::1`; http allowed only here), e.g. a sidecar | allowed | allowed with `software` set |
| `siteverify(form)`: answered in process (no `fetch` needed) | allowed (a stub for tests and local runs) | **refused**: an in-process answer is a stub, not a CAPTCHA |
| any other host | refused: a third-party provider needs a register entry | refused |

"A real self-hosted provider" in production means: a CAPTCHA service you deploy and run (for example a proof-of-work
server such as mCaptcha or ALTCHA's server, or your own challenge service) answering a siteverify-compatible endpoint on
your hostnames or loopback; a host that is not a reserved test name (`.invalid`, `.test`, `.example`, `.localhost`);
and `software` naming what runs there, so the review can check it. The checks after the reply (success, hostname,
action, age, single use, 503 on outage) are the same as for any provider. Third-party providers still need the register.

**Kill switch (R09).** `disabled: true` needs `environment`, and is refused at start when that is missing or
`production` / `prod`. When on, `verify` returns `true` without the provider (12's limits and lock still apply, T07),
a `config.change` record is written by the service actor `captcha-verifier` (resourceId `captcha`, changedFields
`["disabled"]`) and `captcha-disabled` is raised (`audited: false` if the record failed).

### Providers (D1)

| `provider` | Checks | Note |
|---|---|---|
| `"turnstile"` | success, hostname, action, age (300 s) | Token at most 2048 bytes. Managed mode is accessible by default |
| `"hcaptcha"` | success, hostname, age (120 s) | No action is returned; `sitekey` is sent. The Enterprise `score` is a risk score (higher = bot) and is not read |
| `"recaptcha-v3"` | success, hostname, action, score (D3), age (120 s) | reCAPTCHA actions allow letters, digits, `/` and `_` only: 12's `password-reset` becomes `password_reset` (use `widget(action).action`) |
| `"recaptcha-v2"` | success, hostname, age (120 s) | Checkbox with an audio path |
| `{ name, verifyUrl, tokenLifetimeSeconds, ... }` | as declared | A siteverify-compatible `https` endpoint; `scores: true` needs `minScore`. A third party needs its register entry |
| `{ name, selfHosted: true, verifyUrl or siteverify, tokenLifetimeSeconds, software?, ... }` | as declared | Yours: no register entry; see "Self-hosted" above |

### Alerts

`captcha-provider-unreachable` (provider, reason, optional `status` or `code`), `captcha-store-unavailable`,
`captcha-provisional` (D3 unset: provider, `minScore`), `captcha-disabled` (environment, audited). Thresholds and
routing: see 16.

## Wire it up

**Import path:** relative from *your* file. From `server/src/dpdp/captcha.ts` the kit is at
`../../../dpdp-kit/skill/utilities/captcha/captcha.mjs`; siblings as `./bindings.js`.

```ts
// server/src/dpdp/captcha.ts
import { createCaptchaVerifier } from "../../../dpdp-kit/skill/utilities/captcha/captcha.mjs";
import { createAuthThrottle } from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
import { alertSink, auditRecorder, captchaTokenStore, clientAddressResolver, clockSource, eventLogger, identifierHasher,
  notifier, rateLimiter, registers, secretStore, authorizationGuard } from "./bindings.js";

export const captchaVerifier = createCaptchaVerifier(
  { fetch: globalThis.fetch, secretStore, adapter: captchaTokenStore, clockSource, alertSink, eventLogger, auditRecorder,
    recipientRegister: registers.recipientRegister },
  { provider: "turnstile", siteKey: "0x4AAAAAAA...", hostnames: ["app.example.in"], recipientId: "cloudflare-turnstile",
    securityPurposeId: "security-monitoring" },                // D1; minScore only for score providers (D3); D4 off
);
await captchaVerifier.ready;
// Replaces 12's provisional `captchaVerifier: null, captcha: "none"`: drop that option when this goes in.
export const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier,
  auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: "security-monitoring" });
```

Routes call 12 (`authThrottle.signin`, `.gate`, `.otpSend`) with `req.body.captchaToken`, and map a throw with 12's
`toHttp`: 12 catches this verifier's 503 and throws its own (D7 closed). Call this `toHttp` only if you call `verify`
directly. The actor of any audit record comes
from the server session via 13's `auditContext`; the only record this utility writes itself is the kill switch's.

**Secret:** add `captcha-secret` to 26's `secretInventory` (owner, rotation). It is read on every check, so a rotation
needs no restart. **Recipient:** add the provider to `recipientRegister` and to the security purpose's `recipients`.

### Frontend (captchaWidget)

Serve `captchaVerifier.widget("signup")` to the page; load `scriptSrc`, render with `siteKey` and set `action`
(Turnstile `data-action`, reCAPTCHA v3 `grecaptcha.execute(siteKey, { action })`). Send the token as `captchaToken`;
**reset the widget after every attempt** (tokens are single use). Allow the provider's script and frame origins in
10's CSP.

**Accessibility (R11, WCAG 2.2 SC 3.3.8):** choose a mode that needs no puzzle: Turnstile managed or invisible,
reCAPTCHA v3, hCaptcha with its accessibility option (or passive mode on Enterprise), reCAPTCHA v2 with its audio
path. Label the container, keep the page usable by keyboard, and do not time out the form while the challenge runs.
The utility cannot test this: check each form with keyboard only and a screen reader (T11).

## Token store adapter

`createMemoryAdapter()` is the readable reference (one process only). Production uses one table shared by every
instance. Each method is a single statement; it never runs inside another utility's transaction, and the verifier
calls nothing else while it runs (Rule 9 does not apply: no `adapter.transaction`).

```sql
-- PostgreSQL
CREATE TABLE captcha_tokens (token_hash char(64) PRIMARY KEY, expires_at timestamptz NOT NULL);
-- SQLite
CREATE TABLE captcha_tokens (token_hash TEXT PRIMARY KEY, expires_at TEXT NOT NULL) WITHOUT ROWID;   -- ISO 8601 UTC
```

| Method | PostgreSQL | SQLite |
|---|---|---|
| `claim(tokenHash, expiresAt, now)` | `INSERT INTO captcha_tokens VALUES ($1, $2) ON CONFLICT (token_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at WHERE captcha_tokens.expires_at <= $3` → `rowCount === 1` | same with `?` and `excluded.expires_at`; `changes === 1` |
| `purge(now)` | `DELETE FROM captcha_tokens WHERE expires_at <= $1` → `rowCount` | `DELETE ... WHERE expires_at <= ?` → `changes` |

The insert is atomic, so two instances claiming one token get one `true`. With better-sqlite3 the calls are
synchronous single statements: wrap them in `async` functions; no `BEGIN` is needed. If the app shares one connection
and queues its statements, put these through the same queue. A store error makes `verify` throw 503 (fail closed).

## TypeScript

`captcha.d.mts` gives full types; `globalThis.fetch`, 26's `createSecretStore`, 13's `createAuditRecorder` and 27's
`recipientRegister` fit the bindings as they are, and the result fits 12's `CaptchaVerifier` with no cast. Requires
`"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `captcha.mjs` or `captcha.d.mts`, run from the kit root:

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/captcha/captcha.d.mts
node -e 'import("./skill/utilities/captcha/captcha.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/captcha/captcha.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```
