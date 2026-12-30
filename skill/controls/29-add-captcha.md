# Control 29: Add CAPTCHA (bot challenge, verified on the server)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 29 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature (frontend + backend) |
| Category | Security safeguards, anti-automation |
| DPDP | Act s.8(5); Rules r.6(1)(b), r.6(1)(g). The law does not name CAPTCHA; this control is one way to meet the duty |
| Also | OWASP Automated Threats (OAT-007 credential cracking, OAT-008 credential stuffing); OWASP ASVS 5.0 V6; WCAG 2.2 SC 3.3.8 |
| Commencement | r.6 security safeguards: 13 May 2027. s.8(5): from its notified date. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | The product has password sign-in, OTP sending, self sign-up, password reset or a public form |
| Not applicable when | SSO-only products with none of those; record the decision in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `captchaVerifier`, `captchaPolicy`, `captchaWidget`, `rateLimiter`, `secretStore`, `eventLogger`, `alertSink`, `auditRecorder`, `recipientRegister`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/captcha/` (`captcha.mjs`, types in `captcha.d.mts`, tests in `captcha.test.mjs` named by T-ID): the `captchaVerifier` 12's `createAuthThrottle` calls |
| Related controls | 01 Privacy notice, 12 Rate limits, 14 Failed attempts, 26 Secrets, 27 Data-flow map, 31 Rights and grievance desk |

## 1. Objective

Bots cannot cheaply brute-force sign-in, spam OTPs, mass-register or flood public forms: where 12 says a challenge is
due, the server verifies a CAPTCHA token with the provider, and a provider outage never counts as a pass. This is part
of the "reasonable security safeguards" of s.8(5) and the access control of r.6(1)(b).

## 2. Scope

**In scope:** the provider, the widget on each form 12 marks, server verification of the token, the provider's
`recipientRegister` row and the kill switch.

**Owned elsewhere:** which endpoints need CAPTCHA, when it triggers, what happens when the provider is down (12 D7)
and the "CAPTCHA required" reply (see 12); limits and lockout (see 12); the record of each failed attempt (see 14);
the secret key's storage and rotation (see 26); the recipient row's format and transfer check (see 27); whether the
notice names the provider (see 01).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(5) | "reasonable security safeguards to prevent personal data breach" | Law |
| L2 | r.6(1)(b), r.6(1)(g) | Measures "to control access to the computer resources", and effective technical measures | Rule |
| S1 | OWASP Automated Threats (OAT-007, OAT-008); OWASP ASVS 5.0 V6 | Anti-automation checked on the server; no enumeration through failure messages | Standard |
| S2 | WCAG 2.2 SC 3.3.8 | No cognitive function test is the only way to authenticate | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |
| P2 | see 12, 26, 27, 01 | Rule owned by another control; restated here only to wire it | Policy |

The law does not name CAPTCHA. L1 and L2 set the duty; S1 and S2 are one way to meet it.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Provider | Cloudflare Turnstile / hCaptcha / reCAPTCHA / self-hosted (for example a proof-of-work challenge) | Turnstile or hCaptcha, because they collect less for advertising; self-hosted if users' networks block third parties or the transfer check in 27 fails | Security lead |
| D2 | Per-tenant opt-out | None / opt-out with a written business reason | None; an opt-out needs a written business reason and stays server-side | Security lead |
| D3 | Score threshold (score-based providers only, such as reCAPTCHA v3) | A value from 0 to 1 | `TBD — Security lead`, tuned on the provider's score data. Until set: the provider's documented starting value (0.5 for reCAPTCHA v3), flagged provisional and alerted | Security lead |
| D4 | Send the client address to the provider | Do not send / send as `remoteip` | Do not send: the provider already sees it through the widget, and sending it again adds a copy of personal data | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every protected request is verified on the server through `captchaVerifier.verify(token, action, ip?)`; the widget alone protects nothing, and a missing or empty token is a failed check | MUST | L1, L2, S1 | T01 |
| R02 | `captchaVerifier` calls the provider's verify API with the secret key and checks `success` and `hostname`, plus `action` and the D3 score threshold where the provider returns them | MUST | S1 | T02, T14 |
| R03 | A missing, expired or reused token (`timeout-or-duplicate`) is rejected; the verifier keeps its own single-use record, so a replay fails even if the provider would accept it | MUST | S1 | T03 |
| R04 | On provider error (unreachable, timeout, bad response, server-side misconfiguration), `verify` throws an error with status 503, `eventLogger` records it and `alertSink` is alerted; it returns false only for a failed check. A provider error is never a pass. Whether the request is refused or goes on in degraded mode is decided by 12 (D7) | MUST | S1, P2 | T04 |
| R05 | Whether a request needs CAPTCHA is decided by `captchaPolicy` on the server, never by a client flag, header or body field | MUST | S1 | T05 |
| R06 | Endpoints, triggers, degraded mode and the "CAPTCHA required" reply come from 12; this control sets no numbers of its own for them | MUST | P2 | T06 |
| R07 | CAPTCHA never replaces rate limits or lockout | MUST | P2 | T07 |
| R08 | The secret key lives in `secretStore`; only the site key reaches the frontend | MUST | P2 | T08 |
| R09 | Any kill switch is environment-level, audited, and off in production | MUST | P1 | T09 |
| R10 | Failure messages are generic and identical for existing and unknown accounts | MUST | S1, P2 | T10 |
| R11 | The challenge has an accessible path (invisible or managed mode, or audio), and no cognitive puzzle is the only option | MUST | S2 | T11 |
| R12 | A third-party provider is in `recipientRegister` with its country and contract, as a recipient of the security-monitoring purpose; whether the notice names it follows 01 D3. A self-hosted provider (D1) needs no entry, but only when it runs on the app's own hosts or loopback, and in production it is a real deployment, never an in-process stub | MUST | L1, P2 | T12 |
| R13 | The server sends the provider only the secret key, the token, the site key where the provider asks for it, and the client address only when D4 says so; never an identifier, form field or account data | MUST | L1, P1 | T13 |
| R14 | A score-based provider with no D3 answer runs on the provider's documented starting threshold, is marked provisional and raises one alert at start | MUST | P1 | T14 |

## 6. Configuration baseline

`captchaPolicy` is 12's policy table: the `captcha` field of each policy (`always`, `after`, `never`), applied by 12's
`authThrottle`. `captchaWidget` is the provider's script on each matching form, configured from `widget(action)`.

| Setting | Required value | Where |
|---|---|---|
| Provider | D1 answer | `provider` option |
| Secret key | `captcha-secret` in `secretStore`, in `secretInventory` with an owner and rotation (26) | Secret store |
| Site key | Public; the only key in frontend code | `siteKey` option, widget |
| Hostnames | Every hostname the forms are served from; nothing else | `hostnames` option |
| Score threshold | D3 answer (score providers only) | `minScore` option |
| Client address to provider | Off unless D4 says send | `sendRemoteIp` option |
| Provider timeout | 3 s, then a 503 (12 D7 decides the outcome) | `timeoutMs` option |
| Single-use record | Shared by every instance; expired rows purged on a schedule | Token store, `purgeExpired()` |
| Kill switch | Off in production; elsewhere names the environment and writes `config.change` | `disabled` + `environment` options |
| Widget mode | Managed or invisible (Turnstile managed, reCAPTCHA v3, hCaptcha with its accessibility option) | Frontend |
| CSP | The provider's script and frame origins only (see 10) | Security headers |
| Recipient row | Provider listed with country, contract and transfer check, recipient of the security purpose | `recipientRegister` (27) |

## 7. Flow

```mermaid
flowchart TD
    A[verify token, action, ip] --> K{kill switch on? non-production only}
    K -- yes --> P[pass; 12's limits still apply]
    K -- no --> B{token present and well formed?}
    B -- no --> F[false]
    B -- yes --> C{first use of this token?}
    C -- no --> F
    C -- store down --> X[throw 503, warn, alert]
    C -- yes --> D[POST secret and token to the provider]
    D -- unreachable, bad reply, our config fault --> X
    D --> E{success, hostname, action, score, not expired?}
    E -- no --> F
    E -- yes --> T[true]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project: take the in-scope endpoints and triggers from 12; note how requests reach the server.
   Resolve the bindings and ask D1–D4.
2. **Keys and register:** put the secret key in `secretStore` (26); add the provider to `recipientRegister` as a
   recipient of the security-monitoring purpose (27); check the notice against 01 D3.
3. **Verifier:** build `captchaVerifier` once with `createCaptchaVerifier` and pass it to 12's `createAuthThrottle`,
   which applies `captchaPolicy` to every in-scope endpoint. Keep 12's `captchaDown` (D7) as decided.
4. **Alerts:** route `captcha-provider-unreachable`, `captcha-store-unavailable`, `captcha-provisional` and
   `captcha-disabled` through `alertSink`; provider errors are `eventLogger.warn` lines, not audit events.
5. **Widget:** add `captchaWidget` to the matching forms with `widget(action)`; send the token; reset the widget after
   each attempt; check keyboard and screen-reader use.
6. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see ../utilities/captcha/README.md).
import { createCaptchaVerifier, createMemoryAdapter } from "../../../dpdp-kit/skill/utilities/captcha/captcha.mjs";
import { createAuthThrottle, toHttp } from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";

export const captchaVerifier = createCaptchaVerifier({ fetch: globalThis.fetch, secretStore, adapter: captchaTokenStore,
  clockSource, alertSink, eventLogger, auditRecorder, recipientRegister: registers.recipientRegister },
  { provider: "turnstile", siteKey: "0x4AAAAAAA...", hostnames: ["app.example.in"], recipientId: "cloudflare-turnstile",
    securityPurposeId: "security-monitoring" });                             // D1; D3 unset: not a score provider; D4: off
// 12 decides when (captchaPolicy) and what an outage means (D7); 29 only answers true, false or throws 503.
export const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier,
  notifier, auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: "security-monitoring" });

export async function postSignup(req, res) {
  try {
    const gate = await authThrottle.gate(req, "signup", { captchaToken: req.body.captchaToken });
    if (!gate.allowed) return res.status(gate.status).set(gate.headers).json(gate.body);   // captchaRequired: true, or 429
    // ... create the account
  } catch (error) {
    const { status, headers, body } = toHttp(error);                         // 503 when the provider is down (D7 closed)
    res.status(status).set(headers).json(body);
  }
}
// The form: res.json(captchaVerifier.widget("signup")) gives { provider, siteKey, scriptSrc, action }, never the secret.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (req.headers["x-skip-captcha"] === "true") return next()` | The client switches the control off | R05 |
| `if (!req.body.captchaToken) return next()` | A missing token is treated as a pass | R01 |
| `try { await verifyToken(t) } catch { return next() }` | A provider error fails open | R04 |
| Checking only `success` | A token solved on another site, or for another form, passes | R02 |
| Trusting the provider alone to refuse a reused token | A provider idempotency or retry path can answer success twice | R03 |
| `const CAPTCHA_SECRET = "0x4AAA..."` in frontend or server code | The secret ships in the bundle or the repository | R08 |
| `CAPTCHA_DISABLED=true` read in every environment, production included | The kill switch is on in production, unrecorded | R09 |
| Sending `email` or `userId` to the provider "for better scoring" | Extra personal data goes to a third party | R13 |
| An image puzzle as the only path | Users who cannot solve it cannot sign in | R11 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/captcha/captcha.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Call `verify` with no token, an empty one and a malformed one; send 12's signup gate no token; call each in-scope endpoint directly (curl) without a token | `false`, the provider not called; the endpoint's normal failure status with `captchaRequired: true` (12) | T, unit and end to end |
| T02 | R02 | Verify a token minted for another hostname, one with no hostname, one for another action, one with no action; a reCAPTCHA token for `password-reset`; an hCaptcha token | Each rejected with a warning; the reCAPTCHA action `password_reset` passes; hCaptcha is checked on hostname only; the request goes to the provider's verify URL with the secret | T, unit |
| T03 | R03 | Replay a token that passed, with a provider that would accept it; send one token twice at once; a `timeout-or-duplicate` reply; a token older than the provider's lifetime; one with no timestamp; one over the byte limit | Each rejected; the replay without asking the provider; exactly one of the concurrent pair passes | T, unit |
| T04 | R04 | Block the provider; make it hang past the timeout; answer 500, non-JSON, a reply without `success`, `invalid-input-secret`; make `secretStore` and the token store fail; repeat through 12 with D7 closed and degraded | `verify` throws with status 503 each time, one warning and one alert, no token, address or secret in either; 12 refuses with 503, or in degraded mode goes on and raises `captcha-degraded` | T, unit |
| T05 | R05 | Send `x-skip-captcha: true` and `captchaRequired: false` in the body to 12's gate | No effect: CAPTCHA still required | T, unit |
| T06 | R06 | Grep the CAPTCHA code for endpoint lists, attempt counts or trigger numbers | None; they come from 12's policies | E |
| T07 | R07 | With CAPTCHA switched off in a test environment, fail sign-in 10 times for one identifier, then use the right password | 12's lock still refuses it (`account_locked`) | T, unit |
| T08 | R08 | Read `widget(action)`; rotate the secret in `secretStore` between two checks; grep the frontend build for the secret key | Site key, script and action only; the second check uses the new secret with no restart; no hit in the build | T, unit; E |
| T09 | R09 | Turn the kill switch on with environment `production`, `prod` and none; then in `ci`; make the audit write fail; read the production config | Refused at start three times; in `ci` a `config.change` record by the service actor and a `captcha-disabled` alert, and verify passes without the provider; the alert says the record failed; production has it off | T, unit; E |
| T10 | R10 | After 3 failures, a CAPTCHA failure on an existing and an unknown account through 12's sign-in | Same status and body; category `captcha_required` | T, unit |
| T11 | R11 | Complete the challenge on each form with keyboard only and with a screen reader; list the modes offered | Completed both ways; no puzzle-only path | T, rendered UI; E |
| T12 | R12 | Start the verifier with the provider missing from `recipientRegister`, and listed for another purpose only; start a self-hosted provider on a third-party host, and an in-process stub in production; compare the notice with 01 D3 | Refused at start every time; a self-hosted provider on the app's hosts or loopback starts with no entry; the notice matches 01 D3 | T, unit; E |
| T13 | R13 | Capture the provider request for Turnstile, hCaptcha, with D4 on and a valid and a forged address; read every warning and alert | Only `secret` and `response` (`sitekey` for hCaptcha); `remoteip` only with D4 on and a valid address; no token or address in logs or alerts | T, unit |
| T14 | R02, R14 | reCAPTCHA v3 without D3: scores 0.4, 0.5 and none; with D3 0.7: score 0.6; Turnstile; a custom score provider without D3 | Provisional, one `captcha-provisional` alert, 0.4 and none rejected, 0.5 passes; 0.6 rejected and no alert; Turnstile not provisional; custom refused at start | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D4 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Endpoint list with CAPTCHA status (`captchaPolicy`) | 12's `rateLimiter.policies()` per release | Life of the product |
| The provider's `recipientRegister` row | Register file (27) | Life of the product |
| Screenshots of the challenge on each form, keyboard and screen-reader runs | Test fixtures | Life of the product |
| Kill-switch `config.change` records, `captcha-*` alerts | Audit trail, alert history | See 15 |
| Test report mapping T01–T14 to R01–R14 | CI artefact | See 15 |

## 11. Known limitations and decisions for counsel

1. **The law does not name CAPTCHA.** s.8(5) and r.6(1) ask for reasonable safeguards; this is one way to meet them.
2. **The provider receives personal data** (address, device signals) from the widget whatever D4 says; that is why
   it is a recipient (27), and the transfer check applies when it is outside India.
3. **D3 is provisional until set.** The provider's starting value is not tuned to the product's traffic.
4. **Accessibility cannot be proven by unit tests** (T11 is a rendered-UI check); provider modes change over time.
5. **A token is used up even when the provider is down**: the user solves a new challenge after the outage.
6. **Mobile apps** whose provider reply names an app package instead of a hostname need their own check.
