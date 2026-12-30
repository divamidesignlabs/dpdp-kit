# Control 12: Enable Rate Limits (stop one client from guessing, scraping or flooding the service)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 12 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, abuse limits |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(c), r.6(1)(g). A breach that results is notified under s.8(6) and r.7 (see 30) |
| Also | NIST SP 800-63B-4 (throttling); OWASP ASVS 5.0 V6; OWASP API Security Top 10 2023 (API4); OWASP Credential Stuffing, Forgot Password and GraphQL Cheat Sheets; RFC 6585; RFC 9110 |
| Commencement | r.6 security safeguards: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data has routes to protect |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `rateLimiter`, `clientAddressResolver`, `identifierHasher`, `captchaVerifier`, `notifier`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/ratelimit/` (`ratelimit.mjs`, types in `ratelimit.d.mts`, tests in `ratelimit.test.mjs` named by T-ID) |
| Related controls | 06 SSO and MFA, 10 Injection, XSS and CSRF, 11 Token protection, 13 CRUD Logs, 14 Failed attempts, 15 Log retention, 16 SIEM, 29 CAPTCHA, 31 Rights desk |

## 1. Objective

No client can guess credentials or codes, scrape data or flood the service by sending more requests, changing its
address, the spelling of an identifier or the shape of a request; and no answer reveals whether an account exists.
This is part of the "reasonable security safeguards" of s.8(5) and r.6(1)(b).

## 2. Scope

**In scope:** every route, API, GraphQL operation and service path that reaches the product, including those that
bypass the gateway. This control owns every number for attempts, lockout, throttling and OTP, and when CAPTCHA is
asked for (which endpoints, triggers, degraded mode, reply).

**Owned elsewhere:** passwords, MFA and account recovery (see 06); body and parser limits (see 10); the record of
each failed attempt and `identifierHasher` (see 14); CAPTCHA mechanics (see 29); alert thresholds (see 16); log
retention (see 15); rights-request intake (see 31).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(4) | "Appropriate technical and organisational measures" | Law |
| L2 | s.8(5) | "Reasonable security safeguards to prevent personal data breach" | Law |
| L3 | r.6(1)(b), r.6(1)(g) | Measures "to control access to the computer resources", and the measures that make them work | Rule |
| L4 | r.6(1)(c) | Logs and monitoring of access to detect and investigate unauthorised access | Rule |
| S1 | NIST SP 800-63B-4 | Throttle failed authentication; at most 100 consecutive failures; short-lived OTPs | Standard |
| S2 | OWASP ASVS 5.0 V6 | Anti-automation; no account enumeration; real client address | Standard |
| S3 | OWASP API Security Top 10 2023 (API4); Credential Stuffing, Forgot Password and GraphQL Cheat Sheets | Resource limits, stuffing defences, alias and batch counting, normalised routes | Standard |
| S4 | RFC 6585 §4; RFC 9110 §10.2.3 | `429 Too Many Requests` with `Retry-After` | Standard |
| P1 | policy | Kit default or team decision; not law. The law sets no numbers: every number here is kit policy | Policy |
| P2 | see 14, 16, 29 | Rule owned by another control; restated here only to wire it | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Throttling numbers | Kit defaults (R08–R14) / the team's own values | Kit defaults: they follow NIST SP 800-63B-4 and need no tuning data. Limits for `signup`, `password-reset`, `public-form`, `export` and per-address `otp-send`: `TBD — owner` (run on the `api-anon` / `api-user` rate, flagged provisional, until set) | Security lead |
| D2 | Counting algorithm | Sliding-window counter / token bucket / fixed window | Sliding window for sign-in, OTP and rights requests, token bucket for general API traffic: a fixed window allows double bursts at the boundary | Engineering lead |
| D3 | General API limits | Kit default / values from load data | 300 per minute per signed-in user, 60 per minute per address on anonymous routes, tuned after a month of load data: unlimited routes invite scraping | Engineering lead |
| D4 | Limiter store failure | Fail closed everywhere / fail open with an alert / closed on sign-in, OTP, reset and export, open with an alert elsewhere | The third: it protects the guarded flows without taking the whole service down | Security lead |
| D5 | Machine clients | Own limits per validated API key / treated like users | Own limits, keyed only after the key is validated | Engineering lead |
| D6 | Paid message providers | Hard spend cap / billing alert | Both where the provider allows: SMS pumping is billed to the product | Product owner |
| D7 | CAPTCHA provider down | Fail closed / degraded mode | Fail closed: an outage must not switch the control off. Degraded mode halves the sign-in and OTP limits and alerts | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Counting

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every route belongs to one named policy (`signin`, `otp-send`, `otp-verify`, `signup`, `password-reset`, `rights-request`, `public-form`, `export`, `api-user`, `api-anon`), or names one for signed-in and one for signed-out callers, applied through `rateLimiter.consume(policyName, key)` with a documented key, limit, window and algorithm (D2, D3); a route with no named policy falls under `api-user` or `api-anon` | MUST | P1 | T01 |
| R02 | Sign-in failures are counted per identifier, keyed on `identifierHasher.hash()` (see 14) whether or not the account exists, and per source address. Only failures count; a success resets the identifier counter | MUST | P1 | T02, T05 |
| R03 | IPv6 addresses are bucketed by /64, never per single address | MUST | P1 | T06 |
| R04 | The client address comes only from a trusted proxy hop or the socket peer; a request without a usable address never falls into one shared bucket | MUST | S2 | T07 |
| R05 | No counter key is built from an unvalidated caller value such as an unchecked API key (D5) | MUST | S3 | T08 |
| R06 | Route matching normalises case, duplicate or trailing slashes and percent-encoding the same way as the service behind it | MUST | S3 | T08 |
| R07 | In GraphQL, each batched operation and each alias of a sign-in, OTP or reset mutation counts as one attempt, and query depth and cost are capped | MUST | S3 | T09 |

### 5.2 Default numbers (D1)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R08 | CAPTCHA (`captchaVerifier`, mechanics: see 29) is always required on `signup`, `otp-send`, `password-reset` and `public-form`, and on sign-in after 3 failures in 15 minutes for one identifier; never on OTP verification. CAPTCHA adds to the limits and never replaces them | MUST | P1, P2 | T02, T15 |
| R09 | One address or /64 failing sign-in on 50 or more distinct identifiers in 15 minutes is credential stuffing: CAPTCHA is required on every sign-in attempt from it | MUST | P1 | T14 |
| R10 | If the CAPTCHA provider cannot be reached, CAPTCHA-guarded requests are refused, unless D7 picks degraded mode: sign-in and OTP limits halved and an alert to `alertSink`. While no provider is bound at all (29's `../utilities/captcha/` not wired yet), that must be said explicitly in configuration: the degraded limits then apply wherever a CAPTCHA would be required, the state is marked provisional and alerted at start | MUST | P1 | T16 |
| R11 | After 10 failures in 15 minutes for one identifier, sign-in for it is locked for 15 minutes, then releases by itself | MUST | P1, S1 | T03 |
| R12 | An address or IPv6 /64 is refused after 100 sign-in failures in 15 minutes | MUST | P1 | T06 |
| R13 | An OTP is void after 5 checks or 5 minutes; at most 3 sends per identifier in 15 minutes; `otp-send` is also counted per source address with the limit documented in the route inventory; a new code does not reset the failure count | MUST | P1, S1 | T10 |
| R14 | Rights requests are limited to 5 per person per day (intake: see 31) | MUST | P1 | T11 |

### 5.3 Answers and notices

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R15 | Wrong password, unknown identifier, locked identifier and CAPTCHA-required give the same status, body and timing for existing and non-existing accounts: every attempt past the address check runs the credential check once, the refused ones too | MUST | S2 | T02, T04 |
| R16 | A CAPTCHA-required reply uses the endpoint's normal failure status with `captchaRequired: true` | MUST | P1 | T15 |
| R17 | An address-level refusal returns `429` with `Retry-After` set to the true remaining wait and `Cache-Control: no-store` | MUST | S4 | T06 |
| R18 | A forgotten-password request never locks the account | MUST | S3 | T13 |
| R19 | When an existing account is locked or a staff member unlocks it, the owner is told through `notifier` on a registered channel, with a recovery path; the sign-in response stays unchanged. The `auth.lock` / `auth.unlock` record: R27 | MUST | P1 | T12 |

### 5.4 Abuse signals and resources

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R20 | Other stuffing signals (a high failure ratio, one identifier from many addresses, breached-password hits) alert to `alertSink`; thresholds: see 16 | MUST | S3, P2 | T23 |
| R21 | Page size, concurrent exports per user and request time are capped. Body and parser limits: see 10 | MUST | S3 | T17 |
| R22 | Each paid message provider has a spend cap or billing alert (D6) | MUST | S3 | T18 |

### 5.5 Operation

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R23 | All instances share one counter store, with a bounded wait; on store failure the D4 behaviour applies and an alert fires | MUST | P1 | T19 |
| R24 | Limits also apply on every path that reaches a service without the gateway, and no caller-supplied header can switch a limit or timeout off | MUST | P1 | T07 |
| R25 | Limit values live in configuration, are changed only by authorised staff with each change logged as `config.change`, and are checked against a documented minimum and maximum. A change is saved where every instance loads it, or documented as lasting for the running instance only | MUST | P1, L4 | T21 |
| R26 | An exemption (default: health checks only) names the caller and reason and keeps its own limit | MUST | P1 | T22 |
| R27 | Locks and unlocks are logged as `auth.lock` and `auth.unlock` through `auditRecorder`, and refusals as the endpoint's base event with `outcome: failure` or `denied` (fields, categories and which outcome: see 14), with no identifier in clear and times from `clockSource`. Alert thresholds: see 16. Retention: see 15 | MUST | L4 | T20 |

## 6. Configuration baseline

The kit defaults, machine-readable in `POLICIES` and `BOUNDS` of `../utilities/ratelimit/ratelimit.mjs`. Changes go
through configuration and R25; bounds are 1 to 10 times the default, the sign-in lock 3 to 100 failures (S1).

| Policy | Key | Limit and window | Algorithm | CAPTCHA | Store down (D4) |
|---|---|---|---|---|---|
| `signin` | Identifier hash; address or /64 | CAPTCHA at 3, lock 15 min at 10 per identifier; 100 per address; 50 identifiers = stuffing; per 15 min; failures only | Sliding window | After 3, or stuffing | Closed |
| `otp-send` | Identifier hash; address or /64 | 3 per identifier per 15 min; per address `TBD — owner` | Sliding window | Always | Closed |
| `otp-verify` | Identifier hash, across codes | 5 checks per 15 min; code lives 5 min | Sliding window | Never | Closed |
| `signup`, `public-form` | Address or /64 | `TBD — owner` | Token bucket | Always | Open, alert |
| `password-reset` | Address or /64 | `TBD — owner`; never touches sign-in counters | Token bucket | Always | Closed |
| `rights-request` | `subjectId`; address or /64 signed out | 5 per day | Sliding window | Never | Open, alert |
| `export` | `actorId` | `TBD — owner`; 1 at a time | Token bucket | Never | Closed |
| `api-user` | `subjectId` or validated client id | 300 per minute | Token bucket | Never | Open, alert |
| `api-anon` | Address or /64 | 60 per minute | Token bucket | Never | Open, alert |

## 7. Sign-in flow

```mermaid
flowchart TD
    A[Attempt] --> B{Address or /64 at 100 failures?}
    B -- yes --> R[429, Retry-After, no-store]
    B -- no --> C{Identifier locked?}
    C -- yes --> F[Same 401 failure answer]
    C -- no --> D{3 failures, or stuffing address?}
    D -- yes --> E{CAPTCHA passes?}
    E -- no --> F
    E -- provider down --> X[Refuse, or D7 degraded: halve limits, alert]
    D -- no --> V{Credentials valid?}
    E -- yes --> V
    V -- yes --> S[Reset identifier counter, sign in]
    V -- no --> G[Count failure for identifier and address]
    G --> H{10th failure?}
    H -- yes --> L[Lock 15 min, notify owner, auth.lock] --> F
    H -- no --> F
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report: proxy chain, existing limiters, counter store, how the client address is
   found, sign-in, OTP and reset flows, GraphQL use, paid message providers. Resolve the bindings, then ask D1–D7.
2. **Route inventory:** assign every route a named policy (D2, D3) in a `createRouteTable` list (or one per kind of
   caller), with the event type its refusal is recorded under (14 R02).
3. **Address and store:** build `clientAddressResolver` (trusted hops, IPv6 /64) and `rateLimiter` on one shared
   store with the D4 failure mode; on SQLite, a connection of its own for the counters. Adapter SQL:
   `../utilities/ratelimit/README.md`.
4. **Flows:** route sign-in, OTP, signup, reset and public forms through the utility's `authThrottle`: hashed
   identifier key, failures only, CAPTCHA per §6, lock at 10, identical answers. **Build it in the same change as
   14's `identifierHasher`** (one object for both): 12 counts on `id:<hash>` and 14 records the same hash, so a
   hasher of 12's own would make the counters and records disagree, and every counter would reset when it is replaced.
5. **Caps:** GraphQL alias and batch counting with depth and cost caps, page and concurrency caps, request timeouts,
   provider spend caps (D6).
6. **Notices and records:** lock and unlock notices through `notifier`, `auth.lock` / `auth.unlock` / `config.change`
   through `auditRecorder`, each attempt recorded by 14, spike and stuffing alerts to `alertSink` (see 16).
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is at ../../../ (see its README).
import { createRateLimiter, createClientAddressResolver, createAuthThrottle, toHttp }
  from "../../../dpdp-kit/skill/utilities/ratelimit/ratelimit.mjs";
import { outcomeFor } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";   // 14's failure / denied mapping

export const clientAddressResolver = createClientAddressResolver({ trustedProxies: ["10.0.0.0/8"] });  // your proxies
export const rateLimiter = createRateLimiter({ store: counterStore, clockSource, alertSink, authorizationGuard, auditRecorder },
  { policies: rateLimitPolicies, securityPurposeId: "security-monitoring" });                         // D1-D4 answers
const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier,   // 14's hasher,
  auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: "security-monitoring", captchaDown: "closed" });   // the same object 14 uses

export async function postLogin(req, res) {
  try {
    const ctx = auditContext.fromRequest(req, { publicRoute: true });
    const out = await authThrottle.signin(req, { identifier: req.body.identifier, captchaToken: req.body.captchaToken },
      () => verifyCredentials(req.body.identifier, req.body.password), ctx);  // { ok, accountId }; same timing if unknown
    if (out.status === 200) return startSession(req, res, account(out.accountId), out);   // 09; 14 records the success inside it
    await attempts.record(ctx, { flow: "signin", channel: "web", identifierHash: out.identifierHash, accountId: out.accountId,
      outcome: outcomeFor(out.failureCategory), category: out.failureCategory });   // 14 records 12's result; 14 counts nothing
    res.status(out.status).set(out.headers).json(out.body);                  // one 401 shape, or 429; never failureCategory or accountId
  } catch (error) {
    const { status, headers, body } = toHttp(error);                          // 503 when the store or CAPTCHA is down
    res.status(status).set(headers).json(body);
  }
}
// 18, 19 and 31 take the same rateLimiter and call consume("rights-request", subjectId).
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (account && !(await rateLimiter.consume("signin", "acct:" + account.id)).allowed) return res.status(429).end()` | Only known accounts get counted and a 429, so the 429 reveals which accounts exist | R02, R15 |
| `const ip = req.headers["x-forwarded-for"]?.split(",")[0] ?? "unknown"` | The caller picks its own address, and missing addresses share one "unknown" bucket | R04 |
| `try { count = await store.incr(key) } catch { return next() }` | The limiter fails open silently on sign-in, with no alert | R23 |
| `await rateLimiter.consume("api-anon", "gql:" + ip)` for one request with 500 aliased login mutations | 500 attempts count as one | R07 |
| `key = "api:" + req.headers["x-api-key"]` before the key is checked | A new random key per request gets a fresh allowance | R05 |
| Resetting the OTP failure count when a new code is sent | Unlimited guesses, 5 at a time | R13 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/ratelimit/ratelimit.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Match a listed route, an unlisted route signed in and signed out, a route with a signed-in and a signed-out policy, and a route naming an unknown policy; start with no D1 answer for the TBD limits; compare the inventory with the app's routes | Named policy; `api-user`; `api-anon`; the policy for each kind of caller, both in the inventory; refused at load; provisional values listed and one alert; every route listed | T unit, E |
| T02 | R02, R08, R15 | 3 wrong passwords for an existing and a non-existing identifier, then a 4th try without CAPTCHA | The same CAPTCHA-required answer for both, each time | T, unit |
| T03 | R11 | 10 failures for an existing identifier; the correct password at 14:59 and at 15:01 | Refused during the lock; accepted after it, with no admin action | T, unit |
| T04 | R15 | Compare wrong password, unknown identifier and locked identifier at the same failure count; count credential checks for a wrong password, an unknown identifier, a CAPTCHA-refused and a locked attempt; time 100 tries of each | Identical status and body; one credential check each; median timing differs by under 10 ms | T, unit (status, body, checks) and end to end (timing) |
| T05 | R02 | Fail with `User@Example.com `, `user@example.com` and a full-width variant; then sign in successfully 5 times | One counter of 3; successes do not add to it, and a success resets it | T, unit |
| T06 | R03, R12, R17 | 101 failures from one address; again 5 minutes later; 101 from addresses in one IPv6 /64, then one from another /64 | `429` with `Retry-After` 900 then 600 and `no-store`; the /64 refused; the other /64 not | T, unit |
| T07 | R04, R24 | Forge a new `X-Forwarded-For` per request; send a bypass header; call without a usable address; call the service directly, bypassing the gateway; switch CAPTCHA off | No fresh allowance; no header changes a limit; refused, not pooled; the sign-in limit holds directly and without CAPTCHA | T, unit and end to end (gateway) |
| T08 | R05, R06 | A new random API key per request; `/LOGIN`, `//login/` and `/log%69n` | No fresh allowance; one counter | T, unit |
| T09 | R07 | One GraphQL request with 20 aliased login mutations; a batch of two; a query deeper than the cap | 20 attempts; 2 attempts; refused | T, unit |
| T10 | R13 | 5 wrong OTP checks, then the right code; a new code; a check after 5 minutes; a 4th send in 15 minutes; sends to many identifiers from one address; with the code checked by 31's `identityVerifier`, 6 checks of one identifier across two codes and 6 checks of one code | Refused even when right; still refused; expired; refused; stopped at the documented per-address limit; the 6th check is refused before the verifier runs, both ways | T, unit |
| T11 | R14 | Send a 6th `rights-request` from one person in a day through the 31 intake | Refused with `429`, the wait and the next allowed time | T, unit (with the real 31 register) |
| T12 | R19 | Lock an existing and a non-existing identifier; unlock as staff, then as a non-staff user; make `notifier` fail | Owner told of lock and unlock; nothing sent for the non-existing one, same answer; non-staff refused; reply unchanged, alert raised | T, unit |
| T13 | R18 | 20 forgotten-password requests for one account, then sign in | No lock, sign-in counter at 0; sign-in succeeds | T, unit |
| T14 | R09 | 50 identifiers fail from one address in 15 minutes; then sign in from it, and from another address, without CAPTCHA | CAPTCHA required from that address even with the right password; not from the other; one stuffing alert | T, unit |
| T15 | R08, R16 | Signup, OTP send, password reset and a public form without a CAPTCHA token; OTP verification | Refused on the first try with the endpoint's normal failure status and `captchaRequired: true`; verification never calls the verifier | T, unit |
| T16 | R10 | Block the CAPTCHA provider (29's `createCaptchaVerifier` then throws 503) with D7 closed; repeat in degraded mode; start with no provider bound, with and without saying so | Guarded requests refused; then sign-in locks at 5, address and OTP limits halve, and `captcha-degraded` fires; with no provider declared, provisional, one alert at start and the degraded limits; undeclared, start-up refused | T, unit |
| T17 | R21 | Ask for a page above the cap; start a second export while one runs; send a request that runs past the time cap | Clamped; refused until the first ends; the request is cut off | T unit, E (time cap) |
| T18 | R22 | List each paid message provider and its account settings | Each has a spend cap or a billing alert | E |
| T19 | R23 | Stop the counter store; make it slower than the bounded wait; count through two instances | Guarded policies refused and others allowed per D4, one alert; refused within the bound; counters shared | T, unit |
| T20 | R27 | Lock and unlock an account; make the audit write fail at a lock; read the records and 14's refusal lines | `auth.lock` and `auth.unlock` with the security purpose, `identifierHash` and `at` from `clockSource`; the lock holds and an alert fires; refusal lines use base types with `outcome: failure` or `denied` as 14 sets them; no identifier in clear | T, unit and end to end (14's lines) |
| T21 | R25 | Change a limit as a non-admin; as an admin outside min/max, and with an unknown field; then a valid change; start a second instance with and without a policy store | 403; 400 twice; applied and logged as `config.change`, then saved; the second instance runs the change with the store and the configured value without it | T, unit |
| T22 | R26 | Configure an exemption without caller and reason, and without a limit; then a health-check exemption | Refused twice; it keeps its own limit | T, unit |
| T23 | R20 | Fail one identifier from 10 addresses; raise the failure ratio; sign in with a breached password | Each raises the alert 16 defines | T, end to end |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D7 answers, with who decided and when; the route inventory with the policy of each route | `.dpdp-kit/project-bindings.md`, route table | Life of the product |
| Limiter configuration export and `rateLimiter.provisional` | `rateLimiter.policies()` per release | Life of the product |
| Proxy chain description and `trustedProxies` | Infrastructure docs | Life of the product |
| A `429` capture, sample lock notices, `auth.lock` / `auth.unlock` / `config.change` records, a stuffing alert | Test fixtures, audit trail | See 15 |
| Provider spend caps or billing alerts | Provider account settings | Life of the product |
| Test report mapping T01–T23 to R01–R27, including the enumeration and bypass tests | CI artefact | See 15 |

## 11. Known limitations and decisions for counsel

1. **No legal numbers.** DPDP sets none; every number is kit policy (P1) that the security lead may change (D1).
2. **Limits the control does not give** (`signup`, `password-reset`, `public-form`, `export`, per-address
   `otp-send`) are `TBD — owner`; until set they run on the `api-anon` or `api-user` rate and are flagged provisional.
3. **Timing equality** depends on the host's credential check; the utility cannot prove it (T04 end to end).
4. **Degraded mode (D7)** needs a `captchaVerifier` that throws when the provider cannot be reached: 29's `createCaptchaVerifier` (`../utilities/captcha/`) throws 503 then.
