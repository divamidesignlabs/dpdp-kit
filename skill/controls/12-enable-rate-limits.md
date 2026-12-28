# Control 12: Enable Rate Limits (stop one client from guessing, scraping or flooding the service)

**DPDP:** s.8(4), s.8(5); r.6(1)(b), r.6(1)(g). A breach that results is notified under s.8(6) and r.7 (see 30).
**Also:** NIST SP 800-63B-4 (throttling); OWASP ASVS 5.0 V6; OWASP API Security Top 10 2023 (API4); OWASP Credential Stuffing and GraphQL Cheat Sheets; RFC 6585, RFC 9110
**Type:** Feature
**Applies when:** Always
**Bindings:** `rateLimiter`, `clientAddressResolver`, `identifierHasher`, `captchaVerifier`, `notifier`, `eventLogger`, `alertSink`, `clockSource`
**Related controls:** 06 SSO and MFA, 10 Injection, XSS and CSRF, 11 Token protection, 14 Failed attempts, 15 Log retention, 16 SIEM, 29 CAPTCHA, 31 Rights desk

## Requirement

What the law asks: "appropriate technical and organisational measures" (s.8(4)) and "reasonable security safeguards to prevent personal data breach" (s.8(5)), including measures "to control access to the computer resources" (r.6(1)(b)) and technical and organisational measures to make them work (r.6(1)(g)). The law sets no numbers; every number below is kit policy that the team may change.
What the control means in the app: this control owns every number for attempts, lockout, throttling and OTP, and when CAPTCHA is asked for (which endpoints, triggers, degraded mode, reply). Counters cannot be dodged by changing address, identifier spelling or request shape, and the answers never reveal whether an account exists.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Throttling numbers** — options: the kit defaults below / the team's own values. Default: the kit defaults in the Rules below, because they follow NIST SP 800-63B-4 and need no tuning data.
- **D2 Counting algorithm** — options: sliding-window counter / token bucket / fixed window. Default: sliding-window counter for sign-in, OTP and rights requests, token bucket for general API traffic, because a fixed window allows double bursts at the boundary.
- **D3 General API limits** — options: kit default / values from load data. Default: 300 requests per minute per signed-in user and 60 per minute per address for anonymous routes, tuned after a month of load data, because unlimited routes invite scraping. (policy)
- **D4 Limiter store failure** — options: fail closed everywhere / fail open with an alert / fail closed on sign-in, OTP, reset and data export, open with an alert elsewhere. Default: the third, because it protects the guarded flows without taking the whole service down.
- **D5 Machine clients** — options: their own limits per validated API key / treated like users. Default: their own limits, keyed only after the key is validated.
- **D6 Paid message providers** — options: a hard spend cap / a billing alert. Default: both where the provider allows, because SMS pumping is billed to the product.
- **D7 CAPTCHA provider down** — options: fail closed / degraded mode. Default: fail closed, because an outage must not switch the control off; degraded mode halves the sign-in and OTP limits and alerts.

## Rules

**Counting**
- Every route MUST belong to one policy, applied through `rateLimiter.consume(policyName, key)` with a documented key, limit, window and algorithm. Policy names: `signin`, `otp-send`, `otp-verify`, `signup`, `password-reset`, `rights-request`, `public-form`, `export`, `api-user`, `api-anon`; a route with no named policy falls under `api-user` or `api-anon`. (policy; see D2, D3)
- Sign-in failures MUST be counted per identifier, keyed on `identifierHasher.hash()` (see 14) whether or not the account exists, and per source address. Only failures count; a success resets the identifier counter. (policy)
- IPv6 addresses MUST be bucketed by /64, never per single address. (policy)
- The client address MUST come only from a trusted proxy hop or the socket peer; a request without a usable address MUST NOT fall into one shared bucket. (ASVS 5.0 V6)
- A counter key MUST NOT be built from an unvalidated caller value such as an unchecked API key. (OWASP; see D5)
- Route matching MUST normalise case, duplicate or trailing slashes and percent-encoding the same way as the service behind it. (OWASP)
- In GraphQL, each batched operation and each alias of a sign-in, OTP or reset mutation MUST count as one attempt, and query depth and cost MUST be capped. (OWASP)

**Default numbers (D1)**
- CAPTCHA (checked by `captchaVerifier`, mechanics: see 29) MUST always be required on `signup`, `otp-send`, `password-reset` and `public-form`, and on sign-in after 3 failures in 15 minutes for one identifier. It MUST NOT be asked for on OTP verification. CAPTCHA adds to the limits and never replaces them. (policy)
- One address or /64 failing sign-in on 50 or more distinct identifiers in 15 minutes is credential stuffing: CAPTCHA MUST be required on every sign-in attempt from it. (policy)
- If the CAPTCHA provider cannot be reached, CAPTCHA-guarded requests MUST be refused, unless D7 picks degraded mode: sign-in and OTP limits halved and an alert to `alertSink`. (policy; see D7)
- After 10 failures in 15 minutes for one identifier, sign-in for it MUST be locked for 15 minutes, then release by itself. (policy; NIST 800-63B)
- An address or IPv6 /64 MUST be refused after 100 sign-in failures in 15 minutes. (policy)
- An OTP MUST be void after 5 checks or 5 minutes; at most 3 sends per identifier in 15 minutes, and `otp-send` is also counted per source address with the limit documented in the route inventory; a new code MUST NOT reset the failure count. (policy; NIST 800-63B)
- Rights requests MUST be limited to 5 per person per day (intake: see 31). (policy)

**Answers and notices**
- Wrong password, unknown identifier, locked identifier and CAPTCHA-required MUST give the same status, body and timing for existing and non-existing accounts. (ASVS 5.0 V6)
- A CAPTCHA-required reply MUST use the endpoint's normal failure status with `captchaRequired: true`. (policy)
- An address-level refusal MUST return `429` with `Retry-After` set to the true remaining wait and `Cache-Control: no-store`. (RFC 6585; RFC 9110)
- A forgotten-password request MUST NOT lock the account. (OWASP)
- When an existing account is locked or a staff member unlocks it, the owner MUST be told through `notifier` on a registered channel, with a recovery path; the sign-in response stays unchanged. The event itself: see 14. (policy)

**Abuse signals and resources**
- Other stuffing signals (a high failure ratio, one identifier from many addresses, breached-password hits) MUST alert to `alertSink`; thresholds: see 16. (OWASP)
- Page size, concurrent exports per user, and request time MUST be capped. Body and parser limits: see 10. (OWASP)
- Each paid message provider MUST have a spend cap or billing alert. (OWASP; see D6)

**Operation**
- All instances MUST share one counter store, with a bounded wait; on store failure the D4 behaviour applies and an alert fires. Limits MUST also apply on every path that reaches a service without the gateway, and no caller-supplied header can switch a limit or timeout off. (policy; see D4)
- Limit values MUST live in configuration, be changed only by authorised staff with each change logged as `config.change`, and be checked against a documented minimum and maximum. An exemption (default: health checks only) names the caller and reason and keeps its own limit. (policy)
- Locks and unlocks MUST be logged as `auth.lock` and `auth.unlock`, and refusals as the endpoint's base event with `outcome: failure` (fields and categories: see 14), through `eventLogger` with no identifier in clear and times from `clockSource`. Alert thresholds: see 16. Retention: see 15. (r.6(1)(c))

## Implementation steps

1. Inspect the project and report: proxy chain, existing limiters, counter store, how the client address is found, sign-in, OTP and reset flows, GraphQL use, paid message providers. Resolve bindings in `.dpdp-kit/project-bindings.md`, then ask D1–D7.
2. Build the route inventory and assign every route a named policy (D2, D3).
3. Build `clientAddressResolver` (trusted hops, IPv6 /64) and make `rateLimiter` use one shared store with route normalisation and the D4 failure mode.
4. Rework sign-in, OTP, signup, reset and public forms as in the pattern: hashed identifier key, failures only, CAPTCHA per the Rules, lock at 10, identical answers.
5. Add GraphQL batch and alias counting, depth and cost caps, page and concurrency caps, and provider spend caps.
6. Wire lock and unlock notices through `notifier`, events through `eventLogger` (see 14), and spike and stuffing alerts to `alertSink`.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
declare function verifyCredentials(id: string, pw: string): Promise<{ id: string } | null>; // same timing for unknown ids
declare function findAccountId(id: string): Promise<string | null>;
type SignInReq = { body: { identifier: string; password: string; captchaToken?: string }; peer: string; headers: Record<string, string> };
const fail = (captchaRequired: boolean) => ({ status: 401, body: { error: "Sign-in failed.", captchaRequired } });
async function signIn(req: SignInReq) {
  const idHash = await identifierHasher.hash(req.body.identifier), idKey = `id:${idHash}`; // account or not
  const addrKey = `addr:${clientAddressResolver.bucket(req)}`;                  // IPv4 address or IPv6 /64
  const addr = await rateLimiter.peek("signin", addrKey);
  if (addr.count >= 100) return { status: 429, headers: { "Retry-After": String(addr.secondsLeft), "Cache-Control": "no-store" } };
  if (await rateLimiter.isLocked("signin", idKey)) return fail(true);           // locked looks like a wrong password
  const fails = await rateLimiter.peek("signin", idKey);
  const needCaptcha = fails.count >= 3 || addr.distinctIdentifiers >= 50;       // stuffing: every attempt
  if (needCaptcha && !(await captchaVerifier.verify(req.body.captchaToken ?? "", "signin"))) return fail(true);
  const account = await verifyCredentials(req.body.identifier, req.body.password);
  if (account) { await rateLimiter.reset("signin", idKey); return { status: 200, accountId: account.id }; }
  const after = await rateLimiter.hit("signin", idKey);                         // failures only
  await rateLimiter.hit("signin", addrKey);
  if (after.count >= 10) {
    await rateLimiter.lock("signin", idKey);                                    // releases by itself
    const ownerId = await findAccountId(req.body.identifier);
    if (ownerId) await notifier.send(ownerId, "account-locked", {});            // out of band only
    eventLogger.write({ eventType: "auth.lock", outcome: "success", actorType: "service",
                      subjectId: ownerId ?? undefined, identifierHash: idHash });
  }
  return fail(after.count >= 3);
}
```

## Bad pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
// BAD: only known accounts get counted and a 429, so the 429 reveals which accounts exist.
const account = await findAccount(email);
if (account && (await rateLimiter.consume("signin", `acct:${account.id}`)).allowed === false) return res.status(429).end();
// BAD: the caller picks their own address, and missing addresses share one "unknown" bucket.
const ip = req.headers["x-forwarded-for"]?.split(",")[0] ?? "unknown";
// BAD: the limiter fails open silently.
try { count = await store.incr(key); } catch { return next(); }
// BAD: one GraphQL request with 500 aliased login mutations counts as one attempt.
await rateLimiter.consume("api-anon", `gql:${ip}`);
```

## Verify

- [ ] The route inventory maps every route to a named policy; an unnamed route falls under `api-user` or `api-anon`. 3 wrong passwords for an existing and a non-existing identifier both lead to the same CAPTCHA-required answer.
- [ ] 10 failures lock an existing identifier for 15 minutes; the correct password is refused during the lock and accepted after it, with no admin action.
- [ ] Responses for wrong password, unknown identifier and locked identifier are identical in status and body, and median timing differs by under 10 ms over 100 tries.
- [ ] `User@Example.com `, `user@example.com` and a full-width variant share one counter; successful sign-ins do not add to it.
- [ ] 101 failures from one address, or from addresses in one IPv6 /64, get `429` with a correct `Retry-After` and `no-store`.
- [ ] A forged `X-Forwarded-For` per request gets no fresh allowance; requests without a usable address are not pooled with others. The sign-in limit holds when the service is called directly, bypassing the gateway, and with CAPTCHA switched off.
- [ ] A new random API key per request gets no fresh allowance; `/LOGIN`, `//login/` and `/log%69n` share one counter.
- [ ] A GraphQL request with 20 aliased login mutations counts as 20 attempts; a query deeper than the cap is refused.
- [ ] An OTP fails after 5 wrong checks even when the 6th is right; a 4th send in 15 minutes is refused; a new code does not reset failures; OTP sends to many identifiers from one address stop at the documented per-address limit.
- [ ] A 6th rights request from one person in a day is refused with a message giving the next allowed time.
- [ ] A lock and a staff unlock each send the owner a notice; a lock on a non-existing identifier sends nothing and looks the same. A forgotten-password request never locks the account.
- [ ] 50 identifiers failing from one address in 15 minutes make every further sign-in from it require CAPTCHA. Signup, OTP send, password reset and a public form require CAPTCHA on the first try; OTP verification never does; the reply has the endpoint's normal failure status and `captchaRequired: true`.
- [ ] With the CAPTCHA provider blocked, guarded requests are refused, or under D7 degraded mode the sign-in and OTP limits halve and an alert fires.
- [ ] Page size above the cap is clamped; a second concurrent export is queued or refused; each paid provider has a spend cap or alert. With the counter store stopped, sign-in follows D4 and an alert fires; two instances share counters.
- [ ] A lock and an unlock log `auth.lock` and `auth.unlock`; refusal lines use base types with `outcome: failure`; none holds an identifier in clear. A non-admin cannot change a limit; an admin change outside min/max is refused and a valid one logs `config.change`.

## Evidence for audit

- The route inventory, the limit per named policy, and decisions D1–D7 from `.dpdp-kit/project-bindings.md`, with test output for every Verify item including the enumeration and bypass tests.
- Limiter configuration export, the proxy chain description, a `429` capture, sample lock notices, refusal log lines, a stuffing alert, and provider spend caps.
