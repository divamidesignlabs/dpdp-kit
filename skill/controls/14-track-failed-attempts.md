# Control 14: Track Failed Attempts (a record of every failed sign-in, check and refused access)

**DPDP:** Act s.8(5); Rules r.6(1)(b), r.6(1)(c). See `../reference/dpdp-law.md`
**Also:** OWASP ASVS 5.0 V16.3 (security events); OWASP Logging Cheat Sheet
**Type:** Feature
**Applies when:** Always
**Bindings:** `eventLogger`, `eventBuffer`, `identifierHasher`, `secretStore`, `clientAddressResolver`, `redactionFilter`, `rateLimiter`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 06 SSO and MFA, 07 Role-Based Access, 11 Token Protection, 12 Rate Limits, 13 CRUD Logs, 15 Log Retention, 16 SIEM Forwarding, 29 CAPTCHA

## Requirement

What the law asks: r.6(1)(c) requires logs, monitoring and review "for enabling detection of unauthorised access, its investigation and remediation". r.6(1)(b) requires access control to computer resources. Both sit under the s.8(5) security duty. The law does not name failed attempts; recording them is how unauthorised access attempts become visible.
What the control means in the app: Every failed attempt to prove identity or reach protected data, on every channel, produces one security event with the canonical fields (see 13) and a category from a fixed list. No event holds a password, code, token or the typed identifier in clear. Events feed the lockout counters (see 12) and the SIEM (see 16).

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Scope** — options: identity proofs only (sign-in, OTP, second factor, reset, token refresh, SSO) / those plus authorisation refusals and rate-limit refusals / those plus input-validation rejections. Default: the second, because ASVS V16.3 asks for authentication and authorisation failures, and validation noise drowns real signals.
- **D2 Successes** — options: failures only / successes too, in the same stream. Default: successes too, because a success after a run of failures is the key signal of a guessed password.
- **D3 Unknown identifiers** — options: record nothing about the typed value / record a keyed hash of the normalised identifier / record it in clear. Default: keyed hash (key in the secret store), because investigators can correlate attempts without the log holding the identifier; `subjectId` is set only when the account exists.
- **D4 When the event cannot be written** — options: refuse the sign-in (fail closed) / continue, buffer locally and alert (fail open). Default: fail open with a bounded buffer and an alert, because blocking every sign-in on a log outage locks out all users; the event is never dropped silently.

## Rules

**Coverage**
- Every failed sign-in, OTP check, second-factor check, password-reset step, token or refresh refusal and SSO failure MUST produce a security event. (r.6(1)(c))
- Authorisation refusals and rate-limit refusals MUST produce events where D1 includes them. (r.6(1)(c))
- A success that follows one or more failures for the same identifier MUST be recorded with `outcome: success` and a `priorFailures` count. (ASVS 5.0 V16.3)
- Lock and unlock of an account MUST produce events with the cause (automatic or the staff `actorId`). (r.6(1)(c))
- Recording MUST NOT depend on a flag that is off by default, and MUST stay on when lockout is disabled. (OWASP)
- Every channel (web, mobile API, admin, SSO callback) MUST use the same recorder and categories. (policy)

**Content**
- Each event MUST carry the canonical fields (see 13), use the base `eventType` of its flow from the closed list (for example `auth.signin`), and set `outcome` `failure` or `denied` with a `failureCategory`. (see 13)
- The category MUST come from the fixed list in the pattern below, chosen in code, and MUST NOT be derived from error-message text. (policy)
- Events MUST NOT contain the password, OTP, token or the typed identifier in clear; the identifier follows D3. (r.6(1)(a))
- `identifierHasher` (owned here, shared with 08 and 12) MUST normalise with NFKC, trim and lowercase, then HMAC with a key from `secretStore`, so counters and events correlate. (policy)
- `sourceAddress` MUST come from `clientAddressResolver`, never directly from a forwarded header. (OWASP)
- Typed values written to the event (user agent, identifier before hashing) MUST be length-limited and encoded. (OWASP)

**Failure**
- When an event cannot be written, the system MUST follow D4, raise an alert and replay the buffer without loss. (OWASP)

Lockout thresholds, CAPTCHA triggers, identical error answers and the notice to the account holder: see 12. Alert rules on spikes: see 16. Retention, integrity and who may read the events: see 15.

## Implementation steps

1. Inspect the project and report every channel where identity is proved or access refused, and what each records today. Resolve the bindings, then ask D1–D4.
2. List the channels in scope (D1) and map each failure to a category from the fixed list.
3. Build one `recordAttempt` function on `eventLogger`: canonical fields, `at` from `clockSource`, `sourceAddress` from `clientAddressResolver`, the D3 identifier handling through `identifierHasher` (key from `secretStore`), and `redactionFilter` on typed text.
4. Call it from every channel, and from the lock and unlock paths that `rateLimiter` drives (see 12).
5. Remove any default-off flag and any lookup of category from message text.
6. Wire write failures to the bounded `eventBuffer`, with replay, and to `alertSink` (D4).
7. Turn each Verify line into a test, then produce a compliance table: rule, status, file and line.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
const FLOW_EVENT = { signin: "auth.signin", mfa: "auth.mfa", stepup: "auth.stepup", recovery: "auth.recovery",
  refresh: "token.refresh", access: "authz.denied" } as const;                     // base types from the closed list
type Category = "bad_credential" | "unknown_account" | "account_locked" | "bad_otp" | "expired_otp"
  | "bad_second_factor" | "reset_refused" | "token_refused" | "sso_failed" | "forbidden" | "rate_limited"
  | "write_failed";                                                                 // data writes that fail (13)

async function recordAttempt(req: Req, category: Category | null, outcome: "success" | "failure" | "denied",
                             accountId: string | null, priorFailures = 0) {
  const typed = String(req.body?.identifier ?? "").slice(0, 256);       // identifierHasher normalises (NFKC, trim, lowercase)
  const event = {
    eventType: FLOW_EVENT[req.flow], outcome, failureCategory: category ?? undefined,
    actorId: accountId, actorType: "user", subjectId: accountId,
    resourceType: "auth", resourceId: req.routeName, purposeId: "security", requestId: req.id,
    sourceAddress: clientAddressResolver.resolve(req), at: clockSource.now().toISOString(),
    identifierHash: typed ? await identifierHasher.hash(typed) : null, priorFailures,     // never the raw value (D3)
    userAgent: redactionFilter.text(String(req.headers["user-agent"] ?? "")).slice(0, 300),
  };
  try {
    await eventLogger.write(event);
  } catch {
    await eventBuffer.push(event);                                                    // replayed later (D4)
    alertSink.raise("auth-event.write-failed", { requestId: req.id });
  }
}
```

## Bad pattern

```typescript
// The mistake people actually make, with a BAD: comment.
if (process.env.TRACK_FAILURES !== "true") return;               // BAD: off unless someone remembers
const cat = err.message.includes("password") ? "bad_credential" : "other"; // BAD: breaks when text changes
log.warn(`login failed for ${req.body.username} pw=${req.body.password}`); // BAD: identifier and secret in a log
const ip = req.headers["x-forwarded-for"]?.split(",")[0];        // BAD: caller chooses the address
try { await events.write(e); } catch { /* ignore */ }            // BAD: lost event, nobody told
```

## Verify

- [ ] A wrong password, wrong OTP, wrong second factor, refused reset step, refused refresh token and failed SSO callback each produce one event.
- [ ] A request to a forbidden resource and a rate-limited request produce events when D1 includes them.
- [ ] Three failures then a success produce a success event with `priorFailures: 3`.
- [ ] A lock and a staff unlock each produce an event with the cause.
- [ ] With lockout disabled and with any feature flag unset, failures are still recorded.
- [ ] The same failure through web, mobile API, admin and SSO produces events with the same shape and category.
- [ ] Every event has all canonical fields from 13.
- [ ] Changing the wording of an error message does not change the recorded category.
- [ ] Typing a password into the identifier field: no event or log line contains it; grep the log store for the test password, OTP and email returns nothing.
- [ ] A forged `X-Forwarded-For` does not change `sourceAddress`.
- [ ] A 5 000-character identifier and one with line breaks are cut and encoded; the write succeeds and no extra event appears.
- [ ] With the event store down, sign-in follows D4, an alert fires, and after recovery the buffered events arrive once each.

## Evidence for audit

- The channel list with the category for each failure.
- Sample events (test data) for each category, a lock, an unlock and a success after failures.
- Test output for every Verify item, including the secret-grep and store-down tests.
- The alert rule for failed event writes and one fired test alert.
- The answers to D1–D4 in `.dpdp-kit/project-bindings.md`.
