# Control 14: Track Failed Attempts (a record of every failed sign-in, check and refused access)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 14 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, logging and detection |
| DPDP | Act s.8(5); Rules r.6(1)(b), r.6(1)(c). See `../reference/dpdp-law.md` |
| Also | OWASP ASVS 5.0 V16.3 (security events); OWASP Logging Cheat Sheet |
| Commencement | r.6: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that proves identity or guards personal data has failed attempts to record |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `auditRecorder`, `auditContext`, `identifierHasher`, `secretStore`, `clientAddressResolver`, `redactionFilter`, `rateLimiter`, `eventBuffer`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/attempts/` (`attempts.mjs`, types in `attempts.d.mts`, tests in `attempts.test.mjs` named by T-ID) |
| Related controls | 06 SSO and MFA, 07 Role-Based Access, 11 Token Protection, 12 Rate Limits, 13 CRUD Logs, 15 Log Retention, 16 SIEM Forwarding, 29 CAPTCHA |

## 1. Objective

Every failed attempt to prove identity or reach protected data, on every channel, produces one security event with
the canonical fields (see 13) and a category from a fixed list, so that unauthorised access attempts become visible
for "detection of unauthorised access, its investigation and remediation" (r.6(1)(c)). No event holds a password,
code, token or the typed identifier in clear. Events feed the lockout counters (see 12) and the SIEM (see 16).

## 2. Scope

**In scope:** sign-in, OTP, second factor, step-up, password reset, token refresh and SSO callbacks on every channel
(web, mobile API, admin, SSO); authorisation and rate-limit refusals as D1 decides; account lock and unlock;
`identifierHasher` (owned here, shared with 08 and 12) and the `failureCategory` list.

**Owned elsewhere:** lockout thresholds, CAPTCHA triggers, identical error answers and the notice to the account
holder (see 12); authorisation refusals and their categories (see 07, whose guard records them); the closed event
list and canonical fields (see 13); alert rules on spikes (see 16); retention, integrity and who may read the events
(see 15).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | r.6(1)(c) | Logs, monitoring and review "for enabling detection of unauthorised access, its investigation and remediation" | Rule |
| L2 | r.6(1)(b) | Appropriate measures to control access to the computer resources | Rule |
| L3 | r.6(1)(a) | Securing personal data through encryption, obfuscation, masking or virtual tokens | Rule |
| L4 | s.8(5) | Reasonable security safeguards to prevent personal data breach; r.6 sits under it | Law |
| S1 | OWASP ASVS 5.0 V16.3 | Authentication and authorisation failures, and successes, are logged as security events | Standard |
| S2 | OWASP Logging Cheat Sheet | Event content, no secrets, injection-safe encoding, trusted source address, failure handling | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

The law does not name failed attempts; recording them is how unauthorised access attempts become visible (L1, L2).

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Scope | Identity proofs only (sign-in, OTP, second factor, reset, token refresh, SSO) / those plus authorisation refusals and rate-limit refusals / those plus input-validation rejections | The second, because ASVS V16.3 asks for authentication and authorisation failures, and validation noise drowns real signals | Security lead |
| D2 | Successes | Failures only / successes too, in the same stream | Successes too, because a success after a run of failures is the key signal of a guessed password. Under "failures only" a success that follows failures is still recorded (R03) | Security lead |
| D3 | Unknown identifiers | Record nothing about the typed value / record a keyed hash of the normalised identifier / record it in clear | Keyed hash (key in the secret store), because investigators can correlate attempts without the log holding the identifier; `subjectId` is set only when the account exists. "In clear" is not available: 13 refuses identifiers in any record (13 R09) | Security lead and DPO |
| D4 | When the event cannot be written | Refuse the sign-in (fail closed) / continue, buffer locally and alert (fail open) | Fail open with a bounded buffer and an alert, because blocking every sign-in on a log outage locks out all users; the event is never dropped silently | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Coverage

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every failed sign-in, OTP check, second-factor check, password-reset step, token or refresh refusal and SSO failure produces a security event | MUST | L1 | T01 |
| R02 | Authorisation refusals and rate-limit refusals produce events where D1 includes them | MUST | L1 | T02 |
| R03 | A success that follows one or more failures for the same identifier is recorded with `outcome: success` and a `priorFailures` count | MUST | S1 | T03 |
| R04 | Lock and unlock of an account produce events with the cause (automatic, or the staff `actorId`) | MUST | L1 | T04 |
| R05 | Recording does not depend on a flag that is off by default, and stays on when lockout is disabled | MUST | S2 | T05 |
| R06 | Every channel (web, mobile API, admin, SSO callback) uses the same recorder and categories | MUST | P1 | T06 |

### 5.2 Content

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R07 | Each event carries the canonical fields (see 13), uses the base `eventType` of its flow from the closed list (for example `auth.signin`), and sets `outcome` `failure` or `denied` with a `failureCategory` | MUST | P1 | T07 |
| R08 | The category comes from the fixed list in §6, is chosen in code, and is never derived from error-message text | MUST | P1 | T08 |
| R09 | Events hold no password, OTP, token or typed identifier in clear; the identifier follows D3 | MUST | L3 | T09 |
| R10 | `identifierHasher` (owned here, shared with 08 and 12) normalises with NFKC, trim and lowercase, then HMACs with a key from `secretStore`, so counters and events correlate | MUST | P1 | T13 |
| R11 | `sourceAddress` comes from `clientAddressResolver`, never directly from a forwarded header | MUST | S2 | T10 |
| R12 | Typed values written to the event (user agent, identifier before hashing) are length-limited and encoded | MUST | S2 | T11 |

### 5.3 Failure and counters

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R13 | When an event cannot be written, the system follows D4, raises an alert and replays the buffer without loss | MUST | S2 | T12 |
| R14 | Each failure feeds 12's counter through `rateLimiter`, keyed on `identifierHasher` output; when the counter is unknown (store down, no key) the attempt is treated as limited (fail closed). 14 keeps no counters of its own | MUST | L2, P1 | T14 |

## 6. Event specification

Field names, the closed `eventType` list and the base-type rule are 13's. This control fixes the flows, categories
and the meaning of each field on an attempt. Machine-readable copy: `FLOWS` and `FAILURE_CATEGORIES` in
`../utilities/attempts/attempts.mjs`.

| Flow | `eventType` | Categories used |
|---|---|---|
| Sign-in, SSO callback | `auth.signin` | `bad_credential`, `unknown_account`, `account_locked`, `bad_otp`, `expired_otp`, `sso_failed`, `rate_limited` |
| Second factor, step-up | `auth.mfa`, `auth.stepup` | `bad_otp`, `expired_otp`, `bad_second_factor`, `account_locked`, `rate_limited` |
| Password reset | `auth.recovery` | `reset_refused`, `bad_otp`, `expired_otp`, `rate_limited` |
| Token refresh | `token.refresh` | `token_refused` |
| Lock, unlock | `auth.lock`, `auth.unlock` | none (`outcome: success`; the actor is the cause) |
| Rate-limited or (D1 third option) rejected request on any route | the route's own type | `rate_limited`, `invalid_input` |
| Authorisation refusal | `authz.denied` | 07's guard categories (`no_permission`, `out_of_scope`, ...), which refine `forbidden` |
| Failed data write | the write's type | `write_failed` (see 13) |

| Field | Set by | Notes |
|---|---|---|
| `actorId`, `actorType` | `auditContext`, from the session | A failure keeps the session's actor (`anonymous` on a public sign-in or recovery route); the typed account is never the actor of a failure. A success names the account |
| `subjectId` | Server code | The account, only when it exists |
| `resourceType`, `resourceId` | Server code | `auth` and the channel name; `account` and the account ID for lock and unlock |
| `purposeId` | Configuration | The security-monitoring purpose in `purposeRegister` |
| `failureCategory` | Server code | Required on `failure` and `denied` (R07, R08) |
| `priorFailures` | `rateLimiter` (12) | On a success (R03) |
| `identifierHash` | `identifierHasher` | D3; never the typed value (R09) |
| `userAgent` | Request, through `redactionFilter` | Cut and encoded (R12) |
| `sourceAddress`, `requestId` | `auditContext` | From `clientAddressResolver` and the server's request ID (R11) |

## 7. Attempt flow

```mermaid
sequenceDiagram
    participant R as Route
    participant A as attempts
    participant H as identifierHasher
    participant W as auditRecorder (13)
    participant L as rateLimiter (12)
    participant B as eventBuffer
    R->>A: record(ctx, { flow, outcome, category, channel, identifier, accountId })
    A->>H: hash(identifier) (key from secretStore)
    A->>W: write(event)
    alt store down and D4 open
        A->>B: push(event), alertSink: attempt-event-buffered
    end
    A->>L: consume(policy, identifierHash) on a failure
    A-->>R: { status, limited, retryAfterSeconds }
    Note over R,L: limited or counter unknown: refuse as 12 says; replay() later writes the buffer once each
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report every channel where identity is proved or access refused, and what each
   records today. Resolve the bindings, then ask D1–D4.
2. **Map** each channel in scope (D1) and each failure to a category from §6.
3. **Build** `identifierHasher` with the key from `secretStore`, and one recorder on `auditRecorder`: canonical
   fields, `at` from `clockSource` (set by 13), `sourceAddress` from `clientAddressResolver` through `auditContext`,
   D3 identifier handling and `redactionFilter` on typed text. Reference: `../utilities/attempts/README.md`.
4. **Call** it from every channel, and from the lock and unlock paths that `rateLimiter` drives (see 12).
5. **Remove** any default-off flag and any lookup of category from message text.
6. **Wire** write failures to the bounded `eventBuffer`, with replay, and to `alertSink` (D4).
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/attempts/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createAttemptRecorder, createIdentifierHasher } from "../../../dpdp-kit/skill/utilities/attempts/attempts.mjs";

const identifierHasher = createIdentifierHasher({ secretStore });             // key "identifier-hmac-key"; 08 and 12 use it
const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, rateLimiter, redactionFilter },
  { purposeId: "security-monitoring" });                                    // D1–D4 defaults; no on/off flag (R05)

async function onFailedSignin(req, account, typedIdentifier) {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });          // actor, requestId, sourceAddress: server side
  const r = await attempts.record(ctx, { flow: "signin", outcome: "failure", channel: "web",
    category: account ? "bad_credential" : "unknown_account",                 // chosen in code (R08)
    identifier: typedIdentifier, accountId: account?.id ?? null,              // hashed, never stored (R09)
    userAgent: req.get("user-agent") });
  if (r.limited && account) await attempts.recordLock(ctx, { accountId: account.id, by: "automatic" });  // numbers: 12
}
// Success: record(ctx, { flow: "signin", outcome: "success", accountId, identifier, channel }) adds priorFailures (R03).
// Refused export: recordRefusal(ctx, { eventType: "data.export", resourceType: "export", category: "rate_limited" }).
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (process.env.TRACK_FAILURES !== "true") return;` | Off unless someone remembers | R05 |
| `const cat = err.message.includes("password") ? "bad_credential" : "other";` | Breaks when the text changes | R08 |
| `log.warn(\`login failed for ${req.body.username} pw=${req.body.password}\`)` | Identifier and secret in a log | R09 |
| `const ip = req.headers["x-forwarded-for"]?.split(",")[0];` | The caller chooses the address | R11 |
| `try { await events.write(e); } catch { /* ignore */ }` | A lost event, and nobody told | R13 |
| A second failure counter kept beside 12's | Two counts that disagree; the lock follows neither | R14 |
| `actorId: account.id` on a failed sign-in | The victim is named as the attacker | R07 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/attempts/attempts.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Make a wrong password, wrong OTP, wrong second factor, refused reset step, refused refresh token and failed SSO callback | Each produces one event of its flow's type with its category | T, unit and end to end |
| T02 | R02 | Request a forbidden resource and send a rate-limited request, with D1 at its default, at "identity only" and at "all" | Default: an `authz.denied` (by 07's guard) and a `denied` / `rate_limited` event; identity only: no refusal event; all: a validation rejection is recorded too | T, unit and end to end |
| T03 | R03 | Three failures then a success for one identifier; repeat with D2 "failures only" | A success event with `priorFailures: 3`; under "failures only" a clean success is not recorded, one after a failure is | T, unit |
| T04 | R04 | Trigger a lock, then unlock as staff; try the unlock as a user | Two events: the lock by the lockout service, the unlock by the staff `actorId`; the user is refused | T, unit |
| T05 | R05 | Disable lockout, leave every feature flag unset, and make the counter store fail; grep the code for flags around recording | Failures are still recorded each time; no flag found | T unit, E |
| T06 | R06 | Make the same failure through web, mobile API, admin and SSO | Events with the same shape and category, differing only in channel | T, unit and end to end |
| T07 | R07 | Fail a sign-in with an unknown account, a locked step-up and a lock; send a failure with no category and an unknown flow | Every event has all canonical fields, its base type and a category; the bad calls are refused | T, unit |
| T08 | R08 | Fail a sign-in twice with differently worded error messages; pass message text or an `Error` as the category | Same category both times; the others refused | T, unit |
| T09 | R09 | Type a password into the identifier field; send an OTP and an email in the user agent; grep every event, alert and the log store for the test password, OTP and email | Nothing found; the identifier appears only as a keyed hash (none under D3 "nothing"); "in clear" refused at start | T, unit and database |
| T10 | R11 | Send a request with a forged `X-Forwarded-For`, and a `sourceAddress` in the input | `sourceAddress` is the resolver's value | T, unit and end to end |
| T11 | R12 | Send a 5 000-character identifier and user agent, and values with line breaks | Cut to the byte limits and encoded; each write succeeds with one event | T, unit |
| T12 | R13 | With the event store down, fail and then pass a sign-in; fill the buffer; restore the store and replay twice; repeat with D4 "closed" | Sign-in goes on, alerts fire, the overflow alerts as lost; after recovery the buffered events arrive once each, in order; under "closed" the sign-in gets 503 | T, unit |
| T13 | R10 | Hash an identifier with different case, spaces and full-width letters; hash with another key and with a 16-byte key | Same hash; different hash; refused; the event's hash equals 12's counter key | T, unit |
| T14 | R14 | Fail an attempt when 12 refuses, throws 429, throws another error, and when hashing fails; check successes and denials | `limited` each time, with an alert where the counter is unknown; only failures are fed | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D4 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| The channel list with the category for each failure | Repo, reviewed with each new channel | Life of the product |
| Sample events (test data) for each category, a lock, an unlock and a success after failures | Test fixtures | Retention period in 15 |
| Test report mapping T01–T14 to R01–R14, including the secret-grep and store-down tests | CI artefact | Retention period in 15 |
| The alert rule for failed event writes and one fired test alert | `alertSink` configuration and history | Retention period in 15 |

## 11. Known limitations and decisions for counsel

1. **Replay time (D4):** 13's recorder sets `at` itself, so a buffered event replayed later carries the replay time.
   The kit proposes a per-call `onFailure: "open"` in 13, so 13's own buffer keeps the original `eventId` and `at`.
2. **`priorFailures` (R03):** 12's shared contract has only `consume`. The kit proposes `rateLimiter.failures(policy,
   key)`; until then the caller passes `priorFailures` from 12, or the success is recorded without it.
3. **Double counting (R14):** if 12's route also calls `consume` for every attempt on the same policy, turn off 14's
   feed for that flow (`policies`), or each failure counts twice.
4. **No-session refresh failures** are recorded as `system` / `unattributed` (alerted by 13), because 13 allows
   `anonymous` only on sign-in, recovery and sign-up.
5. **In-memory buffer:** a crash during an outage loses buffered events unless a durable `eventBuffer` is bound.
