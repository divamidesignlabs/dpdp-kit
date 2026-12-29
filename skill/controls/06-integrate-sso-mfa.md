# Control 06: Integrate SSO/MFA (people sign in through one strong route, and a password alone is never enough for sensitive access)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 06 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, authentication |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(c). See `../reference/dpdp-law.md` |
| Also | NIST SP 800-63B-4; OWASP ASVS 5.0 V6 (authentication), V7 (session management) and V10 (OAuth and OIDC); OpenID Connect Core 1.0; RFC 6238 (TOTP); OWASP Password Storage Cheat Sheet |
| Commencement | r.6: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | The product has accounts that people (users or staff) sign in to |
| Not applicable when | No one signs in to the product, recorded in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `authPolicy`, `secondFactorService`, `credentialStore`, `identityProviderClient`, `webauthnVerifier`, `identityVerifier`, `sessionStore`, `rateLimiter`, `identifierHasher`, `attempts`, `authorizationGuard`, `roleStore`, `secretStore`, `notifier`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/mfa/` (`mfa.mjs`, types in `mfa.d.mts`, tests in `mfa.test.mjs` named by T-ID) |
| Related controls | 07 Role-Based Access, 08 Unique IDs Only, 09 Auto Logout, 11 OAuth2 and Tokens, 12 Rate Limits, 13 CRUD Logs, 14 Failed Attempts, 26 Secrets, 29 CAPTCHA, 31 Rights and Grievance Desk |

## 1. Objective

Every sign-in route is known and follows one server-side policy. Anyone who can reach other people's data proves
identity with two different kinds of factor, and no request field, alternate route or reset skips the second step.
Passwords follow NIST rules, federated sign-in is fully validated and linked by issuer and subject, and the session ID
is renewed at sign-in. This is part of the "reasonable security safeguards to prevent personal data breach" (s.8(5))
and "appropriate technical and organisational measures" (s.8(4)), including measures to control access to computer
resources (r.6(1)(b)) and visibility of access through logs (r.6(1)(c)).

## 2. Scope

**In scope:** password sign-in on every channel (web, API, mobile, admin tools), second factors (passkeys, authenticator
apps, SMS fallback, recovery codes), step-up for sensitive actions, password rules and storage, password reset and
factor recovery, email and phone changes, SSO sign-in and account linking, and the authentication records.

**Owned elsewhere:** every number for attempts, lockout, OTP sends and checks and code lifetimes (see 12); session
lifetime, logout and `terminateAllFor` (see 09); roles and permissions (see 07); one ID per person and break-glass
accounts (see 08); the OIDC client flow, PKCE, `state` and tokens the product issues (see 11); CAPTCHA (see 29);
failed-attempt records and `failureCategory` (see 14); canonical log fields (see 13); secret storage (see 26);
human access to the cloud (see 45).

## 3. Legal and standards basis

The law does not name MFA or SSO; treating them as the access-control measure is the kit's reading, backed by NIST and
ASVS.

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(5) | Reasonable security safeguards to prevent personal data breach | Law |
| L2 | r.6(1)(b) | Appropriate measures to control access to the computer resources | Rule |
| L3 | r.6(1)(c) | Visibility of access to personal data through logs | Rule |
| L4 | s.8(4) | Appropriate technical and organisational measures | Law |
| S1 | NIST SP 800-63B-4 | Authenticator types and MFA, phishing resistance, restricted SMS, no email OOB, password length and breached lists, recovery, reauthentication | Standard |
| S2 | OWASP ASVS 5.0 V6 | One authentication policy for every route, no bypass, same response, contact changes, step-up | Standard |
| S3 | OWASP ASVS 5.0 V7 | New session ID at authentication | Standard |
| S4 | OWASP ASVS 5.0 V10; OpenID Connect Core 1.0 | ID token validation, nonce, linking by issuer and subject | Standard |
| S5 | OWASP Password Storage Cheat Sheet | Argon2id, scrypt, bcrypt or PBKDF2 with a per-password salt | Standard |
| S6 | RFC 6238 | TOTP codes | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Who must use MFA | Staff and admins only / everyone who can read other people's data / every account | Staff, admins and any role that can read other people's data; offered to end users, because that is where a stolen password exposes the most data (policy) | Security lead |
| D2 | Allowed second factors | Passkey or authenticator app only / plus SMS as a fallback / plus email codes | Passkey or authenticator app, SMS only as a fallback with a stronger option offered, no email codes, because NIST restricts SMS and forbids email for out-of-band authentication | Security lead |
| D3 | Phishing-resistant factor for admins | Offered / required | Required for admins (passkey or security key), because admin accounts reach the most data | Security lead |
| D4 | SSO enforcement | SSO optional beside passwords / enforced for members of an SSO organisation / SSO only | Enforced for workforce members, with named break-glass accounts (see 08), because an open password route defeats SSO | Security lead |
| D5 | First SSO sign-in | Create the account automatically / only link to accounts created in advance | Only link to pre-created accounts, because automatic creation adds accounts nobody approved | Security lead |
| D6 | Recovery | Single-use recovery codes / identity-checked support reset / both | Both; a reset never signs the person in without the second factor | Security lead and support lead |
| D7 | Step-up actions | None / a listed set / every write | Changing factors, password, email or phone, granting roles, and bulk export, each needing a fresh second factor within 15 minutes (policy) | Security lead |
| D8 | Remember this device | Never / short, revocable, end users only / long-lived | Never for staff and admins; for end users a revocable device cookie with a period `TBD — owner` (policy) | Security lead and product owner |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Policy and second step

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every sign-in route (web, API, mobile, admin tools, SSO, recovery) is listed in `authPolicy` with its factors, and no unlisted route exists | MUST | S2 | T01 |
| R02 | The server decides from stored policy (the account's live roles, see 07) whether a second step is needed; a missing or client-sent value never switches it off, and a missing policy value means the strictest | MUST | L2 | T02 |
| R03 | The second step cannot be skipped by calling a later step directly, using another route for the same account, or sending a trusted-address header | MUST | S2 | T03 |
| R04 | Accounts in the D1 scope use MFA; two factors of the same kind, or a security question, do not count as MFA | MUST | S1 | T04 |
| R05 | Admins use a phishing-resistant factor when D3 requires it; the server verifies each passkey assertion's origin and relying-party ID, and one without the user-verified flag counts as one factor | MUST | S1 | T05 |
| R06 | An email code is never a second factor, and SMS is only offered beside a stronger option | MUST | S1 | T05 |
| R07 | One-time codes are random, single-use, bound to their challenge, and limited in life and attempts as set in 12; a new code does not reset the failure count; a TOTP code is never accepted twice and its seed is stored encrypted (the kit's sealed `v1:` format, key from `secretStore`) | MUST | S1, S6 (see 12) | T06 |

### 5.2 Passwords

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R08 | A password is at least 15 characters when it is the only factor and at least 8 with MFA, and at least 64 characters are allowed | MUST | S1 | T07 |
| R09 | New passwords are checked against a breached-password list (an unavailable list refuses the change), and composition rules and forced periodic changes are not used | MUST | S1 | T07 |
| R10 | Passwords are stored with Argon2id, scrypt, bcrypt or PBKDF2 with a per-password salt | MUST | S5 | T07 |

### 5.3 Sessions, recovery, changes

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | On successful sign-in and again after the second factor, the server issues a new session ID and destroys the old one (09's `sessionStore.create` issues a new ID every time) | MUST | S3 | T08 |
| R12 | Password reset and factor recovery never create a session without the second factor, and support recovery passes `identityVerifier`. Reset and invitation links carry a single-use, short-lived random value of at least 128 bits, never an account ID or email. A lost or stolen factor is revocable by the user and by support | MUST | S1 | T09 |
| R13 | A new email or phone is verified by a code sent to it before it is used for sign-in or recovery, and the old contact is told of the change | MUST | S2 | T10 |
| R14 | Changing a factor or password, and every D7 action, needs a fresh second factor on the server; factor changes trigger a notice through `notifier` and end the account's other sessions (see 09) | MUST | S2 | T11 |
| R15 | Unknown account, wrong password and wrong code return the same response | MUST | S2 | T12 |

### 5.4 Federated sign-in

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R16 | Every ID token or assertion is checked for signature, issuer, audience, expiry, nonce or request binding, and replay before any claim is used | MUST | S4 | T13 |
| R17 | An external identity is linked by issuer plus subject, never by email; email is only an attribute | MUST | S4 | T14 |
| R18 | The app never assumes an SSO sign-in was multi-factor: it checks the reported strength (`acr`/`amr`) or runs its own second step; where SSO is enforced (D4), password sign-in is off | MUST | S1 | T15 |

### 5.5 Logging

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R19 | Sign-in, second-factor, step-up, recovery, account-link and factor-change attempts are recorded through `auditRecorder` (attempts through 14's `attempts.record`) as `auth.signin`, `auth.mfa`, `auth.stepup`, `auth.recovery`, `auth.link`, `auth.factor.change` and `auth.password.change`, with the canonical fields (see 13), failures as `outcome: failure` with a `failureCategory` (see 14), and no secrets or codes | MUST | L3 | T16 |

## 6. Record specification

What `secondFactorService` keeps. Machine-readable copy: `FactorRow`, `TokenRow` and `LinkRow` in
`../utilities/mfa/mfa.d.mts`. Password hashes stay in the host's account table (`credentialStore`).

| Field | Required | Set by | Notes |
|---|---|---|---|
| Factor: `factorId`, `accountId`, `kind`, `status` | Yes | Server | `kind`: passkey, totp, sms, recovery; `status`: pending, active, revoked |
| Factor: TOTP seed | TOTP | Server | Sealed `v1:` only (R07); `lastStep` refuses a replayed code |
| Factor: recovery codes | Recovery | Server | SHA-256 hashes; a used code is removed; shown to the person once |
| Factor: passkey | Passkey | `webauthnVerifier` | Credential ID, public key, signature counter |
| Token: challenge, step-up mark, reset link, seen ID token | Yes | Server | Stored only as a SHA-256 of the 256-bit value; expiry and `usedAt` |
| Link: `issuer`, `subject`, `accountId` | SSO | Server, by D5 | Primary key issuer+subject; email is never stored here (R17) |

## 7. Sign-in flow

```mermaid
sequenceDiagram
    participant C as Client
    participant A as App
    C->>A: identifier + password
    A->>A: 12 authThrottle.signin (counts, locks, same 401)
    A->>A: authPolicy from 07 roles (R02); D4 SSO enforced -> same 401
    alt no second step needed (D1) and no factor
        A->>A: 09 sessionStore.create, 14 auth.signin inside it
    else second step
        A-->>C: 202 single-use challenge (no session)
        C->>A: challenge + TOTP / passkey / SMS / recovery code
        A->>A: 12 otp-verify count, proof checked, challenge consumed
        A->>A: 09 sessionStore.create (new ID), 14 auth.mfa inside it
    end
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** every sign-in route and its factors; resolve the bindings and ask D1–D8.
2. **Policy:** load the route inventory and decisions into `authPolicy`; a CI check compares it with a code search (R01).
3. **Passwords:** length, breached list and hashing in `credentialStore` (R08–R10); the check runs inside 12's
   `authThrottle.signin` with equal timing for unknown accounts, counted on `identifierHasher` output (12, 14).
4. **Second step:** `secondFactorService` with the D2/D3 factors; every check counted by `rateLimiter` (`otp-verify`,
   `otp-send`, see 12); TOTP seeds sealed with a `secretStore` key.
5. **Sessions:** each successful step ends in `sessionStore.create`, which issues a new ID (lifetimes: see 09), with
   14's record inside its transaction.
6. **Recovery and changes:** D6 with `identityVerifier`; D7 step-up; notices through `notifier`; email and phone
   changes verified by a code to the new contact (R13).
7. **SSO:** `identityProviderClient` for the issuer keys; full token validation, issuer+subject linking, strength check,
   D4 and D5.
8. **Records:** through `auditRecorder` and 14's `attempts`, with `requestId` and `sourceAddress` from `auditContext`
   and time from `clockSource`.
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID; a bypass failure blocks release. Report each R-ID
   as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/mfa/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createMfa, loadAuthPolicy, toHttp } from "../../../dpdp-kit/skill/utilities/mfa/mfa.mjs";

const authPolicy = loadAuthPolicy({ routes, identityProviders });          // every route with its factors (R01)
export const mfa = createMfa({ adapter, authPolicy, sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard,
  roleStore, secretStore, notifier, alertSink, clockSource, credentialStore, identityVerifier, webauthnVerifier,
  identityProviderClient }, { securityPurposeId, origin, rpId });

app.post("/api/login", async (req, res) => {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  try {
    const out = await authThrottle.signin(req, { identifier, captchaToken }, verifyCredentials, ctx);   // 12: same 401 (R15)
    if (out.status !== 200) return res.status(out.status).set(out.headers).json(out.body);
    const next = await mfa.afterPassword(ctx, { route: { method: req.method, path: req.path }, accountId: out.accountId,
      identifierHash: out.identifierHash, priorFailures: out.priorFailures });   // roles decide, never the body (R02)
    if (next.status === 200) return res.set("Set-Cookie", next.session.cookie).json({});   // new ID (R11)
    res.status(202).json({ challenge: next.challenge, methods: next.methods });             // no session yet
  } catch (e) { const { status, headers, body } = toHttp(e); res.status(status).set(headers).json(body); }
});
// Second step: mfa.complete(ctx, { challenge, method, code }) -> a new session. D7: await mfa.requireStepUp(session, "export.bulk").
// 19 and 31: pass mfa.identityVerifier (it checks "step-up" and forwards other strengths to yours).
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (req.body.loginMethod && config.mfaFor(req.body.loginMethod)) return sendCode(user); return startSession(user);` | The client's own field decides whether the second step runs; no field means no code, and the pre-login ID is reused | R02, R03, R11 |
| `const claims = decodeJwt(idToken); const user = await users.findByEmail(claims.email);` | No signature, audience or nonce check; another provider can assert the same email | R16, R17 |
| `async function completeReset(token) { return startSession(await userForReset(token)); }` | A reset signs the person straight in without the second factor | R12 |
| `if (claims.iss === corporateIdp) mfaDone = true;` | Assumes the provider ran MFA without reading `amr`/`acr` | R18 |
| Storing the TOTP seed in a plain column, or accepting the same code twice in its window | A database read gives every second factor away; a shoulder-surfed code works again | R07 |
| `if (!/[A-Z]/.test(pw) \|\| !/\d/.test(pw)) reject(); if (ageDays > 90) forceChange();` | Composition and rotation rules push people to weaker, predictable passwords | R09 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/mfa/mfa.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Compare the `authPolicy` inventory with a code search of sign-in routes; add a route without an entry | They match; the check lists the new route and the route is refused | T, unit and E |
| T02 | R02 | Send a correct password with the method field removed, empty or altered; sign in as staff with no role and as an account with a role missing from the catalogue; make the role store fail | No session each time; the unknown role is treated as privileged; the failure refuses with 503 | T, unit |
| T03 | R03 | Call the session-issuing step directly, sign in through another route for the same account, send an `X-Forwarded-For: 127.0.0.1` header, use a step-up challenge to finish a sign-in | The second step is still required; no session | T, unit and end to end |
| T04 | R04 | Sign in as each D1 role without a second factor; offer password+PIN or a security question as MFA | Sign-in cannot finish; neither is accepted as MFA | T, unit |
| T05 | R05, R06 | Sign in as an admin without a passkey when D3 requires it; use a passkey assertion with UV=0, one from another origin and one for another RP ID; look for an email-code factor; enrol SMS with no stronger factor | Refused; UV=0 is recorded as one factor; other origin and RP ID refused; no email factor exists; SMS refused until a stronger factor exists | T, unit |
| T06 | R07 | Use a code twice, after expiry and with another challenge; request a new code after failures; replay a TOTP code; read the seed column | Works once only; a new code does not reset the count; the replay is refused; the seed is sealed | T, unit and database |
| T07 | R08, R09, R10 | Set a 14-character sole-factor password, a known breached password and a 64-character password; look for composition or expiry rules; read stored hashes; make the breached list unavailable | 14 and breached refused; 64 accepted; no such rules; a listed algorithm with a per-password salt; the outage refuses the change | T, unit |
| T08 | R11 | Read the session value before sign-in, after the password and after the second factor; replay the old values | All differ; the old values are refused | T, unit and end to end |
| T09 | R12 | Reset a password and recover a factor; check that support recovery calls `identityVerifier`; redeem a reset link twice and after expiry and inspect its value; revoke a factor and use it | No session without the second factor; `identityVerifier` called; the link is refused on second use or after expiry and is 128+ random bits; the revoked factor no longer completes sign-in | T, unit |
| T10 | R13 | Change the email, then sign in and recover with it before entering its code | Refused until the code is entered; the old address receives a notice | T, end to end |
| T11 | R14 | Change a factor or the password, and run each D7 action, with only a session; change a factor after a step-up | A step-up challenge (401) each time; after the step-up the change works and a notice is sent | T, unit |
| T12 | R15 | Sign in with an unknown account, a wrong password and a wrong code | The same status and body each time | T, unit; timing end to end |
| T13 | R16 | Present an unsigned, altered, wrong-audience, expired, replayed and wrong-nonce ID token | Each refused | T, unit |
| T14 | R17 | Present an ID token with a changed email but the same issuer+subject, and one with the same email from another issuer | The first reaches the same account; the second does not | T, unit |
| T15 | R18 | Present an ID token with no MFA `amr`/`acr`; sign in with a password as an SSO-enforced user | The app's own second step runs; the password sign-in is refused | T, unit |
| T16 | R19 | Search the records after these tests | `auth.signin`, `auth.mfa`, `auth.stepup`, `auth.recovery`, `auth.link` and `auth.factor.change` with canonical fields, failures with a `failureCategory`, and no passwords, codes, seeds or tokens | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| The `authPolicy` route inventory with factors, dated and approved, and the D1–D8 answers | `.dpdp-kit/project-bindings.md`, policy file | Life of the product |
| Test run for the bypass, session-renewal, reset and federated-token tests, and the password policy settings | CI artefact | Period set in 15 |
| A sample of authentication records (no secrets) | `auditRecorder` store | Period set in 15 |
| Identity-provider configuration export | Provider console | Period set in 15 |
| Test report mapping T01–T16 to R01–R19 | CI artefact | Period set in 15 |

## 11. Known limitations and decisions for counsel

1. **No legal number.** The Act and Rules do not name MFA, SSO or password rules; the values here are NIST and ASVS
   backed policy.
2. **Reset link life.** The control requires a short-lived link but sets no number; the reference utility runs at 15
   minutes as a provisional value (`resetLinkMinutes: "TBD — owner"`) until the security lead decides.
3. **D8 and D5.** The utility offers no remembered device and no automatic account creation on first SSO sign-in. A
   team that chooses either builds it and records the risk; the D8 period stays `TBD — owner`.
4. **R13 contact changes** are the host's: the code goes to a contact not yet registered, which `notifier` cannot reach.
   The utility gates the change with `requireStepUp(session, "contact.change")`.
5. **First factor at sign-in.** An account with no factor may enrol one inside its sign-in challenge (after the
   password, and only a passkey for D3 accounts). Teams that cannot accept that provision factors at onboarding and set
   `enrolAtSignIn: false`.
