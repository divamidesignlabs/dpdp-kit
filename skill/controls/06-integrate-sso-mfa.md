# Control 06: Integrate SSO/MFA (people sign in through one strong route, and a password alone is never enough for sensitive access)

**DPDP:** Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(c). See `../reference/dpdp-law.md`.
**Also:** NIST SP 800-63B-4; OWASP ASVS 5.0 V6 (authentication) and V10 (OAuth and OIDC); OpenID Connect Core 1.0.
**Type:** Feature
**Applies when:** The product has accounts that people (users or staff) sign in to.
**Bindings:** `credentialStore`, `authPolicy`, `secondFactorService`, `identityProviderClient`, `identityVerifier`, `sessionStore`, `rateLimiter`, `identifierHasher`, `notifier`, `eventLogger`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 07 Role-Based Access, 08 Unique IDs Only, 09 Auto Logout, 11 OAuth2 and Tokens, 12 Rate Limits, 14 Failed Attempts, 29 CAPTCHA

## Requirement

What the law asks: protect personal data with "reasonable security safeguards to prevent personal data breach" (s.8(5)) and "appropriate technical and organisational measures" (s.8(4)). The minimum includes measures to control access to computer resources (r.6(1)(b)) and visibility of access through logs (r.6(1)(c)). The law does not name MFA or SSO; treating them as the access-control measure is the kit's reading, backed by NIST and ASVS.
What the control means in the app: every sign-in route is known and follows one server-side policy. Anyone who can reach other people's data proves identity with two different kinds of factor, and no request field, alternate route or reset skips the second step. Passwords follow NIST rules. Federated sign-in is fully validated and linked by issuer and subject. The session ID is renewed at sign-in.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Who must use MFA** — options: staff and admins only / everyone who can read other people's data / every account. Default: staff, admins and any role that can read other people's data; offered to end users, because that is where a stolen password exposes the most data (policy).
- **D2 Allowed second factors** — options: passkey or authenticator app only / plus SMS as a fallback / plus email codes. Default: passkey or authenticator app, SMS only as a fallback with a stronger option offered, no email codes, because NIST restricts SMS and forbids email for out-of-band authentication.
- **D3 Phishing-resistant factor for admins** — options: offered / required. Default: required for admins (passkey or security key), because admin accounts reach the most data.
- **D4 SSO enforcement** — options: SSO optional beside passwords / enforced for members of an SSO organisation / SSO only. Default: enforced for workforce members, with named break-glass accounts (see 08), because an open password route defeats SSO.
- **D5 First SSO sign-in** — options: create the account automatically / only link to accounts created in advance. Default: only link to pre-created accounts, because automatic creation adds accounts nobody approved.
- **D6 Recovery** — options: single-use recovery codes / identity-checked support reset / both. Default: both; a reset never signs the person in without the second factor.
- **D7 Step-up actions** — options: none / a listed set / every write. Default: changing factors, password, email or phone, granting roles, and bulk export, each needing a fresh second factor within 15 minutes (policy).
- **D8 Remember this device** — options: never / short, revocable, end users only / long-lived. Default: never for staff and admins; for end users a revocable device cookie with a period `TBD — owner` (policy).

## Rules

**Policy and second step**
- Every sign-in route (web, API, mobile, admin tools, SSO, recovery) MUST be listed in `authPolicy` with its factors, and no unlisted route MUST exist. (ASVS 5.0 V6)
- The server MUST decide from stored policy whether a second step is needed; a missing or client-sent value MUST NOT switch it off. (r.6(1)(b))
- The second step MUST NOT be skippable by calling a later step directly, using another route for the same account, or sending a trusted-address header. (ASVS 5.0 V6)
- Accounts in the D1 scope MUST use MFA, and two factors of the same kind or a security question MUST NOT count as MFA. (NIST 800-63B)
- Admins MUST use a phishing-resistant factor when D3 requires it; the server MUST verify each passkey assertion's origin and relying-party ID, and one without the user-verified flag MUST count as one factor. (NIST 800-63B)
- An email code MUST NOT be a second factor, and SMS MUST only be offered beside a stronger option. (NIST 800-63B)
- One-time codes MUST be random, single-use, bound to their challenge, and limited in life and attempts as set in 12; a new code MUST NOT reset the failure count; a TOTP code MUST NOT be accepted twice and its seed MUST be stored encrypted. (see 12)

**Passwords**
- A password MUST be at least 15 characters when it is the only factor and at least 8 with MFA, and at least 64 characters MUST be allowed. (NIST 800-63B)
- New passwords MUST be checked against a breached-password list, and composition rules and forced periodic changes MUST NOT be used. (NIST 800-63B)
- Passwords MUST be stored with Argon2id, scrypt, bcrypt or PBKDF2 with a per-password salt. (OWASP)

**Sessions, recovery, changes**
- On successful sign-in and again after the second factor, the server MUST issue a new session ID and destroy the old one. (ASVS 5.0 V7)
- Password reset and factor recovery MUST NOT create a session without the second factor, and recovery MUST pass `identityVerifier`. Reset and invitation links MUST carry a single-use, short-lived random value of at least 128 bits, never an account ID or email. A lost or stolen factor MUST be revocable by the user and by support. (NIST 800-63B)
- A new email or phone MUST be verified by a code sent to it before it is used for sign-in or recovery, and the old contact MUST be told of the change. (ASVS 5.0 V6)
- Changing a factor or password, and every D7 action, MUST need a fresh second factor on the server; factor changes MUST trigger a notice through `notifier`. (ASVS 5.0 V6)
- Unknown account, wrong password and wrong code MUST return the same response. (ASVS 5.0 V6)

**Federated sign-in**
- Every ID token or assertion MUST be checked for signature, issuer, audience, expiry, nonce or request binding, and replay before any claim is used. (ASVS 5.0 V10; OpenID Connect Core)
- An external identity MUST be linked by issuer plus subject, never by email; email is only an attribute. (ASVS 5.0 V10)
- The app MUST NOT assume an SSO sign-in was multi-factor: it MUST check the reported strength (`acr`/`amr`) or run its own second step; where SSO is enforced (D4), password sign-in MUST be off. (NIST 800-63B)

**Logging**
- Sign-in, second-factor, step-up, recovery, account-link and factor-change attempts MUST be logged through `eventLogger` as `auth.signin`, `auth.mfa`, `auth.stepup`, `auth.recovery`, `auth.link` and `auth.factor.change`, with the canonical fields (see 13), failures as `outcome: failure` with a `failureCategory` (see 14), and no secrets or codes. (r.6(1)(c))

## Implementation steps

1. Inventory every sign-in route and its factors into `authPolicy`. Ask D1–D8 and record the answers.
2. Move the "second step needed" decision into the server using `authPolicy`; a missing method means the strictest policy.
3. Implement passwords in `credentialStore` with the length, breached-list and hashing rules.
4. Implement `secondFactorService` with the D2/D3 factors; apply the `signin`, `otp-send` and `otp-verify` policies through `rateLimiter`, keyed on `identifierHasher.hash(...)` for typed identifiers (numbers: see 12).
5. On each successful step, destroy the old session and create a new one in `sessionStore` (lifetimes: see 09).
6. Implement recovery (D6) with `identityVerifier`, and factor-change notices through `notifier`.
7. Implement `identityProviderClient`: full token validation, issuer+subject linking, strength check, D4 and D5.
8. Add step-up checks for D7 actions, and log events through `eventLogger` with time from `clockSource`.
9. Add the Verify items as automated tests; a bypass test failure blocks release.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
async function signIn(identifier: string, password: string, preAuthSessionId: string) {
  const identifierHash = await identifierHasher.hash(identifier);    // same key whether or not it exists
  if ((await rateLimiter.consume("signin", identifierHash)).allowed === false) throw new Error("RATE_LIMITED");   // see 12
  const { account, failureCategory } = await credentialStore.verify(identifier, password);
  eventLogger.write({ eventType: "auth.signin", outcome: account ? "success" : "failure", failureCategory,
    actorId: account?.id, actorType: account?.type, identifierHash, at: clockSource.now() });
  if (!account) throw new Error("SIGN_IN_FAILED");                    // one answer for unknown or wrong
  await sessionStore.destroy(preAuthSessionId);                      // never keep the pre-login ID
  if (authPolicy.forAccount(account.id).secondFactorRequired === false) {
    return sessionStore.create(account.id, { strength: "single-factor" });
  }                                                                    // missing value => required
  const challenge = await secondFactorService.startChallenge(account.id); // single-use, bound
  return { status: "SECOND_FACTOR_REQUIRED", challengeId: challenge.id }; // no session yet
}

async function completeSecondFactor(challengeId: string, code: string) {
  const ch = await secondFactorService.getActiveChallenge(challengeId);
  if (!ch) throw new Error("SIGN_IN_FAILED");
  if ((await rateLimiter.consume("otp-verify", ch.accountId)).allowed === false) throw new Error("RATE_LIMITED");   // a new code does not reset it
  const ok = await secondFactorService.verifyAndConsume(ch, code);
  eventLogger.write({ eventType: "auth.mfa", outcome: ok ? "success" : "failure", actorId: ch.accountId,
    actorType: ch.accountType, failureCategory: ok ? undefined : "bad_second_factor", at: clockSource.now() });
  if (!ok) throw new Error("SIGN_IN_FAILED");
  return sessionStore.create(ch.accountId, { strength: "multi-factor" }); // fresh session ID
}
```

## Bad pattern

```typescript
// BAD: the client's own field decides whether the second step runs; no field means no code.
if (req.body.loginMethod && config.mfaFor(req.body.loginMethod)) return sendCode(user);
return startSession(user);                       // BAD: also reuses the pre-login session ID

// BAD: federated token decoded, not verified, and linked by email.
const claims = decodeJwt(idToken);               // BAD: no signature, audience or nonce check
const user = await users.findByEmail(claims.email); // BAD: another provider can assert this email

// BAD: password reset signs the person straight in.
async function completeReset(token: string) { return startSession(await userForReset(token)); }
```

## Verify

- [ ] The `authPolicy` inventory matches a code search of sign-in routes; a test fails when a new route has no entry.
- [ ] Correct password with the method field removed, empty or altered returns no session.
- [ ] Calling the session-issuing step directly, another route for the same account, or an `X-Forwarded-For: 127.0.0.1` header does not skip the second step.
- [ ] Each D1 role cannot finish sign-in without a second factor; password+PIN or a security question is not accepted as MFA.
- [ ] An admin sign-in without a passkey fails when D3 requires it; a passkey assertion with UV=0 is recorded as single-factor, and one from another origin or RP ID is refused; no email-code factor exists and SMS is offered only beside a stronger option.
- [ ] A code works once, fails after expiry and with another challenge; a new code does not reset the failure count; a replayed TOTP code is refused; the seed column is encrypted.
- [ ] A 14-character sole-factor password and a known breached password are refused; a 64-character password is accepted; no composition or expiry rule exists; hashes use a listed algorithm with salt.
- [ ] The session cookie value differs before sign-in, after the password and after the second factor; the old values are refused.
- [ ] Reset and recovery never return a session without the second factor; recovery calls `identityVerifier`; a reset link is refused on second use or after expiry and its value is 128+ random bits; a revoked factor no longer completes sign-in.
- [ ] A changed email cannot be used to sign in or recover until its code is entered; the old address receives a notice.
- [ ] Changing a factor, or any D7 action, with only a session returns a step-up challenge; a successful factor change sends a notice.
- [ ] Unknown account, wrong password and wrong code give the same status and body.
- [ ] An unsigned, altered, wrong-audience, expired, replayed or wrong-nonce ID token is refused.
- [ ] An ID token with a changed email but the same issuer+subject reaches the same account; one with the same email from another issuer does not.
- [ ] An ID token with no MFA `amr`/`acr` triggers the app's own second step; password sign-in is refused for an SSO-enforced user.
- [ ] Log search after these tests finds `auth.signin`, `auth.mfa`, `auth.stepup`, `auth.recovery`, `auth.link` and `auth.factor.change` events with canonical fields, failures with a `failureCategory`, and no passwords, codes, seeds or tokens.

## Evidence for audit

- The `authPolicy` route inventory with factors, dated and approved, and the D1–D8 answers.
- The test run for the bypass, session-renewal, reset and federated-token tests, and the password policy settings.
- A sample of authentication event records (no secrets) and the identity-provider configuration export.
