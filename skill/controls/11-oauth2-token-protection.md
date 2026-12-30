# Control 11: OAuth2 and Token Protection (tokens that open personal data cannot be stolen, forged or reused)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 11 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, tokens and sign-in flows |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(g). A breach that results is notified under s.8(6) and r.7 (see 30). See `../reference/dpdp-law.md` |
| Also | RFC 9700 (OAuth 2.0 Security BCP), RFC 7636 (PKCE), RFC 8252 (native apps), RFC 9068 (JWT access tokens), RFC 8725 (JWT BCP), RFC 7518, RFC 6749, RFC 6750, RFC 9207; OWASP ASVS 5.0 V9, V10, V16; OWASP MASVS |
| Commencement | r.6 and r.7: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | The product issues or accepts OAuth2 or OIDC tokens, or any signed token for API or mobile clients |
| Not applicable when | Browser-only product with 09's server-side session and no tokens of its own or from a provider, recorded in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `authFlowClient`, `tokenIssuer`, `tokenValidator`, `sessionStore`, `sessionGuard`, `secretStore`, `auditRecorder`, `auditContext`, `clockSource`, `alertSink` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/tokens/` (`tokens.mjs`, types in `tokens.d.mts`, tests in `tokens.test.mjs` named by T-ID) |
| Related controls | 06 SSO and MFA, 08 Unique IDs, 09 Auto logout, 10 Injection, XSS and CSRF, 12 Rate limits, 13 CRUD logs, 14 Failed attempts, 15 Log retention, 25 TLS, 26 Secrets |

## 1. Objective

A token is accepted only by the service, for the type and for the time it was made for, and a stolen or reused token
stops working. Browsers never hold tokens; API and mobile clients get short access tokens and rotating refresh tokens
tied to 09's session, so idle timeout, logout and theft detection still work. This is one of the "appropriate
technical and organisational measures" (s.8(4)) and "reasonable security safeguards to prevent personal data breach"
(s.8(5)), including measures "to control access to the computer resources" (r.6(1)(b)) and the measures that make them
work (r.6(1)(g)). The law does not name tokens; this control is one such safeguard.

## 2. Scope

**In scope:** OAuth2 and OIDC client flows (PKCE, `state`, `nonce`, redirects), access tokens the product issues or
accepts, refresh tokens, service-to-service tokens, signing keys and their JWKS, token storage on browsers and mobile
devices, and the token records.

**Owned elsewhere:** ID-token validation, MFA and account linking (see 06); opaque IDs in tokens (see 08); sessions,
idle and absolute limits, logout and `terminateAllFor` (see 09); CSRF (see 10); rate limits on token endpoints (see
12); canonical log fields and the event list (see 13); sign-in records (see 14); retention (see 15); TLS (see 25);
key storage and rotation (see 26).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(4) | Appropriate technical and organisational measures | Law |
| L2 | s.8(5) | Reasonable security safeguards to prevent personal data breach | Law |
| L3 | r.6(1)(b) | Appropriate measures to control access to the computer resources | Rule |
| L4 | r.6(1)(g) | Technical and organisational measures to ensure the safeguards work | Rule |
| S1 | RFC 9700 | OAuth 2.0 Security BCP: PKCE, no implicit or password grant, refresh rotation, mix-up defence | Standard |
| S2 | RFC 7636 | PKCE with `S256` | Standard |
| S3 | RFC 8252 | Native apps: system browser, public clients, loopback and claimed-scheme redirects | Standard |
| S4 | RFC 9068 | JWT access-token profile: claims and `typ: at+jwt` | Standard |
| S5 | RFC 8725 | JWT BCP: algorithm from configuration, key sources, token-type confusion | Standard |
| S6 | RFC 7518 §3.2 | HMAC key at least the hash size | Standard |
| S7 | RFC 6749 | OAuth 2.0: codes, token responses (`no-store`) | Standard |
| S8 | RFC 6750 | Bearer tokens in the `Authorization` header | Standard |
| S9 | RFC 9207 | `iss` in the authorisation response | Standard |
| S10 | OWASP ASVS 5.0 V9, V10 | Self-contained tokens; OAuth and OIDC | Standard |
| S11 | OWASP MASVS | Mobile secure storage | Standard |
| S12 | OWASP ASVS 5.0 V16 | Security logging without secrets | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Access token format | Signed JWT (RFC 9068) / opaque token with introspection | Signed JWT, because a 5-minute life makes a per-request lookup unnecessary while `sessionStore` handles revocation at refresh | Security lead |
| D2 | Signing algorithm | Asymmetric (ES256 or EdDSA) / HS256 with one key per issuer–audience pair | Asymmetric, because a verifying service then holds only public keys and cannot mint tokens | Security lead |
| D3 | Sender-constrained tokens | None (rotation and reuse detection) / DPoP or mutual TLS for high-risk APIs | None, because rotation with reuse detection is accepted by RFC 9700 and needs no client key support | Security lead |
| D4 | Signing-key rotation | Every 90 days / every 12 months / on compromise only | Every 90 days and at once on compromise, with overlap through the JWKS, because routine rotation proves the procedure works (policy) | Security lead |
| D5 | Service-to-service calls | Workload identity / short-lived client-credentials tokens per audience / mutual TLS | Workload identity where the platform offers it, otherwise client-credentials tokens, because no long-lived secret is stored | Security lead and platform owner |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Clients and storage

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | A browser client uses a backend-for-frontend: tokens stay on the server and the browser holds only the session cookie (see 09) | MUST | P1, S1 | T01 |
| R02 | API and mobile clients send access tokens only in the `Authorization` header, never in a URL or query string | MUST | S8, S1 | T01 |
| R03 | Token responses send `Cache-Control: no-store` | MUST | S7 | T01 |
| R04 | Mobile apps keep refresh tokens only in the iOS Keychain or Android Keystore-backed storage, and delete them on logout | MUST | S11 | T02 |
| R05 | Native apps sign in through the system browser, not an embedded web view, and are public clients: no client secret is shipped in the app | MUST | S3, S7 | T02 |

### 5.2 Sign-in flows and redirects (`authFlowClient`)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R06 | Every flow uses the authorization code grant with PKCE `S256`; the implicit and password grants are not used; a token request carrying a `code_verifier` for a code issued without a challenge is refused (PKCE downgrade) | MUST | S1, S2 | T03 |
| R07 | `state`, `nonce` and the PKCE verifier are random, bound to the session that started the flow, and single-use. With more than one provider, the callback checks that the response `iss` is the provider the request went to | MUST | S1, S9 | T04 |
| R08 | ID-token validation and account linking by issuer plus subject: see 06. External ID tokens are consumed at sign-in and never forwarded to other services, which refuse them as access tokens | MUST | P1 | T11 |
| R09 | Redirect URIs match a registered value exactly and use `https`, except loopback (`http://127.0.0.1:{port}`) or a claimed scheme for native apps. Post-sign-in targets do not come from user input. The callback page loads no third-party resources and sends `Referrer-Policy: no-referrer` | MUST | S3, S1 | T05 |
| R10 | Authorisation codes are single-use and expire within 10 minutes; a second use revokes tokens already issued from that code | MUST | S7 | T06 |

### 5.3 Issuing tokens (`tokenIssuer`)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | Access tokens live 5 minutes or less and never past 09's absolute limit, and carry `iss`, `sub` (opaque, see 08), `aud`, `exp`, `iat`, `jti`, `client_id` and only the scopes the audience needs, with header `typ: at+jwt` | MUST | P1, S4 | T07, T09 |
| R12 | Tokens the product issues do not contain email, name, phone or other direct identifiers (see 08) | MUST | P1 | T07 |
| R13 | The algorithm comes from an allow list and `none` is never accepted; an HS256 key is random and at least 256 bits; each key is used with exactly one algorithm | MUST | S6, S5 | T08 |

### 5.4 Validating tokens (`tokenValidator`)

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R14 | Every service verifies the signature with an algorithm from its own configuration, never from the token header. Keys come only from the configured JWKS URI, cached, with one rate-limited refresh on an unknown `kid`; `jku`, `x5u` and embedded `jwk` headers are ignored | MUST | S5 | T08, T10 |
| R15 | A token is rejected unless `iss`, `aud` and `typ` (`at+jwt` or `application/at+jwt`) match and `exp`, `nbf` and `iat` pass with at most 60 seconds of leeway on `clockSource` time | MUST | S4 | T09 |
| R16 | ID, refresh and internal tokens are not accepted as access tokens. A failure returns a generic `401` without saying which check failed | MUST | S5 | T09, T11 |

### 5.5 Refresh tokens and sessions

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R17 | Refresh tokens are opaque, stored hashed, and bound to the client and the 09 session. A refresh token is rotated on every use, and a reused one revokes its whole family. Before rotating, refresh passes the idle and absolute re-check in `sessionStore` (`forRefresh`), which 09 owns; only a refresh the person caused resets the idle timer (`sessionGuard`) | MUST | S1, P1 | T12, T13 |
| R18 | Logout, password change and account disable revoke every refresh family of the session or user at once (09's `logout` and `terminateAllFor`) | MUST | P1 | T13 |

### 5.6 Keys, internal tokens and logging

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R19 | Signing keys come from `secretStore` (see 26), never from code or a default; a service without its key refuses to start. A service that only verifies holds only public keys (see D2) | MUST | S5, P1 | T14 |
| R20 | Internal tokens are short-lived, name one service audience, carry a distinct `typ`, and are rejected by user-facing endpoints (see D5) | MUST | S10 | T11 |
| R21 | Tokens, codes and secrets are never logged. Every refresh is recorded as `token.refresh` (a refusal with `outcome: failure` and `failureCategory` `token_refused`, see 14), a reused refresh token as `token.reuse` and a revocation as `token.revoke`, through `auditRecorder` with the canonical fields (see 13) and `requestId` and `sourceAddress` from `auditContext`. Sign-in: see 14; logout and session ends: see 09; retention: see 15; rate limits on token endpoints: see 12; TLS: see 25 | MUST | S12 | T12, T15 |

## 6. Record specification

What `tokenIssuer` keeps per refresh token. Machine-readable copy: `RefreshRow` in `../utilities/tokens/tokens.d.mts`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `tokenHash` | Yes | Server | SHA-256 of the refresh token. The token itself is never stored, logged or put in a URL |
| `familyId` | Yes | Server | One per sign-in; every rotation stays in it; `resourceId` of the token records |
| `clientId` | Yes | Server, from the client registration | A refresh from another client is refused (R17) |
| `actorId`, `actorType` | Yes | 09's session | Never from the request |
| `sessionRef` | Yes | 09's session | The opaque handle, never the session ID |
| `audience`, `scope` | Yes | Server | Only scopes the audience needs (R11) |
| `sealedSession` | Yes | Server | 09's session ID sealed in the kit's `v1:` format under a key derived from this refresh token: the table alone opens nothing |
| `issuedAt`, `expiresAt` | Yes | Server, from `clockSource` | `expiresAt` is the session's absolute limit |
| `usedAt`, `revokedAt` | When set | Server | A used token presented again is reuse (R17) |

## 7. Refresh lifecycle

```mermaid
stateDiagram-v2
    [*] --> Current: issue after sign-in (09 session created)
    Current --> Used: refresh passes 09's re-check (token.refresh); a new Current token in the family
    Used --> Revoked: presented again (token.reuse): the whole family is revoked
    Current --> Revoked: logout (token.revoke), 09 session ended or expired (token.refresh failure)
    Revoked --> [*]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report: client types (browser, mobile, API, service), providers and flows, token
   libraries, format and algorithm, key source, where each token is stored. Resolve the bindings, then ask D1–D5.
2. **Token inventory:** one row per kind (access, refresh, ID, internal, one-time code) with issuer, audience,
   lifetime, key, storage. Move browser clients to the backend-for-frontend pattern; delete any token from browser
   storage.
3. **Flows:** configure `authFlowClient` for PKCE `S256`, bound single-use `state` and `nonce`, the `iss` check and
   exact redirect matching; the callback sends `Referrer-Policy: no-referrer`.
4. **Issue and validate:** make `tokenIssuer` and `tokenValidator` the only places that create and check tokens; load
   keys from `secretStore` with a start-up check, and a JWKS for verifiers.
5. **Refresh:** store refresh families with rotation and reuse detection, calling 09's `sessionStore.forRefresh` before
   each rotation; hook logout, password change and disable through 09. Limit the token endpoint with 12. Table SQL
   for PostgreSQL and SQLite: `../utilities/tokens/README.md`.
6. **Records and SAST:** token events through `auditRecorder`; add SAST rules (see 22) for tokens in URLs or logs,
   `decode` without verify, and secret fallbacks.
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/tokens/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createTokenIssuer, createTokenValidator, toHttp } from "../../../dpdp-kit/skill/utilities/tokens/tokens.mjs";

export const tokenIssuer = createTokenIssuer(
  { secretStore, sessionStore, sessionGuard, adapter: tokenAdapter, auditRecorder, clockSource },
  { issuer: ISSUER, signingKey: { name: "token-signing-key", alg: "EdDSA" },        // D2; key only from secretStore (R19)
    audiences: { "orders-api": ["orders:read"] }, securityPurposeId: "security-monitoring" });
await tokenIssuer.checkKeys();                                                     // no key, no start (R19)
export const tokenValidator = createTokenValidator({ keySource, clockSource, alertSink },
  { issuer: ISSUER, audience: "orders-api", algorithms: ["EdDSA"] });               // config decides the algorithm (R14)

app.post("/oauth/token", async (req, res) => {                                     // refresh: rotate, reuse = revoke family (R17)
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  try {
    const r = await tokenIssuer.refresh(req.body.refresh_token, { clientId: req.body.client_id, active: req.body.active === true }, ctx);
    res.set(r.headers).json({ access_token: r.access_token, refresh_token: r.refresh_token, expires_in: r.expires_in });   // no-store (R03)
  } catch (e) { const { status, body, headers } = toHttp(e); res.status(status).set(headers).json(body); }
});
export async function requireToken(req, res, next) {
  try { const t = await tokenValidator.fromRequest(req); req.session = { actorId: t.actorId, actorType: t.actorType }; next(); }   // header only (R02)
  catch (e) { const { status, body, headers } = toHttp(e); res.status(status).set(headers).json(body); }   // one 401 body (R16)
}
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `const user = decodeJwt(token)` | Decoding is not verifying; anyone can edit the claims | R14 |
| `verify(token, process.env.SIGNING_SECRET \|\| "secret", { algorithms: [header.alg] })` | The token picks its own algorithm, and a missing secret falls back to a guessable one | R13, R14, R19 |
| ``res.redirect(`${appUrl}/callback?access_token=${access}&refresh_token=${refresh}`)`` | Tokens in the redirect URL end up in history, logs and referrers | R02, R09 |
| `localStorage.setItem("tokens", JSON.stringify({ access, refresh }))` in a browser app | Any injected script can read them | R01 |
| `sign({ sub: user.email }, SECRET, { expiresIn: "30d" })` as the refresh token | Never rotated, never checked against the session, and carries an email | R12, R17 |
| `if (!flowState) return next()` in the callback | A missing `state` lets a forged callback sign someone into the attacker's account | R07 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/tokens/tokens.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R02, R03 | In a browser session, inspect storage and JavaScript; call an API with the token in `?access_token=`; read a token response | No access or refresh token in the browser, only the session cookie; the URL token is refused; `Cache-Control: no-store` | T, unit and rendered UI |
| T02 | R04, R05 | On a test mobile build, look for the refresh token, sign in and log out; inspect the binary | Refresh token only in the Keychain or Keystore and gone after logout; sign-in opens the system browser; no client secret in the binary | T, end to end; E |
| T03 | R06 | Send an authorisation request without PKCE and with `plain`; try the implicit and password grants; send a `code_verifier` for a code issued without a challenge; read the client's request | Refused; `unsupported_grant_type`; downgrade refused; the client always sends `response_type=code` and `S256` | T, unit and end to end |
| T04 | R07 | Send a callback with a missing, reused, expired or foreign-session `state`, and one with a mismatched or missing `iss` when two providers are configured | Each refused; the flow cannot be retried; `state`, verifier and nonce are not stored in clear | T, unit |
| T05 | R09 | Present a redirect URI differing by one character, an `http` one, and a loopback one for a web and a native client; open the callback page | Refused, refused, accepted only for the native client; no third-party request; `Referrer-Policy: no-referrer` | T, unit and rendered UI |
| T06 | R10 | Use an authorisation code twice; use one after 10 minutes | Both fail, and the tokens from the first use stop working | T, end to end |
| T07 | R11, R12 | Decode an issued access token; ask for a scope outside the audience; configure 301 s; refresh two minutes before 09's absolute limit; sign in with a phone number as the account ID | `exp − iat ≤ 300`, `typ: at+jwt`, exactly the required claims, no email, name or phone; scope refused; config refused; `exp` equals the absolute limit; refused | T, unit |
| T08 | R13, R14 | Send tokens with `alg: none`, an edited payload, an HS256 signature made with the public key, and a `jku` header to another key set; configure `none`; load an Ed25519 key as ES256 and a 128-bit HS256 key | All refused; the `jku` URL is never fetched; each configuration refused | T, unit |
| T09 | R11, R15, R16 | Send tokens with a wrong `iss`, `aud` or `typ`, an expired `exp`, a future `nbf`, a future `iat` and a lifetime over 300 s; repeat inside 60 s of leeway | Each refused with the same `401` body; the leeway cases pass | T, unit |
| T10 | R14 | Rotate the signing key and send a token with the new `kid`; send tokens with five random `kid`s; break the JWKS endpoint | The new `kid` validates on the first request; at most one JWKS fetch; cached keys kept, unknown `kid` refused, an alert | T, unit |
| T11 | R08, R16, R20 | Send an ID token, a refresh token and an internal token as access tokens; inspect an internal token; send a user token to a service endpoint | All refused; internal token `typ: service+jwt`, one audience, `exp − iat ≤ 300`; refused | T, unit |
| T12 | R17, R21 | Refresh; refresh with another client; reuse the first refresh token; refresh the same token twice in parallel; inspect the stored rows and the records | Rotated; refused; reuse refused and the whole family revoked with a `token.reuse` record; one parallel call wins and the family is revoked; rows hold only hashes and sealed values; `token.refresh` with canonical fields | T, unit |
| T13 | R17, R18 | Refresh in the background past 09's idle timeout, actively until the absolute timeout, after logout through the token, and after `terminateAllFor` | Refused after idle (active refreshes keep the session to the absolute limit); refused after logout (09 records `auth.signout`) and at once after `terminateAllFor`; a store outage is `503` | T, unit and end to end |
| T14 | R19 | Start the issuer without its key; give a verifier a JWKS holding a private key; read the verifier's configuration | The start-up check throws; the verifier refuses and alerts; no private key in the verifier | T, unit; E |
| T15 | R21 | After sign-in, refresh, reuse and logout, search the audit records and application logs; take the audit store down and refresh | No token, code, session ID or key; token events carry the canonical fields and a `failureCategory` on failure; the refresh is refused and nothing rotates | T, unit; E |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| Token inventory and D1–D5 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Test run for every T-case (tokens and secrets removed), browser storage captures after sign-in, the mobile secure-storage check | CI artefact | Period set in 15 |
| Key inventory from `secretStore`, the rotation schedule and the last rotation record | 26's inventory and secret manager | Period set in 15 |
| Sample `token.refresh`, `token.reuse` and `token.revoke` records (no token values) | `auditRecorder` store | Period set in 15 |
| Test report mapping T01–T15 to R01–R21 | CI artefact | Period set in 15 |

## 11. Known limitations and decisions for counsel

1. **No legal number.** The Act and Rules do not name tokens; the 5-minute lifetime, 60-second leeway and D4 period are
   policy backed by the RFCs and ASVS.
2. **Revocation is at refresh (D1).** A JWT access token stays valid until it expires, at most 5 minutes after logout
   or `terminateAllFor`. A team that needs instant cut-off picks opaque tokens with introspection (D1).
3. **A reused refresh token ends the family, not the 09 session row.** The session is reachable only through the
   family, so it can no longer be used and idles out under 09; it may show in the sessions list until then.
4. **Authorisation-server duties (R06 server side, R10)** fall on the provider or the team's own authorisation server;
   the reference utility is a client and an issuer of first-party tokens, not a full authorisation server.
