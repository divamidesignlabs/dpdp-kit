# Control 09: Auto Logout (end the session when it is no longer safe to keep open)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 09 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, session management |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(c). See `../reference/dpdp-law.md` |
| Also | OWASP ASVS 5.0 V7 (session management), V3.3 (cookies), V14 (data protection); NIST SP 800-63B-4 (reauthentication); WCAG 2.2 SC 2.2.1 |
| Commencement | r.6: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | The product has signed-in sessions (browser, mobile or API) |
| Not applicable when | No one signs in: the product has no sessions or tokens of its own, recorded in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `sessionStore`, `sessionGuard`, `timeoutConfig`, `tokenIssuer`, `auditRecorder`, `auditContext`, `authorizationGuard`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/session/` (`session.mjs`, types in `session.d.mts`, tests in `session.test.mjs` named by T-ID) |
| Related controls | 06 SSO/MFA, 07 Role-Based Access, 10 SQLi/XSS (CSRF), 11 OAuth2 and Tokens, 13 CRUD Logs, 15 Log Retention |

## 1. Objective

A session ends after idle time and after a maximum lifetime, decided by the server through `sessionStore`. After
logout or timeout nothing from the session works and nothing readable stays on the device. This is part of the
"reasonable security safeguards to prevent personal data breach" (s.8(5)), including "appropriate measures to control
access to the computer resources" (r.6(1)(b)) and visibility of access through logs (r.6(1)(c)).

## 2. Scope

**In scope:** every signed-in session: browser sessions (an opaque ID in a hardened cookie), APIs and mobile apps
(short access tokens whose refresh checks the same session), logout, ending sessions on account changes, the sessions
list, identity-provider logout, the idle warning, and the session-end records.

**Owned elsewhere:** sign-in, MFA and session ID renewal at sign-in (see 06); roles and the `session:terminate`
permission (see 07); CSRF (see 10); token format, lifetime, storage and refresh rotation (see 11); sign-in events (see
14); refresh events (see 11); canonical log fields and the event list (see 13); retention (see 15).

## 3. Legal and standards basis

The law does not mention logout or timeouts; the values below are policy backed by ASVS and NIST.

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(5) | Reasonable security safeguards to prevent personal data breach | Law |
| L2 | r.6(1)(b) | Appropriate measures to control access to the computer resources | Rule |
| L3 | r.6(1)(c) | Visibility of access to personal data through logs | Rule |
| L4 | s.8(4) | Appropriate technical and organisational measures | Law |
| S1 | OWASP ASVS 5.0 V7 | Server-side session checks, timeouts, termination, ID strength, active sessions | Standard |
| S2 | OWASP ASVS 5.0 V3.3 | Cookie prefix and flags | Standard |
| S3 | OWASP ASVS 5.0 V14 | No sensitive data cached or left in the browser | Standard |
| S4 | NIST SP 800-63B-4 | Reauthentication limits by assurance level | Standard |
| S5 | WCAG 2.2 SC 2.2.1 | A time limit can be extended, with at least 20 seconds to do it | Standard |
| S6 | OWASP Unvalidated Redirects and Forwards Cheat Sheet | Redirects never taken from the request | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Timeout values | The defaults / stricter / looser within ASVS and NIST limits | End users idle 15 min, absolute 8 h; staff and admins idle 5 min, absolute 4 h (policy) | Security lead |
| D2 | What the warning can extend | Idle only / idle and absolute | Idle only, because the absolute limit is the security backstop | Security lead |
| D3 | Session store unavailable | Deny (fail closed) / allow with an alert | Deny and alert, because an outage must not switch the control off | Security lead |
| D4 | Concurrent sessions | Unlimited, listed to the user / one per staff account / a cap per user | Unlimited for end users with a "your sessions" list; one active session per staff and admin account (policy) | Security lead and product owner |
| D5 | SSO logout | Local logout only / also end the identity-provider session / back-channel logout from the provider | Local logout plus back-channel logout where the provider supports it, so a disabled workforce account loses access everywhere | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Server-side enforcement

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | The server checks idle and absolute timeouts and the terminated flag in `sessionStore` on every authenticated request, using `clockSource` time | MUST | S1 | T01 |
| R02 | Timeouts follow D1, come from `timeoutConfig`, and are validated at start-up: zero, negative, blank and non-numeric values are rejected | MUST | P1 | T02 |
| R03 | The absolute timeout is never extended by activity, refresh or the warning | MUST | S1 | T03 |
| R04 | Only user-initiated requests reset the idle timer; polling, keep-alive and token refresh do not | MUST | P1 | T04 |
| R05 | When the store cannot be reached, the request is handled per D3 and an alert is raised to `alertSink` | MUST | P1 | T05 |

### 5.2 Browser sessions

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R06 | Browsers hold only an opaque session ID, in a cookie named with the `__Host-` prefix and flags `HttpOnly; Secure; SameSite=Lax; Path=/`; tokens stay on the server | MUST | S2 | T06 |
| R07 | Session IDs and tokens are never stored in `localStorage`, `sessionStorage` or readable cookies, or sent in URLs | MUST | S1 | T07 |
| R08 | The session cookie has no `Max-Age` or `Expires`; cookie expiry is never the timeout | MUST | P1 | T06 |
| R09 | Session IDs are at least 128 bits from a secure random generator. Renewal at sign-in: see 06; CSRF: see 10 | MUST | S1 | T08 |

### 5.3 APIs and mobile

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R10 | Access tokens follow the lifetime and storage set in 11. Every refresh re-checks idle, absolute and terminated state in `sessionStore` and never issues a token that outlives the absolute timeout | MUST | S1 (see 11) | T09 |

### 5.4 Logout and termination

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R11 | Logout terminates the session in `sessionStore` (and its refresh state), identified only by the presented credential, and does not depend on client-side code | MUST | S1 | T10 |
| R12 | The post-logout redirect is a fixed or allow-listed URL, never one taken from the request | MUST | S1, S6 | T10 |
| R13 | Logout and timeout responses clear the cookie and send `Clear-Site-Data: "cache", "cookies", "storage"`; responses with personal data send `Cache-Control: no-store` | MUST | S3 | T11 |
| R14 | Every authenticated page shows a logout control | MUST | P1 | T12 |
| R15 | Disabling an account, changing its password or factors, or removing a role terminates all its sessions (`sessionStore.terminateAllFor`) | MUST | S1 | T13 |
| R16 | Users can see their active sessions and end any of them, or all but the one in use ("log out everywhere else", `endReason` `user`); D4 limits apply | MUST | S1 | T14 |
| R17 | Sign-out at the identity provider ends local sessions per D5 | MUST | S1 | T15 |

### 5.5 Warning and logging

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R18 | A warning appears before idle timeout, allowing at least 20 seconds to extend with a simple action, and the extension is confirmed by the server | MUST | S5 | T03, T16 |
| R19 | Session ends are recorded through `auditRecorder` with canonical fields (see 13) and no raw session IDs: `auth.signout` for logout, `session.expire` for idle or absolute timeout, `session.terminate` for an end by the user, an admin or an account change, each with `endReason`. Sign-in events: see 14 (one `auth.signin` per sign-in, written by 14 inside the session's creation; this control writes none); refresh events: see 11; retention: see 15 | MUST | L3 | T17 |
| R20 | The session record keeps the session's CSRF token (10 R17) and returns it with every session check; a new session starts without one, so the token changes at every sign-in | MUST | P1 | T18 |

## 6. Session record specification

What `sessionStore` keeps per session. Machine-readable copy: `SessionRow` in `../utilities/session/session.d.mts`.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `sessionKey` | Yes | Server | SHA-256 of the session ID. The ID itself is never stored, logged or put in a URL |
| `sessionRef` | Yes | Server | Opaque handle for the sessions list and audit records (`resourceId`) |
| `actorId`, `actorType` | Yes | Server, from sign-in (06) | `actorType` `user` or `staff` picks the D1 tier |
| `createdAt` | Yes | Server, from `clockSource` | |
| `absoluteExpiresAt` | Yes | Server | `createdAt` + the D1 absolute limit; never changed |
| `lastActivityAt` | Yes | Server | Moved only by user-initiated requests and the server-confirmed extend (R04, R18) |
| `endedAt`, `endReason` | When ended | Server | The terminated flag. `logout`, `idle`, `absolute`, `user`, `admin`, `account-change`, `idp-logout`, `replaced` |
| `csrfToken` | When issued | 10's `csrfGuard.issue`, stored by `setCsrfToken` | Null for a new session; returned by every check (R20). Never in a log or audit record |

## 7. Session lifecycle

```mermaid
stateDiagram-v2
    [*] --> Active: sign-in (06) creates a new ID
    Active --> Active: user-initiated request or "continue" (idle timer reset; absolute unchanged)
    Active --> Expired: idle or absolute limit passed (session.expire)
    Active --> Ended: logout (auth.signout)
    Active --> Ended: user, admin, account change, provider logout, D4 cap (session.terminate)
    Expired --> [*]
    Ended --> [*]
```

Nothing leaves `Expired` or `Ended`: a new sign-in creates a new session.

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project: how sessions are created, stored and checked, and where tokens or IDs sit on the client.
   Resolve the bindings and ask D1–D5.
2. **Config:** `timeoutConfig` per tier with start-up validation; give the client its values from the server.
3. **Store:** `sessionStore` keeps the §6 fields from sign-in. Table SQL for PostgreSQL and SQLite:
   `../utilities/session/README.md`.
4. **Guard:** `sessionGuard` on every authenticated route: both timers, terminated flag, D3 behaviour, `clockSource`
   time, and whether the request was user-initiated.
5. **Cookie:** issue the `__Host-` cookie; remove any script-readable token storage (browser apps use a
   backend-for-frontend, see 11).
6. **Refresh:** `tokenIssuer` calls `sessionStore` before every refresh, capped at `absoluteExpiresAt`.
7. **Logout and termination:** logout, "log out everywhere else" (`terminateAllFor(actorId, { reason: "user",
   exceptSessionRef })`), `terminateAllFor` on account changes (07's role removal calls it, naming the admin), the
   sessions list with `authorizationGuard` for staff ending another person's session (asked before the session
   transaction opens, never inside it), and D5 SSO logout. Wiring order: 07's guard, then this store, then 07's
   `roleAdmin` (which takes `sessionStore`).
8. **Warning and records:** the accessible client warning with a server-confirmed extend; session ends through
   `auditRecorder`, with `requestId` and `sourceAddress` from `auditContext`. The sign-in record is 14's, written
   inside `sessionStore.create` (`onCreated`). 10's CSRF token is stored on the session (`setCsrfToken`), rotated at
   sign-in (R20).
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/session/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createSessions, toHttp, SESSION_COOKIE } from "../../../dpdp-kit/skill/utilities/session/session.mjs";

export const { sessionStore, sessionGuard } = createSessions(
  { adapter, clockSource, alertSink, auditRecorder, authorizationGuard, timeoutConfig, securityPurposeId },
  { logoutRedirect: "/signed-out" });                          // fixed, never from the request (R12)

export async function requireSession(req, res, next) {         // every authenticated route (R01)
  try {
    const s = await sessionGuard.check(req.cookies[SESSION_COOKIE], { userInitiated: !isPolling(req) });   // R04
    req.session = { actorId: s.actorId, actorType: s.actorType };
    res.set(s.headers);                                        // Cache-Control: no-store (R13)
    next();
  } catch (error) {
    const { status, body, headers } = toHttp(error);           // 401 + Clear-Site-Data, or 503 when the store is down (D3)
    res.set(headers).status(status).json(body);
  }
}

app.post("/api/logout", async (req, res) => {                  // the cookie alone names the session (R11)
  const { headers, redirectTo } = await sessionStore.logout(req.cookies[SESSION_COOKIE], auditContext.fromRequest(req));
  res.set(headers).redirect(303, redirectTo);
});
// Account change (R15): await sessionStore.terminateAllFor(accountId, { ctx: auditContext.fromRequest(req) });
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `setTimeout(() => { localStorage.clear(); location.href = "/"; }, idleMs)` as the only timeout | Client-only timer; the server session lives on and a saved cookie still works | R01, R11 |
| `localStorage.setItem("accessToken", token)` | Token in script-readable storage | R07 |
| `res.cookie("sid", id, { maxAge: 30 * 24 * 3600 * 1000 })` | A 30-day cookie used as the "timeout"; no `__Host-` prefix or flags | R06, R08 |
| `setInterval(() => fetch("/api/ping?activity=1"), 10_000)` | Background polling counts as activity, so the idle timeout never fires | R04 |
| `try { await sessionStore.get(id); } catch { return next(); }` | A store error lets the request through | R05 |
| `res.redirect(req.query.next)` after logout | Open redirect from the request | R12 |
| Writing the session ID into a log line or audit record | A log reader can take over the session | R19 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/session/session.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Make a direct API call after the idle timeout, with no browser involved; repeat just before it | `401` after; success before | T, unit and end to end |
| T02 | R02 | Start with config values 0, -1, blank and "abc"; compare the effective values with D1 | The service does not start; effective values match D1 | T, unit |
| T03 | R03, R18 | Keep a session busy, extending through the warning too, until the absolute timeout | The session ends at the absolute timeout; the warning cannot extend it | T, unit |
| T04 | R04 | Poll every 10 s for longer than the idle timeout; also refresh tokens | The session ends at the idle timeout | T, unit |
| T05 | R05 | Stop the session store and send requests | Refused per D3; an alert fires | T, unit |
| T06 | R06, R08 | Read the `Set-Cookie` header at sign-in | `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, and no `Max-Age` or `Expires` | T, unit and end to end |
| T07 | R07 | Inspect browser storage after sign-in and use; check URLs in the history and server logs | No token or session ID in `localStorage` or `sessionStorage`; no URL carries one | T, rendered UI |
| T08 | R09 | Collect session IDs from 1,000 sign-ins | All unique, each 128 bits or longer | T, unit |
| T09 | R10 | Refresh after idle, after absolute and after logout; refresh just before absolute | Each refused; no issued token expires after `absoluteExpiresAt` | T, unit and end to end |
| T10 | R11, R12 | Replay a saved cookie and a saved refresh token after logout; log out with another user's ID in a header; log out with `?next=https://evil.example` | Refused; no other session is affected; the redirect is the fixed one | T, unit and end to end |
| T11 | R13 | Read logout and timeout responses; read personal-data responses; press the back button after logout | `Clear-Site-Data` and a cleared cookie; `Cache-Control: no-store`; the back button shows no data | T unit, rendered UI |
| T12 | R14 | Visit every authenticated page | A visible logout control on each | T, rendered UI |
| T13 | R15 | Disable the account, change the password, change a factor and remove a role, each with sessions open | The next request from every existing session is refused | T, unit and end to end |
| T14 | R16 | Open the "your sessions" page and end one session; use "log out everywhere else"; have staff end another person's session; sign in twice as staff | The list shows the live sessions and the ended one fails; every other session ends and the one in use stays; the staff end is checked by `authorizationGuard` before the session's transaction opens; the second staff sign-in follows D4 | T, unit and end to end |
| T15 | R17 | Send a back-channel logout from the provider (where D5 applies) | The local session ends | T, unit and end to end |
| T16 | R18 | Let the warning appear; use it by keyboard and screen reader; press "continue" after the server has expired the session | Accessible; at least 20 s to act; "continue" after expiry is refused | T unit, rendered UI and I |
| T17 | R19 | Log out, let a session time out and end one from the sessions list; read the audit records; sign in once | `auth.signout`, `session.expire` and `session.terminate` with canonical fields, `endReason` and no raw session IDs; one sign-in gives one `auth.signin` (14's), none from this control | T, unit |
| T18 | R20 | Store a CSRF token on a session, check the session, check another session, store one on an ended session | The check returns the stored token; the other session has none; the ended session is refused | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D5 answers, with who decided and when, and the effective `timeoutConfig` values | `.dpdp-kit/project-bindings.md`, start-up log | Life of the product |
| Test run for idle, absolute, replay after logout and refresh after timeout, with captured headers | CI artefact | Period set in 15 |
| Screenshot of the warning and of the sessions page | Captured per release | Period set in 15 |
| Sample `auth.signout`, `session.expire` and `session.terminate` records | `auditRecorder` store | Period set in 15 |
| Test report mapping T01–T18 to R01–R20 | CI artefact | Period set in 15 |

## 11. Known limitations and decisions for counsel

1. **No legal number.** The Act and Rules do not mention logout or timeouts; D1 values are policy. The reference
   utility checks they are valid but does not check them against the NIST SP 800-63B-4 limits for the chosen
   assurance level: the D1 owner does.
2. **D2 "idle and absolute" conflicts with R03.** The utility extends only the idle timer. A team that picks the
   second option meets R03 by sending the person through reauthentication (06), which starts a new session.
3. **D3 "allow with an alert"** is not offered by the utility: without the store the server cannot tell whose session
   it is. A team that picks it needs a signed fallback credential and must record the risk.
4. **Why a session ended** (idle or absolute, user or admin) is kept on the session row; the audit record carries it
   only through the event type, because the canonical fields have no reason field (see 13).
