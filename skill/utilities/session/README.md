# Session utility (control 09 Auto Logout)

Reference implementation of [`controls/09-auto-logout-control.md`](../../controls/09-auto-logout-control.md).
Plain JavaScript, no dependencies, Node 18 or later. It owns `sessionStore`: 07's `roleAdmin` and the account-change
code of 06 call `sessionStore.terminateAllFor(actorId, { reason?, ctx? })`.

| File | What it is |
|---|---|
| `session.mjs` | `timeoutConfig` validation, session IDs and cookie, `sessionGuard` (check, extend), `sessionStore` (create, refresh check, logout, list, end one, end all or all others, 10's CSRF token), in-memory adapter |
| `session.d.mts` | TypeScript types for `session.mjs`: no `allowJs` and no hand-written types needed |
| `session.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real 13 recorder and 07 guard |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/session/session.test.mjs`

## What it does and what stays yours

| The utility | The host app |
|---|---|
| Idle and absolute limits per tier, checked with `clockSource` time on every call; an expired session is ended in the store (R01–R03) | Calling `sessionGuard.check` on **every** authenticated route, and saying which requests the person made (R04) |
| Validates `timeoutConfig` at start-up: throws on 0, -1, blank, `"abc"`, fractions and unknown keys (R02) | Reading the values from its config or environment and passing them in |
| 256-bit IDs; only a SHA-256 of the ID is stored; the `__Host-` cookie string with no `Max-Age` (R06, R08, R09) | Setting the cookie, never putting the ID in a URL, `localStorage` or `sessionStorage` (R07, T07) |
| `forRefresh` for `tokenIssuer` (11): refuses idle, absolute and ended sessions, caps the token at the absolute limit (R10) | Rotating refresh tokens and reuse detection (11) |
| `logout` ends the session named by the cookie only and returns the clearing headers and a fixed redirect (R11–R13) | Showing a logout control on every authenticated page (R14, T12) |
| `terminateAllFor` for account changes and back-channel logout; "log out everywhere else" (`reason: "user"`, `exceptSessionRef`); the sessions list; D4 cap (R15–R17) | Calling it on disable, password, factor and role changes; verifying the provider's logout token (06/11) |
| Keeps 10's CSRF token on the session row (`setCsrfToken`) and returns it from `check` (R20) | Issuing it with 10's `csrfGuard.issue` and rotating it at sign-in |
| `warnAt` and a server-confirmed `extend` that never moves the absolute limit (R18) | The accessible warning dialog (R18, T16) |
| `auth.signout`, `session.expire`, `session.terminate` through `auditRecorder`, no raw IDs (R19). No `auth.signin`: `create`'s `onCreated(tx)` lets 14 write the one sign-in record in the session's transaction | Recording the sign-in with 14 (below) |

**Restrict on doubt (D3).** If the store cannot be read or written, every call is refused with 503
`session_check_failed` and `session-store-unavailable` is raised. The request is not let through: an outage must not
switch the control off. D3's "allow with an alert" is not offered: without the store the server cannot know whose
session it is, so there is nothing safe to allow. A failed logout still returns the clearing headers, so the browser
is cleaned even though the server session lives until it times out.

**An audit outage never keeps a session open.** The end is committed first; the event is written after. If the
write fails, the 13 recorder raises `audit-write-failed` and the session stays ended.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/session/session.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/session/session.mjs`. If the deploy does not check out
submodules, copy the code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/session.js (or .ts)
import { createSessions, toHttp, SESSION_COOKIE } from "../../../dpdp-kit/skill/utilities/session/session.mjs";
import { createRoleAdmin } from "../../../dpdp-kit/skill/utilities/access/access.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md (13's recorder and context, 07's guard, with their defaults):
import { clockSource, alertSink, auditRecorder, auditContext, authorizationGuard, roleStore, timeoutConfig } from "./bindings.js";
import { attempts } from "./attempts.js";                    // 14's recorder (attempts/README.md)
import { csrfGuard } from "./webguard.js";                   // 10's guard (webguard/README.md)
import { sessionAdapter } from "./session-adapter.js";       // your database, see "Adapter" below

export const { sessionStore, sessionGuard } = createSessions(
  { adapter: sessionAdapter, clockSource, alertSink, auditRecorder, authorizationGuard, timeoutConfig,
    securityPurposeId: "security-monitoring" },                // 07's securityPurposeId, in purposeRegister
  { logoutRedirect: "/signed-out" },                           // R12: fixed; never from the request
);
// Order: guard (07) -> sessions (09, takes the guard) -> roleAdmin (07, takes sessionStore). No forwarding object needed.
export const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore, clockSource,
  securityPurposeId: "security-monitoring" });                 // removing a role ends the person's sessions, naming the admin

const BACKGROUND = new Set(["/api/ping", "/api/notifications/poll"]);   // R04: these never reset the idle timer

// On every authenticated route, before the handler. Builds the server session auditContext reads.
export async function requireSession(req, res, next) {
  try {
    const s = await sessionGuard.check(req.cookies[SESSION_COOKIE], { userInitiated: !BACKGROUND.has(req.path) });
    req.session = { actorId: s.actorId, actorType: s.actorType, sessionRef: s.sessionRef, csrfToken: s.csrfToken };   // 10 reads csrfToken
    res.set(s.headers);                                        // Cache-Control: no-store (R13)
    res.locals.warnAt = s.warnAt;                              // the client's warning timer (R18)
    next();
  } catch (error) {
    const { status, body, headers } = toHttp(error);           // 401 + clearing headers, or 503
    res.set(headers).status(status).json(body);
  }
}

// Sign-in (06 and 12 have verified the person): always a new ID (session renewal at login). `out` is 12's
// authThrottle.signin result. 14 writes the one auth.signin record INSIDE the session's transaction: no record, no
// session (13 D2). Then a fresh CSRF token for the new session (10 R17: rotated at every sign-in).
export async function startSession(req, res, account, out) {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  const s = await sessionStore.create({ actorId: account.id, actorType: account.actorType }, ctx, {
    onCreated: (tx) => attempts.record(ctx, { flow: "signin", channel: "web", outcome: "success", accountId: account.id,
      actorType: account.actorType, priorFailures: out.priorFailures, identifierHash: out.identifierHash }, { tx }),
  });
  const csrfToken = csrfGuard.issue({}, { rotate: true });
  await sessionStore.setCsrfToken(s.sessionId, csrfToken, ctx);
  res.set("Set-Cookie", s.cookie).json({ warnAt: s.warnAt, csrfToken });
}

app.post("/api/logout", async (req, res) => {                  // no requireSession: an expired session can log out too
  try {
    const { headers, redirectTo } = await sessionStore.logout(req.cookies[SESSION_COOKIE], auditContext.fromRequest(req));
    res.set(headers).redirect(303, redirectTo);                // ?next= is never read
  } catch (error) { const { status, body, headers } = toHttp(error); res.set(headers).status(status).json(body); }
});
app.post("/api/session/extend", async (req, res) => {          // the warning's "continue" button (R18)
  try { const s = await sessionGuard.extend(req.cookies[SESSION_COOKIE], auditContext.fromRequest(req)); res.json({ warnAt: s.warnAt }); }
  catch (error) { const { status, body, headers } = toHttp(error); res.set(headers).status(status).json(body); }
});
app.get("/api/sessions", requireSession, async (req, res) =>    // "your sessions" (R16)
  res.json(await sessionStore.list(req.session.actorId, { currentSessionId: req.cookies[SESSION_COOKIE] })));
app.delete("/api/sessions/:ref", requireSession, async (req, res) => {
  try { res.json(await sessionStore.endSession(auditContext.fromRequest(req), req.params.ref)); }
  catch (error) { const { status, body, headers } = toHttp(error); res.set(headers).status(status).json(body); }
});
app.post("/api/sessions/end-others", requireSession, async (req, res) => {   // "log out everywhere else" (R16)
  try { res.json(await sessionStore.terminateAllFor(req.session.actorId, { reason: "user", exceptSessionRef: req.session.sessionRef,
    ctx: auditContext.fromRequest(req) })); }
  catch (error) { const { status, body, headers } = toHttp(error); res.set(headers).status(status).json(body); }
});
app.get("/api/csrf", requireSession, async (req, res) => {    // the SPA's token (10): created on first use, kept on the row
  try {
    const token = csrfGuard.issue({ csrfToken: req.session.csrfToken });     // the same token, or a new one when there is none
    if (token !== req.session.csrfToken) await sessionStore.setCsrfToken(req.cookies[SESSION_COOKIE], token, auditContext.fromRequest(req));
    res.json({ token });
  } catch (error) { const { status, body, headers } = toHttp(error); res.set(headers).status(status).json(body); }
});

// Account changes (R15): after the change is committed.
await sessionStore.terminateAllFor(accountId, { ctx: auditContext.fromRequest(req) });
// Back-channel logout (D5), after 06/11 verified the provider's logout token and mapped it to the account:
await sessionStore.terminateAllFor(accountId, { reason: "idp-logout" });
// Token refresh (11), before issuing: refuses ended sessions, caps the lifetime at the absolute limit (R10).
// `sessionId` is the session the refresh token was issued for: 11 keeps that link with the refresh token.
const { expiresAt } = await sessionStore.forRefresh(sessionId, { lifetimeSeconds: 300 });
```

The actor is always the one stored with the session, or `auditContext.fromRequest(req)` built from it, never a body
field or a header. `logout` takes only the cookie: another user's ID in a header changes nothing (T10).

| Binding | Called as |
|---|---|
| `clockSource` | `now()` returns a `Date` |
| `alertSink` | `raise("session-store-unavailable", { operation })`, `raise("session-timeout-provisional", { provisional })` |
| `auditRecorder` | `write(event)` after the store transaction commits. The 13 recorder with its defaults fits as it is |
| `authorizationGuard` (optional) | `require({ id, type }, "session:terminate", ownerId, { requestId, sourceAddress })` when someone ends another person's session, asked **before** the session transaction opens (the row is read again inside to end it), so a guard on the same database connection cannot deadlock it. The 07 guard fits as it is; add `session:terminate` (with `event: null`) to the catalogue for the roles that may. Without a guard only the owner can, and anyone else gets 404 |
| `timeoutConfig` (optional) | `{ user: { idleMinutes, absoluteMinutes }, staff: { ... }, warnBeforeSeconds }`. Numbers or decimal strings. Missing values take the D1 defaults (15/480, 5/240, 120 s) |
| `securityPurposeId` | The `purposeRegister` id of every session event (07's security-monitoring purpose) |

**`timeoutConfig` is checked when `createSessions` runs**, so a bad value stops start-up (R02). A value written as
`"TBD — owner"` runs on the D1 default, is listed in `sessionStore.provisional` and raises
`session-timeout-provisional` once; it never stops the service. To refuse production while one is provisional:
`if (process.env.NODE_ENV === "production" && sessionStore.provisional.length) throw ...`.

**Options:** `maxSessions` (D4, default `{ user: null, staff: 1 }`: past the cap, the oldest sessions end with
`session.terminate`), `logoutRedirect` (R12: a same-site path; `//host`, `https://...` and backslashes are refused at
start-up), `serviceActorId` (default `session-service`: the actor of `session.expire` and of `terminateAllFor` called
without `ctx`; 07's `roleAdmin` passes the admin as `ctx`), `idFactory` (the `sessionRef` shown in lists and audit
records).

**Events.** `auth.signout` names the session's own actor; `session.expire` the service; `session.terminate` the person
who ended it, or the service. `resourceType: "session"`, `resourceId` the `sessionRef` (never the session ID),
`subjectId` the session's owner, `purposeId` `securityPurposeId`, plus `requestId` and `sourceAddress` from `ctx`.
Why a session ended (`idle`, `absolute`, `logout`, `user`, `admin`, `account-change`, `idp-logout`, `replaced`) is
kept on the row and sent as `endReason`, the optional audit field 13 accepts on these three events.

**"Log out everywhere else"** is `terminateAllFor(actorId, { reason: "user", exceptSessionRef, ctx })`: every other
live session of the person ends with `endReason: "user"`, the one in use (its `sessionRef` from `check`) stays. `ctx`
must name the same person (403 `not_own_sessions` otherwise).

**CSRF token (10).** 09 owns its storage: the row's `csrfToken` (null for a new session), written with
`setCsrfToken(sessionId, token, ctx?)` on a live session (401 when it has ended), and returned by `check` and
`extend` as `csrfToken`, so `csrfGuard.verify(req, session)` takes the view (or `req.session` built from it) as it is.
A new session at every sign-in starts with none: issue and store a fresh one there (`startSession` above). The token
is never written to an audit record or an alert.

**The sign-in record.** 09 writes no `auth.signin`. `create(actor, ctx, { onCreated })` calls `onCreated(tx,
session)` inside its transaction, after the row is inserted; 14's `attempts.record(ctx, success, { tx })` writes the
record there through `auditRecorder.write(tx, ...)`. If it throws (audit store down: 13 D2 fails closed), the
transaction rolls back and no session is created. Only `tx`-taking code may run in `onCreated` (utilities README,
rule 9): pass 12's `identifierHash`, never the typed identifier.

**Errors** carry `status`, `code` and, on a 401, `headers` (`END_HEADERS`). `toHttp(error)` returns
`{ status, body, headers }`: 401 `no_session` / `session_expired`, 400 `bad_actor` / `bad_reason` /
`bad_session_ref` / `bad_csrf_token`, 403 from the guard or `not_own_sessions`, 404 `not_found`, 503
`session_check_failed`.

## TypeScript

`session.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createSessions, type SessionAdapter, type SessionRow } from "../../../dpdp-kit/skill/utilities/session/session.mjs";
const sessionAdapter: SessionAdapter<MyTx> = { /* eight methods, see below */ };
```

Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`. The real `createAuditRecorder(...)`,
`createAuditContext(...)` output and `createAuthorizationGuard(...)` pass in with no cast, and `sessionStore` passes
to `createRoleAdmin`.

After changing `session.mjs` or `session.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/session/session.d.mts
node -e 'import("./skill/utilities/session/session.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/session/session.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryAdapter()` in `session.mjs` is the readable reference. Every method except `transaction` runs inside
`transaction(work)` and receives its `tx`; the memory adapter throws when called outside it, so code that would
deadlock a single-connection database fails the tests. Times are epoch milliseconds.

| Method | SQL |
|---|---|
| `transaction(work)` | `BEGIN` (SQLite: `BEGIN IMMEDIATE`); run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `insert(tx, row)` | `INSERT INTO sessions (session_key, session_ref, actor_id, actor_type, created_at, absolute_expires_at, last_activity_at) VALUES (...)` |
| `byKey(tx, key)` | `SELECT * FROM sessions WHERE session_key = $1` |
| `byRef(tx, ref)` | `SELECT * FROM sessions WHERE session_ref = $1` |
| `activeFor(tx, actorId)` | `SELECT * FROM sessions WHERE actor_id = $1 AND ended_at IS NULL` (PostgreSQL: add `FOR UPDATE`, so two sign-ins cannot both pass the D4 cap) |
| `touch(tx, key, at)` | `UPDATE sessions SET last_activity_at = $2 WHERE session_key = $1 AND ended_at IS NULL` |
| `end(tx, key, { endedAt, endReason })` | `UPDATE sessions SET ended_at = $2, end_reason = $3 WHERE session_key = $1 AND ended_at IS NULL`; return `rowCount === 1` |
| `setCsrfToken(tx, key, token)` | `UPDATE sessions SET csrf_token = $2 WHERE session_key = $1 AND ended_at IS NULL`; return `rowCount === 1` |

Map rows back to the camelCase `SessionRow` fields, with `endedAt`, `endReason` and `csrfToken` as `null` when unset and the times
as numbers (PostgreSQL returns `BIGINT` as a string: `Number(row.created_at)`).

**PostgreSQL** (`pg`): take one client from the pool for the transaction and pass it as `tx`:

```js
transaction: async (work) => {
  const client = await pool.connect();
  try { await client.query("BEGIN"); const out = await work(client); await client.query("COMMIT"); return out; }
  catch (e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
},
```

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous, and `db.transaction()` cannot take an
async function. Open the transaction yourself and put every transaction through one queue, so two requests never
interleave statements on the shared connection. The methods called inside `work` use `tx` (the `db`) directly and
must not queue again, or they wait for themselves:

```js
let queue = Promise.resolve();
const sessionAdapter = {
  transaction(work) {
    const run = queue.then(async () => {
      db.exec("BEGIN IMMEDIATE");
      try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
    });
    queue = run.catch(() => {});
    return run;
  },
  byKey: async (tx, key) => fromRow(tx.prepare("SELECT * FROM sessions WHERE session_key = ?").get(key)),
  end: async (tx, key, { endedAt, endReason }) =>
    tx.prepare("UPDATE sessions SET ended_at = ?, end_reason = ? WHERE session_key = ? AND ended_at IS NULL").run(endedAt, endReason, key).changes === 1,
  // insert, byRef, activeFor, touch, setCsrfToken: the same way, from the SQL table above
};
```

Audit records are written after `COMMIT`, outside the session transaction, so a recorder on the same SQLite
connection never waits on it; the one exception is `onCreated`, which writes with the open `tx` (no second queue
entry). Inside the transaction the utility calls only this adapter, `auditRecorder.write(tx, ...)` and the clock: the
guard of `endSession` is asked before it opens.

## Table

PostgreSQL:

```sql
CREATE TABLE sessions (
  session_key TEXT PRIMARY KEY,                       -- SHA-256 hex of the session ID; the ID itself is never stored
  session_ref TEXT NOT NULL UNIQUE,                   -- opaque handle for lists and audit records
  actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff')),
  created_at BIGINT NOT NULL,
  absolute_expires_at BIGINT NOT NULL,
  last_activity_at BIGINT NOT NULL,
  ended_at BIGINT,
  end_reason TEXT CHECK (end_reason IN ('logout', 'idle', 'absolute', 'user', 'admin', 'account-change', 'idp-logout', 'replaced')),
  csrf_token TEXT,                                    -- 10's synchroniser token for this session; NULL until issued
  CHECK ((ended_at IS NULL) = (end_reason IS NULL))
);
CREATE INDEX sessions_active ON sessions (actor_id) WHERE ended_at IS NULL;
```

SQLite:

```sql
CREATE TABLE IF NOT EXISTS sessions (
  session_key TEXT PRIMARY KEY,
  session_ref TEXT NOT NULL UNIQUE,
  actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff')),
  created_at INTEGER NOT NULL,
  absolute_expires_at INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  ended_at INTEGER,
  end_reason TEXT CHECK (end_reason IN ('logout', 'idle', 'absolute', 'user', 'admin', 'account-change', 'idp-logout', 'replaced')),
  csrf_token TEXT,
  CHECK ((ended_at IS NULL) = (end_reason IS NULL))
) STRICT;
CREATE INDEX IF NOT EXISTS sessions_active ON sessions (actor_id) WHERE ended_at IS NULL;
```

A table created before the CSRF column: `ALTER TABLE sessions ADD COLUMN csrf_token TEXT;` (both databases).

Delete ended and expired rows on a schedule after the period 15 sets; the audit records, not this table, are the
evidence.

## Other stacks

Port `session.mjs` and every test in `session.test.mjs`, keeping each T-ID in the test name. Most frameworks have a
session library: keep it for the cookie plumbing if you like, but the idle, absolute and terminated checks, the
start-up validation and the events must behave as the tests say.
