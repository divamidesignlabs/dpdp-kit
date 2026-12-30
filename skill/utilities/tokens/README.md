# Tokens utility (control 11 OAuth2 and Token Protection)

Reference implementation of [`controls/11-oauth2-token-protection.md`](../../controls/11-oauth2-token-protection.md).
Plain JavaScript, no dependencies (Node's built-in `crypto` only), Node 18 or later. It owns `tokenIssuer`,
`tokenValidator` and `authFlowClient`. Sessions stay 09's: every refresh family wraps one 09 session and asks
`sessionStore.forRefresh` before it rotates, so idle and absolute limits, logout and `terminateAllFor` reach API and
mobile clients too.

| File | What it is |
|---|---|
| `tokens.mjs` | `createTokenIssuer` (JWT access tokens, rotating refresh families with reuse detection, logout, service tokens, JWKS), `createTokenValidator` (`bearerToken`, signature, `iss`, `aud`, `typ`, times), `createAuthFlow` (PKCE S256, bound single-use `state` and `nonce`, `iss` check), redirect URI checks, in-memory adapter |
| `tokens.d.mts` | TypeScript types for `tokens.mjs`: no `allowJs` and no hand-written types needed |
| `tokens.test.mjs` | One test per verification case a unit test can prove, named by T-ID, through the real 13 recorder, 26 secret store, 09 sessions and 07 guard |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/tokens/tokens.test.mjs`

## What it does and what stays yours

| The utility | The host app |
|---|---|
| `bearerToken(req)` reads only `Authorization: Bearer`; a token in the URL (`?access_token=`) is refused (R02). Token responses carry `Cache-Control: no-store` (R03) | The backend-for-frontend for browsers: tokens stay on the server, the browser holds 09's cookie only (R01, T01) |
| — | Mobile: refresh token in Keychain / Keystore, deleted on logout; system-browser sign-in; no client secret in the app (R04, R05, T02) |
| `pkcePair()` and `authFlowClient.start` always use `S256` and `response_type=code` (R06) | The provider (or your authorisation server) refusing implicit, password and `plain`, and the PKCE downgrade (R06, T03) |
| `authFlowClient.finish`: `state` stored hashed, bound to the browser by a `__Host-` flow cookie, single-use, 10 minutes; `iss` must match the provider (required when there is more than one) (R07) | Exchanging the code with the returned `codeVerifier`; 06 checks the ID token with the returned `nonce` (R08) |
| `isRegistrableRedirect` / `matchRedirectUri`: https only, exact match, loopback (any port) or a claimed scheme only for native clients; provider config checked at start-up. `CALLBACK_HEADERS` has `Referrer-Policy: no-referrer` (R09) | Post-sign-in targets from a fixed list, never the request; no third-party resources on the callback page (R09, T05) |
| — | Authorisation codes, if you run your own authorisation server: single-use, 10 minutes, second use revokes (R10, T06) |
| Access tokens: `typ: at+jwt`, fixed claims only (`ACCESS_CLAIMS`), at most 300 s and never past 09's absolute limit, scopes only from the audience's list, `sub` an opaque ID (R11, R12) | Choosing audiences and scopes per API |
| Algorithms EdDSA, ES256, HS256 only; each key is checked against its one algorithm; HS256 keys at least 32 bytes (R13) | D2: which algorithm |
| Validator: algorithm from its own configuration, key by `kid` from `keySource` only (cached, one refresh per minute for an unknown `kid`), `jku` / `x5u` / `jwk` never read (R14) | `keySource.fetchJwks()` fetching **your configured** JWKS URI over TLS |
| `iss`, `aud`, `typ`, `exp`, `nbf`, `iat` with at most 60 s leeway on `clockSource`; lifetime ≤ 300 s; one 401 body for every failure (R15, R16) | Mapping `toHttp(e)` onto the response |
| Refresh tokens: opaque 256-bit, stored as SHA-256, bound to the client and the 09 session (the session ID sealed under a key derived from the token itself), rotated on every use; a used token presented again revokes the family (`token.reuse`); 09's re-check before every rotation (R17) | Rate-limiting the token endpoint with 12 (below) |
| `revoke(refreshToken)` ends the 09 session and the family. After 09's `terminateAllFor` (password change, disable) every refresh of that person fails at once (R18) | Calling `terminateAllFor` on account changes (09) |
| Keys from `secretStore` only; `checkKeys()` throws without them; a validator refuses a JWKS holding a private key and alerts (R19) | Calling `checkKeys()` / `load()` before serving; D4 rotation in 26 |
| `issueService` / `tokenType: "service"`: `typ: service+jwt`, one audience, ≤ 300 s; user validators refuse it and the other way round (R20) | D5: workload identity where the platform offers it |
| `token.refresh` (success inside the rotation transaction; failures `token_refused`, anonymous for an unknown token), `token.reuse`, `token.revoke` through `auditRecorder`; no token, session ID or key in a record (R21) | Keeping tokens out of application logs (22's SAST rule, T15) |

**Restrict on doubt.** The token store, the session store or the audit store down: the refresh is refused (503) and
nothing rotates; the same token works again once the store is back. A JWKS fetch failure keeps the cached keys and
refuses unknown `kid`s (`token-jwks-unavailable`). A revocation never waits for the audit record: it is written after
the commit (the recorder alerts if it cannot).

**Idle time for token clients.** 09 does not count a refresh as activity (09 R04), so a background refresh cannot keep a
session alive. Pass `active: true` when the person used the app since the last refresh: the issuer then calls
`sessionGuard.check(sessionId, { userInitiated: true })` first. The absolute limit never moves.

**Concurrent refreshes.** Two refreshes with the same token: one rotates, the other counts as reuse and revokes the
family (RFC 9700's strict reading). A client must serialise its refreshes.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/tokens/tokens.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/tokens/tokens.mjs`. If the deploy does not check out
submodules, copy the three code files into the project and record that in `.dpdp-kit/project-bindings.md`.

```ts
// server/src/dpdp/tokens.ts
import { createTokenIssuer, createTokenValidator, createAuthFlow, toHttp, FLOW_COOKIE }
  from "../../../dpdp-kit/skill/utilities/tokens/tokens.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md (09 sessions, 12 rateLimiter, 13 audit, 26 secrets, 07 guard):
import { clockSource, alertSink, secretStore, auditRecorder, auditContext, sessionStore, sessionGuard, rateLimiter,
  authorizationGuard } from "./bindings.js";
import { tokenAdapter } from "./token-adapter.js";             // your database, see "Adapter" below

const ISSUER = "https://auth.example.org";
export const tokenIssuer = createTokenIssuer(
  { secretStore, sessionStore, sessionGuard, adapter: tokenAdapter, auditRecorder, clockSource },
  { issuer: ISSUER, signingKey: { name: "token-signing-key", alg: "EdDSA" }, audiences: { "orders-api": ["orders:read"] },
    securityPurposeId: "security-monitoring" });
await tokenIssuer.checkKeys();                                 // no key, no start (R19)

export const tokenValidator = createTokenValidator(
  { keySource: { fetchJwks: async () => (await fetch(`${ISSUER}/.well-known/jwks.json`)).json() }, clockSource, alertSink },
  { issuer: ISSUER, audience: "orders-api", algorithms: ["EdDSA"] });
await tokenValidator.load();

// Mobile sign-in, after 12/14's sign-in flow: a 09 session, then tokens for it. The actor comes from 09, not the body.
app.post("/oauth/signin", async (req, res) => {
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  // account and success: 12's authThrottle.signin result, recorded by 14 (attempts/README.md)
  const session = await sessionStore.create(account, ctx, { onCreated: (tx) => attempts.record(ctx, success, { tx }) });
  const r = await tokenIssuer.issue(session.sessionId, { clientId: "mobile-app", audience: "orders-api", scope: "orders:read" }, ctx);
  res.set(r.headers).json({ access_token: r.access_token, refresh_token: r.refresh_token, expires_in: r.expires_in, token_type: "Bearer" });
});

app.post("/oauth/token", async (req, res) => {                 // grant_type=refresh_token
  const ctx = auditContext.fromRequest(req, { publicRoute: true });
  const limit = await rateLimiter.consume("api-anon", ctx.sourceAddress ?? "none");   // 12 limits the endpoint
  if (!limit.allowed) return res.status(429).set("Retry-After", String(limit.retryAfterSeconds ?? 60)).end();
  try {
    const r = await tokenIssuer.refresh(req.body.refresh_token, { clientId: req.body.client_id, active: req.body.active === true }, ctx);
    res.set(r.headers).json({ access_token: r.access_token, refresh_token: r.refresh_token, expires_in: r.expires_in, token_type: "Bearer" });
  } catch (e) { const { status, body, headers } = toHttp(e); res.status(status).set(headers).json(body); }
});

app.post("/oauth/revoke", async (req, res) => {                // mobile logout (R18)
  const { headers } = await tokenIssuer.revoke(req.body.token, auditContext.fromRequest(req, { publicRoute: true }));
  res.set(headers).status(200).end();
});

export async function requireToken(req, res, next) {           // every API route
  try {
    const t = await tokenValidator.fromRequest(req);           // Authorization header only (R02)
    req.session = { actorId: t.actorId, actorType: t.actorType };          // auditContext's sessionOf reads this
    await authorizationGuard.require({ id: t.actorId, type: t.actorType }, "orders:read", t.actorId, auditContext.fromRequest(req));
    next();
  } catch (e) { const { status, body, headers } = toHttp(e); res.status(status).set(headers).json(body); }
}
```

Guard errors (403/404) are 07's; pass them through its own `toHttp` if you prefer its body. A browser sign-in through
an external provider:

```ts
const authFlowClient = createAuthFlow({ adapter: tokenAdapter, clockSource },
  { providers: { idp: { issuer: "https://idp.example.org", redirectUri: "https://app.example.org/auth/callback" } } });
app.get("/auth/start", async (req, res) => {
  const { cookie, params } = await authFlowClient.start("idp");
  res.set("Set-Cookie", cookie).redirect(`https://idp.example.org/authorize?${new URLSearchParams({ ...params, client_id: "web" })}`);
});
app.get("/auth/callback", async (req, res) => {
  try {
    const f = await authFlowClient.finish(req.cookies[FLOW_COOKIE], { state: req.query.state, iss: req.query.iss });
    res.set(f.headers);                                        // no-store, Referrer-Policy: no-referrer
    // exchange req.query.code with f.codeVerifier at the provider; 06 validates the ID token with f.nonce, then 09's create
  } catch (e) { const { status, body, headers } = toHttp(e); res.status(status).set(headers).json(body); }
});
```

Errors: 401 `invalid_token` (one body, `WWW-Authenticate: Bearer error="invalid_token"`), 400 `invalid_grant` (one
body for every refresh refusal), `invalid_scope`, `invalid_target`, `invalid_client`, `invalid_callback`,
`unknown_provider`, 503 `temporarily_unavailable`. `error.reason` says which check failed; it is never in the body.

## Keys

| Key | `secretStore` value | Inventory (26) |
|---|---|---|
| EdDSA (D2 default) | PKCS#8 PEM of an Ed25519 key: `openssl genpkey -algorithm ed25519` | `kind: "signing-key"`, `minBytes: 32`, `rotationDays: 90` (D4) |
| ES256 | PKCS#8 PEM of a P-256 key: `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` | same |
| HS256 (one per issuer–audience pair) | 32+ random bytes, base64 (or hex with `encoding: "hex"`) | `encoding: "base64"`, `minBytes: 32` |

Rotation (D4): make the new key `signingKey` and move the old one to `retiringKeys`, so the JWKS publishes both. A
validator that sees the new `kid` refreshes its JWKS once (at most once a minute) and accepts it on the first request.
Drop the old key after at least the access-token lifetime. Verifiers get only the public JWKS (`tokenIssuer.jwks()`); with HS256 they read the same key from their
own `secretStore` and serve it to `keySource` as an `oct` JWK.

## TypeScript

`tokens.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type
(`TokenAdapter<MyTx>`). Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`. The real
`createSecretStore(...)`, `createSessions(...)` (`sessionStore`, `sessionGuard`), `createAuditRecorder(...)` and
`createAuditContext(...)` output pass in with no cast, and a `ValidatedToken`'s `{ id: actorId, type: actorType }` goes
straight into 07's `authorizationGuard.require`.

After changing `tokens.mjs` or `tokens.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/tokens/tokens.d.mts
node -e 'import("./skill/utilities/tokens/tokens.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/tokens/tokens.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryAdapter()` in `tokens.mjs` is the readable reference. Every method except `transaction` runs inside
`transaction(work)` and receives its `tx`; the memory adapter throws when called outside it. Times are epoch
milliseconds.

| Method | SQL |
|---|---|
| `transaction(work)` | `BEGIN` (SQLite: `BEGIN IMMEDIATE`); run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `insertRefresh(tx, row)` | `INSERT INTO refresh_tokens (token_hash, family_id, client_id, actor_id, actor_type, session_ref, audience, scope, sealed_session, issued_at, expires_at) VALUES (...)` |
| `refreshByHash(tx, hash)` | `SELECT * FROM refresh_tokens WHERE token_hash = $1` |
| `markUsed(tx, hash, at)` | `UPDATE refresh_tokens SET used_at = $2 WHERE token_hash = $1 AND used_at IS NULL AND revoked_at IS NULL`; return `rowCount === 1` |
| `revokeFamily(tx, familyId, at)` | `UPDATE refresh_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL`; return `rowCount` |
| `putFlow(tx, row)` | `INSERT INTO oauth_flows (flow_key, provider, state_hash, sealed, expires_at) VALUES (...)` |
| `takeFlow(tx, key)` | `DELETE FROM oauth_flows WHERE flow_key = $1 RETURNING *` (SQLite 3.35+ supports `RETURNING`) |

`markUsed`'s conditional `UPDATE` is what makes two concurrent refreshes safe: only one gets `rowCount === 1`. Map rows
back to the camelCase `RefreshRow` / `FlowRow` fields, with `usedAt` and `revokedAt` as `null` when unset and times as
numbers (PostgreSQL returns `BIGINT` as a string: `Number(row.issued_at)`).

**Transactions and the shared connection (utilities/README.md rule 9).** Inside `transaction(work)` the utility calls
only this adapter and `auditRecorder.write(tx, ...)`. `secretStore.read`, `sessionStore.forRefresh`,
`sessionGuard.check` and `sessionStore.logout` run before or after it, so a 09 store on the same connection never waits
on an open token transaction (tested: "T12 no deadlock").

**PostgreSQL** (`pg`): take one client from the pool for the transaction and pass it as `tx`:

```js
transaction: async (work) => {
  const client = await pool.connect();
  try { await client.query("BEGIN"); const out = await work(client); await client.query("COMMIT"); return out; }
  catch (e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
},
```

**SQLite with better-sqlite3 or `node:sqlite`:** synchronous drivers; `db.transaction()` cannot take an async function.
Open it yourself and put every transaction on the shared connection (09's, 13's and this one) through **one** queue;
methods inside `work` use `tx` directly and never queue again:

```js
let queue = Promise.resolve();                                 // the same queue 09's adapter uses
const tokenAdapter = {
  transaction(work) {
    const run = queue.then(async () => {
      db.exec("BEGIN IMMEDIATE");
      try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
    });
    queue = run.catch(() => {});
    return run;
  },
  markUsed: async (tx, hash, at) =>
    tx.prepare("UPDATE refresh_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL").run(at, hash).changes === 1,
  // the other methods the same way, from the SQL table above
};
```

## Table

PostgreSQL:

```sql
CREATE TABLE refresh_tokens (
  token_hash TEXT PRIMARY KEY,                        -- SHA-256 hex; the token itself is never stored
  family_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff')),
  session_ref TEXT NOT NULL,                          -- 09's sessions.session_ref
  audience TEXT NOT NULL,
  scope TEXT NOT NULL,
  sealed_session TEXT NOT NULL,                       -- v1:..., opened only with the presented token
  issued_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,                         -- the session's absolute limit
  used_at BIGINT,
  revoked_at BIGINT
);
CREATE INDEX refresh_tokens_family ON refresh_tokens (family_id);
CREATE TABLE oauth_flows (
  flow_key TEXT PRIMARY KEY,                          -- SHA-256 hex of the flow cookie value
  provider TEXT NOT NULL,
  state_hash TEXT NOT NULL,
  sealed TEXT NOT NULL,                               -- PKCE verifier and nonce, v1:...
  expires_at BIGINT NOT NULL
);
```

SQLite: the same statements with `INTEGER` for every `BIGINT` column.

Housekeeping (a scheduled job): `DELETE FROM refresh_tokens WHERE expires_at < $now` and `DELETE FROM oauth_flows
WHERE expires_at < $now`. Keep used rows until then: they are what detects reuse.

## Other stacks

Port `tokens.mjs` and every test in `tokens.test.mjs`, keeping the T-IDs. Use a maintained JOSE library for the
signatures, but keep the checks in `validate` in this order, with the algorithm list and the key source from your own
configuration.
