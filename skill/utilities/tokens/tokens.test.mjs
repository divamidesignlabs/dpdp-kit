// Control 11 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/tokens/tokens.test.mjs
// Every test wires the REAL neighbours with their default options: 13's auditRecorder (D2 mixed, purposeId required),
// 26's secretStore (the signing keys), 09's sessionStore and sessionGuard (refresh re-check, logout, terminateAllFor)
// and 07's authorizationGuard (a validated token's actor goes straight into require), so a contract mismatch fails here.
// Host-tested: T02 (mobile build: Keychain/Keystore, system browser, no client secret in the binary), T06 (the
// authorisation server's code: single-use, 10 minutes, a second use revokes the tokens; this kit is the client), the
// browser-storage part of T01 (storage inspector shows only the session cookie), the server-side PKCE refusals of T03
// (implicit, password and `plain` refused by the provider), the third-party-request part of T05 (callback page network
// log) and the log-search part of T15 (application logs outside the audit trail).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash, createHmac, generateKeyPairSync } from "node:crypto";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter, EVENT_TYPES } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { createMemoryProvider, createSecretStore } from "../secrets/secrets.mjs";
import { createMemoryAdapter as createSessionAdapter, createSessions } from "../session/session.mjs";
import {
  ACCESS_CLAIMS, CALLBACK_HEADERS, FLOW_COOKIE, MAX_ACCESS_TOKEN_SECONDS, NO_STORE_HEADERS, bearerToken, createAuthFlow,
  createMemoryAdapter, createTokenIssuer, createTokenValidator, isRegistrableRedirect, matchRedirectUri, pkcePair, toHttp,
} from "./tokens.mjs";

const SECURITY = "security-monitoring";
const ISS = "https://auth.example.org";
const T0 = Date.parse("2026-12-29T09:00:00.000Z");
const MIN = 60_000;
const pem = (k) => k.export({ type: "pkcs8", format: "pem" });
const ED1 = generateKeyPairSync("ed25519");
const ED2 = generateKeyPairSync("ed25519");
const EC1 = generateKeyPairSync("ec", { namedCurve: "P-256" });
const HS = Buffer.alloc(32, 7).toString("base64");
const inv = (name, minBytes = 32) => ({ name, purpose: "token signing", owner: "security lead", kind: "signing-key", minBytes, rotationDays: 90 });
const AUDIENCES = { "orders-api": ["orders:read", "orders:write"], "billing-api": ["billing:read"] };

function setup({ signingKey = { name: "token-key", alg: "EdDSA" }, secrets = { "token-key": pem(ED1.privateKey) }, wrap } = {}) {
  let t = T0;
  const alerts = [];
  const clockSource = { now: () => new Date(t) };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });       // defaults
  const provider = createMemoryProvider(secrets);
  const secretStore = createSecretStore({ provider, clockSource, alertSink,
    inventory: [inv("token-key"), inv("token-key-next"), inv("hs-key", 16)].map((e) => ({ ...e, required: false })) });
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", u2: "user", s1: "staff" }, assignments: [["u1", "buyer"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue({ version: "1", permissions: { "orders:read": { event: null } },
    roles: { buyer: { permissions: ["orders:read"] } } }), roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SECURITY });
  const sessionAdapter = createSessionAdapter();
  const { sessionStore, sessionGuard } = createSessions({ adapter: sessionAdapter, clockSource, alertSink, auditRecorder,
    authorizationGuard, securityPurposeId: SECURITY });
  const adapter = createMemoryAdapter();
  const bound = wrap ? wrap({ sessionStore, sessionGuard, secretStore }, adapter) : { sessionStore, sessionGuard, secretStore };
  const tokenIssuer = createTokenIssuer({ ...bound, adapter, auditRecorder, clockSource },
    { issuer: ISS, signingKey, audiences: AUDIENCES, securityPurposeId: SECURITY });
  let fetches = 0;
  const keySource = { fetchJwks: async () => { fetches += 1; return tokenIssuer.jwks(); } };
  const validator = (o = {}) => createTokenValidator({ keySource: o.keySource ?? keySource, clockSource, alertSink },
    { issuer: ISS, audience: "orders-api", algorithms: ["EdDSA"], ...o.options });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { tokenIssuer, validator, sessionStore, sessionGuard, authorizationGuard, secretStore, provider, adapter, auditAdapter,
    sessionAdapter, alerts, records, fetches: () => fetches, advance: (ms) => { t += ms; } };
}
const signIn = async (d, actor = { actorId: "u1", actorType: "user" }, o = {}) => {
  const s = await d.sessionStore.create(actor);
  const r = await d.tokenIssuer.issue(s.sessionId, { clientId: "mobile-app", audience: "orders-api", scope: "orders:read", ...o });
  return { ...r, session: s };
};
const ctx = { requestId: "req-1", sourceAddress: "203.0.113.7" };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
const parts = (jwt) => { const [h, p] = jwt.split("."); return { header: JSON.parse(Buffer.from(h, "base64url")), claims: JSON.parse(Buffer.from(p, "base64url")) }; };
/** Re-sign a token with edited header or claims and any key: for forgery tests. */
function forge(jwt, { header = {}, claims = {}, sign } = {}) {
  const p = parts(jwt);
  const input = `${b64({ ...p.header, ...header })}.${b64({ ...p.claims, ...claims })}`;
  return `${input}.${sign ? sign(input) : jwt.split(".")[2]}`;
}
const refusedToken = async (p, reason) => {
  const e = await p.then(() => null, (x) => x);
  assert.ok(e, `expected a refusal (${reason})`);
  assert.equal(e.status, 401);
  if (reason) assert.equal(e.reason, reason);
  return toHttp(e);
};
const refusedGrant = (p, reason) => assert.rejects(p, (e) => e.status === 400 && e.code === "invalid_grant" && (!reason || e.reason === reason));
const within = (p, ms = 2000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`no answer within ${ms} ms: deadlock?`)), ms).unref())]);

test("T01 the access token is read only from the Authorization header; a token in the URL is refused; token responses are no-store", async () => {
  const d = setup();
  const r = await signIn(d);
  assert.deepEqual(r.headers, NO_STORE_HEADERS);
  assert.equal(r.headers["Cache-Control"], "no-store");
  const v = d.validator();
  const ok = await v.fromRequest({ url: "/api/orders", headers: { authorization: `Bearer ${r.access_token}` } });
  assert.equal(ok.actorId, "u1");
  await refusedToken(v.fromRequest({ url: `/api/orders?access_token=${r.access_token}`, headers: {} }), "token in URL");
  await refusedToken(v.fromRequest({ url: `/api/orders?x=1&access_token=${r.access_token}`, headers: { authorization: `Bearer ${r.access_token}` } }), "token in URL");
  await refusedToken(v.fromRequest({ url: "/api/orders", query: { access_token: r.access_token }, headers: {} }), "token in URL");
  await refusedToken(v.fromRequest({ url: "/api/orders", headers: { authorization: `Basic ${r.access_token}` } }), "no bearer header");
  assert.throws(() => bearerToken({ url: "/", headers: {} }), (e) => e.status === 401);
  const again = await d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app" });
  assert.equal(again.headers["Cache-Control"], "no-store");
});

test("T03 every flow uses PKCE S256 with a 256-bit verifier; plain is never produced", async () => {
  const p = pkcePair();
  assert.equal(p.codeChallengeMethod, "S256");
  assert.match(p.codeVerifier, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(p.codeChallenge, createHash("sha256").update(p.codeVerifier).digest("base64url"));
  assert.notEqual(p.codeChallenge, p.codeVerifier);
  const flow = createAuthFlow({ adapter: createMemoryAdapter(), clockSource: { now: () => new Date(T0) } },
    { providers: { idp: { issuer: "https://idp.example.org", redirectUri: "https://app.example.org/callback" } } });
  const { params } = await flow.start("idp");
  assert.equal(params.response_type, "code");                  // never token (implicit) or password
  assert.equal(params.code_challenge_method, "S256");
  assert.match(params.code_challenge, /^[A-Za-z0-9_-]{43}$/);
});

test("T04 a callback with a missing, reused, foreign-session or expired state, or a mismatched iss, is refused", async () => {
  let t = T0;
  const adapter = createMemoryAdapter();
  const flow = createAuthFlow({ adapter, clockSource: { now: () => new Date(t) } }, { providers: {
    idp: { issuer: "https://idp.example.org", redirectUri: "https://app.example.org/callback" },
    other: { issuer: "https://other.example.net", redirectUri: "https://app.example.org/callback/other" } } });
  const cookieOf = (s) => new RegExp(`^${FLOW_COOKIE}=([^;]+); Path=/; Secure; HttpOnly; SameSite=Lax`).exec(s.cookie)[1];
  const bad = (p, reason) => assert.rejects(p, (e) => e.status === 400 && e.code === "invalid_callback" && e.reason === reason);

  const a = await flow.start("idp");
  assert.equal(JSON.stringify(adapter._flows()).includes(a.params.state), false);           // state stored hashed
  const good = await flow.finish(cookieOf(a), { state: a.params.state, iss: "https://idp.example.org" });
  assert.equal(good.nonce, a.params.nonce);
  assert.equal(createHash("sha256").update(good.codeVerifier).digest("base64url"), a.params.code_challenge);
  await bad(flow.finish(cookieOf(a), { state: a.params.state, iss: "https://idp.example.org" }), "unknown or used flow");   // reused

  const b = await flow.start("idp");
  await bad(flow.finish(cookieOf(b), { iss: "https://idp.example.org" }), "state");          // missing state
  await bad(flow.finish(cookieOf(b), { state: b.params.state, iss: "https://idp.example.org" }), "unknown or used flow");  // single-use after a bad try
  await bad(flow.finish(undefined, { state: b.params.state }), "no flow cookie");

  const mine = await flow.start("idp"), theirs = await flow.start("idp");                   // another browser's state
  await bad(flow.finish(cookieOf(mine), { state: theirs.params.state, iss: "https://idp.example.org" }), "state");

  const c = await flow.start("idp");
  await bad(flow.finish(cookieOf(c), { state: c.params.state, iss: "https://other.example.net" }), "iss");   // mix-up
  const c2 = await flow.start("idp");
  await bad(flow.finish(cookieOf(c2), { state: c2.params.state }), "iss");                   // two providers: iss required

  const e = await flow.start("other");
  t += 10 * MIN;
  await bad(flow.finish(cookieOf(e), { state: e.params.state, iss: "https://other.example.net" }), "expired");
  // the verifier and nonce are sealed at rest
  const f = await flow.start("idp");
  assert.equal(JSON.stringify(adapter._flows()).includes(f.params.nonce), false);
});

test("T05 redirect URIs match exactly and use https, loopback only for a native client; the callback sends Referrer-Policy no-referrer", () => {
  const reg = ["https://app.example.org/callback"];
  assert.equal(matchRedirectUri("https://app.example.org/callback", reg), true);
  assert.equal(matchRedirectUri("https://app.example.org/callbacK", reg), false);
  assert.equal(matchRedirectUri("https://app.example.org/callback/", reg), false);
  assert.equal(matchRedirectUri("https://app.example.org/callback?x=1", reg), false);
  assert.equal(matchRedirectUri("http://app.example.org/callback", ["http://app.example.org/callback"]), false);   // not https
  const loop = ["http://127.0.0.1/cb"];
  assert.equal(matchRedirectUri("http://127.0.0.1:51234/cb", loop, { native: true }), true);
  assert.equal(matchRedirectUri("http://127.0.0.1:51234/cb", loop), false);                   // web client: no loopback
  assert.equal(matchRedirectUri("http://127.0.0.1:51234/cbx", loop, { native: true }), false);
  assert.equal(isRegistrableRedirect("com.example.app:/oauth", { native: true }), true);
  assert.equal(isRegistrableRedirect("com.example.app:/oauth"), false);
  assert.equal(isRegistrableRedirect("https://app.example.org/cb#frag"), false);
  assert.throws(() => createAuthFlow({ adapter: createMemoryAdapter(), clockSource: { now: () => new Date() } },
    { providers: { idp: { issuer: "https://idp.example.org", redirectUri: "http://app.example.org/callback" } } }), /redirectUri/);
  assert.equal(CALLBACK_HEADERS["Referrer-Policy"], "no-referrer");
});

test("T07 an access token lives at most 300 s, has typ at+jwt and only the fixed claims, with no email, name or phone", async () => {
  const d = setup();
  const r = await signIn(d, undefined, { scope: ["orders:read"] });
  const { header, claims } = parts(r.access_token);
  assert.equal(header.typ, "at+jwt");
  assert.equal(header.alg, "EdDSA");
  assert.deepEqual(Object.keys(claims).sort(), [...ACCESS_CLAIMS].sort());
  assert.ok(claims.exp - claims.iat <= 300 && claims.exp - claims.iat > 0);
  assert.equal(r.expires_in, claims.exp - claims.iat);
  assert.equal(claims.iss, ISS);
  assert.equal(claims.aud, "orders-api");
  assert.equal(claims.sub, "u1");
  assert.equal(claims.client_id, "mobile-app");
  assert.equal(claims.scope, "orders:read");
  assert.equal(claims.sid, r.session.sessionRef);
  assert.equal(JSON.stringify(claims).includes(r.session.sessionId), false);
  // only the scopes the audience needs
  await assert.rejects(signIn(d, undefined, { scope: "orders:read billing:read" }), (e) => e.status === 400 && e.code === "invalid_scope");
  await assert.rejects(signIn(d, undefined, { audience: "nobody" }), (e) => e.status === 400 && e.code === "invalid_target");
  // a phone number as the account ID is refused (08: opaque IDs)
  await assert.rejects(signIn(d, { actorId: "9876543210", actorType: "user" }), /opaque/);
  // a lifetime above 300 s cannot be configured
  assert.throws(() => createTokenIssuer({ ...d, adapter: createMemoryAdapter(), auditRecorder: { write: async () => {} }, clockSource: { now: () => new Date() } },
    { issuer: ISS, signingKey: { name: "token-key", alg: "EdDSA" }, audiences: AUDIENCES, securityPurposeId: SECURITY, accessTokenSeconds: 301 }), /accessTokenSeconds/);
  // the token never outlives the session's absolute limit (09 R10): 8 h for a user
  let cur = r.refresh_token;
  for (let i = 0; i < 95; i += 1) { d.advance(5 * MIN); cur = (await d.tokenIssuer.refresh(cur, { clientId: "mobile-app", active: true })).refresh_token; }
  d.advance(3 * MIN);                                           // 478 minutes: two before the absolute limit
  const late = await d.tokenIssuer.refresh(cur, { clientId: "mobile-app", active: true });
  const lc = parts(late.access_token).claims;
  assert.equal(lc.exp * 1000, T0 + 480 * MIN);
  assert.equal(late.expires_in, 120);
});

test("T08 tokens with alg none, an edited payload, an HS256 signature made with the public key, or a jku header are refused", async () => {
  const d = setup();
  const r = await signIn(d);
  const v = d.validator();
  await v.validate(r.access_token);
  await refusedToken(v.validate(forge(r.access_token, { header: { alg: "none" }, sign: () => "" })), "encoding");
  await refusedToken(v.validate(forge(r.access_token, { header: { alg: "none" }, sign: () => "AA" })), "alg");
  await refusedToken(v.validate(forge(r.access_token, { claims: { sub: "u2" } })), "signature");
  // HS256 confusion: a validator that also allows HS256 still refuses an HMAC made with the EdDSA public key
  const pub = ED1.publicKey.export({ type: "spki", format: "pem" });
  const hv = d.validator({ options: { algorithms: ["EdDSA", "HS256"] } });
  await refusedToken(hv.validate(forge(r.access_token, { header: { alg: "HS256" }, sign: (i) => createHmac("sha256", pub).update(i).digest("base64url") })), "key");
  // jku pointing at an attacker's key set: never fetched, and the attacker's signature fails
  const before = d.fetches();
  const evil = generateKeyPairSync("ed25519");
  const { sign } = await import("node:crypto");
  await refusedToken(v.validate(forge(r.access_token, { header: { jku: "https://evil.example/jwks", jwk: evil.publicKey.export({ format: "jwk" }) },
    claims: { sub: "u2" }, sign: (i) => sign(null, Buffer.from(i), evil.privateKey).toString("base64url") })), "signature");
  assert.equal(d.fetches(), before);
  // none (or anything outside the allow list) cannot be configured
  assert.throws(() => d.validator({ options: { algorithms: ["none"] } }), /algorithms/);
  assert.throws(() => d.validator({ options: { algorithms: ["RS256"] } }), /algorithms/);
  // a key is used with one algorithm only: an Ed25519 PEM configured as ES256 is refused
  const wrong = setup({ signingKey: { name: "token-key", alg: "ES256" } });
  await assert.rejects(wrong.tokenIssuer.checkKeys(), /cannot be used with ES256/);
  // an HS256 key below 256 bits is refused
  const short = setup({ signingKey: { name: "hs-key", alg: "HS256" }, secrets: { "hs-key": Buffer.alloc(16, 1).toString("base64") } });
  await assert.rejects(short.tokenIssuer.checkKeys(), /at least 32 random bytes/);
});

test("T09 a wrong iss, aud or typ, an expired exp, a future nbf or a future iat is refused with the same 401 body", async () => {
  const d = setup();
  const r = await signIn(d);
  const k = ED1.privateKey;
  const { sign } = await import("node:crypto");
  const resign = (o) => forge(r.access_token, { ...o, sign: (i) => sign(null, Buffer.from(i), k).toString("base64url") });
  const v = d.validator();
  const now = Math.floor(T0 / 1000);
  const bodies = [];
  for (const [o, reason] of [
    [{ claims: { iss: "https://evil.example" } }, "iss"],
    [{ claims: { aud: "billing-api" } }, "aud"],
    [{ header: { typ: "JWT" } }, "typ"],
    [{ claims: { iat: now - 400, exp: now - 61 } }, "exp"],
    [{ claims: { nbf: now + 61 } }, "nbf"],
    [{ claims: { iat: now + 61, exp: now + 200 } }, "iat"],
    [{ claims: { iat: now, exp: now + 3600 } }, "lifetime"],
  ]) bodies.push(JSON.stringify(await refusedToken(v.validate(resign(o)), reason)));
  assert.equal(new Set(bodies).size, 1);                        // one body whatever failed
  assert.deepEqual(JSON.parse(bodies[0]).body, { error: "invalid_token", message: "The access token is invalid or expired." });
  // within 60 s of leeway it passes; an aud array that includes ours passes; application/at+jwt passes
  await v.validate(resign({ claims: { iat: now - 300, exp: now - 59 } }));
  await v.validate(resign({ claims: { nbf: now + 59 } }));
  await v.validate(resign({ claims: { aud: ["billing-api", "orders-api"] }, header: { typ: "application/at+jwt" } }));
  assert.throws(() => d.validator({ options: { leewaySeconds: 61 } }), /leewaySeconds/);
  // the clock is clockSource's: five minutes on, the original token is expired
  d.advance(6 * MIN);
  await refusedToken(v.validate(r.access_token), "exp");
});

test("T10 after key rotation a token with the new kid validates on the first request; a random kid causes at most one JWKS fetch", async () => {
  const d = setup({ secrets: { "token-key": pem(ED1.privateKey), "token-key-next": pem(ED2.privateKey) } });
  const v = d.validator();
  const r1 = await signIn(d);
  await v.validate(r1.access_token);
  assert.equal(d.fetches(), 1);
  // rotate: a new issuer signs with the next key and keeps the old one published for the overlap (D4)
  const rotated = createTokenIssuer({ secretStore: d.secretStore, sessionStore: d.sessionStore, sessionGuard: d.sessionGuard, adapter: d.adapter,
    auditRecorder: { write: async () => ({}) }, clockSource: { now: () => new Date(T0) } },
    { issuer: ISS, signingKey: { name: "token-key-next", alg: "EdDSA" }, retiringKeys: [{ name: "token-key", alg: "EdDSA" }], audiences: AUDIENCES,
      securityPurposeId: SECURITY });
  const jwks = await rotated.jwks();
  assert.equal(jwks.keys.length, 2);
  assert.ok(jwks.keys.every((k) => !("d" in k)));
  let n = 0, vt = T0;
  const v2 = createTokenValidator({ keySource: { fetchJwks: async () => { n += 1; return n === 1 ? d.tokenIssuer.jwks() : rotated.jwks(); } },
    clockSource: { now: () => new Date(vt) }, alertSink: { raise: () => {} } }, { issuer: ISS, audience: "orders-api", algorithms: ["EdDSA"] });
  await v2.load();                                              // cached before the rotation
  vt = T0 + 2 * MIN;                                            // past the one-minute refresh window
  const s = await d.sessionStore.create({ actorId: "u1", actorType: "user" });
  const r2 = await rotated.issue(s.sessionId, { clientId: "mobile-app", audience: "orders-api", scope: "orders:read" });
  assert.notEqual(parts(r2.access_token).header.kid, parts(r1.access_token).header.kid);
  await v2.validate(r2.access_token);                           // first request with the new kid: one refresh, accepted
  assert.equal(n, 2);
  await v2.validate(r1.access_token);                           // the old key still verifies during the overlap
  // five random kids within the refresh window: no further fetch
  const before = d.fetches();
  await v.validate(r1.access_token);
  for (let i = 0; i < 5; i += 1) await refusedToken(v.validate(forge(r1.access_token, { header: { kid: `random-${i}` } })), "key");
  assert.ok(d.fetches() - before <= 1);
  // a JWKS outage keeps the cached keys, alerts, and fails closed on an unknown kid
  const down = setup();
  const dv = down.validator({ keySource: { fetchJwks: async () => { throw new Error("network"); } } });
  await refusedToken(dv.validate((await signIn(down)).access_token), "key");
  assert.ok(down.alerts.some((a) => a.name === "token-jwks-unavailable"));
});

test("T11 ID, refresh and internal tokens sent as access tokens are refused; an internal token is short, has one audience and its own typ", async () => {
  const d = setup();
  const r = await signIn(d);
  const v = d.validator();
  const { sign } = await import("node:crypto");
  const idToken = forge(r.access_token, { header: { typ: "JWT" }, claims: { nonce: "n" }, sign: (i) => sign(null, Buffer.from(i), ED1.privateKey).toString("base64url") });
  await refusedToken(v.validate(idToken), "typ");
  const noTyp = forge(r.access_token, { header: { typ: undefined }, sign: (i) => sign(null, Buffer.from(i), ED1.privateKey).toString("base64url") });
  await refusedToken(v.validate(noTyp), "typ");
  await refusedToken(v.validate(r.refresh_token), "not a JWS");
  const svc = await d.tokenIssuer.issueService("report-job", { audience: "orders-api", scope: "orders:read" });
  const sc = parts(svc.access_token);
  assert.equal(sc.header.typ, "service+jwt");
  assert.equal(sc.claims.aud, "orders-api");
  assert.ok(sc.claims.exp - sc.claims.iat <= MAX_ACCESS_TOKEN_SECONDS);
  await refusedToken(v.validate(svc.access_token), "typ");                 // user-facing endpoint refuses it
  await assert.rejects(d.tokenIssuer.issueService("report-job", { audience: ["orders-api", "billing-api"], scope: "orders:read" }),
    (e) => e.code === "invalid_target");
  const sv = d.validator({ options: { tokenType: "service" } });
  const ok = await sv.validate(svc.access_token);
  assert.deepEqual([ok.actorId, ok.actorType, ok.sessionRef], ["report-job", "service", null]);
  await refusedToken(sv.validate(r.access_token), "typ");                  // and the service endpoint refuses user tokens
});

test("T12 a refresh rotates the token; a reused one fails, revokes the family and logs token.reuse; a normal refresh logs token.refresh", async () => {
  const d = setup();
  const r = await signIn(d);
  const r2 = await d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app" }, ctx);
  assert.notEqual(r2.refresh_token, r.refresh_token);
  assert.match(r2.refresh_token, /^rt1_[A-Za-z0-9_-]{43}$/);
  assert.equal(parts(r2.access_token).claims.sub, "u1");
  const [ok] = d.records("token.refresh");
  assert.equal(ok.outcome, "success");
  assert.deepEqual([ok.actorId, ok.subjectId, ok.resourceType, ok.purposeId, ok.requestId, ok.sourceAddress],
    ["u1", "u1", "refresh-token", SECURITY, "req-1", "203.0.113.7"]);
  // stored hashed and bound to the session without the session ID in clear
  const dump = JSON.stringify(d.adapter._rows());
  for (const secret of [r.refresh_token, r2.refresh_token, r.session.sessionId]) assert.equal(dump.includes(secret), false);
  assert.ok(d.adapter._rows().every((x) => /^v1:/.test(x.sealedSession)));
  // bound to the client
  await refusedGrant(d.tokenIssuer.refresh(r2.refresh_token, { clientId: "other-app" }), "client");
  // reuse of the first token: refused, the whole family is revoked (the current token too), token.reuse recorded
  await refusedGrant(d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app" }, ctx), "reuse");
  assert.ok(d.adapter._rows().every((x) => x.revokedAt !== null));
  await refusedGrant(d.tokenIssuer.refresh(r2.refresh_token, { clientId: "mobile-app" }), "revoked");
  const [reuse] = d.records("token.reuse");
  assert.deepEqual([reuse.outcome, reuse.actorId, reuse.failureCategory, reuse.resourceId], ["denied", "u1", "token_refused", ok.resourceId]);
  // two parallel uses of one token: one wins, the other is reuse and revokes the family
  const p = await signIn(d);
  const results = await Promise.allSettled([1, 2].map(() => d.tokenIssuer.refresh(p.refresh_token, { clientId: "mobile-app" })));
  assert.equal(results.filter((x) => x.status === "fulfilled").length, 1);
  const winner = results.find((x) => x.status === "fulfilled").value;
  await refusedGrant(d.tokenIssuer.refresh(winner.refresh_token, { clientId: "mobile-app" }), "revoked");
  // an unknown token is an anonymous failure, not alerted
  await refusedGrant(d.tokenIssuer.refresh(`rt1_${"A".repeat(43)}`, { clientId: "mobile-app" }), "unknown");
  const anon = d.records("token.refresh").at(-1);
  assert.deepEqual([anon.outcome, anon.actorId, anon.actorType, anon.failureCategory], ["failure", "anonymous", "user", "token_refused"]);
});

test("T13 a refresh fails after 09's idle or absolute timeout, after logout and after terminateAllFor (password change, disable)", async () => {
  const d = setup();
  // idle: background refreshes do not count as activity, so the user session idles out at 15 minutes
  const a = await signIn(d);
  let cur = a.refresh_token;
  for (let i = 0; i < 3; i += 1) { d.advance(5 * MIN - 1000); cur = (await d.tokenIssuer.refresh(cur, { clientId: "mobile-app" })).refresh_token; }
  d.advance(5 * MIN);
  await refusedGrant(d.tokenIssuer.refresh(cur, { clientId: "mobile-app" }), "session ended");
  assert.ok(d.adapter._rows().filter((x) => x.sessionRef === a.session.sessionRef).every((x) => x.revokedAt !== null));
  // ... unless the person is using the app: active refreshes reset 09's idle timer, until the absolute limit
  const b = await signIn(d);
  cur = b.refresh_token;
  for (let i = 0; i < 95; i += 1) { d.advance(5 * MIN); cur = (await d.tokenIssuer.refresh(cur, { clientId: "mobile-app", active: true })).refresh_token; }
  d.advance(5 * MIN);                                           // 480 minutes: the absolute limit, which is also the token's end
  await refusedGrant(d.tokenIssuer.refresh(cur, { clientId: "mobile-app", active: true }), "expired");
  // logout through the token: 09's session ends (auth.signout) and the family is revoked
  const c = await signIn(d);
  const out = await d.tokenIssuer.revoke(c.refresh_token, ctx);
  assert.equal(out.revoked, true);
  await assert.rejects(d.sessionGuard.check(c.session.sessionId), (e) => e.status === 401);
  await refusedGrant(d.tokenIssuer.refresh(c.refresh_token, { clientId: "mobile-app" }), "revoked");
  assert.equal(d.records("auth.signout").at(-1).subjectId, "u1");
  assert.equal(d.records("token.revoke").at(-1).outcome, "success");
  // password change or account disable: 09's terminateAllFor ends the sessions, and every refresh fails at once
  const e1 = await signIn(d), e2 = await signIn(d);
  await d.sessionStore.terminateAllFor("u1", { reason: "account-change" });
  await refusedGrant(d.tokenIssuer.refresh(e1.refresh_token, { clientId: "mobile-app" }), "session ended");
  await refusedGrant(d.tokenIssuer.refresh(e2.refresh_token, { clientId: "mobile-app" }), "session ended");
  // the store down is a 503, never a token
  const f = await signIn(d);
  d.sessionAdapter._setDown(true);
  await assert.rejects(d.tokenIssuer.refresh(f.refresh_token, { clientId: "mobile-app" }), (e) => e.status === 503);
});

test("T13 the access token's actor goes straight into 07's guard, and staff tokens carry their tier", async () => {
  const d = setup();
  const v = d.validator();
  const user = await v.validate((await signIn(d)).access_token);
  await d.authorizationGuard.require({ id: user.actorId, type: user.actorType }, "orders:read", user.actorId, ctx);
  const staff = await v.validate((await signIn(d, { actorId: "s1", actorType: "staff" })).access_token);
  assert.equal(staff.actorType, "staff");
  await assert.rejects(d.authorizationGuard.require({ id: staff.actorId, type: staff.actorType }, "orders:read", "u1", ctx), (e) => e.status >= 400);
});

test("T14 a service without its signing key does not start; a verifier refuses a JWKS holding a private key", async () => {
  const d = setup({ secrets: {} });
  await assert.rejects(d.tokenIssuer.checkKeys(), (e) => /secret_missing|missing/.test(`${e.code} ${e.message}`));
  await assert.rejects(signIn(d));
  assert.throws(() => createTokenIssuer({ ...d, adapter: createMemoryAdapter(), auditRecorder: { write: async () => ({}) }, clockSource: { now: () => new Date() } },
    { issuer: ISS, audiences: AUDIENCES, securityPurposeId: SECURITY }), /signingKey/);
  const good = setup();
  assert.equal((await good.tokenIssuer.checkKeys()).kids.length, 1);
  const leaked = { ...ED1.privateKey.export({ format: "jwk" }), kid: "k1", alg: "EdDSA" };
  const v = good.validator({ keySource: { fetchJwks: async () => ({ keys: [leaked] }) } });
  await assert.rejects(v.load(), /private key/);
  assert.ok(good.alerts.some((a) => a.name === "token-verifier-private-key"));
  // ES256 works the same way, with the key read from secretStore
  const ec = setup({ signingKey: { name: "token-key", alg: "ES256" }, secrets: { "token-key": pem(EC1.privateKey) } });
  const t = await signIn(ec);
  await ec.validator({ options: { algorithms: ["ES256"] } }).validate(t.access_token);
});

test("T15 audit records of sign-in, refresh, reuse and revoke hold no token, code, session ID or key, and carry the canonical fields", async () => {
  const d = setup();
  const r = await signIn(d);
  const r2 = await d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app" }, ctx);
  await d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app" }, ctx).catch(() => {});
  const r3 = await signIn(d);
  await d.tokenIssuer.revoke(r3.refresh_token, ctx);
  const all = d.records();
  assert.ok(all.length >= 3);
  const text = JSON.stringify(all);
  for (const secret of [r.access_token, r.refresh_token, r2.refresh_token, r2.access_token, r3.refresh_token, r.session.sessionId, r3.session.sessionId, pem(ED1.privateKey)])
    assert.equal(text.includes(secret), false);
  for (const rec of all) {
    assert.ok(EVENT_TYPES.includes(rec.eventType));
    for (const f of ["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId", "purposeId", "requestId", "sourceAddress", "at"])
      assert.ok(f in rec, `${rec.eventType} lacks ${f}`);
    if (rec.outcome === "failure") assert.ok(rec.failureCategory);
  }
  // with the audit store down a refresh is refused (503) and nothing rotated: the same token works once it is back
  const s = await signIn(d);
  d.auditAdapter._setDown(true);
  await assert.rejects(d.tokenIssuer.refresh(s.refresh_token, { clientId: "mobile-app" }), (e) => e.status === 503);
  d.auditAdapter._setDown(false);
  await d.tokenIssuer.refresh(s.refresh_token, { clientId: "mobile-app" });
});

test("T12 no deadlock: sessionStore, sessionGuard and secretStore on the token store's one connection are called outside its transactions", async () => {
  const d = setup({ wrap: ({ sessionStore, sessionGuard, secretStore }, adapter) => {
    const sameConnection = async () => adapter.transaction(async () => {});      // waits if a token transaction is open
    return {
      sessionStore: { ...sessionStore, forRefresh: async (...a) => { await sameConnection(); return sessionStore.forRefresh(...a); },
        logout: async (...a) => { await sameConnection(); return sessionStore.logout(...a); } },
      sessionGuard: { ...sessionGuard, check: async (...a) => { await sameConnection(); return sessionGuard.check(...a); } },
      secretStore: { ...secretStore, read: async (n) => { await sameConnection(); return secretStore.read(n); } },
    };
  } });
  const r = await within(signIn(d));
  const r2 = await within(d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app", active: true }));
  await within(refusedGrant(d.tokenIssuer.refresh(r.refresh_token, { clientId: "mobile-app" }), "reuse"));
  const r3 = await within(signIn(d));
  await within(d.tokenIssuer.revoke(r3.refresh_token));
  assert.ok(r2.access_token);
});
