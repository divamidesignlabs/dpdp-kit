// Reference utility for DPDP control 11 OAuth2 and Token Protection (../../controls/11-oauth2-token-protection.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (secretStore, sessionStore, sessionGuard, auditRecorder, clockSource, alertSink). Comments cite the control's R-IDs.
// It owns `tokenIssuer` and `tokenValidator`. Sessions, idle and absolute limits and "end everything" stay 09's: a
// refresh family wraps its 09 session and asks `sessionStore.forRefresh` before every rotation.

import {
  createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, createSecretKey, hkdfSync,
  randomBytes, randomUUID, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify,
} from "node:crypto";

// ---- 1. Fixed values ----------------------------------------------------------------------------------------------

/** R11: access tokens live 5 minutes or less (policy). */
export const MAX_ACCESS_TOKEN_SECONDS = 300;
/** R15: at most 60 seconds of clock leeway. */
export const MAX_LEEWAY_SECONDS = 60;
/** R13: the algorithms this kit signs and verifies. `none` is never one of them. */
export const ALGORITHMS = Object.freeze(["EdDSA", "ES256", "HS256"]);
/** R11, R20: the `typ` header per token kind. Validators accept only their own kind (R16). */
export const TOKEN_TYPES = Object.freeze({ access: "at+jwt", service: "service+jwt" });
/** R11, R12: every claim a token this kit issues can carry. Nothing else, so no email, name or phone. */
export const ACCESS_CLAIMS = Object.freeze(["iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "sid", "actor_type"]);
/** R03, R09: headers for a token response and for the sign-in callback page. */
export const NO_STORE_HEADERS = Object.freeze({ "Cache-Control": "no-store", Pragma: "no-cache" });
export const CALLBACK_HEADERS = Object.freeze({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
/** R07: the flow cookie that binds state, nonce and PKCE verifier to the browser that started sign-in. */
export const FLOW_COOKIE = "__Host-oauth-flow";
/** R07: a sign-in flow is single-use and lives 10 minutes. */
export const FLOW_SECONDS = 600;

const OPAQUE_ID = /^[A-Za-z0-9._:-]{1,128}$/;              // the audit utility's opaque ID rule (see 08)
const PHONE_LIKE = /^\+?[0-9]{8,15}$/;
const B64U = /^[A-Za-z0-9_-]+$/;
const REFRESH = /^rt1_[A-Za-z0-9_-]{43}$/;
const FLOW_ID = /^[A-Za-z0-9_-]{43}$/;
const isId = (v) => typeof v === "string" && OPAQUE_ID.test(v);
const sha256 = (s) => createHash("sha256").update(s, "utf8").digest("hex");
const nowSeconds = (clockSource) => Math.floor(clockSource.now().getTime() / 1000);

// ---- 2. Errors ----------------------------------------------------------------------------------------------------

export class TokenError extends Error {
  /** @param {number} status @param {string} code @param {string} message @param {string} [reason] internal only */
  constructor(status, code, message, reason) {
    super(message);
    this.name = "TokenError";
    this.status = status;
    this.code = code;
    // Which check failed: for tests and the service's own debugging. Never sent to the client (R16).
    Object.defineProperty(this, "reason", { value: reason ?? code, enumerable: false });
  }
}
const invalidToken = (reason) => new TokenError(401, "invalid_token", "The access token is invalid or expired.", reason);
const invalidGrant = (reason) => new TokenError(400, "invalid_grant", "The refresh token is invalid or expired.", reason);
const unavailable = (reason) => new TokenError(503, "temporarily_unavailable", "Please try again shortly.", reason);

/** Map any error to `{ status, body, headers }`. Every access-token refusal has the same 401 body (R16). */
export function toHttp(error) {
  const headers = { ...NO_STORE_HEADERS };
  if (error?.status === 401) return { status: 401, body: { error: "invalid_token", message: "The access token is invalid or expired." },
    headers: { ...headers, "WWW-Authenticate": 'Bearer error="invalid_token"' } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "invalid_request", message: error.message }, headers };
  if (error?.status === 503) return { status: 503, body: { error: "temporarily_unavailable", message: "Please try again shortly." }, headers };
  return { status: 500, body: { error: "server_error", message: "Please try again shortly." }, headers };
}

// ---- 3. JWS: sign and verify with a fixed algorithm per key (R13, R14) --------------------------------------------

const b64json = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
function decodePart(part) {
  if (typeof part !== "string" || !B64U.test(part)) return null;
  const buf = Buffer.from(part, "base64url");
  return buf.toString("base64url") === part ? buf : null;          // canonical base64url only
}
function signBytes(alg, key, data) {
  if (alg === "EdDSA") return cryptoSign(null, data, key);
  if (alg === "ES256") return cryptoSign("sha256", data, { key, dsaEncoding: "ieee-p1363" });
  if (alg === "HS256") return createHmac("sha256", key).update(data).digest();
  throw new Error(`algorithm ${alg} is not allowed`);
}
function verifyBytes(alg, key, data, sig) {
  if (alg === "EdDSA") return sig.length === 64 && cryptoVerify(null, data, key, sig);
  if (alg === "ES256") return sig.length === 64 && cryptoVerify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, sig);
  if (alg === "HS256") { const mac = createHmac("sha256", key).update(data).digest(); return sig.length === mac.length && timingSafeEqual(sig, mac); }
  return false;
}
/** The one algorithm a key may be used with, from its type: a key never serves two algorithms (R13). */
function algOfKey(key) {
  if (key.type === "secret") return key.symmetricKeySize >= 32 ? "HS256" : null;
  if (key.asymmetricKeyType === "ed25519") return "EdDSA";
  if (key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1") return "ES256";
  return null;
}
/** RFC 7638 thumbprint, used as `kid` unless the team names one. */
function thumbprint(jwk) {
  const members = jwk.kty === "OKP" ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x } : jwk.kty === "EC"
    ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y } : { k: jwk.k, kty: jwk.kty };
  return createHash("sha256").update(JSON.stringify(members)).digest("base64url");
}

/**
 * Load a signing key from `secretStore` (R19): a PKCS#8 PEM for EdDSA or ES256, or random bytes for HS256 (hex or
 * base64, at least 32 bytes counted after decoding, R13). No default, no fallback: a missing key throws.
 */
async function loadSigningKey(secretStore, { name, alg, kid, encoding = "base64" }) {
  if (!ALGORITHMS.includes(alg)) throw new Error(`signing key ${name}: algorithm must be one of ${ALGORITHMS.join(", ")}`);
  const raw = await secretStore.read(name);
  if (raw === undefined || raw === null || raw === "") throw new Error(`signing key ${name} is missing`);
  let key;
  if (alg === "HS256") {
    const bytes = typeof raw === "string" ? Buffer.from(raw.trim(), encoding === "hex" ? "hex" : "base64") : Buffer.from(raw);
    if (bytes.length < 32) throw new Error(`signing key ${name}: HS256 needs at least 32 random bytes, got ${bytes.length}`);
    key = createSecretKey(bytes);
  } else {
    try { key = createPrivateKey(typeof raw === "string" ? raw : Buffer.from(raw)); } catch { throw new Error(`signing key ${name} is not a private key`); }
  }
  if (algOfKey(key) !== alg) throw new Error(`signing key ${name} cannot be used with ${alg}`);
  const publicJwk = alg === "HS256" ? null : createPublicKey(key).export({ format: "jwk" });
  const id = kid ?? thumbprint(publicJwk ?? key.export({ format: "jwk" }));
  if (!isId(id)) throw new Error(`signing key ${name}: kid must be an opaque ID`);
  return { key, alg, kid: id, publicJwk };
}

// ---- 4. Sealing a value under a token (the kit's `v1:` layout, key derived from the token) -----------------------

// `v1:<base64url(iv 12 | GCM tag 16 | ciphertext)>`, AES-256-GCM over JSON, as 05 and 18 use. The key is derived from
// the refresh token (or flow cookie) itself, so the table alone opens nothing: the 09 session ID it wraps is reachable
// only by whoever presents the token (R17).
const sealKey = (secret) => Buffer.from(hkdfSync("sha256", Buffer.from(secret, "utf8"), Buffer.alloc(0), "dpdp-kit tokens v1", 32));
function seal(value, secret, aad) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", sealKey(secret), iv).setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([c.update(JSON.stringify(value), "utf8"), c.final()]);
  return `v1:${Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url")}`;
}
function unseal(sealed, secret, aad) {
  const b = Buffer.from(String(sealed).slice(3), "base64url");
  const d = createDecipheriv("aes-256-gcm", sealKey(secret), b.subarray(0, 12)).setAAD(Buffer.from(aad, "utf8"));
  d.setAuthTag(b.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8"));
}

// ---- 5. Storage -----------------------------------------------------------------------------------------------------

/**
 * In-memory adapter, the readable reference for the SQL in README.md. Like one shared database connection it runs
 * one transaction at a time, and every method refuses to run outside the open transaction (utilities/README.md rule 9).
 */
export function createMemoryAdapter() {
  let refresh = [], flows = [], open = null, down = false, queue = Promise.resolve();
  const use = (tx) => {
    if (down) throw new Error("simulated token store outage");
    if (!open || tx !== open) throw new Error("token adapter called outside the open transaction: pass tx");
  };
  return {
    transaction(work) {
      const run = queue.then(async () => {
        if (down) throw new Error("simulated token store outage");
        const snap = [refresh.map((r) => ({ ...r })), flows.map((f) => ({ ...f }))];
        open = {};
        try { return await work(open); } catch (e) { [refresh, flows] = snap; throw e; } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async insertRefresh(tx, row) { use(tx); refresh.push({ ...row }); },
    async refreshByHash(tx, tokenHash) { use(tx); const r = refresh.find((x) => x.tokenHash === tokenHash); return r ? { ...r } : null; },
    async markUsed(tx, tokenHash, usedAt) {
      use(tx);
      const r = refresh.find((x) => x.tokenHash === tokenHash && x.usedAt === null && x.revokedAt === null);
      if (!r) return false;
      r.usedAt = usedAt;
      return true;
    },
    async revokeFamily(tx, familyId, revokedAt) {
      use(tx);
      let n = 0;
      for (const r of refresh) if (r.familyId === familyId && r.revokedAt === null) { r.revokedAt = revokedAt; n += 1; }
      return n;
    },
    async putFlow(tx, row) { use(tx); flows.push({ ...row }); },
    async takeFlow(tx, flowKey) {
      use(tx);
      const i = flows.findIndex((f) => f.flowKey === flowKey);
      return i < 0 ? null : flows.splice(i, 1)[0];
    },
    /** Test-only. */
    _rows: () => refresh.map((r) => ({ ...r })),
    _flows: () => flows.map((f) => ({ ...f })),
    _setDown(value) { down = value; },
  };
}

// ---- 6. tokenIssuer: access tokens and refresh families (R11–R13, R17–R21) ---------------------------------------

/**
 * @param {{ secretStore: { read(name: string): Promise<any> }, sessionStore: object, sessionGuard: object, adapter: object,
 *   auditRecorder: { write(...args: any[]): Promise<any> }, clockSource: { now(): Date } }} deps
 * @param {{ issuer: string, signingKey: { name: string, alg: string, kid?: string, encoding?: string },
 *   retiringKeys?: object[], audiences: Record<string, string[]>, accessTokenSeconds?: number, securityPurposeId: string }} options
 */
export function createTokenIssuer(deps, options) {
  const { secretStore, sessionStore, sessionGuard, adapter, auditRecorder, clockSource } = deps ?? {};
  if (!secretStore?.read || !sessionStore?.forRefresh || !sessionGuard?.check || !adapter?.transaction || !auditRecorder?.write || !clockSource)
    throw new Error("tokenIssuer needs secretStore, sessionStore, sessionGuard, adapter, auditRecorder and clockSource");
  const { issuer, signingKey, retiringKeys = [], audiences, accessTokenSeconds = MAX_ACCESS_TOKEN_SECONDS, securityPurposeId } = options ?? {};
  if (typeof issuer !== "string" || !issuer.startsWith("https://")) throw new Error("issuer must be an https URL");
  if (!signingKey?.name) throw new Error("signingKey { name, alg } is required: keys come from secretStore, never from code (R19)");
  if (!Number.isInteger(accessTokenSeconds) || accessTokenSeconds < 1 || accessTokenSeconds > MAX_ACCESS_TOKEN_SECONDS)
    throw new Error(`accessTokenSeconds must be 1 to ${MAX_ACCESS_TOKEN_SECONDS} (R11)`);
  if (!audiences || typeof audiences !== "object" || !Object.keys(audiences).length) throw new Error("audiences maps each API to the scopes it needs (R11)");
  if (!isId(securityPurposeId)) throw new Error("tokenIssuer needs securityPurposeId: the purposeRegister id for security monitoring");

  const current = () => loadSigningKey(secretStore, signingKey);
  const fromCtx = (ctx) => ({ ...(isId(ctx?.requestId) ? { requestId: ctx.requestId } : {}),
    ...(typeof ctx?.sourceAddress === "string" ? { sourceAddress: ctx.sourceAddress } : {}) });
  const event = (eventType, outcome, row, ctx, failureCategory) => ({
    eventType, outcome, actorId: row ? row.actorId : "anonymous", actorType: row ? row.actorType : "user",
    subjectId: row ? row.actorId : null, resourceType: "refresh-token", resourceId: row ? row.familyId : null,
    purposeId: securityPurposeId, ...fromCtx(ctx), ...(failureCategory ? { failureCategory } : {}),
  });
  /** A record written after the decision: a log outage never undoes a refusal or a revocation (the recorder alerts). */
  const recordAfter = async (e) => { try { await auditRecorder.write(e); } catch { /* auditRecorder alerted */ } };

  function scopeFor(audience, scope) {
    const allowed = audiences[audience];
    if (!Array.isArray(allowed)) throw new TokenError(400, "invalid_target", "unknown audience");
    const asked = Array.isArray(scope) ? scope : String(scope ?? "").split(" ").filter(Boolean);
    if (!asked.length || !asked.every((s) => allowed.includes(s))) throw new TokenError(400, "invalid_scope", "the scope is not allowed for this audience");
    return [...new Set(asked)];
  }

  function signToken(k, typ, claims) {
    const input = `${b64json({ alg: k.alg, typ, kid: k.kid })}.${b64json(claims)}`;
    return `${input}.${signBytes(k.alg, k.key, Buffer.from(input, "ascii")).toString("base64url")}`;
  }
  /** R11, R12: fixed claims only; `exp` from 09 (capped at the session's absolute limit). */
  function accessToken(k, family, expiresAtIso) {
    const iat = nowSeconds(clockSource);
    const exp = Math.min(iat + accessTokenSeconds, Math.floor(Date.parse(expiresAtIso) / 1000));
    return { token: signToken(k, TOKEN_TYPES.access, { iss: issuer, sub: family.actorId, aud: family.audience, exp, iat, jti: randomUUID(),
      client_id: family.clientId, scope: family.scope, sid: family.sessionRef, actor_type: family.actorType }), expiresIn: Math.max(0, exp - iat) };
  }
  const newRefresh = () => `rt1_${randomBytes(32).toString("base64url")}`;           // opaque, 256 bits (R17)
  const response = (access, refresh, scope) => Object.freeze({ access_token: access.token, token_type: "Bearer", expires_in: access.expiresIn,
    refresh_token: refresh, scope, headers: NO_STORE_HEADERS });                     // R03
  const familyRow = (refresh, base, view, at) => ({
    tokenHash: sha256(refresh), familyId: base.familyId, clientId: base.clientId, actorId: view.actorId, actorType: view.actorType,
    sessionRef: view.sessionRef, audience: base.audience, scope: base.scope, sealedSession: seal(base.sessionId, refresh, base.familyId),
    issuedAt: at, expiresAt: Date.parse(view.absoluteExpiresAt), usedAt: null, revokedAt: null,
  });
  const sessionError = (e, reason) => (e?.status === 401 ? invalidGrant(reason) : e?.status === 503 ? unavailable("session store") : e);

  async function revokeFamily(row, at) { await adapter.transaction((tx) => adapter.revokeFamily(tx, row.familyId, at)); }

  const tokenIssuer = {
    /** Start-up check (R19): call before serving; a missing or wrong key throws, so the service does not start. */
    async checkKeys() {
      const keys = [await current(), ...(await Promise.all(retiringKeys.map((r) => loadSigningKey(secretStore, r))))];
      return { kids: keys.map((k) => k.kid) };
    },
    /** The JWKS verifiers fetch (D4: the retiring keys stay published during the overlap). Public keys only. */
    async jwks() {
      const keys = [await current(), ...(await Promise.all(retiringKeys.map((r) => loadSigningKey(secretStore, r))))];
      if (keys.some((k) => !k.publicJwk)) throw new Error("an HS256 key has no public JWKS: give verifiers their key through secretStore");
      return { keys: keys.map((k) => ({ ...k.publicJwk, kid: k.kid, alg: k.alg, use: "sig" })) };
    },

    /**
     * After sign-in (06, 14): the session from `sessionStore.create`, the client and the API. The actor comes from 09,
     * never the request. Returns the token response; the refresh token goes to the app's secure storage (R04).
     */
    async issue(sessionId, { clientId, audience, scope }, ctx = {}) {
      if (!isId(clientId)) throw new TokenError(400, "invalid_client", "clientId must be an opaque ID");
      const granted = scopeFor(audience, scope).join(" ");
      const k = await current();                                                      // before any transaction (rule 9)
      const view = await sessionStore.forRefresh(sessionId, { lifetimeSeconds: accessTokenSeconds }, ctx).catch((e) => { throw sessionError(e, "session"); });
      if (!isId(view.actorId) || PHONE_LIKE.test(view.actorId)) throw new Error("sub must be an opaque ID, not a direct identifier (R12, see 08)");
      const refresh = newRefresh();
      const row = familyRow(refresh, { familyId: randomUUID(), clientId, audience, scope: granted, sessionId }, view, clockSource.now().getTime());
      await adapter.transaction((tx) => adapter.insertRefresh(tx, row));
      return response(accessToken(k, row, view.expiresAt), refresh, granted);
    },

    /**
     * Rotate a refresh token (R17). `active: true` when the person used the app since the last refresh: it resets
     * 09's idle timer through `sessionGuard.check(..., { userInitiated: true })`; background refreshes leave it false.
     */
    async refresh(presented, { clientId, active = false } = {}, ctx = {}) {
      const at = clockSource.now().getTime();
      if (typeof presented !== "string" || !REFRESH.test(presented) || !isId(clientId)) {
        await recordAfter(event("token.refresh", "failure", null, ctx, "token_refused"));
        throw invalidGrant("malformed");
      }
      const k = await current();                                                      // before any transaction (rule 9)
      const tokenHash = sha256(presented);
      const row = await adapter.transaction((tx) => adapter.refreshByHash(tx, tokenHash)).catch(() => { throw unavailable("token store"); });
      const refuse = async (reason, { revokeIt = false, known = true } = {}) => {
        if (revokeIt) await revokeFamily(row, at);
        await recordAfter(event("token.refresh", "failure", known ? row : null, ctx, "token_refused"));
        return invalidGrant(reason);
      };
      if (!row) throw await refuse("unknown", { known: false });
      if (row.usedAt !== null) {                                                      // reuse: assume theft, end the family
        await revokeFamily(row, at);
        await recordAfter(event("token.reuse", "denied", row, ctx, "token_refused"));
        throw invalidGrant("reuse");
      }
      if (row.revokedAt !== null) throw await refuse("revoked");
      if (row.expiresAt <= at) throw await refuse("expired", { revokeIt: true });
      if (row.clientId !== clientId) throw await refuse("client");                   // bound to the client (R17)
      let sessionId;
      try { sessionId = unseal(row.sealedSession, presented, row.familyId); } catch { throw await refuse("unsealable", { revokeIt: true }); }
      let view;
      try {
        // 09's re-check, outside any transaction of ours: idle, absolute and ended sessions are refused (R17, R18).
        if (active === true) await sessionGuard.check(sessionId, { userInitiated: true }, ctx);
        view = await sessionStore.forRefresh(sessionId, { lifetimeSeconds: accessTokenSeconds }, ctx);
      } catch (e) {
        if (e?.status === 401) throw await refuse("session ended", { revokeIt: true });
        throw sessionError(e, "session");
      }
      const next = newRefresh();
      const out = await adapter.transaction(async (tx) => {
        // Re-read inside: a concurrent use of the same token is reuse (R17).
        if (!(await adapter.markUsed(tx, tokenHash, at))) return { reuse: true };
        const nextRow = familyRow(next, { ...row, sessionId }, view, at);
        await adapter.insertRefresh(tx, nextRow);
        await auditRecorder.write(tx, event("token.refresh", "success", row, ctx));   // no record, no new token (R21)
        return { nextRow };
      }).catch(() => { throw unavailable("token store or audit store"); });
      if (out.reuse) {
        await revokeFamily(row, at);
        await recordAfter(event("token.reuse", "denied", row, ctx, "token_refused"));
        throw invalidGrant("reuse");
      }
      return response(accessToken(k, out.nextRow, view.expiresAt), next, row.scope);
    },

    /**
     * Logout for API and mobile clients (R18): ends the 09 session behind the token (`auth.signout`, 09's record) and
     * revokes its family (`token.revoke`). Always succeeds for the caller, as RFC 7009 asks.
     */
    async revoke(presented, ctx = {}) {
      const at = clockSource.now().getTime();
      if (typeof presented !== "string" || !REFRESH.test(presented)) return { revoked: false, headers: NO_STORE_HEADERS };
      const row = await adapter.transaction((tx) => adapter.refreshByHash(tx, sha256(presented)));
      if (!row || row.revokedAt !== null) return { revoked: false, headers: NO_STORE_HEADERS };
      if (row.usedAt === null) {
        try { await sessionStore.logout(unseal(row.sealedSession, presented, row.familyId), ctx); } catch { /* revoke anyway */ }
      }
      await revokeFamily(row, at);
      await recordAfter(event(row.usedAt === null ? "token.revoke" : "token.reuse", row.usedAt === null ? "success" : "denied", row, ctx,
        row.usedAt === null ? undefined : "token_refused"));
      return { revoked: true, headers: NO_STORE_HEADERS };
    },

    /** D5, R20: a short service-to-service token for one audience, with its own `typ`, so user endpoints refuse it. */
    async issueService(serviceId, { audience, scope }) {
      if (!isId(serviceId)) throw new TokenError(400, "invalid_client", "serviceId must be an opaque ID");
      if (typeof audience !== "string") throw new TokenError(400, "invalid_target", "one audience per service token");
      const granted = scopeFor(audience, scope).join(" ");
      const k = await current();
      const iat = nowSeconds(clockSource), exp = iat + accessTokenSeconds;
      return { access_token: signToken(k, TOKEN_TYPES.service, { iss: issuer, sub: serviceId, aud: audience, exp, iat, jti: randomUUID(),
        client_id: serviceId, scope: granted, actor_type: "service" }), token_type: "Bearer", expires_in: exp - iat, headers: NO_STORE_HEADERS };
    },
  };
  return tokenIssuer;
}

// ---- 7. tokenValidator (R14–R16, R19, R20) ------------------------------------------------------------------------

/** R02: the bearer token from the `Authorization` header only. A token in the URL is refused, never used. */
export function bearerToken(req) {
  const url = String(req?.url ?? req?.originalUrl ?? "");
  if (/[?&](access_token|refresh_token)=/i.test(url) || req?.query?.access_token !== undefined) throw invalidToken("token in URL");
  const h = req?.headers?.authorization ?? req?.headers?.Authorization;
  const m = typeof h === "string" ? /^Bearer ([A-Za-z0-9._~+/-]+=*)$/.exec(h) : null;
  if (!m) throw invalidToken("no bearer header");
  return m[1];
}

/** Turn one JWK into a verifying key with its one algorithm, or null when unsupported. Private keys are refused (R19). */
function importJwk(jwk, allowSecret) {
  if (!jwk || typeof jwk !== "object") return null;
  if (["d", "p", "q", "dp", "dq", "qi"].some((m) => m in jwk)) throw new Error("the JWKS holds a private key: a verifier holds only public keys (R19)");
  if (!isId(jwk.kid)) return null;
  let key;
  try {
    if (jwk.kty === "oct") { if (!allowSecret) return null; key = createSecretKey(Buffer.from(String(jwk.k), "base64url")); }
    else key = createPublicKey({ key: jwk, format: "jwk" });
  } catch { return null; }
  const alg = algOfKey(key);
  if (!alg || (jwk.alg !== undefined && jwk.alg !== alg)) return null;
  return { key, alg };
}

/**
 * @param {{ keySource: { fetchJwks(): Promise<{ keys: object[] }> }, clockSource: { now(): Date },
 *   alertSink: { raise(name: string, details?: object): any } }} deps
 * @param {{ issuer: string, audience: string, algorithms: string[], tokenType?: "access"|"service", leewaySeconds?: number,
 *   maxLifetimeSeconds?: number, jwksMinRefreshSeconds?: number }} options
 */
export function createTokenValidator(deps, options) {
  const { keySource, clockSource, alertSink } = deps ?? {};
  if (!keySource?.fetchJwks || !clockSource || !alertSink) throw new Error("tokenValidator needs keySource, clockSource and alertSink");
  const { issuer, audience, algorithms, tokenType = "access", leewaySeconds = MAX_LEEWAY_SECONDS,
    maxLifetimeSeconds = MAX_ACCESS_TOKEN_SECONDS, jwksMinRefreshSeconds = 60 } = options ?? {};
  if (typeof issuer !== "string" || typeof audience !== "string" || !audience) throw new Error("tokenValidator needs issuer and audience (R15)");
  if (!Array.isArray(algorithms) || !algorithms.length || !algorithms.every((a) => ALGORITHMS.includes(a)))
    throw new Error(`algorithms must be a non-empty subset of ${ALGORITHMS.join(", ")}; none is never allowed (R13)`);
  if (!Number.isInteger(leewaySeconds) || leewaySeconds < 0 || leewaySeconds > MAX_LEEWAY_SECONDS) throw new Error(`leewaySeconds must be 0 to ${MAX_LEEWAY_SECONDS} (R15)`);
  if (!(tokenType in TOKEN_TYPES)) throw new Error("tokenType must be access or service");
  const typs = tokenType === "access" ? ["at+jwt", "application/at+jwt"] : [TOKEN_TYPES.service, `application/${TOKEN_TYPES.service}`];
  let keys = new Map(), fetchedAt = -Infinity, inFlight = null;

  /** One fetch from the configured source only (R14). Concurrent callers share it. */
  async function refreshKeys() {
    if (!inFlight) inFlight = (async () => {
      fetchedAt = clockSource.now().getTime();
      try {
        const set = await keySource.fetchJwks();
        const next = new Map();
        for (const jwk of set?.keys ?? []) { const k = importJwk(jwk, algorithms.includes("HS256")); if (k) next.set(jwk.kid, k); }
        keys = next;
      } catch (e) {
        if (/private key/.test(String(e?.message))) { await alertSink.raise("token-verifier-private-key", {}); throw e; }
        await alertSink.raise("token-jwks-unavailable", {});                      // keep the cached keys, fail closed on unknown kids
      } finally { inFlight = null; }
    })();
    return inFlight;
  }
  async function keyFor(kid) {
    if (keys.has(kid)) return keys.get(kid);
    if (clockSource.now().getTime() - fetchedAt >= jwksMinRefreshSeconds * 1000) await refreshKeys();   // one rate-limited refresh
    return keys.get(kid) ?? null;
  }

  const tokenValidator = {
    /** Start-up: fetch the JWKS once; throws when it holds a private key (R19). */
    async load() { await refreshKeys(); return { kids: [...keys.keys()] }; },

    /** Verify a raw token. Every failure is the same 401 (`reason` says which check, for tests and logs only). */
    async validate(raw) {
      const parts = typeof raw === "string" ? raw.split(".") : [];
      if (parts.length !== 3) throw invalidToken("not a JWS");                  // refresh tokens are opaque: refused here (R16)
      const [h, p, s] = parts.map(decodePart);
      if (!h || !p || !s) throw invalidToken("encoding");
      let header, claims;
      try { header = JSON.parse(h.toString("utf8")); claims = JSON.parse(p.toString("utf8")); } catch { throw invalidToken("json"); }
      if (!header || typeof header !== "object" || !claims || typeof claims !== "object" || Array.isArray(claims)) throw invalidToken("json");
      if (!algorithms.includes(header.alg)) throw invalidToken("alg");          // configuration decides, not the token (R14)
      if (!typs.includes(String(header.typ ?? "").toLowerCase())) throw invalidToken("typ");          // ID and internal tokens (R16)
      if (header.crit !== undefined) throw invalidToken("crit");
      // `jku`, `x5u`, `jwk` and `x5c` are never read: keys come only from keySource (R14).
      if (!isId(header.kid)) throw invalidToken("kid");
      const key = await keyFor(header.kid);
      if (!key || key.alg !== header.alg) throw invalidToken("key");           // one algorithm per key: no HS256 with a public key
      if (!verifyBytes(header.alg, key.key, Buffer.from(`${parts[0]}.${parts[1]}`, "ascii"), s)) throw invalidToken("signature");
      const now = nowSeconds(clockSource);
      if (claims.iss !== issuer) throw invalidToken("iss");
      if (![claims.aud].flat().includes(audience)) throw invalidToken("aud");
      if (!Number.isInteger(claims.exp) || claims.exp <= now - leewaySeconds) throw invalidToken("exp");
      if (claims.nbf !== undefined && (!Number.isInteger(claims.nbf) || claims.nbf > now + leewaySeconds)) throw invalidToken("nbf");
      if (!Number.isInteger(claims.iat) || claims.iat > now + leewaySeconds) throw invalidToken("iat");
      if (claims.exp - claims.iat > maxLifetimeSeconds) throw invalidToken("lifetime");               // R11
      if (!isId(claims.sub) || !isId(claims.client_id) || typeof claims.jti !== "string" || !claims.jti) throw invalidToken("claims");
      const actorType = tokenType === "service" ? "service" : claims.actor_type;
      if (tokenType === "access" && !["user", "staff"].includes(actorType)) throw invalidToken("actor_type");
      return Object.freeze({
        actorId: claims.sub, actorType, sessionRef: isId(claims.sid) ? claims.sid : null, clientId: claims.client_id,
        scope: Object.freeze(typeof claims.scope === "string" ? claims.scope.split(" ").filter(Boolean) : []),
        audience, tokenId: claims.jti, expiresAt: new Date(claims.exp * 1000).toISOString(),
      });
    },
    /** `bearerToken(req)` then `validate` (R02). */
    async fromRequest(req) { return tokenValidator.validate(bearerToken(req)); },
  };
  return tokenValidator;
}

// ---- 8. authFlowClient: PKCE S256, bound single-use state and nonce, iss check, redirect URIs (R06, R07, R09) ------

/** PKCE pair: a 256-bit verifier and its S256 challenge. `plain` is never produced (R06). */
export function pkcePair() {
  const codeVerifier = randomBytes(32).toString("base64url");
  return { codeVerifier, codeChallenge: createHash("sha256").update(codeVerifier, "ascii").digest("base64url"), codeChallengeMethod: "S256" };
}

const LOOPBACK = /^http:\/\/(127\.0\.0\.1|\[::1\])(:\d{1,5})?(\/[^?#]*)?$/;
const CLAIMED = /^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+:\/[^?#]*$/;        // reverse-domain private-use scheme (RFC 8252 §7.1)
/** R09: a redirect URI a client may register: https, or for a native app loopback or a claimed scheme. No fragment. */
export function isRegistrableRedirect(uri, { native = false } = {}) {
  if (typeof uri !== "string" || uri.includes("#")) return false;
  if (/^https:\/\/[^/?#\s]+(\/[^#\s]*)?$/.test(uri)) return true;
  return native && (LOOPBACK.test(uri) || CLAIMED.test(uri));
}
/** R09: exact string match against the registered list; only a native loopback URI may differ in port (RFC 8252 §7.3). */
export function matchRedirectUri(candidate, registered, { native = false } = {}) {
  if (typeof candidate !== "string" || !Array.isArray(registered)) return false;
  return registered.some((r) => {
    if (!isRegistrableRedirect(r, { native })) return false;
    if (candidate === r) return true;
    const a = LOOPBACK.exec(candidate), b = LOOPBACK.exec(r);
    return native && !!a && !!b && a[1] === b[1] && (a[3] ?? "") === (b[3] ?? "");
  });
}

/**
 * @param {{ adapter: object, clockSource: { now(): Date } }} deps
 * @param {{ providers: Record<string, { issuer: string, redirectUri: string, native?: boolean }> }} options
 */
export function createAuthFlow(deps, options) {
  const { adapter, clockSource } = deps ?? {};
  if (!adapter?.transaction || !clockSource) throw new Error("authFlowClient needs adapter and clockSource");
  const providers = options?.providers ?? {};
  const names = Object.keys(providers);
  if (!names.length) throw new Error("authFlowClient needs at least one provider");
  for (const n of names) {
    const p = providers[n];
    if (typeof p?.issuer !== "string" || !p.issuer.startsWith("https://")) throw new Error(`provider ${n}: issuer must be an https URL`);
    if (!isRegistrableRedirect(p.redirectUri, { native: p.native === true })) throw new Error(`provider ${n}: redirectUri must be https (or loopback / claimed scheme for a native app)`);
  }
  const refused = (reason) => new TokenError(400, "invalid_callback", "Sign-in could not be completed. Please start again.", reason);
  return {
    /** Begin sign-in: put `cookie` on the response and send the browser to the provider with `params`. */
    async start(provider) {
      if (!names.includes(provider)) throw new TokenError(400, "unknown_provider", "unknown sign-in provider");
      const flowId = randomBytes(32).toString("base64url"), state = randomBytes(32).toString("base64url");
      const nonce = randomBytes(32).toString("base64url"), pkce = pkcePair();
      const flowKey = sha256(flowId);
      await adapter.transaction((tx) => adapter.putFlow(tx, { flowKey, provider, stateHash: sha256(state),
        sealed: seal({ codeVerifier: pkce.codeVerifier, nonce }, flowId, flowKey), expiresAt: clockSource.now().getTime() + FLOW_SECONDS * 1000 }));
      return {
        cookie: `${FLOW_COOKIE}=${flowId}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${FLOW_SECONDS}`,
        params: { response_type: "code", redirect_uri: providers[provider].redirectUri, state, nonce,
          code_challenge: pkce.codeChallenge, code_challenge_method: "S256" },
      };
    },
    /**
     * The callback: `flowId` from FLOW_COOKIE, `state` and `iss` from the response. Single-use: the flow is gone after
     * one try, good or bad. Returns what the code exchange and 06's ID-token check need.
     */
    async finish(flowId, { state, iss } = {}) {
      if (typeof flowId !== "string" || !FLOW_ID.test(flowId)) throw refused("no flow cookie");
      const flowKey = sha256(flowId);
      const row = await adapter.transaction((tx) => adapter.takeFlow(tx, flowKey));
      if (!row) throw refused("unknown or used flow");
      if (row.expiresAt <= clockSource.now().getTime()) throw refused("expired");
      const a = Buffer.from(row.stateHash, "hex"), b = Buffer.from(sha256(String(state ?? "")), "hex");
      if (typeof state !== "string" || !timingSafeEqual(a, b)) throw refused("state");
      const p = providers[row.provider];
      if ((names.length > 1 || iss !== undefined) && iss !== p.issuer) throw refused("iss");     // RFC 9207 mix-up defence
      const { codeVerifier, nonce } = unseal(row.sealed, flowId, flowKey);
      return { provider: row.provider, issuer: p.issuer, redirectUri: p.redirectUri, codeVerifier, nonce, headers: CALLBACK_HEADERS };
    },
  };
}
