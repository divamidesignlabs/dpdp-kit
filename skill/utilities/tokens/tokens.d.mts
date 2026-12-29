// Types for tokens.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with tokens.mjs. tokens.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

export type Algorithm = "EdDSA" | "ES256" | "HS256";
export type TokenKind = "access" | "service";

export declare const MAX_ACCESS_TOKEN_SECONDS: 300;
export declare const MAX_LEEWAY_SECONDS: 60;
export declare const ALGORITHMS: readonly Algorithm[];
export declare const TOKEN_TYPES: Readonly<{ access: "at+jwt"; service: "service+jwt" }>;
export declare const ACCESS_CLAIMS: readonly ("iss" | "sub" | "aud" | "exp" | "iat" | "jti" | "client_id" | "scope" | "sid" | "actor_type")[];
export declare const NO_STORE_HEADERS: Readonly<{ "Cache-Control": "no-store"; Pragma: "no-cache" }>;
export declare const CALLBACK_HEADERS: Readonly<{ "Cache-Control": "no-store"; "Referrer-Policy": "no-referrer" }>;
export declare const FLOW_COOKIE: "__Host-oauth-flow";
export declare const FLOW_SECONDS: 600;

export declare class TokenError extends Error {
  constructor(status: number, code: string, message: string, reason?: string);
  status: number;
  /** `invalid_token` (401), `invalid_grant`, `invalid_scope`, `invalid_target`, `invalid_client`, `invalid_callback`,
   * `unknown_provider` (400), `temporarily_unavailable` (503). */
  code: string;
  /** Which check failed. Not enumerable and never in `toHttp`'s body (R16). */
  readonly reason: string;
}
export declare function toHttp(error: unknown): {
  status: number;
  body: { error: string; message: string };
  headers: Record<string, string>;
};

// ---- storage --------------------------------------------------------------------------------------------------------

/** One refresh token of a family. Times are epoch milliseconds. The token itself is never stored, only its hash. */
export interface RefreshRow {
  /** SHA-256 hex of the refresh token. */
  tokenHash: string;
  familyId: string;
  clientId: string;
  actorId: string;
  actorType: "user" | "staff";
  /** 09's sessionRef (opaque; never the session ID). */
  sessionRef: string;
  audience: string;
  /** Space-separated granted scopes. */
  scope: string;
  /** 09's session ID sealed (`v1:`) under a key derived from this refresh token: the table alone opens nothing. */
  sealedSession: string;
  issuedAt: number;
  /** The session's absolute limit (09). */
  expiresAt: number;
  usedAt: number | null;
  revokedAt: number | null;
}
/** One sign-in flow, deleted when the callback takes it. */
export interface FlowRow {
  /** SHA-256 hex of the flow cookie value. */
  flowKey: string;
  provider: string;
  stateHash: string;
  /** PKCE verifier and nonce, sealed under a key derived from the flow cookie value. */
  sealed: string;
  expiresAt: number;
}
/** Storage. Every method but `transaction` runs inside `transaction(work)` and takes its `tx`. */
export interface TokenAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insertRefresh(tx: Tx, row: RefreshRow): Promise<unknown> | unknown;
  refreshByHash(tx: Tx, tokenHash: string): Promise<RefreshRow | null> | RefreshRow | null;
  /** Sets usedAt only when the row is unused and not revoked; returns whether it did. */
  markUsed(tx: Tx, tokenHash: string, usedAt: number): Promise<boolean> | boolean;
  /** Sets revokedAt on every row of the family not yet revoked; returns how many. */
  revokeFamily(tx: Tx, familyId: string, revokedAt: number): Promise<number> | number;
  putFlow(tx: Tx, row: FlowRow): Promise<unknown> | unknown;
  /** Deletes and returns the flow, or null. */
  takeFlow(tx: Tx, flowKey: string): Promise<FlowRow | null> | FlowRow | null;
}
export interface MemoryTokenAdapter extends TokenAdapter<object> {
  _rows(): RefreshRow[];
  _flows(): FlowRow[];
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryTokenAdapter;

// ---- bindings -------------------------------------------------------------------------------------------------------

export interface ClockSource { now(): Date }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
/** 26's `createSecretStore(...)` result fits as it is. */
export interface TokenSecretStore { read(name: string): Promise<string | Uint8Array> }
/** `auditContext.fromRequest(req, { publicRoute: true })` (13) fits: only `requestId` and `sourceAddress` are read. */
export interface TokenContext {
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}
/** The events this utility writes; each is one 13's recorder accepts with its defaults. */
export interface TokenAuditEvent {
  eventType: "token.refresh" | "token.reuse" | "token.revoke";
  outcome: "success" | "failure" | "denied";
  actorId: string;
  actorType: "user" | "staff";
  subjectId: string | null;
  resourceType: "refresh-token";
  resourceId: string | null;
  purposeId: string;
  requestId?: string;
  sourceAddress?: string;
  failureCategory?: "token_refused";
}
/** 13's `createAuditRecorder(...)` result fits as it is. */
export interface TokenAuditWriter<Tx = unknown> {
  write(event: TokenAuditEvent): Promise<unknown>;
  write(tx: Tx, event: TokenAuditEvent): Promise<unknown>;
}
/** The 09 view fields this utility reads. */
export interface TokenSessionView {
  readonly sessionRef: string;
  readonly actorId: string;
  readonly actorType: "user" | "staff";
  readonly absoluteExpiresAt: string;
}
/** 09's `sessionStore` fits as it is. */
export interface TokenSessionStore {
  forRefresh(sessionId: string, options: { lifetimeSeconds: number }, ctx?: TokenContext): Promise<TokenSessionView & { expiresAt: string }>;
  logout(sessionId: string, ctx?: TokenContext): Promise<unknown>;
}
/** 09's `sessionGuard` fits as it is. */
export interface TokenSessionGuard {
  check(sessionId: string, options?: { userInitiated?: boolean }, ctx?: TokenContext): Promise<unknown>;
}

// ---- tokenIssuer ----------------------------------------------------------------------------------------------------

export interface SigningKeyRef {
  /** secretStore name: a PKCS#8 PEM for EdDSA / ES256, or at least 32 random bytes for HS256. */
  name: string;
  alg: Algorithm;
  /** Default: the RFC 7638 thumbprint. */
  kid?: string;
  /** HS256 only: how the secret string is encoded. Default "base64". */
  encoding?: "base64" | "hex";
}
export interface TokenResponse {
  readonly access_token: string;
  readonly token_type: "Bearer";
  readonly expires_in: number;
  /** For the app's Keychain / Keystore only (R04). */
  readonly refresh_token: string;
  readonly scope: string;
  readonly headers: typeof NO_STORE_HEADERS;
}
export interface ServiceTokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  headers: typeof NO_STORE_HEADERS;
}
export interface PublicJwk {
  kty: string;
  kid: string;
  alg: Algorithm;
  use: "sig";
  crv?: string;
  x?: string;
  y?: string;
}
export interface TokenIssuer {
  checkKeys(): Promise<{ kids: string[] }>;
  jwks(): Promise<{ keys: PublicJwk[] }>;
  issue(sessionId: string, request: { clientId: string; audience: string; scope: string | readonly string[] }, ctx?: TokenContext): Promise<TokenResponse>;
  /** `active: true` when the person used the app since the last refresh (resets 09's idle timer). */
  refresh(refreshToken: string, request: { clientId: string; active?: boolean }, ctx?: TokenContext): Promise<TokenResponse>;
  revoke(refreshToken: string, ctx?: TokenContext): Promise<{ revoked: boolean; headers: typeof NO_STORE_HEADERS }>;
  issueService(serviceId: string, request: { audience: string; scope: string | readonly string[] }): Promise<ServiceTokenResponse>;
}
export interface TokenIssuerDeps<Tx = unknown> {
  secretStore: TokenSecretStore;
  sessionStore: TokenSessionStore;
  sessionGuard: TokenSessionGuard;
  adapter: TokenAdapter<Tx>;
  auditRecorder: TokenAuditWriter<Tx>;
  clockSource: ClockSource;
}
export interface TokenIssuerOptions {
  /** https URL, the `iss` of every token. */
  issuer: string;
  signingKey: SigningKeyRef;
  /** D4: previous keys still published in the JWKS during the overlap. */
  retiringKeys?: readonly SigningKeyRef[];
  /** Each API audience and the scopes it needs (R11). */
  audiences: Readonly<Record<string, readonly string[]>>;
  /** 1 to 300. Default 300. */
  accessTokenSeconds?: number;
  securityPurposeId: string;
}
export declare function createTokenIssuer<Tx = unknown>(deps: TokenIssuerDeps<Tx>, options: TokenIssuerOptions): TokenIssuer;

// ---- tokenValidator -------------------------------------------------------------------------------------------------

/** The request fields `bearerToken` reads. Express, Fastify and Node's IncomingMessage fit. */
export interface BearerRequest {
  url?: string;
  originalUrl?: string;
  query?: unknown;
  headers: Readonly<Record<string, string | string[] | undefined>>;
}
export declare function bearerToken(req: BearerRequest): string;

export interface ValidatedToken {
  /** For 07's guard: `{ id: actorId, type: actorType }`, and for 13's auditContext `sessionOf`. */
  readonly actorId: string;
  readonly actorType: "user" | "staff" | "service";
  readonly sessionRef: string | null;
  readonly clientId: string;
  readonly scope: readonly string[];
  readonly audience: string;
  readonly tokenId: string;
  readonly expiresAt: string;
}
export interface KeySource {
  /** Fetch the configured JWKS URI (over TLS). Never a URL from a token header. */
  fetchJwks(): Promise<{ keys: readonly object[] }>;
}
export interface TokenValidator {
  load(): Promise<{ kids: string[] }>;
  validate(raw: string): Promise<ValidatedToken>;
  fromRequest(req: BearerRequest): Promise<ValidatedToken>;
}
export interface TokenValidatorOptions {
  issuer: string;
  audience: string;
  algorithms: readonly Algorithm[];
  tokenType?: TokenKind;
  /** 0 to 60. Default 60. */
  leewaySeconds?: number;
  /** Default 300. */
  maxLifetimeSeconds?: number;
  /** Default 60: at most one JWKS fetch per window for unknown kids. */
  jwksMinRefreshSeconds?: number;
}
export declare function createTokenValidator(
  deps: { keySource: KeySource; clockSource: ClockSource; alertSink: AlertSink },
  options: TokenValidatorOptions,
): TokenValidator;

// ---- authFlowClient -------------------------------------------------------------------------------------------------

export declare function pkcePair(): { codeVerifier: string; codeChallenge: string; codeChallengeMethod: "S256" };
export declare function isRegistrableRedirect(uri: string, options?: { native?: boolean }): boolean;
export declare function matchRedirectUri(candidate: string, registered: readonly string[], options?: { native?: boolean }): boolean;

export interface ProviderConfig {
  issuer: string;
  redirectUri: string;
  native?: boolean;
}
export interface AuthFlowStart {
  /** Set-Cookie value for FLOW_COOKIE. */
  cookie: string;
  params: {
    response_type: "code";
    redirect_uri: string;
    state: string;
    nonce: string;
    code_challenge: string;
    code_challenge_method: "S256";
  };
}
export interface AuthFlowResult {
  provider: string;
  issuer: string;
  redirectUri: string;
  /** For the code exchange. */
  codeVerifier: string;
  /** For 06's ID-token check. */
  nonce: string;
  headers: typeof CALLBACK_HEADERS;
}
export interface AuthFlowClient {
  start(provider: string): Promise<AuthFlowStart>;
  finish(flowId: string | null | undefined, response?: { state?: string; iss?: string }): Promise<AuthFlowResult>;
}
export declare function createAuthFlow<Tx = unknown>(
  deps: { adapter: TokenAdapter<Tx>; clockSource: ClockSource },
  options: { providers: Readonly<Record<string, ProviderConfig>> },
): AuthFlowClient;
