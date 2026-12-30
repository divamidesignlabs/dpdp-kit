// Types for mfa.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with mfa.mjs. mfa.test.mjs does not check this file: run the commands in README.md, section
// "TypeScript", after changing either file.

import type { RateLimiter } from "../shared-bindings.mjs";
export type { RateLimiter };

export type ActorType = "user" | "staff" | "service" | "system";
export type Tier = "user" | "staff";
export type FactorKind = "passkey" | "totp" | "sms" | "recovery";
export type RouteKind = "password" | "second-factor" | "step-up" | "sso" | "recovery" | "enrol";
export type RouteFactor = "password" | "passkey" | "totp" | "sms" | "recovery" | "sso" | "reset-link" | "identity-check";
export type FactorType = "knowledge" | "possession" | "inherence";
export type Method = FactorKind;

export declare const SIGN_IN_FAILED: Readonly<{ error: "sign_in_failed"; message: string; captchaRequired: false }>;
export declare const FACTOR_KINDS: readonly FactorKind[];
export declare const REFUSED_FACTORS: readonly ("email" | "pin" | "security-question")[];
export declare const ROUTE_KINDS: readonly RouteKind[];
export declare const ROUTE_FACTORS: readonly RouteFactor[];
export declare const PASSWORD_RULES: Readonly<{ soleFactorMin: 15; withMfaMin: 8; max: number }>;
export declare const SCRYPT: Readonly<ScryptParams>;
export declare const TOTP: Readonly<{ digits: 6; periodSeconds: 30; window: 1; secretBytes: 20 }>;
export declare const RECOVERY: Readonly<{ count: number; bytes: number }>;
export declare const TOKEN_BYTES: 32;
export declare const DEFAULT_STEP_UP: Readonly<{ actions: readonly string[]; minutes: number }>;
export declare const ID_TOKEN_ALGORITHMS: readonly ("RS256" | "PS256" | "ES256" | "EdDSA")[];
export declare const ALERTS: Readonly<{ provisional: "mfa-provisional"; noticeFailed: "mfa-notice-failed"; auditFailed: "mfa-audit-failed"; stepUpUnrecorded: "mfa-step-up-unrecorded" }>;
export declare const TEMPLATES: Readonly<{ code: "mfa-code"; factorChanged: "mfa-factor-changed"; passwordChanged: "password-changed"; reset: "password-reset"; linked: "identity-linked" }>;
export declare const PERMISSIONS: Readonly<{ revoke: "mfa:revoke"; reset: "mfa:reset"; link: "mfa:link" }>;

export declare class MfaError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
/** 401 sign_in_failed always has exactly SIGN_IN_FAILED as body (R15). */
export declare function toHttp(error: unknown): { status: number; headers: { "Cache-Control": "no-store" }; body: { error: string; message: string; captchaRequired?: boolean } };

export interface ScryptParams { N: number; r: number; p: number; keyLength: number; saltBytes: number }
export declare function checkPassword(password: unknown, options?: { mfa?: boolean }): { ok: true } | { ok: false; reason: "too_short" | "too_long" };
export declare function hashPassword(password: string, params?: ScryptParams): Promise<string>;
/** `stored` null (unknown account) still costs one scrypt and returns false. */
export declare function verifyPassword(stored: string | null | undefined, password: string): Promise<boolean>;
export declare function base32Encode(bytes: Uint8Array): string;
export declare function base32Decode(text: string): Uint8Array;
export declare function totpCode(secret: Uint8Array, step: number, digits?: number): string;
export declare function isMultiFactor(kinds: readonly FactorType[]): boolean;
export declare function kindsOf(method: Method | "password" | "pin" | "security-question", options?: { userVerified?: boolean }): FactorType[];

/** `jwks` from `identityProviderClient.jwks(issuer)`. Throws MfaError 401 `sso_failed` on any failure. */
export declare function verifyIdToken(idToken: string, options: {
  issuer: string; clientId: string; nonce: string; jwks: { keys: readonly JsonWebKeyLike[] }; nowMs: number;
  algorithms?: readonly string[]; skewSeconds?: number;
}): Readonly<IdTokenClaims>;
export interface JsonWebKeyLike { kty?: string; kid?: string; use?: string; alg?: string; [field: string]: unknown }
export interface IdTokenClaims { iss: string; sub: string; aud: string | string[]; exp: number; iat?: number; nonce?: string; amr?: string[]; acr?: string; [claim: string]: unknown }

// ---- authPolicy -------------------------------------------------------------------------------------------------

export interface RouteInput { method: string; path: string; kind: RouteKind; factors: readonly RouteFactor[] }
export interface Route { readonly key: string; readonly kind: RouteKind; readonly factors: readonly RouteFactor[] }
export type RouteRef = string | { method: string; path: string };
export interface IdentityProviderInput {
  clientId: string;
  /** D4: password sign-in is off for accounts linked to this issuer. Default: true unless sso is "optional". */
  enforced?: boolean;
  /** amr or acr values that count as multi-factor. Default ["mfa"]. */
  mfaValues?: readonly string[];
  /** amr or acr values that count as phishing-resistant (D3). Default ["phr", "phrh"]. */
  phishingResistantValues?: readonly string[];
  algorithms?: readonly string[];
}
export interface IdentityProvider { readonly issuer: string; readonly clientId: string; readonly enforced: boolean;
  readonly mfaValues: readonly string[]; readonly phishingResistantValues: readonly string[]; readonly algorithms: readonly string[] }
export interface AuthPolicyInput {
  routes: readonly RouteInput[];
  /** D1. Default "data-readers": staff, and any account holding a 07 role. */
  mfaScope?: "staff" | "data-readers" | "all";
  /** D2. Default ["passkey", "totp", "sms"]. Email is refused. */
  secondFactors?: readonly ("passkey" | "totp" | "sms")[];
  /** D3. Default "required" for privileged 07 roles. */
  adminFactor?: "required" | "offered";
  /** D4. Default "enforced". */
  sso?: "optional" | "enforced" | "sso-only";
  /** D5. Only "link-only". */
  firstSsoSignIn?: "link-only";
  /** D6. Default "both". */
  recovery?: "codes" | "support" | "both";
  /** D7. Default DEFAULT_STEP_UP. */
  stepUp?: { actions?: readonly string[]; minutes?: number };
  /** D8. Only "never". */
  rememberDevice?: "never";
  identityProviders?: Record<string, IdentityProviderInput>;
}
export interface AuthPolicy {
  readonly mfaScope: "staff" | "data-readers" | "all";
  readonly secondFactors: readonly ("passkey" | "totp" | "sms")[];
  readonly adminFactor: "required" | "offered";
  readonly sso: "optional" | "enforced" | "sso-only";
  readonly firstSsoSignIn: "link-only";
  readonly recovery: "codes" | "support" | "both";
  readonly rememberDevice: "never";
  readonly stepUp: Readonly<{ actions: readonly string[]; minutes: number }>;
  readonly routes: readonly Route[];
  route(ref: RouteRef): Route | null;
  provider(issuer: string): IdentityProvider | null;
  /** R01: the routes a code search found that the inventory does not list. */
  checkRoutes(found: readonly RouteRef[]): { unlisted: string[] };
}
export declare function loadAuthPolicy(def: AuthPolicyInput): AuthPolicy;

// ---- Adapter ----------------------------------------------------------------------------------------------------

export interface FactorRow {
  factorId: string;
  accountId: string;
  kind: FactorKind;
  status: "pending" | "active" | "revoked";
  /** Kind-specific: TOTP `secret` (sealed `v1:`) and `lastStep`; recovery `codes` (SHA-256, null once used); passkey `credentialId`, `publicKey`, `counter`. */
  data: Record<string, unknown>;
  createdAt: number;
  updatedAt: number;
}
export interface TokenRow {
  /** `ch:` challenge, `su:` step-up mark, `rs:` reset link, `it:` seen ID token; the token itself is never stored. */
  key: string;
  kind: "challenge" | "step-up" | "reset" | "id-token";
  accountId: string | null;
  expiresAt: number;
  usedAt: number | null;
  data: Record<string, unknown>;
}
export interface LinkRow { issuer: string; subject: string; accountId: string; createdAt: number }
/** Storage. Every method but `transaction` runs inside `transaction(work)` and takes its `tx`. */
export interface MfaAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  factorsFor(tx: Tx, accountId: string): Promise<FactorRow[]> | FactorRow[];
  putFactor(tx: Tx, row: FactorRow): Promise<unknown> | unknown;
  token(tx: Tx, key: string): Promise<TokenRow | null> | TokenRow | null;
  putToken(tx: Tx, row: TokenRow): Promise<unknown> | unknown;
  deleteExpired(tx: Tx, nowMs: number): Promise<number> | number;
  link(tx: Tx, issuer: string, subject: string): Promise<LinkRow | null> | LinkRow | null;
  linksFor(tx: Tx, accountId: string): Promise<LinkRow[]> | LinkRow[];
  /** false when the issuer+subject is already linked. */
  putLink(tx: Tx, row: LinkRow): Promise<boolean> | boolean;
}
export interface MemoryMfaAdapter extends MfaAdapter<object> {
  _factors(): FactorRow[];
  _tokens(): TokenRow[];
  _links(): LinkRow[];
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryMfaAdapter;

// ---- Bindings ---------------------------------------------------------------------------------------------------

/** `auditContext.fromRequest(req, { publicRoute })` (13) fits. */
export interface MfaContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId: string | null;
  readonly sourceAddress?: string | null;
  /** The request's User-Agent header, passed to 14's records (13 encodes and cuts it). */
  readonly userAgent?: string;
}
/** 09's `sessionGuard.check(...)` result (or `sessionStore.create(...)`) fits. */
export interface SessionRef { readonly sessionRef: string; readonly actorId: string; readonly actorType: Tier }
/** What 09 returns from `create`; read here: sessionId, sessionRef, actorId, actorType, cookie. */
export interface CreatedSessionLike extends SessionRef { sessionId: string; cookie: string }
/** 09's `sessionStore` fits as it is. */
export interface MfaSessionStore<S extends CreatedSessionLike = CreatedSessionLike> {
  create(actor: { actorId: string; actorType: Tier }, ctx?: MfaContext,
    options?: { onCreated?: (tx: any, session: Readonly<S>) => Promise<unknown> | unknown }): Promise<S>;
  terminateAllFor(actorId: string, options?: { reason?: "account-change" | "idp-logout" | "admin" | "user"; exceptSessionRef?: string; ctx?: MfaContext }): Promise<unknown>;
}
/** 14's `createAttemptRecorder(...)` result fits as it is. */
export interface AttemptRecorderLike {
  record(ctx: MfaContext & { requestId: string | null }, attempt: {
    flow: "signin" | "sso" | "mfa" | "stepup" | "recovery"; outcome: "success" | "failure" | "denied";
    category?: "bad_credential" | "bad_otp" | "expired_otp" | "bad_second_factor" | "reset_refused" | "sso_failed" | "forbidden" | "rate_limited" | "identity_unverified";
    channel: string; identifierHash?: string; accountId?: string | null; priorFailures?: number | null; actorType?: "user" | "staff";
    /** From `ctx.userAgent`, on success and failure records alike. */
    userAgent?: string;
  }, options?: { tx?: unknown }): Promise<unknown>;
}
/** The events this utility writes itself; 13's recorder with its defaults fits. */
export interface MfaAuditEvent {
  eventType: "auth.factor.change" | "auth.recovery" | "auth.password.change" | "auth.link";
  outcome: "success" | "failure";
  actorId: string;
  actorType: ActorType;
  subjectId: string;
  resourceType: "mfa-factor" | "account" | "identity-link";
  resourceId: string | null;
  purposeId: string;
  requestId: string | null;
  sourceAddress: string | null;
  failureCategory?: "identity_unverified";
}
export interface AuditWriter {
  write(event: MfaAuditEvent): Promise<unknown>;
  write(tx: any, event: MfaAuditEvent): Promise<unknown>;
}
/** 07's guard fits: `require` for mfa:revoke, mfa:reset, mfa:link; `catalogue.role(id).privileged` for D1 and D3. */
export interface MfaAuthorizationGuard {
  readonly catalogue: { role(id: string): { readonly privileged: boolean } | null };
  require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string | null,
    ctx?: { requestId?: string; sourceAddress?: string | null }): Promise<unknown>;
}
/** 07's role store fits: read live on every decision (R02). */
export interface RoleReader { rolesFor(actorId: string): Promise<{ actorType: ActorType; roles: string[] } | null> }
export interface SecretReader { read(name: string): Promise<string | Uint8Array> }
export interface Notifier {
  send(subjectId: string, templateId: string, data: Record<string, unknown>, options?: { channels?: string[] }): Promise<unknown> | unknown;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** Host: the breached-password list (a local list or a k-anonymity range API) and where the hash is kept. */
export interface CredentialStore {
  /** true when listed. A throw is an outage: the change is refused with 503 (R09). */
  isBreached(password: string): Promise<boolean>;
  setPasswordHash(accountId: string, hash: string): Promise<unknown>;
  /**
   * The stored password hash (`hashPassword` output), or null. Needed for the password step-up of accounts with no
   * second factor (identityVerifier `{ method: "password" }`, `changePassword` with `currentPassword`); without it
   * those are refused (409 `password_check_unavailable`). A throw is an outage: 503.
   */
  passwordHash?(accountId: string): Promise<string | null>;
}
/** conventions.md: `identityVerifier.verify({ subjectId, strength, proof?, session? })`. */
export interface IdentityVerifier {
  verify(input: { subjectId: string; strength: string; proof?: unknown; session?: unknown }): Promise<{ verified: boolean; subjectId?: string; method?: string; ref?: string; assurance?: "single" | "multi" }>;
}
/** Host binding over a WebAuthn library (e.g. @simplewebauthn/server). This utility re-checks origin and RP ID. */
export interface WebauthnVerifier {
  verifyAssertion(input: { response: unknown; expectedChallenge: string; expectedOrigin: string; expectedRpId: string;
    credential: { id: string; publicKey: unknown; counter: number } }): Promise<{ verified: boolean; origin: string; rpId: string; userVerified: boolean; counter?: number }>;
  verifyRegistration(input: { response: unknown; expectedChallenge: string; expectedOrigin: string; expectedRpId: string }):
    Promise<{ verified: boolean; origin: string; rpId: string; credentialId: string; publicKey: unknown; counter?: number; userVerified?: boolean }>;
}
/** Host: the issuer's signing keys (from its discovery document, cached). A throw is 503. */
export interface IdentityProviderClient { jwks(issuer: string): Promise<{ keys: readonly JsonWebKeyLike[] }> }

export interface MfaDeps<Tx = unknown, S extends CreatedSessionLike = CreatedSessionLike> {
  adapter: MfaAdapter<Tx>;
  authPolicy: AuthPolicy;
  sessionStore: MfaSessionStore<S>;
  rateLimiter: Pick<RateLimiter, "consume"> & Partial<Pick<RateLimiter, "policy">>;
  attempts: AttemptRecorderLike;
  auditRecorder: AuditWriter;
  authorizationGuard: MfaAuthorizationGuard;
  roleStore: RoleReader;
  secretStore: SecretReader;
  notifier: Notifier;
  alertSink: AlertSink;
  clockSource: ClockSource;
  credentialStore: CredentialStore;
  identityVerifier?: IdentityVerifier;
  webauthnVerifier?: WebauthnVerifier;
  identityProviderClient?: IdentityProviderClient;
}
export interface MfaOptions {
  securityPurposeId: string;
  /** Passkeys: `https://host` and the RP ID (that host or a parent domain). */
  origin?: string;
  rpId?: string;
  totpIssuer?: string;
  /** secretStore name of the TOTP sealing key (32+ bytes). Default "mfa-seal-key". */
  sealKeyName?: string;
  /** Reset link life, 1-60 minutes. Default "TBD — owner": runs at 15 and is listed in `provisional`. */
  resetLinkMinutes?: number | `TBD${string}`;
  /** A first factor may be enrolled inside a sign-in challenge when the account has none. Default true. */
  enrolAtSignIn?: boolean;
  idFactory?: () => string;
}

// ---- Results ----------------------------------------------------------------------------------------------------

export interface Strength { kinds: FactorType[]; multiFactor: boolean; phishingResistant: boolean }
export interface SignedIn<S> { status: 200; session: S; strength: Strength }
export interface ChallengeIssued {
  status: 202;
  /** Single-use, 256 bits: send it as the pre-session value; it is not a session. */
  challenge: string;
  methods: FactorKind[];
  /** The account has no factor: enrol one with `{ challenge }` (only a passkey for D3 accounts). */
  enrolRequired: boolean;
  webauthnChallenge: string;
  expiresAt: string;
}
export type Auth = { session: SessionRef } | { challenge: string };
export interface Proof { challenge: string; method: Method; code?: string; credentialId?: string; assertion?: unknown }
export type EnrolmentStart =
  | { factorId: string; kind: "totp"; secret: string; otpauthUri: string }
  | { factorId: string; kind: "passkey"; webauthnChallenge: string; rpId: string | null; origin: string | null }
  | { factorId: string; kind: "sms" }
  | { factorId: string; kind: "recovery"; codes: string[] };

export interface Mfa<S extends CreatedSessionLike = CreatedSessionLike> {
  /** Values running provisionally ("TBD — owner"). */
  readonly provisional: readonly string[];
  afterPassword(ctx: MfaContext, input: { route: RouteRef; accountId: string; channel?: string; identifierHash?: string; priorFailures?: number }):
    Promise<SignedIn<S> | ChallengeIssued>;
  sendCode(ctx: MfaContext, input: { challenge: string }): Promise<{ sent: true }>;
  complete(ctx: MfaContext, proof: Proof): Promise<SignedIn<S>>;
  beginStepUp(session: SessionRef, ctx: MfaContext): Promise<ChallengeIssued>;
  completeStepUp(session: SessionRef, ctx: MfaContext, proof: Proof): Promise<{ fresh: true; until: string }>;
  /** Throws MfaError 401 `step_up_required` unless this session proved a second factor within D7's minutes. */
  requireStepUp(session: SessionRef, action: string): Promise<{ at: string }>;
  needsStepUp(action: string): boolean;
  /**
   * Pass to 18, 19 and 31: "step-up" is checked here (a second factor, `assurance: "multi"`; or, for an account with no
   * factor that D1 does not require one for, `{ method: "password", password }`, `assurance: "single"`); every other
   * strength goes to the host's identityVerifier.
   */
  readonly identityVerifier: IdentityVerifier;
  startEnrolment(auth: Auth, ctx: MfaContext, input: { kind: FactorKind; label?: string }): Promise<EnrolmentStart>;
  confirmEnrolment(auth: Auth, ctx: MfaContext, input: { factorId: string; code?: string; response?: unknown }):
    Promise<{ factorId: string; active: true } | ({ factorId: string; active: true } & SignedIn<S>)>;
  revokeFactor(session: SessionRef, ctx: MfaContext, input: { accountId: string; factorId: string }): Promise<{ revoked: true }>;
  supportReset(session: SessionRef, ctx: MfaContext, input: { accountId: string; proof: unknown }): Promise<{ revoked: number }>;
  /** An account with a factor needs a fresh step-up; one with none (not required by D1) passes `currentPassword`. */
  changePassword(session: SessionRef, ctx: MfaContext, input: { newPassword: string; currentPassword?: string }): Promise<{ changed: true }>;
  requestReset(ctx: MfaContext, input: { accountId: string | null }): Promise<{ status: 202 }>;
  redeemReset(ctx: MfaContext, input: { token: string; newPassword: string; channel?: string }): Promise<{ status: 200; signInRequired: true }>;
  federatedSignIn(ctx: MfaContext, input: { issuer: string; idToken: string; nonce: string }): Promise<SignedIn<S> | ChallengeIssued>;
  link(session: SessionRef, ctx: MfaContext, input: { issuer: string; idToken: string; nonce: string }): Promise<{ linked: true }>;
  preLink(session: SessionRef, ctx: MfaContext, input: { accountId: string; issuer: string; subject: string }): Promise<{ linked: true }>;
  purgeExpired(): Promise<number>;
}
export declare function createMfa<Tx = unknown, S extends CreatedSessionLike = CreatedSessionLike>(deps: MfaDeps<Tx, S>, options: MfaOptions): Mfa<S>;
