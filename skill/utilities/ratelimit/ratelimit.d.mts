// Types for ratelimit.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with ratelimit.mjs. ratelimit.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type {
  ConsumeResult, EventType, LimitField, PeekResult, Policy, PolicyInput, PolicyNumber, PolicyTable, ProvisionalEntry, RateLimitAlgorithm, RateLimiter,
} from "../shared-bindings.mjs";
/** The rateLimiter shapes are declared once in ../shared-bindings.d.mts (18, 19 and 31 take the same object). */
export type {
  ConsumeResult, EventType, LimitField, PeekResult, Policy, PolicyInput, PolicyNumber, PolicyTable, ProvisionalEntry, RateLimitAlgorithm, RateLimiter,
};

export type ActorType = "user" | "staff" | "service" | "system";

// ---- Policies -------------------------------------------------------------------------------------------------

export type PolicyName =
  | "signin" | "otp-send" | "otp-verify" | "signup" | "password-reset" | "rights-request"
  | "public-form" | "export" | "api-user" | "api-anon";
export type Algorithm = RateLimitAlgorithm;
export declare const POLICY_NAMES: readonly PolicyName[];
export declare const POLICIES: Readonly<Record<PolicyName, Readonly<PolicyInput>>>;
export declare const GUARDED_POLICIES: readonly PolicyName[];
/** Counted inside their own flow (authThrottle; 18, 19, 31): route middleware skips them (`RouteMatch.inFlow`). */
export declare const FLOW_POLICIES: readonly PolicyName[];
export declare const BOUNDS: Readonly<{
  windowSeconds: readonly [number, number];
  lockSeconds: readonly [number, number];
  codeLifetimeSeconds: readonly [number, number];
  signinLimit: readonly [number, number];
  countFactor: number;
}>;
export declare const ALERTS: Readonly<{
  provisional: "rate-limit-provisional";
  storeDown: "rate-limit-store-down";
  captchaDegraded: "captcha-degraded";
  stuffing: "credential-stuffing";
  auditFailed: "rate-limit-audit-failed";
  noticeFailed: "account-notice-failed";
  captchaNotBound: "captcha-not-bound";
  policyStoreFailed: "rate-limit-policy-store-failed";
}>;
/** Resolve TBD values to provisional numbers and check every number against BOUNDS. Throws on a bad table. */
export declare function resolvePolicies(input?: Partial<Record<string, PolicyInput>>): { table: PolicyTable; provisional: ProvisionalEntry[] };

// ---- Errors and replies ---------------------------------------------------------------------------------------

export declare class RateLimitError extends Error {
  constructor(status: number, code: string, message: string, retryAfterSeconds?: number);
  status: number;
  code: string;
  retryAfterSeconds?: number;
}
export interface HttpReply<B = { error: string; message: string }> {
  status: number;
  headers: Record<string, string>;
  body: B;
}
export interface TooManyBody { error: "too_many_requests"; message: string; retryAfterSeconds: number; retryAt?: string }
/** The 429 reply: `Retry-After` is the true remaining wait, `Cache-Control: no-store`. */
export declare function tooManyRequests(retryAfterSeconds: number, now?: Date): HttpReply<TooManyBody> & { status: 429 };
/** A thrown 429 (any utility's, with `retryAfterSeconds`) becomes the R17 reply; pass `now` for `retryAt`. */
export declare function toHttp(error: unknown, now?: Date): HttpReply<{ error: string; message: string; retryAfterSeconds?: number; retryAt?: string }>;

// ---- Addresses and routes -------------------------------------------------------------------------------------

export declare function canonicalAddress(value: unknown): string | null;
/** An IPv4 address as it is, an IPv6 address as its /64 (`2001:db8:1:2::/64`), or null. */
export declare function addressBucket(value: unknown): string | null;

/** The `clientAddressResolver` binding (owner 12). Fits 13's `createAuditContext({ clientAddressResolver })`. */
export interface ClientAddressResolver<Req = any> {
  resolve(req: Req): string | null;
  bucket(req: Req): string | null;
}
export declare function createClientAddressResolver<Req = any>(options?: {
  /** CIDR ranges (or single addresses) of your own proxies and load balancers. */
  trustedProxies?: readonly string[];
  /** Lowercase header name. Default "x-forwarded-for". */
  header?: string;
  /** Default `req.socket.remoteAddress`. */
  peerOf?: (req: Req) => string | null | undefined;
}): ClientAddressResolver<Req>;

export declare function normalisePath(path: unknown, options?: { caseSensitive?: boolean }): string;

export interface RouteDefinition {
  method: string;
  path: string;
  /** One policy, or one for signed-in callers and one for signed-out callers (both count as listed, T01). */
  policy: string | { signedIn: string; signedOut: string };
  /** The base event a refusal here is recorded under (14's `recordRefusal`). Default `eventTypeFor(method)`. */
  eventType?: EventType;
  /** Default "endpoint". */
  resourceType?: string;
}
/**
 * `inFlow`: the policy is counted inside its flow, so route middleware calls `next()` without `consume`.
 * `eventType` and `resourceType`: pass them to 14's `attempts.recordRefusal` when this route refuses with 429.
 */
export interface RouteMatch { policy: string; key: string; inFlow: boolean; eventType: EventType; resourceType: string }
/** The default refusal event of a route: `data.read` for GET and HEAD, otherwise `data.update`. */
export declare function eventTypeFor(method: string): "data.read" | "data.update";
export interface RouteTable {
  /** `subjectId` from the server session; `clientId` only after the host validated the API key. */
  match(req: { method?: string; path?: string; url?: string }, who?: { subjectId?: string | null; clientId?: string | null }): RouteMatch;
  policies(): string[];
}
export declare function createRouteTable(
  routes: readonly RouteDefinition[],
  options: { clientAddressResolver: Pick<ClientAddressResolver, "bucket">; policies?: Record<string, PolicyInput>; caseSensitive?: boolean },
): RouteTable;

// ---- Counter store --------------------------------------------------------------------------------------------

/** One JSON value per key. `Tx` is your driver's transaction type; every read and write takes the open one. */
export interface CounterStore<Tx = unknown> {
  transaction<T>(fn: (tx: Tx) => Promise<T>): Promise<T>;
  get(tx: Tx, key: string): Promise<unknown | null> | unknown | null;
  put(tx: Tx, key: string, state: unknown, expiresAtMs: number): Promise<void> | void;
  delete(tx: Tx, key: string): Promise<void> | void;
}
export interface MemoryStore extends CounterStore<object> {
  _setDown(value: boolean): void;
  _setDelay(ms: number): void;
}
export declare function createMemoryStore(): MemoryStore;

// ---- Bindings -------------------------------------------------------------------------------------------------

export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
export type ActorRef = string | { id: string; type?: ActorType };
export interface RequestContext { requestId?: string; sourceAddress?: string | null }
/** The `authorizationGuard` binding (07). `createAuthorizationGuard(...)` fits as it is. */
export interface AuthorizationGuard {
  require(actor: ActorRef, permission: string, subjectId?: string | null, ctx?: RequestContext): Promise<{ actorId: string; actorType: ActorType }>;
}
/** The events this utility writes. Every field is one auditRecorder (13) accepts, so its recorder fits AuditWriter. */
export interface RateLimitAuditEvent {
  eventType: "auth.lock" | "auth.unlock" | "config.change";
  outcome: "success";
  actorId: string;
  actorType: ActorType;
  subjectId?: string | null;
  resourceType: "account" | "rate-limit";
  resourceId?: string | null;
  purposeId: string;
  identifierHash?: string;
  priorFailures?: number;
  changedFields?: string[];
  requestId?: string | null;
  sourceAddress?: string | null;
}
export interface AuditWriter<Tx = unknown, E = RateLimitAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}
/** 14's `identifierHasher`: NFKC, trim, lowercase, then a keyed HMAC. */
export interface IdentifierHasher { hash(typedIdentifier: string): Promise<string> | string }
/** 29's `captchaVerifier`. Return false for a failed check; THROW when the provider cannot be reached (D7). */
export interface CaptchaVerifier { verify(token: string, action: string, ip?: string): Promise<boolean> | boolean }
export interface Notifier { send(subjectId: string, templateId: string, data: Record<string, unknown>, options?: { channels?: string[] }): unknown }
/**
 * Where `configure` changes are kept, so every instance runs them (R25). `load()` once at start: per policy, the
 * saved values (only existing numeric fields are read, each checked against BOUNDS). `save` after the config.change record.
 */
export interface PolicyStore {
  load(): Promise<Record<string, Partial<Record<LimitField, number>>> | null | undefined> | Record<string, Partial<Record<LimitField, number>>> | null | undefined;
  save(policyName: string, policy: Policy): Promise<unknown> | unknown;
}

// ---- rateLimiter ----------------------------------------------------------------------------------------------

export declare function createRateLimiter<Tx = any>(
  deps: {
    store: CounterStore<Tx>;
    clockSource: ClockSource;
    alertSink: AlertSink;
    authorizationGuard?: AuthorizationGuard;
    auditRecorder?: AuditWriter<any>;
    /** Without one, a `configure` change lasts only for this running instance. */
    policyStore?: PolicyStore;
  },
  options?: {
    policies?: Partial<Record<string, PolicyInput>>;
    /** D4. Default "guarded-closed": closed for signin, OTP, reset and export; open with an alert elsewhere. */
    storeFailure?: "guarded-closed" | "closed" | "open";
    /** Bounded wait for one store call. Default 250. */
    storeTimeoutMs?: number;
    /** purposeRegister id for config.change records. Required for `configure`. */
    securityPurposeId?: string;
    /** Default "rate-limit:configure". */
    configurePermission?: string;
  },
): RateLimiter;

// ---- Sign-in, OTP and CAPTCHA flows ---------------------------------------------------------------------------

/** The sign-in categories, all in 14's FAILURE_CATEGORIES list. */
export type FailureCategory = "bad_credential" | "unknown_account" | "account_locked" | "captcha_required" | "rate_limited";
export interface SigninFailedBody { error: "sign_in_failed"; message: string; captchaRequired: boolean }
/**
 * Send `status`, `headers` (every variant has them, possibly `{}`) and `body` only. `failureCategory`, `accountId`,
 * `priorFailures` and `identifierHash` are for 14's `attempts.record` and never go in the reply: `accountId` on a
 * failure is the account `verify()` named (null when there is none, or when the attempt was refused: locked, CAPTCHA,
 * address); `priorFailures` on a success is the identifier's failure count just before it (R03 of 14);
 * `identifierHash` is the hash 12 counted on, so 14 need not hash again (inside a transaction it must not).
 */
export type SigninResult =
  | { status: 200; headers: Record<string, string>; body?: undefined; accountId: string; priorFailures: number; identifierHash: string }
  | { status: 401; headers: Record<string, string>; body: SigninFailedBody; failureCategory: FailureCategory; accountId: string | null; identifierHash: string }
  | (HttpReply<TooManyBody> & { status: 429; failureCategory: "rate_limited"; accountId: null; identifierHash: string });
export interface CaptchaRequiredBody { error: "captcha_required"; message: string; captchaRequired: true }
export type GateResult =
  | { allowed: true; headers: Record<string, string>; degraded?: boolean }
  | { allowed: false; status: number; headers: Record<string, string>; body: CaptchaRequiredBody }
  | ({ allowed: false } & HttpReply<TooManyBody>);
/** `checked: false`: counted, and the code is still to be checked (31's `requestRegister.verify`). */
export type OtpVerifyResult =
  | { ok: true; checked: boolean; headers: Record<string, string>; identifierHash: string }
  | { ok: false; status: 401; headers: Record<string, string>; body: { error: "code_invalid"; message: string };
      failureCategory: "bad_otp" | "expired_otp"; identifierHash: string };

export interface AuthThrottle<Req = any> {
  /** `verify()` checks the credentials with the same timing for unknown identifiers. */
  signin(req: Req, input: { identifier: string; captchaToken?: string }, verify: () => Promise<{ ok: boolean; accountId: string | null }>,
    ctx?: RequestContext): Promise<SigninResult>;
  unlock(actor: ActorRef, identifier: string, accountId: string, ctx?: RequestContext): Promise<void>;
  gate(req: Req, policyName: string, input?: { captchaToken?: string; failureStatus?: number }): Promise<GateResult>;
  otpSend(req: Req, input: { identifier: string; captchaToken?: string }): Promise<GateResult>;
  /**
   * With `check`, 12 compares the code (`issuedAt` required). Without it (31: `identityVerifier` checks the code), 12
   * counts per identifier and per `codeRef`, and `{ ok: true, checked: false }` means "now run the check".
   */
  otpVerify(req: Req, input: { identifier: string; issuedAt?: string | Date; codeRef?: string }, check?: () => Promise<boolean>): Promise<OtpVerifyResult>;
  /** True while no CAPTCHA provider is bound (`captcha: "none"`). */
  readonly provisional: boolean;
}
export interface AuthThrottleDeps<Req = any> {
  rateLimiter: RateLimiter;
  clientAddressResolver: ClientAddressResolver<Req>;
  identifierHasher: IdentifierHasher;
  captchaVerifier: CaptchaVerifier;
  notifier: Notifier;
  auditRecorder: AuditWriter<any>;
  alertSink: AlertSink;
  clockSource: ClockSource;
  /** Needed for `unlock`. */
  authorizationGuard?: AuthorizationGuard;
}
export interface AuthThrottleOptions {
  securityPurposeId: string;
  /** Default "rate-limiter". */
  serviceActorId?: string;
  /** D7. Default "closed". */
  captchaDown?: "closed" | "degraded";
  /** Default "account:unlock". */
  unlockPermission?: string;
  /** Default "bound". "none": no provider yet (pass `captchaVerifier: null`): provisional, D7 degraded limits, alerted. */
  captcha?: "bound";
}
export declare function createAuthThrottle<Req = any>(deps: AuthThrottleDeps<Req>, options: AuthThrottleOptions): AuthThrottle<Req>;
/** No CAPTCHA provider bound yet (29's `createCaptchaVerifier` not wired): the CAPTCHA steps are skipped and the D7 degraded limits apply. */
export declare function createAuthThrottle<Req = any>(
  deps: Omit<AuthThrottleDeps<Req>, "captchaVerifier"> & { captchaVerifier: null },
  options: Omit<AuthThrottleOptions, "captcha"> & { captcha: "none" },
): AuthThrottle<Req>;

// ---- GraphQL and resource caps --------------------------------------------------------------------------------

/** The parts of a graphql-js AST this reads; `parse(query)` output fits. */
export interface GqlSelectionSet { readonly selections: readonly GqlSelection[] }
export interface GqlSelection {
  readonly kind: string;
  readonly name?: { readonly value: string };
  readonly alias?: { readonly value: string };
  readonly selectionSet?: GqlSelectionSet;
}
export interface GqlDocument {
  readonly definitions: readonly { readonly kind: string; readonly name?: { readonly value: string }; readonly selectionSet?: GqlSelectionSet }[];
}
export declare function inspectGraphql(
  documents: GqlDocument | readonly GqlDocument[],
  options: { guardedFields: Record<string, string>; maxDepth: number; maxFields: number },
): { attempts: { policy: string; field: string; alias: string | null }[]; depth: number; fields: number };
export declare function clampPageSize(requested: unknown, max: number): number;
