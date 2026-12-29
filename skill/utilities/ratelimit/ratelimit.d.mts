// Types for ratelimit.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with ratelimit.mjs. ratelimit.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

export type ActorType = "user" | "staff" | "service" | "system";

// ---- Policies -------------------------------------------------------------------------------------------------

export type PolicyName =
  | "signin" | "otp-send" | "otp-verify" | "signup" | "password-reset" | "rights-request"
  | "public-form" | "export" | "api-user" | "api-anon";
export type Algorithm = "sliding-window" | "token-bucket";
/** A number, or a `"TBD — owner"` string while the team has not decided (the limiter then runs provisional). */
export type PolicyNumber = number | `TBD${string}`;

/** One policy as configured. Counts are per key within `windowSeconds`. */
export interface PolicyInput {
  algorithm?: Algorithm;
  limit?: PolicyNumber;
  windowSeconds?: number;
  /** signin: how long a lock lasts. */
  lockSeconds?: number;
  /** signin: failures for one identifier after which CAPTCHA is required. */
  captchaAfter?: number;
  /** signin and otp-send: the per-address (or IPv6 /64) limit. */
  addressLimit?: PolicyNumber;
  /** signin: distinct identifiers failing from one address that count as credential stuffing. */
  stuffingIdentifiers?: number;
  /** otp-verify: lifetime of one code. */
  codeLifetimeSeconds?: number;
  /** export: how many may run at once per key. */
  concurrent?: number;
  captcha?: "always" | "after" | "never";
  /** What the policy counts, for the route inventory. */
  key?: string;
  /** A non-standard policy is an exemption: it names who uses it and why, and keeps its own limit. */
  exemption?: { caller: string; reason: string };
}
/** A resolved policy: every TBD replaced by its provisional number. */
export interface Policy extends PolicyInput {
  readonly algorithm: Algorithm;
  readonly limit: number;
  readonly windowSeconds: number;
  readonly addressLimit?: number;
}
export type PolicyTable = Record<string, Policy>;
export interface ProvisionalEntry { policy: string; field: string; value: number; from: "api-anon" | "api-user" }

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
export declare function toHttp(error: unknown): HttpReply<{ error: string; message: string; retryAfterSeconds?: number; retryAt?: string }>;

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

export interface RouteDefinition { method: string; path: string; policy: string }
/** `inFlow`: the policy is counted inside its flow, so route middleware calls `next()` without `consume`. */
export interface RouteMatch { policy: string; key: string; inFlow: boolean }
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

// ---- rateLimiter ----------------------------------------------------------------------------------------------

/** The shared contract of conventions.md (18, 19 and 31 call it). */
export interface ConsumeResult { allowed: boolean; retryAfterSeconds?: number }
export interface PeekResult { count: number; distinct: number; retryAfterSeconds: number; lockedForSeconds: number }

/** The `rateLimiter` binding (owner 12). `consume(policyName, key)` is the call every other control uses. */
export interface RateLimiter {
  consume(policyName: string, key: string, options?: { limit?: number; cost?: number }): Promise<ConsumeResult>;
  record(policyName: string, key: string, options?: { member?: string | null }): Promise<{ count: number; distinct: number }>;
  peek(policyName: string, key: string, options?: { limit?: number }): Promise<PeekResult>;
  reset(policyName: string, key: string): Promise<void>;
  lock(policyName: string, key: string, seconds?: number): Promise<{ lockedUntil: string } | undefined>;
  unlock(policyName: string, key: string): Promise<void>;
  acquire(policyName: string, key: string, options?: { leaseSeconds?: number }): Promise<{ acquired: boolean; release(): Promise<void> }>;
  /** Authorised staff only; checked against BOUNDS; logged as config.change. Persist the result in your configuration. */
  configure(actor: ActorRef, policyName: string, changes: Partial<Record<"limit" | "windowSeconds" | "lockSeconds" | "captchaAfter"
    | "addressLimit" | "stuffingIdentifiers" | "codeLifetimeSeconds" | "concurrent", number>>, ctx?: RequestContext): Promise<Policy>;
  policy(name: string): Policy;
  policies(): PolicyTable;
  /** Policy values running on a provisional number because the control has no default (`"TBD — owner"`). */
  readonly provisional: ProvisionalEntry[];
}
export declare function createRateLimiter<Tx = any>(
  deps: {
    store: CounterStore<Tx>;
    clockSource: ClockSource;
    alertSink: AlertSink;
    authorizationGuard?: AuthorizationGuard;
    auditRecorder?: AuditWriter<any>;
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

export type FailureCategory = "bad_credential" | "unknown_account" | "account_locked" | "captcha_required" | "rate_limited";
export interface SigninFailedBody { error: "sign_in_failed"; message: string; captchaRequired: boolean }
/** Send `status`, `headers` and `body`; `failureCategory` is for 14's record only, never for the reply. */
export type SigninResult =
  | { status: 200; accountId: string }
  | { status: 401; body: SigninFailedBody; failureCategory: FailureCategory }
  | (HttpReply<TooManyBody> & { status: 429; failureCategory: "rate_limited" });
export interface CaptchaRequiredBody { error: "captcha_required"; message: string; captchaRequired: true }
export type GateResult =
  | { allowed: true; degraded?: boolean }
  | { allowed: false; status: number; body: CaptchaRequiredBody }
  | ({ allowed: false } & HttpReply<TooManyBody>);
export type OtpVerifyResult =
  | { ok: true }
  | { ok: false; status: 401; body: { error: "code_invalid"; message: string }; failureCategory: "bad_otp" | "expired_otp" };

export interface AuthThrottle<Req = any> {
  /** `verify()` checks the credentials with the same timing for unknown identifiers. */
  signin(req: Req, input: { identifier: string; captchaToken?: string }, verify: () => Promise<{ ok: boolean; accountId: string | null }>,
    ctx?: RequestContext): Promise<SigninResult>;
  unlock(actor: ActorRef, identifier: string, accountId: string, ctx?: RequestContext): Promise<void>;
  gate(req: Req, policyName: string, input?: { captchaToken?: string; failureStatus?: number }): Promise<GateResult>;
  otpSend(req: Req, input: { identifier: string; captchaToken?: string }): Promise<GateResult>;
  otpVerify(req: Req, input: { identifier: string; issuedAt: string | Date }, check: () => Promise<boolean>): Promise<OtpVerifyResult>;
}
export declare function createAuthThrottle<Req = any>(
  deps: {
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
  },
  options: {
    securityPurposeId: string;
    /** Default "rate-limiter". */
    serviceActorId?: string;
    /** D7. Default "closed". */
    captchaDown?: "closed" | "degraded";
    /** Default "account:unlock". */
    unlockPermission?: string;
  },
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
