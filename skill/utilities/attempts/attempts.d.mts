// Types for attempts.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with attempts.mjs. attempts.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

/** The closed eventType list (conventions.md, owner 13). A refusal is recorded under its route's type. */
export type EventType =
  | "auth.signin" | "auth.signout" | "auth.mfa" | "auth.stepup" | "auth.password.change" | "auth.recovery"
  | "auth.factor.change" | "auth.lock" | "auth.unlock" | "auth.link"
  | "session.expire" | "session.terminate" | "token.refresh" | "token.reuse" | "token.refused" | "token.revoke"
  | "authz.denied"
  | "data.create" | "data.read" | "data.list" | "data.update" | "data.delete" | "data.export" | "data.restrict"
  | "data.erase" | "data.disclose"
  | "consent.grant" | "consent.deny" | "consent.withdraw" | "notice.published" | "notice.shown" | "notice.sent"
  | "purpose.denied" | "objection.received"
  | "request.open" | "request.update" | "request.close"
  | "guardian.verify"
  | "breach.notice.sent"
  | "role.assign" | "role.revoke" | "config.change"
  | "log.pipeline.gap";
export type ActorType = "user" | "staff" | "service" | "system";
export type Flow = "signin" | "sso" | "mfa" | "stepup" | "recovery" | "refresh";
export type FailureCategory =
  | "bad_credential" | "unknown_account" | "account_locked" | "bad_otp" | "expired_otp" | "bad_second_factor"
  | "reset_refused" | "token_refused" | "sso_failed" | "forbidden" | "rate_limited" | "write_failed" | "invalid_input";
export type RefusalCategory = "rate_limited" | "invalid_input";
export type Scope = "identity" | "identity+refusals" | "all";
export type Successes = "all" | "after-failures";
export type IdentifierMode = "hash" | "none";
export type WriteFailureMode = "open" | "closed";
export type WriteStatus = "written" | "buffered" | "lost";

export declare const FLOWS: Readonly<{
  signin: "auth.signin"; sso: "auth.signin"; mfa: "auth.mfa"; stepup: "auth.stepup"; recovery: "auth.recovery"; refresh: "token.refresh";
}>;
export declare const FAILURE_CATEGORIES: readonly FailureCategory[];
export declare const REFUSAL_CATEGORIES: readonly RefusalCategory[];
export declare const SCOPES: readonly Scope[];
export declare const SUCCESSES: readonly Successes[];
export declare const IDENTIFIER_MODES: readonly IdentifierMode[];
export declare const WRITE_FAILURE_MODES: readonly WriteFailureMode[];
export declare const DEFAULT_POLICIES: Readonly<Partial<Record<Flow, string>>>;
export declare const DEFAULT_CHANNELS: readonly string[];
export declare const LIMITS: Readonly<{ identifier: number; userAgent: number; minKeyBytes: number }>;

export declare class AttemptError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

export declare function cutBytes(value: unknown, maxBytes: number): string;
export declare function normaliseIdentifier(typed: unknown): string;
export declare function keyBytes(key: unknown): number;

/** The `identifierHasher` binding (owner 14; 08 and 12 use it). */
export interface IdentifierHasher { hash(typedIdentifier: string): Promise<string> }
/** Fits `createSecretStore(...)` (26) as it is. */
export interface SecretReader { read(name: string): Promise<string | Uint8Array> }
export declare function createIdentifierHasher(deps: { secretStore: SecretReader }, options?: { keyName?: string }): IdentifierHasher;

/** The event this utility hands to `auditRecorder.write`. Every field is one 13's recorder accepts. */
export interface AttemptEvent {
  eventType: EventType;
  outcome: "success" | "failure" | "denied";
  actorId: string;
  actorType: ActorType;
  subjectId: string | null;
  resourceType: string;
  resourceId: string | null;
  purposeId: string;
  requestId: string | null;
  sourceAddress: string | null;
  failureCategory?: string;
  priorFailures?: number;
  identifierHash?: string;
  userAgent?: string;
}

/** Durable or in-memory buffer for events the store refused (D4). Never used inside a transaction. */
export interface EventBuffer {
  push(event: AttemptEvent): unknown;
  peek(): AttemptEvent | undefined | Promise<AttemptEvent | undefined>;
  shift(): unknown;
  size(): number | Promise<number>;
}
export declare function createMemoryEventBuffer(): EventBuffer & { size(): number; peek(): AttemptEvent | undefined };

/** `createAuditRecorder(...)` (13) fits as it is. */
export interface AuditWriter { write(event: AttemptEvent): Promise<unknown> }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface RedactionFilter { text(s: string): string }
/**
 * 12's `rateLimiter`: `consume` is the shared contract. `failures` (the failure count for a key in the current window)
 * is proposed for R03; without it, pass `priorFailures` on the success yourself.
 */
export interface RateLimiter {
  consume(policyName: string, key: string): Promise<{ allowed: boolean; retryAfterSeconds?: number }>;
  failures?(policyName: string, key: string): Promise<number> | number;
}
/** `auditContext.fromRequest(req, { publicRoute })` or `.forJob(...)` (13) fits as it is. */
export interface AttemptContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId: string | null;
  readonly sourceAddress?: string | null;
}

export interface AttemptInput {
  flow: Flow;
  outcome: "success" | "failure" | "denied";
  /** Required for failure and denied, absent on success. Chosen in code, never from an error message. */
  category?: FailureCategory;
  channel: string;
  /** The typed identifier. Hashed, never stored (D3). */
  identifier?: string | null;
  /** Only when the account exists. */
  accountId?: string | null;
  userAgent?: string | null;
  /** On a success, when 12 has handed you the count. */
  priorFailures?: number;
  /** On a success: the account's type. Default "user". */
  actorType?: "user" | "staff";
}
export interface RecordResult {
  status: WriteStatus | "skipped";
  /** 12 refused (or the counter was unknown): answer as 12 says (429 or the endpoint's lock response). */
  limited: boolean;
  retryAfterSeconds?: number;
  identifierHash?: string;
}

export interface AttemptRecorder {
  record(ctx: AttemptContext, attempt: AttemptInput): Promise<RecordResult>;
  recordRefusal(ctx: AttemptContext, input: {
    eventType: EventType; resourceType: string; resourceId?: string | null; subjectId?: string | null; category: RefusalCategory;
  }): Promise<{ status: WriteStatus | "skipped" }>;
  recordLock(ctx: AttemptContext, input: { accountId: string; by: "automatic" | "staff" }): Promise<{ status: WriteStatus }>;
  recordUnlock(ctx: AttemptContext, input: { accountId: string; by: "automatic" | "staff" }): Promise<{ status: WriteStatus }>;
  replay(): Promise<{ written: number; pending: number }>;
  pending(): number | Promise<number>;
}

export declare function createAttemptRecorder(
  deps: {
    auditRecorder: AuditWriter;
    identifierHasher: IdentifierHasher;
    alertSink: AlertSink;
    /** Required unless `policies` is empty (lockout off). */
    rateLimiter?: RateLimiter;
    eventBuffer?: EventBuffer;
    redactionFilter?: RedactionFilter;
  },
  options: {
    purposeId: string;
    serviceActorId?: string;
    scope?: Scope;
    successes?: Successes;
    identifiers?: IdentifierMode;
    onWriteFailure?: WriteFailureMode;
    maxBuffer?: number;
    policies?: Readonly<Partial<Record<Flow, string>>>;
    channels?: readonly string[];
  },
): AttemptRecorder;
