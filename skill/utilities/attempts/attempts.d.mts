// Types for attempts.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with attempts.mjs. attempts.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

import type { EventType } from "../shared-bindings.mjs";
/** The closed eventType list (conventions.md, owner 13), declared once in ../shared-bindings.d.mts. */
export type { EventType };
export type ActorType = "user" | "staff" | "service" | "system";
export type Flow = "signin" | "sso" | "mfa" | "stepup" | "recovery" | "refresh" | "identity-check";
/** The fixed list (owner 14). 12's sign-in `failureCategory` is always one of these. */
export type FailureCategory =
  | "bad_credential" | "unknown_account" | "account_locked" | "captcha_required" | "bad_otp" | "expired_otp" | "bad_second_factor"
  | "reset_refused" | "token_refused" | "sso_failed" | "forbidden" | "rate_limited" | "write_failed" | "invalid_input"
  | "identity_unverified";
export type RefusalCategory = "rate_limited" | "invalid_input";
export type Scope = "identity" | "identity+refusals" | "all";
export type Successes = "all" | "after-failures";
export type IdentifierMode = "hash" | "none";
export type WriteFailureMode = "open" | "closed";
export type WriteStatus = "written" | "buffered" | "lost";

export declare const FLOWS: Readonly<{
  signin: "auth.signin"; sso: "auth.signin"; mfa: "auth.mfa"; stepup: "auth.stepup"; recovery: "auth.recovery"; refresh: "token.refresh";
  "identity-check": "request.update";
}>;
export declare const FAILURE_CATEGORIES: readonly FailureCategory[];
export declare const REFUSAL_CATEGORIES: readonly RefusalCategory[];
export declare const SCOPES: readonly Scope[];
export declare const SUCCESSES: readonly Successes[];
export declare const IDENTIFIER_MODES: readonly IdentifierMode[];
export declare const WRITE_FAILURE_MODES: readonly WriteFailureMode[];
export declare const DEFAULT_CHANNELS: readonly string[];
export declare const LIMITS: Readonly<{ identifier: number; userAgent: number; minKeyBytes: number }>;
/** The outcome a category is recorded with: `denied` for account_locked, rate_limited, captcha_required; else `failure`. */
export declare function outcomeFor(category: "account_locked" | "rate_limited" | "captcha_required"): "denied";
export declare function outcomeFor(category: FailureCategory): "failure" | "denied";

export declare class AttemptError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

export declare function cutBytes(value: unknown, maxBytes: number): string;
export declare function normaliseIdentifier(typed: unknown): string;
export declare function keyBytes(key: unknown): number;

/** The `identifierHasher` binding (owner 14; 08 and 12 use it). Pass the same object to 12's `createAuthThrottle`. */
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
  rightsRequestId?: string;
}

/**
 * Buffer for events the store refused (D4). Never used inside a transaction. Events hold ids and the identifier's
 * hash only, never a typed identifier. R13 "without loss" needs `durable: true`: a spool that survives a restart,
 * outside the database that is down (README, "Event buffer"). Anything else makes the recorder provisional.
 */
export interface EventBuffer {
  readonly durable?: boolean;
  push(event: AttemptEvent): unknown;
  peek(): AttemptEvent | undefined | Promise<AttemptEvent | undefined>;
  shift(): unknown;
  size(): number | Promise<number>;
}
/** Tests only: `durable: false`, so a recorder on it alerts `attempt-buffer-not-durable` and is provisional. */
export declare function createMemoryEventBuffer(): EventBuffer & { readonly durable: false; size(): number; peek(): AttemptEvent | undefined };

/** `createAuditRecorder(...)` (13) fits as it is. `write(tx, event)` is used only when `record` gets a `tx`. */
export interface AuditWriter {
  write(event: AttemptEvent): Promise<unknown>;
  write(tx: any, event: AttemptEvent): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface RedactionFilter { text(s: string): string }
/** `auditContext.fromRequest(req, { publicRoute })` or `.forJob(...)` (13) fits as it is. */
export interface AttemptContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId: string | null;
  readonly sourceAddress?: string | null;
}

export interface AttemptInput {
  flow: Flow;
  /** For a failure or denial: `outcomeFor(category)`; any other is refused. */
  outcome: "success" | "failure" | "denied";
  /** Required for failure and denied, absent on success. Chosen in code, never from an error message. */
  category?: FailureCategory;
  channel: string;
  /** The typed identifier. Hashed, never stored (D3). Not with `tx`: pass `identifierHash` instead. */
  identifier?: string | null;
  /** 12's result `identifierHash` (the hash it counted on), instead of hashing `identifier` again. */
  identifierHash?: string;
  /** `identity-check`: the 31 row the check serves. */
  rightsRequestId?: string | null;
  /** Only when the account exists (12's result carries it). */
  accountId?: string | null;
  userAgent?: string | null;
  /** On a success: 12's `signin` result `priorFailures` (R03). */
  priorFailures?: number | null;
  /** On a success: the account's type. Default "user". */
  actorType?: "user" | "staff";
}
export interface RecordResult {
  status: WriteStatus | "skipped";
  /** The hash 12 counts on (undefined when no identifier was typed, or the key could not be read). */
  identifierHash?: string;
}

export interface AttemptRecorder {
  /**
   * With `tx` (09's `sessionStore.create(..., { onCreated: (tx) => ... })`), the success is written inside that
   * transaction through `auditRecorder.write(tx, event)`: a failed write throws (13 D2), so there is no session
   * without its record. Without `tx`, a store outage follows D4.
   */
  record(ctx: AttemptContext, attempt: AttemptInput, options?: { tx?: unknown }): Promise<RecordResult>;
  recordRefusal(ctx: AttemptContext, input: {
    eventType: EventType; resourceType: string; resourceId?: string | null; subjectId?: string | null; category: RefusalCategory;
  }): Promise<{ status: WriteStatus | "skipped" }>;
  replay(): Promise<{ written: number; pending: number }>;
  pending(): number | Promise<number>;
  /** True unless the bound eventBuffer declares `durable: true` (alerted at start: `attempt-buffer-not-durable`). */
  readonly provisional: boolean;
}

export declare function createAttemptRecorder(
  deps: {
    auditRecorder: AuditWriter;
    identifierHasher: IdentifierHasher;
    alertSink: AlertSink;
    eventBuffer?: EventBuffer;
    redactionFilter?: RedactionFilter;
  },
  options: {
    purposeId: string;
    scope?: Scope;
    successes?: Successes;
    identifiers?: IdentifierMode;
    onWriteFailure?: WriteFailureMode;
    maxBuffer?: number;
    channels?: readonly string[];
    /** The actor of a signed-out `identity-check` failure: 31's serviceActorId. Default "rights-desk". */
    deskActorId?: string;
  },
): AttemptRecorder;
