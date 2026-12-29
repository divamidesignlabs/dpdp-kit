// Types for session.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with session.mjs. session.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

export type Tier = "user" | "staff";
export type EndReason = "logout" | "idle" | "absolute" | "user" | "admin" | "account-change" | "idp-logout" | "replaced";
export type SessionEventType = "auth.signout" | "session.expire" | "session.terminate";

export declare const DEFAULT_TIMEOUTS: Readonly<{
  user: Readonly<{ idleMinutes: number; absoluteMinutes: number }>;
  staff: Readonly<{ idleMinutes: number; absoluteMinutes: number }>;
  warnBeforeSeconds: number;
}>;
export declare const MIN_WARNING_SECONDS: 20;
export declare const DEFAULT_MAX_SESSIONS: Readonly<{ user: number | null; staff: number | null }>;
export declare const SESSION_COOKIE: "__Host-sid";
export declare const SESSION_ID_BYTES: 32;
export declare const END_REASONS: readonly EndReason[];
export declare const END_HEADERS: Readonly<{ "Set-Cookie": string; "Clear-Site-Data": string; "Cache-Control": "no-store" }>;
export declare const NO_STORE_HEADERS: Readonly<{ "Cache-Control": "no-store" }>;

export declare class SessionError extends Error {
  constructor(status: number, code: string, message: string, headers?: Record<string, string>);
  status: number;
  code: string;
  /** END_HEADERS on a 401 (session ended or expired) and on a failed logout. */
  headers?: Record<string, string>;
}
export declare function toHttp(error: unknown): {
  status: number;
  body: { error: string; message: string };
  headers: Record<string, string>;
};

/** A value may be a number or a decimal string (from the environment), or "TBD — owner" (provisional, D1 default). */
export type TimeoutValue = number | string;
export interface TimeoutConfigInput {
  user?: { idleMinutes?: TimeoutValue; absoluteMinutes?: TimeoutValue };
  staff?: { idleMinutes?: TimeoutValue; absoluteMinutes?: TimeoutValue };
  warnBeforeSeconds?: TimeoutValue;
}
export interface Timeouts {
  readonly user: Readonly<{ idleMs: number; absoluteMs: number }>;
  readonly staff: Readonly<{ idleMs: number; absoluteMs: number }>;
  readonly warnBeforeMs: number;
  /** Paths of the values still "TBD — owner", running on the D1 default. Empty when every value is decided. */
  readonly provisional: readonly string[];
}
/** Throws on zero, negative, blank, fractional, non-numeric or unknown settings, and when absolute <= idle (R02). */
export declare function loadTimeoutConfig(raw?: TimeoutConfigInput): Timeouts;

export declare function newSessionId(): string;
export declare function sessionKeyOf(sessionId: string): string;
export declare function sessionCookie(sessionId: string): string;

/** One stored session. Times are epoch milliseconds. The raw session ID is never stored, only `sessionKey`. */
export interface SessionRow {
  sessionKey: string;
  sessionRef: string;
  actorId: string;
  actorType: Tier;
  createdAt: number;
  absoluteExpiresAt: number;
  lastActivityAt: number;
  endedAt: number | null;
  endReason: EndReason | null;
  /** 10's synchroniser token for this session (setCsrfToken), or null until one is issued. */
  csrfToken?: string | null;
}

/** Storage. Every method but `transaction` runs inside `transaction(work)` and takes its `tx`. */
export interface SessionAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insert(tx: Tx, row: SessionRow): Promise<unknown> | unknown;
  byKey(tx: Tx, sessionKey: string): Promise<SessionRow | null> | SessionRow | null;
  byRef(tx: Tx, sessionRef: string): Promise<SessionRow | null> | SessionRow | null;
  /** Rows of the actor with `endedAt` null (expired ones included: the utility filters them). */
  activeFor(tx: Tx, actorId: string): Promise<SessionRow[]> | SessionRow[];
  touch(tx: Tx, sessionKey: string, lastActivityAt: number): Promise<unknown> | unknown;
  /** Ends an open session; returns false when it had already ended. */
  end(tx: Tx, sessionKey: string, change: { endedAt: number; endReason: EndReason }): Promise<boolean> | boolean;
  /** Stores 10's CSRF token on an open session; returns false when it had already ended. */
  setCsrfToken(tx: Tx, sessionKey: string, csrfToken: string): Promise<boolean> | boolean;
}
export interface MemorySessionAdapter extends SessionAdapter<object> {
  _rows(): SessionRow[];
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemorySessionAdapter;

/** The events this utility writes. Every field is one auditRecorder (13) accepts with its defaults. */
export interface SessionAuditEvent {
  eventType: SessionEventType;
  outcome: "success";
  actorId: string;
  actorType: "user" | "staff" | "service";
  subjectId: string;
  resourceType: "session";
  resourceId: string;
  purposeId: string;
  requestId?: string;
  sourceAddress?: string;
  /** Why the session ended (END_REASONS): the optional audit field 13 accepts on these three events. */
  endReason: EndReason;
}
/** 13's `createAuditRecorder(...)` result fits as it is. */
export interface AuditWriter {
  write(event: SessionAuditEvent): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** 07's `createAuthorizationGuard(...)` result fits as it is. */
export interface SessionAuthorizationGuard {
  require(
    actor: { id: string; type?: "user" | "staff" | "service" | "system" },
    permission: string,
    subjectId?: string | null,
    ctx?: { requestId?: string; sourceAddress?: string | null },
  ): Promise<unknown>;
}

/** `auditContext.fromRequest(req)` (13) fits: only `requestId` and `sourceAddress` are read, plus the actor where stated. */
export interface SessionContext {
  readonly actorId?: string;
  readonly actorType?: "user" | "staff" | "service" | "system";
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

export interface SessionView {
  readonly sessionRef: string;
  readonly actorId: string;
  readonly actorType: Tier;
  /** ISO-8601 UTC. */
  readonly createdAt: string;
  readonly idleExpiresAt: string;
  readonly absoluteExpiresAt: string;
  /** When the client shows the idle warning (at least MIN_WARNING_SECONDS before idleExpiresAt). */
  readonly warnAt: string;
  /** 10's CSRF token stored with the session (`setCsrfToken`), or null: pass the view to `csrfGuard.verify(req, session)`. */
  readonly csrfToken: string | null;
  readonly headers: Readonly<{ "Cache-Control": "no-store" }>;
}
export interface CreatedSession extends SessionView {
  /** Goes only into the cookie. Never log it, never put it in a URL or script-readable storage. */
  sessionId: string;
  cookie: string;
}
export interface SessionListEntry {
  sessionRef: string;
  createdAt: string;
  lastActivityAt: string;
  absoluteExpiresAt: string;
  current: boolean;
}

export interface SessionGuard {
  check(sessionId: string | null | undefined, options?: { userInitiated?: boolean }, ctx?: SessionContext): Promise<SessionView>;
  extend(sessionId: string | null | undefined, ctx?: SessionContext): Promise<SessionView>;
}
export interface SessionStore<Tx = unknown> {
  readonly timeouts: Timeouts;
  readonly provisional: readonly string[];
  /**
   * `onCreated(tx, session)` runs inside the session's transaction, for the sign-in record (14's
   * `attempts.record(ctx, attempt, { tx })`): if it throws, no session is created. Call only `tx`-taking code there.
   */
  create(actor: { actorId: string; actorType: Tier }, ctx?: SessionContext,
    options?: { onCreated?: (tx: Tx, session: Readonly<CreatedSession>) => Promise<unknown> | unknown }): Promise<CreatedSession>;
  /** Store 10's CSRF token on the live session named by `sessionId` (401 when it has ended). */
  setCsrfToken(sessionId: string | null | undefined, csrfToken: string, ctx?: SessionContext): Promise<{ stored: true }>;
  forRefresh(sessionId: string | null | undefined, options: { lifetimeSeconds: number }, ctx?: SessionContext): Promise<SessionView & { expiresAt: string }>;
  logout(sessionId: string | null | undefined, ctx?: SessionContext): Promise<{ ended: boolean; headers: typeof END_HEADERS; redirectTo: string }>;
  list(actorId: string, options?: { currentSessionId?: string }): Promise<SessionListEntry[]>;
  endSession(ctx: SessionContext, sessionRef: string): Promise<{ ended: true }>;
  /**
   * The conventions call. 07's roleAdmin passes the admin as `ctx`, so the records name who removed the role.
   * "Log out everywhere else": `{ reason: "user", exceptSessionRef: current.sessionRef, ctx }` with ctx naming the person.
   */
  terminateAllFor(actorId: string, options?: {
    reason?: "account-change" | "idp-logout" | "admin" | "user"; exceptSessionRef?: string; ctx?: SessionContext;
  }): Promise<{ ended: number }>;
}

export interface SessionDeps<Tx = unknown> {
  adapter: SessionAdapter<Tx>;
  clockSource: ClockSource;
  alertSink: AlertSink;
  auditRecorder: AuditWriter;
  /** purposeRegister id for security monitoring (07's securityPurposeId). */
  securityPurposeId: string;
  timeoutConfig?: TimeoutConfigInput;
  authorizationGuard?: SessionAuthorizationGuard;
}
export interface SessionOptions {
  serviceActorId?: string;
  /** D4. null = unlimited. Default { user: null, staff: 1 }. */
  maxSessions?: { user?: number | null; staff?: number | null };
  /** R12: a fixed same-site path. Default "/". */
  logoutRedirect?: string;
  idFactory?: () => string;
}
export declare function createSessions<Tx = unknown>(deps: SessionDeps<Tx>, options?: SessionOptions): {
  sessionStore: SessionStore<Tx>;
  sessionGuard: SessionGuard;
};
