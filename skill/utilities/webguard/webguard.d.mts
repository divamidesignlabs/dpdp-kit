// Types for webguard.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with webguard.mjs. webguard.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

// ---- Errors ----------------------------------------------------------------------------------------------------

export interface InputProblem {
  /** A schema field name; for `unknown_field` the client-sent name (cut to 64 characters), never echoed by toHttp. */
  field: string | null;
  reason: "unknown_field" | "required" | "not_scalar" | "type" | "too_long" | "pattern" | "range" | "not_allowed"
    | "not_object" | "validator_error";
}

export declare class WebGuardError extends Error {
  constructor(status: number, code: string, message: string, details?: { problems?: InputProblem[] });
  status: number;
  code: string;
  details?: { problems?: InputProblem[] };
}

export declare const GENERIC_MESSAGES: Readonly<Record<400 | 401 | 403 | 404 | 409 | 413 | 429 | 500, string>>;

/** Error -> response for the global error handler: generic messages only; any non-4xx is a 500. */
export declare function toHttp(error: unknown): {
  status: number;
  body: { error: string; message: string; fields?: string[] };
};

// ---- Logging ---------------------------------------------------------------------------------------------------

/** `eventLogger` (conventions.md): `warn` for rejections, `error` when a CSRF denial could not be recorded. */
export interface EventLogger {
  warn(message: string, fields?: Record<string, unknown>): unknown;
  error?(message: string, fields?: Record<string, unknown>): unknown;
}

/** The actor part of a record: `auditContext.fromRequest(req)` output from 13 fits. */
export interface RequestActor {
  readonly actorId: string;
  readonly actorType: string;
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

export declare function encodeLogText(value: unknown, maxBytes?: number): string;
export declare function logRejection(deps: { eventLogger: EventLogger }, ctx: RequestActor | null | undefined, error: unknown): Promise<boolean>;

// ---- Queries ---------------------------------------------------------------------------------------------------

/** A table, column or direction minted from a fixed map; only these are inlined by `sql` / `sqlite`. */
export interface SqlIdentifier { readonly text: string }
export interface SqlQuery { readonly text: string; readonly values: readonly unknown[] }

export declare function identifier(fixedMap: Readonly<Record<string, string>>, key: unknown): SqlIdentifier;
export declare function sortClause(
  input: { sortBy?: unknown; dir?: unknown } | null | undefined,
  options: { columns: Readonly<Record<string, string>>; defaultSort: string; defaultDirection?: "ASC" | "DESC" },
): { column: SqlIdentifier; direction: SqlIdentifier };
/** PostgreSQL placeholders (`$1`). Use only as a tagged template. */
export declare function sql(strings: TemplateStringsArray, ...values: unknown[]): SqlQuery;
/** SQLite and MySQL placeholders (`?`). Use only as a tagged template. */
export declare function sqlite(strings: TemplateStringsArray, ...values: unknown[]): SqlQuery;

// ---- Input -----------------------------------------------------------------------------------------------------

export declare const BODY_LIMITS: Readonly<{ default: number; auth: number; maxDepth: number }>;

/** Node's lower-case header object, or a Fetch `Headers`. */
export type HeaderBag = Readonly<Record<string, string | string[] | undefined>> | { get(name: string): string | null };

export declare function checkContentLength(headers: HeaderBag | null | undefined, limit?: number): void;
export declare function parseJson(raw: string | Uint8Array, options?: { maxBytes?: number; maxDepth?: number }): unknown;

export type FieldRule =
  | { type: "string"; maxBytes: number; required?: boolean; pattern?: RegExp; enum?: readonly string[] }
  | { type: "integer" | "number"; required?: boolean; min?: number; max?: number; enum?: readonly number[] }
  | { type: "boolean"; required?: boolean };
export type Schema = Readonly<Record<string, FieldRule>>;

type FieldValue<R> = R extends { type: "string" } ? string : R extends { type: "integer" | "number" } ? number : boolean;
/** The validated copy: schema fields only. Optional fields that were absent are missing. */
export type Validated<S extends Schema> = { -readonly [K in keyof S]?: FieldValue<S[K]> };

export declare function validateInput<S extends Schema>(input: unknown, schema: S, options?: { strings?: boolean }): Validated<S>;

// ---- Output ----------------------------------------------------------------------------------------------------

export declare function escapeHtml(value: unknown): string;
export declare function safeUrl(value: unknown, schemes?: readonly string[]): string | null;
export declare const FORMULA_START: RegExp;
export declare function safeCell(value: unknown): string;
export declare function csvField(value: unknown): string;

/** The `htmlSanitizer` binding: wrap DOMPurify, sanitize-html or the framework's sanitiser. */
export interface HtmlSanitizer { clean(html: string): string | Promise<string> }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

export declare const SANITIZER_PROBES: readonly (readonly [string, string])[];
export declare function checkSanitizer(
  deps: { htmlSanitizer: HtmlSanitizer; alertSink: AlertSink },
  options?: { render?: (markdown: string) => string | Promise<string> },
): Promise<{ ok: true }>;

// ---- Headers ---------------------------------------------------------------------------------------------------

export type HeaderMap = Record<string, string>;

export interface SecurityHeaders {
  /** True when report-only was asked for with no end (D3): the policy is enforced and an alert was raised. */
  readonly provisional: boolean;
  readonly mode: "enforce" | "report-only";
  html(nonce: string): HeaderMap;
  json(): HeaderMap;
  download(filename: string, contentType?: string): HeaderMap;
}

export declare function newNonce(): string;
export declare function checkCsp(policy: string | null | undefined): string[];
export declare function createSecurityHeaders(
  deps: { alertSink: AlertSink; clockSource: ClockSource },
  options: { reportUri: string; frameAncestors?: string; mode?: "enforce" | "report-only"; reportOnlyUntil?: string },
): SecurityHeaders;

// ---- Origins, CORS and CSRF ------------------------------------------------------------------------------------

export interface OriginPolicy {
  allows(origin: unknown): boolean;
  cors(origin: unknown, options?: { credentials?: boolean }): HeaderMap;
}
export declare function createOriginPolicy(allowedOrigins: readonly string[]): OriginPolicy;

export declare const SAFE_METHODS: readonly ("GET" | "HEAD" | "OPTIONS")[];

/** The one event csrfGuard writes. Every field is one auditRecorder (13) accepts, so its recorder fits AuditWriter. */
export interface CsrfDenialEvent {
  eventType: "authz.denied";
  outcome: "denied";
  actorId: string;
  actorType: "user" | "staff" | "service";
  resourceType: "endpoint";
  purposeId: string;
  failureCategory: "csrf_origin" | "csrf_origin_missing" | "csrf_no_session_token" | "csrf_token_missing" | "csrf_token_mismatch";
  requestId?: string;
  sourceAddress?: string;
}
/** The `auditRecorder` binding as `createAuditRecorder` (13) returns it. csrfGuard writes outside any transaction. */
export interface AuditWriter<E = CsrfDenialEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}

/** The parts of a request csrfGuard reads: Node's `req` and most framework requests fit. */
export interface CsrfRequest {
  method?: string;
  /** Matched against `exempt` (or `url` without its query). */
  path?: string;
  url?: string;
  headers?: HeaderBag;
  body?: unknown;
}
/**
 * The server session; its token is `csrfToken`. 09's `sessionGuard.check` view fits (stored there with
 * `sessionStore.setCsrfToken`). `null` or `undefined` = no session yet: see `noSession`.
 */
export interface CsrfSession { readonly csrfToken?: string | null }
/** A signed server-to-server route that skips the CSRF check (its signature is checked by the host). */
export interface CsrfExemption { method: string; path: string; reason: string }

export interface CsrfGuard {
  readonly strategy: "synchronizer" | "origin-only";
  /** Returns the session's token, or a new one; sets it on a session object that is not frozen. */
  issue(session: CsrfSession, options?: { rotate?: boolean }): string;
  verify(request: CsrfRequest, session: CsrfSession | null | undefined, ctx: RequestActor | null | undefined): Promise<void>;
}

export declare function createCsrfGuard(
  deps: { auditRecorder: AuditWriter; eventLogger?: EventLogger },
  options: {
    allowedOrigins: readonly string[];
    /** purposeRegister id for security monitoring (07's securityPurposeId). */
    securityPurposeId: string;
    strategy?: "synchronizer" | "origin-only";
    tokenHeader?: string;
    tokenField?: string;
    /** No session yet (sign-in, sign-up): "origin" (default) checks the origin alone; "refuse" demands a token. */
    noSession?: "origin" | "refuse";
    /** Signed server-to-server routes; each is written to `eventLogger.warn` at start-up (needs eventLogger). */
    exempt?: readonly CsrfExemption[];
  },
): CsrfGuard;
