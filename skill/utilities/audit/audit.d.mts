// Types for audit.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with audit.mjs. audit.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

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
export type Outcome = "success" | "failure" | "denied";
export type ActorType = "user" | "staff" | "service" | "system";
export type FailurePolicy = "mixed" | "closed" | "open";
export type FilterValue = string | number | boolean | null;

export declare const EVENT_TYPES: readonly EventType[];
export declare const OUTCOMES: readonly Outcome[];
export declare const ACTOR_TYPES: readonly ActorType[];
export declare const UNATTRIBUTED: "unattributed";
/**
 * actorId for a request with no session on a public route; actorType "user"; never a success; not alerted. Allowed on
 * a failed or denied auth.signin, auth.recovery, token.refresh or sign-up data.create, and on any `denied` event whose
 * failureCategory is in ANONYMOUS_DENIAL_CATEGORIES (`rate_limited`, or `csrf_` followed by a code).
 */
export declare const ANONYMOUS: "anonymous";
export declare const ANONYMOUS_EVENT_TYPES: readonly ("auth.signin" | "auth.recovery" | "token.refresh" | "data.create")[];
export declare const ANONYMOUS_DENIAL_CATEGORIES: readonly ("rate_limited" | "csrf_*")[];
/** Events that may carry endReason (09). */
export declare const SESSION_END_EVENT_TYPES: readonly ("session.expire" | "session.terminate" | "auth.signout")[];
/** The only resourceType an anonymous data.create may carry: a refused sign-up. */
export declare const ANONYMOUS_SIGNUP_RESOURCE: "account";
export declare const ROLE_EVENT_TYPES: readonly ("role.assign" | "role.revoke")[];
export declare const CANONICAL_FIELDS: readonly (keyof AuditRecord)[];
export declare const SERVER_FIELDS: readonly ("eventId" | "at")[];
export declare const OPTIONAL_FIELDS: readonly (keyof AuditRecord)[];
export declare const LIST_FIELDS: readonly ("filter" | "rowCount" | "subjectIds")[];
export declare const LIST_EVENT_TYPES: readonly ("data.list" | "data.export")[];
export declare const AUDIT_CONFIG_RESOURCE: "audit-config";
export declare const FAIL_OPEN_EVENT_TYPES: readonly EventType[];
export declare const LIMITS: Readonly<{
  userAgent: number; filterValue: number; filterKeys: number; changedFields: number; inlineSubjectIds: number; roles: number; dataClasses: number;
}>;

/** What a caller passes to `write`. `eventId` and `at` are not accepted: the recorder sets them. */
export interface AuditEventInput {
  eventType: EventType;
  outcome: Outcome;
  actorId: string;
  actorType: ActorType;
  resourceType: string;
  subjectId?: string | null;
  resourceId?: string | null;
  /** Required unless the recorder was created with `requirePurposeId: false` (D6). */
  purposeId?: string | null;
  requestId?: string | null;
  sourceAddress?: string | null;
  changedFields?: readonly string[];
  failureCategory?: string;
  priorFailures?: number;
  userAgent?: string;
  identifierHash?: string;
  exportManifestId?: string | null;
  filter?: Readonly<Record<string, FilterValue>> | null;
  rowCount?: number;
  subjectIds?: readonly string[];
  /** Role ids before and after, on role.assign and role.revoke only (07). */
  oldRoles?: readonly string[];
  newRoles?: readonly string[];
  /** Opaque ID of who asked, when a second person approved (07). */
  requestedBy?: string | null;
  /** The 31 requestRegister id the action serves (17, 18, 19, 03). `requestId` is the HTTP/trace request ID. */
  rightsRequestId?: string | null;
  /** Data class ids (dataInventory) the action touched; 17's processingLogFromAudit reads them. */
  dataClasses?: readonly string[];
  /** Why a session ended (09), on session.expire, session.terminate and auth.signout only. */
  endReason?: string;
}

/** A stored record: all twelve canonical fields, plus the optional ones that were given. */
export interface AuditRecord {
  eventId: string;
  eventType: EventType;
  outcome: Outcome;
  actorId: string;
  actorType: ActorType;
  subjectId: string | null;
  resourceType: string;
  resourceId: string | null;
  purposeId: string | null;
  requestId: string | null;
  sourceAddress: string | null;
  /** ISO-8601 UTC with milliseconds, from clockSource. */
  at: string;
  changedFields?: string[];
  failureCategory?: string;
  priorFailures?: number;
  userAgent?: string;
  identifierHash?: string;
  exportManifestId?: string | null;
  filter?: Record<string, FilterValue>;
  rowCount?: number;
  subjectIds?: string[];
  oldRoles?: string[];
  newRoles?: string[];
  requestedBy?: string | null;
  rightsRequestId?: string | null;
  dataClasses?: string[];
  endReason?: string;
}

export interface ExportManifest {
  exportManifestId: string;
  subjectIds: string[];
  at: string;
}

export declare class AuditError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}

export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function encodeText(value: unknown, maxBytes: number): string;
export declare function buildRecord(
  event: unknown,
  options?: { requirePurposeId?: boolean; redact?: (s: string) => string; nonPersonalFilterKeys?: Set<string>; signupResourceType?: string },
): Omit<AuditRecord, "eventId" | "at">;

/** Append-only storage. There is deliberately no update or delete method. `Tx` is your driver's transaction type. */
export interface AuditAdapter<Tx = unknown> {
  insert(tx: Tx | undefined, record: AuditRecord): unknown;
  insertManifest?(tx: Tx | undefined, manifest: ExportManifest): unknown;
  manifest?(exportManifestId: string): Promise<ExportManifest | null> | ExportManifest | null;
}

export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
export interface RedactionFilter { text(s: string): string }

export interface WriteOptions {
  /** Only "closed" has an effect: it makes this call refuse the action on a store failure. D2 sets the rest. */
  onFailure?: "closed";
}
export interface WriteResult {
  status: "written" | "buffered" | "lost";
  record: AuditRecord;
}

export interface AuditRecorder<Tx = unknown> {
  write(event: AuditEventInput, options?: WriteOptions): Promise<WriteResult>;
  write(tx: Tx, event: AuditEventInput, options?: WriteOptions): Promise<WriteResult>;
  flush(): Promise<{ written: number; pending: number }>;
  pending(): number;
  resolveManifest(exportManifestId: string): Promise<string[] | null>;
}

export declare function createAuditRecorder<Tx = unknown>(deps: {
  adapter: AuditAdapter<Tx>;
  clockSource: ClockSource;
  alertSink: AlertSink;
  redactionFilter?: RedactionFilter;
  idFactory?: () => string;
  failurePolicy?: FailurePolicy;
  requirePurposeId?: boolean;
  /** resourceType of your account record; an anonymous data.create (refused sign-up) must carry it. Default "account". */
  signupResourceType?: string;
  nonPersonalFilterKeys?: readonly string[];
  maxBuffer?: number;
}): AuditRecorder<Tx>;

/** The actor part of every record. Spread it into the event: `{ ...ctx, eventType, ... }`. */
export interface AuditContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId: string;
  readonly sourceAddress: string | null;
}

export interface ClientAddressResolver<Req = any> { resolve(req: Req): string | null | undefined }

export interface AuditContextFactory<Req = any> {
  /** `publicRoute: true` on a D3 public route: no session gives user / anonymous instead of system / unattributed. */
  fromRequest(req: Req, options?: { publicRoute?: boolean }): AuditContext;
  forJob(serviceId: string, origin?: { requestId?: string | null }): AuditContext;
  carry(ctx: AuditContext): { actorId: string; actorType: ActorType; requestId: string; sourceAddress: string | null };
  resume(carried: unknown): AuditContext;
}

export declare function createAuditContext<Req = any>(deps: {
  clientAddressResolver: ClientAddressResolver<Req>;
  sessionOf?: (req: Req) => { actorId?: string; actorType?: string } | null | undefined;
  requestIdOf?: (req: Req) => string | null | undefined;
  idFactory?: () => string;
}): AuditContextFactory<Req>;

export interface MemoryAdapter extends AuditAdapter<unknown> {
  insert(tx: unknown, record: AuditRecord): Promise<AuditRecord>;
  insertManifest(tx: unknown, manifest: ExportManifest): Promise<void>;
  manifest(exportManifestId: string): Promise<ExportManifest | null>;
  records(): AuditRecord[];
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryAdapter;
