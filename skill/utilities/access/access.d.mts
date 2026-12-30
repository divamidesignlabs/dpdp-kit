// Types for access.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with access.mjs. access.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { NotFoundBody } from "../shared-bindings.mjs";
export type { NotFoundBody };

export type ActorType = "user" | "staff" | "service" | "system";
/**
 * Event written for an allowed on-behalf or privileged use. `null`: the caller writes its own audit event (consent,
 * role changes, and every list, search and export, whose data.list / data.export needs rowCount after the query).
 */
export type PermissionEvent =
  | "data.read" | "data.create" | "data.update" | "data.delete" | "data.restrict"
  | "data.erase" | "data.disclose" | "config.change" | "notice.published";

export declare const NOT_FOUND_BODY: NotFoundBody;
export declare const FORBIDDEN_BODY: Readonly<{ error: "forbidden"; message: string }>;
export declare const PERMISSION_PATTERN: RegExp;
export declare const ACTION_EVENTS: Readonly<Record<string, PermissionEvent | null>>;
export declare const PERMISSION_EVENTS: readonly PermissionEvent[];
/** data.list and data.export: written by the caller after the query; refused in a catalogue entry. */
export declare const CALLER_EVENTS: readonly ("data.list" | "data.export")[];
export declare const ROLE_PERMISSIONS: Readonly<{ assign: "role:assign"; approve: "role:approve" }>;
export declare const DEFAULT_DENIAL_ALERT: Readonly<DenialAlert>;

export declare class AccessError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

// ---- Catalogue -------------------------------------------------------------------------------------------------

/** The versioned file, as plain data (JSON or YAML parsed by the host). */
export interface CatalogueDefinition {
  version: string;
  permissions: Record<string, { self?: boolean; event?: PermissionEvent | null; purposeId?: string; description?: string }>;
  roles: Record<string, { permissions: string[]; privileged?: boolean; description?: string }>;
}
export interface Permission {
  readonly id: string;
  readonly resource: string;
  /** Anyone may use it on their own record (actorId == subjectId). */
  readonly self: boolean;
  readonly event: PermissionEvent | null;
  /** purposeRegister id for this permission's records; null: the guard's securityPurposeId. */
  readonly purposeId: string | null;
}
export interface Role {
  readonly id: string;
  readonly permissions: readonly string[];
  /** D5 second approver, alert on change, audited use. */
  readonly privileged: boolean;
}
export interface Catalogue {
  readonly version: string;
  permission(id: string): Permission | null;
  role(id: string): Role | null;
  permissionIds(): string[];
  roleIds(): string[];
  /** Every purposeId a permission names. */
  purposeIds(): string[];
}
export declare function loadCatalogue(def: CatalogueDefinition): Catalogue;

// ---- D3 list and route scan ------------------------------------------------------------------------------------

export interface PublicRoute { readonly method: string; readonly path: string; readonly owner: string; readonly reason: string }
export declare function loadPublicRoutes(
  list?: readonly { method: string; path: string; owner: string; reason: string }[],
): readonly PublicRoute[];
export declare function auditRoutes(
  catalogue: Catalogue,
  publicRoutes: readonly PublicRoute[],
  routes: readonly { method: string; path: string; permission: string | null | undefined }[],
): { unguarded: string[]; unknownPermission: string[] };

// ---- Scope -----------------------------------------------------------------------------------------------------

export type Filter = Record<string, unknown>;
export interface ScopeResolver { filterFor(actorId: string, resource: string): Promise<Filter> }
export declare function pickAllowed<K extends string>(input: unknown, allowedFields: readonly K[]): Partial<Record<K, unknown>>;
export declare function withScope(filters: unknown, scope: Filter, allowedFields: readonly string[]): Filter;
export declare function createScopeResolver(
  resolvers: Record<string, (actorId: string) => Filter | null | undefined | Promise<Filter | null | undefined>>,
): ScopeResolver;

// ---- Bindings and role store -----------------------------------------------------------------------------------

export interface RoleRequest {
  id: string;
  targetId: string;
  roleId: string;
  requestedBy: string;
  status: "pending" | "approved" | string;
  at: string;
  approverId?: string;
}
/** Role store adapter. `Tx` is whatever your driver uses for a transaction (a client, a connection, or nothing). */
export interface RoleStore<Tx = unknown> {
  /** Live, on every request (D4). null when the account does not exist. With `tx`: read inside that transaction. */
  rolesFor(actorId: string, tx?: Tx): Promise<{ actorType: ActorType; roles: string[] } | null>;
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  assign(tx: Tx, actorId: string, roleId: string, meta: { grantedBy: string; requestedBy: string; at: string }): Promise<void>;
  /** false when the role was not held. */
  revoke(tx: Tx, actorId: string, roleId: string): Promise<boolean>;
  createRequest(tx: Tx, request: Omit<RoleRequest, "id">): Promise<string>;
  getRequest(requestId: string): Promise<RoleRequest | null>;
  /** false unless the request was still pending. */
  closeRequest(tx: Tx, requestId: string, outcome: { status: "approved"; approverId: string; at: string }): Promise<boolean>;
}

/** The events this utility writes. Every field is one auditRecorder (13) accepts, so its recorder fits AuditWriter. */
export interface AuditEvent {
  eventType: "authz.denied" | "role.assign" | "role.revoke" | PermissionEvent;
  outcome: "success" | "denied";
  actorId: string;
  actorType: ActorType;
  resourceType: string;
  purposeId: string;
  subjectId?: string;
  resourceId?: string;
  requestId?: string;
  sourceAddress?: string;
  failureCategory?: string;
  oldRoles?: readonly string[];
  newRoles?: readonly string[];
  requestedBy?: string;
}
export interface AuditWriteOptions { onFailure?: "closed" }
/**
 * The `auditRecorder` binding, as `createAuditRecorder` (13) returns it: `write(event, options?)` outside a
 * transaction, `write(tx, event, options?)` inside one. The same recorder fits the guard, roleAdmin and consent.
 */
export interface AuditWriter<Tx = unknown, E = AuditEvent> {
  write(event: E, options?: AuditWriteOptions): Promise<unknown>;
  write(tx: Tx, event: E, options?: AuditWriteOptions): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
export interface EventLogger { error(message: string, fields?: Record<string, unknown>): unknown }
export interface DenialAlert { threshold: number; windowMinutes: number }

// ---- Guard -----------------------------------------------------------------------------------------------------

/**
 * Identity is the id; actor type and roles come from roleStore. `type` (from the server session) is used only to
 * label a denial for an actor roleStore does not know; without it that denial is system / unattributed.
 */
export type ActorRef = string | { id: string; type?: ActorType };
/** Pass the `auditContext.fromRequest(req)` fields. `purposeId` overrides the catalogue's and securityPurposeId. */
export interface RequestContext { requestId?: string; sourceAddress?: string | null; resourceId?: string; purposeId?: string }
export interface Decision {
  allowed: true;
  actorId: string;
  actorType: ActorType;
  subjectId?: string;
  self: boolean;
  onBehalf: boolean;
  privileged: boolean;
  roles: string[];
}

export interface GuardDeps {
  catalogue: Catalogue;
  roleStore: RoleStore<any>;
  /** Denials (best effort) and allowed uses (`onFailure: "closed"`) are written outside any transaction. */
  auditRecorder: AuditWriter<any>;
  /** purposeRegister id for access control and security monitoring, e.g. "security-monitoring". Must be in the register. */
  securityPurposeId: string;
  /** Optional: `loadRegisters(...).purposeRegister`; the guard refuses to start if a purpose it writes under is missing. */
  purposeRegister?: { get(purposeId: string): unknown };
  alertSink: AlertSink;
  clockSource: ClockSource;
  scopeResolver?: ScopeResolver;
  eventLogger?: EventLogger;
  publicRoutes?: readonly PublicRoute[];
  /** Owned by control 16. Default 20 in 10 minutes. */
  denialAlert?: DenialAlert;
  /** D8. Default "required": privileged actions and every on-behalf use (R08 always needs those). "all": every allowed decision. */
  auditAllowed?: "required" | "all";
}

export interface FindQuery<T> {
  findOne(filter: Filter): Promise<T | null | undefined>;
  exists(id: string | number): Promise<boolean>;
  idField?: string;
  /** The person the record belongs to: self and on-behalf are decided on it, and on-behalf reads are audited. */
  subjectOf?: (record: T) => string;
  /** The person, when `findOne` already filters on them. */
  subjectId?: string;
  requestId?: string;
  sourceAddress?: string | null;
  purposeId?: string;
}

export interface AuthorizationGuard {
  readonly catalogue: Catalogue;
  readonly securityPurposeId: string;
  allows(actor: ActorRef, permission: string, subjectId?: string | null, ctx?: RequestContext): Promise<boolean>;
  /** Throws AccessError: 403 function-level, 404 object-level (another person's self-service record), 401 no actor. */
  require(actor: ActorRef, permission: string, subjectId?: string | null, ctx?: RequestContext): Promise<Decision>;
  isPublic(method: string, path: string): boolean;
  findInScope<T>(actor: ActorRef, permission: string, id: string | number, query: FindQuery<T>): Promise<T>;
  /** The caller writes data.list / data.export after the query, with rowCount and subjectIds. */
  scopedFilter(actor: ActorRef, permission: string, filters: unknown, allowedFields: readonly string[], ctx?: RequestContext): Promise<Filter>;
  /** Record an out-of-scope hit the app found itself, so it counts towards the R20 alert. */
  recordDenial(actor: ActorRef, permission: string, category: string, ctx?: RequestContext & { subjectId?: string }): Promise<void>;
}
export declare function createAuthorizationGuard(deps: GuardDeps): AuthorizationGuard;

// ---- Role assignment -------------------------------------------------------------------------------------------

export interface RoleAdminDeps<Tx = unknown> {
  authorizationGuard: AuthorizationGuard;
  roleStore: RoleStore<Tx>;
  /** Written inside the role-change transaction: `write(tx, event)`. */
  auditRecorder: AuditWriter<Tx>;
  /** purposeRegister id for access control; the purposeId of role events. */
  securityPurposeId: string;
  alertSink: AlertSink;
  /**
   * Ends every session of the person (D4). Called as `terminateAllFor(targetId, { ctx })` with the admin's actorId,
   * actorType, requestId and sourceAddress, so 09's records name the admin. 09's `sessionStore` fits as it is; a
   * store that takes only `(actorId)` still fits.
   */
  sessionStore: { terminateAllFor(actorId: string, options?: { ctx?: SessionEndContext }): unknown };
  clockSource: ClockSource;
  /** D5. Default true: privileged roles need a second approver. */
  secondApprover?: boolean;
}
export type RoleContext = Pick<RequestContext, "requestId" | "sourceAddress">;
/** What roleAdmin passes to `sessionStore.terminateAllFor` as `ctx`. */
export interface SessionEndContext { actorId: string; actorType: ActorType; requestId?: string; sourceAddress?: string | null }
export interface RoleAdmin {
  assign(admin: ActorRef, targetId: string, roleId: string, ctx?: RoleContext): Promise<{ status: "assigned" } | { status: "pending"; requestId: string }>;
  approve(approver: ActorRef, requestId: string, ctx?: RoleContext): Promise<{ status: "assigned" }>;
  revoke(admin: ActorRef, targetId: string, roleId: string, ctx?: RoleContext): Promise<{ revoked: boolean }>;
  revokeAll(admin: ActorRef, targetId: string, ctx?: RoleContext): Promise<{ revoked: string[] }>;
}
export declare function createRoleAdmin<Tx = unknown>(deps: RoleAdminDeps<Tx>): RoleAdmin;

export interface MemoryRoleStore extends RoleStore<object> {
  /** Test-only: the next rolesFor call throws. */
  failNext: boolean;
  addActor(actorId: string, actorType: ActorType): void;
}
export declare function createMemoryRoleStore(seed?: {
  actors?: Record<string, ActorType>;
  assignments?: [string, string][];
}): MemoryRoleStore;
