// Types for access.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with access.mjs. access.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

export type ActorType = "user" | "staff" | "service" | "system";
/** Event written for an allowed on-behalf or privileged use. `null`: the action writes its own audit event. */
export type PermissionEvent =
  | "data.read" | "data.list" | "data.create" | "data.update" | "data.delete" | "data.export" | "data.restrict"
  | "data.erase" | "data.disclose" | "config.change" | "notice.published";

export declare const NOT_FOUND_BODY: Readonly<{ error: "not_found"; message: string }>;
export declare const FORBIDDEN_BODY: Readonly<{ error: "forbidden"; message: string }>;
export declare const PERMISSION_PATTERN: RegExp;
export declare const ACTION_EVENTS: Readonly<Record<string, PermissionEvent>>;
export declare const PERMISSION_EVENTS: readonly PermissionEvent[];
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
  permissions: Record<string, { self?: boolean; event?: PermissionEvent | null; description?: string }>;
  roles: Record<string, { permissions: string[]; privileged?: boolean; description?: string }>;
}
export interface Permission {
  readonly id: string;
  readonly resource: string;
  /** Anyone may use it on their own record (actorId == subjectId). */
  readonly self: boolean;
  readonly event: PermissionEvent | null;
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
  /** Live, on every request (D4). null when the account does not exist. */
  rolesFor(actorId: string): Promise<{ actorType: ActorType; roles: string[] } | null>;
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  assign(tx: Tx, actorId: string, roleId: string, meta: { grantedBy: string; requestedBy: string; at: string }): Promise<void>;
  /** false when the role was not held. */
  revoke(tx: Tx, actorId: string, roleId: string): Promise<boolean>;
  createRequest(tx: Tx, request: Omit<RoleRequest, "id">): Promise<string>;
  getRequest(requestId: string): Promise<RoleRequest | null>;
  /** false unless the request was still pending. */
  closeRequest(tx: Tx, requestId: string, outcome: { status: "approved"; approverId: string; at: string }): Promise<boolean>;
}

export interface AuditEvent {
  eventType: "authz.denied" | "role.assign" | "role.revoke" | PermissionEvent;
  outcome: "success" | "denied";
  actorId: string;
  actorType?: ActorType;
  subjectId?: string;
  resourceType?: string;
  resourceId?: string;
  requestId?: string;
  failureCategory?: "unknown_permission" | "unknown_actor" | "no_permission" | "out_of_scope" | "check_error";
  oldRoles?: string[];
  newRoles?: string[];
  requestedBy?: string;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
export interface EventLogger { error(message: string, fields?: Record<string, unknown>): unknown }
export interface DenialAlert { threshold: number; windowMinutes: number }

// ---- Guard -----------------------------------------------------------------------------------------------------

/** Only the id is read; actor type and roles always come from roleStore. */
export type ActorRef = string | { id: string };
export interface RequestContext { requestId?: string; resourceId?: string }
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
  /** Denials and allowed decisions are written outside any transaction: `write(event)`. */
  auditRecorder: { write(event: AuditEvent): unknown };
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

export interface AuthorizationGuard {
  readonly catalogue: Catalogue;
  allows(actor: ActorRef, permission: string, subjectId?: string | null, ctx?: RequestContext): Promise<boolean>;
  /** Throws AccessError: 403 function-level, 404 object-level (another person's self-service record), 401 no actor. */
  require(actor: ActorRef, permission: string, subjectId?: string | null, ctx?: RequestContext): Promise<Decision>;
  isPublic(method: string, path: string): boolean;
  findInScope<T>(
    actor: ActorRef,
    permission: string,
    id: string | number,
    query: { findOne(filter: Filter): Promise<T | null | undefined>; exists(id: string | number): Promise<boolean>; idField?: string; requestId?: string },
  ): Promise<T>;
  scopedFilter(actor: ActorRef, permission: string, filters: unknown, allowedFields: readonly string[], ctx?: RequestContext): Promise<Filter>;
}
export declare function createAuthorizationGuard(deps: GuardDeps): AuthorizationGuard;

// ---- Role assignment -------------------------------------------------------------------------------------------

export interface RoleAdminDeps<Tx = unknown> {
  authorizationGuard: AuthorizationGuard;
  roleStore: RoleStore<Tx>;
  /** Written inside the role-change transaction: `write(tx, event)`. */
  auditRecorder: { write(tx: Tx, event: AuditEvent): unknown };
  alertSink: AlertSink;
  /** Ends every session of the person (D4). */
  sessionStore: { terminateAllFor(actorId: string): unknown };
  clockSource: ClockSource;
  /** D5. Default true: privileged roles need a second approver. */
  secondApprover?: boolean;
}
export interface RoleAdmin {
  assign(admin: ActorRef, targetId: string, roleId: string): Promise<{ status: "assigned" } | { status: "pending"; requestId: string }>;
  approve(approver: ActorRef, requestId: string): Promise<{ status: "assigned" }>;
  revoke(admin: ActorRef, targetId: string, roleId: string): Promise<{ revoked: boolean }>;
  revokeAll(admin: ActorRef, targetId: string): Promise<{ revoked: string[] }>;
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
