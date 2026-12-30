// Reference utility for DPDP control 07 Implement Role-Based Access (../../controls/07-implement-role-based-access.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (roleStore, scopeResolver, sessionStore, auditRecorder, eventLogger, alertSink, clockSource). Comments cite R-IDs.

// ---- 1. Errors ------------------------------------------------------------------------------------------------

/** Body of every object-level denial. Send the same body for a record that does not exist (R11). */
export const NOT_FOUND_BODY = Object.freeze({ error: "not_found", message: "Not found." });
/** Body of every function-level denial (R12). */
export const FORBIDDEN_BODY = Object.freeze({ error: "forbidden", message: "You do not have permission for this action." });

export class AccessError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message safe to show */
  constructor(status, code, message) {
    super(message);
    this.name = "AccessError";
    this.status = status;
    this.code = code;
  }
}

const forbidden = () => new AccessError(403, FORBIDDEN_BODY.error, FORBIDDEN_BODY.message);
const notFound = () => new AccessError(404, NOT_FOUND_BODY.error, NOT_FOUND_BODY.message);
const unauthenticated = () => new AccessError(401, "unauthenticated", "Sign in first.");

/** Map any error to `{ status, body }`. 404 and 403 always carry the fixed bodies; unknown errors become 500. */
export function toHttp(error) {
  if (error instanceof AccessError) {
    if (error.status === 404) return { status: 404, body: { ...NOT_FOUND_BODY } };
    if (error.status === 403 && error.code === FORBIDDEN_BODY.error) return { status: 403, body: { ...FORBIDDEN_BODY } };
    return { status: error.status, body: { error: error.code, message: error.message } };
  }
  return { status: 500, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
}

// ---- 2. Permission catalogue and role matrix (R01) ------------------------------------------------------------

/** A permission is `<resource>:<action>`, for example `order:read`, `consent:write`, `role:assign`. */
export const PERMISSION_PATTERN = /^[a-z][a-z0-9_-]*:[a-z0-9][a-z0-9_.-]*$/;
/**
 * Audit event written for an allowed on-behalf or privileged use, derived from the action when not set (D8).
 * `null`: the caller writes the event. List, search and export are null because data.list and data.export carry the
 * rowCount and subjectIds only known after the query (13 D1): the caller writes them (README, "Lists and exports").
 */
export const ACTION_EVENTS = Object.freeze({
  read: "data.read", list: null, search: null, create: "data.create", update: "data.update",
  delete: "data.delete", export: null, restrict: "data.restrict", erase: "data.erase", disclose: "data.disclose",
});
/** Events a permission may name. `null` means the action writes its own audit event (consent, role changes, lists). */
export const PERMISSION_EVENTS = Object.freeze([...new Set(Object.values(ACTION_EVENTS).filter(Boolean)), "config.change", "notice.published"]);
/** Events only the caller can write, after the query. A catalogue entry that names one is refused. */
export const CALLER_EVENTS = Object.freeze(["data.list", "data.export"]);
/** Permissions the role-assignment path needs in the catalogue. */
export const ROLE_PERMISSIONS = Object.freeze({ assign: "role:assign", approve: "role:approve" });

const bad = (msg) => { throw new Error(`permission catalogue: ${msg}`); };
const isPlain = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
/** Same rule as auditRecorder's opaque IDs, so a purpose id accepted here is accepted there. */
const PURPOSE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const isPurposeId = (v) => typeof v === "string" && PURPOSE_ID.test(v);

/**
 * Validate and freeze a versioned catalogue: `{ version, permissions: { id: { self?, event?, purposeId?, description? } },
 * roles: { id: { permissions: [id], privileged?, description? } } }`. Unknown permissions in a role, unknown keys,
 * bad ids and missing events are refused, so a typo cannot become a silent grant or a silent gap.
 */
export function loadCatalogue(def) {
  if (!isPlain(def)) bad("must be an object");
  if (typeof def.version !== "string" || !def.version) bad("version is required (the file's version or date)");
  if (!isPlain(def.permissions) || !isPlain(def.roles)) bad("permissions and roles must be objects");
  const permissions = new Map();
  for (const [id, p] of Object.entries(def.permissions)) {
    if (!PERMISSION_PATTERN.test(id)) bad(`bad permission id "${id}" (use resource:action)`);
    if (!isPlain(p)) bad(`permission ${id} must be an object`);
    for (const k of Object.keys(p)) if (!["self", "event", "purposeId", "description"].includes(k)) bad(`permission ${id}: unknown key ${k}`);
    if (p.self !== undefined && typeof p.self !== "boolean") bad(`permission ${id}: self must be true or false`);
    if (p.purposeId !== undefined && !isPurposeId(p.purposeId)) bad(`permission ${id}: purposeId must be a purpose id from purposeRegister`);
    const action = id.split(":")[1];
    if (CALLER_EVENTS.includes(p.event))
      bad(`permission ${id}: event ${p.event} needs rowCount and subjectIds only known after the query; set null and write it after the query`);
    const event = p.event !== undefined ? p.event : (Object.hasOwn(ACTION_EVENTS, action) ? ACTION_EVENTS[action] : undefined);
    if (event === undefined) bad(`permission ${id}: set event (one of ${PERMISSION_EVENTS.join(", ")}) or null`);
    if (event !== null && !PERMISSION_EVENTS.includes(event)) bad(`permission ${id}: event ${event} is not allowed`);
    permissions.set(id, Object.freeze({ id, resource: id.split(":")[0], self: p.self === true, event, purposeId: p.purposeId ?? null }));
  }
  const roles = new Map();
  for (const [id, r] of Object.entries(def.roles)) {
    if (!/^[a-z][a-z0-9_-]*$/.test(id)) bad(`bad role id "${id}"`);
    if (!isPlain(r) || !Array.isArray(r.permissions)) bad(`role ${id} needs a permissions list`);
    for (const k of Object.keys(r)) if (!["permissions", "privileged", "description"].includes(k)) bad(`role ${id}: unknown key ${k}`);
    if (r.privileged !== undefined && typeof r.privileged !== "boolean") bad(`role ${id}: privileged must be true or false`);
    for (const p of r.permissions) if (!permissions.has(p)) bad(`role ${id} names unknown permission ${p}`);
    roles.set(id, Object.freeze({ id, permissions: Object.freeze([...new Set(r.permissions)]), privileged: r.privileged === true }));
  }
  return Object.freeze({
    version: def.version,
    permission: (id) => permissions.get(id) ?? null,
    role: (id) => roles.get(id) ?? null,
    permissionIds: () => [...permissions.keys()],
    roleIds: () => [...roles.keys()],
    /** Every purposeId a permission names (for the start-up register check). */
    purposeIds: () => [...new Set([...permissions.values()].map((p) => p.purposeId).filter(Boolean))],
  });
}

// ---- 3. Routes without a check (D3, R02) ----------------------------------------------------------------------

/** Validate and freeze the D3 list: `[{ method, path, owner, reason }]`, every field required. */
export function loadPublicRoutes(list = []) {
  if (!Array.isArray(list)) throw new Error("public routes must be a list");
  return Object.freeze(list.map((r, i) => {
    for (const f of ["method", "path", "owner", "reason"])
      if (typeof r?.[f] !== "string" || !r[f].trim()) throw new Error(`public route ${i}: ${f} is required`);
    return Object.freeze({ method: r.method.toUpperCase(), path: r.path, owner: r.owner, reason: r.reason });
  }));
}

/**
 * For the host's route-scan test: given every registered route as `{ method, path, permission }` (`permission` is
 * null when no guard runs), return the routes with no check that are not on the D3 list, and the routes whose
 * permission is not in the catalogue. Both lists must be empty.
 */
export function auditRoutes(catalogue, publicRoutes, routes) {
  const open = new Set(publicRoutes.map((r) => `${r.method} ${r.path}`));
  const unguarded = [];
  const unknownPermission = [];
  for (const r of routes) {
    const key = `${String(r.method).toUpperCase()} ${r.path}`;
    if (!r.permission) { if (!open.has(key)) unguarded.push(key); }
    else if (!catalogue.permission(r.permission)) unknownPermission.push(`${key} -> ${r.permission}`);
  }
  return { unguarded, unknownPermission };
}

// ---- 4. Scope helpers (R09, R10, R13) -------------------------------------------------------------------------

/** Copy only the named fields from client input. Never spread a client object over server-set fields. */
export function pickAllowed(input, allowedFields) {
  const out = {};
  if (!isPlain(input)) return out;
  for (const f of allowedFields) if (Object.hasOwn(input, f) && input[f] !== undefined) out[f] = input[f];
  return out;
}

/** Caller filters, allow-listed, with the scope spread last so it always wins (R10). */
export function withScope(filters, scope, allowedFields) {
  if (!isPlain(scope) || Object.keys(scope).length === 0)
    throw new Error("scope must be a non-empty filter; unscoped access is a D2 decision, not a default");
  return { ...pickAllowed(filters, allowedFields), ...scope };
}

/**
 * A scopeResolver built from one function per resource: `{ order: async (actorId) => ({ tenantId }) }`.
 * A resource with no function, or a function that returns no filter, is refused (deny by default).
 */
export function createScopeResolver(resolvers) {
  const table = new Map(Object.entries(resolvers ?? {}));
  return {
    async filterFor(actorId, resource) {
      const fn = table.get(resource);
      if (!fn) throw new Error(`no scope rule for resource ${resource}`);
      const scope = await fn(actorId);
      if (!isPlain(scope) || Object.keys(scope).length === 0) throw new Error(`scope rule for ${resource} returned no filter`);
      return Object.freeze({ ...scope });
    },
  };
}

// ---- 5. authorizationGuard (R03–R08, R11, R12, R19, R20) ------------------------------------------------------

/**
 * Role store adapter: the live source of roles (D4). SQL for each method is in README.md.
 * @typedef {Object} RoleStore
 * @property {(actorId: string, tx?: any) => Promise<{actorType: string, roles: string[]}|null>} rolesFor  live, every
 *           request; with `tx`, read inside that transaction (role changes)
 * @property {<T>(work: (tx: any) => Promise<T>) => Promise<T>} transaction  rolls back if `work` throws
 * @property {(tx: any, actorId: string, roleId: string, meta: object) => Promise<void>} assign
 * @property {(tx: any, actorId: string, roleId: string) => Promise<boolean>} revoke  false when not held
 * @property {(tx: any, request: object) => Promise<string>} createRequest  returns the request id
 * @property {(requestId: string) => Promise<object|null>} getRequest
 * @property {(tx: any, requestId: string, outcome: object) => Promise<boolean>} closeRequest  false unless pending
 */

/** Default repeated-denial alert. A policy value owned by control 16; pass the team's value. */
export const DEFAULT_DENIAL_ALERT = Object.freeze({ threshold: 20, windowMinutes: 10 });
/** Actor types a caller may name in `{ id, type }`, used only when roleStore does not know the actor. */
const CALLER_ACTOR_TYPES = ["user", "staff", "service"];
/** What auditRecorder throws after it has already raised `audit-write-failed` itself (13). */
const RECORDER_ALERTED = ["audit_unavailable", "invalid_audit_event"];

const actorIdOf = (actor) => (typeof actor === "string" ? actor : actor?.id);
const subjectGiven = (s) => s !== undefined && s !== null;
const defined = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null));
const fromCtx = (ctx = {}) => ({ resourceId: ctx.resourceId, requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });

/**
 * @param {Object} deps
 * @param {ReturnType<typeof loadCatalogue>} deps.catalogue  from loadCatalogue (permissionCatalogue binding)
 * @param {RoleStore} deps.roleStore
 * @param {{ write(event: object, options?: { onFailure?: "closed" }): any }} deps.auditRecorder  the 13 recorder
 * @param {string} deps.securityPurposeId  the purposeRegister id for access control and security monitoring (for
 *        example "security-monitoring"): the purposeId of denials and of uses with no purpose of their own
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ now(): Date }} deps.clockSource
 * @param {{ filterFor(actorId: string, resource: string): Promise<object> }} [deps.scopeResolver]
 * @param {{ error(message: string, fields?: object): any }} [deps.eventLogger]
 * @param {ReturnType<typeof loadPublicRoutes>} [deps.publicRoutes]  D3 list
 * @param {{ threshold: number, windowMinutes: number }} [deps.denialAlert]  owned by 16
 * @param {"required"|"all"} [deps.auditAllowed]  D8. "required" (default): privileged actions and every on-behalf use,
 *        which R08 always needs. "all": every allowed decision
 */
/** Start-up check: every purpose the guard writes under exists in the purpose register (07 §6, 27). */
function checkPurposesExist(purposeRegister, ids) {
  const missing = [...new Set(ids)].filter((id) => {
    const found = purposeRegister.get(id);
    if (found && typeof found.then === "function") throw new Error("purposeRegister.get must be synchronous here: pass loadRegisters(...).purposeRegister");
    return !found;
  });
  if (missing.length) throw new Error(`authorizationGuard: purposes not in purposeRegister: ${missing.join(", ")}`);
}

export function createAuthorizationGuard(deps) {
  const { catalogue, roleStore, auditRecorder, securityPurposeId, alertSink, clockSource, scopeResolver, eventLogger,
    purposeRegister, publicRoutes = loadPublicRoutes([]), denialAlert = DEFAULT_DENIAL_ALERT, auditAllowed = "required" } = deps;
  if (!catalogue || !roleStore || !auditRecorder || !alertSink || !clockSource)
    throw new Error("authorizationGuard needs catalogue, roleStore, auditRecorder, alertSink and clockSource");
  if (!isPurposeId(securityPurposeId))
    throw new Error("authorizationGuard needs securityPurposeId: the purposeRegister id for access control and security monitoring");
  if (purposeRegister) checkPurposesExist(purposeRegister, [securityPurposeId, ...catalogue.purposeIds()]);
  if (!["required", "all"].includes(auditAllowed)) throw new Error("auditAllowed must be required or all");
  const denials = new Map();   // actorId -> timestamps (ms) inside the window; per process, the SIEM rule is 16's

  async function countDenial(actorId) {
    const now = clockSource.now().getTime();
    const windowMs = denialAlert.windowMinutes * 60_000;
    const recent = (denials.get(actorId) ?? []).filter((t) => now - t < windowMs);
    recent.push(now);
    denials.set(actorId, recent);
    if (recent.length === denialAlert.threshold)                                                     // R20, once per window
      await alertSink.raise("authz-denied-threshold", { actorId, count: recent.length, windowMinutes: denialAlert.windowMinutes });
  }

  /** Actor fields of a record: roleStore's type, else the caller's `{ id, type }`, else system / unattributed (13 R14). */
  function actorFields(actor, knownType) {
    const type = knownType ?? (CALLER_ACTOR_TYPES.includes(actor?.type) ? actor.type : undefined);
    return type ? { actorId: actorIdOf(actor), actorType: type } : { actorId: "unattributed", actorType: "system" };
  }

  /**
   * Record a denial (R19) and count it (R20). Best effort, never silent: if the write fails, eventLogger gets an
   * error, and alertSink gets `audit-write-failed` unless the recorder already raised it.
   */
  async function deny(status, category, actor, knownType, permissionId, subjectId, ctx = {}) {
    const perm = catalogue.permission(permissionId);
    const event = defined({
      eventType: "authz.denied", outcome: "denied", ...actorFields(actor, knownType),
      subjectId: subjectGiven(subjectId) ? subjectId : undefined,
      resourceType: PERMISSION_PATTERN.test(String(permissionId)) ? permissionId.split(":")[0] : "unknown",
      purposeId: securityPurposeId, ...fromCtx(ctx), failureCategory: category,          // denials: security purpose

    });
    try {
      await auditRecorder.write(event);
    } catch (e) {
      eventLogger?.error("authz denial could not be recorded", { failureCategory: category, cause: e?.code ?? e?.name });
      if (!RECORDER_ALERTED.includes(e?.code))
        await Promise.resolve(alertSink.raise("audit-write-failed", { eventType: "authz.denied", reason: "denial_unrecorded" })).catch(() => {});
    }
    await countDenial(actorIdOf(actor));
    return { allowed: false, status, category };
  }

  /** The decision alone, no record. Throws when a store fails; `decide` turns that into a refusal. */
  async function evaluate(actorId, permissionId, subjectId) {
    const held = await roleStore.rolesFor(actorId);                                                       // R05, D4
    const perm = catalogue.permission(permissionId);
    const out = { actorId, actorType: held?.actorType, perm };
    if (!perm) return { ...out, allowed: false, status: 403, category: "unknown_permission" };            // R04
    if (!held) return { ...out, allowed: false, status: 403, category: "unknown_actor" };
    const granting = held.roles.map((r) => catalogue.role(r)).filter((r) => r?.permissions.includes(permissionId));
    const self = subjectGiven(subjectId) && subjectId === actorId;                                       // R08
    if (!granting.length && !(self && perm.self)) {
      const objectLevel = subjectGiven(subjectId) && !self && perm.self;   // could act on own record, not this one
      return { ...out, allowed: false, status: objectLevel ? 404 : 403, category: objectLevel ? "out_of_scope" : "no_permission" };
    }
    const onBehalf = subjectGiven(subjectId) && !self;
    const privileged = !self && granting.length > 0 && granting.every((r) => r.privileged);
    return { ...out, allowed: true, granting, self, onBehalf, privileged };
  }

  /** The one decision. Never throws: an error inside the check, or an audit write that fails, is a refusal (R04). */
  async function decide(actor, permissionId, subjectId, ctx = {}) {
    const actorId = actorIdOf(actor);
    if (typeof actorId !== "string" || !actorId) return { allowed: false, status: 401, category: "unauthenticated" };
    let e;
    try {
      e = await evaluate(actorId, permissionId, subjectId);
      if (e.allowed && e.perm.event !== null && (auditAllowed === "all" || e.privileged || e.onBehalf))  // R08, R19, D8
        await auditRecorder.write(defined({                         // refused if it cannot be written (13 D2, R04)
          eventType: e.perm.event, outcome: "success", actorId, actorType: e.actorType,
          subjectId: subjectGiven(subjectId) ? subjectId : undefined, resourceType: e.perm.resource,
          purposeId: ctx.purposeId ?? e.perm.purposeId ?? securityPurposeId, ...fromCtx(ctx),
        }), { onFailure: "closed" });
    } catch (err) {
      eventLogger?.error("authorization check failed", { cause: err?.code ?? err?.name });
      return deny(403, "check_error", actor, e?.actorType, permissionId, subjectId, ctx);
    }
    if (!e.allowed) return deny(e.status, e.category, actor, e.actorType, permissionId, subjectId, ctx);
    return { allowed: true, actorId, actorType: e.actorType, subjectId: subjectGiven(subjectId) ? subjectId : undefined,
      self: e.self, onBehalf: e.onBehalf, privileged: e.privileged, roles: e.granting.map((r) => r.id) };
  }

  const refusal = (d) => (d.status === 401 ? unauthenticated() : d.status === 404 ? notFound() : forbidden());

  async function requireAccess(actor, permission, subjectId, ctx) {
    const d = await decide(actor, permission, subjectId, ctx);
    if (d.allowed) return d;
    throw refusal(d);
  }

  /** The caller's scope for the permission's resource. No rule, an empty filter or an error: 403 (R04). */
  async function scopeFor(actorId, actorType, permission, ctx) {
    try {
      const scope = await scopeResolver.filterFor(actorId, catalogue.permission(permission).resource);
      if (!isPlain(scope) || Object.keys(scope).length === 0) throw new Error("empty scope");
      return scope;
    } catch (e) { await deny(403, "check_error", actorId, actorType, permission, undefined, ctx); throw forbidden(); }
  }

  /** findInScope for a record that belongs to a person: the decision uses the record's subject (R08, R09, R11). */
  async function findPersonal(actor, permission, id, { findOne, exists, idField, subjectOf }, ctx) {
    const actorId = actorIdOf(actor);
    if (typeof actorId !== "string" || !actorId) throw unauthenticated();
    let e;
    try { e = await evaluate(actorId, permission, actorId); }                 // may this actor use it at all, on anyone?
    catch (err) { eventLogger?.error("authorization check failed", { cause: err?.name }); await deny(403, "check_error", actor, undefined, permission, undefined, ctx); throw forbidden(); }
    if (!e.allowed) { await deny(e.status, e.category, actor, e.actorType, permission, undefined, ctx); throw forbidden(); }   // R12
    // A role holder reads inside their scope; a self-only caller reads by id, and the subject check below is the scope.
    const filter = e.granting.length ? withScope({ [idField]: id }, await scopeFor(actorId, e.actorType, permission, ctx), [idField]) : { [idField]: id };
    const record = await findOne(filter);
    if (!record) {
      if (await exists(id)) await deny(404, "out_of_scope", actor, e.actorType, permission, undefined, ctx);
      throw notFound();
    }
    const d = await decide(actor, permission, subjectOf(record), ctx);        // self, audited on-behalf, or the same 404
    if (!d.allowed) throw refusal(d);
    return record;
  }

  return {
    catalogue,
    securityPurposeId,
    /** True when allowed. A refusal is recorded like any other (R19). */
    allows: async (actor, permission, subjectId, ctx) => (await decide(actor, permission, subjectId, ctx)).allowed,
    /** Returns the decision, or throws AccessError: 403 function-level, 404 object-level, 401 no actor. */
    require: requireAccess,
    /** D3: is this exact method and route pattern on the reviewed list? */
    isPublic: (method, path) => publicRoutes.some((r) => r.method === String(method).toUpperCase() && r.path === path),
    /**
     * Record a denial the app decided itself (an out-of-scope hit in its own query), so it counts towards the R20
     * threshold like the guard's own. `category`: for example "out_of_scope".
     */
    recordDenial: async (actor, permission, category, ctx = {}) => { await deny(null, category, actor, undefined, permission, ctx.subjectId, ctx); },

    /**
     * Single record (R09, R11): permission check (403), then the record read inside the caller's scope. Missing and
     * out of scope both throw the same 404; only a real out-of-scope hit is recorded as `authz.denied`.
     * For a record that belongs to a person, pass `subjectOf(record)` (or `subjectId`, when `findOne` already filters
     * on that person): self and on-behalf are then decided on the record's subject, and on-behalf reads are audited.
     * @param {{ findOne(filter: object): Promise<any>, exists(id: any): Promise<boolean>, idField?: string,
     *           subjectOf?: (record: any) => string, subjectId?: string, requestId?: string, sourceAddress?: string,
     *           purposeId?: string }} q
     */
    async findInScope(actor, permission, id, { findOne, exists, idField = "id", subjectOf, subjectId, ...rest }) {
      const ctx = { ...rest, resourceId: String(id) };
      if (typeof subjectOf === "function" || subjectGiven(subjectId))
        return findPersonal(actor, permission, id, { findOne, exists, idField, subjectOf: subjectOf ?? (() => subjectId) }, ctx);
      const d = await requireAccess(actor, permission, undefined, ctx);
      const scope = await scopeFor(d.actorId, d.actorType, permission, ctx);
      const record = await findOne(withScope({ [idField]: id }, scope, [idField]));
      if (record) return record;
      if (await exists(id)) await deny(404, "out_of_scope", actor, d.actorType, permission, undefined, ctx);
      throw notFound();
    },

    /**
     * List, search, count, export (R10): permission check, then allow-listed filters with the scope spread last.
     * The caller writes data.list or data.export after the query, with rowCount and subjectIds (13 D1).
     */
    async scopedFilter(actor, permission, filters, allowedFields, ctx) {
      const d = await requireAccess(actor, permission, undefined, ctx);
      return withScope(filters, await scopeFor(d.actorId, d.actorType, permission, ctx), allowedFields);
    },
  };
}

// ---- 6. Role assignment (R15, R17, R19, R20) ------------------------------------------------------------------

/**
 * @param {Object} deps
 * @param {ReturnType<typeof createAuthorizationGuard>} deps.authorizationGuard
 * @param {RoleStore} deps.roleStore
 * @param {{ write(tx: any, event: object): any }} deps.auditRecorder  inside the role-change transaction
 * @param {string} deps.securityPurposeId  purposeRegister id for access control, the purposeId of role events
 * @param {{ raise(name: string, details?: object): any }} deps.alertSink
 * @param {{ terminateAllFor(actorId: string, options?: { ctx?: object }): any }} deps.sessionStore  ends every session
 *        of a person (D4); the admin is passed as `ctx`, so the session records name who removed the role
 * @param {{ now(): Date }} deps.clockSource
 * @param {boolean} [deps.secondApprover]  D5: privileged roles need a second approver (default true)
 */
export function createRoleAdmin(deps) {
  const { authorizationGuard, roleStore, auditRecorder, securityPurposeId, alertSink, sessionStore, clockSource, secondApprover = true } = deps;
  if (!authorizationGuard || !roleStore || !auditRecorder || !alertSink || !sessionStore || !clockSource)
    throw new Error("roleAdmin needs authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore and clockSource");
  if (!isPurposeId(securityPurposeId)) throw new Error("roleAdmin needs securityPurposeId: the purposeRegister id for access control");
  const catalogue = authorizationGuard.catalogue;
  for (const p of Object.values(ROLE_PERMISSIONS))
    if (!catalogue.permission(p)) throw new Error(`permission catalogue must define ${p} (with event: null)`);

  /** 09's terminateAllFor, with the admin as the actor of its session.terminate records. */
  const endSessions = (targetId, actorId, actorType, ctx) => sessionStore.terminateAllFor(targetId,
    { ctx: { actorId, actorType, ...defined({ requestId: ctx.requestId, sourceAddress: ctx.sourceAddress }) } });

  const roleOrThrow = (roleId) => {
    const role = catalogue.role(roleId);
    if (!role) throw new AccessError(400, "unknown_role", "unknown role");
    return role;
  };

  /**
   * Apply one change and its audit event in one transaction; alert after commit when the role is privileged.
   * Old and new roles are read inside the transaction, so a concurrent change cannot make them wrong.
   */
  async function apply(change, { actorId, actorType, targetId, role, requestedBy, requestId, ctx = {} }) {
    const at = clockSource.now().toISOString();
    const changed = await roleStore.transaction(async (tx) => {
      if (requestId && !(await roleStore.closeRequest(tx, requestId, { status: "approved", approverId: actorId, at })))
        throw new AccessError(409, "request_closed", "this request is no longer pending");
      const before = (await roleStore.rolesFor(targetId, tx))?.roles ?? [];
      const after = change === "assign" ? [...new Set([...before, role.id])] : before.filter((r) => r !== role.id);
      const did = change === "assign"
        ? (await roleStore.assign(tx, targetId, role.id, { grantedBy: actorId, requestedBy: requestedBy ?? actorId, at }), true)
        : await roleStore.revoke(tx, targetId, role.id);
      if (!did) return false;
      await auditRecorder.write(tx, {                                                                    // R19
        eventType: change === "assign" ? "role.assign" : "role.revoke", outcome: "success", actorId, actorType,
        subjectId: targetId, resourceType: "role", resourceId: role.id, purposeId: securityPurposeId,
        ...defined({ requestId: ctx.requestId, sourceAddress: ctx.sourceAddress }), oldRoles: before, newRoles: after,
        ...(requestedBy && requestedBy !== actorId ? { requestedBy } : {}),
      });
      return true;
    });
    if (changed && role.privileged)                                                                       // R20
      await alertSink.raise("privileged-role-change", { change, roleId: role.id, actorId, subjectId: targetId });
    if (changed && change === "revoke") await endSessions(targetId, actorId, actorType, ctx);              // R17, D4
    return changed;
  }

  return {
    /**
     * Assign a role (R15). Needs `role:assign`. Never to yourself (D6). A privileged role becomes a pending request
     * that a different person approves (D5).
     */
    async assign(admin, targetId, roleId, ctx = {}) {
      const d = await authorizationGuard.require(admin, ROLE_PERMISSIONS.assign, undefined, ctx);
      const role = roleOrThrow(roleId);
      if (targetId === d.actorId) throw new AccessError(403, "self_approval", "you cannot grant a role to yourself");
      if (role.privileged && secondApprover) {
        const requestId = await roleStore.transaction((tx) => roleStore.createRequest(tx, {
          targetId, roleId: role.id, requestedBy: d.actorId, status: "pending", at: clockSource.now().toISOString(),
        }));
        return { status: "pending", requestId };
      }
      await apply("assign", { actorId: d.actorId, actorType: d.actorType, targetId, role, ctx });
      return { status: "assigned" };
    },

    /** Approve a pending request (D5). Needs `role:approve`; never the requester or the person who gets the role (D6). */
    async approve(approver, requestId, ctx = {}) {
      const d = await authorizationGuard.require(approver, ROLE_PERMISSIONS.approve, undefined, ctx);
      const req = await roleStore.getRequest(requestId);
      if (!req || req.status !== "pending") throw new AccessError(409, "request_closed", "this request is no longer pending");
      if (d.actorId === req.requestedBy || d.actorId === req.targetId)
        throw new AccessError(403, "self_approval", "a request needs a second person to approve it");
      await apply("assign", { actorId: d.actorId, actorType: d.actorType, targetId: req.targetId, role: roleOrThrow(req.roleId),
        requestedBy: req.requestedBy, requestId, ctx });
      return { status: "assigned" };
    },

    /** Remove a role (R17). Needs `role:assign`. Takes effect on the next request (live lookup) and ends sessions. */
    async revoke(admin, targetId, roleId, ctx = {}) {
      const d = await authorizationGuard.require(admin, ROLE_PERMISSIONS.assign, undefined, ctx);
      return { revoked: await apply("revoke", { actorId: d.actorId, actorType: d.actorType, targetId, role: roleOrThrow(roleId), ctx }) };
    },

    /** Leaver or job change: remove every role the person holds (R17). */
    async revokeAll(admin, targetId, ctx = {}) {
      const d = await authorizationGuard.require(admin, ROLE_PERMISSIONS.assign, undefined, ctx);
      const held = (await roleStore.rolesFor(targetId))?.roles ?? [];
      const revoked = [];
      for (const roleId of held) {
        const role = catalogue.role(roleId) ?? { id: roleId, privileged: true, permissions: [] };   // unknown: treat as privileged
        if (await apply("revoke", { actorId: d.actorId, actorType: d.actorType, targetId, role, ctx })) revoked.push(roleId);
      }
      if (!revoked.length) await endSessions(targetId, d.actorId, d.actorType, ctx);
      return { revoked };
    },
  };
}

// ---- 7. In-memory roleStore: for tests and demos, and the readable reference for a real one -----------------------

/** @param {{ actors?: Record<string, string>, assignments?: Array<[string, string]> }} [seed]  actors: id -> actorType */
export function createMemoryRoleStore({ actors = {}, assignments = [] } = {}) {
  let actorTypes = new Map(Object.entries(actors));
  let held = assignments.map(([actorId, roleId]) => ({ actorId, roleId }));
  let requests = new Map();
  let nextRequest = 1;
  let queue = Promise.resolve();
  const store = {
    failNext: false,
    async rolesFor(actorId, _tx) {
      if (store.failNext) { store.failNext = false; throw new Error("simulated role store failure"); }
      if (!actorTypes.has(actorId)) return null;
      return { actorType: actorTypes.get(actorId), roles: held.filter((a) => a.actorId === actorId).map((a) => a.roleId) };
    },
    transaction(work) {
      const run = queue.then(async () => {
        const snap = { held: held.slice(), requests: new Map([...requests].map(([k, v]) => [k, { ...v }])), nextRequest };
        try { return await work({}); } catch (e) { ({ held, requests, nextRequest } = snap); throw e; }
      });
      queue = run.catch(() => {});
      return run;
    },
    async assign(_tx, actorId, roleId) { if (!held.some((a) => a.actorId === actorId && a.roleId === roleId)) held.push({ actorId, roleId }); },
    async revoke(_tx, actorId, roleId) {
      const before = held.length;
      held = held.filter((a) => !(a.actorId === actorId && a.roleId === roleId));
      return held.length < before;
    },
    async createRequest(_tx, req) { const id = String(nextRequest++); requests.set(id, { ...req, id }); return id; },
    async getRequest(id) { const r = requests.get(id); return r ? { ...r } : null; },
    async closeRequest(_tx, id, outcome) {
      const r = requests.get(id);
      if (!r || r.status !== "pending") return false;
      requests.set(id, { ...r, ...outcome });
      return true;
    },
    /** Test and seed helper: register an account and its type (user, staff, service). */
    addActor(actorId, actorType) { actorTypes.set(actorId, actorType); },
  };
  return store;
}
