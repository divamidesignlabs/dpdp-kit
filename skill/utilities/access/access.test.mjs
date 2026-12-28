// Control 07 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/access/access.test.mjs
// Host-tested: T03 (direct calls and other HTTP methods on real routes), T12 (database account rights),
// T14 (admins have a separate everyday account), T16 (access review records). The host also runs the route scan
// for T02 with auditRoutes(), and end-to-end versions of T05, T06, T07, T10, T11 and T15 on its real routes.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  AccessError, FORBIDDEN_BODY, NOT_FOUND_BODY, auditRoutes, createAuthorizationGuard, createMemoryRoleStore,
  createRoleAdmin, createScopeResolver, loadCatalogue, loadPublicRoutes, pickAllowed, toHttp, withScope,
} from "./access.mjs";

const CATALOGUE = {
  version: "2026-12-01",
  permissions: {
    "order:read": {}, "order:list": {}, "order:update": {}, "order:export": {},
    "profile:read": { self: true }, "consent:write": { self: true, event: null },
    "report:run": { event: "data.export" },
    "role:assign": { event: null }, "role:approve": { event: null },
  },
  roles: {
    "support-agent": { permissions: ["order:read", "order:list", "profile:read", "consent:write"] },
    "order-clerk": { permissions: ["order:read", "order:list", "order:update"] },
    analyst: { permissions: ["report:run", "order:export"], privileged: true },
    "role-admin": { permissions: ["role:assign"], privileged: true },
    "access-approver": { permissions: ["role:approve"], privileged: true },
  },
};
const ORDERS = [
  { id: "o1", tenantId: "t1", status: "open" }, { id: "o2", tenantId: "t2", status: "open" },
  { id: "o3", tenantId: "t1", status: "closed" }, { id: "o4", tenantId: "t2", status: "closed" },
];
const TENANT = { s1: "t1", s2: "t1", svc: "t1", an1: "t1" };

function setup({ denialAlert, auditAllowed, secondApprover } = {}) {
  const audit = [];
  const alerts = [];
  const terminated = [];
  const errors = [];
  let now = Date.parse("2026-12-24T10:00:00.000Z");
  const roleStore = createMemoryRoleStore({
    actors: { u1: "user", u2: "user", s1: "staff", s2: "staff", an1: "staff", a1: "staff", a2: "staff", ap1: "staff", job1: "service", svc: "service" },
    assignments: [["s1", "support-agent"], ["s2", "order-clerk"], ["an1", "analyst"], ["a1", "role-admin"], ["a2", "role-admin"],
      ["ap1", "access-approver"], ["svc", "order-clerk"]],
  });
  const d = {
    audit, alerts, terminated, errors, roleStore,
    tick: (ms) => { now += ms; },
    catalogue: loadCatalogue(CATALOGUE),
    auditRecorder: { fail: false, write: async (a, b) => { if (d.auditRecorder.fail) throw new Error("audit down"); audit.push(b ?? a); } },
    alertSink: { raise: async (name, details) => { alerts.push({ name, ...details }); } },
    clockSource: { now: () => new Date(now) },
    eventLogger: { error: (message, fields) => { errors.push({ message, ...fields }); } },
    sessionStore: { terminateAllFor: async (id) => { terminated.push(id); } },
    scopeResolver: createScopeResolver({
      order: async (actorId) => (TENANT[actorId] ? { tenantId: TENANT[actorId] } : null),
      report: async (actorId) => ({ tenantId: TENANT[actorId] }),
    }),
    publicRoutes: loadPublicRoutes([{ method: "get", path: "/health", owner: "platform-lead", reason: "load balancer probe" }]),
    denialAlert, auditAllowed,
  };
  d.guard = createAuthorizationGuard(d);
  d.roles = createRoleAdmin({ ...d, authorizationGuard: d.guard, secondApprover });
  return d;
}

const match = (filter) => (o) => Object.entries(filter).every(([k, v]) => o[k] === v);
const orders = {
  findOne: async (filter) => ORDERS.find(match(filter)) ?? null,
  exists: async (id) => ORDERS.some((o) => o.id === id),
  find: async (filter) => ORDERS.filter(match(filter)),
};
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));
const denied = (d) => d.audit.filter((e) => e.eventType === "authz.denied");

// ---- Policy ----------------------------------------------------------------------------------------------------

test("T01 the catalogue loads, is frozen, and refuses unknown permissions, bad ids and unknown keys", () => {
  const c = loadCatalogue(CATALOGUE);
  assert.equal(c.version, "2026-12-01");
  assert.ok(Object.isFrozen(c) && Object.isFrozen(c.role("analyst")) && Object.isFrozen(c.role("analyst").permissions));
  assert.throws(() => c.role("analyst").permissions.push("order:update"));
  const variants = [
    { ...CATALOGUE, version: undefined },
    { ...CATALOGUE, roles: { x: { permissions: ["order:delete"] } } },
    { ...CATALOGUE, permissions: { ...CATALOGUE.permissions, "Order Read": {} } },
    { ...CATALOGUE, permissions: { ...CATALOGUE.permissions, "order:approve": {} } },            // no event derivable
    { ...CATALOGUE, permissions: { ...CATALOGUE.permissions, "order:purge": { event: "auth.signin" } } },
    { ...CATALOGUE, roles: { x: { permissions: [], superuser: true } } },
    { ...CATALOGUE, permissions: { ...CATALOGUE.permissions, "order:peek": { self: "yes", event: null } } },
  ];
  for (const v of variants) assert.throws(() => loadCatalogue(v), /permission catalogue/);
});

test("T02 the route scan finds routes with no check outside the D3 list, and unknown permissions", () => {
  const c = loadCatalogue(CATALOGUE);
  const pub = loadPublicRoutes([{ method: "GET", path: "/health", owner: "platform-lead", reason: "probe" }]);
  const result = auditRoutes(c, pub, [
    { method: "get", path: "/health", permission: null },
    { method: "GET", path: "/orders/:id", permission: "order:read" },
    { method: "DELETE", path: "/orders/:id", permission: null },
    { method: "POST", path: "/orders/:id/refund", permission: "order:refund" },
  ]);
  assert.deepEqual(result, { unguarded: ["DELETE /orders/:id"], unknownPermission: ["POST /orders/:id/refund -> order:refund"] });
  assert.throws(() => loadPublicRoutes([{ method: "GET", path: "/status", owner: "platform-lead" }]), /reason is required/);
  assert.throws(() => loadPublicRoutes([{ method: "GET", path: "/status", reason: "probe" }]), /owner is required/);
  const d = setup();
  assert.equal(d.guard.isPublic("get", "/health"), true);
  assert.equal(d.guard.isPublic("POST", "/health"), false);
});

// ---- Enforcement -----------------------------------------------------------------------------------------------

test("T04 a permission not in the catalogue, or an error inside the check, is refused with 403 and recorded", async () => {
  const d = setup();
  for (const p of ["order:refund", "constructor", "__proto__", "toString"])
    await rejectsWith(d.guard.require("s2", p), 403, "forbidden");
  assert.deepEqual(denied(d).map((e) => e.failureCategory), ["unknown_permission", "unknown_permission", "unknown_permission", "unknown_permission"]);

  d.roleStore.failNext = true;
  assert.equal(await d.guard.allows("s2", "order:read"), false);
  assert.equal(denied(d).at(-1).failureCategory, "check_error");
  assert.ok(d.errors.length === 1 && !JSON.stringify(d.errors).includes("s2"));

  d.auditRecorder.fail = true;                                    // an allowed on-behalf read that cannot be audited
  assert.equal(await d.guard.allows("s1", "profile:read", "u1"), false);
  d.auditRecorder.fail = false;
  await rejectsWith(d.guard.require("nobody", "order:read"), 403);   // unknown actor
  await rejectsWith(d.guard.require(undefined, "order:read"), 401);
  await rejectsWith(d.guard.findInScope("job1", "order:read", "o1", orders), 403);
});

test("T04 a resource with no scope rule, or a rule that returns no filter, is refused", async () => {
  const d = setup();
  d.roleStore.addActor("s9", "staff");                           // order-clerk with no tenant: rule returns null
  await d.roleStore.transaction((tx) => d.roleStore.assign(tx, "s9", "order-clerk"));
  await rejectsWith(d.guard.findInScope("s9", "order:read", "o1", orders), 403);
  await rejectsWith(d.guard.scopedFilter("s9", "order:list", {}, ["status"]), 403);
  await assert.rejects(createScopeResolver({}).filterFor("s1", "order"), /no scope rule/);
  assert.throws(() => withScope({ status: "open" }, {}, ["status"]), /non-empty/);
});

test("T05 roles, ids and tenant sent in the request do not change the decision", async () => {
  const d = setup();
  const forgedActor = { id: "u1", type: "staff", roles: ["role-admin"], tenantId: "t2" };
  await rejectsWith(d.guard.require(forgedActor, "order:read"), 403);              // roles come from roleStore only
  const filter = await d.guard.scopedFilter("s2", "order:list", { tenantId: "t2", status: "open", ownerId: "x" }, ["status", "tenantId"]);
  assert.deepEqual(filter, { status: "open", tenantId: "t1" });                    // scope wins, unknown fields dropped
  const deniedEvent = (await d.guard.allows(forgedActor, "order:read"), denied(d).at(-1));
  assert.equal(deniedEvent.actorType, "user");                                     // from the store, not the request
});

test("T06 a job under its own identity is limited to its own permissions; a service acting for a user uses the user's", async () => {
  const d = setup();
  await rejectsWith(d.guard.require("job1", "order:read"), 403);                   // job has no role
  assert.equal(await d.guard.allows("svc", "order:read"), true);                   // service's own permission
  await rejectsWith(d.guard.findInScope("u1", "order:read", "o1", orders), 403);   // on behalf of u1: u1's rights
  assert.equal((await d.guard.findInScope("svc", "order:read", "o1", orders)).id, "o1");
  await rejectsWith(d.guard.findInScope("svc", "order:read", "o2", orders), 404);  // and its own scope
});

// ---- Records, lists and fields ---------------------------------------------------------------------------------

test("T07 another tenant's record returns the same 404 as a missing one, for every action; only real hits are logged", async () => {
  const d = setup();
  for (const p of ["order:read", "order:update"]) {
    const outOfScope = await d.guard.findInScope("s2", p, "o2", orders).catch((e) => e);
    const missing = await d.guard.findInScope("s2", p, "o999", orders).catch((e) => e);
    assert.deepEqual(toHttp(outOfScope), toHttp(missing));
    assert.deepEqual(toHttp(missing), { status: 404, body: { ...NOT_FOUND_BODY } });
  }
  const export404 = await d.guard.findInScope("an1", "order:export", "o4", orders).catch((e) => e);
  assert.equal(toHttp(export404).status, 404);
  assert.deepEqual(denied(d).map((e) => [e.failureCategory, e.resourceId]),
    [["out_of_scope", "o2"], ["out_of_scope", "o2"], ["out_of_scope", "o4"]]);   // o999 never logged
  assert.equal((await d.guard.findInScope("s2", "order:read", "o1", orders)).id, "o1");
});

test("T07 another person's self-service record returns 404, not 403", async () => {
  const d = setup();
  await rejectsWith(d.guard.require("u1", "consent:write", "u2"), 404, "not_found");   // consent utility call shape
  await rejectsWith(d.guard.require("u1", "profile:read", "u2"), 404, "not_found");
  assert.equal((await d.guard.require("u1", "consent:write", "u1")).self, true);
});

test("T08 a caller without the action's permission gets 403 whatever record it names", async () => {
  const d = setup();
  for (const id of ["o1", "o2", "o999"]) {
    const err = await d.guard.findInScope("s1", "order:update", id, orders).catch((e) => e);
    assert.deepEqual(toHttp(err), { status: 403, body: { ...FORBIDDEN_BODY } });
  }
  await rejectsWith(d.guard.require("u1", "order:read"), 403);
  await rejectsWith(d.guard.require("u1", "report:run", "u1"), 403);                  // not a self permission
});

test("T09 staff on another person's record: refused without a role, audited with both ids with one; own record is self", async () => {
  const d = setup();
  await rejectsWith(d.guard.require("s2", "profile:read", "u1"), 404);              // clerk has no profile role
  const decision = await d.guard.require("s1", "profile:read", "u1", { requestId: "req-1" });
  assert.deepEqual([decision.onBehalf, decision.self], [true, false]);
  assert.deepEqual(d.audit.at(-1), { eventType: "data.read", outcome: "success", actorId: "s1", actorType: "staff",
    subjectId: "u1", resourceType: "profile", requestId: "req-1" });
  const count = d.audit.length;
  const own = await d.guard.require("s2", "profile:read", "s2");                    // staff, but self
  assert.deepEqual([own.self, own.onBehalf, d.audit.length], [true, false, count]);
});

test("T10 a search or export naming another tenant returns only in-scope rows and an in-scope count", async () => {
  const d = setup();
  const filter = await d.guard.scopedFilter("s2", "order:list", { tenantId: "t2" }, ["status", "tenantId"]);
  const rows = await orders.find(filter);
  assert.deepEqual(rows.map((r) => r.id), ["o1", "o3"]);
  assert.equal(rows.length, ORDERS.filter((o) => o.tenantId === "t1").length);
  const exp = await d.guard.scopedFilter("an1", "order:export", { tenantId: "t2", status: "closed" }, ["status", "tenantId"]);
  assert.deepEqual((await orders.find(exp)).map((r) => r.id), ["o3"]);
  await rejectsWith(d.guard.scopedFilter("s1", "order:export", {}, []), 403);
});

test("T11 an update body with roles, ownerId or tenantId leaves them unchanged", () => {
  const record = { id: "o1", tenantId: "t1", ownerId: "u1", roles: ["customer"], status: "open" };
  const body = JSON.parse('{"status":"closed","tenantId":"t2","ownerId":"u2","roles":["admin"],"__proto__":{"isAdmin":true}}');
  const updated = { ...record, ...pickAllowed(body, ["status"]) };
  assert.deepEqual(updated, { ...record, status: "closed" });
  assert.equal(updated.isAdmin, undefined);
});

// ---- Roles -----------------------------------------------------------------------------------------------------

test("T13 a non-admin cannot assign a role; a privileged role waits for a second approver", async () => {
  const d = setup();
  await rejectsWith(d.roles.assign("s1", "u1", "order-clerk"), 403);
  assert.deepEqual(await d.roles.assign("a1", "s1", "order-clerk"), { status: "assigned" });
  const pending = await d.roles.assign("a1", "s2", "analyst");
  assert.equal(pending.status, "pending");
  assert.deepEqual((await d.roleStore.rolesFor("s2")).roles, ["order-clerk"]);          // not yet granted
  await rejectsWith(d.roles.approve("s1", pending.requestId), 403);                     // approver needs role:approve
  assert.deepEqual(await d.roles.approve("ap1", pending.requestId), { status: "assigned" });
  assert.deepEqual((await d.roleStore.rolesFor("s2")).roles, ["order-clerk", "analyst"]);
  await rejectsWith(d.roles.approve("ap1", pending.requestId), 409);                    // only once
  await rejectsWith(d.roles.assign("a1", "s2", "no-such-role"), 400);
});

test("T13 two approvals of one request at the same time: exactly one succeeds", async () => {
  const d = setup();
  await d.roleStore.transaction((tx) => d.roleStore.assign(tx, "a2", "access-approver"));
  const { requestId } = await d.roles.assign("a1", "s2", "analyst");
  const results = await Promise.allSettled([d.roles.approve("ap1", requestId), d.roles.approve("a2", requestId)]);
  assert.deepEqual(results.map((r) => r.status).sort(), ["fulfilled", "rejected"]);
  assert.equal(results.find((r) => r.status === "rejected").reason.status, 409);
  assert.equal(d.audit.filter((e) => e.eventType === "role.assign").length, 1);
});

test("T13 self-approval fails: no grant to yourself, no approving your own request or your own access", async () => {
  const d = setup();
  await d.roleStore.transaction((tx) => d.roleStore.assign(tx, "a2", "access-approver"));
  await rejectsWith(d.roles.assign("a1", "a1", "order-clerk"), 403, "self_approval");
  const req = await d.roles.assign("a2", "s1", "analyst");
  await rejectsWith(d.roles.approve("a2", req.requestId), 403, "self_approval");       // the requester
  const forA2 = await d.roles.assign("a1", "a2", "analyst");
  await rejectsWith(d.roles.approve("a2", forA2.requestId), 403, "self_approval");     // the beneficiary
  assert.deepEqual((await d.roleStore.rolesFor("a2")).roles, ["role-admin", "access-approver"]);
  const noSecond = setup({ secondApprover: false });
  assert.deepEqual(await noSecond.roles.assign("a1", "s1", "analyst"), { status: "assigned" });   // D5 "any admin"
  await rejectsWith(noSecond.roles.assign("a1", "a1", "analyst"), 403, "self_approval");           // still no self-grant
});

test("T13 a role change whose audit write fails is rolled back", async () => {
  const d = setup();
  d.auditRecorder.fail = true;
  await assert.rejects(d.roles.assign("a1", "s1", "order-clerk"));
  d.auditRecorder.fail = false;
  assert.deepEqual((await d.roleStore.rolesFor("s1")).roles, ["support-agent"]);
});

test("T15 after a role is removed or a leaver is processed, the next request is refused and sessions are ended", async () => {
  const d = setup();
  assert.equal(await d.guard.allows("s2", "order:read"), true);
  assert.deepEqual(await d.roles.revoke("a1", "s2", "order-clerk"), { revoked: true });
  assert.equal(await d.guard.allows("s2", "order:read"), false);                        // live lookup, same "session"
  assert.deepEqual(d.terminated, ["s2"]);
  assert.deepEqual(await d.roles.revokeAll("a1", "an1"), { revoked: ["analyst"] });
  await rejectsWith(d.guard.require("an1", "report:run"), 403);
  assert.deepEqual(d.terminated, ["s2", "an1"]);
  await rejectsWith(d.roles.revoke("s1", "s2", "order-clerk"), 403);                    // only role admins
});

test("T15 if ending sessions fails, the role is already gone and the error reaches the caller", async () => {
  const d = setup();
  d.sessionStore.terminateAllFor = async () => { throw new Error("session store down"); };
  await assert.rejects(d.roles.revoke("a1", "s2", "order-clerk"), /session store down/);
  assert.equal(await d.guard.allows("s2", "order:read"), false);
});

// ---- Logging and alerts ----------------------------------------------------------------------------------------

test("T17 denials, role changes, privileged actions and D8 reads carry canonical fields and no personal data", async () => {
  const d = setup();
  await d.guard.allows("s1", "order:update", undefined, { requestId: "r1", resourceId: "o1" });
  await d.guard.require("an1", "report:run");                                           // privileged action
  await d.guard.require("s1", "profile:read", "u1");                                    // D8 read of another person
  await d.roles.assign("a1", "s1", "order-clerk");
  const [denial, privileged, read, role] = d.audit;
  assert.deepEqual(denial, { eventType: "authz.denied", outcome: "denied", actorId: "s1", actorType: "staff",
    resourceType: "order", resourceId: "o1", requestId: "r1", failureCategory: "no_permission" });
  assert.deepEqual([privileged.eventType, privileged.actorId, privileged.resourceType], ["data.export", "an1", "report"]);
  assert.deepEqual([read.eventType, read.actorId, read.subjectId], ["data.read", "s1", "u1"]);
  assert.deepEqual(role, { eventType: "role.assign", outcome: "success", actorId: "a1", actorType: "staff", subjectId: "s1",
    resourceType: "role", resourceId: "order-clerk", oldRoles: ["support-agent"], newRoles: ["support-agent", "order-clerk"] });
  const allowed = ["eventType", "outcome", "actorId", "actorType", "subjectId", "resourceType", "resourceId", "requestId",
    "failureCategory", "oldRoles", "newRoles", "requestedBy"];
  for (const e of d.audit) for (const k of Object.keys(e)) assert.ok(allowed.includes(k), `unexpected field ${k}`);
  await d.guard.require("s2", "order:read");                                            // ordinary own-scope use
  assert.equal(d.audit.length, 4);                                                      // D8 default: not logged
  const all = setup({ auditAllowed: "all" });
  await all.guard.require("s2", "order:read");
  assert.equal(all.audit.length, 1);
});

test("T17 an approved privileged role records who asked and who approved", async () => {
  const d = setup();
  const { requestId } = await d.roles.assign("a1", "s2", "analyst");
  await d.roles.approve("ap1", requestId);
  const e = d.audit.at(-1);
  assert.deepEqual([e.eventType, e.actorId, e.requestedBy, e.subjectId], ["role.assign", "ap1", "a1", "s2"]);
  await d.roles.revoke("a1", "s2", "analyst");
  assert.deepEqual([d.audit.at(-1).eventType, d.audit.at(-1).oldRoles, d.audit.at(-1).newRoles],
    ["role.revoke", ["order-clerk", "analyst"], ["order-clerk"]]);
});

test("T18 denials for one actor at the threshold raise one alert per window", async () => {
  const d = setup({ denialAlert: { threshold: 3, windowMinutes: 10 } });
  for (let i = 0; i < 2; i++) await d.guard.allows("u1", "order:read");
  await d.guard.findInScope("s2", "order:read", "o999", orders).catch(() => {});        // missing: not a denial
  assert.equal(d.alerts.length, 0);
  await d.guard.allows("u1", "order:read");
  await d.guard.allows("u1", "order:read");
  assert.deepEqual(d.alerts, [{ name: "authz-denied-threshold", actorId: "u1", count: 3, windowMinutes: 10 }]);
  d.tick(11 * 60_000);                                                                  // window rolls over
  for (let i = 0; i < 2; i++) await d.guard.allows("u1", "order:read");
  assert.equal(d.alerts.length, 1);                                                     // old denials no longer count
  await d.guard.allows("u1", "order:read");
  assert.equal(d.alerts.length, 2);                                                     // a new window, a new alert
});

test("T18 the default threshold is control 16's policy value", async () => {
  const d = setup();
  for (let i = 0; i < 19; i++) await d.guard.allows("u2", "order:read");
  assert.equal(d.alerts.length, 0);
  await d.guard.allows("u2", "order:read");
  assert.equal(d.alerts[0]?.count, 20);
});

test("T18 a privileged role change raises an alert; an ordinary one does not", async () => {
  const d = setup({ secondApprover: false });
  await d.roles.assign("a1", "s1", "order-clerk");
  assert.equal(d.alerts.length, 0);
  await d.roles.assign("a1", "s1", "analyst");
  await d.roles.revoke("a1", "s1", "analyst");
  assert.deepEqual(d.alerts.map((a) => [a.name, a.change, a.roleId, a.subjectId]),
    [["privileged-role-change", "assign", "analyst", "s1"], ["privileged-role-change", "revoke", "analyst", "s1"]]);
});

test("toHttp gives fixed bodies for 403 and 404 and hides unexpected errors", () => {
  assert.deepEqual(toHttp(new AccessError(404, "not_found", "anything")).body, NOT_FOUND_BODY);
  assert.equal(toHttp(new AccessError(403, "self_approval", "x")).body.error, "self_approval");
  const internal = toHttp(new Error("relation orders at /var/db/secret-path"));
  assert.equal(internal.status, 500);
  assert.ok(!JSON.stringify(internal.body).includes("secret-path"));
});
