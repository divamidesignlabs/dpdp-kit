# Access utility (control 07 Implement Role-Based Access)

Reference implementation of [`controls/07-implement-role-based-access.md`](../../controls/07-implement-role-based-access.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `access.mjs` | Catalogue loader, D3 list and route scan, `authorizationGuard`, scope helpers, role assignment, in-memory `roleStore` |
| `access.d.mts` | TypeScript types for `access.mjs`: no `allowJs` and no hand-written types needed |
| `access.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/access/access.test.mjs`

## The API in one table

| Call | Answers | Refusal |
|---|---|---|
| `authorizationGuard.require(actorId, permission, subjectId?, ctx?)` | Returns the decision | Throws `AccessError`: **403** no permission for the action, **404** another person's record for a self-service permission, 401 no actor |
| `authorizationGuard.allows(actorId, permission, subjectId?, ctx?)` | `true` / `false` | Never throws; the refusal is still recorded |
| `authorizationGuard.findInScope(actorId, permission, id, { findOne, exists, subjectOf? })` | The record, read inside the caller's scope; with `subjectOf`, decided on the record's owner (self or on behalf) | 403 without the permission; **the same 404** for missing and out of scope |
| `authorizationGuard.scopedFilter(actorId, permission, filters, allowedFields)` | A query filter for list, search, count, export. The caller then writes `data.list` / `data.export` | 403 without the permission |
| `authorizationGuard.recordDenial(actorId, permission, category, ctx?)` | Records a denial your own code found, counted for the R20 alert | |
| `authorizationGuard.isPublic(method, path)` | Is the route on the D3 list | |
| `roleAdmin.assign / approve / revoke / revokeAll` | Role changes with D5 and D6 | 403, 400 unknown role, 409 request already closed |

**Permissions are one string, `resource:action`** (`order:read`, `consent:write`, `role:assign`). This reconciles
the call shapes other controls use: `require(actorId, "consent:write", subjectId)` (02, 03),
`require(actorId, "notice:publish")` (01) and `allows(actorId, "purpose:<id>")` (04) all work unchanged. The v1 form
`allows(actorId, "order", "read")` becomes `allows(actorId, "order:read")`.

**What `subjectId` means.** It is the person whose record is touched. `actorId == subjectId` is self access, whatever
the actor type: a staff member on their own record is self. A permission marked `self: true` is open to everyone on
their own record; on someone else's it needs a role, and without one the answer is 404, so the caller learns nothing
about the record. Every allowed on-behalf use is audited with both ids (R08), and so is every use through a
privileged role. For D8 "every decision", pass `auditAllowed: "all"`. Identity is the session's `actorId`;
the actor type and roles always come from `roleStore`, read live on every call (D4). Nothing else in the actor object
or the request is read.

**Errors are refusals.** An unknown permission, an unknown actor, a role-store error, an audit write that fails for an
allowed on-behalf or privileged use, or a resource with no scope rule: all refuse with 403. Nothing defaults to allow.
The guard writes its allowed-use records with `auditRecorder.write(event, { onFailure: "closed" })`, so a store outage
refuses the use instead of buffering it (13 D2 allows buffering only for reads nobody else needs refused; R04 here).

**Denials are best effort, never silent.** If the `authz.denied` record cannot be written, the request is still
refused, the denial still counts for R20, `eventLogger.error` is called, and `alertSink` gets `audit-write-failed`
unless the 13 recorder already raised it (its errors carry `code` `audit_unavailable` or `invalid_audit_event`).

**Every record has a `purposeId`** (13 D6, required by the 13 recorder's default): the call's `ctx.purposeId`, else the
permission's catalogue `purposeId`, else the guard's `securityPurposeId`. Denials and role events always use
`securityPurposeId` (conventions.md): a refusal is security monitoring, not the purpose the caller tried to use.
`securityPurposeId` is the purposeRegister id for access control and security monitoring, for example
`security-monitoring`. Pass `purposeRegister` (from `loadRegisters`, 27) to the guard and it refuses to start when
`securityPurposeId` or any catalogue `purposeId` is not registered.

**Request context.** Every call takes `ctx` (`require`, `allows`, `scopedFilter`) or the same fields in its query
object (`findInScope`): `{ requestId, sourceAddress, resourceId?, purposeId? }`. Pass the `auditContext.fromRequest(req)`
fields so each record links to the request (13).

**Who the actor is.** Pass the session's `actorId`, or `{ id, type }` from the server session. Type and roles come from
`roleStore`; `type` is used only to label a denial for an actor `roleStore` does not know. With neither, that denial is
recorded as `system` / `unattributed`, which the 13 recorder alerts on (13 R14).

## The catalogue file (R01)

Keep it in the repo, versioned, and have the tests read the same file (`docs/dpdp/permissions.json` is a good place):

```json
{
  "version": "2026-12-01",
  "permissions": {
    "order:read": {}, "order:list": {}, "order:update": {}, "order:export": {},
    "profile:read": { "self": true, "purposeId": "learner-support" },
    "consent:write": { "self": true, "event": null },
    "report:run": { "event": "data.export" },
    "role:assign": { "event": null }, "role:approve": { "event": null }
  },
  "roles": {
    "support-agent": { "permissions": ["order:read", "order:list", "profile:read", "consent:write"] },
    "analyst": { "permissions": ["report:run", "order:export"], "privileged": true },
    "role-admin": { "permissions": ["role:assign"], "privileged": true },
    "access-approver": { "permissions": ["role:approve"], "privileged": true }
  }
}
```

- `event`: the audit event written when the permission is used on someone else's record or through a privileged
  role. Derived from the action (`read` -> `data.read`, `update` -> `data.update`, ...). Any other action must set it,
  or set `null` when the action writes its own audit event (consent, role changes). `list`, `search` and `export`
  derive `null`: `data.list` and `data.export` need the row count and who was returned, known only after the query,
  so the caller writes them (see "Lists and exports"). Naming `data.list` or `data.export` here is refused.
- `purposeId` (optional): the purposeRegister id the permission's records carry. Without it, the guard's
  `securityPurposeId`.
- `privileged: true`: the role needs a second approver (D5), every change to it raises an alert, every use is audited.
  Mark every role that reaches personal data in bulk or administers others.
- `role:assign` and `role:approve` must exist for `createRoleAdmin`. Give them to different roles (D6).
- No wildcards and no super-user role: D2's default is break-glass accounts only (see 08).

`loadCatalogue` refuses a role that names an unknown permission, a bad id, an unknown key and a permission with no
event, then freezes the result.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/access/access.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/access/access.mjs`. If the deploy does not check out
submodules, copy the three code files into the project instead, and record that in `.dpdp-kit/project-bindings.md`.

```js
// server/src/dpdp/access.js (or .ts)
import { readFileSync } from "node:fs";
import { createAuthorizationGuard, createRoleAdmin, createScopeResolver, loadCatalogue, loadPublicRoutes, toHttp }
  from "../../../dpdp-kit/skill/utilities/access/access.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md:
import { auditRecorder, auditContext, alertSink, clockSource, eventLogger, sessionStore } from "./bindings.js";
import { roleStore } from "./role-store.js";                       // your database, see "Adapter" below

export const permissionCatalogue = loadCatalogue(JSON.parse(readFileSync("docs/dpdp/permissions.json", "utf8")));
const publicRoutes = loadPublicRoutes(JSON.parse(readFileSync("docs/dpdp/public-routes.json", "utf8")));   // D3
export const scopeResolver = createScopeResolver({
  order: async (actorId) => ({ tenantId: await tenantOf(actorId) }),   // every resource needs a rule, or it is refused
});
export const authorizationGuard = createAuthorizationGuard({
  catalogue: permissionCatalogue, roleStore, auditRecorder, alertSink, clockSource, scopeResolver, eventLogger, publicRoutes,
  securityPurposeId: "security-monitoring",                         // must be in purposeRegister
  purposeRegister,                                                  // optional: checks the purposes exist at start-up
  denialAlert: { threshold: 20, windowMinutes: 10 },              // the team's value from 16
});
export const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore, clockSource,
  securityPurposeId: "security-monitoring" });

app.get("/api/orders/:id", async (req, res) => {
  const { requestId, sourceAddress } = auditContext.fromRequest(req);   // 13
  try {
    const order = await authorizationGuard.findInScope(req.session.actorId, "order:read", req.params.id, {
      findOne: (filter) => db.orders.findOne(filter),               // filter = { id, ...scope }: scope inside the query
      exists: (id) => db.orders.exists(id),                         // only to log real out-of-scope hits
      requestId, sourceAddress,
    });
    res.json(order);
  } catch (error) {
    const { status, body } = toHttp(error);                         // 403, or the same 404 as a missing order
    res.status(status).json(body);
  }
});

```

For a missing record in your own code (outside `findInScope`), reply with `toHttp(new AccessError(404, ...))` or
`NOT_FOUND_BODY`, so missing and out of scope never differ. If your code finds a real out-of-scope hit, also call
`authorizationGuard.recordDenial(actorId, permission, "out_of_scope", { resourceId, requestId, sourceAddress })` so it is
recorded and counts towards the R20 alert.

### Records that belong to a person

For a record owned by one person (a learner's note, a patient's file), pass `subjectOf(record)`. The decision then
uses the record's owner: the owner reads it as self (with a `self: true` permission and no role), staff with a role
read it inside their scope as an on-behalf use, which is audited (R08), and a learner asking for someone else's record
gets the same 404 as for a missing one:

```js
const note = await authorizationGuard.findInScope(req.session.actorId, "note:read", req.params.id, {
  findOne: (filter) => db.notes.findOne(filter), exists: (id) => db.notes.exists(id),
  subjectOf: (note) => note.learnerId, requestId, sourceAddress,
});
```

For a caller with only a `self: true` permission and no role, `findOne` runs by id without a scope filter and the
owner check refuses afterwards: the answer is the right 404 and a logged denial, but the record has been read. Keep
`findOne` free of side effects (no read counters or "last viewed" updates); record those after `findInScope` returns.

`subjectId` instead of `subjectOf` is for a query that already filters on the person (`findOne` adds
`learnerId: subjectId` itself); never pass a subject taken from the URL to a query that does not.

### Lists and exports

`scopedFilter` checks the permission and returns the scoped filter; it writes no record, because `data.list` and
`data.export` must carry `rowCount` and the returned `subjectIds` (13 D1). Write it after the query:

```js
app.get("/api/orders", async (req, res) => {                     // wrap in the same try/catch with toHttp
  const ctx = auditContext.fromRequest(req);
  const filter = await authorizationGuard.scopedFilter(ctx.actorId, "order:list", req.query, ["status", "createdAfter"],
    { requestId: ctx.requestId, sourceAddress: ctx.sourceAddress });
  const rows = await db.orders.find(filter);                        // count and paging run on the same filter
  await auditRecorder.write({ ...ctx, eventType: "data.list", outcome: "success", resourceType: "order",
    purposeId: "order-support", filter, rowCount: rows.length, subjectIds: rows.map((r) => r.customerId) });
  res.json(rows);
});
```

| Binding | Called as |
|---|---|
| `roleStore` | Adapter below; `rolesFor(actorId)` on every decision |
| `scopeResolver` | `filterFor(actorId, resource)` returns a non-empty filter object. `createScopeResolver` builds one |
| `auditRecorder` | The 13 recorder with its defaults: `write(event, { onFailure: "closed" })` for allowed uses, `write(event)` for denials, `write(tx, event)` inside a role change. The type is `AuditWriter` |
| `securityPurposeId` | The purposeRegister id for access control and security monitoring, e.g. `security-monitoring`. Required by the guard and `roleAdmin` |
| `alertSink` | `raise("authz-denied-threshold", { actorId, count, windowMinutes })`, `raise("privileged-role-change", { change, roleId, actorId, subjectId })` |
| `sessionStore` | `terminateAllFor(actorId, { ctx: { actorId, actorType, requestId?, sourceAddress? } })`: end every session and refresh token of the person, with the admin as `ctx` so 09's `session.terminate` records name who removed the role. 09's `createSessions(...).sessionStore` fits as it is |
| `clockSource` | `now()` returns a `Date` |
| `eventLogger` (optional) | `error(message, fields)` when a check fails with an error; no ids or personal data |

**Repeated denials (R20).** The guard counts `authz.denied` per actor in the process and raises one alert per window.
The threshold is owned by control 16; `DEFAULT_DENIAL_ALERT` (20 in 10 minutes) is the kit's policy default. With
more than one server process the count is per process, so also run 16's SIEM rule on the `authz.denied` events.

**Routes (R02, T02).** In the host's test suite, list every registered route with the permission its handler checks
(`null` when none) and assert that `auditRoutes(permissionCatalogue, publicRoutes, routes)` returns two empty lists.

## Role changes (R15, R17)

```js
await roleAdmin.assign(req.session.actorId, targetId, "support-agent");   // { status: "assigned" }
await roleAdmin.assign(req.session.actorId, targetId, "analyst");         // privileged: { status: "pending", requestId }
await roleAdmin.approve(otherAdminSessionActorId, requestId);             // not the requester, not the target
await roleAdmin.revoke(req.session.actorId, targetId, "analyst");         // stops working on the next request
await roleAdmin.revokeAll(req.session.actorId, leaverId);                 // leaver: every role, sessions ended
```

Each method takes an optional last argument `{ requestId, sourceAddress }` (from `auditContext.fromRequest(req)`),
copied into the guard check and the role event.

- Nobody grants a role to themselves, and nobody approves a request they made or that gives them the role (D6).
- With `secondApprover: false` (D5 "any admin"), privileged roles are assigned at once; self-grant is still refused.
- The role row and its `role.assign` / `role.revoke` audit event (actor, person, old and new roles, and who asked when
  someone else approved) are written in one transaction; if the audit write fails, the role change is rolled back.
  The old roles are read inside that transaction (`rolesFor(targetId, tx)`), so two changes at once record the truth.
- A removed role stops working on the next request because `rolesFor` is read live, and `sessionStore.terminateAllFor`
  ends the person's sessions (D4), naming the admin. If `terminateAllFor` throws, the role is already gone and the error reaches the
  caller so it can retry.

Access reviews (D7, R18) are not in this utility: list holders with
`SELECT actor_id, role_id, granted_at FROM role_assignments ORDER BY role_id` and record each review in the
`access_reviews` table below.

## TypeScript

`access.d.mts` gives full types; no `allowJs` is needed. The adapter is generic over your transaction type:

```ts
import { createAuthorizationGuard, type RoleStore } from "../../../dpdp-kit/skill/utilities/access/access.mjs";
const roleStore: RoleStore<MyTx> = { /* seven methods, see below */ };
```

The guard satisfies the `authorizationGuard` the consent utility asks for, and the result of `createAuditRecorder`
(13) satisfies `AuditWriter`, the `auditRecorder` type of the guard, `roleAdmin` and consent, with no cast
(`../integration.check.mts` proves it). Requires `"moduleResolution": "node16"`, `"nodenext"` or `"bundler"`.

After changing `access.mjs` or `access.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/access/access.d.mts
node -e 'import("./skill/utilities/access/access.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/access/access.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Adapter

`createMemoryRoleStore()` in `access.mjs` is the readable reference. A database adapter implements seven methods.
Roles and permissions live in the catalogue file, not in a table; the table holds only who has which role.

| Method | PostgreSQL |
|---|---|
| `rolesFor(actorId, tx?)` | `SELECT a.actor_type, ra.role_id FROM accounts a LEFT JOIN role_assignments ra ON ra.actor_id = a.id WHERE a.id = $1`, on `tx` when given (a role change reads the old roles inside its transaction), else on the pool; `null` when no row; `{ actorType, roles }` otherwise. `accounts` is your actor table (control 08). Never cache it |
| `transaction(work)` | `BEGIN`; run `work(client)`; `COMMIT`, or `ROLLBACK` if it throws |
| `assign(tx, actorId, roleId, meta)` | `INSERT INTO role_assignments (actor_id, role_id, granted_by, requested_by, granted_at) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING` |
| `revoke(tx, actorId, roleId)` | `DELETE FROM role_assignments WHERE actor_id = $1 AND role_id = $2`; return `rowCount === 1` |
| `createRequest(tx, req)` | `INSERT INTO role_requests (target_id, role_id, requested_by, status, requested_at) VALUES (...) RETURNING id` |
| `getRequest(id)` | `SELECT * FROM role_requests WHERE id = $1` |
| `closeRequest(tx, id, outcome)` | `UPDATE role_requests SET status = 'approved', approver_id = $2, approved_at = $3 WHERE id = $1 AND status = 'pending'`; return `rowCount === 1` (stops a double approval) |

Map rows back to `{ id, targetId, roleId, requestedBy, status, at }` and return `id` as a string.

**SQLite with better-sqlite3 or `node:sqlite`:** the drivers are synchronous and `db.transaction()` cannot take an
async function. Open the transaction yourself with `BEGIN IMMEDIATE`, and put **every** call on the shared
connection, reads included, through one queue, so a `rolesFor` read never sees another caller's uncommitted role:

```js
let queue = Promise.resolve();
const queued = (fn) => { const run = queue.then(fn); queue = run.catch(() => {}); return run; };
const roleStore = {
  transaction: (work) => queued(async () => {
    db.exec("BEGIN IMMEDIATE");
    try { const out = await work(db); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; }
  }),
  rolesFor: (id, tx) => (tx ? selectRoles(id) : queued(async () => selectRoles(id))),   // with tx: already inside the queue
  getRequest: (id) => queued(async () => { /* SELECT ... */ }),
  // assign, revoke, createRequest, closeRequest run inside transaction(): do not queue them again
};
```

Your `auditRecorder.write(tx, event)` must write through the same `tx` (the same connection inside the same
transaction), or a failed audit write cannot roll the role change back.

## Tables (PostgreSQL)

Replace `app_rw` with the role the application connects as. It gets data rights only, no DDL and no admin rights
(R14).

```sql
CREATE TABLE role_assignments (
  actor_id TEXT NOT NULL, role_id TEXT NOT NULL,
  granted_by TEXT NOT NULL, requested_by TEXT NOT NULL, granted_at TEXT NOT NULL,
  PRIMARY KEY (actor_id, role_id),
  CHECK (granted_by <> actor_id)                                   -- D6 in the database too
);
CREATE TABLE role_requests (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  target_id TEXT NOT NULL, role_id TEXT NOT NULL, requested_by TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved')),
  requested_at TEXT NOT NULL, approver_id TEXT, approved_at TEXT,
  CHECK (requested_by <> target_id),
  CHECK (approver_id IS NULL OR (approver_id <> requested_by AND approver_id <> target_id))
);
CREATE TABLE access_reviews (                                      -- D7, R18: one row per role per review
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  role_id TEXT NOT NULL, reviewer_id TEXT NOT NULL, reviewed_at TEXT NOT NULL,
  holders_checked INTEGER NOT NULL, removed_actor_ids TEXT[] NOT NULL DEFAULT '{}', outcome TEXT NOT NULL
);

REVOKE ALL ON role_assignments, role_requests, access_reviews FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON role_assignments TO app_rw;
GRANT SELECT, INSERT, UPDATE (status, approver_id, approved_at) ON role_requests TO app_rw;
GRANT SELECT, INSERT ON access_reviews TO app_rw;
```

History of who had which role is in the `role.assign` and `role.revoke` audit events, not in this table.

## Limits

- **On-behalf scope.** `require(actorId, permission, subjectId)` checks the permission and self vs on-behalf. Whether
  that person is inside the staff member's scope (tenant, team) is the record check: read the person's record with
  `findInScope` and `subjectOf`.
- **Person-owned records without `subjectOf`.** `findInScope` without `subjectOf` or `subjectId` decides on the role and
  scope only: a person with no role is refused (403) even for their own record, and staff reads are not marked on
  behalf. Pass `subjectOf` for any record that belongs to a person.
- **Out-of-scope hits outside the guard** are recorded only if your code calls `recordDenial`. The R20 count is per
  process; 16's SIEM rule covers several processes.
- **Lists and exports** are audited by the caller after the query (see "Lists and exports"); the guard cannot know the
  rows.
- **Field allow-lists for writes** belong to control 05. `pickAllowed(body, fields)` is the minimal helper the scope
  code uses; keep role, owner and tenant fields out of every normal update list (R13).

## Other stacks

Port `access.mjs` and every test in `access.test.mjs`, keeping each T-ID in the test name.
