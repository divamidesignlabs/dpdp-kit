# Control 07: Implement Role-Based Access (people reach only the records and actions their job needs)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 07 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, access control |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(b), r.6(1)(c). See `../reference/dpdp-law.md` |
| Also | OWASP ASVS 5.0 V8 (authorisation); OWASP API Security Top 10 (API1, API3, API5); NIST SP 800-53 AC-2, AC-5, AC-6 |
| Commencement | r.6 security safeguards: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always (any product where more than one person or service can reach personal data) |
| Not applicable when | Never for a product that holds personal data; a single-user tool with no server-side data records that in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `authorizationGuard`, `permissionCatalogue`, `roleStore`, `scopeResolver`, `sessionStore`, `auditRecorder`, `auditContext`, `eventLogger`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/access/` (`access.mjs`, types in `access.d.mts`, tests in `access.test.mjs` named by T-ID) |
| Related controls | 05 Remove Unnecessary Fields, 06 SSO/MFA, 08 Unique IDs Only, 09 Auto Logout, 10 SQLi/XSS, 13 CRUD Logs, 16 SIEM, 19 Downloadable Data |

## 1. Objective

Every request is checked on the server against an explicit permission and a scope (whose records), so a person or
service reaches only what its job needs, and the fiduciary can show who accessed what (s.8(5), r.6(1)(b), r.6(1)(c)).

## 2. Scope

**In scope:** every route, API, job, internal service and admin tool that reads or changes personal data; every
single-record, list, search, count and export query; role assignment, removal and review.

**Owned elsewhere:** field allow-lists and unknown-field handling (see 05); MFA for privileged roles (see 06); shared,
inactive and break-glass accounts (see 08); session lifetime (see 09); canonical log fields (see 13); alert
thresholds (see 16); cloud IAM (see 47).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.8(4) | "Appropriate technical and organisational measures" | Law |
| L2 | s.8(5) | "Reasonable security safeguards to prevent personal data breach" | Law |
| L3 | r.6(1)(b) | "Appropriate measures to control access to the computer resources" | Rule |
| L4 | r.6(1)(c) | "Visibility on the accessing of such personal data, through appropriate logs, monitoring and review" | Rule |
| S1 | OWASP ASVS 5.0 V8 | Server-side, deny-by-default authorisation at function, object and field level | Standard |
| S2 | OWASP API Security Top 10 (API1, API3, API5) and OWASP authorisation guidance | Object-level, property-level and function-level authorisation; identity from the session | Standard |
| S3 | NIST SP 800-53 AC-6 | Least privilege, including non-privileged accounts for everyday work | Standard |
| S4 | NIST SP 800-53 AC-5 | Separation of duties | Standard |
| S5 | NIST SP 800-53 AC-2 | Account management: removal on leaving or change of job | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Role model | Plain roles / roles plus scope (tenant, team, own records) / attribute-based rules | Roles plus scope, because most access to personal data depends on whose record it is | Engineering lead |
| D2 | Super-user bypass | None / named holders with every use logged / named break-glass accounts only (see 08) | No general bypass; break-glass accounts only, because a bypass silently skips every scope check | Security lead |
| D3 | Routes without a check | None / public routes in a reviewed list with owner and reason | Public routes in a reviewed list, because anything else should need a permission | Security lead |
| D4 | How fast a role change takes effect | Live lookup on every request / end the person's sessions on change | Both: permissions read live from `roleStore`, and sessions ended through `sessionStore` when a role is removed (policy) | Engineering lead |
| D5 | Who may assign roles | Any admin / admin plus a second approver for sensitive roles | A second approver for roles that reach personal data in bulk or administer others, because one compromised admin should not grant itself everything (NIST AC-5) | Security lead |
| D6 | Self-approval | Allowed / never / only with a logged exception | Never, because separation of duties is the point of an approval step | Security lead |
| D7 | Access review period | One period for all / shorter for privileged roles / event-driven only | Privileged roles every 3 months, other roles every 6 months (policy) | Security lead |
| D8 | Logging of allowed reads | Denials and privileged actions only / also reads of personal data / every decision | Denials, privileged actions, role changes and reads of other people's personal data, because r.6(1)(c) asks for visibility of access | Security lead and DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Policy

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | A permission catalogue (resource, action) and a role matrix exist as versioned files that the tests read | MUST | S1 | T01 |
| R02 | Every route that skips the check is in the D3 list with an owner and reason | MUST | L3 | T02 |

### 5.2 Enforcement

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R03 | Every request is checked on the server by `authorizationGuard`; a hidden button or client check is never the control | MUST | S1 | T03 |
| R04 | A request with no matching rule, or whose check fails or errors, is refused | MUST | S1 | T03, T04 |
| R05 | Identity, roles and scope come from the verified session, never from request input | MUST | S2 | T05 |
| R06 | Internal paths (jobs, other services, admin tools) reaching the same data use the same check with their own service identity (see 08) | MUST | S1 | T06 |
| R07 | Access to a record is decided on the original caller's permissions, not an intermediary service's | MUST | S1 | T06 |
| R08 | Self access is `actorId == subjectId`, whatever the `actorType`. A staff member acting on another person's record holds a role that permits it, and the action is audited with both `actorId` and `subjectId` | MUST | L4 | T09 |

### 5.3 Records, lists and fields

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | Every single-record request checks that the record is inside the caller's scope | MUST | S2 | T07 |
| R10 | List, search, count and export queries apply the caller's scope inside the query, so that filters cannot widen it | MUST | S2 | T10 |
| R11 | Object-level denial: a missing record and a record outside scope both return the same `404` with the same body | MUST | S1 | T07 |
| R12 | Function-level denial: a caller without the permission for the action gets `403`, whatever record it names | MUST | S1 | T08 |
| R13 | Role, owner, tenant and permission fields change only through the role-assignment path. Which fields an update may bind, and unknown fields: see 05 | MUST | S1 | T11 |
| R14 | The app's database account has only the rights it needs and no admin rights | MUST | S3 | T12 |

### 5.4 Roles

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R15 | Roles are assigned only through `roleStore` by defined admin roles, with the D5 approval and no self-approval (D6); the D6 rule also binds every other approval step in the product | MUST | S4 | T13 |
| R16 | Admins use a separate non-privileged role or account for everyday work | MUST | S3 | T14 |
| R17 | Roles are removed when a person leaves or changes job, and a removed role stops working within the D4 rule | MUST | S5, S1 | T15 |
| R18 | Role holders are reviewed at the D7 period, with outcome and removals recorded. MFA for privileged roles: see 06; shared and inactive accounts: see 08 | MUST | L4 | T16 |

### 5.5 Logging

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R19 | Every denial, role change (actor, person, old and new roles), privileged action and D8 read is recorded with the canonical fields (see 13) | MUST | L4 | T17 |
| R20 | Repeated denials for one actor (threshold: see 16) and any change to a privileged role raise an alert to `alertSink` | MUST | L4 | T18 |

## 6. Permission catalogue and role records

The catalogue is a versioned file in the repo (for example `docs/dpdp/permissions.json`), loaded by
`permissionCatalogue` at start-up. Format and loader: `../utilities/access/README.md`.

| Item | Required | Set by | Notes |
|---|---|---|---|
| `version` | Yes | Catalogue file | Changes with every edit; reviewed like code |
| Permission id | Yes | Catalogue file | `resource:action`, for example `order:read`, `consent:write`, `role:assign` |
| Permission `self` | No | Catalogue file | `true`: anyone may use it on their own record (`actorId == subjectId`) |
| Permission `event` | When not derivable | Catalogue file | Audit event for on-behalf and privileged use (D8); `null` when the action audits itself. List, search and export are `null`: the caller writes `data.list` / `data.export` after the query, with the row count (see 13) |
| Permission `purposeId` | No | Catalogue file | `purposeRegister` id on this permission's audit records; otherwise the guard's `securityPurposeId` (the security-monitoring purpose, which must be in `purposeRegister`) |
| Role id and permissions | Yes | Catalogue file | Every permission named must exist; no wildcards (D2) |
| Role `privileged` | No | Catalogue file | Second approver (D5), alert on change (R20), audited use (R19), shorter review (D7) |
| D3 entry: method, path, owner, reason | Yes, all four | D3 list file | A route not on the list needs a permission |
| Assignment: actor, role, granted by, requested by, at | Yes | `roleStore` | Granted by is never the actor (D6) |
| Request: target, role, requested by, status, approver, at | For privileged roles | `roleStore` | Approver is neither requester nor target (D6) |
| Review: role, reviewer, at, holders checked, removals, outcome | Yes | Review process | One per role per D7 period |

## 7. Role assignment flow

```mermaid
stateDiagram-v2
    [*] --> Requested: admin with role:assign asks (never for self)
    Requested --> Assigned: role not privileged, or D5 is "any admin"
    Requested --> Pending: privileged role
    Pending --> Assigned: a second person with role:approve approves (not requester, not target)
    Assigned --> Removed: revoke, leaver or job change
    Removed --> [*]: live lookup refuses the next request; sessions ended (D4)
```

Every arrow into Assigned or Removed writes `role.assign` or `role.revoke` in the same transaction as the change.

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project. Report where roles are stored, where checks run, how scope is computed, which routes have
   no check, and how internal jobs authenticate. Resolve the bindings and ask D1–D8.
2. **Catalogue:** write `permissionCatalogue` and the role matrix as a versioned file; load roles from `roleStore`.
3. **Guard:** put one `authorizationGuard` in front of every route and internal path, deny by default; record the D3
   list and add the route-scan test.
4. **Scope:** build `scopeResolver` to return a query filter per resource, and apply it in every single-record, list,
   search, count and export query.
5. **Fields:** apply the write allow-lists from 05; remove role, owner and tenant fields from normal update paths.
6. **Roles:** route assignment through `roleStore` with D5/D6 approvals; on removal, end sessions through
   `sessionStore`.
7. **Logging:** record denials, role changes, privileged actions and D8 reads with `auditRecorder`, each with a
   `purposeId` and the request's `requestId` and `sourceAddress`; refuse an allowed on-behalf or privileged use whose
   record cannot be written (R04); write `data.list` / `data.export` after each list or export query; send check errors
   to `eventLogger` and alerts to `alertSink`, with `clockSource` time for the denial window.
8. **Review:** schedule the D7 review and record each one.
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID, per role. Report each R-ID as Met, Partly met or
   Not met; failing tests block release.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/access/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Every dependency is a binding from project-bindings.md.
// Path is relative to your file; from server/src/dpdp/ it is ../../../ (see ../utilities/access/README.md).
import { createAuthorizationGuard, createRoleAdmin, loadCatalogue, toHttp } from "../../../dpdp-kit/skill/utilities/access/access.mjs";

// auditRecorder is the 13 recorder with its defaults; securityPurposeId is the purposeId of denials and role events.
const authorizationGuard = createAuthorizationGuard({
  catalogue: loadCatalogue(permissionsJson), roleStore, scopeResolver, auditRecorder, eventLogger, alertSink, clockSource,
  securityPurposeId: "security-monitoring",
});
const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore, clockSource,
  securityPurposeId: "security-monitoring" });

export async function getOrder(req, res) {
  const { requestId, sourceAddress } = auditContext.fromRequest(req);
  try {
    const order = await authorizationGuard.findInScope(req.session.actorId, "order:read", req.params.id, {
      findOne: (filter) => orders.findOne(filter),     // filter = { id, ...scope }: scope inside the query
      exists: (id) => orders.exists(id),               // logs authz.denied only for real out-of-scope hits
      subjectOf: (order) => order.customerId,          // the customer reads their own; staff reads are on behalf (R08)
      requestId, sourceAddress,
    });
    res.json(order);
  } catch (error) {
    const { status, body } = toHttp(error);            // 403 no permission; the same 404 as a missing order
    res.status(status).json(body);
  }
}

export async function searchOrders(req, res) {         // scope spread last: a tenantId filter cannot widen it
  const ctx = auditContext.fromRequest(req);
  const filter = await authorizationGuard.scopedFilter(ctx.actorId, "order:list", req.query, ["status"], ctx);
  const rows = await orders.find(filter);
  await auditRecorder.write({ ...ctx, eventType: "data.list", outcome: "success", resourceType: "order",
    purposeId: "order-support", filter, rowCount: rows.length, subjectIds: rows.map((r) => r.customerId) });   // see 13
  res.json(rows);
}
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `if (req.body.role === "admin") return next();` | Role taken from the request | R05 |
| Checking only that the user may "read orders", then `orders.findOne({ id: req.params.id })` | Any order is readable by id | R09 |
| `orders.find(req.query)` then `rows.filter((r) => r.tenantId === user.tenantId)` | Count and paging leak other records; the filter can name another tenant | R10 |
| `403` for another tenant's record but `404` for a missing one | Tells the caller the record exists | R11 |
| `Object.assign(user, req.body)` | A caller can send `{ "roles": ["admin"] }` | R13 |
| A `*` permission or an `isSuperUser` flag that skips the check | Silently skips every scope check | R04 |
| Roles cached in the session or token until it expires | A removed role keeps working | R17 |
| An admin approving their own role request | No separation of duties | R15 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/access/access.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Load the catalogue and matrix files that the role tests read; then load copies with a role naming an unknown permission, a bad id and an unknown key | Files are under version control; the copies are refused; the loaded catalogue cannot be changed | T unit, E |
| T02 | R02 | List every registered route with the permission it checks; compare the routes with none against the D3 list; load a D3 entry without owner or reason | Every unchecked route is on the list; no route names a permission missing from the catalogue; the entry is refused | T unit (`auditRoutes`) and host route scan |
| T03 | R03, R04 | Call a protected route directly with the button hidden, and with another HTTP method | Refused (`403`, `404` or `405`), never served | T, end to end |
| T04 | R04 | Ask for a permission not in the catalogue; force an error inside the role lookup and inside the scope rule; make the audit store fail for an on-behalf read | Refused with `403` each time, the read included (not buffered); `authz.denied` recorded with the reason | T, unit |
| T05 | R05 | Send `role`, `userId` or `tenantId` in the body, a header or the actor object | The decision and the scope are unchanged | T unit and end to end |
| T06 | R06, R07 | Run a job under its own identity against data outside its permission; have a service fetch a record for a user who could not reach it | Both refused | T unit and end to end |
| T07 | R09, R11 | Change the ID to another person's or tenant's record for read, update, delete and export; repeat with a missing ID | `404` each time, identical in status and body to the missing ID; only the real out-of-scope hits are logged | T unit and end to end |
| T08 | R12 | Call an action without its permission, naming an existing, an out-of-scope and a missing record | `403` each time, same body | T, unit |
| T09 | R08 | As staff without a permitting role, act on another person's record; repeat with one; as staff, read your own record | Refused; then allowed and audited with both `actorId` and `subjectId`; own record treated as self, no on-behalf record | T, unit |
| T10 | R10 | Run a search and an export with a filter naming another tenant | Only in-scope rows; the total count matches the in-scope rows | T unit and end to end |
| T11 | R13 | Send a sign-up or update body with `roles`, `ownerId` or `tenantId` (unknown-field handling: see 05) | On a route with a 10 schema, refused with `400` (10 R05) before any handler; otherwise those fields are unchanged | T unit and end to end |
| T12 | R14 | As the app's database account, try to create a user, drop a table and read another schema | All refused | T, database |
| T13 | R15 | As a non-admin, assign a role; as an admin, assign a privileged role; approve it as the requester, as the target, then as a second person; approve it twice at once; grant a role to yourself; check every other approval step in the product for self-approval | Refused; pending; refused twice, then assigned; one approval succeeds; refused; no approval step accepts self-approval | T unit, E |
| T14 | R16 | List the holders of admin roles and their accounts | Each admin has a separate everyday account or role without admin rights | E, I |
| T15 | R17 | Remove a role, and process a test leaver; send the next request from that person's existing session | Refused; the person's sessions are ended | T unit and end to end |
| T16 | R18 | Read the last D7 review record for each role | Within the period, with reviewer, outcome and removals | E |
| T17 | R19 | Trigger a denial, a role change, an approved privileged role, a privileged action and a D8 read; read the audit records; make a denial's audit write fail | Each has the canonical fields with a `purposeId` and `requestId`; role changes carry old and new roles and who asked; no tokens or personal data; the failed denial write reaches `eventLogger` and one alert | T, unit |
| T18 | R20 | Exceed the denial threshold (see 16) for one actor; let the window pass and exceed it again; change a privileged role and an ordinary one | One alert per window; an alert for the privileged change only | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| Permission catalogue and role matrix with version history; the D3 list | Repo history | Life of the product |
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Role assignment records with approvals; the latest access review with removals | `roleStore`, review records | Log retention period (see 15) |
| Sample audit records for a denial, a role change and a privileged action | Test fixtures, audit store | Log retention period (see 15) |
| Database grants for the app's account | Schema export, CI artefact | Life of the product |
| Test report mapping T01–T18 to R01–R20: allow, deny, escalation, out-of-scope and list-scoping cases | CI artefact | Log retention period (see 15) |

## 11. Known limitations and decisions for counsel

1. **The law does not name a model.** r.6(1)(b) asks for "appropriate measures to control access"; roles plus
   scope (D1) and the review periods (D7) are the kit's defaults, not legal values.
2. **D8 depth:** whether every read of personal data must be logged is a risk decision for the DPO; the default logs
   reads of other people's records only.
3. **Alert thresholds** are owned by 16. The reference utility counts denials per process; production detection runs
   in the SIEM.
4. **On-behalf scope:** whether a permitted staff member may reach a particular person (tenant, team) is checked by
   reading that person's record inside scope (R09), not by the role alone.
