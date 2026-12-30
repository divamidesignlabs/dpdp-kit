# Control 08: Unique IDs Only (every actor has its own ID, and people are referred to by an opaque ID, not by personal data)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 08 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Security safeguards, identification and pseudonymisation |
| DPDP | Act s.8(4), s.8(5); Rules r.6(1)(a), r.6(1)(b), r.6(1)(c), r.8(3). See `../reference/dpdp-law.md` |
| Also | NIST SP 800-53 IA-2, IA-4, AC-2; OWASP ASVS 5.0 V8; RFC 9562 (UUIDs) |
| Commencement | r.6 and r.8: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product has actors whose actions must be attributable and people who must not be named in URLs and logs |
| Owner (control) | Security lead |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `actorRegistry`, `identifierIssuer`, `identityMappingStore`, `sessionStore`, `redactionFilter`, `auditRecorder`, `identifierHasher` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/ids/` (`ids.mjs`, types in `ids.d.mts`, tests in `ids.test.mjs` named by T-ID) |
| Related controls | 05 Remove Unnecessary Fields, 06 SSO/MFA, 07 Role-Based Access, 11 OAuth2 and Tokens, 13 CRUD Logs, 14 Failed Attempts, 17 Delete Pipeline |

## 1. Objective

Every person, service, job and integration acts under its own ID, issued in one place and never reused, so that every
action is tied to one actor and access becomes visible "through appropriate logs" (r.6(1)(c)). Outside the service
that owns it, a person appears only as an opaque, random ID, in line with "obfuscation, masking or the use of virtual
tokens mapped to that personal data" (r.6(1)(a)); the mapping from ID to person sits in one restricted store.

## 2. Scope

**In scope:** the actor registry and ID issuing; shared, default, seeded, service and break-glass accounts; reuse of
login names, contact details and business codes; the actor in every record; IDs and personal data in URLs, logs, file
names, cache keys, queue messages and calls between services; IDs given to external recipients; the ID-to-person
mapping and who may read it; what happens to IDs when a person is erased.

**Owned elsewhere:** authentication, account linking and recovery (see 06); permissions, object checks and the access
review (see 07); session lifetime (see 09); claims in tokens the product issues (see 11); canonical log fields and the
closed event list (see 13); `identifierHasher` (see 14); log retention (see 15); erasure and the r.8(3) minimum (see 17).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | r.6(1)(a) | "securing of personal data through encryption, obfuscation, masking or the use of virtual tokens mapped to that personal data" | Rule |
| L2 | r.6(1)(b) | Appropriate measures to control access to the computer resources | Rule |
| L3 | r.6(1)(c) | "visibility on the accessing of such personal data, through appropriate logs"; visibility needs every action tied to one actor | Rule |
| L4 | r.8(3) | Personal data, associated traffic data and logs kept for at least one year from processing, then erased | Rule |
| L5 | s.8(4), s.8(5) | Appropriate technical and organisational measures; reasonable security safeguards. r.6 sits under them | Law |
| S1 | NIST SP 800-53 IA-2 | Unique identification and authentication of users and processes acting for them | Standard |
| S2 | NIST SP 800-53 IA-4 | Identifier management: issued by an authority, not reused | Standard |
| S3 | NIST SP 800-53 AC-2 | Account management: disable inactive and unneeded accounts, review | Standard |
| S4 | OWASP ASVS 5.0 V8 | Authorisation on every access; an identifier is not an authorisation | Standard |
| S5 | RFC 9562 | UUIDv4: 122 random bits | Standard |
| S6 | OWASP | No default, vendor, seeded or test accounts in production | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

The law does not name actor IDs or opaque identifiers; they are how logs give visibility (L3) and how personal data is
obfuscated outside the service that needs it (L1).

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | ID format outside the service | Random everywhere / sequential key inside, random ID outside / sequential everywhere | Sequential keys allowed inside one service, a random UUIDv4 (122 random bits) outside it, because sequential IDs invite enumeration and leak volumes | Engineering lead |
| D2 | Reuse of login names and contact details | Never / after the r.8(3) minimum and any longer retention end / immediately | Never reuse an actor ID; block reuse of login names, contact details and business codes until every record that refers to them is erased (see 17), because old records must not point to a new person | Security lead and DPO |
| D3 | Machine identities | One per service / one per service and per scheduled job / one per job run | One per service and per job, with a run ID in each record, because it keeps actions separable | Security lead |
| D4 | Break-glass accounts | None / named accounts, each checked out by one person | Named accounts, checked out by one person at a time, every use alerted and reviewed, because a shared emergency login breaks accountability | Security lead |
| D5 | Typed identifier in security logs | Keyed hash in general logs, raw value only in a restricted auth store / always keyed hash / raw | Keyed hash from `identifierHasher` (see 14) in general logs, because investigators can still match values without spreading personal data | Security lead and DPO |
| D6 | Different IDs per external recipient | Same ID for all / different per recipient where they do not need to correlate | Different per recipient, because it stops recipients joining records about one person | DPO |
| D7 | Who may look up the person behind an ID | A named role with each lookup recorded / any support user / the owning service only | A named role, each lookup recorded | DPO |
| D8 | Inactive account period | Disable after N days without use / flag for review only | Staff and service accounts disabled after 90 days unused (policy); end-user accounts follow 17 | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Actors and accounts

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every kind of actor (user, staff, admin, service, job, integration) is listed in `actorRegistry` with its ID format, owner and `actorType` from 13; jobs and integrations are `service`, each under its own ID | MUST | S2 | T01 |
| R02 | Every actor has its own ID, and one credential is not used by more than one actor | MUST | S1 | T02 |
| R03 | Shared, group or generic accounts used by people do not exist; break-glass accounts follow D4 | MUST | L3 | T03 |
| R04 | Default, vendor, seeded and test accounts do not exist in production | MUST | S6 | T03 |
| R05 | Each service, job and integration has its own identity with least privilege, and that identity is refused at interactive sign-in | MUST | S1 | T04 |
| R06 | A special value (0, -1, "system") never stands for an actor or carries privilege; a request with no verified actor is refused. `actorType: system` is only the alertable unattributed-write case (see 13) | MUST | P1 | T05 |
| R07 | Accounts no longer tied to a person, or inactive past D8, are disabled, and `actorRegistry` is reviewed with the access review (see 07) | MUST | S3 | T06 |
| R08 | Account creation, disabling and deletion are recorded through `auditRecorder` as `data.create`, `data.update` or `data.delete` with `resourceType: account`; role changes: see 07 | MUST | L3 | T06 |

### 5.2 Issuing and reuse

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R09 | IDs are issued only by `identifierIssuer`; a caller never chooses or supplies one | MUST | S2 | T07 |
| R10 | An ID is never reassigned, and login names, contact details and business codes (employee or customer numbers) are not reissued within the D2 period, counting soft-deleted rows | MUST | S2 | T07 |
| R11 | Email, phone and login name are attributes, never the key of the account; changing them never moves the account to another person | MUST | P1 | T08 |

### 5.3 Attribution

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R12 | The actor in every audit record comes from the verified session in `sessionStore`, never from a header or body field | MUST | L3 | T09 |
| R13 | An automated action is recorded with `actorType: service` and the job's or service's own ID, plus the person's ID as `subjectId` when it acts for someone | MUST | L3 | T09 |

### 5.4 Opaque IDs, no personal data

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R14 | IDs shown outside the owning service are random, from a secure generator, with at least 122 random bits, and do not encode name, role, host or time | MUST | S5 | T10 |
| R15 | Names, emails, phone numbers, national IDs and login names never appear in URL paths or query strings, file names, cache keys or queue messages | MUST | L1 | T11 |
| R16 | Logs hold opaque IDs, not personal data, and every log writer passes through `redactionFilter`; fields follow 13 | MUST | L1 | T12 |
| R17 | Claims in tokens the product issues: see 11. Email or name from an external ID token is never copied into logs, URLs or internal tokens | MUST | P1 | T12 |
| R18 | Each external recipient gets the ID chosen in D6 | MUST | L1 | T13 |
| R19 | The ID-to-person mapping lives in `identityMappingStore`, readable only by the D7 role, with every lookup recorded | MUST | L3 | T14 |
| R20 | An ID is never treated as a secret or a permission; every record access is checked (see 07) | MUST | S4 | T15 |

### 5.5 Erasure

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R21 | Audit records about an erased person keep only the opaque ID and are not rewritten or deleted before their log period ends (see 15) | MUST | L4 | T16 |
| R22 | On erasure, the ID-to-person mapping is restricted to the r.8(3) purposes and deleted when the minimum ends; personal data erasure: see 17 | MUST | L4 | T16 |

## 6. Record specification

The registry and mapping hold no personal data: identifiers are kept only as 14's keyed hash, and the person's
details stay in the host's own store, keyed by the actor ID. Table SQL: `../utilities/ids/README.md`.

| Record | Field | Required | Set by | Notes |
|---|---|---|---|---|
| Actor | `actorId` | Yes | `identifierIssuer` | Random UUIDv4 (D1); never reassigned, kept after erasure (R09, R10) |
| Actor | `actorType`, `kind` | Yes | Server code | `user`, `staff`, `service`; a service names `service`, `job` or `integration` (D3) |
| Actor | `owner` | Services | Server code | The owning role |
| Actor | `status` | Yes | Registry | `active`, `disabled`, `deleted` (soft), `restricted`, `erased` |
| Actor | `breakGlass`, `heldBy`, `heldSince` | Break-glass | Registry | One holder at a time (D4) |
| Actor | `createdAt`, `lastUsedAt` | Yes | `clockSource` | D8 is counted from the last use |
| Identifier claim | `hash`, `kind`, `actorId`, `retiredAt` | Yes | `identifierHasher` | Login name, contact or business code as a keyed hash; a retired claim still blocks reuse for D2 |
| Public ID | `namespace`, `internalKey`, `publicId`, `subjectId`, `restricted` | Yes | `identityMappingStore` | A random ID per internal key, or per recipient and person (`recipient:<id>`, D6) |

## 7. Lifecycle

```mermaid
stateDiagram-v2
    [*] --> active: identifierIssuer issues a random ID (data.create)
    active --> active: login name or contact changed, ID kept (data.update)
    active --> disabled: no longer needed or unused past D8 (data.update)
    active --> deleted: soft delete, claims kept for D2 (data.delete)
    disabled --> deleted
    deleted --> restricted: 17 restricts (mapping only for r.8(3) purposes)
    active --> restricted
    restricted --> erased: 17 erases after the r.8(3) minimum (mapping and claims deleted, opaque ID kept)
    erased --> [*]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report every place actors are defined, every shared, default or seeded account, every
   "system" value, and where personal data appears in URLs, logs, file names, cache keys and messages. Resolve the
   bindings, then ask D1–D8.
2. **Build** `actorRegistry` and `identifierIssuer` (D1, D2) with retired login names and contact details kept as
   `identifierHasher` claims. Reference: `../utilities/ids/README.md`.
3. **Remove** shared and seeded accounts; create per-service and per-job identities (D3) and break-glass accounts (D4).
4. **Take** the actor only from `sessionStore` at every entry point; refuse requests with none.
5. **Move** personal data behind `identityMappingStore` (D6, D7); replace it with opaque IDs in URLs, keys and messages.
6. **Route** every log writer through `redactionFilter`; apply D5 with `identifierHasher` (see 14).
7. **Write** actor ID and type into every record through `auditRecorder`.
8. **Connect** erasure to 17 (the mapping is one of its stores).
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/ids/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. From server/src/dpdp/ the kit is ../../../ (see the utility README).
import { createActorRegistry, createIdentityMap, createRedactionFilter, requireActor } from "../../../dpdp-kit/skill/utilities/ids/ids.mjs";

const actorRegistry = createActorRegistry({ adapter, identifierHasher, auditRecorder, clockSource, alertSink, sessionStore },
  { purposeId: "account-admin", reuse: "after-erasure", inactiveDays: 90 });          // also the identifierIssuer (D2, D8)
const identityMappingStore = createIdentityMap({ adapter, auditRecorder, clockSource, alertSink, authorizationGuard,
  recipientRegister }, { purposeId: "customer-support", recipientIds: "per-recipient", lookup: "role" });   // D6, D7
const redactionFilter = createRedactionFilter({ secretStore });                           // every log writer

async function createStaff(req, loginName) {
  const ctx = auditContext.fromRequest(req);                                              // actor from the session (R12)
  requireActor(ctx);                                                                      // no 0, -1 or "system" (R06)
  return actorRegistry.register(ctx, { actorType: "staff", loginName });                  // random ID, data.create (R08, R09)
}
async function orderLink(order) {                                                         // sequential key inside (D1)
  return `/orders/${await identityMappingStore.publicIdFor("order", order.id, { subjectId: order.customerId })}`;   // R14, R15
}
// D5: failed sign-in records carry 14's identifierHash, never the typed value (see 14).
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `const actor = req.headers["x-user-id"] ?? 0;` | The caller chooses the actor, and a missing one becomes "system" (0) | R06, R12 |
| `res.redirect(\`/reset/${user.email}\`)` | Personal data in the URL, the access log and the browser history | R15 |
| `logger.info(\`login ok for ${user.email} phone ${user.phone}\`)` | Personal data in the log | R16 |
| `await signIn("support-desk", sharedPassword)` | One login for a whole team; no action is attributable | R03 |
| `GET /users/1042` -> `/users/1043` | The next number is another person's record and leaks volumes | R14, R20 |
| `INSERT user(loginName = "user.one")` after the old "user.one" was deleted | Old records now point to a new person | R10 |
| `db.users.insert({ ...req.body })` with an `id` in the body | The caller chose the ID | R09 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/ids/ids.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Register a user, staff, service, job and integration; register a service without kind or owner and an actor of type `system`; search the code for other login paths, jobs and integrations | `actorRegistry` lists every actor type with its own ID and owner; the bad registrations are refused; the code search finds nothing outside it | T, unit; E |
| T02 | R02 | Register many actors; insert a duplicate ID directly; register a second account with the same login name in another letter case; sign in with the login name | No two actors share an ID; the duplicate is refused; the second account is refused; the credential maps to one account only | T, unit |
| T03 | R03, R04 | Register person accounts named `admin`, `support-desk`, `test.user1`; search the production user store for shared, generic, default, seeded or test accounts; check out a break-glass account as one staff member, then as another, then sign in with it | Generic names refused; the search finds none; the second check-out is refused; break-glass use raises an alert and is recorded with the holder | T, unit; E |
| T04 | R05 | Sign in interactively as a service identity, in several letter cases and widths | Refused each time, with an alert; each service and job uses its own identity | T, unit; E |
| T05 | R06 | Send a request with no actor, with `x-user-id: 0`, and with actor `-1` or `system`; search the audit trail | Refused with 401 and nothing written; no audit record has actor 0 or -1, and `actorType: system` appears only as `unattributed` with an alert (see 13) | T, unit and end to end |
| T06 | R07, R08 | Leave a staff and a service account unused past D8 and a user account too; run the inactivity job; create, disable and delete a test account; check the last registry review | The staff and service accounts are disabled and their sessions ended, the user is not; each create, disable and delete leaves an audit record with actor and time; the last review is recorded | T, unit; E |
| T07 | R09, R10 | Create an actor with a caller-supplied `id` or `actorId`; soft-delete a test account, then create one with the same login name, email or business code | The caller ID is rejected; each reuse is refused within D2; the actor ID itself is never reused | T, unit |
| T08 | R11 | Change a test user's login name and email | Old audit records still point to the same ID; the old login name gives no access and is not reissued to another person | T, unit |
| T09 | R12, R13 | Send a forged actor in a header and in the body; run a job that acts on a person's account; sign up on a public route | The audit record names the session's actor; the body field is refused; the job's record has `actorType: service`, its own ID and the person as `subjectId`; a sign-up names the new account | T, unit and end to end |
| T10 | R14 | Take a sample of 1,000 external IDs; feed counters, time-ordered and low-entropy IDs to the same check; search the code for `Math.random` and counters used as IDs | The sample is random UUIDv4 with no sequence; the others are caught; the code search finds none | T, unit; E |
| T11 | R15 | Run a test journey; check access logs, URLs, file names, cache keys and queue messages for the test email, phone and name and for sequential IDs in URLs | None found; the checker reports kind and place, never the value | T, unit and end to end |
| T12 | R16, R17 | Sign in, edit a profile and fail a sign-in, including an SSO sign-in; search the logs; pass a log line and an external ID token through `redactionFilter` | No raw test identifiers outside the D5 store and no email copied from an external ID token; opaque IDs kept | T, unit and end to end |
| T13 | R18 | Send the same test person to two recipients; send to a recipient not in `recipientRegister` | Two different IDs where D6 requires it, each stable; the unknown recipient is refused | T, unit |
| T14 | R19 | Read `identityMappingStore` as an ordinary user and as support without the D7 role, then as the D7 role; repeat with the audit store down | The first two are refused and recorded as denials; the D7 lookup returns the person and writes one `data.read`; with the audit store down, 503 and no answer | T, unit |
| T15 | R20 | Change an ID in the URL to another person's record; send a malformed, an unknown and a restricted ID | Refused (see 07); the same 404 for all three | T, unit (404 only) and end to end |
| T16 | R21, R22 | Erase a test person through 17: restrict, then erase after the minimum | Audit records still exist, unchanged, with only the opaque ID; while restricted the mapping resolves only for the D7 role, recorded, and gives no new recipient ID; after erasure the mapping and claims are gone and the ID is not reassigned | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| `actorRegistry` export and account review records | `actorRegistry.list()`, the access review (07) | Retention period in 15 |
| Sample audit records for a person, a job and an on-behalf action | Audit trail (13), test fixtures | Retention period in 15 |
| Log, URL and token samples (test data) showing opaque IDs only; the `redactionFilter` field list | Test run, `PERSONAL_FIELDS` in the utility | Retention period in 15 |
| The mapping-store access list and sample lookup records | 07's catalogue (`identity:lookup`), `data.read` records with `resourceType: identity-mapping` | Retention period in 15 |
| Test report mapping T01–T16 to R01–R22 | CI artefact | Retention period in 15 |

## 11. Known limitations and decisions for counsel

1. **Generator strength (T10):** a sample check cannot prove a generator is cryptographic; the code review must
   confirm IDs come from the platform's secure generator (the utility uses `crypto.randomUUID`).
2. **Hash key rotation:** login names and contacts are claimed as 14's keyed hash. Rotating that key changes every
   claim; plan it with 12 and 14.
3. **Personal data in identity tokens (R17)** is tagged policy: the law does not name token claims; it follows from
   r.6(1)(a) and 11 owns the claims the product issues.
4. **Generic-name refusal** catches common shared names at registration only; accounts that predate it need the
   production search in T03.
