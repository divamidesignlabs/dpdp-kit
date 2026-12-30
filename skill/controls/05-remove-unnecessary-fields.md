# Control 05: Remove Unnecessary Fields (collect, keep, show and send only the data a specified purpose needs, and encrypt the high-risk fields that remain)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 05 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Data minimisation, field-level protection |
| DPDP | Act s.4, s.6(1), s.8(7); Rules r.3(b)(i), r.6(1)(a), r.6(1)(c), r.8(3) |
| Also | OWASP API Security Top 10 2023 (API3 object property level authorisation); OWASP ASVS 5.0 V14 (data protection) |
| Commencement | Rules r.3, r.6 and r.8: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data collects, stores and returns fields |
| Owner (control) | DPO or the authorised privacy contact, with each purpose owner |
| Owner (implementation) | Engineering lead of the product |
| Bindings | `dataInventory`, `purposeRegister`, `recipientRegister`, `retentionSchedule`, `fieldAllowList`, `fieldCipher`, `secretStore`, `redactionFilter`, `erasureQueue`, `auditRecorder`, `alertSink` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/minimise/` (`minimise.mjs`, types in `minimise.d.mts`, tests in `minimise.test.mjs` named by T-ID) |
| Related controls | 01 Privacy Notice, 04 Purpose Restriction, 07 Role-Based Access, 08 Unique IDs Only, 13 CRUD Logs, 17 Delete Pipeline, 19 Downloadable Data, 26 Secrets, 27 Data Flows, 28 Mask PII Non-Prod |

## 1. Objective

Every personal-data field the product holds is in `dataInventory` with a purpose and a retention. A field no purpose
needs is not collected (s.6(1), s.4). Inputs, responses, exports and partner payloads use explicit field lists, never
whole records, and the high-risk fields that remain are encrypted at field level (r.6(1)(a)).

## 2. Scope

**In scope:** every form, import, SDK and integration that collects personal data; every write that binds a request
body; every response, export, outbound payload and call between internal services; stored request snapshots and raw
partner responses; columns and fields removed from use.

**Owned elsewhere:** the `dataInventory` and `recipientRegister` format (see 27); the purpose check at use and
`purposeRegister` (see 04); the notice's itemised list (see 01); the r.8(3) minimum and erasure (see 17); log fields
(see 13); secrets and keys (see 26); token storage in the browser (see 09); test, training and analytics copies
(see 28).

## 3. Legal and standards basis

The tag `s.6(1)` covers fields used under consent; for fields used only under an s.7 legitimate use the same rule rests
on `s.4` and policy. Requirements based on necessity therefore cite L1, L2 and P1 together.

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.6(1) | Consent is "limited to such personal data as is necessary for such specified purpose". In the Act's illustration, a telemedicine app's consent does not extend to the phone's contact list even if the person ticked it | Law |
| L2 | s.4 | Personal data may be processed only for a lawful purpose | Law |
| L3 | r.3(b)(i) | The notice gives an "itemised description" of the personal data, so every field must be known | Rule |
| L4 | s.8(7) | Erase once the specified purpose is no longer served, unless a law requires retention | Law |
| L5 | r.6(1)(a) | Safeguards including "encryption, obfuscation, masking or the use of virtual tokens" | Rule |
| L6 | r.6(1)(c) | Visibility on the accessing of personal data, through appropriate logs | Rule |
| L7 | r.8(3) | At least one year of retention for the data and logs before erasure | Rule |
| S1 | OWASP API Security Top 10 2023, API3 | Object property level authorisation: no mass assignment, no excessive data exposure | Standard |
| S2 | OWASP ASVS 5.0 V14 | Data protection: no sensitive data in URLs or client-side storage | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Who signs off "necessary"? | Purpose owner plus legal / engineering alone | Purpose owner plus legal, because necessity is judged against the purpose (L1) | DPO |
| D2 | Doubtful fields (for example date of birth, gender, salary, government ID) | Keep with a written purpose / make optional / remove | Remove or make optional unless a purpose or a law needing it is written down, because the law allows only what the purpose needs | Purpose owner and legal |
| D3 | Which fields are high-risk? | Government IDs, financial account and card data, health, biometrics, precise location, children's data / a team list | The first list, plus anything a sectoral law names (`TBD — owner`), because a leak of these causes the most harm | DPO and security lead |
| D4 | Field encryption method | Application-level envelope encryption with keys in a KMS / database column encryption | Application-level encryption with keys in `secretStore`, because a database dump or a read replica then exposes only ciphertext | Security lead |
| D5 | Stored request snapshots and raw partner responses | Do not store / store reduced to inventoried fields with a retention / store in full | Store reduced, with retention from `retentionSchedule`, because full copies duplicate every field | Engineering lead and DPO |
| D6 | Unknown input fields | Reject with 400 / drop and log | Reject with 400, because silent drops hide client bugs and mass-assignment probes | Engineering lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Necessity

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every personal-data field is in `dataInventory` with its purpose ids from `purposeRegister`, data class and retention | MUST | L1, L2, P1 | T01 |
| R02 | A field with no purpose signed off under D1 is not collected or stored | MUST | L1, L2, P1 | T02 |
| R03 | Each doubtful field has a recorded D2 decision | MUST | L1, L2, P1 | T03 |
| R04 | Each `dataInventory` field maps to a data class in `purposeRegister`, from which the notice's itemised list is generated (see 01) | MUST | L3 | T04 |
| R05 | Forms, imports, SDKs and integrations collect only inventoried fields that an active purpose needs, even if the person offered more | MUST | L1, L2, P1 | T05 |
| R06 | Optional fields are marked optional and do not block the main task | MUST | L1, L2, P1 | T06 |

### 5.2 Input and output

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R07 | Writes bind only fields in the operation's writable `fieldAllowList`. A request with any unknown field is rejected with 400 and changes nothing (D6); other controls refer here | MUST | S1, P1 | T07 |
| R08 | Every response is built from an explicit field list for that caller and purpose, never by serialising a stored record | MUST | S1 | T08 |
| R09 | Exports and outbound payloads each have their own field list, agreed with the recipient and listed in 27; calls between internal services carry only the fields the callee needs | MUST | L1, L2, P1 | T09 |
| R10 | Where a screen needs only part of a value, the response carries only that part | MUST | L5 | T10 |
| R11 | Personal data does not appear in URLs or query strings, and is not persisted in `localStorage`, `sessionStorage` or IndexedDB (tokens: see 09) | MUST | S2 | T11 |
| R12 | Logs and error messages pass through `redactionFilter` (fields: see 13) | MUST | L5 | T12 |

### 5.3 Storage

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R13 | Fields of the D3 classes are encrypted at field level with `fieldCipher`, keys held in `secretStore` (see 26), and decrypted only in code paths that need the value | MUST | L5 | T13 |
| R14 | Each decryption of a D3 field is audited | MUST | L6 | T14 |
| R15 | Snapshots and raw partner responses follow D5 and carry a retention from `retentionSchedule` | MUST | L4 | T15 |
| R16 | A field or column removed from use stops being collected at once; its data class goes, per affected person, to `erasureQueue.request({ subjectId, classIds, trigger: "field_removed" })` so that 17 erases it after the r.8(3) minimum | MUST | L4, L7 | T16 |
| R17 | Test, training and analytics copies follow 28 | MUST | P1 | T17 |

### 5.4 Change control

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R18 | A new or changed personal-data field has an inventory entry and a D1 sign-off before release | MUST | L1, L2, P1 | T18 |
| R19 | CI compares responses and payloads with their field lists and fails on an extra field | MUST | P1 | T19 |

## 6. Field list specification

`fieldAllowList` is a reviewed file beside the registers (for example `docs/dpdp/field-lists.json`), one entry per
write, response per caller, outbound payload and snapshot. Loading it checks every entry against 27's registers.

| Field | Required | Notes |
|---|---|---|
| `kind` | Yes | `write` (R07), `response` (R08), `outbound` (R09) or `snapshot` (R15) |
| `store`, `purposeId` | Yes | Every field must be in `dataInventory` for that store, on a row that lists that purpose (R01, R02) |
| `fields` | Yes | The personal fields, by name. Never "all" |
| `nonPersonal` | No | Ids and timestamps that are not personal data; refused if `dataInventory` lists them |
| `required` | Write only | Every other field is optional (R06) |
| `recipientId` | Outbound only | Must be in `recipientRegister`, allowed for the purpose, with every class sent in its `dataClasses` (R09) |
| `partial` | Response, outbound | `{ field: { keepLast: n } }`: only that part leaves the server (R10) |

`fieldCipher` takes the D3 classes as `{ classId: keyId }`; a value is sealed in the kit's one format,
`v1:<base64url>` (AES-256-GCM, shared with 18, recognised by 19), bound to its store, field and person.

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report: the data model with every personal-data field; how forms, imports and SDKs
   collect; how responses, exports and partner payloads are built; stored snapshots; existing encryption and masking;
   unused columns. Resolve the bindings and ask D1–D6.
2. **Inventory:** build `dataInventory` from the model (27), map each field to `purposeRegister` (owner 04), and record
   D1 sign-offs and D2 decisions.
3. **Remove** or make optional the fields D2 rejects, in forms, imports and SDK configs.
4. **Field lists:** write `fieldAllowList` per write, response, export and outbound payload (§6); replace every
   whole-record serialisation and body spread with `bind` and `shape`.
5. **Encrypt:** add `fieldCipher` (D4) for D3 classes with keys from `secretStore`; seal before the write transaction
   opens; backfill existing rows (`findPlaintext`), then add a `CHECK (col LIKE 'v1:%')`; decryption writes its
   `auditRecorder` event itself.
6. **Snapshots:** reduce them (D5) with a `snapshot` list; retention from `retentionSchedule`; send removed classes
   to `erasureQueue` with `queueRemovedClass`.
7. **Logs:** route logs and errors through `redactionFilter`.
8. **Change control:** add the CI field-list test (`check`) and `inventoryGaps` to the release review.
9. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met,
   with proof.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/minimise/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/minimise/README.md).
import { loadFieldLists, createFieldCipher, toHttp } from "../../../dpdp-kit/skill/utilities/minimise/minimise.mjs";

const fieldAllowList = loadFieldLists(fieldListFile, { ...registers, retentionSchedule });   // refuses bad lists
const fieldCipher = createFieldCipher({ dataInventory, secretStore, auditRecorder, alertSink },
  { highRiskClasses: { "identity.govid": "field-key-govid" } });                            // D3 -> key name

export async function updateProfile(req, res) {
  try {
    const ctx = auditContext.fromRequest(req);                       // the person from the session, never the body
    const bound = fieldAllowList.bind("profile.update", req.body);   // 400 on any unknown field (D6)
    const row = await fieldCipher.seal({ store: "main", subjectId: ctx.actorId }, bound);   // before the transaction
    await saveProfile(ctx.actorId, row);
    const fresh = await loadProfile(ctx.actorId);
    res.json(fieldAllowList.shape("profile.self", fresh));           // explicit list; new columns never leak
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
}
// A screen that needs a D3 value: fieldCipher.open(ctx, { store, subjectId, purposeId }, row, ["taxId"])
// writes the data.read audit record first and refuses (503) if it cannot.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `res.json(await db.profiles.findOne(req.params.id))` | Whole record returned: new columns leak | R08 |
| `Object.assign(profile, req.body)` or `{ ...req.body, ownerId }` | Callers set any field, `role` and `status` included | R07 |
| The SDK uploads the whole contact list "with consent" though no purpose needs it | The s.6(1) illustration exactly | R05 |
| Dropping unknown fields silently | Hides client bugs and mass-assignment probes (D6) | R07 |
| Sending the full record to a partner "because they ignore the rest" | Not agreed with the recipient | R09 |
| `GET /search?email=a@b.in` | Personal data in URLs and access logs | R11 |
| Government ID in a plain column, or the key in the repo | A dump or replica exposes it | R13 |
| Decrypting in a list query or a shared helper "just in case" | Decryption without need and without audit | R13, R14 |
| Storing raw partner responses in full with no retention | Duplicates every field indefinitely | R15 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/minimise/minimise.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Search the schema for personal-data columns and compare with `dataInventory` (`inventoryGaps`); load a field list naming an uninventoried field | Each column is inventoried with purpose, class and retention; the list refuses to load | T unit, E |
| T02 | R02 | Load a write, response and snapshot list naming a field whose inventory row does not list the purpose; search forms, tables, responses and payloads | Refused each time; no field without a signed purpose exists | T unit, E |
| T03 | R03 | Check each D2 field against the recorded decisions | Each has a decision | E |
| T04 | R04 | Add a field to the inventory and its class to `purposeRegister`; regenerate the notice (see 01) | The notice's data list shows it | T, end to end |
| T05 | R05 | Network capture of each form, import and SDK; bind a body that carries a contact list | Only inventoried fields leave the device; the extra field is a 400 | T unit, end to end |
| T06 | R06 | Leave every optional field empty and submit; then omit a required one | The main task completes; the missing required field is a 400 | T unit, end to end |
| T07 | R07 | Write with an extra field (`role`, `status`, `__proto__`) and with a non-object body | 400 and nothing changes | T, unit |
| T08 | R08 | Add a column to a table and call each response | No response changes | T, unit |
| T09 | R09 | Compare each export and partner payload with its list; load a list for an unregistered or not-agreed recipient or class; capture an internal service call | Exact match; refused; no field the callee does not use | T unit, E |
| T10 | R10 | Load a screen that shows a masked value | The response holds only the part shown | T, unit |
| T11 | R11 | Grep access logs after a test session; inspect browser storage | No personal data in URLs, query strings or browser storage | T, end to end |
| T12 | R12 | Submit an invalid form with personal data; read the error and the log line | Neither contains it | T unit, end to end |
| T13 | R13 | Read a D3 column directly from the database; look for the key; open a value copied to another person; seal with a key under 32 bytes | Ciphertext only, in the `v1:` format; the key is not in the database or the repo; the copy does not decrypt; the short key is refused | T unit, database, E |
| T14 | R14 | Decrypt a D3 field; repeat with the audit store down and with a purpose that does not use the field | One `data.read` event with `dataClasses`; 503 and no value; 403 | T, unit |
| T15 | R15 | Store a snapshot; load a snapshot list with a class that has no retention | Only listed fields stored, each class with a retention; the list is refused | T unit, database |
| T16 | R16 | Remove a column from use while a list still carries its class, then after removing it | 409; then one `erasureQueue` job per person with `field_removed`, kept until one year after last processing (17) | T unit, E |
| T17 | R17 | Run 28's checks on test and analytics stores | They pass | T (see 28) |
| T18 | R18 | Open a branch that adds a personal-data column without an inventory entry | The release review (`inventoryGaps`) fails | T unit, E |
| T19 | R19 | Add an extra field to a response and run the CI field-list test | The test fails | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D6 answers, with who decided and when; D2 decisions per field | `.dpdp-kit/project-bindings.md` | Life of the product |
| `dataInventory` with purposes and sign-off owners | 27's register files | Life of the product |
| Field lists for writes, responses, exports and outbound payloads | `fieldAllowList` file and its review history | Life of the product |
| Before-and-after samples of one response and one partner payload | Captured per release | One year (L7) |
| A database read of a D3 field showing ciphertext, the key location in `secretStore`, and sample `data.read` events | CI artefact, audit trail (13) | One year (L7) |
| Snapshot retention settings and `erasureQueue` entries for removed classes | `retentionSchedule`, 17's job table | One year (L7) |
| CI run of the field-list test; test output mapping T01–T19 to R01–R19 | CI artefact | One year (L7) |

## 11. Known limitations and decisions for counsel

1. **D3 sectoral additions** are `TBD — owner`: the kit names the common high-risk classes, not every sectoral law.
   Until D3 lists a class, `fieldCipher` runs `provisional` and raises `field-cipher-no-high-risk`.
2. **The law does not name field-level encryption.** r.6(1)(a) lists encryption among "reasonable security
   safeguards"; field level for D3 classes is the kit's default (D4), not a legal mandate.
3. **"Necessary" is a judgement** (D1). The kit checks that a field is linked to a purpose; it cannot check that the
   purpose truly needs it.
4. **Removing one field of a multi-field class** sends the whole class to erasure; split the class in
   `dataInventory` first (27).
