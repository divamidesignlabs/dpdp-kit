# Control 05: Remove Unnecessary Fields (collect, keep, show and send only the data a specified purpose needs, and encrypt the high-risk fields that remain)

**DPDP:** Act s.4, s.6(1), s.8(7); Rules r.3(b)(i), r.6(1)(a), r.8(3).
**Also:** OWASP API Security Top 10 2023 (API3 object property level authorisation); OWASP ASVS 5.0 V14 (data protection).
**Type:** Feature
**Applies when:** Always
**Bindings:** `dataInventory`, `purposeRegister`, `retentionSchedule`, `fieldAllowList`, `fieldCipher`, `secretStore`, `redactionFilter`, `erasureQueue`, `auditRecorder` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 01 Privacy Notice, 04 Purpose Restriction, 07 Role-Based Access, 08 Unique IDs Only, 13 CRUD Logs, 17 Delete Pipeline, 19 Downloadable Data, 26 Secrets, 27 Data Flows, 28 Mask PII Non-Prod

## Requirement

What the law asks: personal data may be processed only for a lawful purpose (s.4). Consent is "limited to such personal data as is necessary for such specified purpose"; in the Act's illustration, a telemedicine app's consent does not extend to the phone's contact list even if the person ticked it (s.6(1)). The notice gives an "itemised description" of the data (r.3(b)(i)), so every field must be known. Data is erased once the purpose is no longer served, unless a law requires it (s.8(7)), after the r.8(3) one-year minimum. Safeguards include "encryption, obfuscation, masking or the use of virtual tokens" (r.6(1)(a)).
What the control means in the app: every personal-data field is in `dataInventory` with a purpose and retention. A field with no purpose is not collected. Inputs, responses, exports and partner payloads use explicit field lists, never whole records. High-risk fields that remain are encrypted at field level.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Who signs off "necessary"** — options: purpose owner plus legal / engineering alone. Default: purpose owner plus legal, because necessity is judged against the purpose (s.6(1)).
- **D2 Doubtful fields** (for example date of birth, gender, salary, government ID) — options: keep with a written purpose / make optional / remove. Default: remove or make optional unless a purpose or a law needing it is written down, because the law allows only what the purpose needs.
- **D3 High-risk fields** — options: government IDs, financial account and card data, health, biometrics, precise location, children's data / a team list. Default: the first list, plus anything a sectoral law names (`TBD — owner`), because a leak of these causes the most harm.
- **D4 Field encryption method** — options: application-level envelope encryption with keys in a KMS / database column encryption. Default: application-level envelope encryption, because a database dump or a read replica then exposes only ciphertext.
- **D5 Stored request snapshots and raw partner responses** — options: do not store / store reduced to inventoried fields with a retention / store in full. Default: store reduced, with retention from `retentionSchedule`, because full copies duplicate every field.
- **D6 Unknown input fields** — options: reject with 400 / drop and log. Default: reject with 400, because silent drops hide client bugs and mass-assignment probes.

## Rules

**Necessity** (tag `s.6(1)` covers fields used under consent; for fields used only under s.7 the same rule is `s.4; policy`)
- Every personal-data field MUST be in `dataInventory` with its purpose ids from `purposeRegister`, data class and retention. (s.6(1); s.4; policy)
- A field with no purpose signed off under D1 MUST NOT be collected or stored. (s.6(1); s.4; policy)
- Each doubtful field MUST have a recorded D2 decision. (s.6(1); s.4; policy)
- Each `dataInventory` field MUST map to a data class in `purposeRegister`, from which the notice's itemised list is generated (see 01). (r.3(b)(i))
- Forms, imports, SDKs and integrations MUST collect only inventoried fields that an active purpose needs, even if the person offered more. (s.6(1); s.4; policy)
- Optional fields MUST be marked optional and MUST NOT block the main task. (s.6(1); s.4; policy)

**Input and output**
- Writes MUST bind only fields in the operation's writable `fieldAllowList`. A request with any unknown field MUST be rejected with 400 and change nothing (D6); other controls refer here. (OWASP API Security Top 10 2023; policy)
- Every response MUST be built from an explicit field list for that caller and purpose, never by serialising a stored record. (OWASP API Security Top 10 2023)
- Exports and outbound payloads MUST each have their own field list, agreed with the recipient and listed in 27; calls between internal services MUST carry only the fields the callee needs. (s.6(1); s.4; policy)
- Where a screen needs only part of a value, the response MUST carry only that part. (r.6(1)(a))
- Personal data MUST NOT appear in URLs or query strings, or be persisted in `localStorage`, `sessionStorage` or IndexedDB (tokens: see 09). (OWASP ASVS 5.0 V14)
- Logs and error messages MUST pass through `redactionFilter` (fields: see 13). (r.6(1)(a))

**Storage**
- Fields listed in D3 MUST be encrypted at field level with `fieldCipher`, keys held in `secretStore` (see 26), and decrypted only in code paths that need the value. (r.6(1)(a))
- Each decryption of a D3 field MUST be audited. (r.6(1)(c))
- Snapshots and raw partner responses MUST follow D5 and carry a retention from `retentionSchedule`. (s.8(7))
- A field or column removed from use MUST stop being collected at once; its data class MUST go, per affected person, to `erasureQueue.request({ subjectId, classIds, trigger: "field_removed" })` so that 17 erases it after the r.8(3) minimum. (s.8(7), r.8(3))
- Test, training and analytics copies MUST follow 28. (see 28)

**Change control**
- A new or changed personal-data field MUST have an inventory entry and a D1 sign-off before release. (s.6(1); s.4; policy)
- CI MUST compare responses and payloads with their field lists and fail on an extra field. (policy)

## Implementation steps

1. Inspect the project and report: the data model with every personal-data field; how forms, imports and SDKs collect; how responses, exports and partner payloads are built; stored snapshots; existing encryption and masking; unused columns. Resolve bindings and ask D1–D6.
2. Build `dataInventory` from the model, map each field to `purposeRegister` (owner 04), and record D1 sign-offs and D2 decisions.
3. Remove or make optional the fields D2 rejects, in forms, imports and SDK configs.
4. Build `fieldAllowList` per write, response, export and outbound payload; replace whole-record serialisation.
5. Add `fieldCipher` (D4) for D3 fields with keys from `secretStore`; backfill existing rows; audit decryptions with `auditRecorder`.
6. Reduce snapshots (D5); set retention from `retentionSchedule`; route removed columns and expired copies to `erasureQueue`.
7. Route logs and errors through `redactionFilter`.
8. Add the CI field-list test and the release review for new fields.
9. Turn each Verify line into a test; report each Rule as Met / Partly met / Not met with proof.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
async function updateProfile(subjectId: string, body: Record<string, unknown>) {
  const writable = await fieldAllowList.writable("profile.update");     // e.g. ["displayName", "taxId"]
  const unknown = Object.keys(body).filter((k) => !writable.includes(k));
  if (unknown.length) throw new Error("400 unknown fields");             // D6
  const update: Record<string, unknown> = {};
  for (const k of writable) {
    if (!(k in body)) continue;
    const field = await dataInventory.field("profile", k);
    update[k] = field.highRisk ? await fieldCipher.encrypt(String(body[k]), field.keyId) : body[k];
  }
  return update;                                                          // persisted by the caller
}

async function profileResponse(row: Record<string, unknown>, callerRole: string) {
  const fields = await fieldAllowList.response("profile", callerRole);   // explicit, per caller
  const out: Record<string, unknown> = {};
  for (const f of fields) out[f] = row[f];
  return out;                                                             // high-risk fields stay ciphertext unless listed
}
```

## Bad pattern

```typescript
// BAD: whole record returned and whole body bound; new columns leak, callers set any field.
app.get("/profile/:id", async (req, res) => res.json(await db.profiles.findOne(req.params.id)));
app.put("/profile/:id", async (req) => Object.assign(await db.profiles.findOne(req.params.id), req.body));
// BAD: the SDK uploads the whole contact list "with consent" though no purpose needs it (s.6(1) illustration).
```

## Verify

- [ ] Search the schema for personal-data columns: each appears in `dataInventory` with purpose, class and retention.
- [ ] A field with no signed purpose does not exist in any form, table, response or payload.
- [ ] Each D2 field has a recorded decision.
- [ ] Add a field to the inventory and its class to `purposeRegister`: the notice's data list (01) shows it after regeneration.
- [ ] Network capture of each form, import and SDK shows only inventoried fields; device contacts or similar extras are not uploaded.
- [ ] Leave every optional field empty: the main task completes.
- [ ] A write with an extra field (`role`, `status`) returns 400 and changes nothing.
- [ ] Add a column to a table: no response changes.
- [ ] Each export and partner payload matches its field list exactly; a captured internal service call carries no field the callee does not use.
- [ ] A screen showing a masked value receives only the masked part.
- [ ] Grep access logs: no personal data in URLs or query strings; after a test session the browser storage inspector shows none.
- [ ] Submit an invalid form with personal data: the error and log line contain none of it.
- [ ] Read a D3 column directly from the database: ciphertext only; the key is not in the database or the repo.
- [ ] Each decryption of a D3 field creates an audit event.
- [ ] Stored snapshots contain only inventoried fields and have a retention set.
- [ ] A removed column's values are queued in `erasureQueue` and kept until one year after last processing.
- [ ] Test and analytics stores pass 28's checks.
- [ ] A branch adding a personal-data field without an inventory entry fails the release review.
- [ ] The CI field-list test fails when an extra field is added to a response.

## Evidence for audit

- `dataInventory` with purposes, sign-off owners and D2 decisions; answers to D1–D6.
- Field lists for writes, responses, exports and outbound payloads.
- Before-and-after samples of one response and one partner payload.
- A database read of a D3 field showing ciphertext, the key location in `secretStore`, and sample decryption audit events.
- Snapshot retention settings and `erasureQueue` entries for removed columns.
- CI run of the field-list test; test output for every Verify item.
