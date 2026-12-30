# Registers utility (control 27 Document Data Flows)

Reference implementation of [`controls/27-document-data-flows.md`](../../controls/27-document-data-flows.md).
Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `registers.mjs` | Strict validation of `dataInventory`, `purposeRegister` and `recipientRegister`, and frozen read-only lookups |
| `registers.d.mts` | TypeScript types for `registers.mjs`: no `allowJs` and no hand-written types needed |
| `registers.test.mjs` | One test per verification case a unit test can prove, named by T-ID |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/registers/registers.test.mjs`

The registers are files in the repo (control 27 D1), so there is no storage adapter. The utility does not read files
and does not parse YAML: you read and parse them, and it checks the result. That keeps it free of dependencies and
lets the project choose the format.

## What it checks

`loadRegisters(input, options)` refuses to return anything if one problem is found, and lists **every** problem
(`error.problems`, each with `path`, `code` and `message`), not just the first:

| Check | Code | Control 27 |
|---|---|---|
| Every required field is present; values have the right form | `missing`, `bad_value`, `bad_type` | R03, R05 |
| No unknown key, at the top of a file, in an entry or in a nested object | `unknown_key` | R17 |
| No repeated purpose or recipient id; one inventory row per data class per store (D2) | `duplicate` | R17 |
| A file is a list, or `{ version, _comment?, <list key> }` | `bad_register_shape` | R17 |
| Purpose data classes and recipient data classes exist in `dataInventory` | `unknown_class` | R16 |
| Purpose ids named by inventory rows and recipients exist | `unknown_purpose` | R16 |
| Recipients named by a purpose exist | `unknown_recipient` | R16 |
| A purpose and a recipient list each other, both ways | `recipient_purpose_mismatch` | R16 |
| A recipient gets only classes its purposes use; an inventory row's purposes list its class | `class_outside_purpose`, `class_purpose_mismatch` | R16 |
| A purpose on s.7(b)–(i) names the law, order or duty in `groundBasis` (see 04) | `missing` | R16 |
| A processor has a dated contract with `securityClauses: true` | `processor_contract` | R06 |
| A store or recipient outside India has a `transferCheck` with a date, the s.16(1) result, s.16(2) and r.15 | `transfer_unchecked`, `missing` | R07, R10 |
| A store or recipient in a country on `restrictedCountries`, or checked `restricted`, blocks the load | `transfer_blocked` | R08 |
| A data class marked `localisation.indiaOnly` (s.16(2) law, or r.13(4) for an SDF) has no store or recipient outside India, or with an unknown country | `localisation` | R09, R11 |

`TBD — <owner>` (with an em dash) is accepted where D3 allows unknowns and listed in `report.tbd`. It is **not**
accepted for: ids, a processor's contract date and security clauses, a transfer check, or a localisation basis.

`report` also lists every transfer outside India (`report.transfers`) and every purpose of an s.9(3) kind
(tracking, profiling, advertising) with no `exemption`, with the child-data rows that feed it
(`report.childRestricted`). That one is a flag, not a refusal: an adult-only advertising purpose is lawful, and the
per-person refusal for children happens at use (04, 32).

## Register format

Field by field: control 27 §6. Each file is a list of entries, or an object:

```yaml
# docs/dpdp/recipient-register.yaml
version: "4"
recipients:
  - id: captcha-provider
    name: Example CAPTCHA Inc.          # identity, for 19's "shared with" list
    role: processor
    dataClasses: [network.ip]
    purposeIds: [abuse-prevention]
    ground: s.7(a)                      # consent, or one exact s.7 clause, or "TBD — owner"
    country: US
    region: us-east
    contract: { ref: DPA-12, date: "2026-10-01", securityClauses: true, eraseOnInstruction: true }
    transferCheck: { date: "2026-12-01", s16_1: clear, s16_2: none, r15: none, by: privacy owner }
    codeRef: src/auth/captcha.ts
```

The same content as JSON is `{ "version": "4", "recipients": [ { "id": "captcha-provider", ... } ] }`. List keys:
`inventory`, `purposes`, `recipients`. Only `version`, `_comment` and the list key may sit at the top.

**YAML traps.** Quote dates and country codes. A YAML 1.1 parser reads `NO` (Norway) as `false`; the loader then
refuses it with a hint. An unquoted date may come back as a `Date`: the loader turns a valid `Date` into
`YYYY-MM-DD`, so both forms load the same (tested in T02).

**Project keys.** Unknown keys are refused so a typo (`retension`) cannot pass. To keep your own fields (for
example 01's notice text, or 33's sub-processor approver), allow them by name; they are copied unvalidated and
cannot redefine a kit field:

```js
loadRegisters(input, { extraKeys: { purposeRegister: ["status", "dataItems"], recipientRegister: ["approvedBy"] } });
```

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/registers/registers.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/registers/registers.mjs`. If the deploy does not
check out submodules, copy the code files into the project and record that in `.dpdp-kit/project-bindings.md`.

```ts
// server/src/dpdp/registers.ts
import { readFileSync } from "node:fs";
import { parse } from "yaml";            // any YAML parser; `yaml` (YAML 1.2) keeps dates and NO as strings
import { loadRegisters } from "../../../dpdp-kit/skill/utilities/registers/registers.mjs";
import { consentStore, objectionRegister, accountIsActive } from "./bindings.js";

// Path from this source file to the repo root. If the server runs compiled code from another folder, resolve the
// path from a configured root instead.
const docs = new URL("../../../docs/dpdp/", import.meta.url);
const read = (file: string) => parse(readFileSync(new URL(file, docs), "utf8"));
// JSON instead: const read = (file: string) => JSON.parse(readFileSync(new URL(file, docs), "utf8"));

export const { dataInventory, purposeRegister, recipientRegister, report } = loadRegisters(
  {
    dataInventory: read("data-inventory.yaml"),
    purposeRegister: read("purpose-register.yaml"),
    recipientRegister: read("recipient-register.yaml"),
  },
  { restrictedCountries: [], groundFor },    // s.16(1) list: TBD, kept current by the D5 owner
);

// Does this person still have a ground for this purpose? Used only by purposeRegister.classesOnlyFor.
async function groundFor(subjectId: string, purposeId: string): Promise<boolean> {
  const p = purposeRegister.get(purposeId);
  if (!p) return true;                                       // unknown: keep the data
  if (p.ground === "consent") {
    for (const channel of p.channels?.length ? p.channels : [undefined])
      if (await consentStore.hasConsent(subjectId, purposeId, channel)) return true;
    return false;
  }
  if (p.ground === "s.7(a)" && (await objectionRegister.has(subjectId, purposeId))) return false;
  if (p.ground.startsWith("s.7(")) return accountIsActive(subjectId);   // your rule for when an s.7 use ends
  return true;                                               // "TBD — owner": keep the data until the ground is set
}
```

The load runs once at start-up, and a wrong register stops the app with every problem in the error message
(`RegisterError`, status 500, code `registers_invalid`). Register content is not personal data, so the message is
safe to log; `toHttp(error)` still answers a request with a plain 500 and no details.

| Option or binding | Called as |
|---|---|
| `restrictedCountries` | Two-letter codes notified under s.16(1). Default `DEFAULT_RESTRICTED_COUNTRIES`, empty and TBD: the kit does not track notifications (D5, and 34 watches for them) |
| `groundFor` | `groundFor(subjectId, purposeId)` returns `true` or `false` (or a promise of one). Consent state lives in `consentStore` (02), objections in 04's register and s.7 grounds in the app, so the app supplies this |
| `extraKeys` | Project keys allowed per register, see above |

## Lookups

All results are frozen; changing one throws a `TypeError`, and there is no write method (T02). The input objects are
copied, so changing them after the load changes nothing.

| Call | Returns |
|---|---|
| `purposeRegister.get(purposeId)` | The purpose, or `undefined` |
| `purposeRegister.list(filter?)` | Purposes whose field equals the value, or whose list contains it: `list({ ground: "consent" })` |
| `purposeRegister.classesOnlyFor(subjectId, purposeId)` | The purpose's data classes that no other purpose the person still has a ground for uses. It asks `groundFor` only about purposes that share a class. It rejects if `groundFor` is missing, throws or returns a non-boolean, and returns `[]` if another current purpose has a TBD data class: erase nothing when unsure |
| `recipientRegister.get(recipientId)` | The recipient (name, role, country, data classes, contract), or `undefined` |
| `recipientRegister.list(filter?)` | `list({ role: "processor", purposeIds: "abuse-prevention" })`, `list({ dataClasses: "order.address" })` |
| `recipientRegister.allowed(recipientId, purposeId)` | `true` only if the recipient exists and the purpose allows it (04's check) |
| `dataInventory.list(filter?)`, `.classes()` | Rows; distinct data class ids |
| `dataInventory.byClass(classId)`, `.byStore(storeName)` | Rows for a class (every store holding it), or for a store |
| `dataInventory.field(storeName, fieldName)` | The row holding that column, or `undefined` (05's allow-list, the T01 schema walk) |
| `storeForTable(dataInventory, table)` (a function, not a method) | The store name whose fields (`table.column`) name the table; `undefined` if none; throws `table_in_two_stores` if two stores name it |

**Several tables in one database.** Name each physical store once (`main-db`, `identity-store` only if it is a
separate database or file) and write fields as `table.column`. Tables that share a database share its store name;
each table's columns are classes of that store. 28's masking plan (`stores.<store>`), 05's `inventoryGaps`
(`{ store, field }`) and 19's readers (one reader per store) then find a table's store with
`storeForTable(registers.dataInventory, "public_ids")`.

A `list` filter on a field that does not exist throws, so a typo never quietly matches nothing. In TypeScript the
filter is typed as `ListFilter<Entry>` (the entry's own fields), so `list({ grond: "consent" })` already fails in
`tsc`; keys added through `extraKeys` are not in that type, so filter the returned list on those. The lookups fit the
other utilities as they are: `purposeRegister` is what the consent utility's `purposeRegister` expects.

## Check registers in CI

`checkRegisters(input, options)` runs the same checks without throwing. Run it on every PR that touches
`docs/dpdp/` (R02, R14), and print the report for the reviewer:

```js
// scripts/check-registers.mjs (run from the repo root: node scripts/check-registers.mjs)
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { checkRegisters } from "../dpdp-kit/skill/utilities/registers/registers.mjs";

const read = (f) => parse(readFileSync(`docs/dpdp/${f}`, "utf8"));
const { ok, problems, report } = checkRegisters({
  dataInventory: read("data-inventory.yaml"),
  purposeRegister: read("purpose-register.yaml"),
  recipientRegister: read("recipient-register.yaml"),
}, { restrictedCountries: [] });
for (const p of problems) console.error(`${p.path}: ${p.message}`);
console.log(JSON.stringify({ transfers: report.transfers, childRestricted: report.childRestricted, tbd: report.tbd.length }, null, 2));
process.exit(ok ? 0 : 1);
```

Use the same `restrictedCountries` and `extraKeys` here as in the app.

## TypeScript

`registers.d.mts` gives full types; no `allowJs` is needed. Entries are typed `Purpose`, `Recipient` and
`InventoryRow`, and the lookups `Registers`, `PurposeRegisterLookup` and so on. Requires `"moduleResolution":
"node16"`, `"nodenext"` or `"bundler"`.

After changing `registers.mjs` or `registers.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/registers/registers.d.mts
node -e 'import("./skill/utilities/registers/registers.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/registers/registers.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Other stacks

Port `registers.mjs` and every test in `registers.test.mjs`, keeping each T-ID in the test name. `SPECS` holds the
field lists, and the problem `code` values are the contract a CI job or a port can rely on.

Not included, because they are about the host project (control 27 §9): the flow map and its Mermaid diagram (T16),
the code walk that finds fields, clients and scripts (T01, T04, T12), the PR rule (T15), and 19's end-to-end check
(T14).
