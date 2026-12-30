# Compliance gate utility (control 37 Compliance Tests in CI)

The CI job that proves consent, withdrawal, erasure and access still work. It reads the v2 control files, runs the
kit's utility tests and the host's flow tests (or reads their TAP or JUnit output), maps every result to the control
R-IDs and T-IDs it proves, fails the job on a broken or missing proof, and writes the evidence file that 33 and assess
mode (E3, "seen passing") read. Plain Node 18+, no dependencies, no network. It stores nothing: no adapter, no SQL, no
transaction.

| Export | What it does | Control |
|---|---|---|
| `loadControls(dir)`, `parseControl(text)` | Section 5 requirements (level, verified by) and section 9 cases (covers, method) of each v2 control; the card's Reference utility. A case whose method has no `T` (only E or I) is `manual` | R10 |
| `parseStatuses(markdown)` | `Status:` lines of `.dpdp-kit/project-bindings.md`: `Implemented` joins the gate (D5), `N/A — reason` leaves it and allows its skips | R09, D5 |
| `idsInName(name, ancestors?, control?)` | The `control/T-ID` pairs a test name proves (leading run only) | R10 |
| `runSuites(suites)`, `kitSuites(controls, dir)` | One `node --test --test-reporter=tap <file>` child per file, or the suite's own `command` / `args` / `cwd` (`{ file, args: ["--import", "tsx", "--test"] }` for TypeScript tests; it must print TAP), or `{ tapFile }` / `{ junitFile }` for results another runner wrote; a file that fails to load, runs no tests or is missing is a failure | R10 |
| `parseTap(text)`, `parseJUnit(xml)` | Results from node:test, vitest (`--reporter=junit`), jest-junit; describe-block names become ancestors | R10 |
| `evaluate({ controls, results, statuses, commit }, { clockSource, gate })` | The report and the verdict (`ok`), see "What fails the job" | R09, R10 |
| `auditEventProblems(event, { eventType, personalValues, piiScanner })` | For a flow test: missing canonical fields, wrong `eventType`, a known test value or a `piiScanner` hit in any field; names the field, never the value | R07 |
| `checkFixtures(files, { piiScanner })` | 28's scanner over test fixtures; hits carry file, kind and line, never the value | R08 |
| `writeEvidence(report, dir)`, `renderMarkdown(report)` | `compliance-evidence.json` and `.md` | R11 |
| `main(argv)` | The command line below; exit 0 pass, 1 fail, 2 bad usage | R01 |
| `ComplianceError`, `toHttp` | 400 for a bad option or input, 500 otherwise | |

What stays the host's job: writing the flow tests themselves (02, 03, 13, 17, 19, with `testAccounts` and the movable
test `clockSource`), running them, and making the job a required check in `securityGate` (21). The kit's utility tests
prove each utility's half of a T-case; the host's tests prove its real routes. Both count, under the same T-ID.

## Name tests by T-ID

A test proves the T-cases at the **start** of its name. Anything later in the name is ignored.

| Name | Proves |
|---|---|
| `02/T10 server fields win over the body` | 02's T10 |
| `17/T04 17/T05 erasure restricts now and erases after the minimum` | 17's T04 and T05 |
| `17 T04 T05 erasure restricts now and erases after the minimum` (control number, then its T-IDs; `17: T04` too) | 17's T04 and T05 |
| `T06 T09 no deadlock` in a file given as `--suite 09=file` (or a kit utility's own file) | 09's T06 and T09 |
| `T01 only the caller's data` inside `describe("19 access", ...)` or `describe("Control 19", ...)` | 19's T01 |
| `flows > 19 access > T01 only the caller's data` (vitest JUnit) | 19's T01 |
| `17 erasure job runs` (a control number with no T-ID after it) | nothing for this test; as a describe block, it gives bare `Tnn` names inside it control 17 |
| `renders` | nothing: counted as "without a T-ID" (a warning) |

A name that points at a T-ID the control does not have (renumbered, typo, a v1 control) fails the job: a stale name
would otherwise prove nothing in silence.

## What fails the job

| Code | When | Level |
|---|---|---|
| `failing-test` | Any failing test, mapped or not; a file that does not load or exits non-zero | error |
| `unexplained-skip` | A skip or todo, unless every control it names is recorded `N/A — reason` and the skip has a reason (R09) | error |
| `na-without-reason` | A control recorded `N/A` with no reason | error |
| `na-case-failing` | A T-case listed in `notApplicable` that also has a failing test | error |
| `unknown-id` | A name pointing at no T-case of a v2 control, or a bare `Tnn` with no control known | error |
| `missing-test` | An automated T-case of a gated control with no passing result (error if it covers a MUST, else warning) | error / warning |
| `must-not-met` | A MUST requirement of a gated control whose automated T-cases do not all pass | error |
| `no-results` | Nothing was read | error |
| `unknown-control` | A gated control with no control file | error |
| `should-not-met`, `v1-control`, `unmapped-test` | A SHOULD not proven; a gated v1 control (no IDs yet); passing tests with no T-ID | warning |

**The gate (D5).** `--gate` defaults to `02,03,13,17,19`; every control recorded `Implemented` in the bindings file is
added, and every `N/A` one is taken out. Controls outside the gate are reported (their failing tests still fail the
job) but their missing cases do not. A requirement verified only by E or I cases is `manual`: shown, never failed.

## Run it

```bash
node dpdp-kit/skill/utilities/compliance/compliance.mjs --controls dpdp-kit/skill/controls \
  --bindings .dpdp-kit/project-bindings.md --kit --suite test/compliance/flows.test.mjs \
  --junit reports/compliance.xml --out dpdp-kit-scans --commit "$GITHUB_SHA"
```

| Option | Meaning |
|---|---|
| `--controls <dir>` | The kit's control files (required) |
| `--bindings <file>` | `.dpdp-kit/project-bindings.md`: `Implemented` joins the gate, `N/A — reason` leaves it |
| `--kit` | Also run every kit utility's own tests; each maps to the control whose card names the utility |
| `--suite [NN=]<file>` | A host node:test file, run in its own process; `NN=` gives its bare `Tnn` names control NN. Repeatable |
| `--tap [NN=]<file>`, `--junit [NN=]<file>` | Results another runner wrote. Repeatable. A file that is not there stops the run with exit 2 |
| `--import <module>` | Run every `--suite` as `node --import <module> --test` (e.g. `--import tsx` for TypeScript tests). Repeatable |
| `--na NN/Tnn=<reason>` | One T-case that does not apply to this host, with its reason (see below). Repeatable |
| `--gate <list>` | D5: control IDs, default `02,03,13,17,19`; `none` reports only |
| `--out <dir>` | Where the evidence goes (default `dpdp-kit-scans`) |
| `--commit <sha>` | The tested commit, written into the evidence |

Exit codes: 0 pass, 1 fail (the problems are printed, `FAIL <code>: ...`), 2 bad usage or an unreadable input.

## A flow test in the host

```ts
// test/compliance/withdrawal.test.ts: names carry the owning control's T-ID; synthetic accounts only (D4).
import { test } from "node:test";
import assert from "node:assert/strict";
import { auditEventProblems, checkFixtures } from "../../dpdp-kit/skill/utilities/compliance/compliance.mjs";
import { scanText } from "../../dpdp-kit/skill/utilities/masking/masking.mjs";
import { readFile } from "node:fs/promises";
import { api, auditEvents, consentStore, testAccounts } from "./harness.js";   // the host's own test harness

test("03/T13 a queued job does not process after withdrawal; the withdrawal is audited", async () => {
  const user = await testAccounts.create({ consents: [{ purposeId: "newsletter", channel: "email" }] });
  assert.equal((await api.as(user).post("/consent/withdraw", { purposeId: "newsletter", channel: "email" })).status, 200);
  assert.equal(await consentStore.hasConsent(user.subjectId, "newsletter", "email"), false);
  const [ev] = await auditEvents.find({ eventType: "consent.withdraw", subjectId: user.subjectId });
  assert.deepEqual(auditEventProblems(ev, { eventType: "consent.withdraw", personalValues: [user.email, user.name],
    piiScanner: { scanText } }), []);
});

test("37/T08 fixtures hold no real-looking personal data", async () => {
  const path = "test/compliance/fixtures/accounts.json";
  assert.deepEqual(checkFixtures([{ path, text: await readFile(path, "utf8") }], { piiScanner: { scanText } }), []);
});
```

Skipping a flow because its control does not apply: record `Status: N/A — <reason>` under the control in
`.dpdp-kit/project-bindings.md` and give the skip a reason (`test("02/T10 ...", { skip: "02 is N/A: s.7 only" }, ...)`).
Any other skip fails the job.

**One T-case not applicable.** When the control applies but one of its T-cases does not (the host has no such
channel, the case is proven by another suite outside CI), list it: `evaluate(..., { notApplicable: [{ control: "19",
test: "T08", reason: "no recipients: 19 D2" }] })` or `--na "19/T08=no recipients: 19 D2"`. The reason is required
and non-empty. The case counts as met (status `n/a`, its requirements can be `met`), is listed in the evidence (JSON
`notApplicable`, Markdown "T-cases marked N/A"), and a skip of it with a reason is allowed. A case marked N/A that
also has a failing test fails the job (`na-case-failing`); one that names no T-case fails as `unknown-id`.

Programmatic use in strict TypeScript (for a custom CI step):

```ts
// scripts/compliance-gate.ts
import { evaluate, loadControls, parseJUnit, parseStatuses, writeEvidence } from "../dpdp-kit/skill/utilities/compliance/compliance.mjs";
import { readFile } from "node:fs/promises";

const controls = await loadControls("dpdp-kit/skill/controls");
const results = parseJUnit(await readFile("reports/compliance.xml", "utf8"));
const statuses = parseStatuses(await readFile(".dpdp-kit/project-bindings.md", "utf8"));
const report = evaluate({ controls, results, statuses, commit: process.env.GITHUB_SHA ?? null }, { clockSource: { now: () => new Date() } });
await writeEvidence(report, "dpdp-kit-scans");
process.exitCode = report.ok ? 0 : 1;
```

## GitHub Actions job

Add as `.github/workflows/dpdp-compliance.yml` and list the `compliance-tests` check as required in branch protection
(the `securityGate`, see 21). Do not add `continue-on-error`.

```yaml
name: dpdp-compliance
on:
  pull_request:
  push:
    branches: [main, "release/**"]
permissions:
  contents: read
jobs:
  compliance-tests:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
        with:
          submodules: true              # dpdp-kit as a submodule
          persist-credentials: false
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - name: Host tests written for vitest, as JUnit
        run: npx vitest run test/compliance --reporter=junit --outputFile=reports/compliance.xml
        continue-on-error: true         # the gate below reads the failures and fails the job
      - name: Compliance gate (control 37)
        run: >-
          node dpdp-kit/skill/utilities/compliance/compliance.mjs
          --controls dpdp-kit/skill/controls
          --bindings .dpdp-kit/project-bindings.md
          --kit
          --suite test/compliance/flows.test.mjs
          --junit reports/compliance.xml
          --out dpdp-kit-scans
          --commit "${{ github.sha }}"
      - name: Show the evidence on the run page
        if: always()
        run: cat dpdp-kit-scans/compliance-evidence.md >> "$GITHUB_STEP_SUMMARY"
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: compliance-evidence-${{ github.sha }}
          path: dpdp-kit-scans/compliance-evidence.*
          retention-days: 400           # r.8(3) asks a year for logs; keep longer copies where 15 says
```

`continue-on-error` sits only on the vitest step, whose failures the gate reads from the JUnit file; if that step
crashes and writes no file, the gate stops with exit 2 on the missing file. Hosts on node:test only can drop
that step and pass their files with `--suite`.

## Evidence file

`compliance-evidence.json` (`schema: "dpdp-kit/compliance-evidence@1"`): `ok`, `generatedAt` (from `clockSource`),
`commit`, `gate`, `totals`, `problems[]` (`severity`, `code`, `message`, `control`, `id`, `test`, `file`), and per
control `status` (`met`, `not met`, `n/a`, `v1`, `no results`), `requirements[]` (`met`, `failing`, `missing`,
`manual`) and `tests[]` (`pass`, `fail`, `skipped`, `missing`, `manual`, with `evidence: "E3"` on a pass and the test
names). `compliance-evidence.md` is the same for people. Assess mode reads a T-case at `E3` from the JSON of the
latest run on the main branch. Test names are copied into the file, so keep them free of personal data (R08).

## TypeScript

`compliance.d.mts` gives full types; no `allowJs` is needed. `PiiScanner` accepts 28's `scanText`
(`{ piiScanner: { scanText } }`), and `auditEventProblems` takes 13's stored `AuditRecord` as it is.

After changing `compliance.mjs` or `compliance.d.mts`, check that the types are valid and cover every export (run from
the kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/compliance/compliance.d.mts
node -e 'import("./skill/utilities/compliance/compliance.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/compliance/compliance.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

## Limits

- Names are the link between a test and a T-case; review keeps them honest. The gate only catches names that point at
  no T-case.
- A v1 control has no IDs, so its tests count as "without a T-ID" until it is converted.
- The gate does not break flows itself: T02–T06 ask a person to break each flow on a branch once and watch it go red.
- `runSuites` runs node:test files (with your own `command` / `args` for loaders such as tsx); other runners hand over TAP
  or JUnit (`{ tapFile }`, `{ junitFile }`, `--tap`, `--junit`).
