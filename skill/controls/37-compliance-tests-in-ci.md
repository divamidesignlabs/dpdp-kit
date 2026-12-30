# Control 37: Compliance Tests in CI (prove consent, withdrawal, erasure and access still work on every change)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 37 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Accountability, automated proof |
| DPDP | Act s.6(4), s.6(6), s.6(10), s.8(7), s.11, s.12(3); Rules r.8(3). See `../reference/dpdp-law.md` |
| Commencement | r.8: 13 May 2027. Act sections: per the MeitY commencement notification. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always. A case may be skipped only when the control that owns its flow (02, 03, 17 or 19) is N/A, with that reason written down |
| Not applicable when | Never as a whole; single flows follow the N/A status of 02, 03, 17 or 19 in `.dpdp-kit/project-bindings.md` |
| Owner (control) | Engineering lead |
| Owner (implementation) | The team that owns CI |
| Bindings | `complianceTestSuite`, `ciSystem`, `securityGate`, `testAccounts`, `consentStore`, `erasureQueue`, `legalHoldRegister`, `requestRegister`, `clockSource`, `auditRecorder`, `piiScanner` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/compliance/` (`compliance.mjs`, types in `compliance.d.mts`, tests in `compliance.test.mjs` named by T-ID): reads the control files, runs or reads the tests, maps them to R-IDs and T-IDs, fails the job and writes the evidence file |
| Related controls | 02 Consent, 03 Withdrawal, 13 Audit logs, 17 Delete pipeline, 19 Downloadable data, 21 Secure SDLC, 28 No real data outside production, 33 Accountability |

## 1. Objective

A change that breaks consent, withdrawal, erasure or access cannot merge, and every run leaves evidence that maps each
passing test to the requirement it proves. The law does not ask for tests; automated tests are how the team shows,
after every change, the proof of notice and consent that s.6(10) puts on the fiduciary.

## 2. Scope

**In scope:** `complianceTestSuite` (the flow tests for 02, 03, 13, 17, 19 and any other control the project marks
Implemented), the job that runs it in `ciSystem`, its place in `securityGate`, the test fixtures, the test clock and
the evidence file.

**Owned elsewhere:** what each flow must do (see 02, 03, 17, 19); the audit record (see 13); the required check and
branch protection (see 21); how fixtures are masked or made up (see 28); the evidence pack an auditor receives (see 33).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.6(10) | The fiduciary proves that notice was given and consent obtained | Law |
| L2 | s.6(4) | Withdraw at any time, as easily as consent was given | Law |
| L3 | s.6(6) | After withdrawal, cease and cause processors to cease processing within a reasonable time | Law |
| L4 | s.8(7) | Erase when the purpose is no longer served or consent is withdrawn, unless a law requires keeping it | Law |
| L5 | s.12(3) | On request, erase unless retention is necessary for the purpose or for compliance with any law | Law |
| L6 | r.8(3) | Personal data, associated traffic data and logs kept for at least one year from processing, then erased | Rule |
| L7 | s.11 | The person can get a summary of her data and who it was shared with | Law |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Test level | API integration tests / browser end-to-end tests | API integration tests on every PR, plus one end-to-end path per flow before release: fast enough to run on every change | Engineering lead |
| D2 | Gate | Block merge / report only | Block merge through `securityGate` (see 21): a report nobody must read does not stop a broken flow | Engineering lead |
| D3 | Time | Wait in real time / a movable test clock source | A test `clockSource` that tests can move, to check the r.8(3) minimum and expiry without waiting a year | Engineering lead |
| D4 | Data | Synthetic accounts / masked copies | Synthetic `testAccounts` only (see 28): a CI log is not a safe place for real people's data | DPO |
| D5 | Gate scope | The flow controls only / every control with tests | 02, 03, 13, 17 and 19 when they apply, plus every control recorded `Implemented` in `.dpdp-kit/project-bindings.md`; other controls' results are reported, not required. A control marked Implemented stays proven | Engineering lead and DPO |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | `complianceTestSuite` runs on every pull request and on the release branch, and its job is a required check in `securityGate` (D2) | MUST | L1, P1 | T01 |
| R02 | Consent: granting records purpose, channel and notice version in `consentStore`; a pre-ticked or bundled consent is refused (see 02) | MUST | L1 | T02 |
| R03 | Withdrawal: after withdrawing, the consent check for that purpose is false and processors are told (see 03) | MUST | L2, L3 | T03 |
| R04 | Erasure: a request restricts the data at once, keeps it only for the r.8(3) minimum, then erases it from every store, unless a hold applies; the test moves the test `clockSource` (D3) (see 17) | MUST | L4, L5, L6 | T04 |
| R05 | Holds: a `legalHoldRegister` entry for one data class blocks erasure of that class only (see 17) | MUST | L5 | T05 |
| R06 | Access: the summary returns only the caller's data, lists recipients, and closes the row in `requestRegister` (see 19) | MUST | L7 | T06 |
| R07 | Each flow's test checks that `auditRecorder` wrote the event with the canonical fields and no personal data values (see 13) | MUST | P1 | T07 |
| R08 | Tests use synthetic data only; `piiScanner` (28) finds no real-looking email, mobile, Aadhaar or PAN in the fixtures (D4) | MUST | P1 | T08 |
| R09 | A case is skipped only when its owning control is N/A, or the case itself is listed as not applicable, with the reason written down; such a case is listed in the evidence, and one that also has a failing test fails the job; any other skip fails the job | MUST | P1 | T09 |
| R10 | Each test name starts with the T-ID it proves (`T05`, or `02/T05` / `02 T05` outside the control's own file); the job maps results to each v2 control's R-IDs and T-IDs and fails on a failing test, an automated T-case of a D5 control with no result, a MUST requirement of a D5 control not met by passing tests, a name pointing at no T-case, or no results at all | MUST | L1, P1 | T10, T02, T03, T04, T05, T06 |
| R11 | Each run writes an evidence file (JSON and Markdown) with the commit, time, gate, and the status of every R-ID and T-ID, kept as a CI artefact for 33 and assess mode | MUST | L1, P1 | T11 |

## 6. Evidence file specification

Written by `writeEvidence` as `compliance-evidence.json` and `.md` (default folder `dpdp-kit-scans/`).

| Field | Required | Set by | Notes |
|---|---|---|---|
| `schema` | Yes | Utility | `dpdp-kit/compliance-evidence@1` |
| `ok` | Yes | Utility | false when any error-level problem exists; the job's exit code follows it |
| `generatedAt` | Yes | `clockSource` | UTC ISO time |
| `commit` | Yes, `null` locally | CI (`--commit`) | The tested commit |
| `gate` | Yes | D5 | Control IDs whose MUST requirements were required |
| `totals` | Yes | Utility | Results, passed, failed, skipped, without a T-ID |
| `problems[]` | Yes | Utility | `severity`, `code` (`failing-test`, `missing-test`, `must-not-met`, `unknown-id`, `unexplained-skip`, `na-without-reason`, `no-results`, ...), message, control, ID |
| `controls[].requirements[]` | Yes | Utility | R-ID, level, `met` / `failing` / `missing` / `manual` (only E or I cases) |
| `controls[].tests[]` | Yes | Utility | T-ID, method, `pass` / `fail` / `missing` / `skipped` / `manual` / `n/a` (with `naReason`), `evidence: "E3"` when seen passing, the test names |

## 7. Flow

```mermaid
sequenceDiagram
    participant PR as Pull request
    participant CI as ciSystem job
    participant G as compliance gate
    participant SG as securityGate
    PR->>CI: push
    CI->>G: control files, project-bindings statuses, test files or TAP / JUnit
    G->>G: run tests, map names to control and T-ID, check skips, MUST R-IDs of D5 controls
    G->>CI: compliance-evidence.json and .md (artefact)
    G-->>SG: exit 0 pass / 1 fail
    SG-->>PR: merge allowed or blocked (D2)
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report the existing integration tests, CI jobs, branch protection and fixtures.
   Resolve the bindings and ask D1–D5.
2. Create `complianceTestSuite` beside the existing integration tests; add a fixture for `testAccounts` (D4).
3. Add a movable test `clockSource` (D3) used by the erasure job in tests.
4. Write one test file per flow: consent, withdrawal, erasure and holds, access. Name every test by the T-ID of the
   owning control (`02/T10 ...`), and check the audit record with `auditEventProblems` (R07).
5. Add the job to `ciSystem` (`../utilities/compliance/README.md` has a GitHub Actions job) and mark it required in
   `securityGate`; keep the evidence file as an artefact.
6. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

```typescript
// Illustrative: one flow test named by the owning controls' T-IDs, checked by the reference utility.
import { test } from "node:test";
import assert from "node:assert/strict";
import { auditEventProblems } from "../../dpdp-kit/skill/utilities/compliance/compliance.mjs";

test("03/T13 a queued job does not process after withdrawal; the withdrawal is audited", async () => {
  const user = await testAccounts.create({ consents: [{ purposeId: "newsletter", channel: "email" }] });   // synthetic (D4)
  assert.equal((await api.as(user).post("/consent/withdraw", { purposeId: "newsletter", channel: "email" })).status, 200);
  assert.equal(await consentStore.hasConsent(user.subjectId, "newsletter", "email"), false);
  const [ev] = await auditEvents.find({ eventType: "consent.withdraw", subjectId: user.subjectId });
  assert.deepEqual(auditEventProblems(ev, { eventType: "consent.withdraw", personalValues: [user.email, user.name] }), []);
});
test("17/T04 17/T05 erasure restricts now and erases after the r.8(3) minimum", async () => {
  const user = await testAccounts.create({ profile: true });
  await api.as(user).post("/rights/erasure", {});
  assert.ok((await erasureQueue.statusFor(user.subjectId)).every((c) => c.status === "restricted"));
  clockSource.advance({ days: 366 });                                     // test clock (D3)
  await erasureQueue.runDue();
  assert.deepEqual(await testAccounts.storesHolding(user.subjectId), []);
});
// CI: node dpdp-kit/skill/utilities/compliance/compliance.mjs --controls dpdp-kit/skill/controls \
//       --bindings .dpdp-kit/project-bindings.md --suite test/compliance/flows.test.mjs --commit "$GITHUB_SHA"
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `it("withdraw", () => expect(page.locator("#withdraw").isVisible()).toBe(true))` | Only checks that the button renders, so a broken withdrawal still passes | R03 |
| `post("/rights/erasure"); expect(await db.users.find(id)).toBeNull()` | Expects an immediate hard delete, which breaks the r.8(3) minimum (see 17) | R04 |
| `test.skip("erasure", ...)` with no reason, or "flaky" as the reason | A skipped flow proves nothing and hides a broken one | R09 |
| Test names with no T-ID ("works") | The job cannot tell which requirement a pass proves | R10 |
| `continue-on-error: true` on the job, or the job not listed in branch protection | A failing flow still merges | R01 |
| Fixtures copied from production (`priya.sharma@gmail.com`) | Real personal data in CI logs and artefacts (see 28) | R08 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/compliance/compliance.test.mjs`; the flow halves run in the host.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | Open a recent PR and the release branch's last run; read the branch-protection settings | The suite's job ran on both and is listed as required in `securityGate`; it has no `continue-on-error` | E |
| T02 | R02, R10 | Break consent recording on a branch (drop the notice version); submit a pre-ticked consent | The consent test fails; the job fails naming 02's T-ID and R-ID; merge is blocked | T end to end; unit (the job half) |
| T03 | R03, R10 | Break the withdrawal check so `hasConsent` stays true | The withdrawal test fails and the job fails | T end to end; unit (the job half) |
| T04 | R04, R10 | Make erasure delete at once; then make it skip the restriction | The erasure test (moving the test clock) fails and the job fails | T end to end; unit (the job half) |
| T05 | R05, R10 | Put a hold on one class and run erasure for a test account | That class stays and the others are erased; with the hold ignored, the test and the job fail | T end to end; unit (the job half) |
| T06 | R06, R10 | Make the summary include another test account's data | The access test fails and the job fails | T end to end; unit (the job half) |
| T07 | R07 | Write a flow's event through the real `auditRecorder`; then check one missing a canonical field and one holding the test account's email | The first has no problems; the others are reported by field name, never by value | T, unit and end to end |
| T08 | R08 | Run `piiScanner` over the test fixtures; add one real-looking email and mobile | No hits; then hits with file, kind and line only, and the job fails | T, unit |
| T09 | R09 | Add a skip with no reason; a skip for a control recorded N/A with a reason; a control recorded N/A with no reason; one T-case listed N/A with a reason, with no reason, and with a failing test | The first fails the job; the second passes; the third fails; the listed case counts as met and appears in the evidence, the other two fail | T, unit |
| T10 | R10 | Run the job with: every T-case passing; a D5 control's automated T-case missing; a MUST's test failing; a test named for a T-ID the control lacks; a test file that fails to load; no results; a control recorded Implemented with a missing case; the kit's own utility tests | Only the first and the last pass; each failure names the control and the T-ID or R-ID; every kit utility test maps to its control's T-cases | T, unit |
| T11 | R11 | Run the job with a commit; read the evidence files | JSON and Markdown exist; JSON has the schema, commit, time from `clockSource`, gate, every R-ID and T-ID status and `E3` on passing cases; the Markdown shows the verdict | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| `compliance-evidence.json` and `.md` per run | CI artefact of the job | Retention period in 15 |
| The CI run history of the suite and the branch-protection setting that requires it | `ciSystem`, `securityGate` | Life of the product |
| The test files for each flow, named by T-ID | Repo | Life of the product |
| D1–D5 answers and the N/A reasons of skipped flows | `.dpdp-kit/project-bindings.md` | Life of the product |

## 11. Known limitations and decisions for counsel

1. **Manual cases:** a T-case whose method is only E or I (for example T01) cannot be proven by a test run; it is
   reported `manual` and does not fail the job. A MUST verified only by such cases shows `manual`, not `met`.
2. **Names are the link:** the job trusts that a test named `02/T10` proves 02's T10. Review keeps names honest; the
   job only catches names that point at no T-case.
3. **v1 controls** have no IDs, so their tests are reported without a T-ID and cannot be gated until converted.
4. **No mutation testing:** T02–T06 ask a person to break each flow on a branch once; the job does not do it.
