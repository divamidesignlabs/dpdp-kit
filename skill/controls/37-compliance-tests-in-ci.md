# Control 37: Compliance Tests in CI (prove consent, withdrawal, erasure and access still work on every change)

**DPDP:** Act s.6(4), s.6(6), s.6(10), s.8(7), s.11, s.12(3); Rules r.8(3). See `../reference/dpdp-law.md`
**Type:** Feature
**Applies when:** Always. A case may be skipped only when the control that owns its flow (02, 03, 17 or 19) is N/A, with that reason written down.
**Bindings:** `complianceTestSuite`, `ciSystem`, `securityGate`, `testAccounts`, `consentStore`, `erasureQueue`, `legalHoldRegister`, `requestRegister`, `clockSource`, `auditRecorder` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 02 Consent, 03 Withdrawal, 13 Audit logs, 17 Delete pipeline, 19 Downloadable data, 21 Secure SDLC, 28 No real data outside production

## Requirement

What the law asks: when consent is the basis, the fiduciary must prove notice and consent (s.6(10)). Withdrawal is
as easy as giving consent and stops processing (s.6(4), s.6(6)). Data is erased when the purpose ends or on request
(s.8(7), s.12(3)), after the one-year minimum (r.8(3)). The person can get a summary of her data (s.11). The law does
not ask for tests; automated tests are how the team shows these flows still work after every change.
What the control means in the app: `complianceTestSuite` runs in `ciSystem` on every pull request, as a required
check in `securityGate`. A change that breaks consent, withdrawal, erasure or access cannot merge.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Test level** — options: API integration tests / browser end-to-end tests. Default: API integration tests on every PR, plus one end-to-end path per flow before release.
- **D2 Gate** — options: block merge / report only. Default: block merge through `securityGate` (see 21).
- **D3 Time** — options: wait in real time / a movable test clock source. Default: a test `clockSource` that tests can move, to check the r.8(3) minimum and expiry.
- **D4 Data** — options: synthetic accounts / masked copies. Default: synthetic `testAccounts` only (see 28).

## Rules

- The suite runs on every pull request and on the release branch, and its job is a required check in `securityGate`. (s.6(10); policy)
- Consent: granting records purpose, channel and notice version in `consentStore`; a pre-ticked or bundled consent is refused. (see 02)
- Withdrawal: after withdrawing, the consent check for that purpose is false and processors are told. (see 03)
- Erasure: a request restricts the data at once, keeps it only for the r.8(3) minimum, then erases it from every store, unless a hold applies. (see 17)
- Holds: a `legalHoldRegister` entry for one data class blocks erasure of that class only. (see 17)
- Access: the summary returns only the caller's data, lists recipients, and closes the row in `requestRegister`. (see 19)
- Each flow's test checks that `auditRecorder` wrote the event with the canonical fields and no personal data values. (see 13)
- Tests use synthetic data only. (see 28)
- A case is skipped only when its owning control is N/A, with the reason written down; any other skip fails the job. (policy)

## Implementation steps

1. Create `complianceTestSuite` beside the existing integration tests; add a fixture for `testAccounts`.
2. Add a movable test `clockSource` (D3) used by the erasure job in tests.
3. Write one test file per flow: consent, withdrawal, erasure and holds, access.
4. Add the job to `ciSystem` and mark it required in `securityGate`.
5. Add a skip-reason check that fails on an unexplained skip.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
import { describe, it, expect } from "vitest";
declare const api: { as(u: { subjectId: string }): { post(path: string, body: object): Promise<{ status: number }> } };
declare const auditEvents: { find(q: object): Promise<Array<Record<string, unknown>>> };
describe("withdrawal (03) and erasure (17)", () => {
  it("withdrawal is recorded, ends the consent and is audited", async () => {
    const user = await testAccounts.create({ consents: [{ purposeId: "newsletter", channel: "email" }] });
    expect((await api.as(user).post("/consent/withdraw", { purposeId: "newsletter", channel: "email" })).status).toBe(200);
    expect(await consentStore.hasConsent(user.subjectId, "newsletter", "email")).toBe(false);
    const [ev] = await auditEvents.find({ eventType: "consent.withdraw", subjectId: user.subjectId });
    expect(ev.actorId).toBe(user.subjectId);
    expect(JSON.stringify(ev)).not.toContain(user.email);
  });
  it("erasure restricts now and erases after the r.8(3) minimum", async () => {
    const user = await testAccounts.create({ profile: true });
    await api.as(user).post("/rights/erasure", {});
    expect((await erasureQueue.statusFor(user.subjectId)).every((c) => c.status === "restricted")).toBe(true);   // one row per class
    clockSource.advance({ days: 366 });                          // test clock (D3)
    await erasureQueue.runDue();
    expect(await testAccounts.storesHolding(user.subjectId)).toEqual([]);
  });
});
```

## Bad pattern

```typescript
// BAD: only checks that the button renders, so a broken withdrawal still passes
it("withdraw", async () => { expect(await page.locator("#withdraw").isVisible()).toBe(true); });
// BAD: expects an immediate hard delete, which breaks the r.8(3) minimum (see 17)
it("erase", async () => { await api.as(user).post("/rights/erasure", {}); expect(await db.users.find(user.id)).toBeNull(); });
```

## Verify

- [ ] The suite's job appears on a recent PR and is listed as required in `securityGate`.
- [ ] Break consent recording on a branch: the consent test fails and merge is blocked.
- [ ] Break the withdrawal check: the withdrawal test fails.
- [ ] Make erasure delete at once: the erasure test fails.
- [ ] A hold on one class leaves that class and erases the others in the test.
- [ ] The access test fails if the summary includes another account's data.
- [ ] Each flow test asserts the audit event and that it holds no personal data values.
- [ ] grep the test fixtures: no real names, emails or phone numbers.
- [ ] Add a skip with no reason: the job fails.

## Evidence for audit

- The CI run history of the suite and the branch-protection setting that requires it.
- The test files for each flow.
