# Reference utilities

Working code for controls whose rules are easy to get subtly wrong. A control file says **what** must be true; its
utility shows **how**, with tests that prove each verification case.

| Control | Utility | What it gives you |
|---|---|---|
| 02 Capture Consent | [`consent/`](consent/README.md) | Tamper-evident consent records (keyed hash chain), server-side capture, table SQL |
| 07 Role-Based Access | [`access/`](access/README.md) | Deny-by-default guard, scope helpers (same 404 for out of scope), role assignment with a second approver |
| 13 Enable CRUD Logs | [`audit/`](audit/README.md) | `auditRecorder` and `auditContext`: canonical fields, closed event list, D2 failure policy, export manifests, append-only table SQL |
| 26 Store Secrets Securely | [`secrets/`](secrets/README.md) | Secret loading with inventory checks, byte-length minimums, TTL cache and refetch on auth failure, start-up check, rotation alert, redaction |
| 27 Document Data Flows | [`registers/`](registers/README.md) | Strict validation of `dataInventory`, `purposeRegister` and `recipientRegister` (cross-references, transfers outside India, processor contracts) and frozen read-only lookups |

## How Claude uses a utility

1. The control card's **Reference utility** row names the folder. Read its `README.md` before writing code for the
   control.
2. **JavaScript or TypeScript project:** import `<subject>.mjs` from the kit
   (`../dpdp-kit/skill/utilities/<subject>/<subject>.mjs`), or copy it into the project if the team wants to own the
   code. Bind its dependencies to the helpers in `.dpdp-kit/project-bindings.md`.
3. **Any other stack:** port it. The tests are the specification: port every test too, keeping its T-ID.
4. Record in `.dpdp-kit/project-bindings.md` whether the utility was imported, copied or ported, and where it lives.

Do not edit a utility inside a host project's `dpdp-kit/` submodule. Fix it in the kit and update the submodule.

## Rules for every utility

1. **Three files per control**, in `utilities/<subject>/`, plus its types:
   - `<subject>.mjs`: the code;
   - `<subject>.d.mts`: TypeScript types, so TypeScript projects need no `allowJs`;
   - `<subject>.test.mjs`: the tests;
   - `README.md`: how to wire it (import path, bindings, SQL, driver notes).
   Add another file only when a reviewer cannot follow the code without it. Kit-level checks that bind several
   utilities together live in this folder (`integration.test.mjs`, `integration.check.mts`).
2. **Plain JavaScript, no dependencies.** Node 18 or later and the standard library only. `.mjs` makes it an ES module
   in any project. After changing the code or its types, run the type check in the utility's README (a `tsc
   --strict` run on the `.d.mts` and a check that every export is declared).
3. **Bindings are passed in, never imported.** Each external helper is a parameter named exactly as in
   `reference/conventions.md` (`clockSource`, `secretStore`, `auditRecorder`, ...). No globals, no environment
   variables read inside the utility.
4. **No web framework.** Throw an error that carries an HTTP status, and export a `toHttp(error)` mapper.
5. **Storage through a small adapter**, when the control stores data. Include an in-memory adapter as the readable
   reference, and list the SQL for each adapter method in the README.
6. **Tests prove the control.** Each test name starts with the control's T-ID (`T09 ...`). Each test must be able to
   fail: break the rule it covers and check it goes red.
7. **Names follow conventions.** Event types come from the closed list. No personal data in events, errors or alerts.
8. **Only what the control needs.** Leave optional channels and integrations to the control file and the project.

## Use the utilities together

The utilities are built to be bound to each other with their **default options** and nothing in between: no adapter,
wrapper, cast or second recorder.

```js
const registers = loadRegisters(registerFiles);                                      // 27
const auditRecorder = createAuditRecorder({ adapter, clockSource, alertSink });      // 13: D2 mixed, purposeId required
const secretStore = createSecretStore({ provider, inventory: secretInventory, alertSink, clockSource });   // 26
const authorizationGuard = createAuthorizationGuard({ catalogue, roleStore, scopeResolver, auditRecorder, alertSink,
  clockSource, securityPurposeId: "security-monitoring" });                          // 07; the purpose is in the register
const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore, clockSource,
  securityPurposeId: "security-monitoring" });
const consentStore = createConsentStore({ adapter: consentAdapter, secretStore, alertSink, clockSource });   // 02
const consent = createConsentCapture({ consentStore, noticeRegistry, authorizationGuard, auditRecorder, clockSource,
  purposeRegister: registers.purposeRegister });
```

Pass `auditContext.fromRequest(req)`'s `requestId` and `sourceAddress` into each call (`ctx` for the guard and
`roleAdmin`, the session for consent), so every record links to its request.

- `integration.test.mjs` wires all five this way with in-memory adapters and proves the contracts fit: every event
  carries a `purposeId`, role changes carry old and new roles, an on-behalf read is refused when the audit store is
  down, and lists are audited by the caller with `rowCount`.
- `integration.check.mts` is the same wiring in strict TypeScript, with no cast. After changing any `.d.mts`, run:

```bash
npx -p typescript tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext \
  skill/utilities/integration.check.mts
```

## Run every utility's tests

```bash
node --test skill/utilities/*.test.mjs skill/utilities/*/*.test.mjs
```
