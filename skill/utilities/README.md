# Reference utilities

Working code for controls whose rules are easy to get subtly wrong. A control file describes **what** must be true;
its utility shows **how**, with tests that prove each verification case.

| Control | Utility | What it gives you |
|---|---|---|
| 02 Capture Consent | [`consent/`](consent/README.md) | Append-only, tamper-evident consent records (keyed hash chain), server-side capture, Consent Manager intake, SQL schemas, adapters |

## How Claude uses a utility

1. The control file's **Reference utility** line names the folder. Read that folder's `README.md` before writing code
   for the control.
2. **JavaScript or TypeScript project:** import the utility from the kit, for example
   `import { createConsentStore } from "../dpdp-kit/skill/utilities/consent/src/index.js"`, or copy the folder into the
   project if the team prefers to own the code. Bind its dependencies (`clockSource`, `secretStore`, ...) to the helpers
   listed in `.dpdp-kit/project-bindings.md`.
3. **Any other stack:** port the logic. The utility's tests are the specification: port each test too and keep its
   T-ID in the name.
4. Record in `.dpdp-kit/project-bindings.md` which way was chosen (imported, copied or ported) and where it lives.

Do not edit a utility inside a host project's `dpdp-kit/` submodule. Fix it in the kit and update the submodule.

## Rules for every utility

These keep utilities safe to reuse in any project. A new utility must follow all of them.

1. **One folder per control**, named after the control's subject: `utilities/<subject>/`. The control file links to it
   from its control card (`Reference utility` row).
2. **Plain JavaScript, ES modules, no dependencies.** Node 18 or later and the standard library only. Types go in
   JSDoc so TypeScript projects get checking without a build step.
3. **Bindings are injected, never imported.** Every external helper is a parameter named exactly as in
   `reference/conventions.md` (`clockSource`, `secretStore`, `auditRecorder`, ...). No global state, no environment
   variables read inside the utility.
4. **Framework-agnostic.** No Express, Nest or ORM code inside `src/`. Throw an error carrying an HTTP status, and
   provide a `toHttp(error)` mapper.
5. **Storage through an adapter.** `src/` talks to a small adapter interface documented in `adapters/README.md`.
   Ship an in-memory adapter (the readable reference) and a reusable contract test that any project can run against
   its own adapter.
6. **Schemas for real databases** in `schema/`, when the control stores data. Each schema enforces the control's
   database rules itself (grants, triggers, CHECK constraints), not only the application.
7. **Tests prove the control.** `node --test` with no dependencies. Each test name starts with the control's T-ID
   (`T09 ...`). Each test must be able to fail: break the rule it covers and check that the test goes red.
8. **Audit events and names follow conventions.** Event types come from the closed list; no personal data in events,
   errors or alerts.
9. **The spec lives in one file.** Field lists, allowed values and required fields sit in one module (for example
   `record-spec.js`) that the code, adapters and tests all import.

## Run every utility's tests

```bash
for d in skill/utilities/*/; do (cd "$d" && npm test) || exit 1; done
```
