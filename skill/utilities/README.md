# Reference utilities

Working code for controls whose rules are easy to get subtly wrong. A control file says **what** must be true; its
utility shows **how**, with tests that prove each verification case.

| Control | Utility | What it gives you |
|---|---|---|
| 01 Show Privacy Notice | [`notice/`](notice/README.md) | `noticeRegistry`: hash-pinned versions per language from the registers, `markShown` (what counts as shown, R23) feeding consent capture, re-notice, coverage check, table SQL |
| 02 Capture Consent | [`consent/`](consent/README.md) | Tamper-evident consent records (keyed hash chain), server-side capture, table SQL |
| 03 Consent Withdrawal | [`withdrawal/`](withdrawal/README.md) | One-call withdrawal with the same permission as giving, processor stops with stored confirmations, erasure hand-over (storing 17's `jobIds`) once processors confirmed, signed withdraw links, task table SQL |
| 04 Enforce Purpose Restriction | [`purpose/`](purpose/README.md) | `flowPurposeMap` (one purpose and permission per flow, CI coverage check), `purposeCheck.check` / `.disclose` (same 403 body for every purpose refusal, consent or no objection, child limit, D3 lookup failures), the `disclosureLog` 18, 19 and 30 read, s.7(a) objections with processor stops and erasure hand-over, table SQL |
| 05 Remove Unnecessary Fields | [`minimise/`](minimise/README.md) | `fieldAllowList` (allow-listed writes, responses, payloads and snapshots checked against the registers; 400 on an extra field), `fieldCipher` (D3 high-risk classes sealed in the kit's `v1:` format, opened only for a purpose with an audited `data.read`), inventory gap check, removed-class hand-over to 17 |
| 06 Integrate SSO/MFA | [`mfa/`](mfa/README.md) | `authPolicy` (route inventory, D1–D8 checked: no email, PIN or question as a factor) and `secondFactorService`: the second step after 12's password check into a 09 session, TOTP (sealed `v1:` seeds), passkeys through your WebAuthn library, SMS fallback, recovery codes, step-up (`requireStepUp`, and the `identityVerifier` for 18, 19 and 31: a second factor, or the password again for an account D1 does not require one for), password rules and reset links, support reset, federated sign-in linked by issuer+subject, table SQL |
| 07 Role-Based Access | [`access/`](access/README.md) | Deny-by-default guard, scope helpers (same 404 for out of scope), role assignment with a second approver; a removed role ends the person's sessions, naming the admin |
| 08 Unique IDs Only | [`ids/`](ids/README.md) | `actorRegistry` (one random ID per actor, identifiers kept only as 14's hash, no generic or shared logins, break-glass check-out, inactive sweep), `identityMappingStore` (public and per-recipient IDs, 07's 404 body for unknown and restricted IDs, `displayIdFor` for output, the guarded `whoIs`), `requireActor`, the kit's one `redactionFilter` (Aadhaar-shaped numbers, key formats, E.164 on request, your `extraPatterns`), the T10–T12 checkers, a store eraser for 17, table SQL |
| 09 Auto Logout | [`session/`](session/README.md) | `sessionStore` and `sessionGuard`: idle and absolute timeouts per tier checked server-side, validated `timeoutConfig`, hashed 256-bit IDs and `__Host-` cookie, logout and clearing headers, `terminateAllFor` (and "log out everywhere else"), sessions list, refresh check for 11, 10's CSRF token on the session row, the sign-in record hook (`onCreated`), table SQL |
| 10 SQLi, XSS and CSRF | [`webguard/`](webguard/README.md) | `csrfGuard` (origin and synchroniser token stored by 09, origin alone before a session, logged exemptions, refusals audited), `securityHeaders` (strict CSP with nonce, `nosniff`, safe downloads), CORS allow list, the `sql` tag and `sortClause`, `validateInput` and body limits, `safeUrl`, `safeCell`, sanitiser start-up check; framework jobs listed |
| 11 OAuth2 and Token Protection | [`tokens/`](tokens/README.md) | `tokenIssuer` (short `at+jwt` access tokens, rotating refresh families on 09 sessions with reuse detection, revoke, service tokens, JWKS), `tokenValidator` (header only, algorithm and key from its own configuration, `iss`/`aud`/`typ`/times), `authFlowClient` (PKCE S256, bound single-use `state` and `nonce`), redirect URI checks, table SQL |
| 12 Enable Rate Limits | [`ratelimit/`](ratelimit/README.md) | `rateLimiter` (named policies, sliding window or token bucket, IPv6 /64, D4 store failure, bounds, `configure`), `clientAddressResolver`, route table (per-caller policies, refusal event types), sign-in / OTP / CAPTCHA flows with the lock at 10, one credential check per attempt and `auth.lock` / `auth.unlock`, OTP counting for 31's checks, 29's verifier (or `captcha: "none"`, provisional, while none is bound), `policyStore`, GraphQL alias counting, counter-store SQL |
| 13 Enable CRUD Logs | [`audit/`](audit/README.md) | `auditRecorder` and `auditContext`: canonical fields, closed event list, D2 failure policy, export manifests, append-only table SQL |
| 14 Track Failed Attempts | [`attempts/`](attempts/README.md) | `identifierHasher` (the one keyed hash 12 counts on), the `failureCategory` list and `outcomeFor`, one recorder for every channel fed from 12's sign-in result (no counters of its own; the success inside 09's session transaction), 31 identity checks, refusal records, D4 buffer and replay |
| 15 Retain Logs for 12 Months | [`logretention/`](logretention/README.md) | `loadLogPlan` (`logInventory` and the `logType` rows of `retentionSchedule`: the r.8(3) year, CERT-In 180 days in India, ceilings, processor stores), `logExpiryJob` (skips 17's holds, one record per store per run), `logIntegrity` (signed, chained manifests of the shared `LogBatch`), `logReader` (`logs:read`, audited, purpose-checked), `logAdmin`, `logMonitor` (clock drift, capacity, review), table SQL |
| 16 Forward Logs to a SIEM | [`siem/`](siem/README.md) | `createAlertForwarder` (the alert stream into a durable outbox, as every utility's `alertSink`), `createSiemShipper` (13's records and alerts, from one outbox or several, in signed `LogBatch`es through `siemStore`, at least once, health alerts, `log.pipeline.gap`), `createCollector` (listed senders, signature, redaction again, drift, silence), `createDetector` (conventions' default thresholds, owners), outbox SQL |
| 17 Enable Delete Pipeline | [`erasure/`](erasure/README.md) | `erasureQueue` (restrict now, erase after the r.8(3) minimum, never on doubt), `retentionSchedule`, `legalHoldRegister` per class, processor restrict/erase, closes the 31 row, `erasureLedger` (outside the backup) and replay after a restore, table SQL |
| 18 Allow User Corrections | [`corrections/`](corrections/README.md) | Field rules checked against `dataInventory`, direct or reviewed changes (two reviewers, never self), staff-assisted requests verified by 31, encrypted append-only history, propagation to copies and recipients, table SQL |
| 19 Downloadable Data | [`export/`](export/README.md) | Access summary (data, processing, sharing without suppressed or lawful-request rows), formula-safe CSV/sheets, step-up, one 31 row per download, single-use links |
| 20 Show DPO Details | [`contact/`](contact/README.md) | `contactSource`: the one contact (`current(language?)` in the conventions shape, never empty: a validated fallback, its address possibly still TBD, provisional with an alert; read without a write lock per call), `update` / `history` (`contact:manage`, versioned, `config.change`), safe rendering beside the desk link, reply and hard-coded-copy checks, table SQL |
| 26 Store Secrets Securely | [`secrets/`](secrets/README.md) | Secret loading with inventory checks, byte-length minimums, TTL cache and refetch on auth failure, start-up check, rotation alert, redaction |
| 27 Document Data Flows | [`registers/`](registers/README.md) | Strict validation of `dataInventory`, `purposeRegister` and `recipientRegister` (cross-references, transfers outside India, processor contracts) and frozen read-only lookups, `storeForTable` (the one store whose `table.column` fields name a table) |
| 28 Mask PII Outside Production | [`masking/`](masking/README.md) | Masking plan check and keyed row masker, `piiScanner` checks and D4 sample, the non-prod start-up guard (no production endpoints, keys or live mail), `runRefresh` with `postLoad` (13's and 16's triggers after the load), refresh records approved by someone other than the operator, table SQL |
| 29 Add CAPTCHA | [`captcha/`](captcha/README.md) | `captchaVerifier` for 12: `verify(token, action, ip?)` (Turnstile, hCaptcha, reCAPTCHA or your own; hostname, action, score, age; single use; 503 on any outage, never a pass), `widget(action)` for the form, kill switch never in production, the provider checked in `recipientRegister` (a self-hosted one on your hosts or loopback instead; an in-process stub never in production), token-store SQL |
| 30 Notify Users of a Breach | [`breach/`](breach/README.md) | Affected set from `storeScanners` (narrowed only by `auditLogReader`), approved notices in every language through `notifier`, guardians for children, r.23(2) holds, D8 provisional 72 h, per-person delivery report, table SQL |
| 31 Rights and Grievance Desk | [`requests/`](requests/README.md) | `requestRegister`: one row per request, reference number, D4 identity check through `identityVerifier`, deadlines and escalation, reason and basis on refusals, nominee checks, table SQL |
| 32 Children and Guardians | [`guardian/`](guardian/README.md) | Age step (D8 children or adults only, no default), `guardianVerifier` for parents (r.10, through `ageVerifier`) and appointed guardians (r.11, reviewed orders), the tracker gate, consent back-fill check, table SQL |
| 37 Compliance Tests in CI | [`compliance/`](compliance/README.md) | The CI gate: reads the v2 controls, runs the kit's utility tests and the host's flow tests (its own command per suite, e.g. `--import tsx`, or reads TAP / JUnit), maps each result to its T-ID and R-ID (`02/T05` or `02 T05`), counts a T-case listed N/A with its reason as met, fails on a failing test, a stale T-ID or a gated MUST without a passing test, and writes `compliance-evidence.json` for 33 and assess mode (E3) |
| 39 Aadhaar Handling | [`aadhaar/`](aadhaar/README.md) | `createAadhaarHandling`: no number without a recorded legal basis (D1), Verhoeff check, the vault sealed by 05's `fieldCipher` (or last four digits only), service-role reveal with a `data.read`, masked display, offline verification, image check, a store eraser for 17; `findAadhaar` / `assertNoAadhaar` for payloads, vault SQL |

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
   utilities together live in this folder (`integration.test.mjs`, `integration.check.mts`), with
   `shared-bindings.d.mts`: types only, the binding shapes several utilities share (`ProcessorNotifier`,
   `DisclosureRow`, `RateLimiter`, `EventType`, `GuardianVerification`, `Contact` / `ContactReader`, `PiiScanner`,
   `LogBatch` / `LogBatchManifest`), which their `.d.mts` files import and re-export. No `.mjs` imports anything at run time. Copying
   a utility that uses it into a project? Copy `shared-bindings.d.mts` beside its folder.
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
9. **Inside a transaction, call only the adapter and the recorder.** Inside `adapter.transaction(work)` a utility
   calls only its adapter's methods with `tx`, `auditRecorder.write(tx, ...)` and synchronous helpers that do no I/O
   (`clockSource.now()`, `redactionFilter.text()`). Never another binding: not the guard, the registers, `secretStore`, `notifier`, `alertSink`,
   `rateLimiter`, `identityVerifier`, `contactSource`, nor a host callback that may use one. Ask them before the
   transaction opens (re-read the row inside if it may have changed) or after it commits. A host hook that runs inside
   a transaction (`onAppended`, 09's `onCreated`) follows the same rule: 14's `attempts.record(ctx, attempt, { tx })`
   takes 12's `identifierHash` instead of hashing. Why: on a single shared connection (better-sqlite3, one queue for
   every statement) a binding that touches the database waits for the open transaction, which waits for the binding:
   a deadlock. Each in-memory adapter serialises its transactions like that one connection, and each utility whose
   transaction sits next to other bindings (01, 02, 03, 04, 06, 07, 08, 09, 11, 15, 16, 18, 20, 28, 30, 31, 32, 39) has a test whose binding opens a
   transaction on the same adapter, so a regression fails instead of hanging. (12's counter store calls only itself
   inside one; 05, 13, 14, 17, 19, 26, 27, 29 and 37 open none.) 05's `fieldCipher` reads `secretStore` and writes the audit trail,
   so `seal` runs before the transaction and `open` after the read. 13's `write(tx, ...)` may raise an alert from inside the caller's transaction, so `alertSink`
   must never wait on the app's database connection (send it to a log, a queue or another connection; 16's
   `createAlertForwarder` queues without waiting, on an outbox with its own connection).

## Use the utilities together

The utilities are built to be bound to each other with their **default options** and nothing in between: no adapter,
wrapper, cast or second recorder.

**Order.** Build them in the order below: each takes only what is above it. In particular the guard comes first, then
`createSessions` (which takes the guard), then `createRoleAdmin` (which takes `sessionStore`). A host that builds its
guard and `roleAdmin` in one helper splits it at that point and passes `sessionStore` to `createRoleAdmin` only: no
forwarding object, no `let` filled in later. **12 and 14 go in together, in one commit:** 12's `createAuthThrottle`
counts sign-in failures on `id:<hash>` from 14's `createIdentifierHasher`, and 14 records the same hash. Built apart,
the first one ships with a hasher of its own, and the counters and records stop matching when the second arrives (and
every counter resets when the key changes). Batch 5 adds: 16's `createAlertForwarder` first, as every utility's
`alertSink` (13's included); 08's `redactionFilter` before 13 (it needs only `secretStore`) and its registry after 14's
hasher; 29's verifier into 12; 06 after 14 (12's 200 goes to its second step) and its `identityVerifier` to 18, 19 and
31; 11 after 09; 20's `contactSource` before 01; 39 with 05's `fieldCipher`, and its eraser and 08's in 17's
`storeErasers`; 15 after 17 (the same `legalHoldRegister` and schedule file).

```js
const nonProdGuard = createNonProdGuard({ clockSource, alertSink: onCallSink }, { productionMarkers, productionKeyIds });   // 28
await nonProdGuard.check(runtime);                   // non-prod deployments only, before anything connects: 500 on a production endpoint
const alertSink = createAlertForwarder({ alertSink: onCallSink, outbox: alertOutbox, clockSource }, { source: "api" });
  // 16 first: every utility below gets this alertSink, so each alert also reaches the SIEM (its outbox on its own connection)
const registers = loadRegisters(registerFiles);                                      // 27
const secretStore = createSecretStore({ provider, inventory: secretInventory, alertSink, clockSource });   // 26
const redactionFilter = withAadhaarRedaction(createRedactionFilter({ secretStore }));  // 08's one filter (39 adds biometric keys)
const auditRecorder = createAuditRecorder({ adapter, clockSource, alertSink, redactionFilter });   // 13: D2 mixed, purposeId required
const authorizationGuard = createAuthorizationGuard({ catalogue, roleStore, scopeResolver, auditRecorder, alertSink,
  clockSource, securityPurposeId: "security-monitoring" });                          // 07; the purpose is in the register
const { sessionStore, sessionGuard } = createSessions({ adapter: sessionAdapter, clockSource, alertSink, auditRecorder,
  authorizationGuard, timeoutConfig, securityPurposeId: "security-monitoring" });  // 09
const roleAdmin = createRoleAdmin({ authorizationGuard, roleStore, auditRecorder, alertSink, sessionStore, clockSource,
  securityPurposeId: "security-monitoring" });                                       // a removed role ends sessions, naming the admin
const clientAddressResolver = createClientAddressResolver({ trustedProxies });      // 12; 13's auditContext takes it too
const auditContext = createAuditContext({ clientAddressResolver });                  // 13
const rateLimiter = createRateLimiter({ store: counterStore, clockSource, alertSink, authorizationGuard, auditRecorder },
  { policies: rateLimitPolicies, securityPurposeId: "security-monitoring" });       // 12: the one rateLimiter
const identifierHasher = createIdentifierHasher({ secretStore });                    // 14: ONE hasher for 08, 12 and 14
const captchaVerifier = createCaptchaVerifier({ fetch, secretStore, adapter: captchaTokenStore, clockSource, alertSink, eventLogger,
  auditRecorder, recipientRegister: registers.recipientRegister }, { provider, siteKey, hostnames, recipientId,
  securityPurposeId: "security-monitoring" });                                       // 29: into 12 (no provider yet: null and captcha "none")
const authThrottle = createAuthThrottle({ rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier,
  auditRecorder, alertSink, clockSource, authorizationGuard }, { securityPurposeId: "security-monitoring" });   // 12 counts, locks
const attempts = createAttemptRecorder({ auditRecorder, identifierHasher, alertSink, redactionFilter, eventBuffer: attemptSpool },
  { purposeId: "security-monitoring" });                                             // 14 records 12's result; durable spool (R13)
const authPolicy = loadAuthPolicy({ routes: signInRoutes, ...authDecisions });       // 06 after 14
const mfa = createMfa({ adapter: mfaAdapter, authPolicy, sessionStore, rateLimiter, attempts, auditRecorder, authorizationGuard,
  roleStore, secretStore, notifier, alertSink, clockSource, credentialStore, identityVerifier: hostIdentityVerifier,
  webauthnVerifier, identityProviderClient }, { securityPurposeId: "security-monitoring", origin, rpId });
  // 12's 200 -> mfa.afterPassword -> mfa.complete -> a 09 session; mfa.identityVerifier (step-up) goes to 18, 19 and 31 below
const identityVerifier = mfa.identityVerifier;
const tokenIssuer = createTokenIssuer({ secretStore, sessionStore, sessionGuard, adapter: tokenAdapter, auditRecorder, clockSource },
  { issuer, signingKey, audiences, securityPurposeId: "security-monitoring" });     // 11 after 09: refresh families wrap 09 sessions
const tokenValidator = createTokenValidator({ keySource, clockSource, alertSink }, { issuer, audience, algorithms });
const actorRegistry = createActorRegistry({ adapter: idsAdapter, identifierHasher, auditRecorder, clockSource, alertSink, sessionStore,
  purposeRegister: registers.purposeRegister }, { purposeId: accountPurposeId });   // 08 after 14's hasher
const identityMappingStore = createIdentityMap({ adapter: idsAdapter, auditRecorder, clockSource, alertSink, authorizationGuard,
  recipientRegister: registers.recipientRegister }, { purposeId: supportPurposeId });
const identityEraser = createIdentityEraser({ adapter: idsAdapter }, { classIds: ["account.identifiers"] });   // into 17's storeErasers
const csrfGuard = createCsrfGuard({ auditRecorder, eventLogger }, { allowedOrigins, securityPurposeId: "security-monitoring" });   // 10
  // the token lives on 09's session row: sessionStore.setCsrfToken(sessionId, csrfGuard.issue({ ...view })), check returns it
const securityHeaders = createSecurityHeaders({ alertSink, clockSource }, { reportUri: "/csp-reports" });             // 10
const retentionSchedule = createRetentionSchedule(scheduleRows.filter((r) => "classId" in r));   // 17: one source of periods
const fieldAllowList = loadFieldLists(fieldListFile, { ...registers, retentionSchedule });                 // 05: JSON.parse output, no cast
const fieldCipher = createFieldCipher({ dataInventory: registers.dataInventory, secretStore, auditRecorder, alertSink },
  { highRiskClasses, rightsPurposeIds: [rightsPurposeId] });                         // 05: seal before BEGIN, open after the read
await fieldCipher.checkKeys();
const aadhaar = createAadhaarHandling({ adapter: aadhaarVault, fieldCipher, authorizationGuard, auditRecorder, alertSink, clockSource,
  purposeRegister: registers.purposeRegister, dataInventory: registers.dataInventory }, aadhaarDecisions);   // 39 with 05's cipher
const flowPurposeMap = loadFlowPurposeMap(flowMapFile, { purposeRegister: registers.purposeRegister });   // 04
const disclosureLog = createDisclosureLog({ adapter: purposeAdapter });             // 04: the one log, for 18, 19 and 30
const consentGuard = guardianConsentGuard(authorizationGuard, { subjectProfile, adapter: guardianAdapter });   // 32: a parent needs no role
const contactSource = createContactSource({ adapter: contactAdapter, authorizationGuard, auditRecorder, alertSink, clockSource,
  eventLogger, purposeRegister: registers.purposeRegister }, { fallback, purposeId: privacyPurposeId, languages });   // 20, before 01
const noticeRegistry = createNoticeRegistry({ adapter: noticeAdapter, purposeRegister: registers.purposeRegister,
  recipientRegister: registers.recipientRegister, retentionSchedule, contactSource, authorizationGuard: consentGuard,
  auditRecorder, alertSink, clockSource, notifier }, { noticePurposeId, links });   // 01: states 17's periods, 20's contact per language
const consentStore = createConsentStore({ adapter: consentAdapter, secretStore, alertSink, clockSource });   // 02
const guardian = createGuardian({ subjectProfile, ageVerifier, adapter: guardianAdapter, authorizationGuard, auditRecorder,
  clockSource, alertSink, purposeRegister: registers.purposeRegister, consentStore },
  { mode: "children", purposeId: guardianPurposeId });                               // 32: D8 "children" or "adults-only"
const consent = createConsentCapture({ consentStore, noticeRegistry, authorizationGuard: consentGuard, auditRecorder, clockSource,
  purposeRegister: registers.purposeRegister, subjectProfile });                     // takes guardian.guardianVerifier's result per call
const requestRegister = createRequestRegister({ adapter: requestAdapter, clockSource, auditRecorder, alertSink,
  identityVerifier, contactSource, purposeRegister: registers.purposeRegister, purposeId: rightsPurposeId,
  serviceActorId: "rights-desk", deadlines: { grievance: D1_DAYS } });              // 31
const legalHoldRegister = createLegalHoldRegister({ adapter: holdAdapter, dataInventory: registers.dataInventory, clockSource });   // 17
const erasureQueue = createErasureQueue({ adapter: erasureAdapter, ...registers, legalHoldRegister, retentionSchedule,
  processingLog, storeErasers: { ...storeErasers, "identity-store": identityEraser, "aadhaar-vault": aadhaar.storeEraser },
  processorNotifier, requestRegister, notifier, auditRecorder, alertSink, clockSource,
  erasurePurposeId, erasureLedger });                                                // 17: the ledger lives outside the backup
const objections = createObjections({ adapter: purposeAdapter, purposeRegister: registers.purposeRegister,
  recipientRegister: registers.recipientRegister, authorizationGuard, auditRecorder, processorNotifier, erasureQueue,
  alertSink, clockSource });                                                         // 04: s.7(a) objections, the objectionRegister
const purposeCheck = createPurposeCheck({ flowPurposeMap, purposeRegister: registers.purposeRegister,
  recipientRegister: registers.recipientRegister, consentStore, objectionRegister: objections, subjectProfile,
  authorizationGuard, auditRecorder, alertSink, clockSource, disclosureLog },
  { securityPurposeId: "security-monitoring" });                                    // 04: before every use, writes its one data.read; disclose writes disclosureLog
const withdrawal = createWithdrawal({ consentStore, auditRecorder, authorizationGuard: consentGuard, clockSource, alertSink,
  purposeRegister: registers.purposeRegister, recipientRegister: registers.recipientRegister, processorNotifier,
  erasureQueue, requestRegister, notifier, adapter: withdrawalAdapter }, { confirmWithinHours: D1_HOURS });   // 03
const corrections = createCorrections({ correctionFieldRules, correctionStore, authorizationGuard, auditRecorder,
  requestRegister, notifier, contactSource, clockSource, secretStore, alertSink, rateLimiter, processorNotifier,
  identityVerifier, erasureQueue, disclosureLog, fieldCipher, recipientRegister: registers.recipientRegister },
  { purposeId: rightsPurposeId });                                                  // 18: 04's log; 05 seals corrected high-risk values
const exportBuilder = createAccessExport({ identityVerifier, authorizationGuard, rateLimiter, requestRegister,
  auditRecorder, clockSource, alertSink, ...registers, disclosureLog, contactSource, storeReaders },
  { purposeId: rightsPurposeId });                                                  // 19: 06's step-up; readers open 05's fields
const breach = createBreachNotices({ adapter: breachAdapter, dataInventory: registers.dataInventory, storeScanners,
  subjectProfile, disclosureLog, breachTemplates, notifier, contactSource, auditRecorder, alertSink, clockSource,
  authorizationGuard, requestRegister, purposeRegister: registers.purposeRegister },
  { purposeId: breachPurposeId, languages, allowedOrigins, templateIds, deadlines: { noticeHours: "TBD — DPO" } });   // 30
const logPlan = loadLogPlan({ logInventory, retentionSchedule: scheduleRows }, { recipientRegister: registers.recipientRegister,
  dataInventory: registers.dataInventory });                                         // 15 after 17: the logType rows, 17's holds
const logExpiryJob = createLogExpiryJob({ logPlan, logStores, legalHoldRegister, adapter: logAdapter, auditRecorder, alertSink,
  clockSource, purposeId: retentionPurposeId });                                     // daily: one record per store per run
const logIntegrity = createLogIntegrity({ adapter: logAdapter, secretStore, alertSink, clockSource });   // seals each LogBatch
const logReader = createLogReader({ logPlan, logStores, authorizationGuard, purposeRegister: registers.purposeRegister,
  auditRecorder, redactionFilter }, { allowedPurposeIds: ["security-monitoring"] });
const logShipper = createSiemShipper({ outbox: siemOutbox, siemStore, secretStore, redactionFilter, alertSink: onCallSink,
  clockSource, auditRecorder }, { source: "api", keyName: "siem-sender-key", capacity, securityPurposeId: "security-monitoring" });
  // 16: 13's records reach siemOutbox by a trigger; pipeline alerts go to the plain on-call sink
```

Pass `auditContext.fromRequest(req)`'s `requestId` and `sourceAddress` into each call (`ctx` for the guard and
`roleAdmin`, the session for consent), so every record links to its request.

The host bindings these share have one shape each (`reference/conventions.md`, "Standard calls"):
`identityVerifier.verify({ subjectId, strength, proof?, session? })` → `{ verified, subjectId?, method?, ref? }`;
`rateLimiter.consume(policyName, key)` → `{ allowed, retryAfterSeconds? }` (the one `RateLimiter` of
`shared-bindings.d.mts`: pass 12's object to 18, 19 and 31); `processorNotifier.stop / restrict / erase /
correct(recipientId, { ..., noticeId })` → `{ confirmed, ref? }`; `contactSource.current(language?)` → `{ role, name,
email, phone?, address?, isDpo }` (20's object; its read side typed once as `ContactReader`); `piiScanner.scanText(text)` → `[{ kind,
line, column }]` (28's, typed once as `PiiScanner`); an exported log batch is the one `LogBatch` (16 ships it, 15 seals
it). Type `processorNotifier` and `disclosureLog` once with `ProcessorNotifier` and
`DisclosureLog` from `shared-bindings.d.mts` and pass the same objects to 03, 04, 17, 18, 19 and 30 (`disclosureLog`
is 04's `createDisclosureLog`, written by `purposeCheck.disclose`). Consent for a child or guarded adult: run 32's
`guardianVerifier.verify(ctx, { subjectId, method, proof? })` first and pass its result as `capture(session, body, {
guardian })`; 02 refuses one made for another person (`guardian_mismatch`). Her withdrawal takes the same result:
03's `withdraw(session, body, { guardian })`, with 03 given the same wrapped guard. The parent needs no role in 07: 32's
`guardianConsentGuard` grants `consent:write` on her own ward only. Give every 04 flow permission `event: null`:
`purposeCheck.check` writes the one `data.read` per use, and a `findInScope` with that permission then adds none. Run
10's `validateInput` (schema from `fieldAllowList.schemaKeys(name)`) before 05's `bind`. A request opened by any
utility uses one of 31's default `INTAKE_CHANNELS` (18: `in-app`, 19: `self-service`, staff: `assisted`), and the desk
routes verified requests with `onVerified` (`requests/README.md`, "Routing"). A sign-in goes through 12's
`authThrottle.signin`, and its result goes to 14's `attempts.record` (`failureCategory` with `outcomeFor(category)`,
`accountId`, `priorFailures`, `identifierHash`; `attempts/README.md`): 12 counts and locks, 14 only records. A
success is recorded inside 09's session transaction (`sessionStore.create(actor, ctx, { onCreated: (tx) =>
attempts.record(ctx, success, { tx }) })`), so one sign-in writes exactly one `auth.signin` and there is no session
without it; 09 writes no `auth.signin` of its own. A signed-out identity check for 31 is counted by 12's `otpVerify`
(no `check`) and a failure recorded by 14 as the `identity-check` flow (`requests/README.md`, "Identity checks"). 31's `requestRegister` is called with `ctx` on every call; an audit record's `requestId` is
the HTTP request ID, and `rightsRequestId` names the 31 row an action serves.

- `integration.test.mjs` wires all twenty-nine this way with in-memory adapters and proves the contracts fit: every event
  carries a `purposeId`, role changes carry old and new roles, an on-behalf read is refused when the audit store is
  down, and lists are audited by the caller with `rowCount`. For batch 2: the real notice registry's `markShown`
  feeds consent capture; a withdrawal through the desk goes to the real erasure queue, whose `runErasure` closes the
  31 row; a self-service download and a staff-assisted, reviewed correction each verify and close a real 31 row;
  refusals carry a reason and basis; staff download their own data self-service with a step-up proof; a 31 refusal
  reaches the export caller unchanged; the notice states 17's retention periods; a verified erasure request is routed
  to 17 by `onVerified`; and one disclosure log feeds 18 and 19, with 18's sealed history withheld from 19's file.
  For batch 3: the real `sessionStore` and `rateLimiter` replace the stubs; sign-in failures through 12's flow are
  recorded by 14 with one count, one lock record and one answer for unknown and locked accounts; a signed-out rights
  request is limited by the real `rateLimiter` and its refusal recorded as `anonymous` without an alert; a role
  removal ends the person's sessions with the admin named; a CSRF refusal is an `authz.denied` record. After the
  batch 3 demo: one sign-in writes one `auth.signin` (inside the session transaction, none when the audit store is
  down); refused sign-ins still run `verify()`; staff end another person's session through the real guard on one
  shared connection without a deadlock; the CSRF token is stored on 09's session and checked by 10, with sign-in
  passing on the origin alone; a signed-out 31 identity check is limited by 12 and its failure recorded by 14; a route's
  refusal is recorded under its own event type. For batch 4: 04's real `disclosureLog`, written by
  `purposeCheck.disclose`, replaces the stub and is what 19 shows and 18 tells; a use with no consent and one outside
  the purpose get the same 403 body; an objection stops the processor, hands the purpose's classes to 17 and refuses
  the next send; a 05 high-risk field is sealed, opened under its purpose with a `data.read` and exported in clear for
  the person; a parent with no 07 role consents for her child through 32's `guardianConsentGuard` and is refused for
  another; one support read through 07's `findInScope` then 04's check writes exactly one `data.read`, and a missing id
  writes nothing; 10's schema is
  built from 05's API names and runs before 05's `bind`; a breach is opened, approved and sent through the notifier,
  the child's guardian included, and a guardian affected herself gets both notices; and 28's guard refuses a
  production endpoint. After the full scan: 17 replays an erasure from its `erasureLedger` after the data and the
  queue tables are restored from before it, through 13's recorder; and a parent withdraws her child's consent with 32's
  real `guardianVerifier` result, and is refused for another child. For batch 5: 20's real `contactSource` replaces the
  stub; 29's real verifier (with a fake provider) runs inside 12's sign-in; 12's sign-in, then 06's `afterPassword` and
  `complete`, gives a new 09 session, and a wrong code is recorded against the account the password proved; 19's
  download takes 06's step-up through `identityVerifier`; 11's tokens ride on a 09 session (rotation, `active`, reuse
  revokes the family); 08's identity eraser runs through the real 17 queue into its ledger; 15's expiry keeps the
  record under a 17 hold; 16's forwarder is every utility's alert sink and the shipped batch carries 15's digest; 39
  seals the number with 05's cipher and reveals it to the service role only; and 37's gate maps the kit's own tests.
- `integration.check.mts` is the same wiring in strict TypeScript, with no cast. After changing any `.d.mts`, run:

```bash
npx -p typescript tsc --strict --noEmit --target es2022 --module nodenext --moduleResolution nodenext \
  skill/utilities/integration.check.mts
```

## Run every utility's tests

```bash
node --test skill/utilities/*.test.mjs skill/utilities/*/*.test.mjs
```

## Run 37's compliance gate over the kit

37's gate runs each utility's tests in its own process and maps every result to the control whose card names the
utility. A stale T-ID (a renumbered case, a typo) or a failing test fails it. In the kit, with no gate (report only):

```bash
node skill/utilities/compliance/compliance.mjs --controls skill/controls --kit --gate none --out /tmp/dpdp-evidence
```

In a host project add `--bindings .dpdp-kit/project-bindings.md` and the host's flow tests (`--suite`, `--tap`,
`--junit`); the default gate is 02, 03, 13, 17 and 19 (`compliance/README.md`, "Run it").
