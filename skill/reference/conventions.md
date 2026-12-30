# Kit conventions: owners, shared bindings, default values

Every control follows this file. When two controls touch the same topic, the **owner** states the rule and the
number; the other control writes "see NN" and does not restate it.

## Owner table

| Topic | Owner | Others refer to it |
|---|---|---|
| Notice content, versions, languages, re-notice; what counts as shown (01 R23); the notice's data list comes from `purposeRegister`; the stored language choice | 01 | 02, 03, 04, 05, 29 |
| Consent capture, consent record and its fields, proof (s.6(10)), Consent Manager intake | 02 | 03, 04, 19, 32 |
| Withdrawal: stop processing, tell processors, then hand over to erasure | 03 | 04, 17 |
| `purposeRegister`, purpose check at use, legitimate-use ground (s.7), objection to s.7(a), `disclosureLog` | 04 | 02, 05, 19, 27, 32 |
| Data minimisation, field allow-lists and unknown-field handling, field-level encryption of high-risk fields | 05 | 07, 08, 19, 28 |
| Authentication: passwords, MFA, step-up, account recovery, account linking (issuer+subject), session ID renewal at login | 06 | 09, 11, 12 |
| Authorisation: deny by default, object and query scoping, **object-level** denials answered with the same 404 as missing (function-level denials are 403), least-privilege database accounts, self vs on-behalf access | 07 | 08, 10, 19 |
| Identifiers: one ID per actor, no shared human accounts, opaque IDs in URLs, logs and tokens; audit records about erased people; the kit's one `redactionFilter` | 08 | 07, 11, 13, 14, 15, 16, 39 |
| Session lifetime: idle and absolute timeouts, logout, cookie flags | 09 | 06, 11 |
| Injection, XSS, CSRF, CSP, CSV/formula injection, request body limits | 10 | 09, 11, 12, 19 |
| OAuth/OIDC client flow (PKCE, state, redirects), token format, lifetime, storage, claims in tokens the product issues | 11 | 06, 08, 09, 26 |
| **Every number for attempts, lockout, throttling, OTP and CAPTCHA (which endpoints, when, degraded mode, response)**; rate-limit policy names | 12 | 06, 14, 19, 29, 31 |
| The closed `eventType` list and the **canonical log fields** | 13 | all |
| Failed-attempt events (which ones, `failureCategory`); `identifierHasher` | 14 | 08, 12, 16 |
| **Log retention periods, the CERT-In 180-day and India-location rule, clock sync, log integrity, who may read retained logs** | 15 | 02, 03, 13, 14, 16 |
| Shipping logs to the SIEM; **detection and alert thresholds** | 16 | 07, 13, 14, 15, 30 |
| **Erasure, the r.8(3) one-year minimum for personal data, inactivity erasure (r.8(1)–(2))**, `retentionSchedule` for data classes, `legalHoldRegister` | 17 | 03, 04, 05, 08, 15, 24, 31 |
| Correction, completion, updating (s.12(1)–(2)), accuracy (s.8(3)) | 18 | 31 |
| Access summary and "download my data" (s.11) | 19 | 31 |
| Published contact (s.8(9), r.9), contact included in every rights response | 20 | 01, 30, 31 |
| CI security gates (umbrella) | 21 | 22, 23 |
| SAST | 22 | 21 |
| SCA, container and DAST scans, SBOM | 23 | 21, 24 |
| Security testing before release | 24 | 21 |
| TLS for every hop | 25 | 11 |
| Secrets and signing-key storage | 26 | 08, 11, 14, 21 |
| `dataInventory` and `recipientRegister`: format, location, review; transfers outside India | 27 | 04, 05, 17, 19, 29, 30 |
| No real personal data outside production | 28 | 05 |
| CAPTCHA mechanics (provider, widget, server verification) | 29 | 12 |
| Breach notice to affected users (r.7(1)), the affected-set query | 30 | 16, 20 |
| Rights and grievance desk: intake, identity check, `requestRegister`, deadlines, nomination (s.13, s.14, r.14) | 31 | 17, 18, 19, 20 |
| Children and guardians (s.9, r.10–r.12), the r.11 guardian check, child flags in `subjectProfile` | 32 | 02, 04, 30 |
| Fiduciary and processor roles, sub-processor approval, privacy review, security policy, audit evidence pack | 33 | 21, 27, 35 |
| s.17 exemptions, watching for notifications (SDF, s.16, s.17(3)), Board orders and undertakings, SPDI duties until May 2027 | 34 | 19, 35 |
| Significant Data Fiduciary duties (s.10(2), r.13) | 35 | 20, 27 |
| Incident runbook, **the CERT-In 6-hour report and point of contact**, processor breach clauses, evidence hold, forensics, drills | 36 | 15, 30, 40, 41 |
| Compliance tests for consent, withdrawal, erasure and access in CI | 37 | 21 |
| Duties of a product that is itself a Consent Manager (r.4, First Schedule) | 38 | 02 |
| Aadhaar numbers and documents | 39 | 05, 28 |
| Insurance (IRDAI) duties | 40 | 15, 17, 36 |
| Health, securities and telecom sector duties; `sectorRuleRegister` | 41 | 02, 04, 17, 27, 36, 40 |
| Encryption at rest of cloud storage other than databases; cloud key management | 42 | 26, DB-01 |
| Network segmentation and environment separation | 43 | DB-18, DB-19 |
| Public access to buckets, shares and snapshots | 44 | 19 |
| Human access to the cloud: SSO, MFA, root account, break-glass | 45 | 06, 46, 47 |
| Server shell access: no SSH or RDP inbound, session manager | 46 | 54 |
| Cloud IAM for people and workloads, access reviews | 47 | 07, DB-03 |
| Cloud audit trail, flow, WAF and load-balancer logs | 48 | 15, 16 |
| Managed cloud threat detection and its findings | 49 | 16, 36 |
| Patching of hosts, images, runtimes and Kubernetes; end of life | 50 | 23, DB-16 |
| Hardening baselines for hosts, containers and Kubernetes | 51 | DB-17 |
| Infrastructure as code: review, IaC scanning, drift; `iacRepo` | 52 | 21, 42–51 |
| Unused cloud storage resources | 53 | 17 |
| Legacy authentication in the cloud (instance metadata v1, password SSH, basic auth) | 54 | 46, 51 |
| SPF, DKIM and DMARC on sending domains | 55 | 30 |
| High availability across zones | 56 | DB-25 |

## Registers vs runtime lookups

`dataInventory`, `purposeRegister`, `recipientRegister` and `retentionSchedule` are **registers**. Each is a
versioned file in the repo; 27 sets the format, and by default it is YAML under `docs/dpdp/` (JSON allowed, D1 of 27). The app loads them with
`loadRegisters` from `utilities/registers/` as read-only lookups, and patterns call that lookup, for example `purposeRegister.get(id)`. Changing a register
is a reviewed change to that file.

`disclosureLog`, `consentStore`, `requestRegister`, `nominationStore`, `correctionStore`, `subjectProfile` and
`legalHoldRegister` are **runtime stores** in the app's database.

## Shared binding names

Use these exact names. A control may add its own bindings, but must not rename these.

| Binding | Meaning |
|---|---|
| `dataInventory` | Register: every store, field and data class holding personal data, with country/region and retention class. Owner 27; field-level rules from 05 |
| `purposeRegister` | Register: each specified purpose with its `ground` (consent or an s.7 clause), `kind` (service / communication / analytics (aggregate only) / profiling / marketing / tracking / advertising / legal; s.9(3) blocks tracking, profiling and advertising for children), the data classes it uses, allowed recipients, and `exemption` (a Fourth Schedule item, if claimed, see 32). Owner 04 |
| `noticeRegistry` | Versioned, hash-pinned privacy notices and their languages, and the record that a person was shown one (`markShown`; what counts as shown: 01 R23) (owner 01) |
| `consentStore` | Runtime, append-only, tamper-evident consent records. Fields: subjectId, purposeId, channel, `state` (granted / denied / withdrawn / expired), noticeVersion, noticeHash, language, source (direct / consentManager), consentManagerId, `proxy` (true when staff or a representative captured it, with the actor in `actorId` and `actorType`), at, prevHash and rowHash (keyed chain), and for 32 `guardianSubjectId`, `verificationMethod`, `verificationRef`, `verifiedBy`. Full specification: 02 §6. Owner 02 |
| `recipientRegister` | Register: processors and other fiduciaries that receive data: what, why, country, contract with security clauses. Owner 27 |
| `disclosureLog` | Runtime: one row per actual disclosure of a person's data to a recipient (subjectId, recipientId, purposeId, data classes, at, `lawfulRequest` flag for s.11(2), `suppressed` flag for r.23(2)). Written by the purpose check at sharing time (04's `createDisclosureLog`, fed by `purposeCheck.disclose`); read by 18 (which recipients to tell of a correction), 19 and 30 (a suppressed row holds a breach notice). One row shape for both: `DisclosureRow` in `utilities/shared-bindings.d.mts`, with `dataClasses` |
| `subjectProfile` | Runtime: per-person attributes the controls need: `preferredLanguage` (01); `isChild` (a boolean on every profile: 04 and 32 refuse an unknown value, 30 tells the guardian on file too), `adultOn` (the 18th birthday, never the date of birth), `guardedAdult`, `guardianSubjectId` (32); `registeredChannels` (the channels the person registered, primary first; 30) |
| `retentionSchedule` | Register: retention per data class (owner 17) and per log type (owner 15): legal minimum, ceiling, owner. One file: rows with `classId` are 17's (`createRetentionSchedule` reads only those), rows with `logType` are 15's (`loadLogPlan` reads those) |
| `erasureQueue` | Hand-over to 17: an erasure job per subject, data class and trigger. 17 applies holds and the r.8(3) minimum, and closes the 31 row a job carries |
| `legalHoldRegister` | Runtime: holds per subject and ONE data class that block erasure, with reason and end date (owner 17) |
| `processingLog` | When a person's data class was last processed, other than the r.8(3) retention itself: the start of the r.8(3) year (owner 17, D8). Can be read from the audit trail with 17's `processingLogFromAudit`, from events that carry `dataClasses` (see "Processing events" below) |
| `storeErasers` | One restrict / erase / holds helper per store in `dataInventory`, database stores first (owner 17); 08's `createIdentityEraser` and 39's `storeEraser` are entries |
| `erasureLedger` | Append-only record of each erasure per store, kept outside the backed-up database, at least as long as the longest backup; 17 writes it and replays from it after a restore (owner 17; DB-15's `erasureReplayLog` is this ledger) |
| `requestRegister` | Runtime: one row per rights request or grievance (owner 31) |
| `nominationStore` | Runtime: nominees per person and the reviewed proof of death or incapacity (owner 31, s.14) |
| `contactSource` | The one source of the DPO or contact details, per language (owner 20). Its read side is typed once as `ContactReader` (and `Contact`) in `utilities/shared-bindings.d.mts`; 20's full object (with `update`, `history`) is `ContactSource` in `contact.d.mts` |
| `contactDisplayPages` | The pages that show the contact block beside the rights-desk link, signed in or not (owner 20) |
| `rightsResponseTemplates` | The templates of every rights and grievance reply; each renders `contactSource.current()` when the reply is built (owner 20) |
| `identityVerifier` | Re-checks who is asking before a rights action or sensitive change, at a named strength (owner 31 for the levels) |
| `correctionFieldRules` | Register: per correctable field, its route (direct or review), validation, reviewers, evidence and key ID; covers every `dataInventory` field (owner 18) |
| `correctionStore` | Runtime: corrected values in every inventory copy, pending reviews, append-only encrypted history, propagation results (owner 18) |
| `notifier` | Sends email, SMS or in-app messages through a registered channel, in `subjectProfile.preferredLanguage` |
| `guardianVerifier` | Checks a parent (r.10) or lawful guardian (r.11) before consent is recorded (owner 32; 02 uses it). Its result is `GuardianVerification` in `utilities/shared-bindings.d.mts` |
| `ageVerifier` | Host check that a parent is an identifiable adult (r.10(1)): held details, provided details or a virtual token such as DigiLocker; never stores the proof (used by 32) |
| `flowPurposeMap` | Register: each route, job or send (a flow) with its ONE purpose, the 07 permission that runs it and the data classes it uses; staff reports name a purpose per reason (owner 04) |
| `objectionRegister` | Runtime: objections to s.7(a) uses, per person and purpose; `has(subjectId, purposeId)` (owner 04; 27's `groundFor` reads it) |
| `purposeCheck` | The one server-side purpose check before every use or disclosure; writes `disclosureLog` (owner 04) |
| `fieldAllowList` | Register: the field list of every write, response per caller, outbound payload and stored snapshot, checked against `dataInventory` (owner 05) |
| `fieldCipher` | Field-level encryption of the D3 high-risk classes in the kit's sealed `v1:` format, keys from `secretStore`; opens only for a purpose, audited (owner 05) |
| `nonProdEnvironments` | The non-production environments, how each is filled (synthetic or masked) and any D3 exception (owner 28) |
| `maskingTool` | The masking job that runs inside production (SQL, PostgreSQL Anonymizer, a tool, or 28's masker) (owner 28) |
| `seedDataSource` | Factories that produce synthetic seed data with the D5 values (owner 28) |
| `refreshProcedure` | The documented refresh: snapshot, mask, delete the unmasked copy, move, re-encrypt, scan, record (owner 28) |
| `piiScanner` | Scans fixtures, seeds and non-prod copies for real-looking personal data; hits carry kind and position, never the value (owner 28; 37 and 39 use it). Typed once as `PiiScanner` in `utilities/shared-bindings.d.mts`; 28's `{ scanText }` fits |
| `storeScanners` | One query per store in `dataInventory` that finds the people with data in given classes and a time window (owner 30) |
| `breachTemplates` | Register: the approved, versioned breach notice templates per language (owner 30) |
| `auditLogReader` | Reads 13's records to narrow a breach's affected set; only narrows, never adds (owner 30) |
| `incidentRegister` | Runtime: 30's part of an incident (scope, affected-set query, approvals, deliveries); 36 owns the rest (owner 30) |
| `processorNotifier` | Tells processors to stop processing, restrict, erase or correct, and returns their confirmation (03, 17, 18). One object, typed once as `ProcessorNotifier` in `utilities/shared-bindings.d.mts`; each utility uses only its methods. `correct` goes to every recipient of the class, other fiduciaries too |
| `authorizationGuard` | Server-side permission and scope check (owner 07) |
| `permissionCatalogue` | Register: versioned permission catalogue and role matrix (owner 07) |
| `roleStore` | Runtime: role assignments and approval requests, read live (owner 07) |
| `scopeResolver` | Query filter per actor and resource (owner 07) |
| `sessionStore` | Server-side session and refresh state: create, refresh check, logout, list, end one, end all (owner 09) |
| `sessionGuard` | Checks the presented session on every authenticated request: idle and absolute limits, user-initiated activity only (owner 09) |
| `timeoutConfig` | Idle and absolute timeouts per tier (`user`, `staff`) and the warning lead time; validated at start-up (owner 09) |
| `tokenIssuer` / `tokenValidator` | Issue and verify tokens the product issues (owner 11) |
| `authPolicy` | The validated sign-in route inventory and 06's decisions: who needs MFA, allowed factors, step-up actions, identity providers (owner 06) |
| `secondFactorService` | The second step after the password, step-up, factor enrolment and recovery, password rules and reset links, federated sign-in (owner 06; `createMfa` in `utilities/mfa/`) |
| `credentialStore` | Host: `isBreached(password)` (a throw refuses with 503) and `setPasswordHash(accountId, hash)` (06) |
| `webauthnVerifier` | Host, over a WebAuthn library: verifies passkey assertions and registrations (06) |
| `identityProviderClient` | Host: `jwks(issuer)`, the identity provider's keys, cached from discovery (06) |
| `actorRegistry` | One opaque ID per actor (user, staff, service); login names, contacts and business codes held only as 14's keyed hash; break-glass check-out; inactive-account sweep (owner 08) |
| `identifierIssuer` | Issues actor IDs and claims identifiers for them: 08's `actorRegistry` (`register`, `changeIdentifier`) (owner 08) |
| `identityMappingStore` | Public IDs for internal keys, per-recipient IDs, and the guarded `whoIs` lookup (owner 08) |
| `secretStore` | Vault or secret manager, including signing and hashing keys (owner 26) |
| `secretInventory` | Register: every secret's name, store, owner, consumers, purpose, kind, minimum bytes, encoding and rotation period; never values (owner 26) |
| `rateLimiter` | Counters, limits and locks (owner 12). One object, typed once as `RateLimiter` in `utilities/shared-bindings.d.mts`; other controls use only `consume` |
| `clientAddressResolver` | The real client address behind trusted proxies, and its counting bucket (IPv4 address or IPv6 /64) (owner 12) |
| `identifierHasher` | Normalises a typed identifier (NFKC, trim, lowercase) and returns a keyed HMAC, key from `secretStore` (owner 14; 08 and 12 use it) |
| `attempts` | 14's recorder: `record(ctx, attempt, { tx? })` for sign-in, second-factor, step-up, recovery and identity-check attempts (owner 14; 06 and the sign-in route call it) |
| `eventBuffer` | 14's durable spool for attempt records while the audit store is down, replayed in order (owner 14) |
| `captchaVerifier` | Server-side CAPTCHA token check (owner 29) |
| `captchaPolicy` | Which endpoints need CAPTCHA and when: 12's policy table (`captcha: "always" \| "after" \| "never"`) (owner 12; 29 holds no endpoint list) |
| `captchaWidget` | The front-end CAPTCHA widget, configured from `captchaVerifier.widget(action)` (owner 29) |
| `csrfGuard` | Origin and synchroniser-token check for cookie-session routes; records refusals (owner 10) |
| `securityHeaders` | Response headers: strict CSP with a nonce, `nosniff`, safe downloads (owner 10) |
| `htmlSanitizer` | The project's HTML sanitiser for user rich text (DOMPurify, sanitize-html, bleach); checked at start-up by 10 |
| `urlGuard` | Allows user-supplied links only with `https:` or `mailto:` (owner 10; `safeUrl` in `utilities/webguard/`) |
| `auditRecorder` | Writes audit events with the canonical fields; fills `eventId` and `at` itself (owner 13) |
| `auditContext` | Builds the actor part of an audit event (`actorId`, `actorType`, `requestId`, `sourceAddress`) from the server session, `clientAddressResolver` and the server's request ID; carries it into jobs and queues (owner 13) |
| `eventLogger` | Application security-event logger |
| `redactionFilter` | Removes secrets and personal data from logs, errors and outbound payloads (owner 08: `createRedactionFilter` is the kit's one filter; 13, 14, 15 and 16 take it) |
| `logInventory` | Register: every log store with its content, owner, location, kind, retention period and disposal method (owner 15) |
| `logShipper` | Ships 13's records and the alert stream from a durable outbox to the SIEM, at least once (owner 16; `createSiemShipper`) |
| `siemStore` | The transport to the SIEM collector: `send(batch)` (owner 16) |
| `alertSink` | Where alerts go (on-call, SIEM, chat) |
| `clockSource` | Trusted, synchronised time |
| `ciSystem` | The CI the project already uses |
| `findingTracker` | Where security findings are tracked to closure |
| `sectorRuleRegister` | Register: each sector instrument that applies, its version, duties and the control that meets each (owner 41; 40 uses it) |
| `cloudAccounts` | The cloud accounts, subscriptions or projects the product runs in, per environment |
| `iacRepo` | The infrastructure-as-code repository or folder (owner 52) |
| `securityGate` | The required CI status check that blocks merge on failed security jobs (owner 21; 22, 23 and 37 feed it) |
| `complianceTestSuite` | The host's flow tests for the gated controls (02, 03, 13, 17, 19 by default), named by T-ID and run by 37's gate (owner 37) |
| `testAccounts` | Synthetic accounts the compliance tests use; never a real person's (owner 37) |
| `aadhaarVault` | The separate store for Aadhaar numbers where storage is permitted, sealed by 05's `fieldCipher`; other tables hold only its reference or the last four digits (owner 39) |

## Standard calls in patterns

Use these exact signatures so the same call reads the same everywhere:
- `auditRecorder.write(event, { onFailure: "closed" }?)`, or `write(tx, event)` inside a transaction (owner 13).
- `auditContext.fromRequest(req, { publicRoute? })`, `.forJob(serviceId, { requestId? })`, `.carry(ctx)`, `.resume(carried)`
  (owner 13). Pass its `requestId` and `sourceAddress` into the guard, `roleAdmin` and consent calls below.
- `clientAddressResolver.resolve(req)` returns the socket peer or the nearest address added by a trusted proxy hop, or
  null when there is no usable one (never a shared "unknown"); `.bucket(req)` returns that address, or its IPv6 /64
  (owner 12). 13's `auditContext` takes the same resolver, so records and counters see one address.
- `redactionFilter.text(string)` returns the string, and `redactionFilter.clean(object)` a copy of the object, with
  secrets and personal data removed (owner 08). 08's `createRedactionFilter({ secretStore })` masks emails,
  Aadhaar-shaped numbers (`[aadhaar]`, before the phone rule), phone numbers and 26's loaded secrets, and in objects
  the personal field names and keys starting `aadhaar`; 39's `withAadhaarRedaction(filter)` adds biometric keys. Pass
  the same object to 13, 14, 15 and 16.
- `authorizationGuard.require(actorId, permission, subjectId?, ctx?)` throws (403 function-level, 404 object-level, 401
  no actor); `.allows(actorId, permission, subjectId?, ctx?)` returns a boolean. `permission` is `"resource:action"`;
  `ctx` is `{ requestId?, sourceAddress?, resourceId?, purposeId? }`. `.findInScope(actorId, permission, id, { findOne,
  exists, subjectOf? })` and `.scopedFilter(actorId, permission, filters, allowedFields, ctx?)` for single records and
  lists; after a list or export the caller writes `data.list` / `data.export` with `rowCount`.
  `.recordDenial(actorId, permission, category, ctx?)` records a denial the app found itself (owner 07).
- `scopeResolver.filterFor(actorId, resource)` returns a non-empty filter; `roleStore.rolesFor(actorId, tx?)` returns
  `{ actorType, roles }` (owner 07).
- `sessionStore.terminateAllFor(actorId, { reason?, exceptSessionRef?, ctx? })` ends every session and refresh token
  of a person and returns `{ ended }`. `reason` is `account-change` (default), `idp-logout`, `admin`, or `user` for
  "log out everywhere else" (with `exceptSessionRef`, the session in use, and `ctx` naming the same person); `ctx`
  (`auditContext` output) names who did it in the `session.terminate` records, otherwise the session service. 07's
  `roleAdmin` passes the admin as `ctx`; a store that takes only `(actorId)` still fits. Also `.create({ actorId,
  actorType }, ctx?, { onCreated? }?)` after sign-in (a new ID every time; `onCreated(tx, session)` runs inside its
  transaction, where 14 writes the one `auth.signin`; 09 writes none), `.setCsrfToken(sessionId, token, ctx?)` (10's
  token, kept on the session row and returned by `check` as `csrfToken`), `.forRefresh(sessionId, { lifetimeSeconds }, ctx?)` for 11 before every refresh (a refresh is not
  activity: 11's `refresh(token, { active: true })`, sent only when the person used the app since the last refresh,
  first calls `sessionGuard.check(sessionId, { userInitiated: true })`; a background refresh never resets the idle timer),
  `.logout(sessionId, ctx?)` (ends only the presented session; returns the clearing headers and a fixed redirect),
  `.list(actorId, { currentSessionId? })` and `.endSession(ctx, sessionRef)` (the owner, or staff with
  `session:terminate`) (owner 09).
- `sessionGuard.check(sessionId, { userInitiated? }, ctx?)` on every authenticated request: 401 with clearing headers
  when the session is missing, ended or past a limit; only `userInitiated: true` resets the idle timer.
  `.extend(sessionId, ctx?)` is the warning's "continue". Both are 503 when the store cannot be read (owner 09).
- `timeoutConfig` is `{ user: { idleMinutes, absoluteMinutes }, staff: { ... }, warnBeforeSeconds }`; a bad value stops
  start-up, a `"TBD — owner"` value runs on the 09 default and is listed as provisional (owner 09).
- `consentStore.hasConsent(subjectId, purposeId, channel?)`, `.latest(subjectId, purposeId, channel?)`,
  `.append(record)`, `.appendAll(records)` (all or nothing), `.history(subjectId)`,
  `.verifyChain({ anchoredHead? })`. The scheduled check is `verifyAndAnchor(consentStore, anchorStore)`, with
  `anchorStore.latest()` and `.append(head)` (owner 02).
- `alertSink.raise(name, details?)`.
- `recipientRegister.get(recipientId)`, `.list(filter?)`, `.allowed(recipientId, purposeId)`. `dataInventory.list(filter?)`,
  `.classes()`, `.byClass(classId)`, `.byStore(storeName)`, `.field(storeName, fieldName)` (format owner 27).
- `purposeRegister.get(purposeId)`, `.list(filter?)`, `.classesOnlyFor(subjectId, purposeId)`. The last returns the
  data classes used by no other purpose this person still has a ground for; the app supplies
  `groundFor(subjectId, purposeId)` when loading the registers (see 27).
- `disclosureLog.record(row, { onRecorded? }?)` (04's writer; `onRecorded(tx, saved)` runs inside its transaction),
  `.forSubject(subjectId)` (18, 19, 30). 04's `createDisclosureLog` is the one log; `purposeCheck.disclose` writes it.
- `purposeCheck.check(actor, flowId, { subjectId, dataClasses?, reason? })` before every use and
  `.disclose(actor, flowId, { subjectId, recipientId, dataClasses?, reason?, lawfulRequest?, suppressed? })` before
  every send; every purpose refusal is the same 403 `purpose_denied` body and a `purpose.denied` record. An allowed
  on-behalf use writes the one `data.read` (with `dataClasses`), so flow permissions have `event: null` in 07's
  catalogue. `undecidedGround: "provisional"` runs internal uses under a TBD ground with `provisional: true`;
  `purposeCheck.provisional` lists those purposes for the production start check (owner 04).
- `objectionRegister.has(subjectId, purposeId)`; `objections.object(session, { purposeId }, { rightsRequestId? }?)`
  needs `consent:write`, the same permission as giving a consent; a desk-routed objection passes its 31 row.
  `objections.choices(session)`: the person's own list, or staff with `consent:read` (owner 04).
- `fieldAllowList.bind(name, body)` (400 on any unlisted field; reads API names, returns inventory names),
  `.shape(name, record)` (returns API names), `.check(name, payload)` → `{ ok, extra }`, `.classesOf(name)`,
  `.schemaKeys(name)` (the API names, for 10's `validateInput` schema) and `.checkSchema(name, schema)` →
  `{ ok, missing, extra }`. A list entry is an inventory field or `{ field, as }`. Run 10's `validateInput` before
  05's `bind` (owner 05).
- `fieldCipher.seal({ store, subjectId }, record)` **before** the transaction that stores the row; `.open(ctx, { store,
  subjectId, purposeId, rightsRequestId?, resourceType?, resourceId? }, record, fields)` **after** the read, outside
  any transaction: it writes `data.read` with `dataClasses` and `onFailure: "closed"` before returning plaintext. A
  purpose in its `rightsPurposeIds` (the rights desk: 18, 19) opens any high-risk class with a `rightsRequestId`
  (owner 05).
- `guardianVerifier.verify(ctx, { subjectId, method, proof? })` returns `{ guardianSubjectId, verificationMethod,
  verificationRef, verifiedBy, subjectId }`; `ctx.actorId` is the parent or guardian. 02's capture refuses it (403
  `guardian_mismatch`) unless `guardianSubjectId` is the person acting and `subjectId` is the consent subject (owner 32).
- `ageVerifier.verify({ subjectId, method, proof? })` returns `{ adult, ref?, verifiedBy? }`; `subjectId` is the
  parent (32).
- `guardianConsentGuard(authorizationGuard, { subjectProfile, adapter })` returns 07's guard with `consent:write` and
  `consent:read` granted to a subject's recorded guardian for that ward only; pass it to 01's notice registry and 02's
  capture. `guardian.submitOrder(ctx, body)`: the guardian herself, or staff with `guardian:submit` (owner 32).
- `subjectProfile.get(subjectId)`.
- `requestRegister.open(input, ctx?, { verified?, onVerified? }?)` returns a `requestId`; `input` is `{ type, subjectId,
  channel, idempotencyKey?, consentManagerId?, nomineeId? }`. `channel` is one of the D3 intake channels, by default
  `INTAKE_CHANNELS`: `in-app`, `web-form`, `mailbox`, `email`, `assisted`, `self-service`, `consent-manager`,
  `nominee`. A request is the person's own, verified by the session, when `ctx.actorId === subjectId`, whatever the
  `actorType`. `{ verified: { method, ref? } }` only from a caller that has just run the D4 check itself for the
  person's own request (19's step-up). Then `.verify(requestId, proof, ctx?, { session?, onVerified? }?)` (calls
  `identityVerifier` at the row's D4 strength with the proof and `session`; never stores either). `onVerified(row,
  ctx)` is the desk's router (31 R12): it runs once a row is verified and sends it to 17, 18, 19 or 03 (routing table
  in `utilities/requests/README.md`); controls that open their own rows do not pass it. Also `.listForSubject(subjectId)`
  and `.provisional` (types whose period is the provisional r.14(3) ceiling while D1 is `TBD`), `.update(requestId, { status?, handlerId? },
  ctx?)` and `.close(requestId, outcome, { reasonCode, basis }?, ctx?)`. `refused` and `partly_fulfilled` need
  `reasonCode` and `basis`; `in_progress`, `fulfilled` and `partly_fulfilled` need a verified requester. Every caller
  passes `ctx` (`auditContext` output, or the job's) on every call. Also `.acknowledgement(requestId)`,
  `.reply(requestId)`, `.checkDeadlines()` (owner 31).
- `identityVerifier.verify({ subjectId, strength, proof?, session? })` returns `{ verified, subjectId?, method?, ref?, assurance? }`.
  `strength` is `session`, `step-up`, `otp` or `assisted` (31 D4) or `contact-change` (18 D3). The caller acts only on
  `verified: true` for the same `subjectId`; the proof and session are never stored, only `method` and `ref`.
- `erasureQueue.request({ subjectId, classIds, trigger, requestId? })` returns `{ jobIds, created }`. `trigger` is one
  of `withdrawal`, `purpose_end`, `objection`, `field_removed`, `request`, `inactivity`; `requestId` is the 31 row,
  which 17 then closes. The caller resolves `classIds`, for example with `purposeRegister.classesOnlyFor(subjectId,
  purposeId)`. Then `.runErasure(job)`, `.runDue({ dryRun? })` on a schedule, `.statusFor(subjectId)` (one entry per
  class: `{ jobId, classId, trigger, status, notBefore, keptReason, ... }`) (owner 17).
- `legalHoldRegister.place({ subjectId, classId, reason, endsAt, placedBy })`, `.activeFor(subjectId, classId, at?)`,
  `.release(holdId, { by })`; a hold covers one data class (owner 17).
- `processorNotifier.stop(recipientId, { subjectId, purposeId, channel, noticeId })` (03),
  `.restrict(recipientId, { subjectId, classId, eraseAfter, noticeId })` (`eraseAfter` null when erasure is not yet
  due-dated: a TBD retention or an unknown last processing; restrict now, erase only on a later notice) and
  `.erase(recipientId, { subjectId, classId, noticeId })` (17), `.correct(recipientId, { subjectId, classIds, fields, requestId, noticeId })` (18; the host sends
  the current values). Each returns `{ confirmed, ref? }`: "not confirmed" is `confirmed: false`, never a throw; a
  throw is a transport error. `noticeId` makes a repeat idempotent.
- `rateLimiter.consume(policyName, key, { limit?, cost? }?)` returns `{ allowed, retryAfterSeconds? }`. The caller
  refuses with 429 when `allowed === false`; a thrown error with status 429 also refuses. It throws 400 for an empty
  or over-long key (so a signed-out caller with no `sourceAddress` is refused, never pooled) and 503 when the counter
  store fails on a guarded policy (12 D4). A key that is a bare IP address is counted by its IPv6 /64. `limit` and
  `cost` are for 12's own flows. 12's flows also use `.record`, `.peek`, `.reset`, `.lock`, `.unlock`, `.acquire` and
  `.configure(actor, policyName, changes, ctx?)` (staff with `rate-limit:configure`, logged as `config.change`); its
  sign-in flow `createAuthThrottle(...).signin(req, { identifier, captchaToken? }, verify, ctx)` returns the reply
  plus `failureCategory`, `accountId`, `priorFailures` and `identifierHash` for 14's `attempts.record`; every flow
  result carries `headers` (possibly `{}`); `.otpVerify(req, { identifier, issuedAt?, codeRef? }, check?)` without
  `check` only counts (31's `identityVerifier` checks the code). `createAuthThrottle` takes `captchaVerifier: null`
  only with the option `captcha: "none"` (no provider bound: provisional, D7 degraded limits). Route table entries
  may name `policy: { signedIn, signedOut }`, `eventType` and `resourceType`; `eventTypeFor(method)` is the default
  refusal event. An optional `policyStore` (`load()`, `save(name, policy)`) keeps `configure` changes for every
  instance (owner 12).
- `notifier.send(subjectId, templateId, data, { channels? })`. It may return `{ status?, ok?, ref? }`: a throw, `ok:
  false` or `status: "failed"` is a failed send (30 records it and tries the next channel).
- `contactSource.current(language?)` returns `{ role, name, email, phone?, address?, isDpo }`; `email` is required, and every
  copy (notice, acknowledgement, reply, export) takes only these fields (owner 20). In a D5 language the role, name
  and address are that language's; 01 asks once per notice language. 20's `contactSource` also has
  `.update(actor, input, ctx?)` (`contact:manage`; one `config.change`, `resourceType: "contact"`; `republish:
  ["notice"]` after a saved change) and `.history(actor, ctx?)` (`contact:manage`). **Migrating from batch 1:** a host
  that bound a `{ name, email }` contact for 01 or 02 adds `role` and `isDpo` (and `phone`/`address` if published);
  tests that compared the old object compare the full shape.
- `noticeRegistry.current(language)` and `.get(version, language)` return `{ version, hash, language, publishedAt,
  document, languages, provisional }`; the notice reads retention periods from 17's `retentionSchedule` (one source); `.markShown(session, { version, hash })` records `notice.shown` and returns `{ shownNoticeVersion,
  shownNoticeHash, shownNoticeLanguage }` for the session (what counts as shown: 01 R23); `.publish(actor, contents,
  ctx?, { allowProvisional? }?)`, `.importVersion(actor, { version, publishedAt, documents }, ctx?)` (a pre-kit notice), `.sendNotice(ctx, subjectId, reason)`, `.changesSince(version, language)`, `.proofFor(consentRecord)`,
  `.checkCoverage()` (owner 01).
- Withdrawal (03): `withdrawal.withdraw(session, { purposeId, channel? }, { rightsRequestId?, verifiedIdentity? }?)`,
  `.withdrawAll(session, ctx?)`, `.retryOpen(jobCtx)`, `.confirmStop(noticeId, { ref? }, jobCtx)`. A `rightsRequestId`
  must be the person's open `withdrawal` row (409 otherwise).
- Correction (18): `corrections.submit(session, { changes, reason?, evidenceRefs?, proof? }, { rightsRequestId?,
  channel?, proof? }?)` (body `proof`: the D3 codes; ctx `proof`: what staff checked, D7), `.review(session, requestId,
  decision)`, `.history(session, subjectId)`, `.pendingReviews(session)`, `.retryPropagations()`, `.propagate(subjectId,
  fields, { requestId?, batchId?, recipientIds? })`. Staff acting for a person open the 31 row on the `assisted`
  channel and 31 verifies it; other requests default to the `in-app` channel.
- Access and download (19): `exportBuilder.exportMine(session, { proof? }?)` (self-service: opens the 31 row on the
  `self-service` channel), `.exportFor(session, subjectId, requestId, { proof? }?)` (routed from 31), `.redeem(session,
  token)`, `.purgeExpired()`. `proof` is the step-up the route collected. A 4xx from 31 passes through unchanged.
- `secretStore.read(name)`; `assertRequiredSecrets(secretStore, inventory)` at start-up; `secretStore.useSecret(name,
  fn)` refetches once on an auth failure; `secretStore.checkRotation(lastRotated)` raises `secret-rotation-due`; an inventory entry with
  `rotationDays: null` and a `noRotationReason` is skipped (owner 26).
- `eventLogger.write(event)` for structured security events; `eventLogger.warn(message, fields)` and `.error(...)`
  for operational messages with no `eventType`.
- `identifierHasher.hash(typedIdentifier)`. One object is passed to 12 (which counts on `id:<hash>`) and 14 (which
  records `identifierHash`), so counters and records match; 12 never keys on the raw identifier (owner 14).
- `captchaVerifier.verify(token, action, ip?)` returns true on a pass and false on a failed check, and throws an error
  with status 503 when the provider cannot be reached, so 12 can apply its D7 outage rule (owner 29). 29's
  `createCaptchaVerifier` is that verifier; `.widget(action)` returns `{ provider, siteKey, scriptSrc, action }` for
  the form (never the secret).
- `secondFactorService` (06's `createMfa`): `.afterPassword(ctx, { route, accountId, identifierHash, priorFailures,
  channel? })` once 12's `authThrottle.signin` returned 200: a 09 session (200) or a single-use challenge (202);
  `.complete(ctx, { challenge, method, code? | credentialId?, assertion? })` creates the 09 session;
  `.requireStepUp(session, action)` throws 401 `step_up_required` unless the session passed a second factor within
  D7's minutes (`.beginStepUp` / `.completeStepUp`). `mfa.identityVerifier` is the conventions `identityVerifier` for
  strength `step-up` (pass it to 18, 19 and 31): a second factor (`assurance: "multi"`), or for an account with no factor
  that D1 does not require one for `{ method: "password", password }` (`method: "password"`, `assurance: "single"`);
  other strengths go to the host's own. A second-factor or step-up failure
  after a correct password is recorded with the account the password proved as the actor (owner 06).
- `tokenIssuer.issue(sessionId, { clientId, audience, scope }, ctx)`, `.refresh(refreshToken, { clientId, active? },
  ctx)` (09's `forRefresh` before every rotation; a used token presented again revokes the family, `token.reuse`),
  `.revoke(refreshToken, ctx)` (ends the 09 session); `tokenValidator.fromRequest(req)` reads only `Authorization:
  Bearer` and returns `{ actorId, actorType, ... }` (owner 11).
- `actorRegistry.register(ctx, input)` issues an opaque actor ID; `identityMappingStore.publicIdFor(namespace, key)`,
  `.recipientIdFor(recipientId, subjectId)`, `.whoIs(ctx, namespace, id)` (`identity:lookup`, one `data.read`) (owner 08).
- `piiScanner.scanText(text)` returns `[{ kind, line, column }]`, never the value (owner 28).
- `logIntegrity.seal(batch)` stores a signed, chained manifest of an exported `LogBatch` (`utilities/shared-bindings.d.mts`);
  `.shipped({ logType, store, digest })` is true once the central store holds that batch; `logExpiryJob.run({ dryRun? })`
  daily, skipping entries under a 17 hold, one disposal record per store per run (owner 15).
- `siemStore.send(batch)` returns `{ acknowledged, ref? }`; the shipper deletes outbox entries only on `acknowledged:
  true`. `createAlertForwarder({ alertSink, outbox, clockSource }, { source })` returns an `alertSink` that calls yours
  and queues the alert for the SIEM without waiting: pass it as `alertSink` to every utility, with its outbox on its
  own connection (owner 16).
- `csrfGuard.issue(session, { rotate? }?)` returns the session's token (09 stores it: `sessionStore.setCsrfToken`);
  `.verify(req, session, ctx)` resolves for safe methods and good requests, otherwise records `authz.denied`
  (`failureCategory` `csrf_...`) and throws 403. With no session (`null` or `undefined`) the origin is checked alone
  (`noSession: "origin"`, default); `exempt: [{ method, path, reason }]` lists signed server-to-server routes, each
  logged at start-up (owner 10).
- `securityHeaders.html(nonce)`, `.json()`, `.download(filename, contentType?)` return header objects; `.provisional`
  is true while a report-only CSP has no end date (owner 10).
- `htmlSanitizer.clean(html)` returns safe HTML (string or Promise).
- `urlGuard`: `safeUrl(value, schemes?)` returns the normalised URL for an allowed scheme, otherwise null (owner 10).

**Request register values (owner 31).**
- Types: `access`, `correction`, `erasure`, `withdrawal`, `objection`, `grievance`, `nomination`, `nominee_action`.
- Status: `received`, `verifying`, `in_progress`, `on_hold`, `closed`.
- Outcome: `fulfilled`, `partly_fulfilled`, `refused`, `withdrawn_by_requester`.
- Channel `assisted`: a request staff file for a person (18 D7, 03 D6); only staff may open it, and it is checked at
  strength `assisted`. Channel `consent-manager` carries a `consentManagerId`.

Whoever receives a request opens exactly one row. Controls 03, 17, 18 and 19 take the `requestId` and update or close
that row; when 03 hands a withdrawal's classes to 17 with the `requestId`, 17 closes it.

**Rate-limit policy names (owner 12).** `signin`, `otp-send`, `otp-verify`, `signup`, `password-reset`,
`rights-request`, `public-form`, `export`, `api-user`, `api-anon`.

**Failure categories (owner 14).** `failureCategory` on identity and refusal events comes from this list, chosen in
code, never from error text (`FAILURE_CATEGORIES` in `utilities/attempts/`): `bad_credential`, `unknown_account`,
`account_locked`, `captcha_required`, `bad_otp`, `expired_otp`, `bad_second_factor`, `reset_refused`,
`token_refused`, `sso_failed`, `forbidden`, `rate_limited`, `write_failed`, `invalid_input`, `identity_unverified`.
`account_locked`, `rate_limited` and `captcha_required` are recorded with `outcome: denied`, every other one with
`outcome: failure` (`outcomeFor` in `utilities/attempts/`; 12 and 31 use the same). Authorisation refusals
use 07's finer categories, which refine `forbidden`: `no_permission`, `out_of_scope`, `unknown_permission`,
`unknown_actor`, `check_error`. CSRF refusals use 10's `csrf_origin`, `csrf_origin_missing`, `csrf_token_missing`,
`csrf_token_mismatch`, `csrf_no_session_token`. Purpose refusals (`purpose.denied`, outcome `denied`) use 04's
`DENIAL_CATEGORIES`: `unclassified_flow`, `reason_missing`, `reason_not_permitted`, `class_outside_purpose`,
`ground_undecided`, `ground_basis_missing`, `not_a_disclosure`, `recipient_not_allowed`, `recipient_contract_undecided`, `recipient_class`,
`no_permission`, `no_consent`, `objected`, `child_restricted`, `check_error`. A breach notice that could not be
delivered on a channel (`breach.notice.sent`, outcome `failure`) is `delivery_failed` (30); so is 16's
`log.pipeline.gap` record when the SIEM could not be reached past the gap limit.

**Alert names (batch 3).** Raised through `alertSink.raise(name, details)`; thresholds and routing: see 16.
- 09: `session-store-unavailable`, `session-timeout-provisional`.
- 10: `html-sanitizer-unsafe`, `csp-report-only-expired`, `csp-report-only-without-end`.
- 12: `rate-limit-provisional`, `rate-limit-store-down`, `captcha-degraded`, `credential-stuffing`,
  `rate-limit-audit-failed`, `account-notice-failed`, `captcha-not-bound`, `rate-limit-policy-store-failed`.
- 14: `attempt-event-buffered`, `attempt-event-lost`, `attempt-identifier-unhashed`, `attempt-buffer-not-durable`.

**Alert names (batch 4).**
- 04: `purpose-check-undecided`, `purpose-flow-unclassified`, `purpose-ground-provisional`,
  `objection-processor-unconfirmed`, `objection-handover-failed`.
- 05: `field-cipher-no-high-risk`, `field-cipher-undecryptable`, `field-cipher-plaintext`.
- 28: `nonprod-unsafe-start`, `nonprod-real-data-exception`, `nonprod-refresh-scan-failed`.
- 30: `breach-deadline-provisional`, `breach-notice-overdue`, `breach-delivery-failed`, `breach-delivery-unrecorded`,
  `breach-guardian-missing`, `breach-notice-held`, `breach-narrowing-failed`, `breach-scope-unresolved`.
- 32: `child-profile-in-adults-only-mode`.

**Alert names (batch 5).**
- 06: `mfa-provisional`, `mfa-notice-failed`, `mfa-audit-failed`, `mfa-step-up-unrecorded`.
- 08: `ids-store-unavailable`, `ids-session-end-failed`, `service-identity-interactive-signin`, `break-glass-signin`,
  `break-glass-checkout`.
- 11: `token-jwks-unavailable`, `token-verifier-private-key`.
- 14: as batch 3 (`attempt-buffer-not-durable` when `eventBuffer` is not durable).
- 15: `log-retention-provisional`, `log-expiry-blocked`, `log-expiry-failed`, `log-expiry-leftover`,
  `log-expiry-hold-check-failed`, `log-integrity-failed`, `log-config-changed`, `log-clock-drift`,
  `log-clock-drift-provisional`, `log-storage-high`, `log-review-due`.
- 16: `siem-buffer-high`, `siem-buffer-full`, `siem-delivery-failed`, `siem-record-dropped`,
  `siem-record-dead-lettered`, `siem-forwarding-disabled`, `siem-sender-refused`, `siem-batch-forged`,
  `siem-redaction-hit`, `siem-clock-drift`, `siem-drift-limit-provisional`, `siem-source-silent`, `siem-detection`,
  `siem-rule-owner-missing`.
- 17: `erasure-needs-decision`, `erasure-step-failed`, `erasure-ledger-failed`, `erasure-request-update-failed`,
  `erasure-abnormal-count`, `erasure-replay-failed`.
- 20: `contact-provisional`.
- 28: as batch 4 (`nonprod-refresh-scan-failed` also when `runRefresh` cannot discard a failed output).
- 29: `captcha-provider-unreachable`, `captcha-store-unavailable`, `captcha-provisional`, `captcha-disabled`.
- 39: `aadhaar-basis-undecided`, `aadhaar-vault-key-unconfirmed`, `aadhaar-vault-row-unrecorded`.

**Notifier templates (batch 3).** `account-locked` (data `{ lockedUntil }`) and `account-unlocked` (12), sent to the
account holder on a registered channel; each carries the recovery path.

**Notifier templates (batch 5, 06).** `mfa-code` (`{ code }`, `channels: ["sms"]`), `mfa-factor-changed` (`{ kind,
change }`), `password-changed` (`{}`), `password-reset` (`{ resetToken, expiresAt }`; the host builds the link from the
token) and `identity-linked` (`{ issuer }`), sent to the account holder.

**Permissions hosts add to 07's catalogue (batch 3).** Each with `event: null`, because the utility writes its own
record: `account:unlock` (12, staff unlock), `rate-limit:configure` (12, limit changes), `session:terminate` (09,
staff ending another person's session).

**Permissions hosts add to 07's catalogue (batch 4).** Each with `event: null`: `nonprod-refresh:record` and
`nonprod-refresh:approve` (28; the approver is never the operator), `breach:manage`, `breach:approve` (the D1 role
only) and `breach:report` (30), `guardian:review` (32, staff reviewing guardian orders), `guardian:submit` (32, staff
submitting an order for a guardian), `consent:read` (04, staff listing a person's objection choices; `self: true`),
and every 04 flow permission (04 writes the use record). A parent or guardian needs no role: 32's
`guardianConsentGuard` grants her `consent:write` and `consent:read` on her own ward only, from
`subjectProfile.guardianSubjectId` (and an approved order for a guarded adult). 28's refresh record is a `data.create`
with `resourceType: "nonprod-refresh"` (no event type of its own).

**Permissions hosts add to 07's catalogue (batch 5).** Each with `event: null`, because the utility writes its own
record: `mfa:revoke` (06, `self: true`: the person revokes her own factor; staff for others), `mfa:reset` (06, support
reset), `mfa:link` (06, staff pre-linking an identity), `identity:lookup` (08, the D7 role only), `logs:read` (15, the
roles in each log type's `readers`), `logs:configure` and `legal-hold:manage` (15), `contact:manage` (20, the contact
admin role) and `aadhaar:reveal` (39, a service role only).

**Resource types (batch 5).** `mfa-factor`, `identity-link`, `account` (06, 08), `identity-mapping` (08),
`refresh-token` (11), `log-store`, `log-record`, `log-retention`, `legal-hold` (15), `log-pipeline`, `logging` (16),
`contact` (20), `config` (29's kill switch, `resourceId: "captcha"`), `aadhaar` (39).

Retired names (do not use): `noticeStore`, `purposeCatalog`, `captchaGuard`, `keyStore`, `recipientRegistry`,
`sharedWithSources`, `thirdPartyRecipients`, `personalDataSources`, `dataInventoryRegistry`, `piiFieldList`,
`retentionScheduleRegistry`, `retentionPolicyStore`, `holdRegistry`, `legalHoldRegistry`, `contactDirectory`,
`accountNotifier`, `notificationSender`, `confirmationSender`, `logSanitizer`, `piiMinimiser`, `capacityAlertSink`,
`auditLogger`, `logEmitter`, `accessChecker`, `securityRulesSkill`, `clock`.

## Canonical log fields and event types (owner 13)

Fields:
- `eventId` and `eventType`.
- `outcome`: success, failure or denied.
- `actorId`: opaque, see 08.
- `actorType`: one of
  - `user`: an end user acting on their own account;
  - `staff`: an employee or admin;
  - `service`: a service account or scheduled job, under its own ID;
  - `system`: **only** for a write that could not be attributed, with `actorId: "unattributed"`. This is an alertable
    failure, see 13.
- `actorId: "anonymous"` with `actorType: "user"`: a request with no session on a route in 07's D3 public list, for a
  failed `auth.signin`, `auth.recovery` or `token.refresh` (a refresh token sent with no session), a refused sign-up
  (`data.create`, outcome `failure`), and any event with outcome `denied` and `failureCategory` `rate_limited` (12) or
  `csrf_...` (10). It is not alerted and may carry `identifierHash`. A success names the real account; so does a
  second-factor or step-up failure after a correct password (`auth.mfa` / `auth.stepup`, outcome `failure`): the
  password proved the account, so 06 names it, never `anonymous`. Any other write with no actor is `system` /
  `unattributed`.
- `subjectId`: opaque, the person whose data it is.
- `resourceType`, `resourceId`, `purposeId`, `requestId` and `sourceAddress`. Access-control records with no purpose
  of their own (denials, role changes) use the team's security-monitoring purpose (07's `securityPurposeId`), which
  is in `purposeRegister`.
- `at`: from `clockSource`, in UTC with milliseconds.

A control may add optional fields that hold no personal data:
- `changedFields`, as field names;
- `failureCategory`;
- `priorFailures`;
- `userAgent`;
- `identifierHash`, from `identifierHasher`;
- `exportManifestId`, a reference to the stored list of subjectIds an export or bulk read returned;
- `dataClasses`: the data class ids (from `dataInventory`) an event processed, at most 50; ids, never values. It feeds
  17's `processingLog` (see "Processing events");
- `rightsRequestId`: the 31 register id an action serves (17, 18, 19, 03). `requestId` is always the server's HTTP or
  trace request ID from `auditContext`; on `request.*` events 31 also puts the register id in `resourceId`
  (`resourceType: "request"`);
- `filter`, `rowCount` and `subjectIds` on `data.list` and `data.export` (D1 of 13): filter keys are field names;
  values only for keys the team lists as non-personal; at most 100 subjectIds inline, otherwise `exportManifestId`;
- `oldRoles` and `newRoles`, as role ids, on `role.assign` and `role.revoke`; `requestedBy`, the opaque actor ID of
  who asked when a second person approved (07);
- `endReason`, why a session ended (`logout`, `idle`, `absolute`, `user`, `admin`, `account-change`, `idp-logout`,
  `replaced`), on `session.expire`, `session.terminate` and `auth.signout` only (09).

Never put names, emails, phone numbers, tokens, passwords, OTPs or field values in a log record.

**Event types (closed list; add new ones here first):**
- **Auth:** `auth.signin`, `auth.signout`, `auth.mfa`, `auth.stepup`, `auth.password.change`, `auth.recovery`,
  `auth.factor.change`, `auth.lock`, `auth.unlock`, `auth.link`.
- **Session and tokens:** `session.expire`, `session.terminate`, `token.refresh`, `token.reuse`, `token.refused`,
  `token.revoke`.
- **Access:** `authz.denied`.
- **Data:** `data.create`, `data.read`, `data.list`, `data.update`, `data.delete`, `data.export`, `data.restrict`,
  `data.erase`, `data.disclose`.
- **Consent and purpose:** `consent.grant`, `consent.deny`, `consent.withdraw`, `notice.published`, `notice.shown`, `notice.sent`,
  `purpose.denied`, `objection.received`.
- **Rights requests:** `request.open`, `request.update`, `request.close`.
- **Child and guardian:** `guardian.verify`.
- **Breach notices:** `breach.notice.sent`.
- **Admin and config:** `role.assign`, `role.revoke`, `config.change` (including log configuration).
- **Log pipeline:** `log.pipeline.gap`.

Failures use the base type with `outcome: failure` and a `failureCategory` (14). For example, a failed sign-in is
`auth.signin` with failure `bad_credential`.

**Processing events (for 17's `processingLog`).** An event counts as processing a data class when its `outcome` is
`success` and it carries that class in `dataClasses`: use, update, disclosure or export of the data. These never
count, because they are the retention or rights handling itself and would restart the r.8(3) year: `data.restrict`,
`data.erase`, `request.open`, `request.update`, `request.close` (17's `NOT_PROCESSING_EVENTS`). The host adds
`dataClasses` where it processes a class (a sign-in that reads `contact.email`, a send to a processor); an event
without it says nothing about any class.

## Self, staff and on-behalf access (owner 07)

- **Self:** `actorId == subjectId`. A person reaches their own data and rights features, whatever their `actorType`
  (an employee using an HR tool is `staff` but acts as self on their own record).
- **On behalf:** staff acting on someone else's record need a role that permits it (07), and the action is audited
  with both IDs.

## Which ground a control's law applies to

Several duties attach to the processing ground:
- **s.5 notice (01):** applies to consent requests.
- **s.11 access (19) and s.12 correction/erasure on request (17, 18):** apply to data given with consent or under
  s.7(a).
- **Not limited to a ground:** s.8 duties (security, accuracy, erasure when the purpose ends), s.13 grievances and
  s.14 nomination.

For processing only on other s.7 grounds (for example employment, s.7(i)), a ground-limited control is
**recommended practice**. Build it if the team decides to; its rules are then tagged `(policy)`. Its "Applies when"
line says so, and Assess mode reports it as N/A (law) or as built by choice.

## Default values (policy, not law)

These are the defaults Build mode uses when the team has no answer. Each appears in its owner control as a decision,
and the team's answer goes into `.dpdp-kit/project-bindings.md`. Rules state them as policy: `(policy)`.

| Topic | Default | Owner |
|---|---|---|
| Password | At least 15 characters if it is the only factor, at least 8 with MFA. Allow 64 or more. Check against breached passwords. No composition rules, no forced rotation. (NIST SP 800-63B-4) | 06 |
| MFA | Required for staff, admins and any role that can read other people's data. Offered to end users. | 06 |
| Session (end users) | Idle 15 min, absolute 8 h | 09 |
| Session (staff and admin) | Idle 5 min, absolute 4 h | 09 |
| Browser session | Server-side session in an `HttpOnly; Secure; SameSite=Lax` cookie with the `__Host-` prefix (09). Tokens stay on the server in a backend-for-frontend (11). | 09, 11 |
| Access token (APIs, mobile) | Lifetime ≤ 5 min. Refresh token rotated on every use, with reuse detection. Idle and logout enforced through `sessionStore`. | 11 |
| Sign-in throttling | CAPTCHA after 3 failures in 15 min for one identifier. Temporary lock for 15 min after 10 failures in 15 min. Per source address, or per /64 for IPv6: 100 failures in 15 min. One address failing on ≥ 50 distinct identifiers in 15 min is treated as credential stuffing: CAPTCHA on every attempt from it. Counters are keyed on `identifierHasher` output, **whether or not the account exists**. | 12 |
| CAPTCHA | Always on: `signup`, `otp-send`, `password-reset`, `public-form`. On sign-in: after the trigger above. Not on OTP verification. If the provider is down: fail closed, unless the team picks degraded mode, which halves the sign-in and OTP limits and alerts. A "CAPTCHA required" reply uses the endpoint's normal failure status with `captchaRequired: true`. | 12 |
| OTP | Valid for 5 min. At most 5 checks per code, then the code is void. At most 3 sends per identifier in 15 min. | 12 |
| Rights requests | At most 5 per person per day (`rights-request`) | 12 |
| General API limits | 300 requests per minute per signed-in user; 60 per minute per address on anonymous routes | 12 |
| Detection alerts | ≥ 20 `authz.denied` per actor in 10 min. Any `token.reuse`. ≥ 1 `auth.lock` for a staff account. An export or bulk read over 3× the actor's 30-day daily average. Any `config.change` to logging. `log.pipeline.gap` over 5 min. One address failing on ≥ 50 identifiers, or one identifier failing from ≥ 10 addresses, in 15 min. | 16 |
| Log retention | At least 1 year (r.8(3)). Also 180 days in India where CERT-In applies. Ceiling: `TBD — owner` | 15 |
| Personal data after an erasure request or the end of a purpose | Stop use now. Keep only what r.8(3) or another law needs, restricted to those purposes, then erase when the minimum ends. The r.8(3) year runs from the last processing other than that retention itself (kit reading, `TBD — legal owner`). | 17 |
| Grievance response period | Publish a period ≤ 90 days (r.14(3)). The exact value is `TBD — owner`. | 31 |
| Response period for access, correction and erasure requests | Not set by law. Default: the same as the grievance period, `TBD — owner`. | 31 |
| TLS | TLS 1.2 or later, Mozilla "Intermediate" cipher suites, HSTS for 2 years | 25 |

## Database safety (summary; the rule is in SKILL.md)

`SKILL.md` "Database safety" applies to every control in both modes. In short:
- Write migrations and data scripts freely; **run** a migration, schema change, data change, import or restore only
  after the user approves that operation, on that database, in that environment. A change to any of the three needs
  a new approval.
- The only exception: an isolated database created in the current session for testing, with no real or shared data.
- Production and shared databases change only through the authorised deployment process (DB-24 `migrationPipeline`);
  Claude prepares the migration and pull request.
- Schema changes are versioned migrations in the project's migration tool (DB-24 `migrationTool`), never in
  application start-up code.
- Destructive operations state their impact and the verified backup before approval; personal data is erased
  through 17 and DB-12.
- Assess mode does not change databases.

Controls and utility READMEs that show DDL (PostgreSQL and SQLite tables) give migration content, not start-up code.

## Source tags

Every Rule ends with the source that makes it a rule:
- `(s.6(4))`, `(r.8(3))` — the Act or the Rules.
- `(CERT-In)` — the CERT-In Directions of 2022.
- `(IRDAI)`, `(Aadhaar Act)`, `(IT Act s.43A; SPDI Rules 2011)`, `(sector rules)` — other Indian law that applies
  beside DPDP (owners 34, 39, 40, 41). Never present them as DPDP.
- `(ASVS 5.0 V3.3)`, `(NIST 800-63B)`, `(OWASP)`, `(RFC 9700)`, `(Mozilla TLS)`, `(WCAG 2.2)` — a named standard.
- `(policy)` — the kit's default or the team's decision. It is not law, and the team may change it.
- `(see NN)` — the rule is owned by control NN.

A tag names the provision that **itself** imposes the rule. A stricter way of meeting a legal duty (for example a
deep link where r.3(c) asks for "the particular communication link") is `(r.3(c); policy)`. Never present a policy
or a standard as a requirement of DPDP.
