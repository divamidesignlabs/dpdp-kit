# Project Bindings — <project name>

Maps each generic binding in the `dpdp-controls` skill to the concrete code, service, document or setting in this repo.
Generated from the control files; regenerate with `python3 dpdp-kit/tools/gen-bindings-template.py` in the kit.

How to fill it in:
- `Use in this repo`: file path, service, config key, document or console setting.
- Missing: write `none — build it`. Not applicable: `n/a — <reason>`. Not visible from the repo: `not verified — <where to check>`.
- Record every answer to a control's "Decide before building" question on its line under **Decisions**.
  Legal values (`TBD — owner`) need the name of the person who decided, and the date.
- Shared bindings (used by several controls) are bound once in the first table; each control lists only its own.
- `Evidence:` is the path, test or CI run that proves the status (E1 code / E2 test / E3 run, see SKILL.md).
- Write the date and branch you verified against at the top; re-verify after large changes.

Verified against: <branch>, <date>

## Shared bindings

| Binding | Use in this repo |
|---|---|
| `dataInventory` | |
| `purposeRegister` | |
| `noticeRegistry` | |
| `consentStore` | |
| `recipientRegister` | |
| `disclosureLog` | |
| `subjectProfile` | |
| `retentionSchedule` | |
| `erasureQueue` | |
| `legalHoldRegister` | |
| `processingLog` | |
| `storeErasers` | |
| `erasureLedger` | |
| `requestRegister` | |
| `nominationStore` | |
| `contactSource` | |
| `contactDisplayPages` | |
| `rightsResponseTemplates` | |
| `identityVerifier` | |
| `correctionFieldRules` | |
| `correctionStore` | |
| `notifier` | |
| `guardianVerifier` | |
| `ageVerifier` | |
| `flowPurposeMap` | |
| `objectionRegister` | |
| `purposeCheck` | |
| `fieldAllowList` | |
| `fieldCipher` | |
| `nonProdEnvironments` | |
| `maskingTool` | |
| `seedDataSource` | |
| `refreshProcedure` | |
| `piiScanner` | |
| `storeScanners` | |
| `breachTemplates` | |
| `auditLogReader` | |
| `incidentRegister` | |
| `processorNotifier` | |
| `authorizationGuard` | |
| `permissionCatalogue` | |
| `roleStore` | |
| `scopeResolver` | |
| `sessionStore` | |
| `sessionGuard` | |
| `timeoutConfig` | |
| `tokenIssuer` | |
| `tokenValidator` | |
| `authPolicy` | |
| `secondFactorService` | |
| `credentialStore` | |
| `webauthnVerifier` | |
| `identityProviderClient` | |
| `actorRegistry` | |
| `identifierIssuer` | |
| `identityMappingStore` | |
| `secretStore` | |
| `secretInventory` | |
| `rateLimiter` | |
| `clientAddressResolver` | |
| `identifierHasher` | |
| `attempts` | |
| `eventBuffer` | |
| `captchaVerifier` | |
| `captchaPolicy` | |
| `captchaWidget` | |
| `csrfGuard` | |
| `securityHeaders` | |
| `htmlSanitizer` | |
| `urlGuard` | |
| `auditRecorder` | |
| `auditContext` | |
| `eventLogger` | |
| `redactionFilter` | |
| `logInventory` | |
| `logShipper` | |
| `siemStore` | |
| `alertSink` | |
| `clockSource` | |
| `ciSystem` | |
| `findingTracker` | |
| `sectorRuleRegister` | |
| `cloudAccounts` | |
| `iacRepo` | |
| `securityGate` | |
| `complianceTestSuite` | |
| `testAccounts` | |
| `aadhaarVault` | |

## 01 Show Privacy Notice

Applies when: Any processing relies on consent (the s.5 notice attaches to consent requests). For products that process only on s.7 grounds the notice is recommended practice; if built, its rules are `(policy)`

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `noticeRegistry`, `purposeRegister`, `recipientRegister`, `retentionSchedule`, `subjectProfile`, `contactSource`, `notifier`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource`


Decisions:
- D1 Shape: 
- D2 Retention in the notice: 
- D3 Recipients in the notice: 
- D4 Languages: 
- D5 What counts as a material change: 
- D6 People whose data others enter (for example dependants added by an employee): 
- D7 Re-notice channel, for pre-commencement consents (L2) and, by choice, consents under an older version: 
- D8 When the server records "shown" (R23): 

Gaps:

## 02 Capture Consent

Applies when: Any processing relies on consent (s.6) rather than only on a legitimate use (s.7)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `consentStore`, `noticeRegistry`, `purposeRegister`, `subjectProfile`, `authorizationGuard`, `contactSource`, `guardianVerifier`, `auditRecorder`, `alertSink`, `secretStore`, `clockSource`

| Binding | Use in this repo |
|---|---|
| `consentManagerGateway` | |

Decisions:
- D1 How fine-grained is each consent item?: 
- D2 How are consent records protected from change?: 
- D3 How long are consent records kept?: 
- D4 What does "skip" or no answer do?: 
- D5 Does consent expire?: 
- D6 Can someone record a choice for another person?: 
- D7 Are Consent Manager messages accepted?: 

Gaps:

## 03 Allow Easy Consent Withdrawal

Applies when: Any processing relies on consent (s.6)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `consentStore`, `purposeRegister`, `recipientRegister`, `processorNotifier`, `notifier`, `identityVerifier`, `authorizationGuard`, `erasureQueue`, `requestRegister`, `auditRecorder`, `alertSink`, `secretStore`, `clockSource`


Decisions:
- D1 Time to stop: 
- D2 How are processors told?: 
- D3 Grain: 
- D4 Confirmation: 
- D5 Withdrawal from a message: 
- D6 Assisted channel (phone, desk): 
- D7 Withdrawal of a consent the service depends on: 

Gaps:

## 04 Enforce Purpose Restriction

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `purposeRegister`, `flowPurposeMap`, `purposeCheck`, `consentStore`, `objectionRegister`, `subjectProfile`, `disclosureLog`, `recipientRegister`, `processorNotifier`, `authorizationGuard`, `erasureQueue`, `auditRecorder`, `alertSink`, `clockSource`


Decisions:
- D1 Grain of a purpose: 
- D2 Ground per purpose: 
- D3 When the check cannot decide: 
- D4 Unclassified flow: 
- D5 Analytics, AI and model training: 
- D6 Reason for staff reports and reveals: 
- D7 Objection to s.7(a): 

Gaps:

## 05 Remove Unnecessary Fields

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `dataInventory`, `purposeRegister`, `recipientRegister`, `retentionSchedule`, `fieldAllowList`, `fieldCipher`, `secretStore`, `redactionFilter`, `erasureQueue`, `auditRecorder`, `alertSink`


Decisions:
- D1 Who signs off "necessary"?: 
- D2 Doubtful fields (for example date of birth, gender, salary, government ID): 
- D3 Which fields are high-risk?: 
- D4 Field encryption method: 
- D5 Stored request snapshots and raw partner responses: 
- D6 Unknown input fields: 

Gaps:

## 06 Integrate SSO/MFA

Applies when: The product has accounts that people (users or staff) sign in to

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `authPolicy`, `secondFactorService`, `credentialStore`, `identityProviderClient`, `webauthnVerifier`, `identityVerifier`, `sessionStore`, `rateLimiter`, `identifierHasher`, `attempts`, `authorizationGuard`, `roleStore`, `secretStore`, `notifier`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource`


Decisions:
- D1 Who must use MFA: 
- D2 Allowed second factors: 
- D3 Phishing-resistant factor for admins: 
- D4 SSO enforcement: 
- D5 First SSO sign-in: 
- D6 Recovery: 
- D7 Step-up actions: 
- D8 Remember this device: 

Gaps:

## 07 Implement Role-Based Access

Applies when: Always (any product where more than one person or service can reach personal data)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `authorizationGuard`, `permissionCatalogue`, `roleStore`, `scopeResolver`, `sessionStore`, `auditRecorder`, `auditContext`, `eventLogger`, `alertSink`, `clockSource`


Decisions:
- D1 Role model: 
- D2 Super-user bypass: 
- D3 Routes without a check: 
- D4 How fast a role change takes effect: 
- D5 Who may assign roles: 
- D6 Self-approval: 
- D7 Access review period: 
- D8 Logging of allowed reads: 

Gaps:

## 08 Unique IDs Only

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `actorRegistry`, `identifierIssuer`, `identityMappingStore`, `sessionStore`, `redactionFilter`, `auditRecorder`, `identifierHasher`


Decisions:
- D1 ID format outside the service: 
- D2 Reuse of login names and contact details: 
- D3 Machine identities: 
- D4 Break-glass accounts: 
- D5 Typed identifier in security logs: 
- D6 Different IDs per external recipient: 
- D7 Who may look up the person behind an ID: 
- D8 Inactive account period: 

Gaps:

## 09 Auto Logout

Applies when: The product has signed-in sessions (browser, mobile or API)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `sessionStore`, `sessionGuard`, `timeoutConfig`, `tokenIssuer`, `auditRecorder`, `auditContext`, `authorizationGuard`, `alertSink`, `clockSource`


Decisions:
- D1 Timeout values: 
- D2 What the warning can extend: 
- D3 Session store unavailable: 
- D4 Concurrent sessions: 
- D5 SSO logout: 

Gaps:

## 10 SQL Injection, XSS and CSRF Protection

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `htmlSanitizer`, `urlGuard`, `securityHeaders`, `csrfGuard`, `eventLogger`, `redactionFilter`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource`

| Binding | Use in this repo |
|---|---|
| `dataAccessLayer` | |
| `inputValidator` | |

Decisions:
- D1 Sort and filter names from a request: 
- D2 Where rich text is sanitised: 
- D3 CSP rollout: 
- D4 CSRF defence for cookie sessions: 
- D5 Serving user uploads: 
- D6 Exceptions: 
- D7 Request body limits: 

Gaps:

## 11 OAuth2 and Token Protection

Applies when: The product issues or accepts OAuth2 or OIDC tokens, or any signed token for API or mobile clients

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `tokenIssuer`, `tokenValidator`, `sessionStore`, `sessionGuard`, `secretStore`, `auditRecorder`, `auditContext`, `clockSource`, `alertSink`

| Binding | Use in this repo |
|---|---|
| `authFlowClient` | |

Decisions:
- D1 Access token format: 
- D2 Signing algorithm: 
- D3 Sender-constrained tokens: 
- D4 Signing-key rotation: 
- D5 Service-to-service calls: 

Gaps:

## 12 Enable Rate Limits

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `rateLimiter`, `clientAddressResolver`, `identifierHasher`, `captchaVerifier`, `notifier`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource`


Decisions:
- D1 Throttling numbers: 
- D2 Counting algorithm: 
- D3 General API limits: 
- D4 Limiter store failure: 
- D5 Machine clients: 
- D6 Paid message providers: 
- D7 CAPTCHA provider down: 

Gaps:

## 13 Enable CRUD Logs

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `auditRecorder`, `auditContext`, `clientAddressResolver`, `dataInventory`, `redactionFilter`, `alertSink`, `clockSource`


Decisions:
- D1 Read granularity: 
- D2 When a record cannot be written: 
- D3 Where the record is written: 
- D4 Actor for staff and jobs: 
- D5 Client-reported events: 
- D6 `purposeId` on records: 

Gaps:

## 14 Track Failed Attempts

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `auditRecorder`, `auditContext`, `identifierHasher`, `secretStore`, `clientAddressResolver`, `redactionFilter`, `eventBuffer`, `alertSink`, `clockSource`


Decisions:
- D1 Scope: 
- D2 Successes: 
- D3 Unknown identifiers: 
- D4 When the event cannot be written: 

Gaps:

## 15 Retain Logs for 12 Months

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `logInventory`, `retentionSchedule`, `legalHoldRegister`, `recipientRegister`, `auditRecorder`, `authorizationGuard`, `redactionFilter`, `secretStore`, `alertSink`, `clockSource`

| Binding | Use in this repo |
|---|---|
| `logExpiryJob` | |
| `logIntegrity` | |

Decisions:
- D1 Ceiling after the one-year minimum: 
- D2 Does CERT-In apply?: 
- D3 Logs in scope: 
- D4 Storage tiers: 
- D5 Integrity method: 
- D6 Disposal method: 

Gaps:

## 16 Forward Logs to a SIEM

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `eventLogger`, `auditRecorder`, `redactionFilter`, `logShipper`, `siemStore`, `alertSink`, `clockSource`, `recipientRegister`


Decisions:
- D1 What is forwarded: 
- D2 Who runs the SIEM: 
- D3 Where the SIEM stores data: 
- D4 Shipping path: 
- D5 Transport: 
- D6 Outage behaviour: 
- D7 Alert rules and owners: 
- D8 Silent-source threshold: 

Gaps:

## 17 Enable Delete Pipeline

Applies when: Always: s.8(7) is not limited to a ground. Erasure on request (s.12(3)) covers data given with consent or under s.7(a). Inactivity erasure (§5.5) applies only to the Third Schedule classes

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `erasureQueue`, `dataInventory`, `retentionSchedule`, `legalHoldRegister`, `recipientRegister`, `processorNotifier`, `requestRegister`, `notifier`, `auditRecorder`, `alertSink`, `clockSource`, `processingLog`, `storeErasers`, `erasureLedger`


Decisions:
- D1 Erasure method: 
- D2 Restricted state: 
- D3 Retention ceilings and other laws: 
- D4 Backups: 
- D5 Processor instruction: 
- D6 Purge safety limit: 
- D7 Inactivity erasure: 
- D8 Start of the one-year minimum: 

Gaps:

## 18 Allow User Corrections

Applies when: Data given with consent or under s.7(a) (s.12). The s.8(3) accuracy duty applies always. For data held only on other s.7 grounds (for example s.7(i)), the request route is recommended practice: build it by choice and its rules are then (policy)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `correctionFieldRules`, `correctionStore`, `dataInventory`, `recipientRegister`, `disclosureLog`, `processorNotifier`, `identityVerifier`, `authorizationGuard`, `rateLimiter`, `requestRegister`, `notifier`, `contactSource`, `auditRecorder`, `secretStore`, `erasureQueue`, `alertSink`, `clockSource`


Decisions:
- D1 Route per field: 
- D2 Fields the app cannot edit directly (held by a source system, derived, or verified from a document): 
- D3 Sign-in and recovery details: 
- D4 Review: 
- D5 Evidence: 
- D6 History content: 
- D7 Staff acting for the person: 
- D8 Who receives corrections: 

Gaps:

## 19 Provide Downloadable Data

Applies when: The product holds personal data given with consent or under s.7(a) (s.11). For data held only on other s.7 grounds (for example s.7(i)), the control is recommended practice: build it by choice and its rules are then (policy)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `identityVerifier`, `dataInventory`, `purposeRegister`, `recipientRegister`, `disclosureLog`, `requestRegister`, `contactSource`, `rateLimiter`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource`

| Binding | Use in this repo |
|---|---|
| `exportBuilder` | |

Decisions:
- D1 Scope by ground: 
- D2 Data about others: 
- D3 File format: 
- D4 Delivery: 
- D5 Reply period for the offline route: 
- D6 Register unavailable: 

Gaps:

## 20 Show DPO Details

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `contactSource`, `contactDisplayPages`, `rightsResponseTemplates`, `eventLogger`, `authorizationGuard`, `auditRecorder`, `auditContext`, `alertSink`, `clockSource`


Decisions:
- D1 Who is the contact: 
- D2 One contact or per tenant: 
- D3 Fields: 
- D4 Where it appears: 
- D5 Languages of the contact block: 

Gaps:

## 21 Secure SDLC

Applies when: Always.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `ciSystem`, `securityGate`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `branchProtection` | |
| `prTemplate` | |
| `codeOwners` | |
| `threatModelDoc` | |

Decisions:
- D1 Reviewers: 
- D2 Blocking gates: 
- D3 Bypass: 
- D4 Threat model trigger: 
- D5 CI: 

Gaps:

## 22 Enable SAST

Applies when: Always.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `ciSystem`, `securityGate`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `sastTool` | |
| `iacScanTool` | |
| `sastConfig` | |

Decisions:
- D1 Tool: 
- D2 Rule set: 
- D3 Gate: 
- D4 Infrastructure-as-code: 
- D5 Where findings live: 

Gaps:

## 23 App Vulnerability Scans

Applies when: Always.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `ciSystem`, `securityGate`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `scaTool` | |
| `containerScanTool` | |
| `dastTool` | |
| `sbomTool` | |
| `scanSchedule` | |

Decisions:
- D1 Tools: 
- D2 Fix times by severity: 
- D3 DAST depth: 
- D4 DAST target: 
- D5 Frequency: 

Gaps:

## 24 Perform Security UAT

Applies when: Always.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `testAccounts`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `testEnvironment` | |
| `securityTestPlan` | |
| `pentestReports` | |
| `releaseChecklist` | |

Decisions:
- D1 Who tests and signs off: 
- D2 Independent test: 
- D3 Release blocking: 
- D4 Test basis: 

Gaps:

## 25 Enforce TLS 1.2+

Applies when: Always.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `alertSink`

| Binding | Use in this repo |
|---|---|
| `edgeTls` | |
| `hstsSource` | |
| `serviceTls` | |
| `dbTls` | |
| `outboundClients` | |
| `certManager` | |

Decisions:
- D1 Where TLS terminates: 
- D2 Internal hops: 
- D3 1.3 only or 1.2+: 
- D4 HSTS scope: 

Gaps:

## 26 Store Secrets Securely

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `secretStore`, `secretInventory`, `redactionFilter`, `alertSink`, `clockSource`

| Binding | Use in this repo |
|---|---|
| `secretLoader` | |
| `ciSecretStore` | |
| `workloadIdentity` | |
| `secretScanner` | |

Decisions:
- D1 Static secret or identity?: 
- D2 Which secret store?: 
- D3 How are secrets delivered to the app?: 
- D4 How often are secrets rotated?: 

Gaps:

## 27 Document Data Flows

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `dataInventory`, `recipientRegister`, `purposeRegister`

| Binding | Use in this repo |
|---|---|
| `flowMapLocation` | |
| `prTemplate` | |

Decisions:
- D1 Location and format of the registers and the map: 
- D2 Granularity: 
- D3 Purposes, grounds and retention: 
- D4 Review period: 
- D5 Transfer check owner: 

Gaps:

## 28 Mask PII Outside Production

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `nonProdEnvironments`, `dataInventory`, `maskingTool`, `seedDataSource`, `refreshProcedure`, `piiScanner`, `secretStore`, `authorizationGuard`, `auditRecorder`, `alertSink`, `clockSource`


Decisions:
- D1 Synthetic or masked copy?: 
- D2 Who approves a masked refresh?: 
- D3 Can a non-prod environment hold real data?: 
- D4 Sample size for checks: 
- D5 Which values mark data as synthetic?: 

Gaps:

## 29 Add CAPTCHA

Applies when: The product has password sign-in, OTP sending, self sign-up, password reset or a public form

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `captchaVerifier`, `captchaPolicy`, `captchaWidget`, `rateLimiter`, `secretStore`, `eventLogger`, `alertSink`, `auditRecorder`, `recipientRegister`, `clockSource`


Decisions:
- D1 Provider: 
- D2 Per-tenant opt-out: 
- D3 Score threshold (score-based providers only, such as reCAPTCHA v3): 
- D4 Send the client address to the provider: 

Gaps:

## 30 Notify Users of a Breach

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `dataInventory`, `storeScanners`, `auditLogReader`, `subjectProfile`, `disclosureLog`, `incidentRegister`, `breachTemplates`, `notifier`, `contactSource`, `requestRegister`, `authorizationGuard`, `auditRecorder`, `alertSink`, `clockSource`


Decisions:
- D1 Who approves sending?: 
- D2 Which channels?: 
- D3 Uncertain scope?: 
- D4 Languages?: 
- D5 Child and guarded-person records?: 
- D6 Follow-up notices?: 
- D7 Dry-run frequency?: 
- D8 Target time from awareness to the first notice?: 

Gaps:

## 31 Run a Rights and Grievance Desk

Applies when: Always for grievances (s.13) and nomination (s.14). Access, correction and erasure requests (s.11–s.12) cover data given with consent or under s.7(a); for data held only on another s.7 ground the desk still records and answers the request (policy)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `requestRegister`, `identityVerifier`, `nominationStore`, `purposeRegister`, `erasureQueue`, `contactSource`, `notifier`, `alertSink`, `rateLimiter`, `auditRecorder`, `auditContext`, `clockSource`


Decisions:
- D1 Grievance response period: 
- D2 Period for access, correction and erasure: 
- D3 Intake channels: 
- D4 Identity check strength: 
- D5 Escalation points: 
- D6 Nominee proof: 
- D7 Number of nominees: 

Gaps:

## 32 Protect Children's Data

Applies when: The product can collect data about anyone under 18 (including dependants an adult adds) or about a person with disability who has a lawful guardian

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `guardianVerifier`, `ageVerifier`, `subjectProfile`, `consentStore`, `purposeRegister`, `dataInventory`, `recipientRegister`, `authorizationGuard`, `auditRecorder`, `alertSink`, `clockSource`


Decisions:
- D1 How is age established?: 
- D2 Parent verification method: 
- D3 Guardian proof: 
- D4 Fourth Schedule exemption (s.9(1) and s.9(3) do not apply, within the condition): 
- D5 A child declares and no parent consents: 
- D6 Turning 18: 
- D7 Dependants added by a parent (an employee or account holder adds a child): 
- D8 Who is the product for?: 

Gaps:

## 33 Accountability and Privacy Review

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `recipientRegister`, `dataInventory`, `purposeRegister`, `consentStore`, `noticeRegistry`, `requestRegister`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `accountabilityRecord` | |
| `privacyReviewRecord` | |
| `securityPolicy` | |
| `evidencePackExporter` | |

Decisions:
- D1 Roles: 
- D2 Sub-processor approval: 
- D3 Review trigger: 
- D4 Review approver: 
- D5 Security policy basis: 
- D6 Evidence pack format: 

Gaps:

## 34 Exemptions, Notifications and Regulator Orders

Applies when: Always. The exemption rules apply only when the team relies on an s.17 exemption.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `dataInventory`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `exemptionRegister` | |
| `lawWatchLog` | |
| `regulatorOrderRegister` | |
| `privacyPolicyPage` | |
| `securityPolicy` | |

Decisions:
- D1 Watch owner and frequency: 
- D2 Exemption sign-off: 
- D3 SPDI privacy policy: 
- D4 Order tracking: 

Gaps:

## 35 Significant Data Fiduciary Duties

Applies when: the client is notified as a Significant Data Fiduciary under s.10(1) (34 tracks this)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `dataInventory`, `recipientRegister`, `contactSource`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `sdfRecord` | |
| `dpiaReport` | |
| `dataAuditReport` | |
| `algorithmReview` | |

Decisions:
- D1 Auditor: 
- D2 DPIA method: 
- D3 What counts as algorithmic: 
- D4 Localisation scope: 
- D5 Who reports to the Board: 

Gaps:

## 36 Incident Response and CERT-In Reporting

Applies when: Always. The CERT-In rules apply where the organisation is covered by the CERT-In Directions (almost every Indian body corporate).

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `incidentRegister`, `recipientRegister`, `clockSource`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `incidentRunbook` | |
| `certInContact` | |
| `forensicPartner` | |
| `drillRecord` | |

Decisions:
- D1 CERT-In point of contact: 
- D2 Processor notice window: 
- D3 Forensic partner: 
- D4 Drill frequency: 
- D5 Severity scale: 

Gaps:

## 37 Compliance Tests in CI

Applies when: Always. A case may be skipped only when the control that owns its flow (02, 03, 17 or 19) is N/A, with that reason written down

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `complianceTestSuite`, `ciSystem`, `securityGate`, `testAccounts`, `consentStore`, `erasureQueue`, `legalHoldRegister`, `requestRegister`, `clockSource`, `auditRecorder`, `piiScanner`


Decisions:
- D1 Test level: 
- D2 Gate: 
- D3 Time: 
- D4 Data: 
- D5 Gate scope: 

Gaps:

## 38 Consent Manager Operator

Applies when: the product is, or will register as, a Consent Manager. A product that only integrates a Consent Manager uses 02.

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `consentStore`, `retentionSchedule`, `recipientRegister`, `auditRecorder`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `cmRegistration` | |
| `dataSharingChannel` | |

Decisions:
- D1 Record period: 
- D2 Sharing design: 
- D3 Audit cycle: 
- D4 Export format: 

Gaps:

## 39 Aadhaar Handling

Applies when: The product collects, stores, displays or verifies Aadhaar numbers or Aadhaar documents

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `aadhaarVault`, `purposeRegister`, `dataInventory`, `fieldCipher`, `redactionFilter`, `piiScanner`, `authorizationGuard`, `auditRecorder`, `secretStore`, `alertSink`, `clockSource`


Decisions:
- D1 Need: 
- D2 Storage: 
- D3 Document images: 
- D4 Who may reveal the full number: 

Gaps:

## 40 Insurance Sector Duties

Applies when: the client is an insurer or an IRDAI-regulated intermediary (for example a broker, TPA, corporate agent or web aggregator), or the product processes data for one

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `sectorRuleRegister`, `retentionSchedule`, `legalHoldRegister`, `clockSource`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `incidentRunbook` | |
| `forensicPartner` | |

Decisions:
- D1 Instruments: 
- D2 Record periods: 
- D3 Who files with IRDAI: 

Gaps:

## 41 Health, Securities and Telecom Sector Rules

Applies when: the client is in health, securities markets (SEBI-regulated) or telecom, or the product processes data for such a client

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `sectorRuleRegister`, `consentStore`, `purposeRegister`, `retentionSchedule`, `legalHoldRegister`, `dataInventory`, `recipientRegister`, `findingTracker`


Decisions:
- D1 Sector and instruments: 
- D2 Health consent artefacts: 
- D3 Localisation: 
- D4 Review cycle: 

Gaps:

## 42 Encrypt Cloud Storage at Rest

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `dataInventory`, `secretStore`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `kmsKeys` | |

Decisions:
- D1 Key type: 
- D2 Key scope: 
- D3 Rotation: 

Gaps:

## 43 Network Segmentation

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `dataInventory`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `networkLayout` | |

Decisions:
- D1 Environment separation: 
- D2 Outbound traffic: 
- D3 Service-to-service rules: 

Gaps:

## 44 Block Public Storage Access

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `dataInventory`, `alertSink`, `findingTracker`


Decisions:
- D1 Public website assets: 
- D2 Signed link lifetime: 

Gaps:

## 45 SSO and MFA for Cloud Access

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `cloudAccounts`, `iacRepo`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `identityProvider` | |

Decisions:
- D1 Identity provider: 
- D2 Second factor: 
- D3 Session length: 
- D4 Conditional access: 

Gaps:

## 46 No Inbound SSH or RDP

Applies when: the product runs on virtual machines, containers or nodes the team or the client manages

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `sessionManager` | |
| `identityProvider` | |

Decisions:
- D1 Access path: 
- D2 Session recording: 
- D3 Production shell access: 

Gaps:

## 47 Least-Privilege Cloud IAM

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `secretStore`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `identityProvider` | |
| `accessReviewLog` | |

Decisions:
- D1 Review frequency: 
- D2 Admin rights: 
- D3 Unused permission threshold: 

Gaps:

## 48 Cloud Audit Trail and Network Logs

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `dataInventory`, `retentionSchedule`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `cloudAuditTrail` | |

Decisions:
- D1 Data events: 
- D2 Central log account: 
- D3 Flow log scope: 

Gaps:

## 49 Cloud Threat Detection

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `cloudAccounts`, `iacRepo`, `alertSink`, `retentionSchedule`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `threatDetector` | |

Decisions:
- D1 Services: 
- D2 Paging threshold: 
- D3 Triage time: 

Gaps:

## 50 Patch Hosts, Images and Kubernetes

Applies when: the product runs on virtual machines, container images or Kubernetes clusters the team or the client manages

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `ciSystem`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `patchBaseline` | |

Decisions:
- D1 Patch method: 
- D2 Routine cadence: 
- D3 End-of-life warning: 

Gaps:

## 51 Hardening Baselines

Applies when: the product runs on virtual machines, containers or Kubernetes clusters the team or the client manages

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `ciSystem`, `securityGate`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `hardeningBaseline` | |

Decisions:
- D1 Benchmark level: 
- D2 Check point: 

Gaps:

## 52 Infrastructure as Code

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `ciSystem`, `securityGate`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `driftDetector` | |

Decisions:
- D1 Tool: 
- D2 Who applies: 
- D3 Drift check: 
- D4 IaC scanner: 

Gaps:

## 53 Remove Unused Cloud Resources

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `cloudAccounts`, `iacRepo`, `dataInventory`, `retentionSchedule`, `legalHoldRegister`, `findingTracker`


Decisions:
- D1 Scan frequency: 
- D2 Unused threshold: 
- D3 Required tags: 

Gaps:

## 54 Disable Legacy Authentication in the Cloud

Applies when: the product runs on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `hardeningBaseline` | |

Decisions:
- D1 Metadata hop limit: 
- D2 Internal tools: 

Gaps:

## 55 Email Domain Authentication

Applies when: the product sends email to users (sign-up, OTP, consent, rights replies, breach notices)

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `notifier`, `iacRepo`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `mailDomain` | |

Decisions:
- D1 Sending domain: 
- D2 DMARC policy: 
- D3 Report handling: 

Gaps:

## 56 High Availability Across Zones

Applies when: the product runs in production on cloud infrastructure the team or the client controls

Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>

Evidence: 

Shared: `iacRepo`, `cloudAccounts`, `alertSink`, `findingTracker`

| Binding | Use in this repo |
|---|---|
| `haTopology` | |

Decisions:
- D1 Targets: 
- D2 Zones: 
- D3 Failover test: 

Gaps:
