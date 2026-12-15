# DPDP master checklist

The single list of everything a web product and its delivery team must do under the Digital Personal Data
Protection Act 2023 and the DPDP Rules 2025, plus the related law that applies alongside it. It is the source of
truth for the kit: controls, assessments and per-project reports all use these IDs.

As of 4 Dec 2026. Most duties apply from 13 May 2027 (Phase 3); build to them now. Engineering guidance, not legal
advice: confirm client-facing positions with counsel.

## How to read it

- **ID**: stable; never renumber. Retired items stay listed with "Retired" in the requirement column.
- **Level**
  - **MUST**: the Act, the Rules or a named law requires this outcome directly.
  - **SHOULD**: not named in the law, but how you meet or prove a MUST (s.6(10) puts the burden of proof on the
    fiduciary, and s.8(5) penalties reach ₹250 crore for weak safeguards). Skip one only with a written reason.
  - **MAY**: allowed, with conditions.
- **Source**: the provision that imposes it. `s.N` is the Act, `r.N` the Rules, `(CERT-In)`, `(IRDAI)` and similar
  are other law, `(policy)` is a kit default. Legal text: `reference/dpdp-law.md`. Background:
  `reference/dpdp-act-and-rules.md`.
- **Applies**: `All` unless one of these conditions is named.

  | Code | Applies when |
  |---|---|
  | Consent | the processing relies on consent or on s.7(a) |
  | Child | users can be under 18 |
  | Guardian | users can be persons with disability who have a lawful guardian |
  | SDF | the fiduciary is notified as a Significant Data Fiduciary |
  | TS | the product is a Third Schedule platform (e-commerce or social media with at least 2 crore users, gaming with at least 50 lakh) |
  | CM-int | the product integrates a Consent Manager |
  | CM-op | the product is a Consent Manager |
  | CERT-In | the organisation is covered by the CERT-In Directions (almost every Indian body corporate) |
  | Transfer | data is stored or processed outside India |
  | Exempt | an s.17 exemption is relied on |
  | State | the client is the State or delivers a State benefit |
  | Insurance, BFSI, Aadhaar, Health, Sector | that sector's regulator applies |
  | To May-27 | until 13 May 2027 only |

- **Type**
  - **Code**: application code, schemas and registers in the repo.
  - **Config**: cloud, CI or tool settings, ideally as code.
  - **Process**: a documented procedure or record the product team owns.
  - **Org**: corporate IT, office or people controls outside the product. A coding skill cannot do these; it
    reports them as "Not verifiable".
- **Kit**: the control file that implements it: `NN` is `controls/NN-*.md` and `DB-NN` is `controls/db/DB-NN-*.md`.
  `—` means no control file yet.
- **Covers**: what this item replaces.
  - `A-NN`, `D-NN`, `I-NN`: rows of the old Application, DataBase and Infra sheets.
  - `DATA-`, `CONS-`, `CHILD-`, `SEC-`, `BRCH-`, `RET-`, `RGT-`, `GOV-`: requirement IDs in
    `reference/dpdp-act-and-rules.md`.

The status of each item is tracked per project, in that project's repo (`.dpdp-kit/`), not here.

## Categories

| Code | Category | Scope |
|---|---|---|
| MAP | Data mapping and registers | What data exists, where, why, who receives it |
| ACC | Accountability and governance | Roles, contracts, reviews, SDF, exemptions, regulator dealings |
| PUR | Purpose, minimisation and accuracy | Collect and use only what the purpose needs; keep it correct |
| NTC | Notice | What the user is told before consent |
| CNS | Consent and lawful ground | Getting, recording, withdrawing consent; s.7 grounds |
| CHD | Children and guardians | Under-18 users, guardians of persons with disability |
| RTS | Rights and grievances | Access, correction, erasure, grievance, nomination, contact |
| RTN | Retention and erasure | How long data lives and how it dies |
| APP | Application security | Auth, access control, sessions, input handling, app-level encryption |
| LOG | Logging and monitoring | Audit trails, retention of logs, detection |
| DBA | Database | Database-side security |
| BCK | Backup, continuity and DR | Availability and recovery |
| INF | Cloud and hosting | Cloud, network and IaC settings |
| SDL | Secure SDLC and testing | CI gates, scans, test data |
| BRC | Breach and incident response | Detection to notification |
| XFR | Cross-border transfer | Data leaving India, localisation |
| SCT | Sector and related law | IRDAI, RBI/PMLA, Aadhaar, health, State; on top of DPDP |
| ORG | Organisational and physical | Laptops, office network, corporate email, premises, people |

## MAP — Data mapping and registers

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| MAP-01 | Data inventory: every store and field holding personal data, with data class, region, retention class and processors | SHOULD | r.3(b), s.8(7), s.11(1) | All | Code | 27 | A-27, D-21, DATA-01 |
| MAP-02 | Purpose register: each specified purpose with its ground (consent or the exact s.7 clause), kind, data classes and allowed recipients | SHOULD | s.4, s.5(1), s.7 | All | Code | 04 | DATA-01, CONS-11 |
| MAP-03 | Recipient register: every processor and other fiduciary that receives data, with what, why, country and contract reference | SHOULD | s.8(2), s.11(1)(b) | All | Code | 27 | — |
| MAP-04 | Data-flow map per system (collection to stores to recipients), updated with every new store, integration, SDK or vendor | SHOULD | s.8(4) | All | Process | 27, DB-21 | A-27, D-21 |
| MAP-05 | Tag schemas (DB columns, API DTOs, events) with data class and purpose so code can enforce access, masking and erasure | SHOULD | s.6(1), s.8(4) | All | Code | 05 | DATA-03 |
| MAP-06 | Disclosure log: one record per actual disclosure of a person's data to a recipient | SHOULD | s.11(1)(b) | All | Code | 04, 19 | RGT-02 |
| MAP-07 | Registers are versioned files in the repo; every change is reviewed | SHOULD | s.6(10); policy | All | Process | 27 | — |

## ACC — Accountability and governance

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| ACC-01 | Record for each project who is the Data Fiduciary, who are Data Processors and any joint fiduciary (agency default: client is fiduciary, delivery team is processor) | MUST | s.2(i), s.2(k), s.8(1) | All | Process | 33 | — |
| ACC-02 | Name the DPO or contact person and the grievance owner, with business contact details | MUST | s.8(9), r.9 | All | Process | 20 | — |
| ACC-03 | Valid contract with every processor before data flows: purpose, security safeguards, erasure on instruction, breach notice, sub-processor approval, audit cooperation | MUST | s.8(2), r.6(1)(f) | All | Process | DB-23 | D-23, I-13, GOV-01, SEC-06 |
| ACC-04 | Sub-processors approved by the fiduciary and bound by the same terms | SHOULD | s.8(1), r.6(1)(f) | All | Process | 33 | GOV-01 |
| ACC-05 | Privacy review (DPIA-style) for every new feature that touches personal data | SHOULD | s.8(4) | All | Process | 33 | GOV-04 |
| ACC-06 | Audit evidence pack can be exported on demand: inventory, consents, notices, requests, logs, contracts | SHOULD | s.6(10), s.28 | All | Process | 33 | GOV-05 |
| ACC-07 | Written technical and organisational security measures (security policy) | MUST | s.8(4), r.6(1)(g) | All | Process | 33 | — |
| ACC-08 | Track whether the fiduciary is notified as a Significant Data Fiduciary; re-check on each notification | MUST | s.10 | All | Process | 34 | GOV-03 |
| ACC-09 | SDF: DPO based in India and answerable to the board; independent data auditor | MUST | s.10(2)(a), s.10(2)(b) | SDF | Process | 35 | GOV-03 |
| ACC-10 | SDF: yearly DPIA and data audit, significant observations reported to the Board | MUST | s.10(2)(c), r.13(1), r.13(2) | SDF | Process | 35 | GOV-03 |
| ACC-11 | SDF: due diligence that technical measures, including algorithmic software, do not risk Data Principals' rights | MUST | r.13(3) | SDF | Process | 35 | GOV-03 |
| ACC-12 | Record any s.17 exemption relied on (legal claims, offences, non-residents' data under foreign contract, merger, loan defaulter, research under the Second Schedule) and its scope; security safeguards still apply | MUST | s.17, r.16 | Exempt | Process | 34 | — |
| ACC-13 | Process for government calls for information (Seventh Schedule), including a direction not to tell the person | MUST | s.36, r.23 | All | Process | 19 | — |
| ACC-14 | Track Board directions, orders and voluntary undertakings to closure | MUST | s.27, s.32 | All | Process | 34 | — |
| ACC-15 | Re-check the kit before 13 May 2027 and after each new notification (SDF list, s.16 restrictions, s.17(3) exemptions, Board formats, Supreme Court outcome) | SHOULD | policy | All | Process | 34 | — |
| ACC-16 | Until 13 May 2027: published privacy policy, consent for sensitive personal data, reasonable security practices (ISO 27001 or equivalent) | MUST | IT Act s.43A; SPDI Rules 2011 | To May-27 | Process | 34 | — |

## PUR — Purpose, minimisation and accuracy

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| PUR-01 | Collect only the fields the specified purpose needs (sign-up, profile, booking and other forms) | MUST | s.6(1) | All | Code | 05 | A-05, DATA-02 |
| PUR-02 | No "nice to have" fields; optional fields are marked optional and tied to their own purpose | MUST | s.6(1) | All | Code | 05 | DATA-02 |
| PUR-03 | API responses, DTOs, exports and outbound payloads use field allow-lists | SHOULD | s.6(1), r.6(1)(a) | All | Code | 05 | — |
| PUR-04 | Purpose check at the point of use: block any send, share or analysis whose purpose is not registered or has no ground | MUST | s.4, s.6(1) | All | Code | 04 | A-04 |
| PUR-05 | A new purpose gets fresh consent or a documented s.7 ground before use | MUST | s.4, s.6(1) | All | Code | 04 | — |
| PUR-06 | No sharing with group entities or third parties beyond the purpose | MUST | s.4, s.6(1) | All | Code | 04 | — |
| PUR-07 | Analytics on aggregated or pseudonymised data; profiling only with its own purpose and ground | SHOULD | s.6(1) | All | Code | 04 | — |
| PUR-08 | Drop personal-data columns and tables no purpose uses | SHOULD | s.6(1), s.8(7) | All | Code | DB-11 | D-11 |
| PUR-09 | Data used for a decision about the person, or disclosed to another fiduciary, is complete, accurate and consistent | MUST | s.8(3) | All | Code | 18 | DATA-05 |
| PUR-10 | Corrections reach every recipient that holds the old value | SHOULD | s.8(3) | All | Code | 18 | — |

## NTC — Notice

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| NTC-01 | Standalone notice before or with every consent request, understandable without the terms of service | MUST | s.5(1), r.3(a) | Consent | Code | 01 | A-01, CONS-01 |
| NTC-02 | Itemised description of the personal data collected | MUST | r.3(b) | Consent | Code | 01 | A-01, CONS-01 |
| NTC-03 | Each specified purpose, with a specific description of the goods, services or uses it enables | MUST | r.3(b) | Consent | Code | 01 | A-01, CONS-01 |
| NTC-04 | Particular link and other means to withdraw consent, exercise rights and complain to the Board | MUST | s.5(1), r.3(c) | Consent | Code | 01 | A-01, CONS-01 |
| NTC-05 | Clear and plain language | MUST | s.6(3), r.3(b) | Consent | Code | 01 | — |
| NTC-06 | Option to read the notice and consent request in English or any of the 22 Eighth Schedule languages; store the choice | MUST | s.5(3), s.6(3) | Consent | Code | 01 | CONS-02 |
| NTC-07 | DPO or authorised person's contact details in the consent request | MUST | s.6(3) | Consent | Code | 01, 20 | — |
| NTC-08 | Every notice version stored (text, hash, language, effective date); the version shown is recorded with the consent | SHOULD | s.6(10) | Consent | Code | 01 | CONS-08 |
| NTC-09 | Users whose consent predates commencement get the notice as soon as reasonably practicable; delivery tracked | MUST | s.5(2) | Consent | Code | 01 | CONS-09 |
| NTC-10 | Changed data or purposes trigger a new notice and fresh consent | MUST | s.5(1), s.6(1) | Consent | Code | 01 | — |
| NTC-11 | Notice states the retention period per purpose | SHOULD | policy | Consent | Code | 01 | A-01 |
| NTC-12 | Notice and consent screens meet WCAG 2.2 AA | SHOULD | WCAG 2.2 | Consent | Code | 01 | — |

## CNS — Consent and lawful ground

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| CNS-01 | Every processing activity has consent or a named s.7 clause before it is built; no "legitimate interest" or "contract" ground | MUST | s.4, s.7 | All | Code | 04 | CONS-11 |
| CNS-02 | Consent by clear affirmative action: no pre-ticked boxes, no consent implied by scrolling or continuing | MUST | s.6(1) | Consent | Code | 02 | A-02, CONS-03 |
| CNS-03 | Separate consent per purpose; not bundled with terms of service or with other purposes | MUST | s.6(1) | Consent | Code | 02 | CONS-04 |
| CNS-04 | Unconditional: refusing a purpose the service does not need never blocks the service | MUST | s.6(1) | Consent | Code | 02 | — |
| CNS-05 | No clause that waives a right (for example the right to complain to the Board) | MUST | s.6(2) | Consent | Code | 02 | CONS-05 |
| CNS-06 | Append-only consent ledger: subject, purpose, notice version and hash, language, time, channel, IP or device, action (grant, deny, withdraw), source, proxy actor | MUST | s.6(10) | Consent | Code | 02 | A-02, CONS-08 |
| CNS-07 | Withdraw at any time, as easily as consent was given | MUST | s.6(4) | Consent | Code | 03 | A-03, CONS-06 |
| CNS-08 | After withdrawal, stop processing within a reasonable time, tell every processor to stop and record their confirmation | MUST | s.6(6) | Consent | Code | 03 | CONS-07 |
| CNS-09 | Withdrawal hands over to erasure (RTN-02) | MUST | s.8(7) | Consent | Code | 03, 17 | CONS-07 |
| CNS-10 | Show the consequences before withdrawal; transactions already completed are still honoured | SHOULD | s.6(5) | Consent | Code | 03 | — |
| CNS-11 | s.7(a) voluntary provision: record the purpose; on objection, stop processing | MUST | s.7(a) | All | Code | 04 | — |
| CNS-12 | Marketing and notification sends check consent at send time; every message has an unsubscribe link | MUST | s.6(4), s.6(6) | Consent | Code | 04 | — |
| CNS-13 | Consent captured by staff or a representative records the actor and the channel | SHOULD | s.6(10) | Consent | Code | 02 | — |
| CNS-14 | Accept and honour consent and withdrawals that arrive through a registered Consent Manager | SHOULD | s.6(7)–(9), r.4 | CM-int | Code | 02 | CONS-10 |
| CNS-15 | Consent Manager operator: Board registration and First Schedule terms (Indian company, net worth at least ₹2 crore, data unreadable by the Consent Manager, records of consents, notices and sharing kept at least 7 years, machine-readable export, no subcontracting, audits, ownership disclosure) | MUST | s.6(9), r.4, First Schedule | CM-op | Process | 38 | — |

## CHD — Children and guardians

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| CHD-01 | Determine whether a user is under 18 before processing (age gate or declaration); the age check itself is exempt | MUST | s.9(1), r.12 (Fourth Schedule Part B) | Child | Code | 32 | DATA-04, CHILD-01 |
| CHD-02 | Verifiable parental consent: confirm the parent is an identifiable adult from records already held or a virtual token (for example DigiLocker) | MUST | s.9(1), r.10 | Child | Code | 32 | CHILD-02 |
| CHD-03 | Record the verification method and reference with the consent | SHOULD | s.6(10), r.10 | Child | Code | 32 | CHILD-02 |
| CHD-04 | No tracking, behavioural monitoring or targeted advertising for children; ad SDKs and profiling off on child accounts | MUST | s.9(3) | Child | Code | 32 | CHILD-03 |
| CHD-05 | No processing likely to harm a child's well-being; reviewed per feature | MUST | s.9(2) | Child | Process | 32 | — |
| CHD-06 | Guardian of a person with disability: verify appointment by a court, designated authority or local level committee | MUST | s.9(1), r.11 | Guardian | Code | 32 | DATA-04, CHILD-04 |
| CHD-07 | Fourth Schedule exemptions used only within their conditions and recorded in the purpose register | MAY | r.12 | Child | Process | 32 | CHILD-05 |
| CHD-08 | Child and guardian flags drive downstream behaviour (marketing, analytics, notices to the guardian) | SHOULD | s.9(3); policy | Child | Code | 32 | — |

## RTS — Rights and grievances

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| RTS-01 | Publish prominently how to make a rights request and which identifier is needed | MUST | r.14(1) | All | Code | 31 | RGT-01 |
| RTS-02 | Publish the DPO or contact person's business contact prominently on the website or app | MUST | s.8(9), r.9 | All | Code | 20 | A-20, RGT-06 |
| RTS-03 | Include that contact in every response to a rights request | MUST | s.8(9), r.9 | All | Code | 20 | RGT-06 |
| RTS-04 | Access: summary of the personal data and the processing activities | MUST | s.11(1)(a) | Consent | Code | 19 | A-19, RGT-02 |
| RTS-05 | Access: identities of every fiduciary and processor the data was shared with, with what was shared (excluding s.11(2) requests and r.23(2) directions) | MUST | s.11(1)(b), s.11(2) | Consent | Code | 19 | RGT-02 |
| RTS-06 | Downloadable copy of the person's data in a machine-readable format | SHOULD | policy | Consent | Code | 19 | A-19 |
| RTS-07 | Correction, completion and updating on request | MUST | s.12(1), s.12(2) | Consent | Code | 18 | A-18, RGT-03 |
| RTS-08 | Erasure on request, unless the purpose or a law needs the data | MUST | s.12(3) | Consent | Code | 17 | RGT-03 |
| RTS-09 | Readily available grievance mechanism | MUST | s.8(10), s.13 | All | Code | 31 | RGT-04 |
| RTS-10 | Publish a grievance response period of at most 90 days and meet it | MUST | r.14(3) | All | Code | 31 | RGT-04 |
| RTS-11 | Nomination of one or more people who act on death or incapacity; nominee requests handled with proof | MUST | s.14, r.14(4) | All | Code | 31 | RGT-05 |
| RTS-12 | Verify the requester's identity before acting | SHOULD | s.8(5) | All | Code | 31 | — |
| RTS-13 | Request register: one record per request with SLA timer, status, outcome and audit trail | SHOULD | s.13, s.6(10) | All | Code | 31 | RGT-07 |
| RTS-14 | Set and publish a response period for access, correction and erasure requests (not set by law) | SHOULD | policy | All | Process | 31 | — |
| RTS-15 | Responses give the outcome, reasons for any refusal and how to escalate to the Board | SHOULD | s.13(3); policy | All | Code | 31 | — |

## RTN — Retention and erasure

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| RTN-01 | Retention schedule per data class and log type: legal minimum, ceiling, basis, owner | SHOULD | s.8(7), r.8(3) | All | Code | 17, 15 | RET-04 |
| RTN-02 | Erase when consent is withdrawn or the purpose ends, whichever is earlier, unless a law requires retention | MUST | s.8(7) | All | Code | 17, DB-12 | A-17, D-12, RET-01 |
| RTN-03 | Processors erase too; confirmation recorded | MUST | s.8(7) | All | Code | 17 | RET-01 |
| RTN-04 | Keep personal data, traffic data and processing logs at least 1 year from processing (even after account deletion), used only for Seventh Schedule purposes, then erase | MUST | r.8(3) | All | Code | 17, 15 | RET-02 |
| RTN-05 | Legal holds for retention another law requires (insurance records, PMLA KYC, banking), with basis and end date | MUST | s.8(7), s.12(3), s.38 | All | Code | 17 | RET-05 |
| RTN-06 | Retention enforced by scheduled jobs with per-class TTL and legal-hold check; each deletion leaves an audit record | SHOULD | s.8(7) | All | Code | 17 | RET-04 |
| RTN-07 | Erasure reaches every copy: replicas, caches, search indexes, object storage, analytics, exports, processor systems | SHOULD | s.8(7) | All | Code | 17 | — |
| RTN-08 | Backups age out on schedule; a restore re-applies earlier erasures | SHOULD | s.8(7) | All | Config | 17, DB-15 | D-15 |
| RTN-09 | Archived data keeps the same retention, security and access control | SHOULD | s.8(7), r.6(1) | All | Config | DB-13 | D-13 |
| RTN-10 | Third Schedule platforms erase after 3 years without contact (except what account access and stored value need) | MUST | r.8(1), Third Schedule | TS | Code | 17 | RET-03 |
| RTN-11 | Warn the person at least 48 hours before inactivity erasure | MUST | r.8(2) | TS | Code | 17 | RET-03 |
| RTN-12 | Data kept as "anonymised" is irreversibly anonymised, and this is tested | SHOULD | s.2(t) | All | Code | 17 | — |

## APP — Application security

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| APP-01 | SSO where available; MFA for staff, admins and any role that reads others' data; MFA offered to users | SHOULD | r.6(1)(b) | All | Code | 06 | A-06 |
| APP-02 | Passwords and account recovery per NIST 800-63B, with a breached-password check | SHOULD | r.6(1)(b); NIST 800-63B | All | Code | 06 | — |
| APP-03 | Deny-by-default authorisation (RBAC or ABAC) with object-level scoping on the server | MUST | r.6(1)(b) | All | Code | 07 | A-07, SEC-02 |
| APP-04 | One ID per actor, no shared human accounts, opaque IDs in URLs, logs and tokens | MUST | r.6(1)(b), r.6(1)(c) | All | Code | 08 | A-08 |
| APP-05 | Idle and absolute session timeouts, logout, secure cookie flags | SHOULD | r.6(1)(b) | All | Code | 09 | A-09 |
| APP-06 | Protection against injection, XSS, CSRF and CSV injection; CSP set | MUST | s.8(5); OWASP | All | Code | 10 | A-10 |
| APP-07 | OAuth2/OIDC done safely: PKCE, short-lived tokens, refresh rotation with reuse detection, tokens kept server-side | SHOULD | s.8(5); RFC 9700 | All | Code | 11 | A-11 |
| APP-08 | Rate limits and lockout on sign-in, OTP, rights requests, exports and APIs | SHOULD | s.8(5) | All | Code | 12 | A-12 |
| APP-09 | CAPTCHA on sign-up, OTP send, password reset and public forms | SHOULD | s.8(5) | All | Code | 29 | A-29 |
| APP-10 | Field-level encryption or tokenisation of high-risk identifiers (Aadhaar, PAN, bank, health) | MUST | r.6(1)(a) | All | Code | 05 | SEC-01 |
| APP-11 | Mask personal data on screens for roles that do not need the full value | SHOULD | r.6(1)(a) | All | Code | 07 | SEC-01 |
| APP-12 | No personal data in URLs, query strings, browser storage, client analytics events or third-party telemetry | SHOULD | r.6(1)(a) | All | Code | 05, 10 | SEC-07 |
| APP-13 | Third-party SDKs and scripts are in the recipient register under contract, and load only after consent when their purpose needs it | MUST | s.8(1), s.8(2), s.6(1) | All | Code | 27, 04 | — |
| APP-14 | File upload and download: per-file authorisation, short-lived signed URLs, type checks, malware scan | SHOULD | s.8(5) | All | Code | 07, 10 | — |
| APP-15 | Secrets (API keys, DB credentials, signing keys) live in a secret manager, never in code or env files, and are rotated | MUST | s.8(5) | All | Code | 26, DB-26 | A-26, D-26 |
| APP-16 | Step-up authentication for sensitive actions (export, contact change, rights requests) | SHOULD | r.6(1)(b) | All | Code | 06 | — |

## LOG — Logging and monitoring

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| LOG-01 | Audit log of create, read, update, delete, export and disclosure of personal data, with the canonical fields | MUST | r.6(1)(c) | All | Code | 13 | A-13, SEC-03 |
| LOG-02 | Failed sign-ins, failed OTP checks and authorisation denials logged | MUST | r.6(1)(c) | All | Code | 14 | A-14 |
| LOG-03 | Privileged and admin actions and configuration changes logged | MUST | r.6(1)(c) | All | Code | 13 | I-16, I-31 |
| LOG-04 | No personal data values or secrets in logs, error traces or APM | SHOULD | r.6(1)(a) | All | Code | 13 | SEC-07 |
| LOG-05 | All logs (application, database, cloud, security) kept at least 1 year | MUST | r.6(1)(e), r.8(3) | All | Config | 15, DB-08 | A-15, D-08, I-06, I-07, SEC-05, RET-02 |
| LOG-06 | ICT system logs kept for a rolling 180 days within India | MUST | CERT-In | CERT-In | Config | 15 | SEC-05 |
| LOG-07 | Clocks synced to NIC or NPL NTP; timestamps in UTC with milliseconds | MUST | CERT-In | CERT-In | Config | 15 | SEC-08 |
| LOG-08 | Application, database and cloud logs forwarded to a central store or SIEM | SHOULD | r.6(1)(c) | All | Config | 16, DB-09 | A-16, D-09, I-21 |
| LOG-09 | Detection alerts (bulk export, authorisation-denial spikes, token reuse, log pipeline gaps) and a documented periodic review | MUST | r.6(1)(c) | All | Config | 16 | I-16 |
| LOG-10 | Logs tamper-evident (append-only or WORM); reading them is restricted and audited | SHOULD | r.6(1)(c), r.6(1)(e) | All | Config | 15 | — |

## DBA — Database

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| DBA-01 | Encryption at rest (TDE or KMS) on every database, including replicas | MUST | r.6(1)(a) | All | Config | DB-01 | D-01 |
| DBA-02 | Least-privilege database accounts (separate app, read-only and migration users; the app is not the owner) | MUST | r.6(1)(b) | All | Config | DB-03 | D-03 |
| DBA-03 | Named accounts for every DBA; no shared logins | MUST | r.6(1)(b) | All | Config | DB-04 | D-04 |
| DBA-04 | MFA on human database access (IAM auth, PAM or session manager) | SHOULD | r.6(1)(b) | All | Config | DB-05 | D-05 |
| DBA-05 | Database privileges reviewed every quarter | SHOULD | r.6(1)(c) | All | Process | DB-06 | D-06 |
| DBA-06 | Database audit logging: logins, DDL, privileged operations, access to personal-data tables | MUST | r.6(1)(c) | All | Config | DB-07 | D-07 |
| DBA-07 | Database in a private subnet with no public endpoint, reachable only from the app tier | MUST | r.6(1)(b) | All | Config | DB-18, DB-19 | D-18, D-19 |
| DBA-08 | TLS on every database connection, with certificate verification | MUST | r.6(1)(a) | All | Config | DB-20 | D-20 |
| DBA-09 | Database engine and OS patched; unsupported or legacy databases upgraded or retired | SHOULD | r.6(1)(g) | All | Config | DB-16, DB-22 | D-16, D-22 |
| DBA-10 | CIS hardening baseline applied | SHOULD | r.6(1)(g) | All | Config | DB-17 | D-17 |
| DBA-11 | Schema changes go through reviewed migrations; new personal-data columns are tagged and added to the inventory | SHOULD | r.6(1)(g), s.8(4) | All | Process | DB-24 | D-24 |
| DBA-12 | Slow-query and performance logs do not capture bound values | SHOULD | r.6(1)(a) | All | Config | DB-27 | D-27 |

## BCK — Backup, continuity and DR

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| BCK-01 | Automated daily backups of every store holding personal data | MUST | r.6(1)(d) | All | Config | DB-15 | I-36, SEC-04 |
| BCK-02 | Backups encrypted | MUST | r.6(1)(a) | All | Config | DB-02 | D-02, I-37 |
| BCK-03 | Backup copies in another region or account, immutable (within India where localisation applies) | SHOULD | r.6(1)(d) | All | Config | DB-15 | I-38 |
| BCK-04 | Backup retention policy aligned with erasure (RTN-08) | SHOULD | r.6(1)(d) | All | Process | DB-15 | D-15 |
| BCK-05 | Restore tested every quarter, with a recorded result | SHOULD | r.6(1)(d) | All | Process | DB-14 | D-14, I-17, I-22 |
| BCK-06 | DR plan and runbook with RPO and RTO | SHOULD | r.6(1)(d) | All | Process | DB-25 | D-25, I-11 |
| BCK-07 | DR environment, or infrastructure as code that rebuilds it, tested | SHOULD | r.6(1)(d) | All | Config | DB-25 | I-12 |
| BCK-08 | High availability across zones for production | SHOULD | r.6(1)(d) | All | Config | 56 | I-34 |

## INF — Cloud and hosting

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| INF-01 | Encryption at rest for all cloud storage (block, object, file, queues) with managed keys and rotation | MUST | r.6(1)(a) | All | Config | 42 | I-02, SEC-01 |
| INF-02 | TLS 1.2+ on every hop (CDN, load balancer, service to service, outbound calls); HSTS | MUST | r.6(1)(a) | All | Config | 25 | A-25 |
| INF-03 | Network segmentation: private subnets, security groups, network ACLs | MUST | r.6(1)(b) | All | Config | 43 | I-20 |
| INF-04 | Public access blocked on storage buckets and snapshots | MUST | r.6(1)(b) | All | Config | 44 | — |
| INF-05 | SSO and MFA on all human cloud access (console and CLI), conditional policies, no root use | SHOULD | r.6(1)(b) | All | Config | 45 | I-03, I-18 |
| INF-06 | No inbound SSH or RDP; server access through a session manager with IAM and MFA, sessions logged | SHOULD | r.6(1)(b), r.6(1)(c) | All | Config | 46 | I-04, I-19 |
| INF-07 | Least-privilege IAM roles, no long-lived access keys, reviewed every month | MUST | r.6(1)(b) | All | Config | 47 | I-31 |
| INF-08 | Cloud audit trail in every region, VPC flow logs, WAF and load balancer logs enabled | MUST | r.6(1)(c) | All | Config | 48 | I-06, I-21 |
| INF-09 | Threat detection (for example GuardDuty, Security Hub, WAF managed rules); findings exported beyond the tool's own retention | SHOULD | r.6(1)(c), r.6(1)(e) | All | Config | 49 | I-07, I-21, I-27 |
| INF-10 | OS, images and Kubernetes patched; no end-of-life versions | SHOULD | r.6(1)(g) | All | Config | 50 | I-05 |
| INF-11 | CIS hardening baselines for hosts, containers and Kubernetes | SHOULD | r.6(1)(g) | All | Config | 51 | — |
| INF-12 | Infrastructure as code, reviewed changes, drift detection | SHOULD | r.6(1)(g) | All | Config | 52 | I-12 |
| INF-13 | Unused snapshots, volumes and buckets deleted | SHOULD | s.8(7), r.6(1)(g) | All | Config | 53 | I-35 |
| INF-14 | Legacy auth disabled in the cloud (instance metadata v1, password SSH, basic auth) | SHOULD | r.6(1)(b) | All | Config | 54 | I-30 |
| INF-15 | Domain that sends user notices has SPF, DKIM and DMARC | SHOULD | r.7(1); policy | All | Config | 55 | I-28 |

## SDL — Secure SDLC and testing

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| SDL-01 | Branch protection, code review, PR template with the DPDP checklist IDs touched | SHOULD | r.6(1)(g) | All | Config | 21 | A-21 |
| SDL-02 | SAST gate in CI | SHOULD | r.6(1)(g) | All | Config | 22 | A-22 |
| SDL-03 | Dependency (SCA), container and DAST scans; SBOM | SHOULD | r.6(1)(g) | All | Config | 23 | A-23 |
| SDL-04 | Secret scanning before commit and in CI | SHOULD | s.8(5) | All | Config | 26, 21 | — |
| SDL-05 | Security UAT or VAPT before major releases; findings tracked to closure | SHOULD | r.6(1)(g) | All | Process | 24 | A-24 |
| SDL-06 | No production personal data in dev, QA or UAT; masked or synthetic data, including on refresh | MUST | r.6(1)(a), s.8(5) | All | Process | 28, DB-10, DB-28 | A-28, D-10, D-28, SEC-07 |
| SDL-07 | Automated tests for consent, withdrawal, erasure and access flows run in CI | SHOULD | s.6(10); policy | All | Code | 37 | — |

## BRC — Breach and incident response

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| BRC-01 | Incident response procedure: roles, severity, the 72-hour Board workflow, CERT-In 6 hours, communications | MUST | s.8(6), r.7 | All | Process | 30 | I-14 |
| BRC-02 | Every breach is reportable, including loss of availability (ransomware, outage that loses access); no materiality threshold | MUST | s.2(u), r.7 | All | Process | 30 | BRCH-05 |
| BRC-03 | Tell each affected person without delay through their account or registered contact: what, when and how much; likely consequences; mitigation; safety steps; contact | MUST | s.8(6), r.7(1) | All | Code | 30 | BRCH-01 |
| BRC-04 | Tell the Board without delay: nature, extent, timing, location, likely impact | MUST | r.7(2)(a) | All | Process | 30 | BRCH-02 |
| BRC-05 | Detailed report to the Board within 72 hours: facts, causes, mitigation, who caused it, remediation, report on user notices | MUST | r.7(2)(b) | All | Process | 30 | BRCH-02 |
| BRC-06 | Report to CERT-In within 6 hours; designated point of contact | MUST | CERT-In | CERT-In | Process | 36 | BRCH-03 |
| BRC-07 | Tooling that lists affected people fast | SHOULD | r.7(1) | All | Code | 30 | BRCH-04 |
| BRC-08 | Pre-approved breach notice templates in every supported language; guardians receive child notices | SHOULD | r.7(1), s.5(3) | All | Code | 30 | BRCH-04 |
| BRC-09 | Breach register: every incident, decision and notice timestamp | SHOULD | r.7, s.6(10) | All | Process | 30 | — |
| BRC-10 | Processor contracts require breach notice to the fiduciary within hours | SHOULD | s.8(6), r.6(1)(f) | All | Process | 36 | — |
| BRC-11 | Forensic readiness: logs preserved, forensic partner on call | SHOULD | r.7(2)(b) | All | Process | 36 | — |
| BRC-12 | Yearly incident drill (tabletop) | SHOULD | policy | All | Process | 36 | — |

## XFR — Cross-border transfer

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| XFR-01 | Country and region recorded for every store, processor and backup | SHOULD | s.16 | All | Code | 27 | GOV-02 |
| XFR-02 | Destinations checked against any s.16(1) restriction before deploying a region or onboarding a vendor | MUST | s.16(1) | Transfer | Process | 27 | GOV-02 |
| XFR-03 | Government orders on making data available to a foreign State are met | MUST | r.15 | Transfer | Process | 27 | GOV-02 |
| XFR-04 | Stricter sector localisation still applies (for example RBI payment data) | MUST | s.16(2) | Sector | Config | 27 | GOV-02 |
| XFR-05 | SDF: notified data categories and their traffic data kept in India | MUST | r.13(4) | SDF | Config | 35 | GOV-03 |

## SCT — Sector and related law

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| SCT-01 | Insurance: incidents reported to IRDAI and CERT-In within 6 hours; 180-day log retention; NTP; cyber crisis plan; empanelled forensics; board reporting | MUST | IRDAI | Insurance | Process | 40 | BRCH-03 |
| SCT-02 | Insurance record-keeping periods applied as legal holds | MUST | IRDAI, s.8(7) | Insurance | Code | 17, 40 | RET-05 |
| SCT-03 | BFSI: payment data stored in India; KYC records at least 5 years after the relationship ends; RBI outsourcing and IT directions | MUST | RBI, PMLA s.12 | BFSI | Config | 17 | RET-05 |
| SCT-04 | Aadhaar: collect only where law allows; store tokenised or in a vault; mask on display | MUST | Aadhaar Act 2016 | Aadhaar | Code | 39 | — |
| SCT-05 | Health, SEBI and telecom: sector consent artefacts, retention and localisation | MUST | sector rules | Health, Sector | Process | 41 | — |
| SCT-06 | State clients: s.7(b) or s.7(c) ground recorded; Second Schedule standards for subsidies and benefits | MUST | s.7(b), s.7(c), r.5 | State | Process | 04 | — |

## ORG — Organisational and physical

These sit outside the product. A coding skill does not implement them; Assess mode reports them as "Not verifiable"
and names the owner.

| ID | Requirement | Level | Source | Applies | Type | Kit | Covers |
|---|---|---|---|---|---|---|---|
| ORG-01 | Laptop and desktop disk encryption (BitLocker, FileVault) | MUST | r.6(1)(a) | All | Org | — | I-01 |
| ORG-02 | MFA at endpoint sign-in | SHOULD | r.6(1)(b) | All | Org | — | I-23 |
| ORG-03 | Endpoint baseline: CIS settings, patched OS, endpoint protection | SHOULD | r.6(1)(g) | All | Org | — | I-15 |
| ORG-04 | No local admin rights for staff | SHOULD | r.6(1)(b) | All | Org | — | I-25 |
| ORG-05 | USB and device control | SHOULD | r.6(1)(g) | All | Org | — | I-24 |
| ORG-06 | Office network on supported hardware (replace end-of-life routers); firewall logs kept at least 1 year | SHOULD | r.6(1)(g), r.6(1)(e) | All | Org | — | I-06, I-08 |
| ORG-07 | Office perimeter: SSL inspection, IPS/IDS | SHOULD | r.6(1)(g) | All | Org | — | I-26, I-27 |
| ORG-08 | VPN, where used, requires MFA | SHOULD | r.6(1)(b) | All | Org | — | I-03 |
| ORG-09 | Corporate email on a supported platform with MFA | SHOULD | r.6(1)(b) | All | Org | — | I-09, I-10 |
| ORG-10 | Corporate identity (for example M365): MFA, conditional access, legacy auth blocked | SHOULD | r.6(1)(b) | All | Org | — | I-18, I-29, I-30 |
| ORG-11 | Corporate email domain has SPF, DKIM and DMARC | SHOULD | r.6(1)(g) | All | Org | — | I-28 |
| ORG-12 | Corporate SIEM, where used, keeps data at least 1 year | MUST | r.6(1)(e) | All | Org | — | I-07, I-21 |
| ORG-13 | Server room access control and CCTV | SHOULD | r.6(1)(g) | All | Org | — | I-32, I-33 |
| ORG-14 | UPS and power backup | SHOULD | r.6(1)(d) | All | Org | — | I-34 |
| ORG-15 | Secure disposal of hardware and media | SHOULD | r.6(1)(g), s.8(7) | All | Org | — | I-35 |
| ORG-16 | Joiner, mover and leaver process; access removed on exit | MUST | r.6(1)(b) | All | Org | — | — |
| ORG-17 | Staff privacy and security training; confidentiality agreements | SHOULD | r.6(1)(g) | All | Org | — | — |

<!-- crosswalk:start -->

## Summary (generated)

203 items. Level: MUST 107, SHOULD 95, MAY 1. Type: Code 98, Config 45, Process 43, Org 17.

| Category | Items |
|---|---|
| MAP | 7 |
| ACC | 16 |
| PUR | 10 |
| NTC | 12 |
| CNS | 15 |
| CHD | 8 |
| RTS | 15 |
| RTN | 12 |
| APP | 16 |
| LOG | 10 |
| DBA | 12 |
| BCK | 8 |
| INF | 15 |
| SDL | 7 |
| BRC | 12 |
| XFR | 5 |
| SCT | 6 |
| ORG | 17 |

Product items with no control file yet (0): .

## Crosswalk (generated)

Where every old checklist row and reference-doc requirement ID went.

| Old row or ID | Master items |
|---|---|
| A-01 | NTC-01, NTC-02, NTC-03, NTC-04, NTC-11 |
| A-02 | CNS-02, CNS-06 |
| A-03 | CNS-07 |
| A-04 | PUR-04 |
| A-05 | PUR-01 |
| A-06 | APP-01 |
| A-07 | APP-03 |
| A-08 | APP-04 |
| A-09 | APP-05 |
| A-10 | APP-06 |
| A-11 | APP-07 |
| A-12 | APP-08 |
| A-13 | LOG-01 |
| A-14 | LOG-02 |
| A-15 | LOG-05 |
| A-16 | LOG-08 |
| A-17 | RTN-02 |
| A-18 | RTS-07 |
| A-19 | RTS-04, RTS-06 |
| A-20 | RTS-02 |
| A-21 | SDL-01 |
| A-22 | SDL-02 |
| A-23 | SDL-03 |
| A-24 | SDL-05 |
| A-25 | INF-02 |
| A-26 | APP-15 |
| A-27 | MAP-01, MAP-04 |
| A-28 | SDL-06 |
| A-29 | APP-09 |
| D-01 | DBA-01 |
| D-02 | BCK-02 |
| D-03 | DBA-02 |
| D-04 | DBA-03 |
| D-05 | DBA-04 |
| D-06 | DBA-05 |
| D-07 | DBA-06 |
| D-08 | LOG-05 |
| D-09 | LOG-08 |
| D-10 | SDL-06 |
| D-11 | PUR-08 |
| D-12 | RTN-02 |
| D-13 | RTN-09 |
| D-14 | BCK-05 |
| D-15 | RTN-08, BCK-04 |
| D-16 | DBA-09 |
| D-17 | DBA-10 |
| D-18 | DBA-07 |
| D-19 | DBA-07 |
| D-20 | DBA-08 |
| D-21 | MAP-01, MAP-04 |
| D-22 | DBA-09 |
| D-23 | ACC-03 |
| D-24 | DBA-11 |
| D-25 | BCK-06 |
| D-26 | APP-15 |
| D-27 | DBA-12 |
| D-28 | SDL-06 |
| I-01 | ORG-01 |
| I-02 | INF-01 |
| I-03 | INF-05, ORG-08 |
| I-04 | INF-06 |
| I-05 | INF-10 |
| I-06 | LOG-05, INF-08, ORG-06 |
| I-07 | LOG-05, INF-09, ORG-12 |
| I-08 | ORG-06 |
| I-09 | ORG-09 |
| I-10 | ORG-09 |
| I-11 | BCK-06 |
| I-12 | BCK-07, INF-12 |
| I-13 | ACC-03 |
| I-14 | BRC-01 |
| I-15 | ORG-03 |
| I-16 | LOG-03, LOG-09 |
| I-17 | BCK-05 |
| I-18 | INF-05, ORG-10 |
| I-19 | INF-06 |
| I-20 | INF-03 |
| I-21 | LOG-08, INF-08, INF-09, ORG-12 |
| I-22 | BCK-05 |
| I-23 | ORG-02 |
| I-24 | ORG-05 |
| I-25 | ORG-04 |
| I-26 | ORG-07 |
| I-27 | INF-09, ORG-07 |
| I-28 | INF-15, ORG-11 |
| I-29 | ORG-10 |
| I-30 | INF-14, ORG-10 |
| I-31 | LOG-03, INF-07 |
| I-32 | ORG-13 |
| I-33 | ORG-13 |
| I-34 | BCK-08, ORG-14 |
| I-35 | INF-13, ORG-15 |
| I-36 | BCK-01 |
| I-37 | BCK-02 |
| I-38 | BCK-03 |
| BRCH-01 | BRC-03 |
| BRCH-02 | BRC-04, BRC-05 |
| BRCH-03 | BRC-06, SCT-01 |
| BRCH-04 | BRC-07, BRC-08 |
| BRCH-05 | BRC-02 |
| CHILD-01 | CHD-01 |
| CHILD-02 | CHD-02, CHD-03 |
| CHILD-03 | CHD-04 |
| CHILD-04 | CHD-06 |
| CHILD-05 | CHD-07 |
| CONS-01 | NTC-01, NTC-02, NTC-03, NTC-04 |
| CONS-02 | NTC-06 |
| CONS-03 | CNS-02 |
| CONS-04 | CNS-03 |
| CONS-05 | CNS-05 |
| CONS-06 | CNS-07 |
| CONS-07 | CNS-08, CNS-09 |
| CONS-08 | NTC-08, CNS-06 |
| CONS-09 | NTC-09 |
| CONS-10 | CNS-14 |
| CONS-11 | MAP-02, CNS-01 |
| DATA-01 | MAP-01, MAP-02 |
| DATA-02 | PUR-01, PUR-02 |
| DATA-03 | MAP-05 |
| DATA-04 | CHD-01, CHD-06 |
| DATA-05 | PUR-09 |
| GOV-01 | ACC-03, ACC-04 |
| GOV-02 | XFR-01, XFR-02, XFR-03, XFR-04 |
| GOV-03 | ACC-08, ACC-09, ACC-10, ACC-11, XFR-05 |
| GOV-04 | ACC-05 |
| GOV-05 | ACC-06 |
| RET-01 | RTN-02, RTN-03 |
| RET-02 | RTN-04, LOG-05 |
| RET-03 | RTN-10, RTN-11 |
| RET-04 | RTN-01, RTN-06 |
| RET-05 | RTN-05, SCT-02, SCT-03 |
| RGT-01 | RTS-01 |
| RGT-02 | MAP-06, RTS-04, RTS-05 |
| RGT-03 | RTS-07, RTS-08 |
| RGT-04 | RTS-09, RTS-10 |
| RGT-05 | RTS-11 |
| RGT-06 | RTS-02, RTS-03 |
| RGT-07 | RTS-13 |
| SEC-01 | APP-10, APP-11, INF-01 |
| SEC-02 | APP-03 |
| SEC-03 | LOG-01 |
| SEC-04 | BCK-01 |
| SEC-05 | LOG-05, LOG-06 |
| SEC-06 | ACC-03 |
| SEC-07 | APP-12, LOG-04, SDL-06 |
| SEC-08 | LOG-07 |

| Control file | Master items |
|---|---|
| 01 | NTC-01, NTC-02, NTC-03, NTC-04, NTC-05, NTC-06, NTC-07, NTC-08, NTC-09, NTC-10, NTC-11, NTC-12 |
| 02 | CNS-02, CNS-03, CNS-04, CNS-05, CNS-06, CNS-13, CNS-14 |
| 03 | CNS-07, CNS-08, CNS-09, CNS-10 |
| 04 | MAP-02, MAP-06, PUR-04, PUR-05, PUR-06, PUR-07, CNS-01, CNS-11, CNS-12, APP-13, SCT-06 |
| 05 | MAP-05, PUR-01, PUR-02, PUR-03, APP-10, APP-12 |
| 06 | APP-01, APP-02, APP-16 |
| 07 | APP-03, APP-11, APP-14 |
| 08 | APP-04 |
| 09 | APP-05 |
| 10 | APP-06, APP-12, APP-14 |
| 11 | APP-07 |
| 12 | APP-08 |
| 13 | LOG-01, LOG-03, LOG-04 |
| 14 | LOG-02 |
| 15 | RTN-01, RTN-04, LOG-05, LOG-06, LOG-07, LOG-10 |
| 16 | LOG-08, LOG-09 |
| 17 | CNS-09, RTS-08, RTN-01, RTN-02, RTN-03, RTN-04, RTN-05, RTN-06, RTN-07, RTN-08, RTN-10, RTN-11, RTN-12, SCT-02, SCT-03 |
| 18 | PUR-09, PUR-10, RTS-07 |
| 19 | MAP-06, ACC-13, RTS-04, RTS-05, RTS-06 |
| 20 | ACC-02, NTC-07, RTS-02, RTS-03 |
| 21 | SDL-01, SDL-04 |
| 22 | SDL-02 |
| 23 | SDL-03 |
| 24 | SDL-05 |
| 25 | INF-02 |
| 26 | APP-15, SDL-04 |
| 27 | MAP-01, MAP-03, MAP-04, MAP-07, APP-13, XFR-01, XFR-02, XFR-03, XFR-04 |
| 28 | SDL-06 |
| 29 | APP-09 |
| 30 | BRC-01, BRC-02, BRC-03, BRC-04, BRC-05, BRC-07, BRC-08, BRC-09 |
| 31 | RTS-01, RTS-09, RTS-10, RTS-11, RTS-12, RTS-13, RTS-14, RTS-15 |
| 32 | CHD-01, CHD-02, CHD-03, CHD-04, CHD-05, CHD-06, CHD-07, CHD-08 |
| 33 | ACC-01, ACC-04, ACC-05, ACC-06, ACC-07 |
| 34 | ACC-08, ACC-12, ACC-14, ACC-15, ACC-16 |
| 35 | ACC-09, ACC-10, ACC-11, XFR-05 |
| 36 | BRC-06, BRC-10, BRC-11, BRC-12 |
| 37 | SDL-07 |
| 38 | CNS-15 |
| 39 | SCT-04 |
| 40 | SCT-01, SCT-02 |
| 41 | SCT-05 |
| 42 | INF-01 |
| 43 | INF-03 |
| 44 | INF-04 |
| 45 | INF-05 |
| 46 | INF-06 |
| 47 | INF-07 |
| 48 | INF-08 |
| 49 | INF-09 |
| 50 | INF-10 |
| 51 | INF-11 |
| 52 | INF-12 |
| 53 | INF-13 |
| 54 | INF-14 |
| 55 | INF-15 |
| 56 | BCK-08 |
| DB-01 | DBA-01 |
| DB-02 | BCK-02 |
| DB-03 | DBA-02 |
| DB-04 | DBA-03 |
| DB-05 | DBA-04 |
| DB-06 | DBA-05 |
| DB-07 | DBA-06 |
| DB-08 | LOG-05 |
| DB-09 | LOG-08 |
| DB-10 | SDL-06 |
| DB-11 | PUR-08 |
| DB-12 | RTN-02 |
| DB-13 | RTN-09 |
| DB-14 | BCK-05 |
| DB-15 | RTN-08, BCK-01, BCK-03, BCK-04 |
| DB-16 | DBA-09 |
| DB-17 | DBA-10 |
| DB-18 | DBA-07 |
| DB-19 | DBA-07 |
| DB-20 | DBA-08 |
| DB-21 | MAP-04 |
| DB-22 | DBA-09 |
| DB-23 | ACC-03 |
| DB-24 | DBA-11 |
| DB-25 | BCK-06, BCK-07 |
| DB-26 | APP-15 |
| DB-27 | DBA-12 |
| DB-28 | SDL-06 |

<!-- crosswalk:end -->
