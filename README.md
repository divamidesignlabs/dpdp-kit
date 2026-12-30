# dpdp-kit

Claude Code skill for the application controls of India's Digital Personal Data Protection Act 2023 and DPDP Rules 2025.
It helps Claude build DPDP features the right way the first time, and assess an existing project for gaps.

## How it works

1. `CLAUDE.md` gets a short managed block that points Claude at the `dpdp-controls` skill.
2. The skill loads on demand. Its index (`skill/SKILL.md`) maps each kind of work to one control file; Claude reads
   only the matching `skill/controls/NN-*.md`.
3. Two modes:
   - **Build** — read the matching control, reuse the project's helpers, ask the open decisions, implement, verify.
   - **Assess** — go through all 56 controls, find evidence in the code, set a status per control
     (Implemented / Partial / Missing / Not verifiable / N/A), fill `.dpdp-kit/project-bindings.md`, and save a
     timestamped report to `dpdp-kit-scans/` in the host repo (see below).
4. `.dpdp-kit/project-bindings.md` in the host repo maps each generic binding name (for example `requestRegister`,
   `captchaVerifier`) to that repo's own code, and records decisions and gaps.

There is no edit hook: most DPDP controls are about behaviour across many files, which a regex
on one edit cannot judge.

## Layout

```
dpdp-kit/
  skill/SKILL.md                 skill index: work type -> control file; build and assess modes
  skill/dpdp-assessment-report-template.md  bundled report template for Assess mode (copied per-run, never edited in place)
  skill/master-checklist.md      source of truth: every DPDP item by stable ID, with legal source and control
  skill/controls/_TEMPLATE-v2.md format for new and converted controls (02 is the worked example)
  skill/controls/_TEMPLATE.md    format of controls not yet converted (v1)
  skill/controls/NN-*.md         one file per control (01–56) — same in every repo
  skill/utilities/README.md      rules for reference utilities and their index
  skill/utilities/consent/       control 02 utility: consent.mjs, consent.test.mjs, README.md
  skill/utilities/access/        control 07 utility: permission guard, scope helpers, role assignment
  skill/utilities/audit/         control 13 utility: auditRecorder and auditContext
  skill/utilities/secrets/       control 26 utility: secretStore with inventory checks
  skill/utilities/registers/     control 27 utility: register loader and lookups
  skill/utilities/notice/        control 01 utility: noticeRegistry (versions, languages, markShown, re-notice)
  skill/utilities/withdrawal/    control 03 utility: withdrawal, processor stops, erasure hand-over
  skill/utilities/erasure/       control 17 utility: erasureQueue, retentionSchedule, legalHoldRegister
  skill/utilities/corrections/   control 18 utility: corrections with review, history and propagation
  skill/utilities/export/        control 19 utility: access summary and "download my data"
  skill/utilities/requests/      control 31 utility: requestRegister (intake, identity check, deadlines)
  skill/utilities/session/       control 09 utility: sessionStore and sessionGuard (timeouts, logout, end all)
  skill/utilities/webguard/      control 10 utility: csrfGuard, securityHeaders, sql tag, input and output helpers
  skill/utilities/ratelimit/     control 12 utility: rateLimiter, clientAddressResolver, sign-in and OTP flows
  skill/utilities/attempts/      control 14 utility: identifierHasher and the failed-attempt recorder
  skill/utilities/purpose/       control 04 utility: purposeCheck, disclosureLog, objections
  skill/utilities/minimise/      control 05 utility: field allow-lists and the sealed field cipher
  skill/utilities/masking/       control 28 utility: masking plan, masker, PII scanner, non-prod guard, refresh
  skill/utilities/breach/        control 30 utility: breach incidents, affected set, approved notices, Board report
  skill/utilities/guardian/      control 32 utility: age step, guardianVerifier, guardian orders, adults-only mode
  skill/utilities/mfa/           control 06 utility: second factor, step-up, passwords, resets, SSO linking
  skill/utilities/ids/           control 08 utility: random IDs, identifier claims, public-ID map, redactionFilter
  skill/utilities/tokens/        control 11 utility: token issuer and validator, refresh rotation, PKCE sign-in flow
  skill/utilities/logretention/  control 15 utility: log plan, expiry job, signed log batches, log reader
  skill/utilities/siem/          control 16 utility: alert forwarder, outbox shipper, collector, detection rules
  skill/utilities/contact/       control 20 utility: contactSource (privacy contact, history, languages)
  skill/utilities/captcha/       control 29 utility: captchaVerifier for 12 (Turnstile, hCaptcha, reCAPTCHA)
  skill/utilities/compliance/    control 37 utility: CI gate mapping test results to R-IDs and T-IDs, evidence file
  skill/utilities/aadhaar/       control 39 utility: Aadhaar checks, vault, masking, OCR check, reveal
  skill/utilities/shared-bindings.d.mts   shared TypeScript shapes used by several utilities
  skill/utilities/integration.test.mjs    all utilities wired together on default options
  skill/controls/db/DB-NN-*.md    database controls (DB-01–28), index in skill/controls/db/README.md
  skill/reference/dpdp-law.md    Act and Rules provisions the controls cite (official text)
  skill/reference/conventions.md owner of each rule, shared binding names, default values
  skill/reference/dpdp-act-and-rules.md  wider DPDP background: status, sector overlaps, case law (3 Dec 2026)
  templates/project-bindings.md  blank per-project bindings (generated)
  templates/claude-md-block.md   the CLAUDE.md block
  tools/gen-bindings-template.py regenerates templates/project-bindings.md from the control files
  tools/checklist-crosswalk.py   checks master-checklist coverage, regenerates its summary and crosswalk
  tools/lint-controls.py         checks every control (v1 and v2) against its template and the conventions
  docs/authoring-guide.md        rules for writing or changing a control
  install.sh                     wires the kit into a host repo

<host-repo>/                     PER REPO — never touched by kit updates
  .dpdp-kit/project-bindings.md  binding -> this repo's code, status, decisions, gaps
  .claude/skills/dpdp-controls   symlink -> ../../dpdp-kit/skill
  dpdp-kit-scans/                Assess-mode reports (gitignored automatically — see below)
```

## Controls

| # | Control | Type |
|---|---|---|
| 01–05 | Privacy notice, consent capture, consent withdrawal, purpose restriction, data minimisation | Feature |
| 06–12 | SSO/MFA, role-based access, unique IDs, auto logout, SQLi/XSS, OAuth2/tokens, rate limits | Feature |
| 13–18 | CRUD logs, failed attempts, log retention, SIEM forwarding, delete pipeline, user corrections | Feature / Infra |
| 19–20 | Downloadable data (right to access), DPO details | Feature |
| 21–24 | Secure SDLC, SAST, vulnerability scans, security UAT | Process |
| 25–29 | TLS 1.2+, secrets storage, data-flow map, no prod PII in UAT, CAPTCHA | Infra / Process / Feature |
| 30–32 | Breach notice to users, rights and grievance desk (incl. nomination), children and guardians | Feature |
| 33–36 | Accountability and privacy review, exemptions and regulator orders, Significant Data Fiduciary, incident response and CERT-In | Process |
| 37–39 | Compliance tests in CI, Consent Manager operator, Aadhaar | Feature / Process |
| 40–41 | Insurance (IRDAI); health, SEBI and telecom sector rules | Process |
| 42–49 | Cloud encryption at rest, network segmentation, no public storage, cloud SSO/MFA, no SSH/RDP, cloud IAM, cloud audit trail, threat detection | Infra |
| 50–56 | Patching, hardening, infrastructure as code, unused resources, legacy auth, SPF/DKIM/DMARC, high availability | Infra |

Numbers 01–29 follow the row order of a common client DPDP application checklist; 30–32 add duties the law
requires at application level that the checklist did not list; 33–41 cover the remaining product and process items
of the master checklist, and 42–56 its cloud infrastructure items. Controls marked with an **Applies when** condition
(for example 32, children) are N/A for projects where the condition is false.

## Assessment report (`dpdp-kit-scans/`)

Ask Claude to assess the project (Mode B) and it saves a dated report, not just a chat reply:
`dpdp-kit-scans/dpdp-assessment-<yyyy-mm-dd>.md` in the host repo root, one new file per day (re-running the same
day overwrites that day's file; old reports are never pruned — clean the folder out by hand whenever you like).

It's filled from the bundled template (`skill/dpdp-assessment-report-template.md`): a Summary table (control,
status, top gap, evidence path, `master-checklist.md` ID) for all 56 controls, plus a findings block for every
control graded Partial, Missing, or Not verifiable — citing real `file:line` evidence, the evidence grade reached
(E1 code / E2 test / E3 run / Not static), and any recorded decision or `TBD — owner`.

Each report is a list of known compliance gaps — not something a routine `git add -A` should be able to commit.
The first time a report is saved, if `dpdp-kit-scans/` isn't already covered by the host repo's `.gitignore`, it's
added to that repo's own `.git/info/exclude` automatically (local-only, nothing to commit) — the same handling
`security-kit`'s `audit.sh` uses for its own scan history.

## Add to a repo (git submodule)

```bash
git submodule add https://github.com/tharun-divami/dpdp-kit.git dpdp-kit
bash dpdp-kit/install.sh .
```

Then:

1. Restart Claude Code and check that `dpdp-controls` appears in `/skills`.
2. Ask Claude: "Assess this project against the DPDP controls." It fills `.dpdp-kit/project-bindings.md` and saves
   a dated report to `dpdp-kit-scans/` (see [Assessment report](#assessment-report-dpdp-kit-scans) below).
   Review it: statuses marked "Not verifiable" need a person to check the cloud console, GitHub settings or contracts.
   Legal values marked `TBD — owner` need your DPO or counsel.
3. Commit `.gitmodules`, `dpdp-kit`, `.dpdp-kit/`, the `.claude/skills/dpdp-controls` symlink and `CLAUDE.md`.
   `dpdp-kit-scans/` stays local, gitignored automatically — nothing there needs committing.

Without submodules, `bash dpdp-kit/install.sh /path/to/other-repo` copies the kit. Copies drift; use only for trials.

## Legal reference

- [skill/reference/dpdp-law.md](skill/reference/dpdp-law.md): the Act and Rules text the controls cite. It is the
  authority.
- [skill/reference/dpdp-act-and-rules.md](skill/reference/dpdp-act-and-rules.md): wider background as of
  3 Dec 2026: commencement phases, Board status, penalties, CERT-In/IRDAI/RBI overlaps, case law, official Gazette
  links and tagged engineering requirements. It is a secondary summary; update it when MeitY or the Board issues
  anything new.

## Change a control

1. Read `docs/authoring-guide.md`. Edit `skill/controls/NN-*.md`, keeping the sections in `_TEMPLATE.md`.
2. Run `python3 tools/lint-controls.py` (must report 0 errors) and `python3 tools/gen-bindings-template.py`.
3. If what the control covers changed, update its row in the `skill/SKILL.md` index.
4. Commit and push; host repos pick it up with `git submodule update --remote dpdp-kit`.

## Limits

- Guidance for engineering, not legal advice. Retention periods, purposes and response deadlines come from the
  organisation's legal/DPO team; controls mark them `TBD — owner` instead of inventing them.
- Scope is the application, its delivery pipeline, its cloud infrastructure (42–56) and its databases (DB-01–28).
  Office IT, endpoints and people controls (the master checklist's ORG items) stay outside the kit.
- Controls 21–29 and 42–56 also depend on settings outside the repo (CI, cloud, GitHub); assessment reports these as
  "Not verifiable" with where to check.
