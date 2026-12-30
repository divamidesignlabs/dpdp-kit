# DPDP Compliance Assessment – `<application-name>`

> **Repository:** `<repo name / path or URL>`  · **Commit / branch:** `<sha or branch>`
> **Reviewer:** `<Claude + human reviewer name>`  · **Date:** `<yyyy-mm-dd>`  · **Method:** `dpdp-kit` skill, Mode B (gap review) — India DPDP Act 2023 / DPDP Rules 2025
> **Scope / authorization ref:** `<ticket or sign-off reference>`
> Organized by the 56 application controls in `skill/SKILL.md`'s index, cited alongside their `master-checklist.md`
> IDs. Delete the `<guidance>` lines before sharing.

---

<!-- ============================================================
     INSTRUCTIONS FOR CLAUDE — read this whole block first.
     Follow these steps, then DELETE this entire block from the final report.
============================================================ -->

## ▶ Instructions for Claude (delete this block in the final report)

This file is produced by Mode B of `dpdp-kit`'s `SKILL.md` (steps 1–7), not a separate review method.
Do not re-assess from scratch here — fill this template with exactly what that assessment already found.

1. Fill the **Summary** table: one row per control currently listed in `SKILL.md`'s index — today that's 01–56,
   but match whatever the index actually lists at the time (add or drop rows if the kit's control count has
   changed since this template's example rows were written), plus any `controls/db/DB-*` assessed. One row per
   control, its status, top gap, evidence path, and the `master-checklist.md` ID(s) it maps to.
2. For every control graded **Partial**, **Missing**, or **Not verifiable**, add a finding block below (one per
   control) with what's missing and the evidence grade reached (E1/E2/E3/Not static). Skip a block entirely for
   **Implemented**, **Implemented (policy)**, or **N/A** controls — collapse those to their one Summary row only.
3. Legal values the control marks `TBD — <owner>` stay `TBD — <owner>` here too. Never invent an org decision.
4. Update the **Coverage note** (which control groups were assessed, which were skipped and why, whether
   `controls/db/` was in scope) and the **Sign-off** block, then delete this instruction block.

---

## How to read this report
- **Method:** a static, code-and-config-level compliance review against `dpdp-kit`'s 56 application controls
  (DB controls in `controls/db/` are separate — see the Coverage note for whether they were assessed here).
- **Evidence grade:** `E1 code` (exists, read) · `E2 test` (an automated check exists) · `E3 run` (seen passing) ·
  `Not static` (needs a running system or a person — does not lower the status).
- **Status:** `Implemented | Implemented (policy) | Partial | Missing | Not verifiable | N/A`.

---

## Summary

| # | Control | Status | Top gap | Evidence path | Checklist ID(s) |
|---|---------|--------|---------|----------------|------------------|
| 01 | Show Privacy Notice | `<status>` | `<short summary or "—">` | `<path(s)>` | `<e.g. NTC-01>` |
| 02 | Capture Consent | `<status>` | `<...>` | `<...>` | `<...>` |
| 03 | Consent Withdrawal | `<status>` | `<...>` | `<...>` | `<...>` |
| 04 | Enforce Purpose Restriction | `<status>` | `<...>` | `<...>` | `<...>` |
| 05 | Remove Unnecessary Fields | `<status>` | `<...>` | `<...>` | `<...>` |
| 06 | Integrate SSO/MFA | `<status>` | `<...>` | `<...>` | `<...>` |
| 07 | Implement Role-Based Access | `<status>` | `<...>` | `<...>` | `<...>` |
| 08 | Unique IDs Only | `<status>` | `<...>` | `<...>` | `<...>` |
| 09 | Auto Logout Control | `<status>` | `<...>` | `<...>` | `<...>` |
| 10 | SQLi/XSS Protection | `<status>` | `<...>` | `<...>` | `<...>` |
| 11 | OAuth2 Token Protection | `<status>` | `<...>` | `<...>` | `<...>` |
| 12 | Enable Rate Limits | `<status>` | `<...>` | `<...>` | `<...>` |
| 13 | Enable CRUD Logs | `<status>` | `<...>` | `<...>` | `<...>` |
| 14 | Track Failed Attempts | `<status>` | `<...>` | `<...>` | `<...>` |
| 15 | Retain Logs 12 Months | `<status>` | `<...>` | `<...>` | `<...>` |
| 16 | Forward Logs to SIEM | `<status>` | `<...>` | `<...>` | `<...>` |
| 17 | Enable Delete Pipeline | `<status>` | `<...>` | `<...>` | `<...>` |
| 18 | Allow User Corrections | `<status>` | `<...>` | `<...>` | `<...>` |
| 19 | Downloadable Data | `<status>` | `<...>` | `<...>` | `<...>` |
| 20 | Show DPO Details | `<status>` | `<...>` | `<...>` | `<...>` |
| 21 | Secure SDLC | `<status>` | `<...>` | `<...>` | `<...>` |
| 22 | Enable SAST | `<status>` | `<...>` | `<...>` | `<...>` |
| 23 | App Vulnerability Scans | `<status>` | `<...>` | `<...>` | `<...>` |
| 24 | Security UAT | `<status>` | `<...>` | `<...>` | `<...>` |
| 25 | Enforce TLS | `<status>` | `<...>` | `<...>` | `<...>` |
| 26 | Store Secrets Securely | `<status>` | `<...>` | `<...>` | `<...>` |
| 27 | Document Data Flows | `<status>` | `<...>` | `<...>` | `<...>` |
| 28 | Mask PII Non-Prod | `<status>` | `<...>` | `<...>` | `<...>` |
| 29 | Add CAPTCHA | `<status>` | `<...>` | `<...>` | `<...>` |
| 30 | Notify Breach | `<status>` | `<...>` | `<...>` | `<...>` |
| 31 | Rights/Grievance Desk | `<status>` | `<...>` | `<...>` | `<...>` |
| 32 | Children and Guardians | `<status>` | `<...>` | `<...>` | `<...>` |
| 33 | Accountability & Privacy Review | `<status>` | `<...>` | `<...>` | `<...>` |
| 34 | Exemptions & Regulator Tracking | `<status>` | `<...>` | `<...>` | `<...>` |
| 35 | Significant Data Fiduciary | `<status>` | `<...>` | `<...>` | `<...>` |
| 36 | Incident Response (CERT-In) | `<status>` | `<...>` | `<...>` | `<...>` |
| 37 | Compliance Tests in CI | `<status>` | `<...>` | `<...>` | `<...>` |
| 38 | Consent Manager Operator | `<status>` | `<...>` | `<...>` | `<...>` |
| 39 | Aadhaar Handling | `<status>` | `<...>` | `<...>` | `<...>` |
| 40 | Insurance (IRDAI) | `<status>` | `<...>` | `<...>` | `<...>` |
| 41 | Health / SEBI / Telecom | `<status>` | `<...>` | `<...>` | `<...>` |
| 42 | Encrypt Cloud Storage | `<status>` | `<...>` | `<...>` | `<...>` |
| 43 | Network Segmentation | `<status>` | `<...>` | `<...>` | `<...>` |
| 44 | Block Public Storage | `<status>` | `<...>` | `<...>` | `<...>` |
| 45 | Cloud Console SSO/MFA | `<status>` | `<...>` | `<...>` | `<...>` |
| 46 | No SSH/RDP, Session Manager | `<status>` | `<...>` | `<...>` | `<...>` |
| 47 | Least-Privilege Cloud IAM | `<status>` | `<...>` | `<...>` | `<...>` |
| 48 | Cloud Audit Trail | `<status>` | `<...>` | `<...>` | `<...>` |
| 49 | Cloud Threat Detection | `<status>` | `<...>` | `<...>` | `<...>` |
| 50 | Patch Hosts and Images | `<status>` | `<...>` | `<...>` | `<...>` |
| 51 | Hardening Baselines | `<status>` | `<...>` | `<...>` | `<...>` |
| 52 | Infrastructure as Code | `<status>` | `<...>` | `<...>` | `<...>` |
| 53 | Remove Unused Cloud Resources | `<status>` | `<...>` | `<...>` | `<...>` |
| 54 | Disable Legacy Auth | `<status>` | `<...>` | `<...>` | `<...>` |
| 55 | Email Domain Authentication | `<status>` | `<...>` | `<...>` | `<...>` |
| 56 | High Availability | `<status>` | `<...>` | `<...>` | `<...>` |

<!-- Add DB-01..DB-28 rows here only if controls/db/ was assessed in this run; otherwise note that in Coverage. -->

---

<!-- ============================================================
     FINDING BLOCK — one per Partial/Missing/Not-verifiable control.
     If a control is Implemented / Implemented (policy) / N/A, delete
     its block and leave only its Summary row above.
============================================================ -->

## 05 — Remove Unnecessary Fields

**Status:** `<Partial | Missing | Not verifiable>`

**What's missing:** `<what the Verify checklist (v2: verification cases T..) found absent or incomplete>`

**Evidence path(s):** `<path/to/file.ext:line(s)>`

**Evidence grade reached:** `<E1 code | E2 test | E3 run | Not static>` — `<why it didn't reach the next level>`

**Decisions recorded (or `TBD — <owner>`):** `<D1..D6 answers from .dpdp-kit/project-bindings.md, or TBD>`

**Suggested remediation:** `<concrete fix>`

---

## Coverage note
`<which control groups were assessed this run (01–05, 06–12, 13–18, 19–24, 25–32, 33–41, 42–49, 50–56), whether controls/db/ (DB-01..DB-28)
was in scope, and any control skipped with the reason — e.g. "infrastructure-only, not verifiable from code">`

## Sign-off
| Role | Name | Date |
|------|------|------|
| Reviewer | `<...>` | `<...>` |
| Secondary reviewer | `<...>` | `<...>` |
| Remediation owner(s) | `<...>` | `<...>` |
