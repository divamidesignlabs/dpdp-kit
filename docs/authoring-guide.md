# Authoring guide for control files

Read this before you write or change a file in `skill/controls/`. Also read:
- `skill/controls/_TEMPLATE-v2.md` for the structure of new and converted controls (worked example:
  `02-capture-consent.md`); `skill/controls/_TEMPLATE.md` for controls not yet converted (v1);
- `skill/reference/dpdp-law.md` for the law;
- `skill/reference/conventions.md` for owners, shared binding names and default values.

Run `python3 tools/lint-controls.py` before you commit. It must pass with no errors.

## Purpose

The kit is installed into **any** project, on any stack and in any domain. A control file must be correct and usable
by Claude in a project it has never seen. So:

1. **Generic only.** No client, project, product, person or team names. Do not mention client files (CSVs, SOPs),
   build-process artefacts ("stage 2", "task 15", "research notes") or tools only one client uses. A domain example
   is fine if it is clearly an example ("for example an insurer").
2. **Self-contained.** Cite the Act and the Rules, plus named public standards. Never point at a file that is not in
   this kit. Never point at another kit or skill.
3. **Law vs policy is always visible.** Every Rule ends with a source tag (see conventions). Never present a policy
   value, a standard or CERT-In as DPDP. Legal values the law does not set (retention ceilings, response periods,
   purposes, lawful ground) are decisions with `TBD — owner`.
4. **One owner.** If conventions names another control as owner of a topic or a number, write "see NN" and do not
   restate it. Never contradict an owner.
5. **Shared names.** Use the shared binding names from conventions exactly. Every binding in the header is used in
   the steps or the pattern, and no step uses a binding that the header does not declare.

## Size and shape

- At most about 130 lines. Cut text about the research process, notes on which edition of a source was read, and
  decisions that are not real team choices.
- **Decisions:** at most 8. Each one is a real choice a team makes and has a default with a reason.
- **Rules:** each is testable and has a source tag. Group them under short bold labels if there are more than 12.
- **Verify:** every Rule has at least one checkbox. Checks are concrete (a request, an expected response, a grep, a
  query).
- **Patterns:** illustrative TypeScript, at most 30 lines each. They must be correct: no undefined variables, and
  they use the declared bindings. The bad pattern shows the real-world mistake, marked with a `BAD:` comment.
- **Applies when:** "Always", or a condition such that a project can honestly mark the control N/A in Assess mode.

## Legal points every author must get right

- **r.8(3)** keeps personal data, traffic data and processing logs for **at least one year from processing**, even
  after account deletion, and at processors too. Erasure (s.8(7), s.12(3)) waits for that minimum. During the wait,
  the data is restricted to the r.8(3) purposes. Owner: 17 for personal data, 15 for logs.
- **CERT-In 180 days in India** is not DPDP. Tag it `(CERT-In)`. Owner: 15.
- **DPDP has no general localisation duty** (s.16). Only a Significant Data Fiduciary may have one (r.13(4)).
- **r.3, r.9 and r.14 are in force from May 2027, r.4 from Nov 2026.** Build to them now. Do not call them "unread" or
  "to verify".
- **No statutory reply period** exists for access, correction or erasure requests. Only grievances have one (≤ 90
  days published, r.14(3)).
- **s.14 nomination** applies on death or incapacity, not as a general power to act on someone's behalf.

## Format v2

New controls use `skill/controls/_TEMPLATE-v2.md`. Existing controls move to it one at a time (see "Converting a
control" below). The linter detects v2 by the `## 0. Control card` heading and applies these checks:

- **Control card:** rows `Control ID`, `Format`, `Type`, `DPDP`, `Commencement`, `Applies when`, `Bindings`,
  `Reference utility` and `Related controls` are present; the ID matches the file name.
- **Sections:** `0`–`11` in order with the template's titles. Sections 6 and 7 are optional and their titles are
  free (record specification, configuration baseline, lifecycle, flow).
- **Traceability:** every requirement `R..` cites a basis ref defined in section 3 and lists the `T..` cases that
  prove it; every one of those cases lists the requirement under "Covers"; every requirement is covered; no case
  covers a requirement that does not exist.
- **Decisions:** at most 8, each with options, a default with a reason, and who decides.
- **Anti-patterns:** a Feature control's section 8.3 table carries the `BAD:` marker.
- **Reference utility:** `../utilities/<subject>/` must exist with a `README.md` and `test/*.test.js`.
- The v1 rules on banned text, bindings, event types and actor types apply unchanged.

Size: about 280 lines at most. The extra length buys IDs and tables, not more prose: keep each cell to one statement.

What v2 adds over v1, and why:

| v2 part | Why |
|---|---|
| Control card | Owner, commencement and utility are visible at a glance; tools read one table |
| Basis refs (L1, S1, P1) | Each requirement points at its source once, instead of repeating citations |
| Requirement IDs with level and "Verified by" | An assessment can report each duty as Met / Partly met / Not met |
| Verification cases with exact procedure and expected result | A test cannot pass without proving the duty |
| Decision owner column | The person who must answer is named by role |
| Record specification and lifecycle | The data and its states are reviewed once, not inferred from code |

## Reference utilities

A control whose rules are easy to get subtly wrong (tamper evidence, transactions, server-side trust) ships a
utility in `skill/utilities/<subject>/`. Follow the nine rules in `skill/utilities/README.md`. In short: plain
JavaScript, no dependencies, bindings injected by their conventions names, storage through an adapter with a
contract test, schemas that enforce the database rules themselves, and tests named by T-ID that fail when the rule
is broken.

Before committing a utility, break each rule it enforces once (skip a check, drop a transaction, trust a client
value) and confirm a test goes red. A test that cannot fail is worse than none.

Run all utility tests:

```bash
for d in skill/utilities/*/; do (cd "$d" && npm test) || exit 1; done
```

## Converting a control to v2

1. Copy `_TEMPLATE-v2.md` beside the control and move the content across. Keep every duty and every source tag;
   v2 changes the layout, not the law.
2. Each v1 Rule becomes one requirement row; its source tag becomes a basis ref in section 3.
3. Each v1 Verify checkbox becomes a verification case with an exact procedure and expected result. Split a box
   that checks two things.
4. Each v1 decision becomes a table row; add who decides.
5. Decide whether the control needs a utility. Add one when the correct code is non-obvious and the same in every
   project; skip it for Process and most Infra controls, whose deliverable is a document or configuration.
6. Run `python3 tools/lint-controls.py NN` and `python3 tools/gen-bindings-template.py`, and commit the regenerated
   `templates/project-bindings.md` with the control.
7. Update the control's row in the `skill/SKILL.md` index if it now has a utility.

