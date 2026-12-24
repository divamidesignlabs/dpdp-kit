# Control NN: <Control name> (<one-phrase plain meaning>)

<!-- Format v2. Every requirement has an ID, a source and a test; every test names the requirements it proves.
     Worked example: 02-capture-consent.md. Authoring rules: docs/authoring-guide.md, "Format v2".
     Delete every comment before committing. -->

## 0. Control card

| Field | Value |
|---|---|
| Control ID | NN |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature / Infra / Process |
| Category | <short category, e.g. "Lawful basis, consent"> |
| DPDP | <Act s.N(x); Rules r.N(x). Official text only, see `../reference/dpdp-law.md`> |
| Also | <other law or named standard, labelled. Delete the row if none> |
| Commencement | <when the cited provisions apply, from `../reference/dpdp-law.md`> |
| Applies when | <"Always", or the condition a project can honestly mark N/A> |
| Not applicable when | <the opposite condition and where the decision is recorded> |
| Owner (control) | <role, never a person's name> |
| Owner (implementation) | <role> |
| Bindings | `<bindingName>`, ... (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/<subject>/`, or "none" |
| Related controls | <NN Name, NN Name> |

## 1. Objective

<One or two sentences: the outcome that must be true for a user or an auditor, with the section it comes from.>

## 2. Scope

**In scope:** <every place this control applies>

**Owned elsewhere:** <topic (see NN)>

## 3. Legal and standards basis

<!-- L = law or rule, S = named standard, G = guidance, P = policy. Requirements cite these refs in "Basis". -->

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | <s.N(x)> | <what it requires> | Law |
| S1 | <standard and clause> | <what it requires> | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | <question> | <a> / <b> | <a>, because <reason>. Legal values: `TBD — <owner>` | <role> |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

<!-- Group into ### 5.1, 5.2 ... with short headings when there are more than 12 requirements. -->

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | <one testable statement> | MUST | L1 | T01 |

## 6. <Record specification / Configuration baseline / Document skeleton>

<!-- Feature: the data the control stores, field by field (Field | Required | Set by | Notes).
     Infra: the configuration baseline (Setting | Required value | Where).
     Process: the document skeleton with headings.
     Delete the section if the control stores nothing and produces nothing. -->

## 7. <Lifecycle / Flow>

<!-- A state or sequence diagram in a ```mermaid block, when the control has states or steps. Otherwise delete. -->

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report what exists. Resolve the bindings and ask the decisions.
2. <Ordered steps. Each names the binding it uses or the file it creates.>
3. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

<!-- Feature: at most 30 lines. If there is a reference utility, show how to wire it and point to it.
     Infra or Process: the minimal working deliverable (CI job, config, document skeleton). -->

```js
// Illustrative: <what this shows>.
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| <the real-world mistake> | <why> | R01 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01 | <exact steps> | <exact result> | T, unit / end to end / rendered UI / database; E; I |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| <artefact an auditor can be handed> | <file, CI run, record> | <period> |

## 11. Known limitations and decisions for counsel

1. <open legal value or limitation, with the decision it depends on>
