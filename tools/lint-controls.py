#!/usr/bin/env python3
"""Check every control file against the template, the conventions and the authoring guide.

Two formats are accepted while controls migrate:
  - v1: header lines and bullet sections (controls/_TEMPLATE.md)
  - v2: control card, ID'd requirements and verification table (controls/_TEMPLATE-v2.md),
        detected by a "## 0. Control card" heading

    python3 tools/lint-controls.py            # all controls
    python3 tools/lint-controls.py 05 17      # only these numbers

Exit code 1 if any ERROR. WARN lines are advice.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTROLS = ROOT / "skill" / "controls"
CONVENTIONS = ROOT / "skill" / "reference" / "conventions.md"

MAX_LINES = 140
MAX_LINES_V2 = 280
V2_MARKER = "## 0. Control card"
V2_CARD_FIELDS = ["Control ID", "Format", "Type", "DPDP", "Commencement", "Applies when", "Bindings",
                  "Reference utility", "Related controls"]
# (number, title or None for "any title", required)
V2_SECTIONS = [(0, "Control card", True), (1, "Objective", True), (2, "Scope", True),
               (3, "Legal and standards basis", True), (4, "Decisions required before building", True),
               (5, "Requirements", True), (6, None, False), (7, None, False), (8, "Implementation guidance", True),
               (9, "Verification procedures", True), (10, "Audit evidence", True),
               (11, "Known limitations and decisions for counsel", True)]
LEVELS = {"MUST", "SHOULD", "MAY"}
MAX_DECISIONS = 8
HEADER_FIELDS = ["DPDP", "Type", "Applies when", "Bindings", "Related controls"]
TYPES = {"Feature", "Infra", "Process"}
SECTIONS_FEATURE = ["Requirement", "Decide before building", "Rules", "Implementation steps",
                    "Correct pattern", "Bad pattern", "Verify", "Evidence for audit"]
SECTIONS_OTHER = ["Requirement", "Decide before building", "Rules", "Implementation steps",
                  "Deliverable", "Verify", "Evidence for audit"]
TAG_WORDS = re.compile(r"\b(?:s\.\d|r\.\d|CERT-In|policy|ASVS|NIST|OWASP|RFC|Mozilla|WCAG|CWE|SLSA|CIS|ISO|"
                       r"IRDAI|Aadhaar Act|SPDI|sector rules|see \d\d)")


def trailing_group(line: str) -> str:
    """Return the balanced (...) group that ends the line, nested parentheses allowed, or ''."""
    s = line.rstrip()
    if not s.endswith(")"):
        return ""
    depth = 0
    for i in range(len(s) - 1, -1, -1):
        depth += {")": 1, "(": -1}.get(s[i], 0)
        if depth == 0:
            return s[i:]
    return ""


def has_source_tag(line: str) -> bool:
    return bool(TAG_WORDS.search(trailing_group(line)))


# Leftovers from the source research or the first client; none belong in a generic kit.
BANNED = [
    (r"\b[RJ]-\d+\b", "research ID (R-/J-)"),
    (r"\bAL-[A-Z0-9-]+", "research ID (AL-)"),
    (r"\bDP-\d\d\b", "research decision ID (DP-)"),
    (r"TO VERIFY", "'TO VERIFY' marker; cite the law or make it a TBD decision"),
    (r"research", "reference to the research process"),
    (r"security-(?:rules|kit)|sca-dependencies", "reference to another kit"),
    (r"\bIIRM\b|Leela|FlyingDuck|DPDP_[A-Za-z_]+\.csv|AUTO-LOGOUT-STANDARD", "client- or project-specific reference"),
    (r"\bTask \d+|\bStage \d", "build-process reference"),
    (r"\bNN\b", "NN placeholder"),
    (r"\b(?:law|rule|section|act)s? (?:was |were |is |are )?not (?:yet )?(?:opened|read)\b|\bunread\b", "'law not read' banner; the law digest is in reference/dpdp-law.md"),
]


def retired_bindings() -> set[str]:
    text = CONVENTIONS.read_text()
    m = re.search(r"Retired names \(do not use\):(.*?)\n\n", text, re.S)
    return set(re.findall(r"`([A-Za-z]+)`", m.group(1))) if m else set()


def closed_lists() -> tuple[set[str], set[str]]:
    text = CONVENTIONS.read_text()
    m = re.search(r"\*\*Event types(.*?)Failures use", text, re.S)
    events = set(re.findall(r"`([a-z]+(?:\.[a-z]+)+)`", m.group(1))) if m else set()
    return events, {"user", "staff", "service", "system"}


def header(text: str, field: str) -> str | None:
    m = re.search(rf"^\*\*{re.escape(field)}:\*\*(.*)$", text, re.M)
    return m.group(1).strip() if m else None


def sections(text: str) -> list[str]:
    return re.findall(r"^## (.+?)\s*$", text, re.M)


def section_body(text: str, name: str) -> str:
    m = re.search(rf"^## {re.escape(name)}\s*$(.*?)(?=^## |\Z)", text, re.M | re.S)
    return m.group(1) if m else ""


def lint(path: Path, existing: set[str], retired: set[str], events: set[str], actors: set[str]) -> tuple[list[str], list[str]]:
    text = path.read_text()
    if V2_MARKER in text:
        return lint_v2(path, text, existing, retired, events, actors)
    errs, warns = [], []
    lines = text.splitlines()
    num = path.name[:2]

    m = re.match(r"# Control (\d\d): .+ \(.+\)\s*$", lines[0])
    if not m:
        errs.append("title must be '# Control NN: Name (plain meaning)'")
    elif m.group(1) != num:
        errs.append(f"title number {m.group(1)} does not match file name")

    for f in HEADER_FIELDS:
        if header(text, f) is None:
            errs.append(f"missing header **{f}:**")
    typ = (header(text, "Type") or "").split()[0:1]
    typ = typ[0] if typ else ""
    if typ not in TYPES:
        errs.append(f"Type must be one of {sorted(TYPES)}, got '{header(text, 'Type')}'")

    expected = SECTIONS_FEATURE if typ == "Feature" else SECTIONS_OTHER
    got = sections(text)
    if got != expected:
        errs.append(f"sections {got} != expected {expected}")

    for i, line in enumerate(lines, 1):
        for pat, why in BANNED:
            if re.search(pat, line, re.I if pat == "research" else 0):
                errs.append(f"line {i}: {why}: {line.strip()[:90]}")

    related = header(text, "Related controls") or ""
    for ref in re.findall(r"\b(\d\d)\b", related):
        if ref not in existing:
            errs.append(f"Related controls references {ref}, which does not exist")
        if ref == num:
            errs.append("Related controls references itself")

    binding_line = header(text, "Bindings") or ""
    declared = re.findall(r"`([A-Za-z][A-Za-z0-9]*)`", re.sub(r"\(.*?\)", "", binding_line))
    if not declared:
        errs.append("no bindings declared on the **Bindings:** line")
    rest = text.split("**Related controls:**", 1)[-1]
    for b in declared:
        if b in retired:
            errs.append(f"retired binding name `{b}` (see reference/conventions.md)")
        if not re.search(rf"\b{b}\b", rest):
            warns.append(f"binding `{b}` declared but never used in the body")
    for b in sorted(retired):
        if re.search(rf"`{b}`|\b{b}\.", rest):
            errs.append(f"body uses retired binding name `{b}`")

    for ev in re.findall(r"eventType\s*(?:[:=]=?=?|===)\s*[\"'`]([a-z][a-z.]+)[\"'`]", text):
        if events and ev not in events:
            errs.append(f"eventType '{ev}' is not in the closed list in conventions.md")
    for dyn in re.findall(r"eventType\s*[:=]+\s*(`[^`]*\$\{[^`]*`)", text):
        errs.append(f"eventType built at runtime ({dyn}); use a literal from the closed list")
    for at in re.findall(r"actorType\s*(?:[:=]=?=?|===)\s*[\"'`]([a-z_]+)[\"'`]", text):
        if at not in actors:
            errs.append(f"actorType '{at}' is not one of {sorted(actors)}")

    decisions = re.findall(r"^- \*\*D\d+ ", section_body(text, "Decide before building"), re.M)
    if len(decisions) > MAX_DECISIONS:
        warns.append(f"{len(decisions)} decisions (max {MAX_DECISIONS})")
    for d in re.findall(r"^- \*\*D\d+.*$", section_body(text, "Decide before building"), re.M):
        if "Default" not in d:
            errs.append(f"decision without a Default: {d[:70]}")

    rules = [l for l in section_body(text, "Rules").splitlines() if l.startswith("- ")]
    if not rules:
        errs.append("no Rules")
    for r in rules:
        if not has_source_tag(r):
            errs.append(f"rule without a source tag: {r[:80]}")

    checks = re.findall(r"^- \[ \]", section_body(text, "Verify"), re.M)
    if len(checks) < len(rules) * 0.6:
        warns.append(f"Verify has {len(checks)} checks for {len(rules)} rules")

    if typ == "Feature" and "Illustrative TypeScript" not in section_body(text, "Correct pattern"):
        warns.append("Correct pattern lacks the 'Illustrative TypeScript' comment")
    if "BAD:" not in section_body(text, "Bad pattern") and typ == "Feature":
        errs.append("Bad pattern has no 'BAD:' comment")

    if len(lines) > MAX_LINES:
        warns.append(f"{len(lines)} lines (target <= {MAX_LINES})")
    return errs, warns


def card(text: str, field: str) -> str | None:
    """Value of a row in the v2 control card table."""
    body = section_body_v2(text, 0)
    m = re.search(rf"^\| {re.escape(field)} \| (.*?) \|\s*$", body, re.M)
    return m.group(1).strip() if m else None


def section_body_v2(text: str, number: int) -> str:
    m = re.search(rf"^## {number}\. .*?$(.*?)(?=^## \d+\. |\Z)", text, re.M | re.S)
    return m.group(1) if m else ""


def table_rows(body: str, id_pattern: str) -> list[list[str]]:
    """Cells of every table row whose first cell matches id_pattern."""
    rows = []
    for line in body.splitlines():
        if re.match(rf"^\| {id_pattern} \|", line):
            rows.append([c.strip() for c in line.strip().strip("|").split("|")])
    return rows


def lint_v2(path: Path, text: str, existing: set[str], retired: set[str], events: set[str],
            actors: set[str]) -> tuple[list[str], list[str]]:
    errs, warns = [], []
    lines = text.splitlines()
    num = path.name[:2]

    m = re.match(r"# Control (\d\d): .+ \(.+\)\s*$", lines[0])
    if not m:
        errs.append("title must be '# Control NN: Name (plain meaning)'")
    elif m.group(1) != num:
        errs.append(f"title number {m.group(1)} does not match file name")

    for f in V2_CARD_FIELDS:
        if card(text, f) is None:
            errs.append(f"control card has no '{f}' row")
    if (card(text, "Control ID") or num) != num:
        errs.append(f"control card ID {card(text, 'Control ID')} does not match file name")
    typ = (card(text, "Type") or "").split()[0:1]
    typ = typ[0] if typ else ""
    if typ not in TYPES:
        errs.append(f"Type must be one of {sorted(TYPES)}, got '{card(text, 'Type')}'")

    got = [(int(n), t.strip()) for n, t in re.findall(r"^## (\d+)\. (.+?)\s*$", text, re.M)]
    if [n for n, _ in got] != sorted(n for n, _ in got):
        errs.append(f"sections out of order: {[n for n, _ in got]}")
    titles = dict(got)
    for n, title, required in V2_SECTIONS:
        if n not in titles:
            if required:
                errs.append(f"missing section '## {n}. {title}'")
        elif title and titles[n] != title:
            errs.append(f"section {n} must be titled '{title}', got '{titles[n]}'")
    extra = set(titles) - {n for n, _, _ in V2_SECTIONS}
    if extra:
        errs.append(f"unexpected sections {sorted(extra)}")

    for i, line in enumerate(lines, 1):
        for pat, why in BANNED:
            if re.search(pat, line, re.I if pat == "research" else 0):
                errs.append(f"line {i}: {why}: {line.strip()[:90]}")

    related = card(text, "Related controls") or ""
    for ref in re.findall(r"\b(\d\d)\b", related):
        if ref not in existing:
            errs.append(f"Related controls references {ref}, which does not exist")
        if ref == num:
            errs.append("Related controls references itself")

    declared = re.findall(r"`([A-Za-z][A-Za-z0-9]*)`", re.sub(r"\(.*?\)", "", card(text, "Bindings") or ""))
    if not declared:
        errs.append("no bindings declared in the control card")
    rest = text.split(V2_MARKER, 1)[-1]
    rest = rest.split("| Bindings |", 1)[-1].split("\n", 1)[-1]
    for b in declared:
        if b in retired:
            errs.append(f"retired binding name `{b}` (see reference/conventions.md)")
        if not re.search(rf"\b{b}\b", rest):
            warns.append(f"binding `{b}` declared but never used in the body")
    for b in sorted(retired):
        if re.search(rf"`{b}`|\b{b}\.", rest):
            errs.append(f"body uses retired binding name `{b}`")

    utility = card(text, "Reference utility") or ""
    um = re.search(r"`\.\./utilities/([a-z0-9-]+)/?`", utility)
    if um:
        udir = CONTROLS.parent / "utilities" / um.group(1)
        if not (udir / "README.md").is_file():
            errs.append(f"reference utility {um.group(1)}/ has no README.md")
        if not list((udir / "test").glob("*.test.js")) if (udir / "test").is_dir() else True:
            errs.append(f"reference utility {um.group(1)}/ has no tests in test/*.test.js")
    elif utility.lower() != "none":
        errs.append("Reference utility must be `../utilities/<subject>/` or 'none'")

    for ev in re.findall(r"eventType\s*(?:[:=]=?=?|===)\s*[\"'`]([a-z][a-z.]+)[\"'`]", text):
        if events and ev not in events:
            errs.append(f"eventType '{ev}' is not in the closed list in conventions.md")
    for at in re.findall(r"actorType\s*(?:[:=]=?=?|===)\s*[\"'`]([a-z_]+)[\"'`]", text):
        if at not in actors:
            errs.append(f"actorType '{at}' is not one of {sorted(actors)}")

    basis_refs = {r[0] for r in table_rows(section_body_v2(text, 3), r"[LSGP]\d+")}
    if not basis_refs:
        errs.append("section 3 has no basis rows (L1, S1, P1 ...)")

    decisions = table_rows(section_body_v2(text, 4), r"D\d+")
    if len(decisions) > MAX_DECISIONS:
        warns.append(f"{len(decisions)} decisions (max {MAX_DECISIONS})")
    for d in decisions:
        if len(d) < 5 or not d[3]:
            errs.append(f"decision {d[0]} needs Question | Options | Default and reason | Decided by")

    reqs = table_rows(section_body_v2(text, 5), r"R\d\d")
    tests = table_rows(section_body_v2(text, 9), r"T\d\d")
    if not reqs:
        errs.append("no requirements (R01 ...) in section 5")
    if not tests:
        errs.append("no verification cases (T01 ...) in section 9")
    test_ids = {t[0] for t in tests}
    covered = {}
    for t in tests:
        for r in re.findall(r"R\d\d", t[1] if len(t) > 1 else ""):
            covered.setdefault(r, set()).add(t[0])
    req_ids = set()
    for r in reqs:
        rid = r[0]
        if rid in req_ids:
            errs.append(f"duplicate requirement {rid}")
        req_ids.add(rid)
        if len(r) < 5:
            errs.append(f"{rid}: needs Requirement | Level | Basis | Verified by")
            continue
        if r[2] not in LEVELS:
            errs.append(f"{rid}: level must be MUST, SHOULD or MAY, got '{r[2]}'")
        refs = re.findall(r"\b[LSGP]\d+\b", r[3])
        if not refs:
            errs.append(f"{rid}: basis must cite a section 3 ref (L1, S1, P1 ...)")
        for ref in refs:
            if ref not in basis_refs:
                errs.append(f"{rid}: basis {ref} is not defined in section 3")
        for tid in re.findall(r"T\d\d", r[4]):
            if tid not in test_ids:
                errs.append(f"{rid}: verified by {tid}, which is not in section 9")
            elif rid not in {x for x in re.findall(r"R\d\d", next(t[1] for t in tests if t[0] == tid))}:
                errs.append(f"{rid}: verified by {tid}, but {tid} does not list {rid} in Covers")
        if rid not in covered:
            errs.append(f"{rid}: no verification case covers it")
    for r, ts in covered.items():
        if r not in req_ids:
            errs.append(f"{', '.join(sorted(ts))}: covers {r}, which is not a requirement")
    for t in tests:
        if len(t) < 5 or not t[2] or not t[3]:
            errs.append(f"{t[0]}: needs Covers | Procedure | Expected result | Method")

    if typ == "Feature" and "BAD:" not in section_body_v2(text, 8):
        errs.append("section 8.3 Anti-patterns has no 'BAD:' marker")

    if len(lines) > MAX_LINES_V2:
        warns.append(f"{len(lines)} lines (target <= {MAX_LINES_V2})")
    return errs, warns


def main() -> int:
    files = sorted(CONTROLS.glob("[0-9][0-9]-*.md"))
    existing = {f.name[:2] for f in files}
    only = set(sys.argv[1:])
    retired = retired_bindings()
    events, actors = closed_lists()
    total_err = 0
    for f in files:
        if only and f.name[:2] not in only:
            continue
        errs, warns = lint(f, existing, retired, events, actors)
        total_err += len(errs)
        status = "OK  " if not errs else "FAIL"
        fmt = "v2" if V2_MARKER in f.read_text() else "v1"
        print(f"{status} {f.name} [{fmt}] ({len(errs)} errors, {len(warns)} warnings)")
        for e in errs:
            print(f"   ERROR {e}")
        for w in warns:
            print(f"   WARN  {w}")
    print(f"\n{total_err} errors")
    return 1 if total_err else 0


if __name__ == "__main__":
    sys.exit(main())
