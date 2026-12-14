#!/usr/bin/env python3
"""Check every control file against the template, the conventions and the authoring guide.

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
    errs, warns = [], []
    text = path.read_text()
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
        print(f"{status} {f.name} ({len(errs)} errors, {len(warns)} warnings)")
        for e in errs:
            print(f"   ERROR {e}")
        for w in warns:
            print(f"   WARN  {w}")
    print(f"\n{total_err} errors")
    return 1 if total_err else 0


if __name__ == "__main__":
    sys.exit(main())
