#!/usr/bin/env python3
"""Regenerate templates/project-bindings.md from the **Bindings:** line of every control file.

Run after adding or editing a control:  python3 tools/gen-bindings-template.py
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTROLS = ROOT / "skill" / "controls"
OUT = ROOT / "templates" / "project-bindings.md"
CONVENTIONS = ROOT / "skill" / "reference" / "conventions.md"

HEADER = """# Project Bindings — <project name>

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

"""


def card_row(text: str, field: str) -> str | None:
    """Value of a row in a v2 control card ("| Field | value |")."""
    m = re.search(rf"^\| {re.escape(field)} \| (.*?) \|\s*$", text, re.M)
    return m.group(1).strip() if m else None


def bindings_of(text: str) -> list[str]:
    v2 = card_row(text, "Bindings")
    if v2 is not None:
        names = re.findall(r"`([A-Za-z][A-Za-z0-9]*)`", re.sub(r"\(.*?\)", "", v2))
        return list(dict.fromkeys(names))
    m = re.search(r"^\*\*Bindings:\*\*(.*)$", text, re.M)
    if not m:
        return []
    line = m.group(1)
    names = re.findall(r"`([A-Za-z][A-Za-z0-9]*)`", re.sub(r"\(.*?\)", "", line))
    if not names:  # bullet-list form under the Bindings line
        tail = text[m.end():].split("\n\n", 1)[0]
        names = re.findall(r"^- `([A-Za-z][A-Za-z0-9]*)`", tail, re.M)
    seen = []
    for n in names:
        if n not in seen:
            seen.append(n)
    return seen


def shared_bindings() -> list[str]:
    text = CONVENTIONS.read_text()
    section = text.split("## Shared binding names", 1)[1].split("\n## ", 1)[0]
    names = []
    for row in re.findall(r"^\| (`[^|]+`) \|", section, re.M):
        names += re.findall(r"`([A-Za-z][A-Za-z0-9]*)`", row)
    return names


def main() -> None:
    shared = shared_bindings()
    files = sorted(CONTROLS.glob("[0-9][0-9]-*.md"))
    used = {b for f in files for b in bindings_of(f.read_text())}
    parts = [HEADER, "## Shared bindings\n\n| Binding | Use in this repo |\n|---|---|\n"]
    for b in shared:
        if b in used:
            parts.append(f"| `{b}` | |\n")
    parts.append("\n")
    for f in files:
        text = f.read_text()
        title = re.match(r"# Control (\d+): ([^(\n]+)", text)
        num, name = title.group(1), title.group(2).strip()
        applies_v2 = card_row(text, "Applies when")
        applies = re.search(r"^\*\*Applies when:\*\*\s*(.*)$", text, re.M)
        if applies_v2 is not None:
            applies = re.match(r"(.*)", applies_v2)
        parts.append(f"## {num} {name}\n\n")
        if applies and applies.group(1).strip().lower() != "always":
            parts.append(f"Applies when: {applies.group(1).strip()}\n\n")
        parts.append("Status: <Implemented | Partial | Missing | Not verifiable | N/A — reason>\n\n")
        parts.append("Evidence: \n\n")
        own = [b for b in bindings_of(text) if b not in shared]
        shared_here = [b for b in bindings_of(text) if b in shared]
        if shared_here:
            parts.append("Shared: " + ", ".join(f"`{b}`" for b in shared_here) + "\n\n")
        if own:
            parts.append("| Binding | Use in this repo |\n|---|---|\n")
            for b in own:
                parts.append(f"| `{b}` | |\n")
        decisions = re.findall(r"^- \*\*(D\d+) ([^*]+)\*\*", text, re.M)
        if not decisions:  # v2: decisions table "| D1 | Question | ..."
            decisions = re.findall(r"^\| (D\d+) \| ([^|]+?) \|", text, re.M)
        parts.append("\nDecisions:\n")
        for d, topic in decisions:
            parts.append(f"- {d} {topic.strip()}: \n")
        parts.append("\nGaps:\n\n")
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text("".join(parts).rstrip() + "\n")
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
