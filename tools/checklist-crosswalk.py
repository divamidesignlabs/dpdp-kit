#!/usr/bin/env python3
"""Check coverage of skill/master-checklist.md and regenerate its summary and crosswalk.

Fails (exit 1) when an old checklist row, a requirement ID from the reference doc, or a control file is not
covered by any master item, or when a master ID is duplicated.
"""
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MASTER = ROOT / "skill/master-checklist.md"
REFDOC = ROOT / "skill/reference/dpdp-act-and-rules.md"
CONTROLS = ROOT / "skill/controls"
START, END = "<!-- crosswalk:start -->", "<!-- crosswalk:end -->"

# Old client sheet: Application 29 rows, DataBase 28 rows, Infra 38 rows.
LEGACY = [f"A-{i:02d}" for i in range(1, 30)] + [f"D-{i:02d}" for i in range(1, 29)] + [f"I-{i:02d}" for i in range(1, 39)]
ID_RE = re.compile(r"^\| ([A-Z]{3}-\d{2}) \|")


def split(cell):
    return [c.strip() for c in cell.split(",") if c.strip() and c.strip() != "—"]


def main():
    text = MASTER.read_text()
    items = []
    for line in text[: text.index(START)].splitlines():
        if ID_RE.match(line):
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            iid, req, level, source, applies, typ, kit, covers = cols
            items.append(dict(id=iid, level=level, type=typ, kit=split(kit), covers=split(covers)))

    errors = []
    dupes = [i for i, n in Counter(x["id"] for x in items).items() if n > 1]
    if dupes:
        errors.append(f"duplicate IDs: {dupes}")

    doc_ids = sorted(set(re.findall(r"^\| ((?:DATA|CONS|CHILD|SEC|BRCH|RET|RGT|GOV)-\d{2}) \|", REFDOC.read_text(), re.M)))
    controls = sorted(p.name.split("-")[0] for p in CONTROLS.glob("[0-9][0-9]-*.md"))
    controls += sorted("-".join(p.name.split("-")[:2]) for p in (CONTROLS / "db").glob("DB-*.md"))

    by_cover, by_kit = defaultdict(list), defaultdict(list)
    for it in items:
        for c in it["covers"]:
            by_cover[c].append(it["id"])
        for k in it["kit"]:
            by_kit[k].append(it["id"])

    for label, wanted, index in (("old sheet row", LEGACY, by_cover), ("requirement ID", doc_ids, by_cover), ("control file", controls, by_kit)):
        missing = [w for w in wanted if w not in index]
        if missing:
            errors.append(f"{label}s not covered: {missing}")
    unknown = [c for c in by_cover if c not in LEGACY and c not in doc_ids]
    if unknown:
        errors.append(f"unknown Covers values: {unknown}")

    cats = Counter(i["id"][:3] for i in items)
    lv = Counter(i["level"] for i in items)
    ty = Counter(i["type"] for i in items)
    no_kit = [i["id"] for i in items if not i["kit"] and i["type"] != "Org"]

    out = [START, "", "## Summary (generated)", ""]
    out.append(f"{len(items)} items. Level: " + ", ".join(f"{k} {lv[k]}" for k in ("MUST", "SHOULD", "MAY")) + ". Type: " + ", ".join(f"{k} {ty[k]}" for k in ("Code", "Config", "Process", "Org")) + ".")
    out += ["", "| Category | Items |", "|---|---|"] + [f"| {c} | {n} |" for c, n in cats.items()]
    out += ["", f"Product items with no control file yet ({len(no_kit)}): " + ", ".join(no_kit) + "."]
    out += ["", "## Crosswalk (generated)", "", "Where every old checklist row and reference-doc requirement ID went.", ""]
    out += ["| Old row or ID | Master items |", "|---|---|"]
    out += [f"| {w} | {', '.join(by_cover[w])} |" for w in LEGACY + doc_ids]
    out += ["", "| Control file | Master items |", "|---|---|"]
    out += [f"| {k} | {', '.join(by_kit[k])} |" for k in controls]
    out += ["", END]

    s, e = text.index(START), text.index(END) + len(END)
    MASTER.write_text(text[:s] + "\n".join(out) + text[e:])

    if errors:
        print("\n".join(errors))
        return 1
    print(f"OK: {len(items)} items; {len(LEGACY)} old rows, {len(doc_ids)} requirement IDs, {len(controls)} control files all covered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
