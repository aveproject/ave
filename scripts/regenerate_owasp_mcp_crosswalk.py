# What: refreshes the AIVSS and Severity cells of the mapping table in
#       crosswalks/ave-to-owasp-mcp.md from each record's aivss object in
#       records/, in place. With --check, writes nothing and exits 1 if any
#       cell differs from its record.
# Why:  the markdown crosswalks are not covered by validate_crosswalks.py
#       (it reads crosswalks/*.json) or by validate_records.py, so when the
#       schema 2.0.0 re-score (#401) changed every record's aivss_score and
#       aivss_severity, this table kept the pre-2.0.0 values and nothing
#       flagged it (Discussion #453, #488). 56 of 56 rows were stale and 52
#       were in a different band. Regenerating the score cells from the
#       records -- the same source the table's header names for its other
#       columns -- is the fix that keeps it from going stale again.
# How:  parse each data row of the table, load records/<AVE ID>.json, and
#       rewrite only the AIVSS and Severity cells from aivss.aivss_score /
#       aivss.aivss_severity, then recount the rows by severity and rewrite
#       the Count cells of the file's Coverage by severity table to match,
#       so the file cannot disagree with itself. Titles and the Primary/Secondary mapping
#       columns are left exactly as they are: whether those columns should
#       also be regenerated from the records' owasp_mcp field is a separate
#       question, open in Discussion #453. Scores are formatted the way the
#       table already formats them (8, not 8.0; 7.3 stays 7.3).
#
# Usage: python3 scripts/regenerate_owasp_mcp_crosswalk.py [--check]

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "crosswalks" / "ave-to-owasp-mcp.md"
RECORDS = ROOT / "records"


def expected_cells(ave_id):
    record = json.loads((RECORDS / f"{ave_id}.json").read_text())
    aivss = record["aivss"]
    return "%g" % aivss["aivss_score"], aivss["aivss_severity"].upper()


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def main():
    check = "--check" in sys.argv
    lines = TABLE.read_text().splitlines()
    changed = 0
    counts = {name: 0 for name in SEVERITIES}
    out = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("| AVE-"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            score, severity = expected_cells(cells[0])
            if cells[2] != score or cells[3] != severity:
                changed += 1
                cells[2], cells[3] = score, severity
            counts[severity] += 1
            out.append("| " + " | ".join(cells) + " |")
        else:
            out.append(line)
    # Second pass: the Coverage by severity rows are the only rows whose
    # first cell is a severity name; rewrite their Count cells from the
    # rows counted above.
    for i, line in enumerate(out):
        stripped = line.strip()
        if stripped.startswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cells) == 3 and cells[0] in SEVERITIES:
                want = str(counts[cells[0]])
                if cells[2] != want:
                    changed += 1
                    cells[2] = want
                    out[i] = "| " + " | ".join(cells) + " |"
    if check:
        if changed:
            print(f"{changed} row(s) differ from the records")
            return 1
        print("crosswalk scores match the records")
        return 0
    if changed:
        TABLE.write_text("\n".join(out) + "\n")
    print(f"{changed} row(s) updated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
