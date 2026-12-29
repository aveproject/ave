# What: fails when a record cites a MITRE ATLAS ID that is not in the
#       pinned ATLAS release (references/mitre-atlas-ids.json). It reads the
#       mitre_atlas array and any AML.* ID in a references entry's text or
#       url.
# Why:  ATLAS renumbers techniques between monthly releases. AML.T0104
#       became AML.T0115.002 in ATLAS 2026.07, and AVE-2026-00055 kept the
#       old ID until #510, with nothing to flag it. The schema pattern only
#       checks the ID's shape, not that the ID exists.
# How:  compares each cited ID with the ID set stored in the pin file, which
#       records the release version and atlas-data commit it was built
#       from. CI needs no network. To move the pin to a new release,
#       download dist/v6/ATLAS-YYYY.MM.yaml from mitre-atlas/atlas-data and
#       run this script with --refresh (needs PyYAML).

import argparse
import json
import re
import sys
from pathlib import Path

RECORDS_DIR = Path("records")
PIN_PATH = Path("references/mitre-atlas-ids.json")
ATLAS_ID_RE = re.compile(r"AML\.(?:TA|T|M)\d{4}(?:\.\d{3})?")


# What: loads the pinned ATLAS ID set and its release metadata.
# Why:  the check must be reproducible offline and say which release it
#       judged against.
# How:  reads the JSON pin; the ID set is techniques, tactics and mitigations.
def load_pin(path: Path = PIN_PATH) -> dict:
    pin = json.loads(Path(path).read_text(encoding="utf-8"))
    pin["ids"] = set(pin["techniques"]) | set(pin["tactics"]) | set(pin["mitigations"])
    return pin


# What: every ATLAS ID a record cites.
# Why:  a retired ID can sit in mitre_atlas, in a reference link, or both.
# How:  mitre_atlas values plus any AML.* match in references text and url.
def cited_ids(record: dict) -> set:
    ids = {v for v in record.get("mitre_atlas") or [] if isinstance(v, str)}
    for ref in record.get("references") or []:
        if isinstance(ref, dict):
            for key in ("text", "url"):
                ids.update(ATLAS_ID_RE.findall(str(ref.get(key, ""))))
    return ids


# What: the cited IDs that the pinned release does not contain.
# Why:  these are retired, renumbered or mistyped IDs.
# How:  set difference, sorted for stable output.
def unknown_ids(record: dict, known: set) -> list:
    return sorted(cited_ids(record) - known)


# What: rebuilds the pin file from a downloaded ATLAS v6 release YAML.
# Why:  moving to a new ATLAS release should be one command, not hand edits.
# How:  reads the techniques/tactics/mitigations maps of a format 6.x file.
def refresh(atlas_yaml: Path, commit: str, read_date: str, out: Path = PIN_PATH) -> dict:
    import yaml  # only needed here; the check itself is stdlib-only

    data = yaml.safe_load(Path(atlas_yaml).read_text(encoding="utf-8"))
    if not str(data.get("format-version", "")).startswith("6."):
        raise SystemExit(f"{atlas_yaml}: expected ATLAS format-version 6.x")
    version = str(data["collection"]["version"])
    pin = {
        "framework": "MITRE ATLAS",
        "version": version,
        "format_version": str(data["format-version"]),
        "commit": commit,
        "source_url": "https://raw.githubusercontent.com/mitre-atlas/atlas-data/"
        f"{commit}/dist/v6/ATLAS-{version}.yaml",
        "read_date": read_date,
        "techniques": sorted(data["techniques"]),
        "tactics": sorted(data["tactics"]),
        "mitigations": sorted(data.get("mitigations") or {}),
    }
    Path(out).write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")
    return pin


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail when a record cites a MITRE ATLAS ID that is not in the pinned release."
    )
    parser.add_argument("--pin", type=Path, default=PIN_PATH, help="pinned ATLAS ID file")
    parser.add_argument("--only", metavar="AVE_ID", action="append", help="check only the named record(s)")
    parser.add_argument(
        "--refresh", metavar="ATLAS_YAML", type=Path,
        help="rebuild the pin from a downloaded dist/v6/ATLAS-YYYY.MM.yaml (needs --commit and --read-date)",
    )
    parser.add_argument("--commit", help="40-character atlas-data commit the YAML came from (with --refresh)")
    parser.add_argument("--read-date", help="YYYY-MM-DD (with --refresh)")
    args = parser.parse_args(argv)

    if args.refresh:
        if not (args.commit and re.fullmatch(r"[0-9a-f]{40}", args.commit) and args.read_date):
            parser.error("--refresh needs --commit <40-char sha> and --read-date YYYY-MM-DD")
        pin = refresh(args.refresh, args.commit, args.read_date, args.pin)
        print(f"Wrote {args.pin}: ATLAS {pin['version']}, {len(pin['techniques'])} techniques")
        return 0

    pin = load_pin(args.pin)
    findings = {}
    checked = 0
    for path in sorted(RECORDS_DIR.glob("AVE-*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        rid = record.get("ave_id", path.stem)
        if args.only and rid not in args.only:
            continue
        checked += 1
        missing = unknown_ids(record, pin["ids"])
        if missing:
            findings[rid] = missing

    if findings:
        detail = "; ".join(f"{rid} ({', '.join(ids)})" for rid, ids in findings.items())
        print(f"FAIL: {len(findings)} of {checked} record(s) cite ATLAS IDs not in ATLAS "
              f"{pin['version']}: {detail}. Check the ATLAS changelog for the current ID.")
        return 1
    print(f"All {checked} checked record(s) cite only ATLAS IDs present in ATLAS {pin['version']}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
