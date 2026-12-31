import json

from scripts import check_atlas_ids as check

KNOWN = {"AML.T0115.002", "AML.T0081", "AML.TA0007"}


def test_current_ids_pass():
    record = {"mitre_atlas": ["AML.T0115.002", "AML.T0081"]}
    assert check.unknown_ids(record, KNOWN) == []


def test_retired_id_in_mitre_atlas_fails():
    """Mutation check: AML.T0104 was renumbered in ATLAS 2026.07 (#510)."""
    record = {"mitre_atlas": ["AML.T0104"]}
    assert check.unknown_ids(record, KNOWN) == ["AML.T0104"]


def test_retired_id_in_reference_link_fails():
    record = {
        "mitre_atlas": ["AML.T0115.002"],
        "references": [{"tag": "MITRE ATLAS", "text": "ATLAS",
                        "url": "https://atlas.mitre.org/techniques/AML.T0104"}],
    }
    assert check.unknown_ids(record, KNOWN) == ["AML.T0104"]


def test_record_without_atlas_ids_passes():
    assert check.unknown_ids({"references": [{"text": "CVE-2026-1", "url": "https://nvd.nist.gov"}]}, KNOWN) == []


def test_pin_carries_its_release_and_commit():
    pin = check.load_pin()
    assert pin["framework"] == "MITRE ATLAS"
    assert len(pin["commit"]) == 40
    assert pin["read_date"]
    assert "AML.T0104" not in pin["ids"]


def test_every_record_cites_only_pinned_ids():
    pin = check.load_pin()
    bad = {}
    for path in sorted(check.RECORDS_DIR.glob("AVE-*.json")):
        record = json.loads(path.read_text(encoding="utf-8"))
        missing = check.unknown_ids(record, pin["ids"])
        if missing:
            bad[record["ave_id"]] = missing
    assert bad == {}, f"records cite ATLAS IDs not in ATLAS {pin['version']}: {bad}"
