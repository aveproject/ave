#!/usr/bin/env python3
# What: finds the AVE ids in a tool's output (`extract`), and judges that output against
#       docs/specs/ave-in-sarif.md and a catalog file the caller supplies (`check`).
# Why:  the spec and the implementer guide say how a tool reports AVE findings, and nothing
#       checked it, so a tool could claim to emit AVE ids and nobody could find out whether
#       it did. Extraction and conformance are separate jobs on purpose: extraction is
#       tolerant, so any tool's output can be scored whatever shape it is in, and records how
#       each id was found; conformance is strict, so a tool author learns exactly what the
#       spec asks for that the output lacks. Conformance is not detection quality.
# How:  standard library only, and nothing is fetched: the catalog is a file (a catalog
#       release's ave-records.json, or dist/ave-records-latest.json) and its manifest is
#       read from beside it when there is one.
#         python scripts/ave_conformance.py extract <output-file>
#         python scripts/ave_conformance.py check <output-file> [--catalog <records.json>] [--strict] [--require-ids] [--require-target]
#       `check` prints a JSON report on stdout and a one-line summary on stderr. Exit status:
#       0 pass (or warnings), 1 warnings with --strict, 2 any error, or input it cannot read. A result that names no
#       AVE class is a warning, because a tool may report findings outside AVE in the same file; --require-ids makes it an error.
#       The scan time and the target digest (run and artifact properties in docs/specs/ave-in-sarif.md) are judged only when
#       present (a digest only on an artifact that declares an ave_digest_* property; an end time before the start is a
#       warning); --require-target makes a missing or undeclared digest an error on a result whose class is an MCP server (the
#       artifact it points at must carry a valid sha-256 or sha3-256 and declare ave_digest_scope and ave_digest_canonicalization; SARIF only).
#       Per-tool digests (ave_digest_scope tool, tool-set and server-instructions), the access context they were read under (ave_access_context), the
#       tool a digest belongs to (ave_tool_name, ave_tool_name_position), ave_tool_count and ave_page_count are judged the same way: only
#       when present. An envelope (scope tool-set) is also recomputed from the tool artifacts listed with it, and a difference is an error.
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ID = re.compile(r"AVE-[0-9]{4}-[0-9]{5}")
JSON_ID_KEY = re.compile(r"ave[_-]?ids?", re.IGNORECASE)
RUN_PROPERTIES = ("ave_catalog", "ave_schema_version", "ave_records_sha256")
# What a target digest may declare (docs/specs/ave-in-sarif.md, "run and artifact properties: what the scan read").
DIGEST_CANONICALIZATIONS = ("jcs-rfc8785", "bytes")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The hash names an AVE target digest may carry in an artifact's hashes, each as 64 lowercase hex characters (SHA-256 is the
# baseline SARIF asks for, section 3.24.11; sha3-256 is the name RFC 6920's registry gives SHA3-256). Any other name is SARIF's own.
DIGEST_ALGORITHMS = ("sha-256", "sha3-256")
HASH_FUNCTIONS = {"sha-256": hashlib.sha256, "sha3-256": hashlib.sha3_256}
# What an artifact's content was read under (docs/specs/ave-in-sarif.md, "access context"): "anonymous" or "credentialed:<label>".
# The label is a name for the access, never the credential, so it is short and uses a small character set.
ACCESS_CONTEXT_LABEL = re.compile(r"[A-Za-z0-9._:-]{1,64}")
# A label that looks like a credential rather than a name: the start of a JWT, a well-known token prefix, or a long run of hex.
TOKEN_LABEL_PREFIXES = ("eyJ", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "xoxb-", "xoxp-", "AKIA")
LONG_HEX = re.compile(r"[0-9a-fA-F]{32,}")
# SARIF 2.1.0 section 3.9, the form that names a moment: a date, "T", hh:mm with optional seconds and fraction, and "Z".
UTC_TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]+)?)?Z")
# The AVE taxonomy's SARIF identity: a taxonomy is matched by guid first, so another tool's "AVE" is not this one.
# Frozen, and equal to GUID in scripts/build_taxonomy.py (a test pins the pair).
AVE_GUID = "5110b285-34d7-5334-94db-0308b24cfb49"


# What: the value if it is a dict, else an empty dict
# Why:  tool output is untrusted; a field of the wrong type must produce a finding, not a traceback
# How:  isinstance check
def _dict(x):
    return x if isinstance(x, dict) else {}


# What: the value if it is a list, else an empty list
# Why:  same as _dict
# How:  isinstance check
def _list(x):
    return x if isinstance(x, list) else []


# What: whether the value is a well-formed AVE id
# Why:  one definition of the id shape for extraction and for the checks
# How:  fullmatch on a string, so a trailing newline or non-ASCII digits do not pass
def _is_id(x):
    return isinstance(x, str) and ID.fullmatch(x) is not None


# What: one issue, as the report carries it
# Why:  every check reports the same three fields
# How:  a dict
def issue(severity, code, message):
    return {"severity": severity, "code": code, "message": message}


# What: collects issues, merging repeats of the same problem into one issue with a count
# Why:  a tool that gets one thing wrong gets it wrong on every result; the report should
#       name the problem once, not once per result
# How:  keyed by (code, subject); the first message is kept and `count` appears from the second
class Issues:
    def __init__(self):
        self._by = {}

    def add(self, severity, code, subject, message):
        key = (code, subject)
        if key in self._by:
            self._by[key]["count"] = self._by[key].get("count", 1) + 1
        else:
            self._by[key] = issue(severity, code, message)

    def items(self):
        return list(self._by.values())


# What: whether a parsed document is SARIF
# Why:  SARIF is judged against the spec; other JSON is only read for ids
# How:  a `runs` key, or a $schema naming SARIF (so a SARIF file whose runs array is missing is reported as such)
# What: whether a SARIF toolComponent reference names the AVE taxonomy
# Why:  taxa and relationships point at a taxonomy by guid or name; a different guid means a different taxonomy
# How:  a guid decides when there is one (case-insensitive); otherwise the name "AVE"
def _is_ave_component(comp):
    comp = _dict(comp)
    guid = comp.get("guid")
    if isinstance(guid, str):
        return guid.lower() == AVE_GUID
    return comp.get("name") == "AVE"


# What: whether a reportingDescriptorReference points at an AVE class
# Why:  result.taxa and rule relationships can point at any taxonomy; only AVE ids from AVE count here
# How:  no toolComponent (the id pattern decides, as for result.taxa before) or an AVE component
def _is_ave_ref(ref):
    comp = _dict(ref).get("toolComponent")
    return comp is None or _is_ave_component(comp)


# What: the AVE ids a rule relates itself to, and a result tags itself with (form C)
# How:  rule.relationships[].target and result.taxa[], AVE references only, in order, without repeats
def _form_c_ids(res, rule):
    refs = [_dict(_dict(rel).get("target")) for rel in _list(_dict(rule).get("relationships"))] + [_dict(t) for t in _list(res.get("taxa"))]
    return list(dict.fromkeys(r["id"] for r in refs if _is_id(r.get("id")) and _is_ave_ref(r)))


def is_sarif(doc):
    return isinstance(doc, dict) and ("runs" in doc or "sarif" in str(doc.get("$schema", "")).lower())


# What: a run's rules keyed by id
# Why:  a result's ruleId is looked up here, for the matching-rule check and for form B's rule property
# How:  tool.driver.rules, the first entry winning when an id repeats
def _rules_by_id(run):
    rules = {}
    for rule in _list(_dict(_dict(run.get("tool")).get("driver")).get("rules")):
        rid = _dict(rule).get("id")
        if isinstance(rid, str):
            rules.setdefault(rid, _dict(rule))
    return rules


# What: a result's rule id
# Why:  SARIF allows it as ruleId or as result.rule.id
# How:  ruleId first, then rule.id; None when neither is a string
def _rule_id(res):
    rid = res.get("ruleId")
    if not isinstance(rid, str):
        rid = _dict(res.get("rule")).get("id")
    return rid if isinstance(rid, str) else None


# What: where a result points
# Why:  the extracted finding says which artifact it was reported on
# How:  the first location's artifact URI, "" when there is none
def _uri(res):
    locations = _list(res.get("locations"))
    uri = _dict(_dict(_dict(locations[0] if locations else None).get("physicalLocation")).get("artifactLocation")).get("uri")
    return uri if isinstance(uri, str) else ""


# What: finds ids in JSON that is not SARIF
# Why:  tools that are not SARIF still carry an ave_id on each finding (the implementer guide's smallest integration)
# How:  any object with an ave_id / AVEID / AveId / ave-id key holding an id, or an ave_ids key holding a list of them;
#       `where` is the JSON path of the object that holds the key
def _walk(node, path, add):
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and JSON_ID_KEY.fullmatch(key) and isinstance(value, str):
                add(value, f"json.{key}", path)
            elif isinstance(key, str) and JSON_ID_KEY.fullmatch(key) and isinstance(value, list) and all(isinstance(v, str) for v in value):
                for v in value:
                    add(v, f"json.{key}", path)
            else:
                _walk(value, f"{path}.{key}", add)
    elif isinstance(node, list):
        for n, item in enumerate(node):
            _walk(item, f"{path}[{n}]", add)


# What: the AVE ids a tool's output carries, and how each was found
# Why:  a scorer needs the ids from any tool, whatever its format; `via` lets it see which placement the tool used
# How:  SARIF: the result's ruleId when it is an AVE id (form A), else its properties.ave_id, else its rule's
#       properties.ave_id (form B), plus result.taxa entries that name another class. Other JSON: _walk.
#       Returns [{"ave_id", "via", "where"}], tolerant: it never judges.
def extract_findings(doc):
    out = []

    def add(ave_id, via, where):
        if _is_id(ave_id):
            out.append({"ave_id": ave_id, "via": via, "where": where})

    if not is_sarif(doc):
        _walk(doc, "$", add)
        return out
    for run in _list(doc.get("runs")):
        run = _dict(run)
        rules = _rules_by_id(run)
        for res in _list(run.get("results")):
            res = _dict(res)
            rid, where, before = _rule_id(res), _uri(res), len(out)
            if _is_id(rid):
                add(rid, "sarif.result.ruleId", where)
            else:
                add(_dict(res.get("properties")).get("ave_id"), "sarif.result.properties.ave_id", where)
                if len(out) == before:
                    add(_dict(_dict(rules.get(rid)).get("properties")).get("ave_id"), "sarif.rule.properties.ave_id", where)
            if len(out) == before:  # form C: the tool's rule relates itself to the class
                for rel in _list(_dict(rules.get(rid)).get("relationships")):
                    target = _dict(_dict(rel).get("target"))
                    if _is_id(target.get("id")) and _is_ave_ref(target):
                        add(target["id"], "sarif.rule.relationships", where)
            seen = {f["ave_id"] for f in out[before:]}
            for taxon in _list(res.get("taxa")):
                tid = _dict(taxon).get("id")
                if _is_id(tid) and tid not in seen and _is_ave_ref(taxon):
                    add(tid, "sarif.result.taxa", where)
                    seen.add(tid)
    return out


# What: reads a JSON file, or says why it cannot
# Why:  an input that is not JSON is the commonest mistake and must be one clear message, not a traceback
# How:  UTF-8 with an optional BOM; returns (document, None) or (None, issue)
def read_json(path):
    try:
        raw = Path(path).read_bytes()
    except OSError as e:
        return None, issue("error", "input_unreadable", f"cannot read {path}: {e.strerror or e}")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, issue("error", "not_json", f"{path} is not JSON: it is not UTF-8 text")
    if not text.strip():
        return None, issue("error", "not_json", f"{path} is empty")
    try:
        return json.loads(text), None
    except (ValueError, RecursionError) as e:
        return None, issue("error", "not_json", f"{path} is not JSON: {e}")


# What: loads the records file the caller supplies, with its hash and its sibling manifest
# Why:  findings are judged against this catalog, and the report names exactly which one
# How:  a list of records (or an object with a `records` list), each with a string ave_id; the SHA-256 is of the file's
#       bytes; `<name>.manifest.json` beside it supplies release and schema_version when it exists.
#       Returns (records, info, None) or (None, None, issue).
def load_catalog(path):
    p = Path(path)
    try:
        raw = p.read_bytes()
    except OSError as e:
        return None, None, issue("error", "catalog_unreadable", f"cannot read the catalog {p}: {e.strerror or e}")
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        return None, None, issue("error", "catalog_unreadable", f"the catalog {p} is not JSON")
    records = data if isinstance(data, list) else _dict(data).get("records")
    if not isinstance(records, list) or not all(isinstance(r, dict) and isinstance(r.get("ave_id"), str) for r in records):
        return None, None, issue("error", "catalog_unreadable", f"the catalog {p} is not an AVE records file (a list of records, each with an ave_id)")
    manifest = {}
    if p.name.endswith(".json"):
        sibling = p.with_name(p.name[: -len(".json")] + ".manifest.json")
        if sibling.is_file():
            try:
                manifest = _dict(json.loads(sibling.read_text(encoding="utf-8-sig")))
            except (OSError, ValueError, RecursionError):
                manifest = {}
    text = lambda k: manifest.get(k) if isinstance(manifest.get(k), str) else None
    info = {"file": str(p), "sha256": hashlib.sha256(raw).hexdigest(), "release": text("release"),
            "schema_version": text("schema_version"), "records": len(records)}
    return records, info, None


# What: checks every cited id against the catalog
# Why:  an id that does not exist cannot be scored; one that is not active points at a record that was merged, rejected or retired
# How:  once per distinct id. Not in the catalog is an error. Any status other than `active` is a warning (statuses can be
#       added, so only `active` counts as active), naming merged_into and rejection_reason when the record has them.
def check_catalog(findings, records):
    by_id = {r["ave_id"]: r for r in records}
    out = []
    for ave_id in dict.fromkeys(f["ave_id"] for f in findings):
        record = by_id.get(ave_id)
        if record is None:
            out.append(issue("error", "unknown_ave_id", f"{ave_id} is not in the catalog"))
        elif record.get("status") != "active":
            status = record.get("status")
            message = f"{ave_id} is {status}" if isinstance(status, str) and status else f"{ave_id} has no usable status, so it is not active"
            if record.get("merged_into"):
                message += f"; merged_into {record['merged_into']}"
            if record.get("rejection_reason"):
                message += f"; rejection_reason {record['rejection_reason']}"
            out.append(issue("warn", "not_active", message))
    return out


# What: judges one result against the spec's two forms
# Why:  form A (ruleId is the AVE id) and form B (the tool's ruleId, with properties.ave_id on the rule and on the result)
#       are both conformant; anything else is a result that does not say which class it reports
# How:  see the branches; every problem is added to `found` keyed by the rule id so repeats merge. A result that names no
#       AVE class is a warning, or an error with require_ids.
def _check_result(res, rules, where, found, require_ids):
    rid = _rule_id(res)
    result_id = _dict(res.get("properties")).get("ave_id")
    rule = rules.get(rid)
    rule_id = _dict(_dict(rule).get("properties")).get("ave_id")
    if _is_id(rid):  # form A
        if rule is None:
            found.add("error", "rule_missing", rid, f"{where}: ruleId {rid} has no matching rules[].id")
        for name, other in (("result", result_id), ("rule", rule_id)):
            if other is not None and other != rid:
                found.add("error", "id_mismatch", (rid, name), f"{where}: ruleId is {rid} but the {name}'s properties.ave_id is {other!r}")
        return
    if isinstance(rid, str) and rid.startswith("AVE-") and result_id is None and rule_id is None:
        found.add("error", "ave_id_malformed", rid, f"{where}: ruleId {rid!r} looks like an AVE id but is not one (AVE-YYYY-NNNNN)")
        return
    if result_id is None and rule_id is None and _form_c_ids(res, rule):  # form C
        if rule is None:
            found.add("error", "rule_missing", rid, f"{where}: ruleId {rid!r} has no matching rules[].id")
        return
    if result_id is None and rule_id is None:
        note = "" if require_ids else "; not judged, --require-ids makes this an error"
        found.add("error" if require_ids else "warn", "no_ave_id", rid, f"{where}: ruleId {rid!r} is not an AVE id and the result carries no properties.ave_id (AVE-in-SARIF: ruleId is the ave_id, or properties.ave_id on the result and its rule names it){note}")
        return
    # form B
    if rule is None:
        found.add("error", "rule_missing", rid, f"{where}: ruleId {rid!r} has no matching rules[].id")
    if result_id is None:
        found.add("error", "result_ave_id_missing", rid, f"{where}: form B needs properties.ave_id on the result; only the rule {rid!r} carries one")
    elif not _is_id(result_id):
        found.add("error", "ave_id_malformed", (rid, "result"), f"{where}: the result's properties.ave_id {result_id!r} is not an AVE id")
    if rule_id is None:
        found.add("error", "rule_ave_id_missing", rid, f"{where}: form B needs properties.ave_id on the rule {rid!r}")
    elif not _is_id(rule_id):
        found.add("error", "ave_id_malformed", (rid, "rule"), f"{where}: the rule {rid!r} properties.ave_id {rule_id!r} is not an AVE id")
    if result_id is not None and rule_id is not None and result_id != rule_id:
        found.add("error", "id_mismatch", (rid, "form-b"), f"{where}: the result says {result_id!r} but its rule {rid!r} says {rule_id!r}")


# What: checks how a run points at the AVE taxonomy
# Why:  a reference with the wrong guid names some other taxonomy, and a tool that uses the taxonomy should declare it
# How:  rule relationships and result.taxa whose toolComponent is called AVE but carries another guid are errors; using the
#       taxonomy without declaring it in driver.supportedTaxonomies is a warning
def _check_references(run, rules, n, found):
    used = False
    refs = [(rid, _dict(_dict(rel).get("target"))) for rid, rule in rules.items() for rel in _list(rule.get("relationships"))]
    refs += [(_rule_id(_dict(res)), _dict(t)) for res in _list(run.get("results")) for t in _list(_dict(res).get("taxa"))]
    for rid, ref in refs:
        comp = _dict(ref.get("toolComponent"))
        if comp.get("name") == "AVE" and isinstance(comp.get("guid"), str) and comp["guid"].lower() != AVE_GUID:
            found.add("error", "reference_guid_mismatch", (rid, ref.get("id")), f"runs[{n}]: a reference to {ref.get('id')!r} names toolComponent AVE with guid {comp['guid']!r}, not {AVE_GUID}")
        elif _is_id(ref.get("id")) and _is_ave_ref(ref):
            used = True
    supported = _list(_dict(_dict(run.get("tool")).get("driver")).get("supportedTaxonomies"))
    if used and not any(_is_ave_component(s) or _dict(s).get("name") == "AVE" for s in supported):
        found.add("warn", "supported_taxonomies_missing", n, f"runs[{n}] relates results to AVE classes but tool.driver.supportedTaxonomies does not declare the AVE taxonomy")


# What: whether a value is a SARIF date and time in UTC that names a moment
# Why:  a scan time that is a date only, or carries an offset, cannot say which moment a target was read
# How:  the SARIF 3.9 grammar with a mandatory time and the Z, then the calendar: month 1-12, day within the month (leap
#       years counted), hour to 24, minute to 59, second to 60 (the grammar allows midnight as 24 and a leap second as 60)
def _is_utc_time(x):
    m = UTC_TIME.fullmatch(x) if isinstance(x, str) else None
    if m is None:
        return False
    year, month, day, hour, minute = (int(g) for g in m.groups()[:5])
    second = int(m.group(6) or 0)
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    return 1 <= month <= 12 and 1 <= day <= days[month - 1] and hour <= 24 and minute <= 59 and second <= 60


# What: the moment a valid UTC date and time names, as a value that sorts in time order
# Why:  scan_time_reversed must say whether the end is before the start, and the strings do not sort right: "09:00Z" sorts
#       after "09:00:01Z", and hour 24 is the start of the next day
# How:  only for a value _is_utc_time accepts. A tuple of (seconds since 1970-01-01 from the calendar date, which is Hinnant's
#       days-from-civil so no datetime import is needed; 1 for a leap second and 0 otherwise; the fraction digits with trailing
#       zeros dropped). A leap second (:60) is the second after :59, so it sorts after every :59 time and before the next
#       minute. The fraction strings compare as numbers: after the zeros are dropped, a prefix is the smaller number.
def _utc_key(x):
    m = UTC_TIME.fullmatch(x)
    year, month, day, hour, minute = (int(g) for g in m.groups()[:5])
    second = int(m.group(6) or 0)
    era, year_of_era = divmod(year - (month <= 2), 400)
    day_of_year = (153 * (month + (9 if month <= 2 else -3)) + 2) // 5 + day - 1
    days = era * 146097 + year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year - 719468
    fraction = x[:-1].partition(".")[2].rstrip("0")
    return (days * 86400 + hour * 3600 + minute * 60 + min(second, 59), second == 60, fraction)


# What: whether an artifact carries a SHA-256 entry in its hashes
# Why:  the incomplete-digest warning asks "is there a digest", and whether it is well formed is a separate question
# How:  hashes is an object with a "sha-256" key; the value is not looked at here (_check_scan_and_target judges it)
def _has_sha256(artifact):
    hashes = _dict(artifact).get("hashes")
    return isinstance(hashes, dict) and "sha-256" in hashes


# What: whether an artifact carries a digest under any hash name an AVE target digest may use
# Why:  sha3-256 may stand beside sha-256 or instead of it, so "is there a digest" asks about both names
# How:  hashes is an object with a "sha-256" or a "sha3-256" key; the value is not looked at here
def _has_digest(artifact):
    hashes = _dict(artifact).get("hashes")
    return isinstance(hashes, dict) and any(name in hashes for name in DIGEST_ALGORITHMS)


# What: what an artifact lacks to count as a declared, well-formed target digest, for --require-target
# Why:  a bare SHA-256 in an artifact's hashes is SARIF's own and does not say what was hashed or how, so two tools' digests
#       cannot be compared; --require-target asks for a digest a consumer can compare
# How:  the names of the parts that are missing or invalid, in this order: a digest of 64 lowercase hex characters under
#       hashes["sha-256"] or hashes["sha3-256"] (reported as hashes["sha-256"], the baseline), an ave_digest_scope that is a
#       non-empty string, an ave_digest_canonicalization of jcs-rfc8785 or bytes. An empty list means the digest is declared and
#       well formed. Not an artifact at all (None) lacks all three.
def _target_digest_gaps(artifact):
    art = _dict(artifact)
    props = _dict(art.get("properties"))
    hashes, scope = _dict(art.get("hashes")), props.get("ave_digest_scope")
    return [name for name, ok in (
        ("hashes[\"sha-256\"]", any(isinstance(hashes.get(a), str) and bool(SHA256.fullmatch(hashes[a])) for a in DIGEST_ALGORITHMS)),
        ("properties.ave_digest_scope", isinstance(scope, str) and bool(scope.strip())),
        ("properties.ave_digest_canonicalization", props.get("ave_digest_canonicalization") in DIGEST_CANONICALIZATIONS),
    ) if not ok]


# What: the artifact a result points at through artifactLocation.index
# Why:  the target digest is on the artifact, and the result names it by position (SARIF 3.4.5)
# How:  the first location whose index is an integer inside the run's artifacts; -1 is SARIF's "no index" and is skipped.
#       Returns the artifact or None.
def _artifact_of(res, artifacts):
    for loc in _list(_dict(res).get("locations")):
        idx = _dict(_dict(_dict(loc).get("physicalLocation")).get("artifactLocation")).get("index")
        if type(idx) is int and 0 <= idx < len(artifacts):
            return _dict(artifacts[idx])
    return None


# What: why an ave_access_context value is not valid, or None when it is
# Why:  the context says which access a digest was read under, so it takes one of two fixed shapes, and it must never be a credential
# How:  not a string; "anonymous"; or "credentialed:" followed by a label of 1 to 64 characters from A-Z a-z 0-9 . _ : - ; nothing
#       else. The reason never repeats the value: a value that fails may itself be a credential, and a report is read and stored.
def _access_context_problem(value):
    if not isinstance(value, str):
        return "is not a string"
    if value == "anonymous":
        return None
    if value.startswith("credentialed:"):
        label = value[len("credentialed:"):]
        if ACCESS_CONTEXT_LABEL.fullmatch(label):
            return None
        return f"has a label of {len(label)} characters that is empty, longer than 64, or uses a character outside A-Z a-z 0-9 . _ : - (value not shown)"
    return 'is neither "anonymous" nor "credentialed:<label>" (value not shown)'


# What: whether a valid credentialed ave_access_context carries a label that looks like a credential
# Why:  the label names the access, such as ci-readonly; a token pasted in its place would be stored in every scan result
# How:  the label starts with a well-known token prefix (TOKEN_LABEL_PREFIXES) or holds a run of 32 or more hex characters
def _label_looks_like_a_credential(value):
    label = value[len("credentialed:"):] if isinstance(value, str) and value.startswith("credentialed:") else ""
    return label.startswith(TOKEN_LABEL_PREFIXES) or bool(LONG_HEX.search(label))


# What: why a server-instructions digest declares a canonicalization it cannot have, or None when it is fine
# Why:  the digest of the server's instructions string is of its UTF-8 bytes as received (docs/specs/ave-in-sarif.md, "Server
#       instructions"); the string is not a JSON document, so a declaration of jcs-rfc8785 would say something that was not done and
#       the digest could not be compared with another tool's
# How:  only for ave_digest_scope "server-instructions" with a known canonicalization other than "bytes"; an unknown value is the
#       business of digest_canonicalization_invalid and a missing one of digest_incomplete, so neither is judged here
def _server_instructions_problem(props):
    canon = props.get("ave_digest_canonicalization")
    if props.get("ave_digest_scope") == "server-instructions" and canon in DIGEST_CANONICALIZATIONS and canon != "bytes":
        return f"is {canon!r} on a server-instructions digest; the instructions string is hashed as its UTF-8 bytes as received, so it is \"bytes\""
    return None


# What: the per-tool and per-list properties of an artifact that are present and not valid
# Why:  a consumer tells two tools with one name apart by ave_tool_name_position, and reads ave_page_count as a plain diagnostic,
#       so a value of the wrong type or range misleads it
# How:  (name, reason) pairs: ave_tool_name must be a non-empty string, ave_tool_name_position a whole number of 0 or more,
#       ave_page_count a whole number of 1 or more, ave_tool_count a whole number of 0 or more; a boolean is not a number here.
#       Absent properties are not judged.
def _tool_property_problems(props):
    bad = []
    if "ave_tool_name" in props and not (isinstance(props["ave_tool_name"], str) and props["ave_tool_name"]):
        bad.append(("ave_tool_name", "is not a non-empty string"))
    if "ave_tool_name_position" in props and not (type(props["ave_tool_name_position"]) is int and props["ave_tool_name_position"] >= 0):
        bad.append(("ave_tool_name_position", "is not a whole number of 0 or more"))
    if "ave_page_count" in props and not (type(props["ave_page_count"]) is int and props["ave_page_count"] >= 1):
        bad.append(("ave_page_count", "is not a whole number of 1 or more"))
    if "ave_tool_count" in props and not (type(props["ave_tool_count"]) is int and props["ave_tool_count"] >= 0):
        bad.append(("ave_tool_count", "is not a whole number of 0 or more"))
    return bad


# What: the envelope digest of a set of tools, from their names and their per-tool digests under one hash name
# Why:  the envelope is defined from the per-tool digests (docs/specs/ave-in-sarif.md, "What is hashed"), so a reader holding only
#       the SARIF can recompute it and compare it with the stored one
# How:  the pairs [name, digest] sorted by the UTF-8 bytes of the name and then by the digest as written, written as RFC 8785 JSON
#       (an array of arrays of strings: compact, no escapes beyond the quote, the backslash and the control characters, which is what
#       json.dumps does with ensure_ascii off), hashed with the named function. None for a name that cannot be written as UTF-8 (a
#       lone surrogate), because no canonical bytes exist for it.
def _envelope_digest(pairs, algorithm):
    try:
        ordered = sorted(pairs, key=lambda p: (p[0].encode("utf-8"), p[1].encode("ascii")))
        raw = json.dumps([list(p) for p in ordered], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except UnicodeEncodeError:
        return None
    return HASH_FUNCTIONS[algorithm](raw).hexdigest()


# What: recomputes each envelope (ave_digest_scope tool-set) of a run from the tool artifacts listed with it
# Why:  a consumer that holds only the SARIF must be able to confirm the envelope from the tools; an envelope that disagrees with the
#       tools listed beside it cannot be trusted, and one that cannot be checked should say so rather than pass silently
# How:  tool and tool-set artifacts are grouped by server (location.uri) and access context. In a group with one envelope that is
#       prepared with jcs-rfc8785 and has tool artifacts: with no ave_tool_count the envelope cannot be recomputed (warning
#       envelope_not_recomputable), because a missing artifact and a changed envelope look the same; with fewer tool artifacts than
#       the count, the same warning; with more, an error envelope_mismatch; with exactly as many, each hash name the envelope carries
#       is recomputed from the tools' ave_tool_name and digests of that name, and a difference is an error envelope_mismatch (a tool
#       that lacks a name or that digest gives the warning for that hash name instead). A group with no tool artifacts is not judged,
#       and two envelopes in one group are not recomputed because the tools cannot be told apart between them (warning).
def _check_envelopes(artifacts, n, found):
    groups = {}
    for k, art in enumerate(artifacts):
        art = _dict(art)
        props = _dict(art.get("properties"))
        scope = props.get("ave_digest_scope")
        if scope not in ("tool", "tool-set"):
            continue
        uri, context = _dict(art.get("location")).get("uri"), props.get("ave_access_context")
        key = (uri if isinstance(uri, str) else None, context if isinstance(context, str) else None)
        groups.setdefault(key, {"sets": [], "tools": []})["sets" if scope == "tool-set" else "tools"].append(k)
    for group in groups.values():
        if not group["sets"] or not group["tools"]:
            continue
        if len(group["sets"]) > 1:
            for k in group["sets"]:
                found.add("warn", "envelope_not_recomputable", (n, k), f"runs[{n}].artifacts[{k}]: another envelope has the same server and access context, so the tool artifacts cannot be assigned to one of them and neither is recomputed")
            continue
        k = group["sets"][0]
        art, where = _dict(artifacts[k]), f"runs[{n}].artifacts[{k}]"
        props, hashes = _dict(art.get("properties")), _dict(art.get("hashes"))
        if props.get("ave_digest_canonicalization") != "jcs-rfc8785":
            continue
        listed = len(group["tools"])
        if "ave_tool_count" not in props:
            found.add("warn", "envelope_not_recomputable", (n, k), f"{where} is an envelope with {listed} tool artifact(s) beside it but no ave_tool_count, so the checker cannot tell whether every tool is listed and does not recompute it")
            continue
        count = props["ave_tool_count"]
        if not (type(count) is int and count >= 0):
            continue
        if listed > count:
            found.add("error", "envelope_mismatch", (n, k), f"{where} counts {count} tool(s) in ave_tool_count but {listed} tool artifacts of the same server and access context are listed, so the count and the artifacts contradict each other")
            continue
        if listed < count:
            found.add("warn", "envelope_not_recomputable", (n, k), f"{where} counts {count} tools but only {listed} tool artifact(s) are listed, so the envelope cannot be recomputed from them; a missing artifact and a changed envelope look the same")
            continue
        for algorithm in DIGEST_ALGORITHMS:
            stored = hashes.get(algorithm)
            if not (isinstance(stored, str) and SHA256.fullmatch(stored)):
                continue
            pairs = []
            for tk in group["tools"]:
                tool = _dict(artifacts[tk])
                name, digest = _dict(tool.get("properties")).get("ave_tool_name"), _dict(tool.get("hashes")).get(algorithm)
                if isinstance(name, str) and name and isinstance(digest, str) and SHA256.fullmatch(digest):
                    pairs.append((name, digest))
            computed = _envelope_digest(pairs, algorithm) if len(pairs) == listed else None
            if computed is None:
                found.add("warn", "envelope_not_recomputable", (n, k, algorithm), f"{where}: a tool artifact lacks an ave_tool_name or a valid hashes[\"{algorithm}\"], or a name cannot be written as UTF-8, so the {algorithm} envelope cannot be recomputed")
            elif computed != stored:
                found.add("error", "envelope_mismatch", (n, k, algorithm), f"{where}.hashes[\"{algorithm}\"] begins {stored[:12]} but the {algorithm} envelope recomputed from the {listed} tool artifact(s) of the same server and access context begins {computed[:12]}")


# What: checks what the scan read and when, for one run, wherever the output says it
# Why:  a finding describes a target at one moment; the scan time, the digest, the access it was read under and the index that
#       ties a result to its digest are only useful to a consumer if they are well formed. None of it is required, so only what
#       is present is judged.
# How:  errors: an invocation's startTimeUtc or endTimeUtc that is not a UTC date and time; on an artifact that declares an
#       ave_digest_* property, a sha-256 or sha3-256 that is not 64 lowercase hex characters, or hashes that is not an object; an
#       ave_digest_canonicalization other than jcs-rfc8785 or bytes; an ave_access_context that is not "anonymous" or
#       "credentialed:<label>"; an ave_tool_name, ave_tool_name_position or ave_page_count of the wrong type or range, or an
#       ave_digest_canonicalization other than bytes on a server-instructions digest; an
#       artifactLocation.index on a result's locations or relatedLocations that does not point into the run's artifacts.
#       Warnings: an invocation whose endTimeUtc is earlier than its startTimeUtc; an artifact that declares any ave_digest_*
#       property but lacks a digest, the scope or the canonicalization, or is a per-tool digest (scope "tool") without
#       ave_tool_name; an artifact that carries sha3-256 without sha-256 (digest_algorithm_not_interoperable); a credentialed
#       label that looks like a credential; two per-tool artifacts of one server with the same tool name and position; an
#       envelope that cannot be recomputed from the tool artifacts listed with it (envelope_not_recomputable). Also an error:
#       an envelope that differs from the one recomputed from them (envelope_mismatch). An artifact that declares no ave_digest_* property is an ordinary
#       SARIF artifact: its hashes are not judged here at all.
def _check_scan_and_target(run, n, found):
    for j, inv in enumerate(_list(run.get("invocations"))):
        inv = _dict(inv)
        for key in ("startTimeUtc", "endTimeUtc"):
            if key in inv and not _is_utc_time(inv[key]):
                found.add("error", "scan_time_invalid", (n, j, key), f"runs[{n}].invocations[{j}].{key} is {inv[key]!r}, not a UTC date and time (SARIF 3.9, for example 2026-11-17T09:00:00Z)")
        start, end = inv.get("startTimeUtc"), inv.get("endTimeUtc")
        if _is_utc_time(start) and _is_utc_time(end) and _utc_key(end) < _utc_key(start):
            found.add("warn", "scan_time_reversed", (n, j), f"runs[{n}].invocations[{j}]: endTimeUtc {end!r} is earlier than startTimeUtc {start!r}, so one of the two is wrong and a consumer cannot tell how old a finding is")
    artifacts = _list(run.get("artifacts"))
    tool_slots = {}
    for k, art in enumerate(artifacts):
        art, where = _dict(art), f"runs[{n}].artifacts[{k}]"
        props = _dict(art.get("properties"))
        declares_digest = any(isinstance(key, str) and key.startswith("ave_digest_") for key in props)
        hashes = art.get("hashes")
        if declares_digest and "hashes" in art and not isinstance(hashes, dict):
            found.add("error", "digest_malformed", (n, k), f"{where}.hashes is not an object")
        elif declares_digest and isinstance(hashes, dict):
            for algorithm in DIGEST_ALGORITHMS:
                if algorithm in hashes:
                    value = hashes[algorithm]
                    if not (isinstance(value, str) and SHA256.fullmatch(value)):
                        found.add("error", "digest_malformed", (n, k) if algorithm == "sha-256" else (n, k, algorithm), f"{where}.hashes[\"{algorithm}\"] is {repr(value)[:90]}, not 64 lowercase hex characters")
        if "ave_digest_canonicalization" in props and props["ave_digest_canonicalization"] not in DIGEST_CANONICALIZATIONS:
            found.add("error", "digest_canonicalization_invalid", (n, k), f"{where}.properties.ave_digest_canonicalization is {props['ave_digest_canonicalization']!r}, not one of {' or '.join(DIGEST_CANONICALIZATIONS)}")
        if declares_digest:
            scope = props.get("ave_digest_scope")
            missing = [name for name, ok in (
                ("hashes[\"sha-256\"]", _has_digest(art)),
                ("properties.ave_digest_scope", isinstance(scope, str) and bool(scope.strip())),
                ("properties.ave_digest_canonicalization", "ave_digest_canonicalization" in props),
            ) if not ok]
            if missing:
                found.add("warn", "digest_incomplete", (n, k), f"{where} declares a target digest but lacks {', '.join(missing)}: a digest only compares across tools when it says what was hashed and how")
            if _has_digest(art) and not _has_sha256(art):
                found.add("warn", "digest_algorithm_not_interoperable", (n, k), f"{where} carries hashes[\"sha3-256\"] without hashes[\"sha-256\"]: SARIF asks for sha-256 (3.24.11) and its hash-name registry has no SHA-3 name, so a consumer that computes only SHA-256 cannot verify this digest")
            if scope == "tool" and "ave_tool_name" not in props:
                found.add("warn", "digest_incomplete", (n, k, "tool"), f"{where} is a per-tool digest (ave_digest_scope \"tool\") but lacks properties.ave_tool_name, so a consumer cannot tell which tool it is")
        if "ave_access_context" in props:
            problem = _access_context_problem(props["ave_access_context"])
            if problem:
                found.add("error", "access_context_invalid", (n, k), f"{where}.properties.ave_access_context {problem}")
            elif _label_looks_like_a_credential(props["ave_access_context"]):
                found.add("warn", "access_context_token_like", (n, k), f"{where}.properties.ave_access_context has a label that looks like a credential (a token prefix or a long run of hex characters); the label names the access and never holds it, and a scan result is stored and shared (value not shown)")
        for name, why in _tool_property_problems(props):
            found.add("error", "digest_property_invalid", (n, k, name), f"{where}.properties.{name} {why}")
        problem = _server_instructions_problem(props)
        if problem:
            found.add("error", "digest_property_invalid", (n, k, "ave_digest_canonicalization"), f"{where}.properties.ave_digest_canonicalization {problem}")
        position = props.get("ave_tool_name_position", 0)
        if props.get("ave_digest_scope") == "tool" and isinstance(props.get("ave_tool_name"), str) and type(position) is int:
            slot = (_dict(art.get("location")).get("uri"), props["ave_tool_name"], position)
            if slot in tool_slots:
                found.add("warn", "tool_artifact_ambiguous", (n, slot), f"{where} has the same server, tool name and ave_tool_name_position as runs[{n}].artifacts[{tool_slots[slot]}], so a result cannot say which of the two tools it touched; tools with one name are told apart by position 0, 1, 2 and so on, in the order of their digests")
            else:
                tool_slots[slot] = k
    _check_envelopes(artifacts, n, found)
    for i, res in enumerate(_list(run.get("results"))):
        for field in ("locations", "relatedLocations"):
            for j, loc in enumerate(_list(_dict(res).get(field))):
                al = _dict(_dict(_dict(loc).get("physicalLocation")).get("artifactLocation"))
                idx = al.get("index")
                if "index" in al and not (type(idx) is int and (idx == -1 or 0 <= idx < len(artifacts))):
                    found.add("error", "artifact_index_unresolved", (n, repr(idx)), f"runs[{n}].results[{i}].{field}[{j}]: artifactLocation.index is {idx!r}, which is not a position in runs[{n}].artifacts ({len(artifacts)} entries; SARIF 3.4.5)")


# What: with --require-target, checks that a finding about an MCP server says what was read
# Why:  for an MCP server class the content read at discovery time is the whole finding, so a result with no digest cannot be
#       told from a stale one; a bare SHA-256 with no scope or canonicalization cannot be compared across tools, so it does not count
# How:  per result, the classes it names (extract_findings on that result alone) whose record's component_type is
#       mcp_server; unless the result points at an artifact for which _target_digest_gaps is empty (a valid sha-256 and a declared
#       ave_digest_scope and ave_digest_canonicalization), each such class is an error, once per class and run
def _check_required_targets(run, n, by_id, found):
    artifacts = _list(run.get("artifacts"))
    for i, res in enumerate(_list(run.get("results"))):
        res = _dict(res)
        ids = [f["ave_id"] for f in extract_findings({"runs": [{"tool": run.get("tool"), "results": [res]}]})]
        needed = [a for a in dict.fromkeys(ids) if _dict(by_id.get(a)).get("component_type") == "mcp_server"]
        art = _artifact_of(res, artifacts)
        gaps = _target_digest_gaps(art)
        if needed and gaps:
            what = f"points at no artifact in runs[{n}].artifacts" if art is None else f"points at an artifact that does not declare a valid digest (missing or invalid: {', '.join(gaps)})"
            for ave_id in needed:
                found.add("error", "target_digest_missing", (n, ave_id), f"runs[{n}].results[{i}]: {ave_id} is an MCP server class and the result {what}, so it does not say what the scan read (--require-target needs a valid sha-256 and a declared ave_digest_scope and ave_digest_canonicalization; AVE-in-SARIF, run and artifact properties)")


# What: judges a SARIF document against docs/specs/ave-in-sarif.md
# Why:  to tell a tool author what the spec asks for that the output lacks
# How:  no runs array is an error; an empty one has nothing to judge. Per result: _check_result (errors; a result naming no
#       AVE class is a warning unless require_ids). Per run: the three ave_* properties (recommended, warnings), the hash against the
#       catalog given (warning), what the scan read and when (_check_scan_and_target, only what is present; with require_target,
#       _check_required_targets), and the AVE taxonomy: absent (warning), `version` against ave_catalog (error when they
#       differ, warning when it is missing), one taxon for each class cited (warning). A SARIF with no results is a warning.
def check_sarif(doc, catalog_info=None, require_ids=False, records=None, require_target=False):
    found = Issues()
    if not isinstance(doc.get("runs"), list):
        return [issue("error", "sarif_no_runs", "the SARIF has no runs array, so there is nothing to judge")]
    runs = doc["runs"]
    any_result = False
    for n, run in enumerate(runs):
        run = _dict(run)
        rules = _rules_by_id(run)
        results = _list(run.get("results"))
        any_result = any_result or bool(results)
        for i, res in enumerate(results):
            _check_result(_dict(res), rules, f"runs[{n}].results[{i}]", found, require_ids)
        props = _dict(run.get("properties"))
        for key in RUN_PROPERTIES:
            if key not in props:
                found.add("warn", "run_property_missing", key, f"runs[{n}].properties.{key} is missing (recommended: it names the catalog the scan used)")
        recorded = props.get("ave_records_sha256")
        if catalog_info and isinstance(recorded, str) and recorded.strip().lower() != catalog_info["sha256"]:
            found.add("warn", "catalog_sha_differs", n, f"runs[{n}] says it used records with SHA-256 {recorded}, but the catalog given has {catalog_info['sha256']}: the ids are judged against a different catalog than the run used")
        _check_references(run, rules, n, found)
        _check_scan_and_target(run, n, found)
        if require_target and records is not None:
            _check_required_targets(run, n, {r.get("ave_id"): r for r in records if isinstance(r, dict)}, found)
        taxonomies =_list(run.get("taxonomies")) + _list(doc.get("taxonomies"))
        taxonomy = next((_dict(t) for t in taxonomies if _dict(t).get("name") == "AVE" or str(_dict(t).get("guid", "")).lower() == AVE_GUID), None)
        if taxonomy is None:
            found.add("warn", "taxonomies_missing", n, f"runs[{n}] has no AVE taxonomy (recommended: taxonomies[] with name \"AVE\")")
            continue
        guid = taxonomy.get("guid")
        if guid is None:
            found.add("warn", "taxonomy_guid_missing", n, f"runs[{n}]: the AVE taxonomy has no guid (recommended: {AVE_GUID}, so it cannot be confused with another taxonomy named AVE)")
        elif not isinstance(guid, str) or guid.lower() != AVE_GUID:
            found.add("error", "taxonomy_guid_mismatch", n, f"runs[{n}]: the AVE taxonomy guid is {guid!r}, not {AVE_GUID}")
        if records is not None:
            by_id = {r.get("ave_id"): r for r in records if isinstance(r, dict)}
            for taxon in _list(taxonomy.get("taxa")):
                taxon = _dict(taxon)
                tid = taxon.get("id")
                if tid not in by_id:
                    found.add("error", "taxon_unknown", tid, f"runs[{n}]: the AVE taxonomy lists {tid!r}, which is not in the catalog")
                elif isinstance(taxon.get("name"), str) and taxon["name"] != by_id[tid].get("title"):
                    found.add("warn", "taxon_name_differs", tid, f"runs[{n}]: the taxon {tid} is named {taxon['name']!r}, the catalog title is {by_id[tid].get('title')!r}")
        catalog, version = props.get("ave_catalog"), taxonomy.get("version")
        if catalog == "latest" and version is not None:
            found.add("error", "taxonomy_version_mismatch", n, f"runs[{n}]: ave_catalog is \"latest\", which has no release, so the AVE taxonomy omits version, but it says {version!r}")
        elif isinstance(catalog, str) and catalog != "latest":
            want = catalog[1:] if catalog.startswith("v") else catalog
            if version is None:
                found.add("warn", "taxonomy_version_missing", n, f"runs[{n}]: the AVE taxonomy has no version; ave_catalog is {catalog!r}, so it should be {want!r}")
            elif version != want:
                found.add("error", "taxonomy_version_mismatch", n, f"runs[{n}]: the AVE taxonomy version is {version!r} but ave_catalog {catalog!r} means {want!r}")
        listed = {_dict(t).get("id") for t in _list(taxonomy.get("taxa"))}
        for f in extract_findings({"runs": [run]}):
            if f["ave_id"] not in listed:
                found.add("warn", "taxon_missing", f["ave_id"], f"runs[{n}]: {f['ave_id']} is cited by a result but has no taxon in the AVE taxonomy")
    if not any_result:
        found.add("warn", "no_results", None, "the SARIF has no results, so there is nothing to judge (a clean scan, or a tool that reports nothing)")
    return found.items()


# What: the report for one parsed document
# Why:  one place decides pass, warn and fail, so the command line and the tests agree
# How:  extraction, then the catalog checks when a catalog was given, then the SARIF checks when the document is SARIF.
#       With require_target, no catalog is an error (the class's component_type comes from the catalog) and output that is
#       not SARIF is a warning (the digest is judged in SARIF only). Errors are listed before warnings. `result` is fail
#       with any error, warn with any warning, else pass.
def check_document(doc, records=None, catalog_info=None, file=None, require_ids=False, require_target=False):
    sarif = is_sarif(doc)
    findings = extract_findings(doc)
    issues = []
    if sarif:
        issues += check_sarif(doc, catalog_info, require_ids, records, require_target)
    if require_target and records is None:
        issues.append(issue("error", "catalog_required", "--require-target reads each class's component_type from the catalog, so it needs --catalog"))
    if require_target and not sarif:
        issues.append(issue("warn", "target_not_judged", "--require-target judges SARIF output only; this output is not SARIF, so no target digest was looked for"))
    if records is None:
        issues.append(issue("warn", "catalog_not_supplied", "no --catalog was given, so the ids were not checked against a catalog"))
    else:
        issues += check_catalog(findings, records)
    if sarif and not findings and any(_list(_dict(run).get("results")) for run in _list(doc.get("runs"))):
        issues.append(issue("warn", "no_ave_ids", "the SARIF has results, but none names an AVE class"))
    elif not sarif and not findings:
        issues.append(issue("warn", "no_ave_ids", "no AVE id was found (a clean scan, or a format this checker does not read)"))
    issues.sort(key=lambda i: i["severity"] != "error")
    via = {}
    for f in findings:
        via[f["via"]] = via.get(f["via"], 0) + 1
    result = "fail" if any(i["severity"] == "error" for i in issues) else "warn" if issues else "pass"
    return {"result": result, "file": file, "format": "sarif" if sarif else "json",
            "extracted": {"count": len(findings), "via": via}, "catalog": catalog_info, "issues": issues}


# What: the report and exit status for one output file
# Why:  the command line and the tests share it
# How:  read the input and the catalog (an unreadable one is an error report), then check_document.
#       Exit 2 on any error, 1 on warnings with strict, else 0.
def run_check(path, catalog_path=None, strict=False, require_ids=False, require_target=False):
    failed = lambda i: ({"result": "fail", "file": str(path), "format": None, "extracted": {"count": 0, "via": {}}, "catalog": None, "issues": [i]}, 2)
    doc, problem = read_json(path)
    if problem:
        return failed(problem)
    records = info = None
    if catalog_path is not None:
        records, info, problem = load_catalog(catalog_path)
        if problem:
            return failed(problem)
    try:
        report = check_document(doc, records, info, file=str(path), require_ids=require_ids, require_target=require_target)
    except RecursionError:
        return failed(issue("error", "not_json", f"{path} is nested too deeply to read"))
    status = report["result"]
    return report, 2 if status == "fail" else 1 if (status == "warn" and strict) else 0


# What: the one line printed on stderr after a report
# Why:  the report is for machines; a person running the command wants the verdict and the first reason
# How:  the first error, else the number of warnings
def _summary(report):
    errors = [i for i in report["issues"] if i["severity"] == "error"]
    warnings = [i for i in report["issues"] if i["severity"] == "warn"]
    if errors:
        more = f" (+{len(errors) - 1} more errors, {len(warnings)} warnings)" if len(errors) > 1 or warnings else ""
        return f"ave_conformance: fail: {errors[0]['message']}{more}"
    if warnings:
        return f"ave_conformance: warn: {len(warnings)} warning(s), {report['extracted']['count']} AVE id(s) found"
    return f"ave_conformance: pass: {report['extracted']['count']} AVE id(s) found"


# What: the command line
# Why:  `extract` for scorers, `check` for tool authors and CI
# How:  see the header comment
def main(argv=None):
    parser = argparse.ArgumentParser(description="Extract the AVE ids a tool's output carries, and check the output against the AVE-in-SARIF spec.")
    sub = parser.add_subparsers(dest="command", required=True)
    ex = sub.add_parser("extract", help="print the AVE ids found in an output file, and how each was found")
    ex.add_argument("output")
    ck = sub.add_parser("check", help="judge an output file against the spec and a catalog file")
    ck.add_argument("output")
    ck.add_argument("--catalog", help="an AVE records file (a catalog release's ave-records.json or dist/ave-records-latest.json)")
    ck.add_argument("--strict", action="store_true", help="exit 1 when there are warnings")
    ck.add_argument("--require-ids", action="store_true", help="make a result that names no AVE class an error (default: a warning)")
    ck.add_argument("--require-target", action="store_true", help="make a result about an MCP server class with no SHA-256 target digest an error (needs --catalog; SARIF only)")
    args = parser.parse_args(argv)
    if args.command == "extract":
        doc, problem = read_json(args.output)
        if problem:
            print(f"ave_conformance: {problem['message']}", file=sys.stderr)
            return 2
        try:
            print(json.dumps(extract_findings(doc), indent=2))
        except RecursionError:
            print(f"ave_conformance: {args.output} is nested too deeply to read", file=sys.stderr)
            return 2
        return 0
    report, code = run_check(args.output, args.catalog, args.strict, args.require_ids, args.require_target)
    print(json.dumps(report, indent=2))
    sys.stdout.flush()
    print(_summary(report), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
