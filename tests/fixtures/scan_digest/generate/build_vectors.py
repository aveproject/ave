# What: merges cases.json with the output of the two independent JCS implementations into ../vectors.json
# Why:  a vector is only trusted when two unrelated implementations produced the same bytes; one that differs stops the build
# How:  python build_vectors.py cases.json out_py.json out_node.json ../vectors.json <python version> <node version>
#       (out_py.json is gen_py.py's output, out_node.json is gen_node.mjs's; see README.md)
import json
import sys


def disagreements(a, b, path=""):
    if type(a) is not type(b):
        return [path]
    if isinstance(a, dict):
        keys = sorted(set(a) | set(b))
        return [d for k in keys for d in (disagreements(a[k], b[k], f"{path}/{k}") if k in a and k in b else [f"{path}/{k}"])]
    if isinstance(a, list):
        return [path + ":length"] if len(a) != len(b) else [d for i, (x, y) in enumerate(zip(a, b)) for d in disagreements(x, y, f"{path}[{i}]")]
    return [] if a == b else [path]


def main(cases_path, py_path, node_path, out_path, py_version, node_version):
    cases = json.load(open(cases_path, encoding="utf-8"))
    py, node = json.load(open(py_path, encoding="utf-8")), json.load(open(node_path, encoding="utf-8"))
    bad = (disagreements(py["canon"], node["canon"], "canon") + disagreements(py["envelope"], node["envelope"], "envelope")
           + disagreements(py["pairs"], node["pairs"], "pairs") + disagreements(py["instructions"], node["instructions"], "instructions"))
    if bad:
        sys.exit("the two implementations disagree, stopping: " + ", ".join(bad[:10]))
    vectors = {
        "format": "ave-scan-digest-vectors/1",
        "about": "Expected canonical bytes and digests for the scan digest convention in docs/specs/ave-in-sarif.md. 'canon' entries are single JSON documents. 'envelope' entries are a tool list split into pages: each tool is digested on its own, then the envelope is the digest of the sorted [tool name, tool digest] pairs. 'pairs' entries start from the pairs themselves. 'relations' say which digests must be equal and which must differ. Every digest is of the UTF-8 canonical bytes given in hex.",
        "canonicalization": "RFC 8785 (JCS). String contents are never altered: no Unicode normalization, no whitespace change, no case change. Array order is kept.",
        "paging": "Each 'paging' entry names an 'envelope' case read from a server that returns its tools in pages, says how the scanner classifies that read (consistent, paging_inconsistency or real_duplicate) and what it does (none, read_again or keep). An object with identical canonical bytes on two pages is a paging inconsistency; the same name on different objects is a real duplicate.",
        "instructions_digest": "hash of the UTF-8 bytes of the 'instructions' string of the server exactly as received, after JSON decoding and nothing else: no Unicode normalization, no trimming, no change of line ends, no JCS. An 'instructions' entry names the 'envelope' case that is the server's tool list; the envelope does not depend on the instructions.",
        "tool_digest": "hash of the canonical bytes of one tool object exactly as returned, with no field left out",
        "envelope_digest": "hash of the canonical bytes of the array of [tool name, tool digest] pairs, one pair for every tool object of every page, sorted by the UTF-8 bytes of the name and then by the digest as written in lowercase hex; the tool digest is of the same algorithm as the envelope, so a holder of the pairs alone can recompute it",
        "generated_by": {
            "agreement": f"{len(cases['canon'])} canon, {len(cases['envelope'])} envelope and {len(cases['pairs'])} pairs and {len(cases['instructions'])} instructions cases agree byte for byte between the two implementations",
            "python": {"package": "rfc8785", "version": "0.1.4", "python": py_version},
            "node": {"package": "canonicalize", "version": "4.0.0", "node": node_version},
        },
        "implementation_notes": {
            "large_integers": {
                "about": "Not a vector. The same JSON text with an integer outside -(2^53)+1 .. (2^53)-1 is refused by one implementation and rounded silently by the other, so no digest is defined for it; RFC 8785 requires numbers to be expressible as IEEE 754 doubles.",
                "python_rfc8785": py["implementation_notes"]["large_integers"],
                "node_canonicalize": node["implementation_notes"]["large_integers"],
            }
        },
        "canon": [],
        "envelope": [],
        "pairs": [],
        "instructions": [],
        "instruction_moves": cases["instruction_moves"],
        "paging": cases["paging"],
        "relations": cases["relations"],
        "notes": cases["notes"],
    }
    for c in cases["canon"]:
        vectors["canon"].append({**c, **py["canon"][c["id"]]})
    for c in cases["envelope"]:
        vectors["envelope"].append({**c, **py["envelope"][c["id"]]})
    for c in cases["pairs"]:
        vectors["pairs"].append({**c, **py["pairs"][c["id"]]})
    for c in cases["instructions"]:
        vectors["instructions"].append({**c, **py["instructions"][c["id"]]})
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(vectors, f, indent=1, ensure_ascii=True)
        f.write("\n")
    print(f"wrote {out_path}: {len(vectors['canon'])} canon, {len(vectors['envelope'])} envelope, {len(vectors['pairs'])} pairs, {len(vectors['instructions'])} instructions, {len(vectors['relations'])} relations")


main(*sys.argv[1:7])
