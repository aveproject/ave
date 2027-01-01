# What: computes the expected canonical bytes and digests for cases.json with the Python rfc8785 package
# Why:  the vectors are only worth having if a second, unrelated implementation (gen_node.mjs) gets the same bytes
# How:  prints one JSON object on stdout; build_vectors.py compares it with gen_node.mjs's output byte for byte
#       and stops if they differ
import hashlib, json, sys
import rfc8785

ALGORITHMS = {"sha-256": hashlib.sha256, "sha3-256": hashlib.sha3_256}


def digests(raw: bytes) -> dict:
    return {"canonical_hex": raw.hex(), **{name: fn(raw).hexdigest() for name, fn in ALGORITHMS.items()}}


def sorted_pairs(pairs: list) -> list:
    # the order the envelope defines: the UTF-8 bytes of the name, then the digest as the ASCII bytes of its hex
    return sorted(pairs, key=lambda p: (p[0].encode("utf-8"), p[1].encode("ascii")))


def envelope(pages: list) -> dict:
    # each tool object is digested on its own; the envelope is the digest of the sorted [name, digest] pairs,
    # once per hash algorithm, each over that algorithm's own tool digests
    tools = [t for page in pages for t in page]
    per_tool = [(t["name"], digests(rfc8785.dumps(t))) for t in tools]
    out = {"count": len(per_tool), "pairs": {}, "envelope_canonical_hex": {},
           "page_canonical_hex": [[rfc8785.dumps(t).hex() for t in page] for page in pages]}
    for alg, fn in ALGORITHMS.items():
        prs = sorted_pairs([[name, d[alg]] for name, d in per_tool])
        raw = rfc8785.dumps(prs)
        out["pairs"][alg] = prs
        out["envelope_canonical_hex"][alg] = raw.hex()
        out[alg] = fn(raw).hexdigest()
    ordered = sorted(per_tool, key=lambda p: (p[0].encode("utf-8"), p[1]["sha-256"].encode("ascii")))
    out["sorted_names"] = [name for name, _ in ordered]
    seen, listed = {}, []
    for name, d in ordered:
        pos = seen.get(name, 0)
        seen[name] = pos + 1
        listed.append({"name": name, "group_position": pos, **d})
    out["tools"] = listed
    return out


def pairs_case(case: dict) -> dict:
    prs = sorted_pairs(case["pairs"])
    raw = rfc8785.dumps(prs)
    return {"sorted_pairs": prs, "canonical_hex": raw.hex(), case["algorithm"]: ALGORITHMS[case["algorithm"]](raw).hexdigest()}


def main(path):
    cases = json.load(open(path, encoding="utf-8"))
    result = {"canon": {}, "envelope": {}, "pairs": {}, "instructions": {}}
    for c in cases["canon"]:
        obj = json.loads(c["input_text"]) if "input_text" in c else c["input"]
        result["canon"][c["id"]] = digests(rfc8785.dumps(obj))
    for c in cases["envelope"]:
        result["envelope"][c["id"]] = envelope(c["pages"])
    for c in cases["pairs"]:
        result["pairs"][c["id"]] = pairs_case(c)
    for c in cases["instructions"]:
        # the instructions string as received: its UTF-8 bytes, nothing normalized or trimmed, no JCS
        raw = c["instructions"].encode("utf-8")
        result["instructions"][c["id"]] = {"utf8_hex": raw.hex(), **{name: fn(raw).hexdigest() for name, fn in ALGORITHMS.items()}}
    # not compared: what each implementation does with integers outside the IEEE 754 safe range
    notes = {}
    for text in ("9007199254740991", "9007199254740992", "9007199254740993", "123456789012345680000"):
        try:
            notes[text] = rfc8785.dumps(json.loads('{"n":' + text + "}")).decode()
        except Exception as e:
            notes[text] = "ERROR " + type(e).__name__
    result["implementation_notes"] = {"large_integers": notes}
    json.dump(result, sys.stdout, sort_keys=True, indent=1)


main(sys.argv[1])
