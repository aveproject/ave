# How the scan digest vectors are made

`../vectors.json` holds the expected canonical bytes and digests for the scan digest convention in
`docs/specs/ave-in-sarif.md`. Every value in it was produced by two unrelated RFC 8785 (JCS)
implementations that also did their own sorting, and the build stops if they differ in any byte.

| Implementation | Language | Version used |
|---|---|---|
| `rfc8785` | Python | 0.1.4 |
| `canonicalize` | JavaScript (Node) | 4.0.0 |

`cases.json` is the source: the inputs, and the `relations` that say which digests must be equal and
which must differ. The expected values are never typed in by hand. Its sections:

| Section | What it holds |
|---|---|
| `canon` | single JSON documents: key order, whitespace, Unicode forms, escapes, number forms, array order, and tool objects changed by a zero-width space (U+200B), a bidirectional control character (U+202E) or an appended instruction |
| `envelope` | tool lists split into pages. Each tool is digested on its own, and the envelope is the digest of the sorted `[tool name, tool digest]` pairs, once for each hash name |
| `pairs` | `[name, digest]` pairs given directly, in several orders, with equal names, equal pairs, an empty list and names that need escapes: what a reader holding only the per-tool digests recomputes |
| `instructions` | the server's `instructions` string as received, hashed as its UTF-8 bytes with nothing normalized or trimmed: a zero-width space, a trailing line break, NFC against NFD, and a call-this-next line moved from a tool description into the instructions. Each entry names the tool list (`envelope` case) of its server, and the envelope does not depend on the instructions |
| `paging` | which reads of a paged list are a paging inconsistency (an identical object on two pages, read the list again) and which are a real duplicate (the same name on different objects, keep both) |
| `relations` | which digests must be equal and which must differ |

```bash
pip install rfc8785==0.1.4
npm install canonicalize@4.0.0
python gen_py.py cases.json > out_py.json
node gen_node.mjs cases.json > out_node.json
python build_vectors.py cases.json out_py.json out_node.json ../vectors.json "$(python3 --version | cut -d' ' -f2)" "$(node --version)"
```

The test `tests/test_scan_digest_vectors.py` checks the file with the standard library alone, and
recomputes every canonical form when `rfc8785` is installed. Run the commands above from this folder.

Numbers outside the IEEE 754 safe integer range are not vectors: the Python package refuses them and
the Node package rounds them, so no digest is defined for them (see `implementation_notes` in the
vector file and RFC 8785, section 3.2.2.3 and the I-JSON rules it requires).
