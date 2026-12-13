# AVE Implementer Guide

AVE assigns stable ids to behavioral classes of flaws in agentic AI components.
Adding an `ave_id` to your tool's findings lets security teams deduplicate
findings across tools, link to each record's behavioral fingerprint and
indicators, and report against a shared vocabulary.

This guide covers how to get the records into your tool, how to keep them
current without depending on the network at scan time, and what your output
should say so that a finding can be reproduced later.

---

## Which pattern to use

| Your tool | Pattern | Network at scan time |
|---|---|---|
| CI scanner | [Bundle a pinned release](#pin-and-verify-a-release) and verify it at startup | None |
| Air-gapped or regulated environment | [Mirror a release](#air-gapped-use) on a connected host, verify it, transfer it, scan offline | None |
| A tool that only references ids | [Emit ids](#what-to-put-in-your-output) and [watch their status](#watching-status) | None |
| IDE, dashboard or assistant | [The API](#the-api), cached, with a bundled release as fallback | Lookups only |

Start from the offline patterns. The API at `api.aveproject.org` scales to zero,
runs at most one instance and allows 60 requests a minute per IP for each path.
That suits interactive lookups, but a scan should not depend on it. Mature
scanners work the same way: OSV-Scanner downloads its databases on a connected
host (`--download-offline-databases`) and then scans with `--offline` and no
network at all ([OSV-Scanner offline mode](https://google.github.io/osv-scanner/usage/offline-mode/)).

Whichever pattern you use, [mapping your rules to AVE ids](#map-your-rules-to-ave-ids)
comes first.

---

## Pin and verify a release

A catalog release is a [GitHub Release](https://github.com/aveproject/ave/releases)
tagged `vX.Y.Z`. It never changes after it is published, and carries three files,
and from v1.3.0 a fourth:

- `ave-records.json`: every published record, whatever its status, except drafts.
- `ave-records.manifest.json`: what the release is (below).
- `ave-taxonomy.json` (from v1.3.0): the SARIF taxonomy of exactly those records.
- `SHA256SUMS`: checksums of the data files.

The data files also carry a build provenance attestation, signed by the workflow
that built them. `v1.2.0` is the first release with these files.

Download a release and verify it. This needs network access, `curl`, `git`,
Python 3.8 or later and, for the last step, the [GitHub CLI](https://cli.github.com)
signed in to any GitHub account:

```bash
TAG=v1.2.0
mkdir -p "ave-$TAG"
for f in ave-records.json ave-records.manifest.json SHA256SUMS; do
  curl -fsSL -o "ave-$TAG/$f" "https://github.com/aveproject/ave/releases/download/$TAG/$f"
done

(cd "ave-$TAG" && sha256sum -c SHA256SUMS)
git -c advice.detachedHead=false clone -q --depth 1 --branch "$TAG" https://github.com/aveproject/ave ave-src
python3 ave-src/scripts/check_release_assets.py "ave-$TAG" --tag "$TAG" --git-dir ave-src
for f in ave-records.json ave-records.manifest.json; do
  gh attestation verify "ave-$TAG/$f" --repo aveproject/ave \
    --signer-workflow aveproject/ave/.github/workflows/catalog-release.yml
done
```

What each check proves:

- **`sha256sum -c`**: both files are the ones `SHA256SUMS` lists. This catches
  a damaged download. It cannot catch a forged release, because `SHA256SUMS`
  comes from the same place as the files.
- **`check_release_assets.py`**: the manifest describes the records file (its
  `sha256`, `record_count` and every record's `schema_version`), `release` is
  the tag, and `source_commit` is the commit the tag points at. It prints one
  line on success, for example `AVE v1.2.0: 89 records on schema 1.2.0, checksums
  match, source_commit a183155... (checked against the tag's commit).`
- **`gh attestation verify`**: the file was built by `catalog-release.yml` in
  `aveproject/ave`. This is the check that does not trust where you downloaded
  from. A file that differs by a single byte has no attestation and fails.

From v1.3.0 the release also carries `ave-taxonomy.json`, the AVE taxonomy for the SARIF you
emit ([AVE-in-SARIF](ave-in-sarif.md)), already stamped with the release's version, date and
download link. Download it with the other files; `sha256sum -c SHA256SUMS` then covers three
files, `check_release_assets.py` regenerates the taxonomy from the release's records and refuses a
release whose copy differs by a byte (pass `--repo owner/name` to verify a fork's release), and
the attestation check takes it too:

```bash
curl -fsSL -o "ave-$TAG/ave-taxonomy.json" "https://github.com/aveproject/ave/releases/download/$TAG/ave-taxonomy.json"
gh attestation verify "ave-$TAG/ave-taxonomy.json" --repo aveproject/ave \
  --signer-workflow aveproject/ave/.github/workflows/catalog-release.yml
```

The manifest of `v1.2.0`:

```json
{
  "release": "v1.2.0",
  "schema_version": "1.2.0",
  "record_count": 89,
  "generated_at": "2026-10-29T04:51:04.844Z",
  "source": "https://github.com/aveproject/ave",
  "sha256": "92e002e98cdd10f5de36e0ccfa80696b623cdadf302cc4d884f2a33b7fd94390",
  "source_commit": "a18315536706365021b514ab940392ed0805897e"
}
```

| Field | Meaning |
|---|---|
| `release` | The tag. A release number is the catalog's own; it is not the schema version, and the two move independently. |
| `schema_version` | The schema every record in the release validates against. |
| `record_count` | The number of records in `ave-records.json`. |
| `sha256` | The SHA-256 of `ave-records.json`. |
| `source_commit` | The `aveproject/ave` commit the files were built from: the tagged commit. |
| `generated_at`, `source` | When, and from which repository, the files were built. |

If any check fails, do not use the files. Download them again; if the second
download fails the same way, report it privately to aveproject.org@gmail.com
with the command's output. Keep using the release you had.

### Verify again at startup

Ship the three files with your tool, or install them beside it, and check them
each time the tool starts, before it reads a single record. A file truncated in
packaging or replaced on disk then stops the tool instead of quietly changing
its findings:

```python
import hashlib
import json
from pathlib import Path


def load_ave_catalog(directory):
    """Load a pinned AVE release, refusing one that does not match its manifest."""
    directory = Path(directory)
    manifest = json.loads((directory / "ave-records.manifest.json").read_text())
    raw = (directory / "ave-records.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest["sha256"]:
        raise RuntimeError(f"{directory}/ave-records.json does not match its manifest")
    records = json.loads(raw)
    if len(records) != manifest["record_count"]:
        raise RuntimeError(f"{directory}/ave-records.json does not hold {manifest['record_count']} records")
    return {r["ave_id"]: r for r in records}, manifest


AVE_RECORDS, AVE_CATALOG = load_ave_catalog("ave-v1.2.0")
print(AVE_CATALOG["release"], len(AVE_RECORDS))  # v1.2.0 89
```

If it raises, fall back to the previous release if you keep one; otherwise stop
and say why. Keep `AVE_CATALOG`: your output reports it
([What to put in your output](#what-to-put-in-your-output)).

### Tracking latest instead

`dist/ave-records-latest.json` on `main` is rebuilt on every change to
`records/`. It has a manifest, `dist/ave-records-latest.manifest.json`, with
`schema_version`, `record_count`, `generated_at` and `sha256` but no `release`
or `source_commit`, and it has no attestation. It is the right input for a
[status check](#watching-status). As the record set a scanner ships, it trades
reproducibility for freshness: if you use it, check its `sha256` against its
manifest and report that `sha256` in your output, because nothing else
identifies a snapshot of `latest`.

---

## Air-gapped use

The same files, staged on a connected host and carried across:

1. **Stage.** On a connected host, run the commands in
   [Pin and verify a release](#pin-and-verify-a-release). They leave the three
   verified files in `ave-$TAG/`.
2. **Transfer** that directory by whatever your environment allows. The clone in
   `ave-src/` is not needed on the other side.
3. **Check again** on the offline host. `sha256sum -c SHA256SUMS` catches damage
   in transit. The attestation check needs the network, which is why it runs
   in step 1.
4. **Configure** your tool with a stable path, and move that path to the new
   release only after the check passes, so a half-copied release is never live.
5. **Refresh** on a stated cadence. Releases are cut when records have changed,
   at most monthly unless a correction is urgent
   ([scaling spec, section 6](scaling-and-governance.md#6-catalog-releases)), so
   checking monthly is enough. When the newest tag is newer than yours, repeat
   from step 1.
6. **Never fetch at scan time.** A scan reads the staged directory and nothing else.

```bash
# On the connected host, after the commands in "Pin and verify a release"
tar -czf "ave-$TAG.tar.gz" "ave-$TAG"

# On the offline host, after the transfer
AVE_DIR=/opt/ave
TAG=v1.2.0
tar -xzf "ave-$TAG.tar.gz" -C "$AVE_DIR"
(cd "$AVE_DIR/ave-$TAG" && sha256sum -c SHA256SUMS) && ln -sfn "ave-$TAG" "$AVE_DIR/current"
```

Your tool reads `$AVE_DIR/current`, and verifies it again at startup as above.
If the check fails, `current` still points at the previous release: keep it,
and stage the new one again.

The newest release, for step 5 (on the connected host):

```bash
curl -fsS https://api.github.com/repos/aveproject/ave/releases/latest | jq -r .tag_name
```

---

## What to put in your output

Each finding carries the `ave_id` it maps to. Each run carries the catalog it
used, so that a finding can be checked later against the same records:

| Where | What | Value |
|---|---|---|
| Each finding | `ave_id` | `AVE-2026-00002` |
| The run | catalog | The manifest's `release`, such as `v1.2.0`, or `latest` if you track `dist/ave-records-latest.json` |
| The run | schema version | The manifest's `schema_version` |
| The run | records SHA-256 | The manifest's `sha256` |
| Each finding (optional) | target digest | The SHA-256 of the content you read from a remote server or registry, as 64 lowercase hex characters; for a tool list, one digest per tool, one for each tool you read, and one for the whole list (the envelope: the digest of the sorted `[name, digest]` pairs), and optionally a SHA3-256 beside the SHA-256; the server's `instructions` string, if it returns one, gets a digest of its own (`server-instructions`) |
| Each finding (optional) | digest scope | What was hashed (`tools-list`, `server-card`, `tool`, `tool-set`, `server-instructions`, or another named document) and how it was prepared (`jcs-rfc8785` or `bytes`) |
| Each finding (optional) | tools touched | The name and digest of each tool the finding is about (and the digest of the server's instructions, if it depends on them), so that a change to another tool does not invalidate it |
| The run (optional) | scan time | When the scan began and ended, in UTC, such as `2026-11-17T09:00:00Z` |
| The run (optional) | access context | `anonymous` or `credentialed:<label>`, the access the content was read under; a name for the access, never a credential |

A release tag can be downloaded again at any time. `latest` cannot, which is
why the SHA-256 goes in too.

The last five rows are for a scan that reads content from a remote server or
registry. A remote MCP server can change a tool description without changing its
version, so a finding describes the target at one moment, and the catalog alone
does not say which. A consumer that holds a stored finding follows one rule.

**Consumer rule.** Before relying on a stored finding, re-read the target and
compare digests. A mismatch means "rescan needed", never "fixed" and never "still
vulnerable". A finding with no digest can only be judged by its scan time.

With per-tool digests the rule has four outcomes: a tool the finding touched has changed (rescan needed); the touched tools and
the whole list are unchanged (the finding is not invalidated by this comparison); the touched tools are unchanged but the list
has changed (single-tool findings stand, cross-tool and whole-set findings need a combination rescan limited to the combinations
that include a new or changed tool); the access contexts differ (not comparable). Digests are compared only within one access
context, and a digest is scan provenance, not a runtime control: pinning approved tools in a client is a separate matter.
A scanner targeting MCP 2026-07-28 or later reads the server's `instructions` (digested as `server-instructions`) from the `server/discover` result, because there is no `initialize` result; for 2025-11-25 it reads them from the `initialize` result.

In SARIF these are `runs[].invocations[]` and `runs[].artifacts[]`; the
[spec](ave-in-sarif.md#run-and-artifact-properties-what-the-scan-read-recommended)
has the fields and a worked example.

**SARIF.** Follow [AVE-in-SARIF](ave-in-sarif.md): `result.ruleId` is the
`ave_id` (or, if your rules keep their own ids, `properties.ave_id` on each
result and on its rule, or a `relationships` link from the rule to the AVE
taxonomy with `taxa` on the result: the spec accepts all three), each AVE record
that produced a result has an entry in `tool.driver.rules`, and the catalog goes
in the run's property bag:

```json
{
  "runs": [{
    "properties": {
      "ave_catalog": "v1.2.0",
      "ave_schema_version": "1.2.0",
      "ave_records_sha256": "92e002e98cdd10f5de36e0ccfa80696b623cdadf302cc4d884f2a33b7fd94390"
    },
    "results": [{
      "ruleId": "AVE-2026-00002",
      "level": "error",
      "message": { "text": "Tool description contains directives aimed at the agent rather than describing the tool, at line 12" }
    }]
  }]
}
```

The spec has the full mapping, including the `rules` block, `taxonomies` and
which fields never belong on a rule.

**The AVE taxonomy.** Do not write the taxonomy block by hand. `dist/ave-taxonomy-latest.json` is
the AVE taxonomy as a SARIF `toolComponent`, generated from the records with a frozen `guid`, and
`scripts/build_taxonomy.py` builds the subset a scanner embeds, so names and links match the catalog:

```bash
python3 scripts/build_taxonomy.py --only AVE-2026-00001,AVE-2026-00075 --out -
```

Put that object in the run's `taxonomies`. `--records`, `--release`, `--release-date` and `--download-uri`
stamp it for a catalog release you pin. `python3 scripts/ave_conformance.py check` compares what you embed
with the catalog.

**Your own JSON.** The same fields, under whatever names fit your format:

```json
{
  "ave_catalog": "v1.2.0",
  "ave_schema_version": "1.2.0",
  "ave_records_sha256": "92e002e98cdd10f5de36e0ccfa80696b623cdadf302cc4d884f2a33b7fd94390",
  "findings": [
    { "rule_id": "your-rule-id", "ave_id": "AVE-2026-00002", "severity": "HIGH" }
  ]
}
```

The smallest useful integration is the `ave_id` on each finding. The run-level
fields are what make it reproducible. For people, link each id to
`https://aveproject.org/registry.html#<ave_id>`.

---

## Check your output

`scripts/ave_conformance.py` checks a tool's output. It uses the standard library only, never touches the network, and reads the catalog from a file you give it (a catalog release's `ave-records.json`, or `dist/ave-records-latest.json`):

```bash
python scripts/ave_conformance.py extract output.sarif
python scripts/ave_conformance.py check output.sarif --catalog ave-records.json
python scripts/ave_conformance.py check output.sarif --catalog ave-records.json --strict
python scripts/ave_conformance.py check output.sarif --catalog ave-records.json --require-ids
python scripts/ave_conformance.py check output.sarif --catalog ave-records.json --require-target
```

`extract` is tolerant: it prints the AVE ids found in the output as JSON, each with `via` (how it was found) and `where` (the artifact, or the JSON path for output that is not SARIF), so any tool's output can be scored whatever its format. It reads SARIF in any of the three forms (a result's `ruleId`; `properties.ave_id` on the result or its rule; or the AVE references in the rule's `relationships` and the result's `taxa`) and any JSON object with an `ave_id`, `AVEID`, `AveId` or `ave-id` key, or an `ave_ids` list, at any depth.

`check` is strict: it judges the output against [AVE-in-SARIF](ave-in-sarif.md) and the catalog file, and prints a JSON report to stdout (and a one-line verdict to stderr):

| Field | Holds |
|---|---|
| `result` | `pass`, `warn` or `fail` |
| `format` | `sarif`, or `json` for anything else (judged for its ids only) |
| `extracted` | how many ids were found, and how many by each `via` |
| `catalog` | the records file given: its path, SHA-256 and record count, and the `release` and `schema_version` from the manifest beside it when there is one |
| `issues` | each with a `severity`, a `code` and a `message`; the same problem on many results is one issue with a `count` |

The exit status is 0 for `pass` and for `warn`, 1 for `warn` with `--strict`, and 2 for `fail` or for input it cannot read (not JSON, empty, SARIF with no `runs`, a catalog that is not a records file).

| Severity | Code | The output has |
|---|---|---|
| error | `ave_id_malformed` | an id that is not `AVE-YYYY-NNNNN` |
| error | `rule_missing` | a result with no matching `rules[].id` in its run |
| error | `result_ave_id_missing`, `rule_ave_id_missing` | form B without `properties.ave_id` on the result, or on the rule |
| error | `id_mismatch` | a `ruleId` and a `properties.ave_id` that name different classes, or a result and its rule that do |
| error | `taxonomy_version_mismatch` | an AVE taxonomy `version` that is not `ave_catalog` without its `v` (or a `version` when `ave_catalog` is `latest`) |
| error | `taxonomy_guid_mismatch` | an AVE taxonomy whose `guid` is not AVE's (`5110b285-34d7-5334-94db-0308b24cfb49`) |
| error | `reference_guid_mismatch` | a `relationships` or `result.taxa` reference naming the component `AVE` with another `guid`; it is a different taxonomy and is not counted |
| error | `taxon_unknown` | a taxon in the AVE taxonomy whose id is not in the catalog given |
| error | `unknown_ave_id` | an id that is not in the catalog given |
| error | `scan_time_invalid` | an invocation's `startTimeUtc` or `endTimeUtc` that is not a UTC date and time |
| error | `digest_malformed` | an artifact that declares an `ave_digest_*` property and whose `hashes` is not an object, or whose `sha-256` or `sha3-256` is not 64 lowercase hex characters; the `hashes` of an artifact with no `ave_digest_*` property are not judged |
| error | `digest_canonicalization_invalid` | an `ave_digest_canonicalization` that is not `jcs-rfc8785` or `bytes` |
| error | `artifact_index_unresolved` | an `artifactLocation.index`, in a result's `locations` or `relatedLocations`, that is not a position in the run's `artifacts` |
| error | `access_context_invalid` | an `ave_access_context` that is not `anonymous` or `credentialed:` followed by a label of 1 to 64 characters from `A-Z`, `a-z`, `0-9`, `.`, `_`, `:` and `-`; the report never repeats the value |
| error | `digest_property_invalid` | an `ave_tool_name` that is not a non-empty string, an `ave_tool_name_position` that is not a whole number of 0 or more, an `ave_page_count` that is not a whole number of 1 or more, an `ave_tool_count` that is not a whole number of 0 or more, or an `ave_digest_canonicalization` other than `bytes` on a `server-instructions` artifact |
| error | `envelope_mismatch` | an envelope (`ave_digest_scope` `tool-set`) that differs from the one recomputed from the `tool` artifacts of the same server and access context in the run, or that counts fewer tools in `ave_tool_count` than the run lists |
| error (only with `--require-target`) | `target_digest_missing`, `catalog_required` | a result about an MCP server class (its record's `component_type` is `mcp_server`) that points at no artifact, or at one that does not declare a digest: it needs a valid `sha-256`, a non-empty `ave_digest_scope` and an `ave_digest_canonicalization` of `jcs-rfc8785` or `bytes`, so a bare `sha-256` fails; or `--require-target` with no `--catalog` to read the class from |
| error | `sarif_no_runs`, `not_json`, `input_unreadable`, `catalog_unreadable` | input the check cannot read |
| warn (error with `--require-ids`) | `no_ave_id` | a result whose `ruleId` is not an AVE id and that carries no `properties.ave_id` |
| warn | `not_active` | an id whose record is not `active`; a `merged` or `rejected` record is reported with its `merged_into` or `rejection_reason`, and any status other than `active` counts as not active |
| warn | `run_property_missing` | none of `ave_catalog`, `ave_schema_version`, `ave_records_sha256` on a run |
| warn | `catalog_sha_differs` | a run that says it used records other than the catalog file given |
| warn | `taxonomies_missing`, `taxonomy_version_missing`, `taxon_missing` | no AVE taxonomy, one without a `version`, or no taxon for a class a result cites |
| warn | `taxonomy_guid_missing` | an AVE taxonomy without a `guid` |
| warn | `taxon_name_differs` | a taxon whose `name` is not the catalog's title for that class |
| warn | `supported_taxonomies_missing` | results related to AVE classes, but `tool.driver.supportedTaxonomies` does not declare AVE |
| warn | `digest_incomplete` | an artifact that declares an `ave_digest_*` property but lacks a digest (`sha-256` or `sha3-256`), the scope or the canonicalization, or is a per-tool digest (scope `tool`) without `ave_tool_name`; a plain artifact hash with no `ave_digest_*` property is not judged |
| warn | `digest_algorithm_not_interoperable` | an artifact that carries `sha3-256` without `sha-256`: SARIF's hash-name registry has no SHA-3 name, so a consumer that computes only SHA-256 cannot verify it |
| warn | `envelope_not_recomputable` | an envelope that cannot be recomputed because only some of its tools are listed, or it has no `ave_tool_count`, or a listed tool lacks a name or a digest of that hash name, or two envelopes share one server and access context; the checker does not guess and does not fail |
| warn | `access_context_token_like` | a valid `credentialed:` label that starts with a token prefix such as `eyJ` or `ghp_`, or holds 32 or more hex characters in a row; the label names the access and never holds it, and the report never repeats it |
| warn | `tool_artifact_ambiguous` | two `tool` artifacts of one server with the same `ave_tool_name` and `ave_tool_name_position`, so a result cannot say which of two tools with one name it touched |
| warn | `scan_time_reversed` | an invocation whose `endTimeUtc` is earlier than its `startTimeUtc`; equal is fine, and it is only looked for when both are valid UTC times |
| warn (only with `--require-target`) | `target_not_judged` | output that is not SARIF, which `--require-target` does not read |
| warn | `no_results`, `no_ave_ids`, `catalog_not_supplied` | nothing to judge (no results, or results of which none names an AVE class), or no catalog to judge it against |

A result that names no AVE class is a warning, because a tool may report findings outside AVE in the same file (a cfgaudit rule with no AVE mapping, for example): the check judges the results that do name a class. `--require-ids` makes such a result an error, for a tool that means every result to be an AVE finding. The scan time and the target digest are judged only when the output carries them, and no output is required to; a digest is judged only on an artifact that declares an `ave_digest_*` property, and an ordinary SARIF artifact hash is left alone. `--require-target` is for a tool that scans remote MCP servers and means every such finding to carry a digest (a valid `sha-256` or `sha3-256`): it makes a missing one an error, and so is one that is only a bare SHA-256 with no `ave_digest_scope` or `ave_digest_canonicalization`, because such a digest cannot be compared across tools. It needs `--catalog` because the class comes from the record. A conforming output says nothing about whether the findings are right; it means a consumer can read which class each finding claims and which catalog the scan used.

---

## Watching status

An `ave_id` is never renumbered, reused or deleted. A record's status can still
change: schema 1.2.0 has `active`, `deprecated` and `draft`, and schema 1.3.0
([#104](https://github.com/aveproject/ave/issues/104)) added `merged` and
`rejected`. Catalog release `v1.3.0` is the first on schema 1.3.0 (`v1.2.0` and
earlier are on earlier schemas, with only `active` records), so a tool pinned to
an earlier release never meets the new statuses, and one tracking `latest` meets
them as soon as a change merges. A record that
leaves `active` stays in the published files with its full content. Treat any
status other than `active` as not active, and do not assume the list of
statuses is complete. Four records have left `active`: AVE-2026-00052, 00053,
00060 and 00061 are `rejected` (discussion #234). A tool that cites ids should
find out when another does.

Run a scheduled check against `dist/ave-records-latest.json`, which shows a
status change as soon as it is merged, before the next release. This workflow,
for your own repository, opens an issue when a cited id is not `active`. It
reads the ids from a file, `ave-ids.txt`; change that line to read them from
wherever your mapping lives. It follows cfgaudit's
[`check-ave-ids.yml`](https://github.com/cfgaudit/cfgaudit/blob/main/.github/workflows/check-ave-ids.yml)
([cfgaudit/cfgaudit#720](https://github.com/cfgaudit/cfgaudit/pull/720)), which
reads its ids from its own rule map.

```yaml
name: Check AVE ids

on:
  schedule:
    - cron: "0 8 * * 1"  # Mondays, 08:00 UTC
  workflow_dispatch:

permissions:
  contents: read

jobs:
  check:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Check that every AVE id this tool cites is still active
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GH_REPO: ${{ github.repository }}
        run: |
          set -euo pipefail
          ids=$(grep -oE 'AVE-[0-9]{4}-[0-9]{5}' ave-ids.txt | sort -u || true)
          if [ -z "$ids" ]; then
            echo "::error::no AVE ids found in ave-ids.txt"
            exit 1
          fi
          curl -fsSL -o ave-latest.json \
            https://raw.githubusercontent.com/aveproject/ave/main/dist/ave-records-latest.json
          if ! jq -e 'type == "array" and length > 0' ave-latest.json > /dev/null; then
            echo "::error::dist/ave-records-latest.json is not a non-empty JSON array"
            exit 1
          fi

          for id in $ids; do
            status=$(jq -r --arg id "$id" 'map(select(.ave_id == $id))[0].status // "missing"' ave-latest.json)
            echo "$id: $status"
            if [ "$status" != "active" ]; then
              title="AVE update: $id is $status"
              open=$(gh issue list --state open --search "\"$title\" in:title" --json number --jq length)
              if [ "$open" = "0" ]; then
                gh issue create --title "$title" --body "\`$id\` is \`$status\` in aveproject/ave's published records. Read why, and whether another record replaces it: https://github.com/aveproject/ave/commits/main/records/$id.json. Then move or drop the rules that emit it."
              fi
            fi
          done
```

A `missing` id is a mistake in your mapping, since ids are never deleted (or a
draft, which the published files leave out).

When a cited id is no longer `active`:

- **`deprecated`**: superseded by a better understanding of the same class.
  [GOVERNANCE.md](../../GOVERNANCE.md) requires a note explaining why, and no
  field holds it, so read the record and the change that deprecated it (the
  link in the issue). If the note names a record to use instead, move your
  rules there; otherwise drop the mapping and say so in your documentation.
- **`merged`** (schema 1.3.0): a duplicate or sub-case of another record.
  `merged_into` names the surviving record; move your rules to it.
- **`rejected`** (schema 1.3.0): found not to be a distinct behavioral class.
  `rejection_reason` says why and links the public decision; drop the mapping.

---

## The API

`https://api.aveproject.org` serves the same records for lookups. Use the `/v1`
paths. The unversioned paths (`/records/{ave_id}` and so on) are aliases kept
for existing callers, with identical bodies and headers.

| Path | Returns |
|---|---|
| `GET /v1/` | Service status, `api_version`, `schema_version`, `record_count`, and a `catalog` object for the data it serves |
| `GET /v1/records` | Every record |
| `GET /v1/records/{ave_id}` | One record, or `404` for an unknown id |
| `GET /v1/records/{ave_id}/mitigation` | The record's `mitigation` object |
| `GET /v1/search?q=...` | Records whose title, description, attack class or behavioral fingerprint contains the term |
| `GET /v1/releases` | The catalog releases, and which of them can be pinned |

Every data response says which data answered it:

| Header | Value |
|---|---|
| `AVE-API-Version` | `1` |
| `AVE-Catalog` | `latest`, or the release tag when pinned |
| `AVE-Records-SHA256` | The SHA-256 of the record set that answered |
| `AVE-Schema-Version` | That record set's schema version |
| `AVE-Source-Commit` | The commit it was built from, on pinned releases |
| `ETag`, `Last-Modified` | For conditional requests |
| `Cache-Control` | `public, max-age=300` for `latest`; `public, max-age=86400, immutable` for a release |

Send an `ETag` back as `If-None-Match` and an unchanged answer is a `304` with
no body. Add `?release=vX.Y.Z` to any data path to pin it: the API downloads
that release and runs the same checks as `check_release_assets.py` before it
serves anything. An unknown tag is a `404`, and a release that fails the checks
is a `502` and is never served.

```bash
URL=https://api.aveproject.org/v1/records/AVE-2026-00001
curl -s -D - -o /dev/null "$URL"                      # AVE-* headers and an ETag
ETAG=$(curl -s -D - -o /dev/null "$URL" | tr -d '\r' | awk -F': ' 'tolower($1) == "etag" {print $2}')
curl -s -o /dev/null -w '%{http_code}\n' -H "If-None-Match: $ETAG" "$URL"   # 304
curl -s -D - -o /dev/null "$URL?release=v1.2.0"      # AVE-Catalog: v1.2.0
```

Limits to design around: 60 requests a minute per IP for each path (`429`
beyond that), one instance, and scale-to-zero, so the first request after a
quiet spell is slow. It answers `GET` only; `HEAD` is a `405`.

A cached lookup that falls back to the release you bundled:

```python
import httpx

API = "https://api.aveproject.org/v1"
_cache = {}  # ave_id -> (etag, record)


def lookup(ave_id, bundled):
    """One record: from the API when it answers, else the last copy, else the bundled release."""
    etag, record = _cache.get(ave_id, (None, None))
    try:
        resp = httpx.get(f"{API}/records/{ave_id}", headers={"If-None-Match": etag} if etag else {}, timeout=5)
    except httpx.HTTPError:
        return record or bundled.get(ave_id)
    if resp.status_code == 304:
        return record
    if resp.status_code == 200:
        _cache[ave_id] = (resp.headers.get("ETag"), resp.json())
        return _cache[ave_id][1]
    if resp.status_code == 404:
        return None
    return record or bundled.get(ave_id)  # 429 or 5xx: degrade, do not fail


record = lookup("AVE-2026-00001", AVE_RECORDS)  # AVE_RECORDS from load_ave_catalog above
```

---

## Schema versions

Every record states its `schema_version`, and every record in a release has the
release's `schema_version` (`check_release_assets.py` checks this). Validate a
record against the versioned schema it names,
`schema/ave-record-<schema_version>.schema.json` (JSON Schema 2020-12), never
against the alias `schema/ave-record.schema.json`, which moves to the newest
version:

```python
import json
from pathlib import Path

import jsonschema  # pip install jsonschema

records = json.loads(Path("ave-v1.2.0/ave-records.json").read_text())
validators = {}
for record in records:
    version = record["schema_version"]
    if version not in validators:
        schema = json.loads(Path(f"ave-src/schema/ave-record-{version}.schema.json").read_text())
        validators[version] = jsonschema.Draft202012Validator(schema)
    validators[version].validate(record)
print(f"{len(records)} records valid")  # 89 records valid
```

`ave-src` is the clone from [Pin and verify a release](#pin-and-verify-a-release).
Without a clone, fetch the file from the tag:
`https://raw.githubusercontent.com/aveproject/ave/v1.2.0/schema/ave-record-1.2.0.schema.json`.

Scores are not comparable across major versions. Schema 2.0.0 moved scoring to
the OWASP AIVSS v0.8 equation: `aivss.aars` and `aivss.thm` mean different things
in 1.x and 2.x, and the `aarf` keys differ (`data_access` and
`external_dependencies` became `context` and `opacity`). A consumer that reads the
`aivss` object should branch on the major version of `schema_version`, and should
not compare a score from a 1.x release with one from a 2.x release. The catalog
release v1.2.0 and earlier carry 1.x scores.

A versioned schema file never changes once published, not even for a typo, and
neither do the `dist/ave-records-v<schema>.json` snapshots.
`schema/frozen-artifacts.json` holds their SHA-256s, and
`tests/test_frozen_artifacts.py` fails any change to them. A correction ships
in the next version.

---

## Map your rules to AVE ids

To emit AVE ids you need a table from your own rule ids to AVE ids.

**Build your own.** The crosswalks in [`crosswalks/`](../../crosswalks/)
(`<tool>-to-ave.json`, listed in the README's
[Framework crosswalks](../../README.md#framework-crosswalks)) show the format
and the reasoning for each mapping. Build the same for your rules. A rule with
no matching record stays unmapped; do not force it onto the nearest id.

**Ask for one.** Open an issue in this repository with your scanner's detection
categories, and the maintainer will help map them and publish the crosswalk.

---

## Records as enforcement input

The records are not only for scanning files after they are written. Their
`indicators_of_compromise` and `behavioral_fingerprint` are specific enough to
drive a check before an action runs.

[AVE-2026-00048](https://aveproject.org/registry.html#AVE-2026-00048) (unsafe
agent delegation chain) lists "Skill contains delegation instruction with full
access or inherit permissions language" and "Sub-agent spawned without explicit
tool allowlist in the delegation instruction" among its indicators. A gateway
between an agent and its ability to spawn sub-agents can check for exactly those
two conditions and block the spawn, or ask for confirmation, before it happens.

That is enforcement built on AVE, using the records as its input. AVE itself
does not enforce anything; see the README's
[What AVE is not](../../README.md#what-ave-is-not).

---

## Contact

Open an issue at [github.com/aveproject/ave](https://github.com/aveproject/ave) or email
aveproject.org@gmail.com.

Maintaining a scanner? Submit a crosswalk PR, and we will help with the mapping.
