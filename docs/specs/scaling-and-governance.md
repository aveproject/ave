# Scaling and governance

How AVE handles growth, versioning, and correction as the corpus and its
review process scale. Written at 59 records, deliberately, not after
scale made it urgent.

## 1. Record-growth discipline

A new AVE record requires a genuinely distinct behavioral mechanism, not
an organizational wrapper around coverage that already exists.

**The precedent this guards against, stated directly.** MITRE's CWE
version 4.19 added twelve new entries. Per independent analysis, zero
described actual weaknesses; all twelve were organizational containers
mirroring OWASP's Top Ten 2025 categories. The same release had 903
entries with "major changes," overwhelmingly metadata cleanup rather
than substantive content. This is documented behavior in the taxonomy
AVE is closest in kind to, not a hypothetical risk. AVE is small enough
right now that this policy is cheap to hold; it gets expensive to
introduce after the fact.

**The mechanical test** for whether something is a genuine new class or
a mutation of an existing one is owned by a separate, dedicated policy
(tracked in its own issue, credited to the community member who raised
it), not restated here. This document states the principle the test
serves.

**Named anti-pattern**: a record whose entire content is "this other
framework's category, applied to agentic AI" is not a record. A record
earns its place with the same evidentiary bar as every other AVE record,
a real disclosed incident, a real CVE, real published research describing
an actual mechanism, not a cross-reference to another taxonomy's name.

**Review authority**: currently one maintainer, matching CWE's own actual
practice (MITRE's team, not the community, moves submissions through
review) more closely than it might appear. This is the current state,
not the permanent one; a second maintainer with real review authority is
a tracked, active goal, not an afterthought.

## 2. Schema versioning policy

The pattern already in practice, stated as policy so it doesn't depend on
being reverse-engineered from file names.

**The alias, always current**: `schema/ave-record.schema.json` and
`dist/ave-records-latest.json`. These update in place with every change.

**Frozen versioned snapshots, permanent once published**:
`schema/ave-record-X.Y.Z.schema.json` and `dist/ave-records-vX.Y.Z.json`.
Never edited retroactively, including typo fixes; a correction ships in
the next version, not a silent edit to a version already published and
potentially already depended on by an implementer who pinned to it.

Freezing is enforced, not only stated. `schema/frozen-artifacts.json` records the
SHA-256 of every frozen file, and `tests/test_frozen_artifacts.py` fails when one of
those files changes or disappears, and also when a change removes or rehashes an
entry compared with where it left its base branch. The alias and
`dist/ave-records-latest.*` are deliberately not in that list: they move.

A `dist/ave-records-vX.Y.Z.json` snapshot is named after a schema version, not a
catalog release: it is the first record set published for that schema version. The
record set an implementer pins between schema versions is a catalog release
(Section 6).

**Compatibility, which decides the version bump.** Compatibility is defined for
consumers of published records.

- A **minor** version never removes or renames a field, never changes a field's
  meaning, and never narrows an existing type, enum or pattern. It may add optional
  fields, widen enums, and add a requirement that every record AVE publishes already
  satisfies in the same release.
- Anything else is a **major** version.
- **Consumers must treat any `status` other than `active` as not active, and must
  not assume an enum's list of values is complete.** This is what lets an enum widen
  in a minor version. Without it, a consumer that only filters out `deprecated`
  would read a `merged` or `rejected` record (Section 3) as active.

Under this rule:

- An additive, optional field is minor (1.1 to 1.2).
- Adding the `merged` and `rejected` statuses, with `merged_into` and
  `rejection_reason` required on them, is minor (1.2 to 1.3): no published record
  had either status when they were added.
- Requiring the framework keys (#178) is minor only once every published record
  carries them.
- Removing or renaming a field, or changing a field's meaning, is major (1.x to 2.0).
- Moving scoring to the OWASP AIVSS v0.8 equation changed what `aivss.aars` and
  `aivss.thm` mean and replaced two `aarf` keys, so it is major (1.3 to 2.0, #399).

Every record must validate against the schema version it declares in its
own `schema_version` field, enforced in CI: `scripts/validate_records.py` looks up
`schema/ave-record-<schema_version>.schema.json` for each record and rejects a
version that has no file.

**Shipping an optional field after a release.** It goes into the next minor
version as a new versioned file, `schema/ave-record-X.(Y+1).0.schema.json`, with the
alias updated to match. Every record's `schema_version` is bumped with a one-line
edit, the build writes the new `dist/ave-records-vX.(Y+1).0.json` snapshot and its
manifest, and the new schema file and snapshot pair are added to
`schema/frozen-artifacts.json`. Nothing already frozen is touched.

**History, and why 1.2.0 exists.** The rules above were not followed at first, and
1.2.0 is where they start being enforced. The `v1.1.0` GitHub Release (2026-06-24)
was a catalog release: 51 records on schema 1.0.0, with an asset named
`ave-records-v1.1.0.json`; its tag holds no 1.1.0 schema file. The versioned
`schema/ave-record-1.1.0.schema.json` was created afterwards (#37, 2026-07-11), and
`dist/ave-records-v1.1.0.json` on 2026-07-19 (#63) with 59 records on schema 1.1.0,
so two different files carry the name `ave-records-v1.1.0.json`. The 1.1.0 schema
then took eight optional properties in place: `evidence_method`, `evidence_vantage`
and `verification_basis` (commit `038dbf6`, #226, resolving #222);
`missing_control`, `security_boundary` and `vulnerability_rationale` (#231);
`framework_sources` (#247, extended by #256 and #266); and `revisions` (#323). The
same sync widened the `evidence_basis_engines` enum with `external_authority`. The
1.0.0 file was edited twice after its tag: #24 added `prompt` to the
`component_type` enum and reworded three descriptions, and #166 changed its `$id`,
which the v1.0.0 release notes had called permanent, when the old host was retired.
None of these changes narrowed anything, so together they are a minor version:
1.2.0 is the 1.1.0 schema as it stood, published under its own number. From 1.2.0
on, the 1.0.0, 1.1.0 and 1.2.0 files are frozen exactly as they stand, and
`dist/ave-records-v1.1.0.json` and `dist/ave-records-v1.2.0.json` with them.
Schema 1.3.0 (#104) is the first version shipped by the process above from the
start; its schema file and `dist/ave-records-v1.3.0.json` are frozen the same way.
Schema 2.0.0 (#399) is the first major version: it moved scoring from AVE's own
equation (the AIVSS v0.5 equation with the v0.8 Mitigation_Factor added, #395) to the
OWASP AIVSS v0.8 equation, re-scored every record, and froze its own schema file and
`dist/ave-records-v2.0.0.json`. Nothing already frozen was touched: schema 1.3.0 and
the catalog release v1.2.0 keep the 1.x scores.

## 3. Deprecation policy

Modeled directly on CVE's own approach: a rejected or superseded entry is
never deleted, stays permanently resolvable, with a stated reason.

**No published `ave_id` is ever deleted or reused.** Hard rule. An
implementer or a citation that already depends on an ID must never find
it silently gone.

**`status` gains values beyond `active`**:

- `deprecated`: superseded by better understanding of the same class.
  Content stays, a note explains why it's no longer primary.
- `merged`: a genuine duplicate or sub-case of another record. Adds
  `merged_into`, pointing at the surviving `ave_id`, which must be an
  `active` record, so merges never chain or loop. The merged record's
  own content and ID remain permanently resolvable.
- `rejected`: found invalid, not a real distinct class. Adds
  `rejection_reason`, free text that links the public decision (an issue
  or discussion). Stays resolvable, matching CVE's own REJECT state.

A record that leaves `active` keeps its full field set, whatever its new
status. Consumers treat every status other than `active` as not active
(Section 2).

**Implementation note**: schema 1.3.0 implements this section (#104).
`status` gains `merged` and `rejected`; `merged_into` is required when a
record is `merged` and `rejection_reason` when it is `rejected`; every
status except `draft` requires the full field set. `scripts/validate_records.py`
checks what the schema cannot: each field only on its own status, no
record merged into itself, a merge target that exists and is `active`, and
a `rejection_reason` that links a GitHub issue or discussion. The note a
`deprecated` record carries has no dedicated field.

## 4. Crosswalk discipline

Two checks that apply to every crosswalk AVE builds or submits. Both are
the same discipline: confirm how the external thing actually behaves, not
how it looks.

### 4.1 Numbering caution

External frameworks still being drafted (OWASP's MCP Top 10 has not
been formally ratified as of this writing) get independently
interpreted by every project that adopts them early. Two projects can
both number their own categories MCP01 through MCP10 and mean entirely
different things by the same number, confirmed directly during the
Ramparts crosswalk (issue #138): Ramparts' MCP03 is Excessive Agency,
AVE's MCP03 is Tool Poisoning, unrelated categories sharing a number by
coincidence, not agreement.

**Any crosswalk to an external tool's own OWASP MCP Top 10 tagging
must match by category meaning, not by tag number.** Matching by number
alone will silently produce wrong pairings whenever the external
project drafted its own reading independently, which is the common
case for an unratified standard, not the exception. This applies
symmetrically: if another project ever crosswalks to AVE's own
`owasp_mcp` field by number rather than meaning, the same risk runs the
other way.

### 4.2 Submitting content into an external project's repository

A crosswalk that is correct at the mapping level can still be defective at
the mechanical level, by being written into a file the target project does
not actually hand-author. Before proposing content into any external
project's repository, confirm how that project builds the file being
edited. Three checks, in order, every time:

1. **Is the target file generated or hand-authored?** Look for a
   generator script referencing the target path (`grep -rn
   "data/entries\|generate" scripts/`, or that project's equivalent)
   before assuming the file can be edited directly.
2. **If it is generated, find the registration mechanism.** A manifest, a
   config listing what feeds the generator, a `FRAMEWORK_FILES`-style
   registry, whatever that project's own convention is. Register the new
   source. Do not append to the generator's output and assume it
   persists.
3. **Run the generator locally against the proposed change**, where the
   project's tooling allows it. If the entry disappears or is
   overwritten, that is the defect, found before submission instead of
   after.

**The precedent this guards against, stated directly.** AVE's four-record
pilot into the GenAI Data Security Initiative
(`GenAI-Security-Project/GenAI-Data-Security-Initiative#66`, closed
2026-09-14, not merged) hand-appended its entries to
`data/entries/ASI02/04/05.json` with no `FRAMEWORK_FILES` registration and
no registry entry. Those files are generated. That project's maintainer
identified it directly in the close: the next run of their own generator
would have silently deleted every AVE entry. The PR closed primarily on a
separate governance question, that AVE does not yet meet that project's
independent-governance bar, so the defect never had to be paid for. It was
still real, and reading the target repo's build before writing into it
would have caught it.

**A prior submission that did not need this check is not evidence the
check can be skipped.** The OpenCRE pilot (`OWASP/OpenCRE#1017`) and the
OWASP MCP Top 10 finding (`OWASP/www-project-mcp-top-10#52`) went into
hand-authored content and plain issue text, so neither exercised a
generator at all. Every project's real build process is different, and the
only way to know which kind a target is, is to check that target.

**Resubmission is gated on the governance question, not on this defect.**
Fixing the registration mechanics does not make a closed submission ready
to reopen where it closed on independent governance. That is a separate
question on its own timeline (Section 1, review authority).

## 5. ID stability policy

The pieces of this guarantee already exist scattered across Sections 2
and 3 above; this section states it once, directly, as a policy
commitment a compliance-minded reader or implementer can cite without
reconstructing it from elsewhere in this document.

**An AVE ID, once published, is never renumbered or reused. Full
stop.** No exception exists for a record later found to be mistaken,
redundant, or poorly scoped, that is what `deprecated`, `merged`, and
`rejected` status exist for (Section 3), not a reason to free up a
number.

**A record's content can be revised as evidence improves; its
identifier cannot.** Description, remediation, severity, AIVSS score,
and every other field are expected to be corrected when a better
understanding of the same behavioral class emerges, the way any of
this project's own corrections passes have done. None of that touches
the `ave_id` itself. The number is a permanent pointer; what it points
at is allowed to get more accurate over time.

**A deprecated or merged record keeps its own number.** If
`AVE-2026-00019` is later found to be a variant of `AVE-2026-00007`,
`00019` does not get deleted, freed, or handed to a future unrelated
record, it is marked `merged` with `merged_into` pointing at `00007`
(Section 3), and `00019` itself stays permanently resolvable at its own
URL with its own history intact.

**This is a commitment this project holds itself to going forward, not
a description of what has merely happened so far.** Nothing has yet
forced a real test of this guarantee at scale; stating it as policy
now, while the corpus is still small, is deliberately the same
discipline Section 1 already applies to record-growth: cheap to commit
to early, expensive to retrofit credibly after an implementer has
already depended on a number that then moved.

## 6. Catalog releases

A schema version describes the shape of a record. A catalog release is a fixed,
checksummed copy of the record set itself, published on its own cadence, the way
the CVE List publishes baseline and delta archives and OSV publishes `all.zip`.
The two are numbered separately.

**Three kinds of record file:**

| File | What it is | Changes? |
|---|---|---|
| `ave-records.json` on the GitHub Release `vX.Y.Z` | The record set as of that catalog release | Never; the next release is a new tag |
| `dist/ave-records-latest.json` | The current record set | On every change to `records/` |
| `dist/ave-records-v<schema>.json` | The first record set published for that schema version | Never; frozen (Section 2) |

**Releases are GitHub Releases tagged `vX.Y.Z`**, continuing `v1.0.0` and `v1.1.0`.
`v1.2.0` happens to ship schema 1.2.0; after it the two numbers move independently.

**Catalog SemVer:**

- Patch: corrections to existing records only, no new ids.
- Minor: new records, or a minor schema version.
- Major: a major schema version, or any change to what an id means.

**Assets on every release:**

- `ave-records.json`: every non-draft record, built by `scripts/build-records.js`,
  the same script that writes `dist/`, from `records/` at the tagged commit.
- `ave-records.manifest.json`: `release`, `schema_version`, `record_count`,
  `generated_at`, `source`, `sha256` (of `ave-records.json`) and `source_commit`,
  the tagged commit.
- `ave-taxonomy.json` (from v1.3.0): the SARIF taxonomy (see
  `docs/specs/ave-in-sarif.md`) of exactly this release's records, built by
  `scripts/build_taxonomy.py` from `ave-records.json`, with the release's own
  version, the manifest's `generated_at` date and its own download URL.
- `SHA256SUMS`: the data files, in `sha256sum` format (all three from v1.3.0).
- A build provenance attestation for each data file, checked with
  `gh attestation verify <file> --repo aveproject/ave`.

Asset names carry no version; the tag does. `scripts/check_release_assets.py`
checks the files against each other, against the tag and against the tagged commit.
The release workflow runs it before publishing, and an implementer can run it after
downloading (README, "Releases and pinning").

**The taxonomy asset.** The verifier regenerates `ave-taxonomy.json` from the
release's own `ave-records.json` and demands a byte match, so no field, taxon or
character can differ from what the generator produces; a failure names the field
or taxon first. Releases from v1.3.0 must carry it and a release without it fails
verification; v1.0.0 to v1.2.0 shipped before it existed and verify without it.
That makes the order mechanical: a release cut by a workflow that does not build
the taxonomy fails its own verification, so the change that builds it has to merge
before v1.3.0 is cut. Its `downloadUri` must point at the repository it is
published under (`--repo owner/name`, default `aveproject/ave`), so a fork's
release is verified against the fork. Stable URLs:
`https://github.com/aveproject/ave/releases/download/vX.Y.Z/ave-taxonomy.json`
and `https://github.com/aveproject/ave/releases/latest/download/ave-taxonomy.json`.
`dist/ave-taxonomy-latest.json` is the moving copy and has no `version`.

**Cadence:** a release when records have changed, at most monthly unless a
correction is urgent. This is the maintainer's policy, and the maintainer can change
it.

**Cutting a release:** Actions > catalog-release
(`.github/workflows/catalog-release.yml`), run by hand with `version`, `ref`
(default `main`) and `draft` (default true). It refuses a commit that is not on
`main`, a tag that already exists or is not greater than the newest one, and a
version with no `## [X.Y.Z]` section in `CHANGELOG.md`; that section becomes the
release notes. It then runs the validators and tests, builds and verifies the three
files, attests them and creates the release, as a draft unless told otherwise. It
never pushes to the repository. The tag is created when the release is published.

**History.** `v1.0.0` (2026-06-18) was the first stable schema release and has no
assets. `v1.1.0` (2026-06-24) shipped 51 records on schema 1.0.0 as one asset named
`ave-records-v1.1.0.json`, a different file from the repo's
`dist/ave-records-v1.1.0.json` (59 records on schema 1.1.0; Section 2 has the
details). Between the two, `CHANGELOG.md` carried sections headed `[1.2.0]`
(2026-07-12) and `[1.3.0]` (2026-07-17) that were never tagged; they now sit under
`[Unreleased]` as dated notes, so `v1.2.0` is the first release to ship that work.
