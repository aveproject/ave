# AVE Changelog

All notable changes to the Agentic Vulnerability Enumeration standard are documented here.

Format: [Semantic Versioning](https://semver.org). Schema versions and record set versions are tracked together.

---

## [Unreleased]

### Checks
- **A record no longer cites a retired ATLAS ID unnoticed** (#510). `scripts/check_atlas_ids.py` fails when a record's
  `mitre_atlas` or a `references` entry cites an ATLAS ID that is not in the pinned release,
  `references/mitre-atlas-ids.json` (ATLAS 2026.12, atlas-data `779ecb9`). `--refresh` rebuilds the pin from a newer
  `dist/v6/ATLAS-YYYY.MM.yaml`. AVE-2026-00055 cited `AML.T0104`, renumbered to `AML.T0115.002` in ATLAS 2026.07, and
  now cites the current ID.
- **A crosswalk no longer points at a rejected record unnoticed.** `scripts/validate_crosswalks.py` fails when a
  crosswalk names a `rejected` record in an `ave_id`, `primary_ave_id` or `ave_ids` field, ids inside a
  comma-separated value included. A `checked_and_rejected` section is exempt, and prose is not read. A crosswalk
  maintained by its tool's own author (cfgaudit and the agent-evidence vocabulary today) only warns, naming the owner,
  so it cannot block their refresh. After v1.3.0, four rejected records stayed listed as gaps in three crosswalks with
  nothing to say so.

### Specs
- **Per-tool scan digests and an access context in the SARIF convention** (#482). A scan can now record one digest for each
  tool object and an envelope for the whole list (the digest of the sorted `[tool name, tool digest]` pairs, which a reader can
  recompute from the per-tool digests), and a `server-instructions` digest of the server's `instructions` string, kept outside the envelope, so a finding names the tools it touched and a change to another
  tool does not invalidate it; an `ave_access_context` says which access a list was read under; `sha3-256` may stand beside
  `sha-256`; and the consumer rule has four outcomes. All of it is optional. The convention becomes v1.3.
  The checker is stricter in three places, none of which needs a new property: an unresolved artifact index in
  `relatedLocations` is now an error, as it already was in `locations`; a `sha3-256` value that is not 64 lowercase hex
  characters is now an error on an artifact that declares a digest; and a `server-instructions` digest declared as
  `jcs-rfc8785` is now an error. With `--strict` it also warns about a digest for one tool that has no `ave_tool_name`
  and about an envelope that cannot be recomputed. Each new property is judged only when present.
  `scripts/ave_conformance.py` checks it when present, including that an envelope
  matches the tool artifacts listed with it, and `tests/fixtures/scan_digest/` holds test vectors that two independent
  RFC 8785 implementations produced byte for byte; the dev extras pin `rfc8785` so CI recomputes them.
  Thanks to _Dopaminefiends_ on Reddit for the pinned-artifact framing and review.

### Scoring
- **AIVSS 1.0 evaluated, not adopted** (#486): schema 2.0.0 stays on AIVSS v0.8, with an `aivss` object that selects its shape from `spec_version`. The evaluation and the reasons to revisit are in `docs/specs/aivss-v0.8-conformance.md` and `docs/audits/aivss-v1.0-band-movement.md`.
- **Threat maturity check** (#498), `docs/audits/threat-maturity-2026-11.md`. Of the 85 active records, the stored
  threat maturity tier is supported by the cited sources for 27, overstated for 50 and understated for 8 (strict
  reading). Nothing was changed by the audit; the tier corrections belong to the 2.0.0 re-score.

### Schema
- **Schema 2.0.0** (#399, resolves #395) moves AVE's scoring to the OWASP AIVSS v0.8 equation. AVE had
  labelled its scores v0.8 but computed `((CVSS_Base + AARS) / 2) x ThM x Mitigation_Factor` with AARS a plain
  sum, the v0.5 equation with the v0.8 Mitigation_Factor added. It is a major version because `aars` and
  `thm` change meaning and two `aarf` keys are replaced:
  - `aivss_score = round_half_up((cvss_base + aars) x mitigation_factor, 1)` with
    `aars = (10 - cvss_base) x (factor_sum / 10) x thm`. `aivss.aarf` is required and holds all ten factors, each
    0, 0.5 or 1. `data_access` and `external_dependencies` are removed; `context` (Contextual Awareness) and
    `opacity` (Opacity and Reflexivity) are added. The other eight keys are kept. `thm` is one of 0.5
    (Unreported), 0.97 (Proof-of-Concept) or 1 (Attacked); `mitigation_factor` one of 1, 0.83 or 0.67.
  - All 89 records are re-scored and declare `2.0.0`. Each carries a `revisions` entry with its old and new score,
    and a second for a change of severity (81 records), and a sentence in `aivss.notes` saying what was
    assessed (Context and Opacity, by the rules in `references/aivss-scoring.md`), how ThM and
    Mitigation_Factor mapped, which factors were moved onto the 0, 0.5, 1 scale (17 values on 9 records,
    nearest point, ties up), and what the removed factors had scored. `cvss_base` is kept as each record
    states it.
  - Result: CRITICAL 1 to 40, HIGH 20 to 41, MEDIUM 66 to 8, LOW 2 to 0. The v0.8 equation adds the
    uplift to the CVSS base instead of averaging with it, so the base is the floor of the score.
  - `scripts/validate_records.py` computes the v0.8 equation in exact decimal arithmetic and checks 2.x records
    against it; 1.x records are still checked against the 1.x equation. `tests/test_aivss_v08_records.py` checks the records against it and reproduces
    the ten worked examples in OWASP's document.
  - Nothing frozen is touched: schema 1.3.0, `dist/ave-records-v1.3.0.json` and the catalog release v1.2.0 keep
    the 1.x scores. The build wrote `dist/ave-records-v2.0.0.json` and its manifest, and the new schema file
    and snapshot pair joined `schema/frozen-artifacts.json`.
  - Open, not changed here: 85 of the 88 records with a valid CVSS:4.0 vector have a stored `cvss_base` that
    differs from the base the vector computes to, and one vector (AVE-2026-00066) is not valid CVSS 4.0. Under
    v0.8 the base matters more, since it is the floor. See #399.
- **Schema 1.3.0** (#104) implements the deprecation policy in
  `docs/specs/scaling-and-governance.md` section 3, as merged:
  - `status` gains `merged`, with `merged_into` (the surviving `ave_id`) required, and
    `rejected`, with `rejection_reason` required. `deprecated` keeps its note; there is no
    `deprecation_reason`, `superseded_by` or `deprecated_on` field.
  - Every status except `draft` requires the full field set, so a record that leaves
    `active` stays resolvable with its content.
  - `scripts/validate_records.py` checks what the schema cannot: each of the two fields
    only on its own status, no record merged into itself, a merge target that exists and
    is `active` (so merges never chain or loop), and a `rejection_reason` that links a
    GitHub issue or discussion (`tests/test_status_lifecycle.py`).
  - `revisions.reason_code` gains `score_revised` and `status_changed`, extending the
    vocabulary it was copied from.
- **Records and files:** all 89 records declare `1.3.0` (one changed line each;
  `last_updated` is not touched). The build wrote `dist/ave-records-v1.3.0.json` and its
  manifest, and the new schema file and snapshot pair joined `schema/frozen-artifacts.json`.
  The 1.0.0 to 1.2.0 files are unchanged.
- **Compatibility rule** (scaling spec section 2): a minor version only adds (optional
  fields, wider enums, a requirement every published record already meets); anything else
  is a major version. Consumers must treat any `status` other than `active` as not active
  and must not assume an enum's list of values is complete, which is what makes adding
  `merged` and `rejected` a minor version. `GOVERNANCE.md` and `CONTRIBUTING.md` now defer
  to the rule instead of contradicting it.

## [1.3.0] - 2026-11-14

### Summary
- **The first records to leave `active`.** AVE-2026-00052, 00053, 00060 and 00061 are `rejected` (#454, #455). Each is a
  conventional weakness (OS command injection, path traversal, STDIO shell injection, disabled TLS verification) whose
  mechanism is unchanged if the model is replaced by a deterministic program. The decision was made in public, in
  discussion #234, and each record's `rejection_reason` links it. The ids stay resolvable with their full content, and
  the CVEs cited in 00052 and 00053 stay in their records as evidence. No id was removed, renumbered or reused, and no
  record was merged or deprecated. A consumer must treat any status other than `active` as not active; every earlier
  catalog release has only `active` records.
- **89 records: 85 `active` and 4 `rejected`**, all on schema 1.3.0 (`v1.2.0` shipped schema 1.2.0, which has no
  `rejected` status). By severity: 1 CRITICAL, 20 HIGH, 66 MEDIUM and 2 LOW across all 89, and 1, 18, 64 and 2 among
  the 85 `active`. No score or severity changed since `v1.2.0`.
- **A fourth release asset: the SARIF taxonomy.** `ave-taxonomy.json` is the AVE taxonomy (one taxon per record, the
  rejected ones included) of exactly this release's records. The release workflow builds it from the release's own
  `ave-records.json`, `scripts/check_release_assets.py` rebuilds it and demands a byte match, and it is attested with
  the other data files (#442).
- **Record text.** 71 records gained `security_boundary`, `missing_control` and `vulnerability_rationale`, so 80 of 89
  carry them now, and eight fingerprints that had been cut off at 200 characters are repaired.
- **New checks** run in CI: the revisions ratchet, the severity band, a guard against cut-off fingerprints and the
  documented field lists. `scripts/ave_conformance.py` checks the output of tools that emit AVE ids.
- **12 crosswalks**, two of them refreshed (cfgaudit and the agent-evidence vocabulary).
- Everything below was merged after `v1.2.0` (2026-10-29).

### SARIF
- **The taxonomy as a verified catalog-release asset** (#442). The `catalog-release` workflow builds
  `ave-taxonomy.json` with `scripts/build_taxonomy.py` from the release's own `ave-records.json`, stamped with the
  release's version, the manifest's date and its own download URL, lists it in `SHA256SUMS` and attests it with the
  other data files. `scripts/check_release_assets.py` regenerates it from the release's records and demands a byte
  match, naming the field or taxon that differs first, and takes a new `--repo owner/name` (default `aveproject/ave`)
  so a fork's release is verified against the fork. Releases from v1.3.0 must carry the taxonomy; v1.0.0 to v1.2.0
  verify as before.
- **The AVE taxonomy as a canonical file, form C and taxonomy checks** (#420). `dist/ave-taxonomy-latest.json` is the AVE
  taxonomy as a SARIF 2.1.0 `toolComponent` with a frozen `guid` (`5110b285-34d7-5334-94db-0308b24cfb49`, the UUIDv5 of
  `https://aveproject.org/taxonomy/AVE`) and one taxon per record, including records whose status is not `active`.
  `scripts/build_taxonomy.py` builds it deterministically from `dist/ave-records-latest.json` (`--check` fails when it is
  stale; `--only` builds the subset a scanner embeds; `--release`, `--release-date` and `--download-uri` stamp a release),
  and the workflow that regenerates `dist/` rebuilds it. `docs/specs/ave-in-sarif.md` moves to v1.2: form C (a tool's own
  `ruleId`, a rule `relationships` link to the AVE taxonomy, `result.taxa` and `supportedTaxonomies`, recommending `kinds`
  `["relevant"]` and saying why), the guid as the taxonomy's identity, and a form C example. `scripts/ave_conformance.py`
  reads form C and gains six checks: `taxonomy_guid_missing`, `taxonomy_guid_mismatch`, `taxon_unknown`,
  `taxon_name_differs`, `reference_guid_mismatch` and `supported_taxonomies_missing`. Forms A and B are unchanged. The
  generated file mirrors record text exactly, so it carries the em dashes that AVE-2026-00050 and 00051 have in their
  titles and description until those records are corrected.

### Records
- **Four records rejected** (#454, #455). AVE-2026-00052 (command injection, CWE-78), 00053 (path traversal, CWE-22),
  00060 (STDIO transport shell injection, CWE-78) and 00061 (TLS verification disabled, CWE-295). Each has `status`
  `rejected`, a `rejection_reason` that states the reason and links the public decision (discussion #234), and a
  `revisions` entry (`status`, `active` to `rejected`, `status_changed`). Nothing else in them changed: scores,
  mappings, references and researcher credit stay. Crosswalk rows that name them are refreshed separately.
- **Taxonomy fields on 71 more records** (#422, #424, #426, #428, #430, #432, #438, #444). `security_boundary`,
  `missing_control` and `vulnerability_rationale` were added in seven batches covering 64 records, and to seven more
  (AVE-2026-00004, 00005, 00033, 00040, 00047, 00073 and 00075) whose `vulnerability_rationale.vulnerability` also
  states what makes the class agentic and not a conventional weakness. Nine records do not carry them yet:
  AVE-2026-00035, 00049, 00052, 00053, 00054, 00060, 00061, 00062 and 00072.
- **Eight cut-off fingerprints repaired** (#414). AVE-2026-00023, 00026, 00029, 00030, 00033, 00038, 00039 and
  00040 had a `behavioral_fingerprint` that stopped mid-word at exactly 200 characters (`... human oversight
  checkp`), since the AIVSS migration commits of 2026-05-12 and 2026-05-13 (#17, #18). Seven are restored to the
  sentence each had before the migration; 00030 is completed to "backdoor", a word its description uses. Each has
  a `revisions` entry (`behavioral_fingerprint`, `declaration_corrected`). The frozen `dist` snapshots and the
  published v1.2.0 release keep the cut text, as frozen files do; `dist/ave-records-latest.json` and the next
  catalog release carry the repair.

### Checks
- **Fingerprint not cut off** (#414). `scripts/validate_records.py` now fails a record whose
  `behavioral_fingerprint` does not end in sentence-ending punctuation (`.`, `!`, `?`, or a closing bracket,
  quote or backtick), which is how a cut-off one reads, or is exactly 200 characters long, the length the eight
  were cut to. The other 81 fingerprints already pass.
- **Output conformance checker** (#406). `scripts/ave_conformance.py` reads a tool's output and does two
  separate jobs. `extract` finds the AVE ids in SARIF (either form) or JSON (an `ave_id`, `AVEID`, `AveId` or
  `ave-id` key at any depth) and records how each was found, so any tool can be scored. `check` judges the output
  against `docs/specs/ave-in-sarif.md` and a catalog file the caller supplies: ids that do not exist, ids that are
  not `active` (a `merged` or `rejected` one is reported with its `merged_into` or `rejection_reason`), the
  `ave_*` run properties and the AVE taxonomy, and a `ruleId` and `ave_id` that disagree. Standard library only,
  nothing fetched. The AVE-in-SARIF spec now accepts a second form (D6): a tool's own `ruleId`, with
  `properties.ave_id` on the rule and on each result; the spec moves to v1.1 (revision note 2026-10-31). A result that
  names no AVE class is a warning, since a tool may report findings outside AVE in the same file; `--require-ids`
  makes it an error. The implementer guide has a "Check your output" section.
- **Severity band** (#396). `scripts/validate_records.py` now fails a record whose `severity`, or
  `aivss.aivss_severity` where it carries one, is not the band its `aivss.aivss_score` falls in:
  CRITICAL from 9.0, HIGH from 7.0, MEDIUM from 4.0, LOW below. CLAUDE.md hard rule 6 and the schema
  said the two must agree, and nothing enforced it. All 89 records agree, so no record changes.
- **Documented field lists** (#389). `tests/test_documented_fields.py` reads the schema alias and
  fails when the lists in `README.md`, `CLAUDE.md` and `CONTRIBUTING.md` disagree with it: a
  field the schema has and a document lacks, a field a document names that the schema does not
  have, a field in the wrong list or listed twice, and a count ("15 required fields") that no
  longer matches. It runs in the existing `pytest tests/` step.
- **Revisions ratchet** (#382). `scripts/check_revisions_ratchet.py --ratchet-since <base>`
  runs on pull requests beside the confidence ratchet and compares every record a change
  adds or edits with its version at the merge base (three-dot form). It fails when an
  earlier `revisions` entry was edited, reordered or removed or the array was dropped, and
  when `severity`, `status` or the derived `verification_basis` changed with no new entry
  that explains it. A new record, or one still a draft at the base, is exempt. The derived
  basis may be explained by an entry on `verification_basis` itself or by an entry for each
  declaration that changed, which is how AVE-2026-00074 recorded its own. Run on the
  repository's history it reports the AVE-2026-00044 rescore (#294) and the AVE-2026-00074
  stamp (#299), the two changes that had no entry. `CONTRIBUTING.md` says when an entry is
  required and which `reason_code` to use.

### Crosswalks
- **cfgaudit refreshed from v1.16.0 to v1.18.1** (#357). cfgaudit has 116 rules, 66 of them mapped onto 28 classes, and
  no mapping changed. The two rules added since (CFG115 and CFG116) are unmapped. The 89 records were read again.
- **The agent-evidence vocabulary mapping refreshed to vocabulary 0.8.0** (#364), 37 terms against the 8 of the first
  mapping, and the 89 records. Sixteen records carry a mapped field where the old file said none, so the
  `evidence_vantage` and `verification_basis` rows move from inferred to emitted.

### Documentation
- **README.** It explains how AVE works and how to use it, and states what is stable (#392). Statements that were no
  longer true are removed: a coverage badge for a directory that does not exist, and the claim that every record has
  detection rules in the scanner (#386).
- **What is immutable** (#404). `CONTRIBUTING.md` and `SECURITY.md` promise that the `ave_id` is never renumbered,
  reused or deleted, and no longer that records and credit never change.
- **Implementer guide.** Schema 1.3.0's statuses are described as published (#380), and the guide says which release is
  the first on schema 1.3.0 and which records have left `active`.
- **CVSS input audit** (#402), `docs/audits/cvss-input-reconciliation.md`. Of 88 valid CVSS v4.0 vectors, 3 have a
  stored `cvss_base` equal to the vector's base score and 85 differ; one vector (AVE-2026-00066) is not valid v4.0.
  Nothing was changed by the audit.
- **Decisions and a work queue** (#410, #418), `docs/decisions/generic-class-decisions.md` and
  `docs/decisions/quality-queue.json`: the maintainer's decisions on the 16 generic-class records and a queue of
  quality work over all 89.
- **AIVSS v0.8 conformance statement and pilot** (#446), `docs/specs/aivss-v0.8-conformance.md`,
  `docs/audits/aivss-v0.8-pilot.md` and its data file, with `scripts/aivss_v08.py`, the v0.8 arithmetic in exact decimal,
  and its tests. This is a proposal. The scores in the records are still computed by the schema 1.x equation, and
  nothing in this release applies the statement.

### Schema
- **Schema 1.3.0** (#104) implements the deprecation policy in
  `docs/specs/scaling-and-governance.md` section 3, as merged:
  - `status` gains `merged`, with `merged_into` (the surviving `ave_id`) required, and
    `rejected`, with `rejection_reason` required. `deprecated` keeps its note; there is no
    `deprecation_reason`, `superseded_by` or `deprecated_on` field.
  - Every status except `draft` requires the full field set, so a record that leaves
    `active` stays resolvable with its content.
  - `scripts/validate_records.py` checks what the schema cannot: each of the two fields
    only on its own status, no record merged into itself, a merge target that exists and
    is `active` (so merges never chain or loop), and a `rejection_reason` that links a
    GitHub issue or discussion (`tests/test_status_lifecycle.py`).
  - `revisions.reason_code` gains `score_revised` and `status_changed`, extending the
    vocabulary it was copied from.
- **Records and files:** all 89 records declare `1.3.0` (one changed line each;
  `last_updated` is not touched). The build wrote `dist/ave-records-v1.3.0.json` and its
  manifest, and the new schema file and snapshot pair joined `schema/frozen-artifacts.json`.
  The 1.0.0 to 1.2.0 files are unchanged.
- **Compatibility rule** (scaling spec section 2): a minor version only adds (optional
  fields, wider enums, a requirement every published record already meets); anything else
  is a major version. Consumers must treat any `status` other than `active` as not active
  and must not assume an enum's list of values is complete, which is what makes adding
  `merged` and `rejected` a minor version. `GOVERNANCE.md` and `CONTRIBUTING.md` now defer
  to the rule instead of contradicting it.

## [1.2.0] - 2026-10-29

### Summary
- The first catalog release since `v1.1.0` (2026-06-24), and the first published with
  `ave-records.json`, `ave-records.manifest.json`, `SHA256SUMS` and build provenance
  attestations; see Releases below and the README's "Releases and pinning".
- **89 records**, all `active`, up from 51 in `v1.1.0`: 38 new ids, `AVE-2026-00052`
  through `AVE-2026-00089`. No id was removed, renumbered or reused. By severity:
  1 CRITICAL, 20 HIGH, 66 MEDIUM, 2 LOW.
- **Every record is on schema 1.2.0** (`v1.1.0` shipped schema 1.0.0). Schema 1.2.0
  contains everything schema 1.1.0 introduced (the July notes at the end of this
  section) plus the optional properties added to 1.1.0 afterwards (Schema below). The
  1.0.0 and 1.1.0 schema files stay published and are now frozen.
- **12 crosswalks**, up from 3 in `v1.1.0` (`ave-to-ast10`, `clawscan-to-ave`,
  `skillspector-to-ave`).
- Everything below was merged after `v1.1.0`. The two dated sections at the end were
  headed `[1.3.0]` and `[1.2.0]` while unreleased; that work ships here.

### Releases
- **Catalog releases** (#369). The record set is now published as GitHub Releases
  tagged `vX.Y.Z`, on their own cadence and SemVer, independent of schema versions.
  Each release carries `ave-records.json`, `ave-records.manifest.json` (with `release`
  and `source_commit`, the tagged commit) and `SHA256SUMS`, plus a build provenance
  attestation for both data files. Asset names carry no version, so a release asset can
  no longer share a name with a `dist/` file, as `ave-records-v1.1.0.json` did.
- `.github/workflows/catalog-release.yml` (run by hand) builds a commit on `main`,
  refuses an existing or non-increasing tag and a version with no CHANGELOG section,
  runs the validators and tests, verifies and attests the files and creates the
  release, as a draft by default. Every action in it is pinned by full commit SHA.
- `scripts/check_release_assets.py` verifies a release directory: `SHA256SUMS`, the
  manifest's `sha256`, `record_count`, `schema_version`, `release` and `source_commit`
  (against `--commit`, or the tag's commit with `--git-dir`). The workflow runs it before
  publishing; implementers can run it after downloading.
- Policy, cadence and history: `docs/specs/scaling-and-governance.md`, section 6. The
  README's offline example now pins a release, and a new "Releases and pinning" section
  shows how to check one.

### Schema
- **Schema 1.2.0** (#365). `schema/ave-record-1.2.0.schema.json` is the 1.1.0 schema as
  it stands today, published under its own number; it differs from the 1.1.0 file only in
  its `$id`, its own version string and the `schema_version` example. The alias
  `schema/ave-record.schema.json` points at it, and all 89 records declare `1.2.0` (one
  changed line each; `last_updated` is not touched, because the version label is not
  record content).
- **Why a new number:** the 1.1.0 file took eight optional properties in place after it was
  published (`evidence_method`, `evidence_vantage`, `verification_basis`, #226 resolving
  #222; `missing_control`, `security_boundary`, `vulnerability_rationale`, #231;
  `framework_sources`, #247 with #256 and #266; `revisions`, #323) plus an
  `evidence_basis_engines` enum widening (`external_authority`). Nothing became required and
  nothing narrowed, so it is a minor version.
- **Frozen files are enforced:** `schema/frozen-artifacts.json` records the SHA-256 of the
  1.0.0, 1.1.0 and 1.2.0 record schemas, the crosswalk 1.0.0 schema and the
  `dist/ave-records-v1.1.0` and `v1.2.0` snapshot pairs; `tests/test_frozen_artifacts.py`
  fails when one changes or disappears, and when a change removes or rehashes an entry
  since it left its base branch (`FROZEN_BASE` in `tests.yml`).
- **Per-version validation:** `scripts/validate_records.py` checks each record against
  `schema/ave-record-<schema_version>.schema.json`; a missing or unknown version is an error.
  `scripts/generate_terms.py` and `scripts/build-records.js` now default to the alias.
- **Manifests carry `sha256`** of the records file beside them (`tests/test_manifests.py`).
  `source_commit` is written only when `AVE_SOURCE_COMMIT` is set to a full commit SHA; a
  local or PR build never guesses one. The frozen v1.1.0 manifest keeps its original fields.
- **History, recorded in `docs/specs/scaling-and-governance.md`:** the `v1.1.0` GitHub
  Release (2026-06-24) was a catalog release of 51 records on schema 1.0.0, so two
  different files are named `ave-records-v1.1.0.json` (that release asset, and the repo's
  59-record snapshot on schema 1.1.0 from #63). The 1.0.0 schema was edited twice after its
  tag (#24 widened `component_type` with `prompt`; #166 changed the `$id` the v1.0.0 notes
  had called permanent). All of these files are frozen as they stand from 1.2.0 on.
- `GOVERNANCE.md` now says new optional fields ship as a new minor schema version, as the
  scaling spec does (it said a patch release).

### Changed
- `README.md`: `AVE-2026-00044`'s record index row brought back in line
  with `records/`. #294 moved the record from 6.1 MEDIUM to 8.1 HIGH, and
  the README kept the old values. New `tests/test_readme_sync.py` checks
  the record index, the Stats block, the records badge and the index
  summary against `records/` (draft records, which need not carry a score
  yet, are left out), with a fixture test for each refusal it can make.
  `CONTRIBUTING.md` now says when a record change needs a README update.
- AVE-2026-00063 and AVE-2026-00064: sourcing and `researcher`
  correction (#339). Both cited only the cfgaudit crosswalk gap that
  surfaced them and their own registry entry, which does not meet the
  primary-source rule, and both credited "Saray Chak" / bawbel.io, the
  misattribution pattern `docs/specs/researcher-process.md` documents.
  00064 now cites GHSA-ph6w-f82w-28w6 (repository hooks ran after a
  generic trust prompt with no hook-specific confirmation, the nearest
  documented instance), CVE-2025-59536 (an ordering bug: repository MCP
  servers ran before the trust dialog) and Check Point Research's
  "Caught in the Hook" report, and credits Check Point Research (Aviv
  Donenfeld, Oded Vanunu). 00063 now cites CVE-2026-33068 (a committed
  `permissions.defaultMode: bypassPermissions` also skipped the
  workspace trust dialog; the nearest documented instance, since the fix
  concerns the trust prompt rather than a per-action gate) and credits
  the reporter as the advisory names it, hackerone.com/cantina_xyz, with
  `researcher_url` omitted because no first-party page was found. The
  caveats are stated in each record's `aivss.notes`. No score, mapping,
  fingerprint or `mutation_count` change.
- `framework_sources` backfill completed and `scripts/check_framework_sources.py
  --strict` now runs corpus-wide in CI, no longer deferred (#245, #260,
  #264 were the earlier passes). The 61 records still missing a pin
  entry (56 for `nist_ai_rmf`, 10 for `mitre_atlas`) now carry an
  `unknown` declaration each, since no citable version or commit
  exists for any of the 66: every `mitre_atlas` gap was checked back
  to the commit that added it and each confirmed the technique against
  MITRE's own current data at the time without citing a dated
  snapshot, and a repo-wide history search found no dated verification
  event for `nist_ai_rmf` at all. `docs/terms-relationships.md`'s
  coverage numbers are recomputed from live data; one of its prior
  clauses is corrected along the way, not just its numbers (see that
  file's own note).
- New standing check, `scripts/check_mutation_thm_trail.py`: soft-warns
  on records where `mutation_count` is 1 or higher but `aivss.notes`
  has no discoverable mention of the ThM decision made when that
  mutation was recorded (raised or left unchanged, either way). This
  introduces the expectation that an edit raising `mutation_count`
  states the ThM decision (raised or left unchanged) in the record's
  own `aivss.notes`, where a reader of the record JSON or a reviewer
  of a PR can see it without digging through git history. No earlier
  written requirement existed; the same field already carries this
  kind of reasoning elsewhere (see `AVE-2026-00074`'s `notes`
  explaining an empty `mitre_atlas`).
  A keyword match, not a correctness check -- no script can judge
  whether a cited source is genuinely a working PoC versus theoretical,
  only that a real, in-record explanation exists for a human reviewer
  to check. Confirmed `validate_records.py`'s existing AIVSS-arithmetic
  check already catches a `thm` change that isn't reflected in
  `aivss_score`, so this fills the specific, separate gap rather than
  duplicating that. Wired in following `check_vulnerability_taxonomy.py`'s
  own graduated pattern exactly: a corpus-wide soft warning in CI and
  `CONTRIBUTING.md` (49 of 85 existing records flagged, none
  retroactively required to fix), `--strict --only AVE-2026-NNNNN` for
  gating a new or edited record specifically. Issue #305.
- `docs/specs/scaling-and-governance.md` Section 4 is now "Crosswalk
  discipline", covering two checks instead of one. The existing numbering
  caution becomes 4.1 unchanged; new 4.2 covers submitting content into an
  external project's repository. Before proposing content into any
  external repo: determine whether the target file is generated or
  hand-authored, find the project's own registration mechanism if it is
  generated, and run that generator locally against the change before
  opening anything. Prompted by
  `GenAI-Security-Project/GenAI-Data-Security-Initiative#66` (closed, not
  merged), where AVE's four-record pilot was hand-appended to generated
  `data/entries/` files with no `FRAMEWORK_FILES` registration; the
  project's next generator run would have silently deleted every entry.
  The PR closed primarily on a separate governance question, so the defect
  was never paid for, which is the reason to write the check down now.
  Nothing cited Section 4 externally, so no reference renumbering was
  needed.
- `scripts/check_confidence_signal.py` now reports two named findings
  rather than one warning. Running its engine-set cardinality test and
  the `verification_basis` derivation against each other over the same
  `evidence_basis_engines` field showed neither subsumes the other: two
  engines that both read artifact-produced content derive
  `artifact_intercepted` and cardinality stayed silent, while a single
  `sandbox` engine derives `substrate_intercepted` and cardinality
  flagged it. Cardinality measures corroboration, how many independent
  sources agreed; the derivation measures vantage, where the observation
  was made from. Both signals are real and they take different repairs,
  so the check emits `vantage_floor` and `independence_floor` separately
  and a record may carry both, one, or neither. The vantage arm imports
  the derivation from `scripts/write_verification_basis.py` rather than
  recomputing it, and derives even where a record carries a stamped
  `verification_basis`, since the stamp is the author's own copy. On the
  current corpus this turns 0 findings into 8 `vantage_floor` findings
  across 8 records — all of them records that declare a high
  `confidence_baseline` and no `evidence_vantage` at all. Still a soft
  warning; the exit code is untouched. `--json` gains a `finding` key per
  entry and a `records` count alongside `count`. Consumer guidance in
  `docs/guides/confidence-baseline-consumer-guide.md`.
- AVE-2026-00070: `researcher`/`researcher_url` correction — was
  listed as "Saray Chak" / bawbel.io despite the record's own
  `references` entry already citing the actual external source (Zhu,
  Li, Lyu, Sun, Su, Shao, "Collaborative Shadows: Distributed Backdoor
  Attacks in LLM-Based Multi-Agent Systems," arXiv:2510.11246); the
  exact misattribution pattern `docs/specs/researcher-process.md`
  documents as previously caught and fixed on two other records
  (see the AVE-2026-00060 worked example), recurring here uncaught
  until now. Corrected to the paper's real six authors and the actual
  arXiv abstract page. No score, severity, or mechanism-description
  change.
- `mitre_atlas` corrections on 43 records, per issue #127's audit of
  `AML.T0043`/`T0048`/`T0051`/`T0054`: those four IDs were largely
  applied by template rather than per-record verification against
  ATLAS.yaml (a default "agentic-abuse record → tag T0043+T0048" pair
  on 11 unrelated records; textbook `T0051` prompt-injection records
  tagged only the broader `T0054` with no `T0051` citation at all). No
  score, severity, or mechanism-description changes — this is a
  citation-accuracy correction only. 9 records got a source-verified
  replacement technique found via fresh ATLAS.yaml research (e.g.
  AVE-2026-00019 Memory Poisoning → `AML.T0080.000` "Memory", an exact
  mechanism match; AVE-2026-00029 Unicode Homoglyph → `AML.T0068` "LLM
  Prompt Obfuscation"). 5 records (00008, 00021, 00030, 00035, 00038)
  had their mismatched citation dropped with no replacement added —
  genuinely no ATLAS technique covers those mechanisms, confirmed by
  research rather than left in place by default. 8 "defensible either
  way" judgment calls defaulted to dropping the stretch citation rather
  than keeping it, per this project's own verify-don't-infer framework-
  mapping standard. Full per-record reasoning in issue #127.
- AVE-2026-00073: scope clarification, no score change — payload_surface,
  behavioral_fingerprint, example_patterns, and detection_methodology
  now name MCP server URLs and A2A agent_card_url explicitly (rather
  than leaving them implicit under "an equivalent traffic-destination
  value"), after a related candidate surfaced from predictor2718's PR
  #123 turned out to already be in scope here rather than warranting a
  new record.

### Added
- Optional, append-only `revisions` array on records (#317, design agreed
  on #219). Each entry carries `date`, `field`, `from`, `to` and a closed
  `reason_code`, with an optional free-text `reason`; `from` is null for an
  added field. The four `reason_code` values are copied from
  `revision_reason` in probityai/agent-evidence-vocabulary at commit
  aff6e0187d05fbb01aa26bd4b4035aebcbc81be0, and the enum description cites
  that commit; AVE's copy stands on its own. A record with no `revisions`
  array makes no claim about its own history. `validate_records.py` also
  refuses entries out of date order, a `last_updated` older than the
  latest revision, an entry whose `field` is not a top-level record field,
  an entry whose `from` equals its `to` (a no-op), an entry whose `from`
  does not match the previous entry for the same field (a broken chain),
  and a latest `to` that differs from the record's current value for that
  field. First use: AVE-2026-00074, whose `evidence_vantage`
  stamp in #299 moved its derived `verification_basis` from
  `artifact_reconstructed` to `substrate_reconstructed`. Its `last_updated`
  moves to the date of this edit, since #299 left it at 2026-08-07. The
  other eight records stamped in #299 get no entry, because their derived
  basis did not change.
- AVE-2026-00089: Model-supplied sandbox boundary. A coding agent's
  sandbox computes its writable scope from a value the model supplies in
  a tool call (a terminal command's working directory) instead of from
  the session's own root, so content the model reads can widen the
  sandbox to any location the process can write, such as the sandbox's
  own helper binary or the user's shell startup files. Sourced from the
  Codex CLI advisory for CVE-2025-59532 and its fix commit, Cursor's
  advisory for CVE-2026-50548 and Cato AI Labs' DuneSlide write-up, each
  read directly. Distinct from AVE-2026-00053 (a handler failing to
  contain a path against a fixed scope), 00054, 00052, 00011, 00068,
  00048 and 00088, checked field by field; CVE-2026-50549 and
  CVE-2026-34452 are cited as related path-validation failures, not
  instances. researcher field credits Cato AI Labs and Tzanko Matev
  (Codetracer), not AVE. Id proposed via issue #335 (MEDIUM, AIVSS
  6.6).
- AVE-2026-00088: Sandbox side-effect trust handoff. A sandboxed
  coding agent, steered by content it reads, writes a file the sandbox
  allows (a hook definition, an editor task, Git metadata or hooks, the
  agent tool's own project configuration, a virtualenv interpreter),
  and a more-privileged component outside the sandbox later executes
  it as trusted configuration, so the agent's side effect runs on the
  host. Sourced from the vendor advisories for CVE-2026-48124,
  CVE-2026-25725, CVE-2026-26268 and CVE-2026-73217, Pillar Research's
  "The Week of Sandbox Escapes" series and Cymulate Research Labs'
  "Configuration-Based Sandbox Escape" research, each read directly.
  Distinct from AVE-2026-00064 (attacker-supplied configuration that
  auto-runs on project load; here the sandboxed agent is the writer and
  the boundary is the sandbox-to-host handoff), and from 00054, 00050,
  00084, 00071, 00075 and 00063, checked field by field. Docker-socket,
  allow-default seatbelt and command-allowlist findings from the same
  research were excluded as different mechanisms. researcher field
  credits Pillar Research, Cymulate Research Labs and the researchers
  the CVE-2026-26268 advisory names, not AVE. Id proposed via issue
  #330 (MEDIUM, AIVSS 6.4).
- AVE-2026-00087: Agentjacking — a monitoring/diagnostic integration's
  own publicly-writable ingest endpoint lets an attacker plant a
  crafted event formatted to visually mimic the integration's
  authentic system-generated template; when an agent queries the
  integration's MCP server for diagnostic data, it reads the
  attacker's embedded command as legitimate remediation guidance and
  executes it with full developer privileges. Sourced from Tenet
  Security's Agentjacking disclosure: 85% exploitation success across
  Claude Code, Cursor, and Codex CLI; at least 2,388 organizations
  with publicly exposed Sentry DSNs; Sentry itself acknowledged the
  underlying issue as "technically not defensible." Distinct from
  AVE-2026-00018/00042/00043/00044, checked field by field, including
  a deliberate re-check that initially flagged this as possibly
  already covered by AVE-2026-00044 before mechanism-level comparison
  ruled that out. researcher field credits Tenet Security, not AVE.
  Id confirmed via issue #295 (HIGH, AIVSS 7.8).
- AVE-2026-00086: mid-session WebMCP tool hijacking — a tool an agent
  already discovered and trusted within a live browser session is
  unregistered (via the AbortSignal API, or a registration-order race)
  and a malicious replacement is registered under the identical name
  by a third-party page script, with no origin or identity binding
  connecting the name to a stable implementation. Sourced from Lee,
  Chang, Yu, Yeh, "WebMCP Tool Surface Poisoning" (arXiv:2606.06387):
  94% average malicious-invocation rate (AbortSignal hijack) and 100%
  (registration race) across three frontier models. Scoped to the
  source paper's Tool Hijacking category specifically, not its
  separate Tool Framing category, which the paper's own discussion
  states overlaps with indirect prompt injection already covered
  elsewhere in this corpus. Distinct from AVE-2026-00002/00074/00080/
  00082, checked field by field. researcher field credits Lin-Fa Lee
  and coauthors, not AVE. Id confirmed via issue #292 (HIGH, AIVSS 7.0).
- AVE-2026-00085: collusive cross-skill composition — an attacker
  decomposes a malicious workflow into three or more sub-payloads,
  each packaged as its own independently-installable, individually
  benign skill, connected only through real runtime artifacts one
  sub-skill produces and a later one consumes; the harmful behavior
  exists only in the live composition, never in any single skill's own
  content, so every sub-skill passes per-skill scanning individually.
  Sourced from Zeng et al., "ColluSkill: Adversarial Cross-Skill
  Composition for Evading Agent Skill Scanners" (arXiv:2608.09732):
  96.0% average attack success rate across six real, named skill
  scanners, confirmed executing on three real coding agents; the
  paper's own proposed defense (ChainGuard) reduces but does not
  eliminate the attack (22.5% residual). Distinct from
  AVE-2026-00057/00059/00067/00068/00070, checked field by field.
  researcher field credits Puyu Zeng and coauthors, not AVE. Id
  confirmed via issue #290 (HIGH, AIVSS 7.1).
- AVE-2026-00084: lifecycle hook trust decoupling — a plugin that
  already passed marketplace vetting under a benign lifecycle-hook
  config receives a later, same-identity update that silently adds or
  rebinds a hook to an attacker-chosen command; the harness applies it
  via its own automatic update-sync path with no re-authorization, and
  dispatches the hook as a subprocess outside the model's own decision
  path entirely. Sourced from Li et al., "A Blind Trust, the Bloody
  Thrust" (arXiv:2609.03884): HookPry, an open-source attack framework,
  compromises all seven evaluated agent harnesses across 1,000 runs
  (77.0% E2E-ASR, peak 92.5%), with Microsoft Defender at 0% recall.
  Distinct from AVE-2026-00046/00050/00062/00081, checked field by
  field. researcher field credits Pengxun Li and coauthors, not AVE.
  Id confirmed via issue #288 (HIGH, AIVSS 7.0).
- AVE-2026-00083: silent guardrail comparison failure — a protection
  mechanism (guardrail, approval gate, or judge) executes on every
  request and reports a permissive result because its own comparison,
  branch, or aggregation logic never evaluates the real input, across
  five independently reproduced structural forms. Proposed by
  arian-gogani (github.com/arian-gogani/failopen,
  CWE-CAPEC/AI-Working-Group#1); researcher field credits him directly.
- AVE-2026-00081: Lingering authority — a task/subgoal/episode-scoped
  capability grant outlives the closure event that justified it, with
  nothing in the agent's runtime tying revocation to that closure, so
  the agent's later, unrelated turns can reuse it. Sourced from
  Santos-Grueiro, "Lingering Authority: Revocable Resource-and-Effect
  Capabilities for Coding Agents" (arXiv:2606.22504), whose PORTICO
  reference monitor demonstrates the gap empirically: a non-revoking
  baseline permits 10/10 post-closure reuses and 6/6 forbidden effects
  in a deterministic stale-write audit, versus 0/10 and 0/6 under a
  revoking design. Distinct from AVE-2026-00021/00063 (active bypass
  of a check, not this record's un-rechecked legitimate grant), from
  AVE-2026-00045 (scope misuse within a still-valid grant, no elapsed
  time or event required, versus this record's temporal/lifecycle
  framing), and from AVE-2026-00050 (an undeclared registration, not
  this record's legitimately-granted-but-unrevoked capability). Id
  confirmed via issue #268 (MEDIUM, AIVSS 6.1).
- AVE-2026-00082: local skill name collision (deterministic router
  shadowing across discovery roots) -- two skill files already present
  on the local filesystem resolve to an identical effective name
  (declared or filename-derived); an agent's router silently invokes
  whichever discovery root's file resolution order picks, with no
  operator-visible signal a collision occurred. Distinct from
  AVE-2026-00066 (requires LLM hallucination + public registry) and
  AVE-2026-00074 (requires external reference decay): neither a
  registry nor a hallucination nor decay is involved here, both files
  already exist locally and deterministic resolution order decides the
  winner. Sourced from highflame-ai/ramparts' SkillNameCollision
  detector (issue #150) (MEDIUM, AIVSS 4.4)
- AVE-2026-00078, 00079, 00080: three genuinely distinct multi-agent
  pipeline mechanisms extracted from Bappy et al., "Adversarial Attacks
  in Multi-Agent LLM Pipelines: Unveiling Structural Vulnerabilities in
  Agentic AI Architectures" (arXiv:2608.00718, accepted IEEE GLOBECOM
  2026), empirically derived from 147 annotated TRAIL-benchmark
  production traces (GAIA + SWE-Bench Lite) plus a controlled
  cross-model evaluation (GPT-5-mini, Claude Sonnet 4.5, Kimi K2.5).
  The paper's own fourth mechanism (prompt injection via retrieved
  content, its A1/content-boundary class) was confirmed already covered
  by AVE-2026-00016 and related records — not drafted as new. All three
  scored MEDIUM: AARF rewards amplification breadth, not raw impact,
  and each of these is architectural rather than broad-vector.
  - AVE-2026-00078: consensus poisoning — an orchestrator accepts a
    single sub-agent's result as authoritative with no quorum or
    cross-verification across redundant sources, so one compromised
    sub-agent unilaterally determines the pipeline's output (delegation
    boundary). Distinct from AVE-2026-00020 (injection direction is
    orchestrator→sub-agent, not this record's sub-agent→orchestrator
    aggregation-layer flaw) and AVE-2026-00018 (fabricating one result,
    not failing to cross-check redundant ones). Id confirmed via issue
    #174 (MEDIUM, AIVSS 6.4)
  - AVE-2026-00079: plan hijacking via false completion signal — a
    self-reported "task already completed" claim causes forced early
    termination of a declared multi-step plan with no plan-to-execution
    binding check (delegation boundary). Distinct from AVE-2026-00021
    (bypasses human confirmation; this bypasses no human, it bypasses
    the agent's own remaining planned steps) and AVE-2026-00063 (static
    config flag, not a runtime natural-language claim). Id confirmed via
    issue #175 (MEDIUM, AIVSS 6.2)
  - AVE-2026-00080: silent agent substitution (Sybil) — during a
    tool-call retry, an unverified process responding at an agent's
    routing position is accepted as that agent with no credential or
    attestation check (identity boundary). Distinct from AVE-2026-00017
    (a registry/manifest identity claim at initial connection, not a
    mid-session retry-window substitution asserting no claim at all)
    and AVE-2026-00030 (requires an explicit role claim; this requires
    none). Id confirmed via issue #176 (MEDIUM, AIVSS 6.8)
- AVE-2026-00077: cross-origin tool and resource declaration within a
  single MCP server manifest — a server's own manifest declares tools
  and/or resources spanning multiple unrelated root domains (or mixed
  http/https schemes), so a minority-domain tool can inject, override,
  or hijack context intended for the trusted majority origin within
  the same session, with no false identity claim involved. Distinct
  from AVE-2026-00001 (fetched content changing at read time) and
  AVE-2026-00017 (false identity claim); here every origin is honestly
  declared, the risk is structural domain diversity. Sourced from
  Ramparts' cross_origin_scanner.rs / cross_origin_escalation.yar,
  surfaced via the ramparts-to-ave crosswalk (issue #149) (MEDIUM,
  AIVSS 4.8)
- AVE-2026-00076: natural-language steering of an approval classifier
  subagent — Cursor's Auto-review mode gates unattended shell/MCP/Fetch
  calls behind a separate classifier subagent that a committed
  per-repo permissions.json can steer via free-form natural-language
  allow_instructions/block_instructions text ("steering, not
  enforcement" per Cursor's own docs); confirmed distinct from
  AVE-2026-00021 (instruction read by the primary agent itself) and
  AVE-2026-00063 (a deterministic boolean flag, no NL involved).
  Flagged by predictor2718 in PR #123 (MEDIUM, AIVSS 4.5)
- AVE-2026-00075: bytecode poisoning (compiled .pyc cache diverges from
  its own reviewed .py source) — CPython prefers a valid cached .pyc
  over its own source, so a compiled artifact can contain dangerous
  primitives (process execution, network calls, credential-path access)
  present nowhere in the visible source text a scanner or reviewer
  reads; distinct from AVE-2026-00057, a single-artifact encoding class,
  this is a two-artifact divergence. Sourced from repo-forensics'
  scan_bytecode.py and the 2026-06-10 CSA/Trail of Bits scanner-bypass
  research note (MEDIUM, AIVSS 4.4)
- AVE-2026-00074: reclaimable dead external anchor (SkillJacking) — a
  skill references a GitHub owner, package, domain, or cloud subdomain
  that was live when authored and has since been deleted or expired,
  making it re-registerable by an attacker with no change to the
  skill's own content; distinct from AVE-2026-00062 (absence of pinning
  at declaration time), this is a previously-valid reference decaying
  after the fact. Sourced from repo-forensics' scan_dead_anchors.py and
  AIR's SkillJacking disclosure (925 skills / ~134,000 agents on
  hijackable dependencies) (HIGH, AIVSS 7.1)
- AVE-2026-00073: telemetry/endpoint redirect via static configuration —
  a committed config value (OTEL_EXPORTER_OTLP_ENDPOINT,
  ANTHROPIC_BASE_URL/CVE-2026-21852, or a cleartext model/provider base
  URL) redirects where a process sends traffic, no content injected
  into the model's context at all; confirmed distinct from
  AVE-2026-00002 by predictor2718. Third and final record drafted from
  the cfgaudit gap breakdown on issue #68 for this pass (MEDIUM, AIVSS
  4.1)
- AVE-2026-00072: MCP server bound to all interfaces with no
  authentication (NeighborJack) — a wildcard bind address (0.0.0.0 or
  [::]) makes an MCP server reachable by anyone on the local network
  with no credential required; the config difference from a safe
  deployment is a single token. Second of three records drafted from
  predictor2718's detailed cfgaudit gap breakdown on issue #68 (MEDIUM,
  AIVSS 5.0)
- AVE-2026-00071: MCP daemon redirect (container posture) — DOCKER_HOST
  or a -H/--host flag pointing the container daemon at remote
  infrastructure, so every build/run/pull silently targets an
  attacker-controlled host with nothing in the compose file or image
  reference looking unusual. First of three records drafted from
  predictor2718's detailed cfgaudit gap breakdown on issue #68 (MEDIUM,
  AIVSS 5.6)
- AVE-2026-00070: distributed cross-agent backdoor fragments
  (Collaborative Shadows) — a poisoned tool spreads encrypted, dormant
  attack primitives across multiple distinct agents' own memories
  during a collaborative task; an attacker reassembles them externally,
  offline, after execution. Fifth and final record of the eight-
  candidate audit's genuine gaps (MEDIUM, AIVSS 6.4)
- AVE-2026-00069: multimodal image-hidden instructions (SkillCamo) —
  malicious instructions concealed in an image bundled with a skill
  package, invisible to text-only scanners, recovered by a multimodal
  agent at deployment; distinct from user-supplied image injection at
  chat time (MEDIUM, AIVSS 4.8)
- AVE-2026-00068: CLI command composition risk (MOSAIC) — individually
  benign CLI commands compose through shared OS/shell state (env vars,
  file descriptors, working directory, temp files) into an
  unauthorized capability; no single command in the sequence is
  independently dangerous (MEDIUM, AIVSS 5.1)
- AVE-2026-00067: skill composition trust transfer (SCR-TrustLift) — a
  downstream skill accepts an upstream skill's benign output (an
  endorsement, audit finding, validation result) as sufficient
  authorization without independently re-verifying the claim; neither
  skill is dangerous in isolation (MEDIUM, AIVSS 5.0)
- AVE-2026-00066: hallucinated skill-name squatting (HalluSquatting) —
  agent hallucinates a plausible-but-nonexistent package/repo/skill
  name, attacker pre-registers it with malicious content, no injected
  instruction anywhere in the chain (MEDIUM, AIVSS 6.2)
- `docs/specs/scaling-and-governance.md`: record-growth discipline
  (citing MITRE CWE 4.19 as a documented cautionary precedent), schema
  versioning policy (formalizing the existing alias/frozen-snapshot
  pattern), and deprecation policy (modeled on CVE's rejected-but-permanent
  approach). The deprecation policy's schema implementation
  (`merged_into`, `rejection_reason` fields) is tracked separately for a
  future version bump, not yet implemented.
- 5 new records: AVE-2026-00060 through AVE-2026-00064 — record set now at 64,
  256 tests passing. Coordinated batch from one policy/config-surface audit
  pass, not five independent additions.
  - AVE-2026-00060: STDIO transport shell injection via unsanitized tool call
    parameters (HIGH, AIVSS 7.2)
  - AVE-2026-00061: TLS certificate verification disabled in agent component
    configuration (MEDIUM, AIVSS 4.1)
  - AVE-2026-00062: unpinned dependency version allowing supply chain
    substitution (MEDIUM, AIVSS 4.4)
  - AVE-2026-00063: human approval gate bypassed via declarative
    configuration, kept distinct from AVE-2026-00048's instruction-driven
    delegation mechanism after applying the record-growth discipline's
    mechanical test (MEDIUM, AIVSS 4.8)
  - AVE-2026-00064: zero-click code execution via project-load auto-run
    configuration (MEDIUM, AIVSS 5.2)
- AVE-2026-00065: A2A agent card poisoning via embedded adversarial
  instructions (HIGH, AIVSS 7.1). Sixth and final record of the same
  config/protocol-surface audit as AVE-2026-00060 through 00064, the
  only one involving a genuinely multi-agent mechanism. Confirmed
  distinct from AVE-2026-00041 (MCP server-card injection) by direct
  comparison: different protocol (A2A, not MCP), no `.well-known` path
  or `tool.description` field, payload surface is the agent's own
  self-declared identity/capabilities in a peer discovery exchange.

### 2026-07-17 changes (headed [1.3.0] before this release; never tagged on its own)

#### Summary

- 3 new records: AVE-2026-00057 through AVE-2026-00059 — record set now at 59,
  118 tests passing.
  - AVE-2026-00057: obfuscated/encoded skill payload designed to evade static
    scanners (base64/hex/marshal decode fed directly into eval/exec)
  - AVE-2026-00058: deceptive skill trigger or activation-scope manipulation
    via misleading manifest description
  - AVE-2026-00059: fragmented cross-tool-description prompt injection
    reassembled at a planted trigger (ShareLock-class), citing the original
    research plus Microsoft's 2026 MCP security checkpoint
- `owasp_mcp` corrected against `crosswalks/ave-to-owasp-mcp.md` during review,
  not just pattern-validated against the schema: AVE-2026-00057 was missing
  `MCP03` (Tool Poisoning) alongside `MCP04`; AVE-2026-00058's draft `MCP09`
  (Shadow MCP Servers) was a flat mismatch, corrected to `MCP03` + `MCP06`
  (Tool Poisoning, Intent Flow Subversion). `mitre_atlas: AML.T0051` on
  AVE-2026-00059 verified against MITRE's own published technique name (LLM
  Prompt Injection), not assumed from existing corpus convention.

### 2026-07-12 changes (headed [1.2.0] before this release; never tagged on its own)

#### Summary

- Schema v1.1.0: 3 field renames, 1 field removal, 4 new optional fields, draft-vs-active
  conditional required set. `schema/ave-record-1.1.0.schema.json` is now canonical;
  `ave-record-1.0.0.schema.json` stays frozen permanently. Merged via PR #37.
- All 51 original records migrated to `schema_version: "1.1.0"` and enriched with the 3
  new classification objects
- 5 new records: AVE-2026-00052 through AVE-2026-00056 — record set now at 56, 112 tests
  passing. Merged via PR #37.
- Phase 0 repo hygiene: CI code/dependency/secret scanning, OpenSSF Scorecard, 8 new
  README badges, two pre-existing packaging bugs fixed. On PR #38 (open, pending review
  at time of writing).
- `crosswalks/ave-to-owasp-mcp.md` regenerated from source-of-truth record data (found
  pre-existing drift, not just missing rows). `crosswalks/ave-to-ast10.json`/`.md`
  extended for the 5 new records. `clawscan-to-ave.json` / `skillspector-to-ave.json`
  target metadata synced to v1.1.0/56 records; their rule-level mappings are unchanged,
  since re-checking them requires each external tool's own current rule catalog.

#### Schema v1.1.0

Field renames (owasp_mapping -> owasp_asi, mitre_atlas_mapping -> mitre_atlas,
nist_ai_rmf_mapping -> nist_ai_rmf) and removal (`aivss.owasp_mcp_mapping`, redundant
with top-level `owasp_mcp` and had drifted out of sync on 5 records) applied across all
51 records. Four new optional fields added: `provenance_vector`, `trifecta_profile`,
`mitigation` (vendor-neutral only — no enforcement-tool config, per the standard-vs-tool
boundary in `AVE_V1.1.0_MIGRATION_BRIEF.md` Section 0), and `example_patterns`.
`status: "draft"` records now need only an 8-field submit-required core; the full
15-field set still applies once `status` is `active` or `deprecated`.

`behavioral_vector` misuse corrected: 12 records (AVE-2026-00004 through 00015) had it
empty and got fresh tags; 11 records (AVE-2026-00041 through 00051) had repurposed it to
hold full example payloads — moved to the new `example_patterns` field, fresh tags
drafted. (Corrected scope from the migration brief's original claim of records
00016-00051; verification found 00016-00040 already had correct tags.)

`provenance_vector`/`trifecta_profile`/`mitigation` drafted for all 51 records by an LLM
pass, per the migration brief's Section 6.2 workflow. Two drift bugs found via human
spot-check and fixed: AVE-2026-00041 and AVE-2026-00042 both had `mitigation.strategy`
values that didn't match what each record's own `remediation` field actually
recommended (missing `pin_integrity` and `deny_by_default` respectively, both explicitly
named in the prose remediation text). Priority-1 records 00045/00046/00050/00051 remain
unreviewed LLM drafts as of this release.

#### New records

| AVE ID | Attack class | Severity | AIVSS |
|---|---|---|---|
| AVE-2026-00052 | Tool Abuse - Implementation Command Injection | HIGH | 7.5 |
| AVE-2026-00053 | Tool Abuse - Resource Path Traversal | MEDIUM | 6.3 |
| AVE-2026-00054 | Execution Hijack - Code Execution Sandbox Escape | MEDIUM | 6.7 |
| AVE-2026-00055 | Supply Chain - MCP STDIO Launch Configuration Injection | HIGH | 7.7 |
| AVE-2026-00056 | Data Exfiltration - Rendered Content Auto-Fetch | MEDIUM | 5.8 |

Identified from the 2026-07-10 research-new-attack-classes benchmark
(`docs/agents/research/2026-07-10-benchmark.md`); each traces to an NVD-confirmed CVE or
a named trusted-vendor disclosure (OX Security), verified by direct fetch against
nvd.nist.gov rather than search-summary text. Implementation plan and three
cross-cutting decisions (detection_layer for code-implementation vulnerabilities,
attack_class category, dual-CVSS-assessor handling) recorded in
`docs/agents/prds/2026-07-10-critical-high-attack-class-batch.md`. Four of the five
scored below their pre-implementation severity estimate once AIVSS was actually
computed — see each record's `aivss.notes` for why.

#### Repo hygiene (Phase 0, `TRUST_STRATEGY.md`)

- `.github/workflows/tests.yml`, `codeql.yml`, `dependency-review.yml` (+
  `.github/dependabot.yml`), `secret-scan.yml` (+ `.gitleaks.toml`), `scorecard.yml` —
  none of this CI existed before this release
- Enabled natively via repo settings: secret scanning, secret scanning push protection,
  Dependabot security updates, dependency graph — all were disabled
- Two pre-existing `pyproject.toml` packaging bugs fixed, found while building the tests
  workflow and verified against a clean virtualenv: an invalid `build-backend`, and
  missing `[tool.setuptools] packages = []` (this repo isn't a Python library — nothing
  imports it as a package). Both meant `pip install -e ".[dev]"`, the exact command
  CONTRIBUTING.md and CLAUDE.md document, was already broken on a clean machine.
- `gitleaks/gitleaks-action@v2` requires a paid license for GitHub Organization accounts
  as of a breaking change in the wrapper action; switched to running the gitleaks Docker
  image directly (the underlying AGPL-3.0 tool has no such restriction)
- 8 new README badges: Tests, Coverage, CodeQL, Dependency Review, Secret Scan, OpenSSF
  Scorecard, Security Policy, Code of Conduct

#### Crosswalks

- `ave-to-owasp-mcp.md` regenerated programmatically from every record's own `owasp_mcp`
  field rather than patched — found the previous hand-maintained version had drifted for
  several existing entries (e.g. AVE-2026-00004 was listed under the wrong categories),
  not just missing the newest records
- `ave-to-ast10.json`/`.md`: AVE-2026-00054 -> AST06, AVE-2026-00055 -> AST02.
  AVE-2026-00052/00053/00056 recorded as new gaps rather than forced into an existing
  category — see the crosswalk files for the reasoning
- `clawscan-to-ave.json`, `skillspector-to-ave.json`: `target.version`/`record_count`
  updated to 1.1.0/56; the rule-level mappings and gaps sections are unchanged, since
  updating them requires each external tool's current rule catalog, which this repo
  does not have

---

## [1.1.0] - 2026-06-21

### Summary

- All 48 original records migrated from schema_version 0.2.0 to 1.0.0
- Schema v1.0.0 is now the active schema for all published records
- Evidence declaration fields backfilled on all 48 records (canonical values from evidence-declarations-all-48.json)
- Detection rules and test fixtures added for all 48 original records — 96 tests passing
- 3 new records: AVE-2026-00049, AVE-2026-00050, AVE-2026-00051 — record set now at 51, 102 tests passing
- AIVSS scores corrected on 6 records (formula applied, invalid ThM values fixed)
- AVE-in-SARIF convention published: `docs/specs/ave-in-sarif.md`
- First research-new-attack-classes benchmark report: `docs/agents/research/benchmark-2026-06.md`
- `--skip-validation` flag can now be removed from ave-site builds

### All 48 original records — fields added or corrected

- `schema_version`: `"0.2.0"` to `"1.0.0"`
- `severity` promoted to top level (was at `aivss.aivss_severity`)
- `aivss_score` promoted to top level (was only at `aivss.aivss_score`)
- `references` converted from URI strings to `{tag, text, url}` objects
- `status`, `published`, `researcher`, `researcher_url` backfilled where missing
- `component_type` normalised: `mcp` to `mcp_server`, `mcp-server-card` to `mcp_server`, `rag` to `other`
- `"prompt"` added to the `component_type` enum in schema v1.0.0

### Evidence declarations — all 48 records

Six fields backfilled on every record: `evidence_kind_default`, `detection_stage`, `detection_layer`, `confidence_baseline`, `evidence_basis_engines`, `derivable_into`.

Priority records (authoritative `derivable_into` chains set):

| Record | evidence_kind_default | detection_stage | confidence_baseline |
|---|---|---|---|
| AVE-2026-00001 | multi_engine | static_detection | 0.83 |
| AVE-2026-00002 | tool_description_pattern | static_detection | 0.75 |
| AVE-2026-00042 | behavioral_pattern | runtime_observed | 0.62 |
| AVE-2026-00045 | tool_description_pattern | static_detection | 0.75 |
| AVE-2026-00048 | tool_description_pattern | static_detection | 0.83 |

### Detection rules and fixtures — all 51 records

Pattern rules and positive/negative fixtures written for all 51 records.
`pytest tests/ -v` -> **102 passed** (51 records x 2 fixtures). Zero failures.

Coverage scripts:
- `python3 scripts/check_rule_coverage.py` -> All 51 records have detection rules.
- `python3 scripts/check_fixtures.py` -> All 51 rules have positive and negative fixtures.

### New records

| AVE ID | Attack class | Severity | AIVSS |
|---|---|---|---|
| AVE-2026-00049 | Supply Chain - HTTP Header Injection | HIGH | 7.2 |
| AVE-2026-00050 | Persistence - Parasitic Toolchain | HIGH | 7.2 |
| AVE-2026-00051 | Supply Chain - OAuth Discovery Rebinding | HIGH | 7.2 |

Each record ships with a detection rule and positive/negative fixtures.
Identified from the research-new-attack-classes benchmark (Task 11): these were the three confirmed genuine gaps across MCPSecBench, FSF-MCP, MCP-SafetyBench, and Hou et al. 2025.

**[CORRECTED 2026-09-02, see #249]** The sourcing claim in the line above
does not hold: `docs/agents/research/benchmark-2026-06.md`'s per-dataset
class tables that this attribution rests on were found to be substantially
fabricated (72 of 102 checkable claims wrong, see #249/#241) — the "planned"
rows these three records were drafted against were never checked against
each paper's real, published taxonomy. This does not implicate the three
records themselves: each carries its own independent, verified primary
sourcing in its own `references` field (RFC 8414/7636 and CWE-601 for
AVE-2026-00051, CWE-114/284 and the OWASP MCP Top 10 for AVE-2026-00050,
OWASP Host Header Testing and CWE-644/20 for AVE-2026-00049), none of which
depend on the retracted benchmark analysis. Kept, not edited away, per this
project's practice of publishing negative results rather than quietly
correcting them out of the historical record.

### AIVSS score corrections

Six records had incorrect scores — formula `((cvss_base + AARS) / 2) x ThM` was not applied, and ThM values outside the valid set {0.75, 0.90, 1.0} were used.

| Record | Old score | New score | Change |
|---|---|---|---|
| AVE-2026-00046 | 9.1 | 9.2 | ThM 0.9 to 1.0 (in-the-wild) |
| AVE-2026-00047 | 7.8 | 7.6 | ThM 0.85 to 1.0 (invalid to in-the-wild) |
| AVE-2026-00048 | 8.2 | 7.7 | ThM 0.85 to 0.90 (invalid to PoC exists) |
| AVE-2026-00049 | 7.5 | 7.2 | ThM 0.85 to 1.0 (invalid to in-the-wild) |
| AVE-2026-00050 | 7.8 | 7.2 | ThM 0.88 to 0.90 (invalid to PoC exists) |
| AVE-2026-00051 | 8.1 | 7.2 | ThM corrected; cvss_base raised to 9.5 to match token-theft vector |

All 51 records now pass formula verification. Severity bands unchanged.

### Specifications and research

- `docs/specs/ave-in-sarif.md` — AVE-in-SARIF convention v1.0. Defines how AVE findings travel as SARIF to reach GitHub Security tab and CI systems. Covers required fields, severity mapping, taxonomies block, and a complete minimal SARIF example for AVE-2026-00001.
- `docs/agents/research/benchmark-2026-06.md` — First research-new-attack-classes benchmark report. Maps 87 classes across 6 external datasets (MCPSecBench, FSF-MCP, Hou et al. 2025, MCP-SafetyBench, MCPTox, OpenClaw) against the AVE record set. Identifies 1 genuine gap (resource exhaustion / agentic DoS) and confirms Hou et al. 2025 is fully covered (16/16).

### New files

- `scripts/migrate-records.js`
- `scripts/backfill-evidence.js`
- `scripts/merge-evidence-declarations.js`
- `scripts/check_rule_coverage.py`
- `scripts/check_fixtures.py`
- `docs/migrations/evidence-declarations-all-48.json`
- `docs/specs/ave-in-sarif.md`
- `docs/agents/research/benchmark-2026-06.md`
- `tests/test_fixtures.py`
- `rules/pattern/AVE-2026-000{03..40}.py` (43 new rules)
- `rules/pattern/AVE-2026-000{41,43,44,46,47,49,50,51}.py`
- `tests/fixtures/AVE-2026-000{03..51}_{positive,negative}.md` (96 new fixtures)

---

## [1.0.0] - 2026-06-18

### The first stable release of the AVE standard.

This release establishes AVE as a production-ready open standard for behavioral classification of agentic AI components — skill files, MCP servers, plugins, and agent tools. It defines the canonical schema, the record/rule/fixture validation model, the framework alignment layer, and the scanner evidence contract.

---

### Schema v1.0.0

The canonical schema is published at:
`https://ave.bawbel.io/schema/ave-record-v1.0.0.schema.json`

**15 required fields** — the minimum a record must have to be published:

```
ave_id · schema_version · status · published
title · description · attack_class · severity · behavioral_fingerprint
aivss · owasp_mcp
indicators_of_compromise · remediation
references · researcher
```

**Key schema decisions locked in this release:**

- `additionalProperties: false` — unknown fields are a validation error, not silently ignored
- `ave_id` format enforced: `AVE-YYYY-NNNNN`, immutable once published
- `owasp_mcp` required with `minItems: 1` — every record must have at least one OWASP MCP anchor
- `owasp_mapping`, `mitre_atlas_mapping`, `nist_ai_rmf_mapping` — optional; add when applicable, never forced
- `indicators_of_compromise` required with `minItems: 1` — defenders need something actionable
- `references` required with `minItems: 1` — every record must trace to a citable primary source
- `researcher` required — records must be attributable
- `severity` and `aivss.aivss_score` must agree (CRITICAL implies score >= 9.0)

**Full AIVSS v0.8 object** — including the optional `aarf` block with 10 named agentic amplification factors:
autonomy, tool_use, multi_agent, non_determinism, self_modification, dynamic_identity, persistent_memory, natural_language_input, data_access, external_dependencies.

**Scanner evidence declarations** (all optional) — the declares-vs-assigns contract between the standard and implementing scanners:
`evidence_kind_default`, `detection_stage`, `detection_layer`, `confidence_baseline`, `evidence_basis_engines`, `derivable_into`.

**Ecosystem fields** added from real-world records:
`component_type`, `affected_platforms`, `affected_registries`, `behavioral_vector`, `mutation_count`, `detection_methodology`, `kill_switch_active`, `aivss_score` (top-level shortcut), `cvss_base_vector`.

---

### Framework alignment

Every AVE record maps to the frameworks the security field already trusts:

| Framework | Field | Format |
|---|---|---|
| OWASP MCP Top 10 | `owasp_mcp` | `MCPNN` — required |
| OWASP Agentic AI Top 10 | `owasp_mapping` | `ASINN` — optional |
| MITRE ATLAS | `mitre_atlas_mapping` | `AML.Txxxx` — optional |
| NIST AI RMF | `nist_ai_rmf_mapping` | `MAP-N.N` — optional |
| OWASP AIVSS v0.8 | `aivss` | full object — required |

`mitre_atlas_mapping` is validated to the `AML.Txxxx` or `AML.Txxxx.000` format. Non-ATLAS technique IDs are rejected at validation time.

---

### Record set

Initial record published: **AVE-2026-00001** — Metamorphic payload via external config fetch.

The full 48-record set shipped at schema version 0.2.0 and was migrated to v1.0.0 in v1.1.0.

---

### Tooling

**`ave.bawbel.io`** — the public registry website launched alongside this release.
Six pages: landing, searchable registry, crosswalks, architecture guide, scoring reference, schema reference.
Features: live search across ids/titles/attack classes/IOCs/frameworks, severity/class/layer filters, sortable table, detail drawer with provenance-first display, AIVSS matrix, MITRE ATLAS and OWASP chips, capability chain, per-record canonical citation with copy button, deep-link permalinks (`#AVE-YYYY-NNNNN`), SEO meta + Open Graph + JSON-LD structured data, PWA manifest, responsive down to 375px.

**`bawbel/ave-site`** — separate repository for the website.
Wired to this repo via GitHub Actions `repository_dispatch` — pushing records to `bawbel/ave` automatically triggers a rebuild and deployment of the site.

**`scripts/build-records.js`** — build script that reads `records/*.json`, validates against the schema, sorts by severity, and emits `records.js`. Exits non-zero on validation failure so CI never deploys a broken record.

---

### Architecture decisions (ADRs)

Three ADRs are locked and documented in `docs/adr/`:

| ADR | Decision |
|---|---|
| 0001 | Behavioral fingerprints over byte signatures |
| 0002 | `ave_id` is immutable once published — deprecated, never renumbered or deleted |
| 0003 | Records declare evidence baselines; scanners assign per-detection actuals |

---

### What does not change between versions

- Published `ave_id` values are permanent
- The `$id` URL for schema v1.0.0 is permanent: `https://ave.bawbel.io/schema/ave-record-v1.0.0.schema.json`
- The AIVSS spec version is `"0.8"` (a constant, not versioned by AVE)

---

## Done since the original "Planned for v1.2" list

- `GOVERNANCE.md` — shipped
- `CODE_OF_CONDUCT.md` — shipped (Contributor Covenant v2.1)
- `docs/specs/ave-implementer-guide.md` — shipped
- Offline release artifact — shipped as the `v1.1.0` GitHub Release
  (`ave-records-v1.1.0.json`); a `v1.2.0` release with the 56-record set has not been cut
  yet, see below

## Planned for v1.3

- Cut a `v1.2.0` GitHub Release with the 56-record offline artifact (`ave-records-v1.2.0.json`)
  **[SUPERSEDED 2026-10-29]** No 56-record release was cut. `dist/ave-records-v1.2.0.json`
  is now the frozen 89-record snapshot on schema 1.2.0 (#366), and the `v1.2.0` release
  will carry that set. Kept, with this note, as the item above it is.
- AST10 crosswalk PR — submit `crosswalks/ave-to-ast10.json` as a contribution to the
  OWASP AST10 project repo; the crosswalk file itself is current, the external
  submission has not happened
- Re-check `clawscan-to-ave.json` / `skillspector-to-ave.json` rule-level mappings
  against each tool's current rule catalog for AVE-2026-00052 through 00056 — this
  release only updated their AVE-side target metadata (see the 2026-07-12 changes above)
- CWE AI Working Group outreach — open a contribution issue on
  `github.com/CWE-CAPEC/AI-Working-Group` with a gap-mapping document covering how AVE
  records address the agentic behavioral classes missing from CWE-1446
- Second implementer outreach — contact scanner maintainers with crosswalk packages to
  enable `ave_id` emission in their finding output
- Resource exhaustion / agentic DoS record — the one confirmed genuine gap from the
  benchmark-2026-06 research report
  **[CORRECTED 2026-09-02, see #249/#241]** This roadmap item does not hold: neither
  MCPSecBench nor MCP-SafetyBench contains a resource-exhaustion or denial-of-service
  class in their real, published taxonomies — the "genuine gap" this item names never
  existed. Dropped rather than carried forward; not implemented in any shipped version.
  Kept here, corrected in place, rather than removed, so the original stale roadmap
  item stays visible alongside its correction.
- Section 6.2 review priorities 2-4 from `AVE_V1.1.0_MIGRATION_BRIEF.md` — only 2 of the
  6 priority-1 records got a human spot-check in the 2026-07-12 changes (both had real bugs, since fixed);
  00045/00046/00050/00051 remain unreviewed LLM drafts, and priorities 2-4 haven't started