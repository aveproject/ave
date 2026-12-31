# GOVERNANCE.md — aveproject/ave

## Project lead

Saray CHAK (chaksaray), founder of Bawbel. Sole maintainer as of v1.1.0.

---

## Decision making

**New AVE records:** proposed via GitHub issue, reviewed by maintainer for distinct
behavioral class + citable primary source, merged only after passing schema validation
and having positive + negative detection fixtures.

**Schema changes:** discussed in issues before implementation. Whether a change is a
minor or a major version follows the compatibility rule in
`docs/specs/scaling-and-governance.md`, section 2. A minor version only adds: optional
fields, wider enums, or a requirement every published record already meets. Anything
that removes, renames or narrows a field, or changes its meaning, is a major version
and needs a migration script.

**Deprecation:** a record that is wrong or obsolete changes `status` and keeps its
content. `"deprecated"` comes with a note explaining why. `"merged"` names the surviving
record in `merged_into`. `"rejected"` gives a `rejection_reason` that links the public
decision. `ave_id` values are never reused or deleted.

**Crosswalk updates:** maintainer or contributors may update crosswalk JSON files to
add new tool mappings. No record changes required.

Record-growth, schema-versioning, and deprecation policy specifically are
covered in `docs/specs/scaling-and-governance.md`, not restated here.

---

## Contribution process

1. Open an issue before writing JSON
2. Maintainer confirms the id and whether it is a new class or a variant
3. PR must include: record JSON, positive fixture, negative fixture
4. All checks in `.github/workflows/tests.yml` must pass, schema validation and
   fixture checks included
5. Optional: a detection rule in a tool that implements AVE, with a link to this
   repo's PR. Any tool may implement a record, and bawbel/scanner is one example.
   A record never waits for a rule in any particular tool

See CONTRIBUTING.md for the full contributor-facing process.

---

## Governance path

AVE is moving toward neutral governance under an independent standards body. The
current path is engagement with the OWASP community and the MITRE CWE AI Working
Group. No timeline is committed. When a second maintainer from outside Bawbel is
established, this document will be updated to reflect shared decision-making.

---

## Code of conduct

AVE follows the Contributor Covenant v2.1. See CODE_OF_CONDUCT.md.
