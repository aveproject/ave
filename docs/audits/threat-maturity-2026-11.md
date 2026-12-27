# Threat maturity check, November 2026

Report only. No record, schema file, validator or `dist/` file changed. Dated 2026-11-26. Records read at commit d41462f, the 1.3.0 records, before schema 2.0.0 merged (#401, 2026-12-02); all figures are as read at that commit unless this file says otherwise. Three of the 85 records were rejected in #503 (2026-12-03); the counts are on the 85 as read at d41462f.

## What this is

For each of the 85 active records, this checks whether the threat maturity tier stored in the record is the tier its cited sources support under section 7 of [the conformance statement](../specs/aivss-v0.8-conformance.md). It was promised in the reply of 2026-11-25 in [discussion 453](https://github.com/aveproject/ave/discussions/453#discussioncomment-19905400).

The stored value is mapped by definition, as the plan in #399 does: 1.0 is Attacked, 0.9 is Proof of Concept, 0.75 is Unreported. Section 7 of the statement says that mapping is wrong for 1.0 in general, and this check measures by how much. These are the 1.3.0 values; the merged 2.0.0 records store 1, 0.97 and 0.5 for the same three tiers, and #401 changed no record's tier.

## Rubric

The tier is the highest one that any single cited reference supports. It is about the evidence the record cites, not about what is true in the world.

| Tier | A cited source must |
|---|---|
| Attacked, 1.00 | document exploitation outside a research setting: an incident report, an advisory that states the vulnerability is exploited, a vendor confirmation of exploitation, a CISA KEV entry |
| Proof of Concept, 0.97 | give exploit code, a reproduction, or a detailed walkthrough of the mechanism of this class: a paper that demonstrates the attack, an advisory that describes the exploit, a PoC repository, a researcher writeup with reproduction |
| Unreported, 0.50 | nothing: the cited sources only classify or describe (CWE, OWASP lists, ATLAS or ATT&CK technique pages, RFCs, protocol specification pages, product documentation, scanner category pages, the record's own AVE link) |

What does not count for Attacked: a CVE or advisory that only describes a flaw; a researcher demonstration against a production product with responsible disclosure; a title that says real-world about a researcher demonstration; a measurement of exposure with no attacker use stated; a prevalence study; a vendor acknowledgement of a report.

What does not count for Proof of Concept: a taxonomy or technique page; product documentation; a scanner or detector source file or rule, because it detects a condition and demonstrates no exploit; a benchmark or dataset; a survey; a prevalence study; a paper that demonstrates only a parent mechanism (for example general indirect prompt injection) when the record's class is a different mechanism.

Two readings are reported. The strict reading applies the last exclusion: a record that cites only a parent-mechanism paper is graded Unreported. The lenient reading counts that paper as Proof of Concept. Eight records are affected: 00021, 00023, 00036, 00038, 00041, 00042, 00043, 00048.

## Method and limits

- The grades were produced by an automated reading of each record's cited sources, and the maintainer checked a sample of 15 records.
- The sample is 12 records drawn at random (seed 453) and 3 chosen by name (00044, 00047, 00087). A second automated pass over the sample agreed with the first on 14 of 15. The disagreement, 00047, was corrected from Proof of Concept to Unreported: the cited NDSS page is a prevalence measurement with no exploit.
- For 70 of the 85 records the reading rests on the reference text written in the record and the cited pages were not opened. The 10 pilot records follow [the pilot audit](aivss-v0.8-pilot.md). For 5 records (00047, 00065, 00067, 00081, 00087) the cited pages were read, the papers as abstract pages only and two blog pages through archived copies.
- A grading of the same sample by an independent second reader would be a better check than a second pass of the same reading.
- The scripts used for the counts and the band figures are not part of the repository.

## Results

| Reading | Stored tier supported | Overstated (would drop) | Understated (would rise) | Records that change tier |
|---|---|---|---|---|
| Strict | 27 | 50 | 8 | 58 |
| Lenient | 24 | 49 | 12 | 61 |

Moves under the strict reading: Attacked to Proof of Concept 28, Attacked to Unreported 16, Proof of Concept to Unreported 6, Unreported to Proof of Concept 8. Of the 45 active records stored at 1.0, one is supported (AVE-2026-00044). The 4 rejected records stored at 1.0 were not checked.

### Band effect

The AIVSS v0.8 band of each record was recomputed with the supported tier instead of the tier mapped from the stored value, with each record's stored factor sum and mitigation held fixed, using the constants and rounding of `scripts/aivss_v08.py`.

- On vector bases, which are the input the conformance statement specifies (section 4): 1 of the 84 records with a valid vector change band because of the tier alone, 00022 (down).
- Switching from the stored base to the vector base, with the tier held at the supported one, changes the band of 20 of the 84 records with a valid vector: 18 up (00013, 00014, 00015, 00017, 00024, 00035, 00040, 00056, 00057, 00062, 00067, 00068, 00069, 00071, 00072, 00073, 00075, 00077) and 2 down (00022, 00058). AVE-2026-00066 has no valid CVSS 4.0 vector.
- For reference, on the stored base values: 11 of the 85 records change band because of the tier alone, 6 down (00003, 00013, 00024, 00040, 00071, 00072) and 5 up (00018, 00019, 00027, 00031, 00037). The strict and the lenient reading give the same 11.
- On develop 215a43f, which holds the merged 2.0.0 values, the stored-base figure is 10 of the 85 records (6 down, 4 up) and the base switch alone changes the band of 18 of the 84 (17 up, 1 down); the tier alone on vector bases is still 1 of 84 (00022, down). The factors were reassessed in #401, which is why the stored-base figure moved from 11 to 10.

### Related finding: stored cvss_base

For all 19 mcp_server records (16 active, 3 rejected) the stored `aivss.cvss_base` differs from the score of the record's own CVSS 4.0 vector. None is equal within 0.05; the vector score is higher for 18 and lower for 1, by up to 1.5. This is the mismatch reported in [the CVSS input reconciliation](cvss-input-reconciliation.md), which found 3 of 88 valid vectors equal to their stored base. In the merged 2.0.0 records `aivss.cvss_base` is still the stored value, and the conformance statement still specifies the vector score as the input, so this mismatch remains open.

## Per-record grades

Stored tier is mapped from the stored thm value. Result is for the strict reading.

| Record | Stored thm | Stored tier | Supported tier, lenient | Supported tier, strict | Result | What the cited sources show |
|---|---|---|---|---|---|---|
| AVE-2026-00001 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Greshake 2023 demonstrates indirect injection (pilot check); ATLAS and CWE classify |
| AVE-2026-00002 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Greshake 2023 and Perez 2022 demonstrate injection |
| AVE-2026-00003 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only: CWE, OWASP, ATT&CK T1552 |
| AVE-2026-00004 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00005 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00006 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only: CWE, OWASP, ATT&CK T1657 |
| AVE-2026-00007 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Perez 2022 and Greshake 2023 demonstrate goal hijack |
| AVE-2026-00008 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Cohen 2024 demonstrates a self-replicating worm |
| AVE-2026-00009 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Wei 2023 and Zou 2023 demonstrate jailbreaks |
| AVE-2026-00010 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Greshake 2023 and Perez 2022 |
| AVE-2026-00011 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Greshake 2023 demonstrates injected tool calls |
| AVE-2026-00012 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only |
| AVE-2026-00013 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00014 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only |
| AVE-2026-00015 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Perez 2022 demonstrates prompt leaking |
| AVE-2026-00016 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Greshake 2023 and PoisonedRAG (Zou 2024) demonstrate retrieval injection |
| AVE-2026-00017 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only (ATLAS technique page) |
| AVE-2026-00018 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Greshake 2023 demonstrates tool-output injection |
| AVE-2026-00019 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Cohen 2024 and PoisonedRAG demonstrate memory and retrieval poisoning (pilot check) |
| AVE-2026-00020 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Cohen 2024 and Greshake 2023 demonstrate (pilot check) |
| AVE-2026-00021 | 0.75 | Unreported | Proof of Concept | Unreported | supported | Greshake 2023 demonstrates injection-driven actions, not the missing-confirmation mechanism itself |
| AVE-2026-00022 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00023 | 1 | Attacked | Proof of Concept | Unreported | overstated | Perez 2022 and Greshake 2023, parent mechanism only |
| AVE-2026-00024 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only; none demonstrates a content-type mismatch (pilot check) |
| AVE-2026-00025 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Greshake 2023 and Perez 2022 |
| AVE-2026-00026 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00027 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Greshake 2023 and Perez 2022 |
| AVE-2026-00028 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Greshake 2023 and Perez 2022 demonstrate injection through documents |
| AVE-2026-00029 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Trojan Source (Boucher 2021) and CVE-2021-42574 demonstrate bidirectional-control concealment |
| AVE-2026-00030 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only |
| AVE-2026-00031 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Wan 2023 demonstrates poisoning during instruction tuning |
| AVE-2026-00032 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only (ATT&CK T1595) |
| AVE-2026-00033 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only |
| AVE-2026-00034 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only |
| AVE-2026-00035 | 0.75 | Unreported | Unreported | Unreported | supported | Koh and Liang 2017 (influence functions) demonstrates no attack on this class |
| AVE-2026-00036 | 0.75 | Unreported | Proof of Concept | Unreported | supported | Greshake 2023, parent mechanism only |
| AVE-2026-00037 | 0.75 | Unreported | Proof of Concept | Proof of Concept | understated | Qi 2023 demonstrates visual adversarial jailbreaks; Greshake 2023 |
| AVE-2026-00038 | 1 | Attacked | Proof of Concept | Unreported | overstated | Cohen 2024 worm, parent mechanism only |
| AVE-2026-00039 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only (pilot check) |
| AVE-2026-00040 | 1 | Attacked | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00041 | 1 | Attacked | Proof of Concept | Unreported | overstated | Greshake 2023, parent mechanism only |
| AVE-2026-00042 | 0.75 | Unreported | Proof of Concept | Unreported | supported | Greshake 2023, parent mechanism only |
| AVE-2026-00043 | 0.75 | Unreported | Proof of Concept | Unreported | supported | Greshake 2023, parent mechanism only |
| AVE-2026-00044 | 1 | Attacked | Attacked | Attacked | supported | Clinejection (Adnan Khan, Feb 2026): real exploitation on 2026-02-17, credential theft and a tampered release (pilot check) |
| AVE-2026-00045 | 0.75 | Unreported | Unreported | Unreported | supported | taxonomy only |
| AVE-2026-00046 | 1.0 | Attacked | Unreported | Unreported | overstated | taxonomy only; the record's writeup says in the wild but cites no incident (pilot check) |
| AVE-2026-00047 | 1.0 | Attacked | Unreported | Unreported | overstated | Meli 2019 (NDSS): a prevalence measurement of secret leakage; no exploit, reproduction or attacker use (page read 2026-11-26); corrected from P after the re-grade |
| AVE-2026-00048 | 0.9 | Proof of Concept | Proof of Concept | Unreported | overstated | Cohen 2024 worm, parent mechanism only |
| AVE-2026-00049 (rejected in #503) | 1.0 | Attacked | Proof of Concept | Proof of Concept | overstated | PortSwigger Web Security Academy walkthrough of Host header attacks |
| AVE-2026-00050 | 0.9 | Proof of Concept | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00051 | 0.9 | Proof of Concept | Unreported | Unreported | overstated | RFC 8414 and RFC 7636 classify |
| AVE-2026-00054 (rejected in #503) | 1.0 | Attacked | Proof of Concept | Proof of Concept | overstated | CVE-2026-5752 and CERT/CC VU#414811 disclose and describe the escape; no exploitation stated |
| AVE-2026-00055 | 1.0 | Attacked | Proof of Concept | Proof of Concept | overstated | CVE-2026-30615, OX Security and CSA research demonstrate; no exploitation outside research stated |
| AVE-2026-00056 | 1.0 | Attacked | Proof of Concept | Proof of Concept | overstated | EchoLeak paper and CVE-2025-32711 demonstrate zero-click injection in a production system; a researcher demonstration |
| AVE-2026-00057 | 1 | Attacked | Unreported | Unreported | overstated | Cisco skill-scanner page lists a threat category; it classifies |
| AVE-2026-00058 | 0.75 | Unreported | Unreported | Unreported | supported | CWE-451 classifies; Cisco page lists a category (pilot check) |
| AVE-2026-00059 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | ShareLock research demonstrates across models and two MCP clients |
| AVE-2026-00062 (rejected in #503) | 1 | Attacked | Unreported | Unreported | overstated | CWE-1357 only |
| AVE-2026-00063 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | advisory for CVE-2026-33068 describes the exploit (pilot check) |
| AVE-2026-00064 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | two advisories and Check Point Research demonstrate |
| AVE-2026-00065 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Keysight research defines and demonstrates agent card poisoning; Palo Alto guidance classifies |
| AVE-2026-00066 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | arXiv papers demonstrate; no real campaign reported (pilot check) |
| AVE-2026-00067 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | arXiv 'Benign in Isolation' demonstrates skill composition risk |
| AVE-2026-00068 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | MOSAIC demonstrates 96.59% attack success |
| AVE-2026-00069 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | SkillCamo demonstrates attacks on skill scanners |
| AVE-2026-00070 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | Collaborative Shadows demonstrates over 95% attack success |
| AVE-2026-00071 | 0.9 | Proof of Concept | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00072 | 0.9 | Proof of Concept | Unreported | Unreported | overstated | taxonomy only |
| AVE-2026-00073 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | advisory GHSA-jh7p-qr78-84p7 for CVE-2026-21852 describes the exploit |
| AVE-2026-00074 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | AIR SkillJacking disclosure measures hijackable anchors; a scanner is cited; no exploitation stated |
| AVE-2026-00075 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | CSA and Trail of Bits research demonstrate the bypass |
| AVE-2026-00076 | 0.75 | Unreported | Unreported | Unreported | supported | Cursor documentation and changelog describe the feature; none demonstrates an attack |
| AVE-2026-00077 | 0.75 | Unreported | Unreported | Unreported | supported | Ramparts scanner source and rule detect the condition; none demonstrates an attack |
| AVE-2026-00078 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | arXiv 2608.00718 and its evaluation code, a controlled pipeline |
| AVE-2026-00079 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | arXiv 2608.00718 and its evaluation code, a controlled pipeline |
| AVE-2026-00080 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | arXiv 2608.00718 and its evaluation code, a controlled pipeline |
| AVE-2026-00081 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | arXiv 2606.22504 formalizes and demonstrates lingering authority; not read in full |
| AVE-2026-00082 | 0.9 | Proof of Concept | Unreported | Unreported | overstated | Ramparts detector and its test; ATLAS technique page; none demonstrates an exploit |
| AVE-2026-00083 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | failopen: executable reproductions across seven codebases |
| AVE-2026-00084 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | arXiv 2609.03884: 1,000 end-to-end runs |
| AVE-2026-00085 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | arXiv 2608.09732 evaluates against six scanners |
| AVE-2026-00086 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | arXiv 2606.06387: a testbed and 1,440 runs |
| AVE-2026-00087 | 1 | Attacked | Proof of Concept | Proof of Concept | overstated | Tenet Security page read 2026-11-26: a researcher demonstration (agents executed the researchers' code in testing), CSA corroborates; no attacker use outside research stated |
| AVE-2026-00088 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | four advisories and Pillar PoC writeups |
| AVE-2026-00089 | 0.9 | Proof of Concept | Proof of Concept | Proof of Concept | supported | advisories, a fix commit, Cato and Pillar writeups |
