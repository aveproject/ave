// What: computes the expected canonical bytes and digests for cases.json with the Node canonicalize package
// Why:  the second, independent implementation: different language, different author, own sorting code
// How:  prints one JSON object on stdout in the same shape as gen_py.py
import canonicalize from 'canonicalize';
import { createHash } from 'node:crypto';
import fs from 'node:fs';

const NODE_NAMES = { 'sha-256': 'sha256', 'sha3-256': 'sha3-256' };
const hash = (alg, buf) => createHash(NODE_NAMES[alg]).update(buf).digest('hex');
const digests = (buf) => ({ canonical_hex: buf.toString('hex'), 'sha-256': hash('sha-256', buf), 'sha3-256': hash('sha3-256', buf) });
const canon = (v) => Buffer.from(canonicalize(v), 'utf8');

// the order the envelope defines: the UTF-8 bytes of the name, then the digest as the ASCII bytes of its hex
const sortPairs = (pairs) => pairs.slice().sort((a, b) => Buffer.compare(Buffer.from(a[0], 'utf8'), Buffer.from(b[0], 'utf8')) || Buffer.compare(Buffer.from(a[1], 'ascii'), Buffer.from(b[1], 'ascii')));

function envelope(pages) {
  const perTool = pages.flat().map((t) => [t.name, digests(canon(t))]);
  const out = { count: perTool.length, pairs: {}, envelope_canonical_hex: {}, page_canonical_hex: pages.map((page) => page.map((t) => canon(t).toString('hex'))) };
  for (const alg of ['sha-256', 'sha3-256']) {
    const prs = sortPairs(perTool.map(([name, d]) => [name, d[alg]]));
    const raw = canon(prs);
    out.pairs[alg] = prs;
    out.envelope_canonical_hex[alg] = raw.toString('hex');
    out[alg] = hash(alg, raw);
  }
  const ordered = perTool.slice().sort((a, b) => Buffer.compare(Buffer.from(a[0], 'utf8'), Buffer.from(b[0], 'utf8')) || Buffer.compare(Buffer.from(a[1]['sha-256'], 'ascii'), Buffer.from(b[1]['sha-256'], 'ascii')));
  out.sorted_names = ordered.map(([name]) => name);
  const seen = new Map();
  out.tools = ordered.map(([name, d]) => {
    const pos = seen.get(name) ?? 0;
    seen.set(name, pos + 1);
    return Object.assign({ name, group_position: pos }, d);
  });
  return out;
}

function pairsCase(c) {
  const prs = sortPairs(c.pairs);
  const raw = canon(prs);
  return { sorted_pairs: prs, canonical_hex: raw.toString('hex'), [c.algorithm]: hash(c.algorithm, raw) };
}

const sortKeys = (o) => (Array.isArray(o) ? o.map(sortKeys) : o && typeof o === 'object' ? Object.fromEntries(Object.keys(o).sort().map((k) => [k, sortKeys(o[k])])) : o);
const cases = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const result = { canon: {}, envelope: {}, pairs: {}, instructions: {} };
for (const c of cases.canon) result.canon[c.id] = digests(canon('input_text' in c ? JSON.parse(c.input_text) : c.input));
for (const c of cases.envelope) result.envelope[c.id] = envelope(c.pages);
for (const c of cases.pairs) result.pairs[c.id] = pairsCase(c);
// the instructions string as received: its UTF-8 bytes, nothing normalized or trimmed, no JCS
for (const c of cases.instructions) {
  const raw = Buffer.from(c.instructions, 'utf8');
  result.instructions[c.id] = { utf8_hex: raw.toString('hex'), 'sha-256': hash('sha-256', raw), 'sha3-256': hash('sha3-256', raw) };
}
const notes = {};
for (const text of ['9007199254740991', '9007199254740992', '9007199254740993', '123456789012345680000']) {
  try { notes[text] = canonicalize(JSON.parse('{"n":' + text + '}')); } catch (e) { notes[text] = 'ERROR ' + e.name; }
}
result.implementation_notes = { large_integers: notes };
process.stdout.write(JSON.stringify(sortKeys(result), null, 1));
