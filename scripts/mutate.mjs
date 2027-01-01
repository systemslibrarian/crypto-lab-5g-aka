#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'MILENAGE rotations r3 and r4 swapped',
    file: 'src/aka/milenage.ts',
    anchor: 'export const R = [64, 0, 32, 64, 96] as const;',
    replace: 'export const R = [64, 0, 64, 32, 96] as const;',
    owner: UNIT('every function of all 20 test sets'),
  },
  {
    id: 'M02', what: 'MILENAGE constant c5 one bit off',
    file: 'src/aka/milenage.ts',
    anchor: 'export const C: readonly Bytes[] = [0, 1, 2, 4, 8].map(',
    replace: 'export const C: readonly Bytes[] = [0, 1, 2, 4, 16].map(',
    owner: UNIT('every function of all 20 test sets'),
  },
  {
    id: 'M03', what: 'OPc computed from an encryption of zero instead of OP',
    file: 'src/aka/milenage.ts',
    anchor: 'export const opc = (k: Uint8Array, op: Uint8Array): Bytes => xor(op, aesEncrypt(k, op));',
    replace: 'export const opc = (k: Uint8Array, op: Uint8Array): Bytes => xor(op, aesEncrypt(k, new Uint8Array(16)));',
    owner: CLAIM('MILENAGE: every output re-derived with node:crypto AES'),
  },
  {
    id: 'M04', what: 'f5 taken from the low bytes of OUT2',
    file: 'src/aka/milenage.ts',
    anchor: '    f5: outs[1].slice(0, 6),',
    replace: '    f5: outs[1].slice(10, 16),',
    owner: UNIT('every function of all 20 test sets'),
  },
  {
    id: 'M05', what: 'KDF length field written as one byte',
    file: 'src/aka/kdf.ts',
    anchor: '    parts.push(p, Uint8Array.of(p.length >> 8, p.length & 0xff));',
    replace: '    parts.push(p, Uint8Array.of(p.length & 0xff));',
    owner: CLAIM('one authentication: every KDF string rebuilt'),
  },
  {
    id: 'M06', what: 'RES* taken from the left (most significant) half',
    file: 'src/aka/kdf.ts',
    anchor: '  return { s: d.s, out: d.out.slice(16, 32) };',
    replace: '  return { s: d.s, out: d.out.slice(0, 16) };',
    owner: UNIT('K_AUSF, XRES*, HXRES*, K_SEAF, K_AMF'),
  },
  {
    id: 'M07', what: 'HXRES* hashed over XRES* alone, without RAND',
    file: 'src/aka/kdf.ts',
    anchor: '  const s = concat(rand, resStar);',
    replace: '  const s = concat(rand.slice(0, 0), resStar);',
    owner: CLAIM('one authentication: every KDF string rebuilt'),
  },
  {
    id: 'M08', what: 'the SEAF compares empty prefixes of HRES* and HXRES*',
    file: 'src/aka/protocol.ts',
    anchor: '  const seafOk = equalBytes(dHres.out, se.hxresStar);',
    replace: '  const seafOk = equalBytes(dHres.out.slice(0, 0), se.hxresStar.slice(0, 0));',
    owner: UNIT('FAIL-CLOSED: RES* altered in transit'),
  },
  {
    id: 'M09', what: 'the USIM accepts any MAC (shown on the page)',
    file: 'src/aka/usim.ts',
    anchor: '  const macOk = equalBytes(m.f1, mac);',
    replace: '  const macOk = equalBytes(m.f1, mac) || mac.length === 8;',
    owner: CLAIM('sequence numbers: every event re-judged'),
  },
  {
    id: 'M10', what: 'freshness tested with ≥ instead of >: a replay of the same SEQ passes judge()',
    file: 'src/aka/sqn.ts',
    anchor: '    if (seq <= this.seqMs[ind]) return',
    replace: '    if (seq < this.seqMs[ind]) return',
    owner: UNIT('accepts Test Set 19’s AUTN once'),
  },
  {
    id: 'M11', what: 'the Δ limit squared: large jumps accepted',
    file: 'src/aka/sqn.ts',
    anchor: '    if (seq - top > DELTA) return',
    replace: '    if (seq - top > DELTA * DELTA) return',
    owner: UNIT('FAIL-CLOSED: a jump above Δ'),
  },
  {
    id: 'M12', what: 'AUTS concealed with f5 instead of f5* (shown on the page)',
    file: 'src/aka/resync.ts',
    anchor: "  const m = macS(sub, rand, sqnMs);\n  const ak = concealment === 'f5star' ? f5star(sub, rand) : f5starstar(sub, rand, m);",
    replace: "  const m = macS(sub, rand, sqnMs);\n  const ak = concealment === 'f5star' ? milenage(sub.k, sub.opc, rand, ZERO_SQN, AMF_STAR).f5 : f5starstar(sub, rand, m);",
    owner: CLAIM('linked by a failure: every AUTS verifies'),
  },
  {
    id: 'M13', what: 'the home network accepts an AUTS whose MAC-S does not verify',
    file: 'src/aka/resync.ts',
    anchor: '  return { sqnMs, expectedMacS: expected, macOk: equalBytes(expected, m) };',
    replace: '  return { sqnMs, expectedMacS: expected, macOk: equalBytes(expected, m) || m.length === 8 };',
    owner: UNIT('the home network recovers SQN_MS and verifies MAC-S'),
  },
  {
    id: 'M14', what: 'the lab’s f5** ignores MAC-S (shown on the page)',
    file: 'src/aka/resync.ts',
    anchor: 'f5star(sub, xor(rand, concat(macS, macS)));',
    replace: 'f5star(sub, xor(rand, concat(macS, macS).fill(0)));',
    owner: CLAIM('linked by a failure: every AUTS verifies'),
  },
  {
    id: 'M15', what: 'the linking rule accepts any XOR (every phone called Ada)',
    file: 'src/aka/resync.ts',
    anchor: 'export const LINK_BITS = 24;',
    replace: 'export const LINK_BITS = 49;',
    owner: CLAIM('linked by a failure: every AUTS verifies'),
  },
  {
    id: 'M16', what: 'Algorithm 1 reads bit i of δ_i instead of bit i + 1',
    file: 'src/aka/resync.ts',
    anchor: '    return Number((d >> BigInt(i + 1)) & 1n);',
    replace: '    return Number((d >> BigInt(i)) & 1n);',
    owner: CLAIM('the counter attack: Algorithm 1 redone'),
  },
  {
    id: 'M17', what: 'K_SEAF handed to the SEAF in step 5 in every version (shown on the page)',
    file: 'src/aka/protocol.ts',
    anchor: "  if (inp.keyHandover === 'v15.1.0') {\n    hold.seaf.add('K_SEAF');",
    replace: "  if (inp.keyHandover === 'v15.1.0' || inp.supi.length > 0) {\n    hold.seaf.add('K_SEAF');",
    owner: CLAIM('one authentication: every KDF string rebuilt'),
  },
  {
    id: 'M18', what: 'the MILENAGE table shows a truncated computed value (display)',
    file: 'src/ui/milenagePanel.ts',
    anchor: "h('code', { 'data-computed': r.key }, r.got)",
    replace: "h('code', { 'data-computed': r.key }, r.got.slice(1))",
    owner: CLAIM('MILENAGE: every output re-derived with node:crypto AES'),
  },
  {
    id: 'M19', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/snnPanel.ts',
    anchor: "      accepted && mismatch ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What accepting AUTN does NOT establish'), h('p', {}, NEGATIVE_CLAIM)) : '',\n",
    replace: '',
    owner: CLAIM('the negative claim: the phone accepts network B’s challenge'),
  },
  {
    id: 'M20', what: 'a check inside the fixture not enforced: the separation bit (§4.1d bite, assertion 2)',
    file: 'src/aka/protocol.ts',
    anchor: "'The AMF separation bit is 0: not a 5G vector; the ME stops'));",
    replace: "'The AMF separation bit is 0: not a 5G vector; the ME stops', false));",
    owner: CLAIM('the negative claim: the phone accepts network B’s challenge'),
  },
  {
    id: 'M21', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
  {
    id: 'M22', what: 'review P1: the in-range branch never taken (every resync verifies and resets)',
    file: 'src/aka/scenarios.ts',
    anchor: '    if (this.home.wouldBeAccepted(r.sqnMs)) {',
    replace: '    if (false && this.home.wouldBeAccepted(r.sqnMs)) {',
    owner: UNIT('review P1: already in range — a replay’s AUTS leaves SEQ_HE alone'),
  },
  {
    id: 'M23', what: 'review P1: a refused AUTS still resets the counter',
    file: 'src/aka/scenarios.ts',
    anchor: '    if (!r.macOk) return this.record(',
    replace: '    if (!r.macOk) this.home.resetTo(r.sqnMs);\n    if (!r.macOk) return this.record(',
    owner: CLAIM('review P1: both resynchronisation branches'),
  },
  {
    id: 'M24', what: 'review P1: the in-range test allows a jump of Δ + 1',
    file: 'src/aka/sqn.ts',
    anchor: '    return next > top && next - top <= DELTA;',
    replace: '    return next > top && next - top <= DELTA + 1n;',
    owner: UNIT('review P1: the home counter is in range exactly when'),
  },
  {
    id: 'M25', what: 'review P1: a rejected run shows the stand-in key check as an actual check',
    file: 'src/ui/snnPanel.ts',
    anchor: '    const keyBlock = responseOk\n',
    replace: '    const keyBlock = true\n',
    owner: CLAIM('review P1: response verification is not key confirmation'),
  },
  {
    id: 'M26', what: 'review P2: an IND of 32 accepted at the module boundary',
    file: 'src/aka/sqn.ts',
    anchor: "  if (!Number.isInteger(ind) || ind < 0 || ind >= ARRAY_SIZE) throw new RangeError('IND is 5 bits: 0 to 31.');",
    replace: "  if (!Number.isInteger(ind) || ind < 0 || ind > ARRAY_SIZE) throw new RangeError('IND is 5 bits: 0 to 31.');",
    owner: UNIT('review P2: FAIL-CLOSED: an IND outside 0–31'),
  },
  {
    id: 'M27', what: 'review P2: the two-AMF and USIM/ME note dropped',
    file: 'src/ui/flowPanel.ts',
    anchor: "    h('div', { class: 'callout callout-info', id: 'fl-terms' },",
    replace: "    h('div', { class: 'callout callout-info', id: 'fl-terms-gone', hidden: '' },",
    owner: CLAIM('review P1 opener and P2'),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
