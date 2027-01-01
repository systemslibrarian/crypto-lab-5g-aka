import { createCipheriv, createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file recomputes MILENAGE
 * with node:crypto's AES-128 (a second implementation of TS 35.206 §4.1, written
 * here), rebuilds every KDF input string from TS 33.220 Annex B.2.0 and recomputes
 * it with node:crypto's HMAC-SHA-256, re-judges every USIM decision, and redoes
 * Borgaonkar et al.'s Algorithm 1 from the published AUTS tokens.
 */
const h = (x: string): Buffer => Buffer.from(x, 'hex');
const aes = (k: Buffer, x: Buffer): Buffer => createCipheriv('aes-128-ecb', k, null).setAutoPadding(false).update(x);
const xor = (a: Buffer, b: Buffer): Buffer => Buffer.from(a.map((v, i) => v ^ b[i]));
const rot = (x: Buffer, r: number): Buffer => {
  const n = BigInt(`0x${x.toString('hex')}`);
  const m = (1n << 128n) - 1n;
  const y = r === 0 ? n : ((n << BigInt(r)) | (n >> BigInt(128 - r))) & m;
  return h(y.toString(16).padStart(32, '0'));
};
const c = (i: number): Buffer => { const b = Buffer.alloc(16); b[15] = [0, 1, 2, 4, 8][i]; return b; };
function milenage(k: Buffer, opc: Buffer, rand: Buffer, sqn: Buffer, amf: Buffer) {
  const temp = aes(k, xor(rand, opc));
  const in1 = Buffer.concat([sqn, amf, sqn, amf]);
  const out1 = xor(aes(k, xor(xor(temp, rot(xor(in1, opc), 64)), c(0))), opc);
  const out = (r: number, i: number): Buffer => xor(aes(k, xor(rot(xor(temp, opc), r), c(i))), opc);
  const o2 = out(0, 1), o3 = out(32, 2), o4 = out(64, 3), o5 = out(96, 4);
  return { f1: out1.subarray(0, 8), f1s: out1.subarray(8), f2: o2.subarray(8), f5: o2.subarray(0, 6), f3: o3, f4: o4, f5s: o5.subarray(0, 6) };
}
/** TS 33.220 B.2.0: S = FC ‖ P0 ‖ L0 ‖ … */
const kdfS = (fc: number, ...ps: Buffer[]): Buffer => Buffer.concat([Buffer.from([fc]), ...ps.flatMap((p) => [p, Buffer.from([p.length >> 8, p.length & 255])])]);
const hmac = (key: Buffer, s: Buffer): Buffer => createHmac('sha256', key).update(s).digest();
const sqnBig = (x: string | Buffer): bigint => BigInt(`0x${typeof x === 'string' ? x : x.toString('hex')}`);

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}
/**
 * §6.3.5 re-judged outside the page: recover SQN_MS from the AUTS the home network read; if SEQ_HE + 1
 * is above SEQ_MS and within Δ, nothing is reset; otherwise the counter is reset only when MAC-S verifies.
 */
function judgeResync(k: Buffer, opc: Buffer, last: { rand: Buffer; auts: Buffer }, e: { action: string; auts: string | null; seqHeAfter: string; seqHeBefore?: string }, prevSeqHe: bigint): string {
  // SEQ_HE when the AUTS was read: never below the last event's value (vectors issued since only raise it).
  const seqHeBefore = BigInt(e.seqHeBefore!);
  expect(seqHeBefore >= prevSeqHe).toBe(true);
  const sent = h(e.auts!);
  if (e.action === 'resync-forged') {
    expect(sent.subarray(0, 13).equals(last.auts.subarray(0, 13))).toBe(true);
    expect(sent[13] ^ last.auts[13]).toBe(1);
  } else expect(sent.equals(last.auts)).toBe(true);
  const sqnMs = xor(sent.subarray(0, 6), milenage(k, opc, last.rand, Buffer.alloc(6), Buffer.alloc(2)).f5s);
  const seqMs = sqnBig(sqnMs) >> 5n;
  const next = seqHeBefore + 1n;
  if (next > seqMs && next - seqMs <= 2n ** 28n) {
    expect(BigInt(e.seqHeAfter)).toBe(seqHeBefore);
    return 'in-range-no-reset';
  }
  const macOk = milenage(k, opc, last.rand, sqnMs, Buffer.alloc(2)).f1s.equals(sent.subarray(6));
  expect(BigInt(e.seqHeAfter)).toBe(macOk ? seqMs : seqHeBefore);
  return macOk ? 'resynchronised' : 'resync-refused';
}
type SqnEv = { action: string; rand: string | null; autn: string | null; result: string; rule: string | null; auts: string | null; seqHeAfter: string; seqHeBefore?: string };
type SqnData = { k: string; opc: string; events: SqnEv[]; seqMs: string[]; issued: { id: number; used: boolean }[] };
/** Every exhibit-03 event re-judged with this file's MILENAGE and the Annex C rules (C.2.1, C.2.2) and §6.3.5. */
function rejudgeSqn(d: SqnData): { results: string[]; arr: bigint[] } {
  const k = h(d.k), opc = h(d.opc);
  const arr = new Array<bigint>(32).fill(0n);
  const results: string[] = [];
  let lastAuts: { rand: Buffer; auts: Buffer } | null = null;
  let prevSeqHe = 0n;
  for (const e of d.events) {
    if (e.action === 'jump') { results.push('jumped'); prevSeqHe = BigInt(e.seqHeAfter); continue; }
    if (e.action === 'resync' || e.action === 'resync-forged') {
      if (!lastAuts) { results.push('nothing-to-do'); continue; }
      results.push(judgeResync(k, opc, lastAuts, e, prevSeqHe));
      if (e.result !== 'resync-refused') lastAuts = null;
      prevSeqHe = BigInt(e.seqHeAfter);
      continue;
    }
    const rand = h(e.rand!), autn = h(e.autn!);
    const ak = milenage(k, opc, rand, Buffer.alloc(6), Buffer.alloc(2)).f5;
    const sqn = xor(autn.subarray(0, 6), ak);
    const m = milenage(k, opc, rand, sqn, autn.subarray(6, 8));
    let r: string;
    if (!m.f1.equals(autn.subarray(8))) r = 'mac-failure';
    else {
      const seq = sqnBig(sqn) >> 5n, ind = Number(sqnBig(sqn) & 31n);
      const top = arr.reduce((x, y) => (y > x ? y : x), 0n);
      if (seq - top > 2n ** 28n || seq <= arr[ind]) r = 'synch-failure';
      else { arr[ind] = seq; r = 'accepted'; }
    }
    if (r === 'synch-failure') lastAuts = { rand, auts: h(e.auts!) };
    results.push(r);
    prevSeqHe = BigInt(e.seqHeAfter);
  }
  expect(results).toEqual(d.events.map((e) => e.result));
  expect(d.seqMs.map(BigInt)).toEqual(arr);
  return { results, arr };
}
const SNN_A = '5G:mnc001.mcc001.3gppnetwork.org';
const SNN_B = '5G:mnc002.mcc001.3gppnetwork.org';

test.describe('displayed claims', () => {
  test('MILENAGE: every output re-derived with node:crypto AES for three test sets; a flipped key bit changes all seven', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { set: number; k: string; op: string; rand: string; sqn: string; amf: string; keyFlipped: boolean; opc: string; computed: Record<string, string>; expected: Record<string, string> };
    // TS 35.208 Set 1 f1 and f5*, typed in from the specification as an outside anchor.
    const anchors: Record<string, { f1: string; f5s: string }> = { '1': { f1: '4a9ffac354dfafb3', f5s: '451e8beca43b' }, '19': { f1: '2a5c23d15ee351d5', f5s: 'd461bc15475d' } };
    for (const set of ['1', '2', '19']) {
      await page.locator('#mil-set').selectOption(set);
      await expect.poll(async () => String((await raw<Data>(page, 'mil-raw')).set)).toBe(set);
      const d = await raw<Data>(page, 'mil-raw');
      const opc = xor(h(d.op), aes(h(d.k), h(d.op)));
      expect(opc.toString('hex')).toBe(d.opc);
      const m = milenage(h(d.k), opc, h(d.rand), h(d.sqn), h(d.amf));
      const mine = Object.fromEntries(Object.entries(m).map(([key, v]) => [key, v.toString('hex')]));
      expect(d.computed).toEqual(mine);
      expect(mine).toEqual(d.expected);
      if (anchors[set]) expect([mine.f1, mine.f5s]).toEqual([anchors[set].f1, anchors[set].f5s]);
      await expect(page.locator('#mil-out .verdict[data-verdict="match"]')).toBeVisible();
      await expect(page.locator('#mil-table [data-computed="f3"]')).toHaveText(mine.f3);
    }
    await page.locator('#mil-flip').check();
    await expect.poll(async () => (await raw<Data>(page, 'mil-raw')).keyFlipped).toBe(true);
    const d = await raw<Data>(page, 'mil-raw');
    const m = milenage(h(d.k), xor(h(d.op), aes(h(d.k), h(d.op))), h(d.rand), h(d.sqn), h(d.amf));
    for (const [key, v] of Object.entries(m)) {
      expect(d.computed[key]).toBe(v.toString('hex'));
      expect(d.computed[key], key).not.toBe(d.expected[key]);
    }
    await expect(page.locator('#mil-out .verdict[data-verdict="key-changed"]')).toContainText('7 OF 7 OUTPUTS NO LONGER MATCH');
  });

  test('one authentication: every KDF string rebuilt and every key recomputed with node:crypto; both sides agree; K_SEAF reaches the SEAF in step 12', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /One authentication/);
    // Before step 12 the SEAF holds no K_SEAF; in step 12 it does (V15.2.0).
    for (let i = 1; i < 11; i++) await page.locator('#fl-next').click();
    await expect(page.locator('#fl-progress')).toContainText('Step 11 of 12');
    await expect(page.locator('#fl-holds tr[data-party="seaf"] [data-holds="K_SEAF"]')).toHaveCount(0);
    await page.locator('#fl-next').click();
    await expect(page.locator('#fl-holds tr[data-party="seaf"] [data-holds="K_SEAF"]')).toHaveCount(1);
    type Data = { k: string; opc: string; rand: string; sqn: string; amf: string; supi: string; snn: string; derivations: { step: number; label: string; s: string; out: string }[]; kseafUe: string; kseafSeaf: string; kamfUe: string; kamfSeaf: string; outcome: string };
    const d = await raw<Data>(page, 'fl-raw');
    expect(d.outcome).toBe('authenticated');
    const m = milenage(h(d.k), h(d.opc), h(d.rand), h(d.sqn), h(d.amf));
    const ckik = Buffer.concat([m.f3, m.f4]);
    const sqnAk = xor(h(d.sqn), m.f5);
    const snn = Buffer.from(d.snn, 'utf8');
    const sKausf = kdfS(0x6a, snn, sqnAk);
    const kausf = hmac(ckik, sKausf);
    const sRes = kdfS(0x6b, snn, h(d.rand), m.f2);
    const xres = hmac(ckik, sRes).subarray(16);
    const hx = createHash('sha256').update(Buffer.concat([h(d.rand), xres])).digest().subarray(16);
    const sSeaf = kdfS(0x6c, snn);
    const kseaf = hmac(kausf, sSeaf);
    const sAmf = kdfS(0x6d, Buffer.from(d.supi, 'utf8'), Buffer.from([0, 0]));
    const kamf = hmac(kseaf, sAmf);
    const want: Record<string, [string, string]> = { K_AUSF: [sKausf.toString('hex'), kausf.toString('hex')], 'XRES*': [sRes.toString('hex'), xres.toString('hex')], 'RES*': [sRes.toString('hex'), xres.toString('hex')], K_SEAF: [sSeaf.toString('hex'), kseaf.toString('hex')], K_AMF: [sAmf.toString('hex'), kamf.toString('hex')] };
    let checked = 0;
    for (const x of d.derivations) {
      if (x.label === 'HXRES*' || x.label === 'HRES*') expect(x.out, x.label).toBe(hx.toString('hex'));
      else {
        expect([x.s, x.out], `${x.label} in step ${x.step}`).toEqual(want[x.label]);
      }
      checked++;
    }
    expect(checked).toBe(9); // steps 1 (2), 4 (2), 7 (3), 9 (1), 12 (1)
    expect([d.kseafUe, d.kseafSeaf]).toEqual([kseaf.toString('hex'), kseaf.toString('hex')]);
    expect([d.kamfUe, d.kamfSeaf]).toEqual([kamf.toString('hex'), kamf.toString('hex')]);
    await expect(page.locator('#fl-out .verdict[data-verdict="authenticated"]')).toBeVisible();
    // Retirement: changing the version restarts at step 1; V15.1.0 with RES* altered leaves the SEAF holding K_SEAF.
    await page.locator('#fl-version').selectOption('v15.1.0');
    await expect(page.locator('#fl-progress')).toContainText('Step 1 of 12');
    await expect(page.locator('#fl-out .verdict')).toHaveCount(0);
    await page.locator('#fl-tamper').check();
    await page.locator('#fl-all').click();
    await expect(page.locator('#fl-out .verdict[data-verdict="refused-key-released"]')).toBeVisible();
    await expect(page.locator('#fl-checks-9 [data-ok="false"]')).toHaveCount(1);
    await expect(page.locator('#fl-checks-11 [data-ok="false"]')).toHaveCount(1);
  });

  test('sequence numbers: every event re-judged from the raw data with node:crypto MILENAGE and the Annex C rules', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Sequence numbers/);
    await page.locator('#sq-issue-a').click();
    await page.locator('#sq-issue-a').click();
    await page.locator('#sq-issue-b').click();
    await page.locator('#sq-vector').selectOption('3');
    await page.locator('#sq-deliver').click();
    await page.locator('#sq-vector').selectOption('2');
    await page.locator('#sq-deliver').click();
    await page.locator('#sq-vector').selectOption('1');
    await page.locator('#sq-deliver').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="synch-failure"]')).toBeVisible();
    await page.locator('#sq-replay').click();
    await page.locator('#sq-issue-a').click();
    await page.locator('#sq-corrupt').click();
    await page.locator('#sq-jump').click();
    await page.locator('#sq-issue-b').click();
    await page.locator('#sq-vector').selectOption('5');
    await page.locator('#sq-deliver').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="synch-failure"]')).toContainText('beyond Δ');
    await page.locator('#sq-resync').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="resynchronised"]')).toBeVisible();
    await page.locator('#sq-issue-b').click();
    await page.locator('#sq-vector').selectOption('6');
    await page.locator('#sq-deliver').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="accepted"]')).toBeVisible();

    const d = await raw<SqnData>(page, 'sq-raw');
    const { results, arr } = rejudgeSqn(d);
    expect(results).toEqual(d.events.map((e) => e.result));
    expect(results).toEqual(['accepted', 'accepted', 'synch-failure', 'synch-failure', 'mac-failure', 'jumped', 'synch-failure', 'resynchronised', 'accepted']);
    expect(d.seqMs.map(BigInt)).toEqual(arr);
  });

  test('review P1: both resynchronisation branches — in range, no reset; out of range, a forged AUTS refused with the counter unchanged, then a verified reset', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Sequence numbers/);
    await page.locator('#sq-issue-a').click();
    await page.locator('#sq-deliver').click();
    await page.locator('#sq-issue-a').click(); // a second vector, left unused
    await page.locator('#sq-replay').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="synch-failure"]')).toBeVisible();
    await page.locator('#sq-resync').click();
    const inRange = page.locator('#sq-out .verdict[data-verdict="in-range-no-reset"]');
    await expect(inRange).toContainText('ALREADY IN RANGE — NO RESET');
    await expect(inRange).toContainText('SEQ_HE stays 2');
    await expect(page.locator('#sq-checks [data-check="mac-s"]')).toHaveCount(0);
    await expect(page.locator('#sq-vector option')).toHaveCount(0); // the unused vector was retired
    // Out of range: the home counter jumps, a far vector is refused beyond Δ.
    await page.locator('#sq-jump').click();
    await page.locator('#sq-issue-b').click();
    await page.locator('#sq-deliver').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="synch-failure"]')).toContainText('beyond Δ');
    await page.locator('#sq-resync-forged').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="resync-refused"]')).toContainText('nothing is reset');
    await expect(page.locator('#sq-checks [data-check="mac-s"]')).toHaveAttribute('data-ok', 'false');
    await page.locator('#sq-resync').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="resynchronised"]')).toContainText('OUT OF RANGE — VERIFIED RESET');
    await page.locator('#sq-issue-b').click();
    await page.locator('#sq-deliver').click();
    await expect(page.locator('#sq-out .verdict[data-verdict="accepted"]')).toBeVisible();
    const d = await raw<SqnData>(page, 'sq-raw');
    const { results } = rejudgeSqn(d);
    expect(results).toEqual(['accepted', 'synch-failure', 'in-range-no-reset', 'jumped', 'synch-failure', 'resync-refused', 'resynchronised', 'accepted']);
    // The refused AUTS left the counter exactly where it was; the verified one reset it to SEQ_MS = 1.
    const ev = (r: string) => d.events.find((e) => e.result === r)!;
    expect(ev('resync-refused').seqHeAfter).toBe(ev('resync-refused').seqHeBefore);
    expect(ev('resynchronised').seqHeAfter).toBe('1');
    expect(BigInt(ev('resync-refused').seqHeBefore!)).toBe(2n + 2n ** 28n + 1n + 1n);
    await expect(page.locator('#sq-profile')).toContainText('profile 2 (C.3.2');
    await expect(page.locator('#sq-profile')).toContainText('one choice among those an operator may make');
  });

  test('review P1: response verification is not key confirmation — a rejected run shows only a hypothetical diagnostic; a verified run says NAS confirmation is not modelled', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /One authentication/);
    await page.locator('#fl-all').click();
    const fl = page.locator('#fl-out .verdict[data-verdict="authenticated"]');
    await expect(fl).toContainText('AKA RESPONSE VERIFIED');
    await expect(fl).toContainText('NAS KEY CONFIRMATION (THE SECURITY MODE COMMAND) IS NOT MODELLED');
    await openTab(page, /The serving network name/);
    // Matched networks: the response is verified and the stand-in key check is an actual check.
    await page.locator('#sn-continue').click();
    const ok = page.locator('#sn-later .verdict[data-verdict="response-verified"]');
    await expect(ok).toContainText('AKA RESPONSE VERIFIED');
    await expect(ok).toContainText('NAS KEY CONFIRMATION IS NOT MODELLED');
    await expect(page.locator('#sn-key-checks [data-check="key-confirmation"]')).toHaveAttribute('data-ok', 'true');
    await expect(page.locator('#sn-hypothetical')).toHaveCount(0);
    // Mismatched: rejected at the SEAF; no actual key confirmation anywhere, only a labelled hypothesis.
    await page.locator('#sn-requested').selectOption(SNN_B);
    await page.locator('#sn-send').click();
    await page.locator('#sn-continue').click();
    const bad = page.locator('#sn-later .verdict[data-verdict="refused-later"]');
    await expect(bad).toContainText('NO LATER PROTECTED MESSAGE IS SENT');
    await expect(page.locator('[data-check="key-confirmation"]')).toHaveCount(0);
    await expect(page.locator('#sn-key-checks')).toHaveCount(0);
    const hyp = page.locator('#sn-hypothetical');
    await expect(hyp).toHaveAttribute('data-hypothetical', 'true');
    await expect(hyp).toContainText('Hypothetical diagnostic, not a message.');
    await expect(hyp).toContainText('no key-confirmation message is sent');
    expect((await page.locator('body').textContent()) ?? '').not.toContain('AUTHENTICATED —');
  });

  test('review P1 opener and P2: one of two primary methods, MILENAGE as the example set, two AMFs, the USIM/ME boundary, Annex J labelled, results bounded to the model', async ({ page }) => {
    await boot(page, 'dark');
    const intro = page.locator('#minute-intro');
    await expect(intro).toBeVisible();
    await expect(intro.locator('li')).toHaveCount(4);
    await expect(intro).toContainText('5G AKA is one of the two primary authentication methods of TS 33.501; EAP-AKA′ is the other.');
    await expect(intro.locator('a[href="https://systemslibrarian.github.io/crypto-lab-iron-letter/"]')).toHaveText('Iron Letter');
    await expect(intro.locator('a[href="https://systemslibrarian.github.io/crypto-lab-air-stream/"]')).toHaveText('Air Stream');
    await expect(page.locator('.cl-hero-why-text')).toContainText('one of the two primary authentication methods');
    const readme = readFileSync('README.md', 'utf8');
    expect(readme).not.toMatch(/Every 5G phone authenticates with 5G AKA/);
    expect(readme).toContain('5G AKA is one of the two primary authentication methods defined for 5G systems');
    expect(readme).toContain('here MILENAGE, the example algorithm set of TS 35.206');
    await openTab(page, /One authentication/);
    const terms = page.locator('#fl-terms');
    await expect(terms.locator('dt')).toHaveText(['AMF in AUTN', 'AMF in the network', 'USIM and ME', 'Outside this run']);
    await expect(terms).toContainText('The Authentication Management Field');
    await expect(terms).toContainText('The Access and Mobility Management Function');
    await expect(terms).toContainText('returns RES, CK and IK');
    await expect(terms).toContainText('computes RES*, K_AUSF and K_SEAF');
    await openTab(page, /Linked by a failure/);
    await expect(page.locator('#lk-format option[value="merged-f5ss"]')).toContainText('the lab’s own instantiation of TS 33.102 Annex J, which is informative');
    await page.locator('#lk-format').selectOption('merged-f5ss');
    await page.locator('#lk-calls').selectOption('3');
    await page.locator('#lk-run').click();
    await expect(page.locator('#lk-out .verdict[data-verdict="unlinked"]')).toContainText('NOT A DEPLOYED FIX');
    await expect(page.locator('#lk-scope')).toContainText('It does not say which refusal format or concealment any live network or operator uses today');
  });

  test('the negative claim: the phone accepts network B’s challenge in network A with every check green, and says so', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The serving network name/);
    await page.locator('#sn-requested').selectOption(SNN_B);
    await page.locator('#sn-believed').selectOption(SNN_A);
    await page.locator('#sn-send').click();
    const out = page.locator('#sn-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="accepted-other-network"]')).toBeVisible();
    // 2. Every check the phone makes is enforced and green.
    const keys = await out.locator('#sn-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['mac:true', 'sqn:true', 'separation:true', 'res-star:true']);
    await expect(out.locator('#sn-checks [data-enforced="false"]')).toHaveCount(0);
    await expect(out.locator('.verdict')).toHaveCount(1);
    // Independently: the AUTN for A and for B are the same bytes, the phone's RES* is A's XRES*, not B's.
    type Data = { k: string; opc: string; rand: string; sqn: string; amf: string; autnForA: string; autnForB: string; xresStarForB: string; resStar: string };
    const d = await raw<Data>(page, 'sn-raw');
    const m = milenage(h(d.k), h(d.opc), h(d.rand), h(d.sqn), h(d.amf));
    const autn = Buffer.concat([xor(h(d.sqn), m.f5), h(d.amf), m.f1]).toString('hex');
    expect([d.autnForA, d.autnForB]).toEqual([autn, autn]);
    const resFor = (snn: string): string => hmac(Buffer.concat([m.f3, m.f4]), kdfS(0x6b, Buffer.from(snn), h(d.rand), m.f2)).subarray(16).toString('hex');
    expect(d.resStar).toBe(resFor(SNN_A));
    expect(d.xresStarForB).toBe(resFor(SNN_B));
    expect(d.resStar).not.toBe(d.xresStarForB);
    // 3. The limitation is stated, visibly, in this state.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('It has not checked which serving network sent it: AUTN does not depend on the serving network name');
    await expect(claim).toContainText('the mismatch surfaces only later, in RES* and K_SEAF');
    // Later in the run the mismatch is caught.
    await page.locator('#sn-continue').click();
    await expect(page.locator('#sn-later .verdict[data-verdict="refused-later"]')).toBeVisible();
    await expect(page.locator('#sn-later-checks [data-check="hres"]')).toHaveAttribute('data-ok', 'false');
    // A rejected run shows no actual key confirmation: only a hypothetical diagnostic (review P1).
    await expect(page.locator('[data-check="key-confirmation"]')).toHaveCount(0);
    await expect(page.locator('#sn-hypothetical')).toContainText('Had one been computed, a MAC under the network’s K_SEAF would fail under the phone’s K_SEAF');
  });

  test('the serving network name: a changed choice retires the result; re-selecting the same value does not', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /The serving network name/);
    await expect(page.locator('#sn-out .verdict[data-verdict="accepted"]')).toBeVisible();
    await page.locator('#sn-requested').selectOption(SNN_A);
    await expect(page.locator('#sn-out .verdict[data-verdict="accepted"]')).toBeVisible();
    await expect(page.locator('#sn-out .evidence-retired')).toHaveCount(0);
    await page.locator('#sn-requested').selectOption(SNN_B);
    await expect(page.locator('#sn-out .verdict')).toHaveCount(0);
    await expect(page.locator('#sn-out .evidence-retired')).toContainText('no longer applies');
  });

  test('linked by a failure: every AUTS verifies under its phone’s key, every XOR is recomputed, and the rule names Ada alone', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Linked by a failure/);
    type Row = { phone: string; isTarget: boolean; cause: string; auts: string | null; conc: string | null; xorBits: number | null; linked: boolean };
    type Data = { format: string; calls: number; captured: { rand: string; autn: string }; first: { cause: string; auts: string | null }; truth: { sqnMs1: string; sqnMs2: string }; keys: { phone: string; k: string; opc: string }[]; rows: Row[] };
    for (const [format, calls, expectLinked] of [['rel15', '3', [true, false, false, false, false]], ['merged', '10', [true, false, false, false, false]], ['merged-f5ss', '3', [false, false, false, false, false]], ['merged-f5ss', '0', [true, false, false, false, false]]] as const) {
      await page.locator('#lk-format').selectOption(format);
      await page.locator('#lk-calls').selectOption(calls);
      await page.locator('#lk-run').click();
      await expect.poll(async () => { const d = await raw<Data>(page, 'lk-raw'); return `${d.format}|${d.calls}`; }).toBe(`${format}|${calls}`);
      const d = await raw<Data>(page, 'lk-raw');
      const rand = h(d.captured.rand);
      const conc0 = BigInt(`0x${d.first.auts!.slice(0, 12)}`);
      d.rows.forEach((r, i) => {
        const key = d.keys[i];
        if (r.auts) {
          const k = h(key.k), opc = h(key.opc), auts = h(r.auts);
          const macS = auts.subarray(6);
          const maskRand = format === 'merged-f5ss' ? xor(rand, Buffer.concat([macS, macS])) : rand;
          const sqnMs = xor(auts.subarray(0, 6), milenage(k, opc, maskRand, Buffer.alloc(6), Buffer.alloc(2)).f5s);
          expect(milenage(k, opc, rand, sqnMs, Buffer.alloc(2)).f1s.toString('hex'), r.phone).toBe(macS.toString('hex'));
          const x = BigInt(`0x${r.auts.slice(0, 12)}`) ^ conc0;
          expect(r.xorBits).toBe(x === 0n ? 0 : x.toString(2).length);
          if (r.isTarget) expect(sqnMs.toString('hex')).toBe(d.truth.sqnMs2);
        } else expect(r.cause).toBe('mac-failure');
        const linked = r.cause === 'synch-failure' || (r.xorBits !== null && r.xorBits < 24);
        expect(r.linked, r.phone).toBe(linked);
      });
      expect(d.rows.map((r) => r.linked), `${format} ${calls}`).toEqual(expectLinked);
      if (format === 'merged') expect((sqnBig(d.first.auts!.slice(0, 12)) ^ sqnBig(d.rows[0].conc!)).toString(16)).toBe((sqnBig(d.truth.sqnMs1) ^ sqnBig(d.truth.sqnMs2)).toString(16));
      await expect(page.locator(`#lk-out .verdict[data-verdict="${expectLinked[0] ? 'linked' : 'unlinked'}"]`)).toBeVisible();
    }
  });

  test('the counter attack: Algorithm 1 redone from the published AUTS tokens gives X’s low bits and the number of calls', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Linked by a failure/);
    type Data = { n: number; calls: number; k: string; opc: string; x: string; replayRand: string; cStar: string; concs: string[]; cLater: string; inferredLow: string; callsInferred: number };
    for (const calls of ['5', '42']) {
      await page.locator('#ac-calls').selectOption(calls);
      await page.locator('#ac-run').click();
      await expect.poll(async () => String((await raw<Data>(page, 'ac-raw')).calls)).toBe(calls);
      const d = await raw<Data>(page, 'ac-raw');
      const star = sqnBig(d.cStar);
      let low = 0n;
      d.concs.forEach((cj, i) => {
        const delta = (star ^ sqnBig(cj)) >> 5n;
        expect((delta >> BigInt(i)) & 1n).toBe(1n);
        low |= ((delta >> BigInt(i + 1)) & 1n) << BigInt(i);
      });
      expect(low).toBe(BigInt(d.x) & 63n);
      expect(BigInt(d.inferredLow)).toBe(low);
      const later = (star ^ sqnBig(d.cLater)) >> 5n;
      const after = (low ^ later) & 63n;
      expect(Number((after - low - 32n + 256n) & 63n)).toBe(Number(calls));
      expect(d.callsInferred).toBe(Number(calls));
      // The mask really is f5*_K(RAND): c* ⊕ f5* is X ‖ 7.
      const f5s = milenage(h(d.k), h(d.opc), h(d.replayRand), Buffer.alloc(6), Buffer.alloc(2)).f5s;
      expect(sqnBig(xor(h(d.cStar), f5s))).toBe((BigInt(d.x) << 5n) | 7n);
      await expect(page.locator('#ac-out .verdict[data-verdict="activity-leaked"]')).toBeVisible();
    }
  });
});
