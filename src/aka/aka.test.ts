import { createCipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { aesEncrypt } from './aes';
import { fromHex, toHex, xor } from './bytes';
import { deriveHresStar, deriveKamf, deriveKausf, deriveKseaf, deriveResStar, kdf, kdfInput } from './kdf';
import { milenage, opc, rot } from './milenage';
import { ABBA, runFiveGAka, separationBit } from './protocol';
import { buildAuts, concXor, f5star, homeReadsAuts, inferLowBits, looksLinked } from './resync';
import { hmacSha256, sha256Bytes } from './sha';
import { DELTA, HomeSqnCounter, makeSqn, splitSqn, UsimSqnArray } from './sqn';
import { overTheAir, usimAuthenticate } from './usim';
import { FIPS197_C1, INTERMEDIATES, MILENAGE_SETS, RFC9048, RIJNDAEL_SETS } from './vectors';
import { seededBytes } from '../testing/seeded';

const h = fromHex;
const set = (id: number) => MILENAGE_SETS.find((s) => s.id === id)!;

describe('AES-128 (FIPS 197)', () => {
  it('FIPS 197 Appendix C.1 and all 20 TS 35.208 §3 Rijndael sets', () => {
    expect(toHex(aesEncrypt(h(FIPS197_C1.key), h(FIPS197_C1.plaintext)))).toBe(FIPS197_C1.ciphertext);
    expect(RIJNDAEL_SETS).toHaveLength(20);
    for (const r of RIJNDAEL_SETS) expect(toHex(aesEncrypt(h(r.key), h(r.plaintext))), `set ${r.set}`).toBe(r.ciphertext);
  });
  it('agrees with node:crypto AES-128-ECB on 64 random blocks', () => {
    for (let i = 0; i < 64; i++) {
      const k = randomBytes(16), p = randomBytes(16);
      const c = createCipheriv('aes-128-ecb', k, null).setAutoPadding(false).update(p);
      expect(toHex(aesEncrypt(k, p))).toBe(c.toString('hex'));
    }
  });
});

describe('SHA-256 and HMAC-SHA-256', () => {
  it('agree with node:crypto for lengths 0 to 200 and keys up to 100 bytes', () => {
    for (let n = 0; n <= 200; n += 7) {
      const m = randomBytes(n), key = randomBytes((n * 3) % 101);
      expect(toHex(sha256Bytes(m))).toBe(createHash('sha256').update(m).digest('hex'));
      expect(toHex(hmacSha256(key, m))).toBe(createHmac('sha256', key).update(m).digest('hex'));
    }
  });
});

describe('MILENAGE (TS 35.206)', () => {
  it('rot moves bits toward the most significant end', () => {
    const x = h('80000000000000000000000000000001');
    expect(toHex(rot(x, 1))).toBe('00000000000000000000000000000003');
    expect(toHex(rot(x, 64))).toBe('00000000000000018000000000000000');
    expect(toHex(rot(x, 0))).toBe(toHex(x));
  });
  it('every function of all 20 test sets (TS 35.208, Set 2 from TS 35.207) and OPc from OP', () => {
    expect(MILENAGE_SETS).toHaveLength(20);
    for (const s of MILENAGE_SETS) {
      expect(toHex(opc(h(s.k), h(s.op))), `set ${s.id} OPc`).toBe(s.opc);
      const m = milenage(h(s.k), h(s.opc), h(s.rand), h(s.sqn), h(s.amf));
      expect({ f1: toHex(m.f1), f1s: toHex(m.f1s), f2: toHex(m.f2), f3: toHex(m.f3), f4: toHex(m.f4), f5: toHex(m.f5), f5s: toHex(m.f5s) }, `set ${s.id}`)
        .toEqual({ f1: s.f1, f1s: s.f1s, f2: s.f2, f3: s.f3, f4: s.f4, f5: s.f5, f5s: s.f5s });
    }
  });
  it('TS 35.207 intermediate values for sets 1 to 6: TEMP, rotated inputs, second-encryption inputs and outputs', () => {
    for (const [n, v] of Object.entries(INTERMEDIATES)) {
      const m = milenage(h(v.K), h(v.opc), h(v.RAND), h(v.SQN), h(v.AMF));
      expect(toHex(m.in1), n).toBe(v.in1);
      expect(toHex(m.temp), n).toBe(v.temp);
      expect(toHex(rot(xor(m.in1, m.opc), 64)), n).toBe(v.rotIn1);
      expect(toHex(m.inputs[0]), n).toBe(v.in1Block);
      expect(toHex(aesEncrypt(h(v.K), m.inputs[0])), n).toBe(v.out1Enc);
      expect(toHex(xor(m.temp, m.opc)), n).toBe(v.sec5.b[0]);
      expect([toHex(m.inputs[1]), toHex(m.inputs[2])], n).toEqual(v.sec5.c);
      expect([toHex(m.inputs[3]), toHex(m.inputs[4])], n).toEqual(v.sec6.c);
      expect([1, 2, 3, 4].map((i) => toHex(aesEncrypt(h(v.K), m.inputs[i]))), n).toEqual([...v.sec5.d, ...v.sec6.d]);
    }
  });
  it('refuses inputs of the wrong length', () => {
    const s = set(1);
    expect(() => milenage(h(s.k).slice(1), h(s.opc), h(s.rand), h(s.sqn), h(s.amf))).toThrow('K must be 16 bytes');
    expect(() => milenage(h(s.k), h(s.opc), h(s.rand), h(s.sqn).slice(1), h(s.amf))).toThrow('SQN must be 6 bytes');
  });
});

// Brief D/E: values from docs/reference/derive_5g_vectors.py (Python, the `cryptography` package's AES, hashlib, hmac).
const SNN_A = '5G:mnc001.mcc001.3gppnetwork.org';
const SNN_B = '5G:mnc002.mcc001.3gppnetwork.org';
const SUPI = '001010123456789';

describe('The 3GPP KDF (TS 33.220 B.2.0) and the 5G derivations (TS 33.501 Annex A)', () => {
  const s19 = set(19);
  const m = milenage(h(s19.k), h(s19.opc), h(s19.rand), h(s19.sqn), h(s19.amf));
  const sqnXorAk = xor(h(s19.sqn), m.f5);
  it('RFC 9048 Appendix D Cases 1 and 2: AUTN, then CK′ ‖ IK′ = KDF(CK ‖ IK; 0x20, name, SQN ⊕ AK)', () => {
    expect(toHex(Uint8Array.of(...sqnXorAk, ...h(s19.amf), ...m.f1))).toBe(RFC9048.autn);
    expect(toHex(m.f2)).toBe(RFC9048.res);
    for (const c of RFC9048.cases) {
      const out = kdf(Uint8Array.of(...m.f3, ...m.f4), 0x20, new TextEncoder().encode(c.network), sqnXorAk).out;
      expect([toHex(out.slice(0, 16)), toHex(out.slice(16))], c.network).toEqual([c.ckPrime, c.ikPrime]);
    }
  });
  it('S = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 with two-octet big-endian lengths', () => {
    expect(toHex(kdfInput(0x6c, new TextEncoder().encode('5G:x')))).toBe('6c35473a780004');
    expect(toHex(kdfInput(0x6d, new TextEncoder().encode(SUPI), ABBA))).toBe('6d303031303130313233343536373839000f00000002');
  });
  it('K_AUSF, XRES*, HXRES*, K_SEAF, K_AMF for network A, and XRES*, K_SEAF for network B (brief D)', () => {
    const kausf = deriveKausf(m.f3, m.f4, SNN_A, sqnXorAk);
    expect(toHex(kausf.s)).toBe('6a35473a6d6e633030312e6d63633030312e336770706e6574776f726b2e6f72670020bb52e91c747a0006');
    expect(toHex(kausf.out)).toBe('6cfaa30e52973c7a72a2577cadc7358c8cf18ce0719e88d4b6f3b6d3f1e0c505');
    const xres = deriveResStar(m.f3, m.f4, SNN_A, h(s19.rand), m.f2);
    expect(toHex(xres.out)).toBe('0a2080921372afef5a5867275635782f');
    expect(toHex(deriveHresStar(h(s19.rand), xres.out).out)).toBe('844852037023b1965fdbb20f1d2adadf');
    const kseaf = deriveKseaf(kausf.out, SNN_A);
    expect(toHex(kseaf.out)).toBe('75b5bcfe6b81413a6e181de11a2c69c501a15307ab790d115027f7320c589d7c');
    expect(toHex(deriveKamf(kseaf.out, SUPI, ABBA).out)).toBe('f36b51be12143798f188afe27a05bc3c56664c099cd6d6969ac4c6a1c90a1420');
    expect(toHex(deriveResStar(m.f3, m.f4, SNN_B, h(s19.rand), m.f2).out)).toBe('fa072913e583d8af1df4c572571d2eeb');
    expect(toHex(deriveKseaf(deriveKausf(m.f3, m.f4, SNN_B, sqnXorAk).out, SNN_B).out)).toBe('fac1c8510129fa207a097842edd6590e0d295e9adc9ea0c7dc8c0e80768c1a0e');
  });
});

/** A USIM for Test Set 19 that has accepted SEQ one below the set's SQN at the set's IND. */
function set19Usim(ageLimit: bigint | null = null) {
  const s = set(19);
  const sub = { k: h(s.k), opc: h(s.opc) };
  const { seq, ind } = splitSqn(h(s.sqn));
  const arr = new UsimSqnArray(ageLimit);
  arr.seqMs[ind] = seq - 1n;
  return { s, sub, usim: { sub, sqn: arr }, seq, ind };
}

describe('AUTS and resynchronisation (TS 33.102 §6.3.3, §6.3.5)', () => {
  const s = set(19);
  const sub = { k: h(s.k), opc: h(s.opc) };
  it('brief E: AUTS for SQN_MS 000000000a42 with f5*, and with the lab’s f5**', () => {
    expect(toHex(buildAuts(sub, h(s.rand), h('000000000a42')).auts)).toBe('d461bc154d1f19eafe06063a9c90');
    expect(toHex(buildAuts(sub, h(s.rand), h('000000000a42'), 'f5starstar').auts)).toBe('e067dc8b96de19eafe06063a9c90');
    expect(toHex(f5star(sub, h(s.rand)))).toBe(s.f5s);
  });
  it('the home network recovers SQN_MS and verifies MAC-S; a corrupted MAC-S is refused, and so is the wrong concealment', () => {
    const a = buildAuts(sub, h(s.rand), h('000000000a42'));
    const r = homeReadsAuts(sub, h(s.rand), a.auts);
    expect([toHex(r.sqnMs), r.macOk]).toEqual(['000000000a42', true]);
    const bad = Uint8Array.from(a.auts);
    bad[13] ^= 1;
    expect(homeReadsAuts(sub, h(s.rand), bad).macOk).toBe(false);
    expect(homeReadsAuts(sub, h(s.rand), a.auts, 'f5starstar').macOk).toBe(false);
    const b = buildAuts(sub, h(s.rand), h('000000000a42'), 'f5starstar');
    expect(homeReadsAuts(sub, h(s.rand), b.auts, 'f5starstar')).toMatchObject({ macOk: true });
  });
});

describe('The USIM (TS 33.102 §6.3.3, Annex C)', () => {
  it('accepts Test Set 19’s AUTN once, then refuses the replay with a synchronisation failure', () => {
    const { s, usim } = set19Usim();
    const autn = h(RFC9048.autn);
    const first = usimAuthenticate(usim, h(s.rand), autn);
    expect(first.kind).toBe('accepted');
    if (first.kind === 'accepted') expect([toHex(first.res), toHex(first.ck), toHex(first.ik)]).toEqual([s.f2, s.f3, s.f4]);
    const again = usimAuthenticate(usim, h(s.rand), autn);
    expect(again.kind).toBe('synch-failure');
    if (again.kind === 'synch-failure') {
      expect(again.rule).toBe('not-fresh');
      const back = homeReadsAuts(usim.sub, h(s.rand), again.auts);
      expect([toHex(back.sqnMs), back.macOk]).toEqual([s.sqn, true]);
    }
  });
  it('FAIL-CLOSED: a flipped MAC bit is a MAC failure, with no AUTS in Rel-15 and one in the merged formats', () => {
    const { s, usim } = set19Usim();
    const autn = h(RFC9048.autn);
    autn[15] ^= 1;
    const r = usimAuthenticate(usim, h(s.rand), autn, 'rel15', false);
    expect(r).toMatchObject({ kind: 'mac-failure', auts: null });
    expect(overTheAir(r, 'rel15')).toEqual({ cause: 'mac-failure', auts: null });
    const merged = usimAuthenticate(usim, h(s.rand), autn, 'merged', false);
    expect(overTheAir(merged, 'merged')?.cause).toBe('auth-failure');
    expect(overTheAir(merged, 'merged')?.auts).toHaveLength(14);
  });
  it('FAIL-CLOSED: a jump above Δ, and an old value under an age limit, are synchronisation failures', () => {
    const { s, sub, ind } = set19Usim();
    const arr = new UsimSqnArray();
    arr.seqMs[3] = 100n;
    const far = makeSqn(100n + DELTA + 1n, 4);
    expect(arr.judge(far)).toMatchObject({ ok: false, rule: 'delta' });
    expect(arr.judge(makeSqn(100n + DELTA, 4))).toMatchObject({ ok: true });
    const aged = new UsimSqnArray(10n);
    aged.seqMs[0] = 50n;
    expect(aged.judge(makeSqn(40n, 1))).toMatchObject({ ok: false, rule: 'age' });
    expect(aged.judge(makeSqn(41n, 1))).toMatchObject({ ok: true });
    // A Δ refusal through the whole USIM path reports SQN_MS in AUTS.
    const home = new HomeSqnCounter(splitSqn(h(s.sqn)).seq + DELTA + 5n);
    const sqn = home.next(ind);
    const m = milenage(sub.k, sub.opc, h(s.rand), sqn, h(s.amf));
    const autn = Uint8Array.of(...xor(sqn, m.f5), ...h(s.amf), ...m.f1);
    const usimState = set19Usim().usim;
    const r = usimAuthenticate(usimState, h(s.rand), autn);
    expect(r.kind === 'synch-failure' && r.rule).toBe('delta');
  });
  it('the array accepts vectors of two serving networks in either order, and refuses a repeat in the same slot', () => {
    const arr = new UsimSqnArray();
    const a1 = makeSqn(11n, 0), b1 = makeSqn(12n, 1), a2 = makeSqn(13n, 0);
    for (const v of [a2, b1]) {
      expect(arr.judge(v).ok).toBe(true);
      arr.accept(v);
    }
    expect(arr.judge(a1)).toMatchObject({ ok: false, rule: 'not-fresh' });
    expect(toHex(arr.sqnMs())).toBe(toHex(a2));
  });
});

describe('5G AKA end to end (TS 33.501 §6.1.3.2)', () => {
  const base = () => {
    const { s, sub, usim } = set19Usim();
    return { sub, usim, supi: SUPI, rand: h(s.rand), sqn: h(s.sqn), amf: h(s.amf), networkSnn: SNN_A, ueSnn: SNN_A, keyHandover: 'v15.2.0' as const };
  };
  it('both sides end with the brief’s K_SEAF and K_AMF; the SEAF gets K_SEAF only in step 12', () => {
    const r = runFiveGAka(base());
    expect(r.outcome).toBe('authenticated');
    expect(toHex(r.kseafUe!)).toBe('75b5bcfe6b81413a6e181de11a2c69c501a15307ab790d115027f7320c589d7c');
    expect(toHex(r.kseafSeaf!)).toBe(toHex(r.kseafUe!));
    expect(toHex(r.kamfSeaf!)).toBe('f36b51be12143798f188afe27a05bc3c56664c099cd6d6969ac4c6a1c90a1420');
    expect(toHex(r.kamfUe!)).toBe(toHex(r.kamfSeaf!));
    expect(r.steps).toHaveLength(12);
    expect(r.steps.find((x) => x.n === 11)!.holds.seaf).not.toContain('K_SEAF');
    expect(r.steps.find((x) => x.n === 12)!.holds.seaf).toContain('K_SEAF');
    for (const st of r.steps) expect(st.holds.seaf, `step ${st.n}`).not.toContain('K');
    for (const st of r.steps) expect(st.holds.seaf, `step ${st.n}`).not.toContain('XRES*');
  });
  it('V15.1.0 hands the SEAF K_SEAF in step 5, before any RES* is checked', () => {
    const r = runFiveGAka({ ...base(), keyHandover: 'v15.1.0' });
    expect(r.steps.find((x) => x.n === 5)!.holds.seaf).toContain('K_SEAF');
    expect(r.outcome).toBe('authenticated');
  });
  it('FAIL-CLOSED: RES* altered in transit is refused by the SEAF and the AUSF, and no K_SEAF is released (V15.2.0)', () => {
    const r = runFiveGAka({ ...base(), tamperResStar: true });
    expect([r.seafAccepts, r.ausfAccepts, r.outcome, r.kseafSeaf, r.kamfSeaf]).toEqual([false, false, 'seaf-refused', null, null]);
    const old = runFiveGAka({ ...base(), tamperResStar: true, keyHandover: 'v15.1.0' });
    expect(old.kseafSeaf).not.toBeNull();
    expect(old.kamfSeaf).toBeNull();
  });
  it('FAIL-CLOSED: the ME refuses a vector whose AMF separation bit is 0', () => {
    const b = base();
    const amf = Uint8Array.of(b.amf[0] & 0x7f, b.amf[1]);
    expect(separationBit(amf)).toBe(false);
    const r = runFiveGAka({ ...b, amf });
    expect(r.outcome).toBe('me-refused');
    expect(r.kseafUe).toBeNull();
  });
  it('the serving network name: one AUTN for both networks; the UE accepts B’s challenge in A with every check passing, and the SEAF then refuses', () => {
    const forA = runFiveGAka({ ...base(), stopAfterUe: true });
    const forB = runFiveGAka({ ...base(), networkSnn: SNN_B, stopAfterUe: true });
    expect(toHex(forB.heAv.autn)).toBe(toHex(forA.heAv.autn));
    expect(toHex(forB.heAv.xresStar)).not.toBe(toHex(forA.heAv.xresStar));
    expect(forB.outcome).toBe('ue-accepted');
    const ue = forB.steps.find((s) => s.n === 7)!.checks;
    expect(ue.length).toBeGreaterThanOrEqual(4);
    expect(ue.every((c) => c.ok && c.enforced)).toBe(true);
    const full = runFiveGAka({ ...base(), networkSnn: SNN_B });
    expect([full.seafAccepts, full.ausfAccepts]).toEqual([false, false]);
    expect(toHex(full.me!.kseaf)).not.toBe(toHex(deriveKseaf(full.heAv.kausf, SNN_B).out));
  });
});

describe('Linking by AUTS (Borgaonkar et al. 2019)', () => {
  const rnd = seededBytes(7);
  const sub = () => ({ k: rnd(16), opc: rnd(16) });
  it('brief F: one replayed RAND, one phone: Conc¹ ⊕ Conc² = SQN_MS¹ ⊕ SQN_MS² exactly (100 pairs)', () => {
    for (let i = 0; i < 100; i++) {
      const s = sub(), rand = rnd(16);
      const q1 = makeSqn(BigInt(1 + (i * 97) % 60000), i % 32), q2 = makeSqn(BigInt(1 + (i * 97) % 60000 + 1 + (i % 17)), i % 32);
      const a = buildAuts(s, rand, q1), b = buildAuts(s, rand, q2);
      expect(toHex(xor(a.conc, b.conc))).toBe(toHex(xor(q1, q2)));
      expect(looksLinked(a.conc, b.conc)).toBe(true);
      // With the lab's f5** the XOR is not the SQN difference.
      const c = buildAuts(s, rand, q1, 'f5starstar'), d = buildAuts(s, rand, q2, 'f5starstar');
      expect(toHex(xor(c.conc, d.conc))).not.toBe(toHex(xor(q1, q2)));
    }
  });
  it('another phone’s Conc is unrelated: its XOR with the target’s spans more than 24 bits in 200 of 200 seeded cases', () => {
    let linked = 0;
    for (let i = 0; i < 200; i++) {
      const rand = rnd(16);
      const q = makeSqn(BigInt(1 + i), 3);
      if (looksLinked(buildAuts(sub(), rand, q).conc, buildAuts(sub(), rand, q).conc)) linked++;
    }
    expect(linked).toBe(0);
  });
  it('Algorithm 1 recovers the 6 low bits of X from δ_i = (2^i + X) ⊕ X, for 50 seeded X; inconsistent input is refused', () => {
    for (let i = 0; i < 50; i++) {
      const x = BigInt(1000 + i * 7919);
      const deltas = [0, 1, 2, 3, 4, 5].map((j) => concXor(makeSqn(x, 0), makeSqn(x + (1n << BigInt(j)), 0)).xor >> 5n);
      expect(inferLowBits(deltas).value).toBe(x & 63n);
    }
    expect(() => inferLowBits([0n])).toThrow('δ_0 has bit 0 clear');
  });
});

// Review of 2027-01-01, P1 and P2: the in-range test at its edges, and lengths checked at the module boundary.
describe('review P2: sequence-number boundaries', () => {
  it('review P1: the home counter is in range exactly when SEQ_MS < SEQ_HE + 1 ≤ SEQ_MS + Δ', () => {
    const ms = makeSqn(100n, 7);
    expect(new HomeSqnCounter(100n + DELTA - 1n).wouldBeAccepted(ms)).toBe(true); // next − top = Δ
    expect(new HomeSqnCounter(100n + DELTA).wouldBeAccepted(ms)).toBe(false); // Δ + 1
    expect(new HomeSqnCounter(100n).wouldBeAccepted(ms)).toBe(true); // next = top + 1
    expect(new HomeSqnCounter(99n).wouldBeAccepted(ms)).toBe(false); // next = top: not fresh
    expect(new HomeSqnCounter(0n).wouldBeAccepted(ms)).toBe(false); // behind the USIM
  });
  it('review P2: FAIL-CLOSED: an IND outside 0–31, a SEQ outside 43 bits and an SQN that is not 6 bytes are refused', () => {
    expect(() => makeSqn(1n, 32)).toThrow(RangeError);
    expect(() => makeSqn(1n, -1)).toThrow(RangeError);
    expect(() => makeSqn(-1n, 0)).toThrow(RangeError);
    expect(() => makeSqn(2n ** 43n, 0)).toThrow(RangeError);
    expect(toHex(makeSqn(2n ** 43n - 1n, 31))).toBe('ffffffffffff');
    expect(() => splitSqn(new Uint8Array(5))).toThrow(RangeError);
    expect(() => new UsimSqnArray().judge(new Uint8Array(7))).toThrow(RangeError);
    expect(splitSqn(makeSqn(5n, 3))).toEqual({ seq: 5n, ind: 3 });
  });
});
