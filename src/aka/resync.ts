/**
 * Synchronisation failures and the AUTS token (3GPP TS 33.102 V19.1.0 §6.3.3,
 * §6.3.5), and the two ways this lab conceals SQN_MS in it.
 *
 *   AUTS  = Conc(SQN_MS) ‖ MAC-S
 *   MAC-S = f1*_K(SQN_MS ‖ RAND ‖ AMF*)     AMF* = 0x0000 (a dummy, §6.3.3)
 *   Conc  = SQN_MS ⊕ f5*_K(RAND)             — Rel-15, and every release's default
 *   Conc  = SQN_MS ⊕ f5**_K(RAND, MAC-S)     — TS 33.102 Annex J (informative, V17.0.0+)
 *
 * MILENAGE (TS 35.206) defines no f5**. THE LAB'S INSTANTIATION, used only where
 * the page says so: f5**_K(RAND, MAC-S) = f5*_K(RAND ⊕ (MAC-S ‖ MAC-S)).
 *
 * [extension] point — `Concealment` could gain Borgaonkar et al.'s fixes F1–F3
 * (symmetric encryption of SQN_MS, §7.1 and Appendix E); not built here.
 */
import { bitLength, concat, equalBytes, toBig, xor, type Bytes } from './bytes';
import { milenage, type Subscriber } from './milenage';

export type Concealment = 'f5star' | 'f5starstar';
export const AMF_STAR = new Uint8Array(2); // 0x0000
const ZERO_SQN = new Uint8Array(6);

/** f5*_K(RAND): the resynchronisation anonymity key. */
export const f5star = (sub: Subscriber, rand: Uint8Array): Bytes => milenage(sub.k, sub.opc, rand, ZERO_SQN, AMF_STAR).f5s;

/** The lab's instantiation of Annex J's f5**: f5*_K(RAND ⊕ (MAC-S ‖ MAC-S)). */
export const f5starstar = (sub: Subscriber, rand: Uint8Array, macS: Uint8Array): Bytes => f5star(sub, xor(rand, concat(macS, macS)));

/** MAC-S = f1*_K(SQN_MS ‖ RAND ‖ 0x0000). */
export const macS = (sub: Subscriber, rand: Uint8Array, sqnMs: Uint8Array): Bytes => milenage(sub.k, sub.opc, rand, sqnMs, AMF_STAR).f1s;

export interface Auts {
  readonly conc: Bytes;
  readonly macS: Bytes;
  readonly ak: Bytes;
  readonly auts: Bytes;
}

/** The USIM's AUTS for a refused challenge. */
export function buildAuts(sub: Subscriber, rand: Uint8Array, sqnMs: Uint8Array, concealment: Concealment = 'f5star'): Auts {
  const m = macS(sub, rand, sqnMs);
  const ak = concealment === 'f5star' ? f5star(sub, rand) : f5starstar(sub, rand, m);
  const conc = xor(sqnMs, ak);
  return { conc, macS: m, ak, auts: concat(conc, m) };
}

export interface ResyncResult {
  readonly sqnMs: Bytes;
  readonly expectedMacS: Bytes;
  readonly macOk: boolean;
}

/** §6.3.5 steps 1 and 4: the home network recovers SQN_MS and verifies MAC-S. */
export function homeReadsAuts(sub: Subscriber, rand: Uint8Array, auts: Uint8Array, concealment: Concealment = 'f5star'): ResyncResult {
  if (auts.length !== 14) throw new RangeError('AUTS is 14 bytes: 6 of Conc(SQN_MS) and 8 of MAC-S.');
  const conc = auts.slice(0, 6);
  const m = auts.slice(6, 14);
  const ak = concealment === 'f5star' ? f5star(sub, rand) : f5starstar(sub, rand, m);
  const sqnMs = xor(conc, ak);
  const expected = macS(sub, rand, sqnMs);
  return { sqnMs, expectedMacS: expected, macOk: equalBytes(expected, m) };
}

/** What an observer computes from two concealed SQNs: their XOR and how many bits it spans. */
export function concXor(a: Uint8Array, b: Uint8Array): { xor: bigint; bits: number } {
  const v = toBig(xor(a, b));
  return { xor: v, bits: bitLength(v) };
}

/** Borgaonkar et al. §4.3: the same phone gives a small XOR; here "small" is below 2^24. */
export const LINK_BITS = 24;
export const looksLinked = (a: Uint8Array, b: Uint8Array): boolean => concXor(a, b).bits < LINK_BITS;

/**
 * Borgaonkar et al. §3.2.2, Algorithm 1. δ_i = (2^i + X) ⊕ X for i = 0…n−1 (in
 * units of one SEQ step). Adding 2^i flips bit i; bit i + 1 flips too exactly when a
 * carry leaves bit i, i.e. when X has a 1 there. So bit i of X is bit i + 1 of δ_i,
 * and bit i of δ_i must be 1 (else the inputs are inconsistent).
 */
export function inferLowBits(deltas: readonly bigint[]): { bits: number[]; value: bigint } {
  const bits = deltas.map((d, i) => {
    if (((d >> BigInt(i)) & 1n) !== 1n) throw new Error(`δ_${i} has bit ${i} clear: not of the form (2^${i} + X) ⊕ X.`);
    return Number((d >> BigInt(i + 1)) & 1n);
  });
  return { bits, value: bits.reduce((acc, b, i) => acc | (BigInt(b) << BigInt(i)), 0n) };
}
