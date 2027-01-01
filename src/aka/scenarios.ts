/**
 * The exhibits' scenarios. Each takes its randomness as an argument: the page
 * passes `cryptoBytes` (crypto.getRandomValues), the tests pass seeded bytes.
 */
import { concat, fromHex, toBig, toHex, xor, type Bytes } from './bytes';
import type { CheckRow } from './checks';
import { milenage, type Subscriber } from './milenage';
import { runFiveGAka, type AkaRun, type KeyHandover } from './protocol';
import { concXor, homeReadsAuts, inferLowBits, LINK_BITS } from './resync';
import { DELTA, HomeSqnCounter, makeSqn, splitSqn, UsimSqnArray } from './sqn';
import { overTheAir, usimAuthenticate, type AirFailure, type FailureFormat, type Usim } from './usim';
import { MILENAGE_SETS } from './vectors';

import { DEFAULT_BYTES as cryptoBytes, type RandomBytes } from '../rng';

export const SNN_A = '5G:mnc001.mcc001.3gppnetwork.org';
export const SNN_B = '5G:mnc002.mcc001.3gppnetwork.org';
export const SUPI = '001010123456789';

/** The default subscriber: TS 35.208 Test Set 19 — the set RFC 9048's published vectors use. */
export const SET19 = MILENAGE_SETS.find((s) => s.id === 19)!;
export const subscriber19 = (): Subscriber => ({ k: fromHex(SET19.k), opc: fromHex(SET19.opc) });

/** A USIM for Test Set 19 that has accepted SEQ one below the set's SQN, at the set's IND. */
export function usim19(ageLimit: bigint | null = null): Usim {
  const { seq, ind } = splitSqn(fromHex(SET19.sqn));
  const arr = new UsimSqnArray(ageLimit);
  arr.seqMs[ind] = seq - 1n;
  return { sub: subscriber19(), sqn: arr };
}

/** Exhibits 02 and 04: one 5G AKA run with Test Set 19's RAND, SQN and AMF. */
export function set19Run(opts: { keyHandover: KeyHandover; networkSnn: string; ueSnn: string; tamperResStar?: boolean; stopAfterUe?: boolean; amf?: Uint8Array }): AkaRun {
  return runFiveGAka({
    sub: subscriber19(), usim: usim19(), supi: SUPI, rand: fromHex(SET19.rand), sqn: fromHex(SET19.sqn), amf: opts.amf ?? fromHex(SET19.amf),
    networkSnn: opts.networkSnn, ueSnn: opts.ueSnn, keyHandover: opts.keyHandover, tamperResStar: opts.tamperResStar, stopAfterUe: opts.stopAfterUe,
  });
}

// ─── Exhibit 03: sequence numbers ──────────────────────────────────────────

export const AMF_5G = Uint8Array.of(0x80, 0x00); // separation bit set, the rest zero
export const NETWORK_IND = { A: 0, B: 1 } as const;
export type Network = keyof typeof NETWORK_IND;

export interface IssuedVector {
  readonly id: number;
  readonly network: Network;
  readonly rand: string;
  readonly sqn: string;
  readonly autn: string;
  used: boolean;
}

export interface SqnEvent {
  readonly n: number;
  readonly action: 'deliver' | 'replay' | 'corrupt' | 'jump' | 'resync' | 'resync-forged';
  readonly vector: number | null;
  readonly rand: string | null;
  readonly autn: string | null;
  readonly result: 'accepted' | 'mac-failure' | 'synch-failure' | 'jumped' | 'in-range-no-reset' | 'resynchronised' | 'resync-refused' | 'nothing-to-do';
  readonly rule: string | null;
  readonly auts: string | null;
  readonly text: string;
  readonly checks: CheckRow[];
  readonly seqHeAfter: string;
  /** Resynchronisation events only: SEQ_HE when the home network read the AUTS. */
  readonly seqHeBefore?: string;
  readonly sqnMsAfter: string;
}

/** The USIM's array and the home network's counter, driven one event at a time. */
export class SqnLab {
  readonly sub = subscriber19();
  readonly home = new HomeSqnCounter(0n); // C.3.2: SQN_HE starts at 0
  readonly usim: Usim;
  readonly issued: IssuedVector[] = [];
  readonly events: SqnEvent[] = [];
  private lastAccepted: IssuedVector | null = null;
  private lastFailure: { rand: Bytes; auts: Bytes } | null = null;

  constructor(readonly ageLimit: bigint | null, private readonly random: RandomBytes = cryptoBytes) {
    this.usim = { sub: this.sub, sqn: new UsimSqnArray(ageLimit) };
  }

  issue(network: Network): IssuedVector {
    const rand = this.random(16);
    const sqn = this.home.next(NETWORK_IND[network]);
    const m = milenage(this.sub.k, this.sub.opc, rand, sqn, AMF_5G);
    const v: IssuedVector = { id: this.issued.length + 1, network, rand: toHex(rand), sqn: toHex(sqn), autn: toHex(concat(xor(sqn, m.f5), AMF_5G, m.f1)), used: false };
    this.issued.push(v);
    return v;
  }

  private record(e: Omit<SqnEvent, 'n' | 'seqHeAfter' | 'sqnMsAfter' | 'seqHeBefore'> & { seqHeBefore?: string }): SqnEvent {
    const ev: SqnEvent = { ...e, n: this.events.length + 1, seqHeAfter: this.home.seqHe.toString(), sqnMsAfter: toHex(this.usim.sqn.sqnMs()) };
    this.events.push(ev);
    return ev;
  }

  private present(action: 'deliver' | 'replay' | 'corrupt', v: IssuedVector): SqnEvent {
    const rand = fromHex(v.rand);
    const autn = fromHex(v.autn);
    if (action === 'corrupt') autn[15] ^= 0x01;
    const out = usimAuthenticate(this.usim, rand, autn);
    if (out.kind === 'accepted') {
      v.used = true;
      this.lastAccepted = v;
      return this.record({ action, vector: v.id, rand: v.rand, autn: toHex(autn), result: 'accepted', rule: null, auts: null, text: `Vector ${v.id} (network ${v.network}, IND ${NETWORK_IND[v.network]}) accepted: RES returned, SEQ_MS(${NETWORK_IND[v.network]}) updated.`, checks: out.checks });
    }
    if (out.kind === 'mac-failure') return this.record({ action, vector: v.id, rand: v.rand, autn: toHex(autn), result: 'mac-failure', rule: null, auts: null, text: `Vector ${v.id}: MAC failure. The USIM answers with the cause alone.`, checks: out.checks });
    this.lastFailure = { rand, auts: out.auts };
    return this.record({ action, vector: v.id, rand: v.rand, autn: toHex(autn), result: 'synch-failure', rule: out.rule, auts: toHex(out.auts), text: `Vector ${v.id}: synchronisation failure — ${out.reason}. The USIM returns AUTS.`, checks: out.checks });
  }

  deliver(id: number): SqnEvent {
    const v = this.issued.find((x) => x.id === id);
    if (!v) throw new RangeError('No such vector.');
    return this.present('deliver', v);
  }

  replay(): SqnEvent {
    if (!this.lastAccepted) return this.record({ action: 'replay', vector: null, rand: null, autn: null, result: 'nothing-to-do', rule: null, auts: null, text: 'No vector has been accepted yet, so there is nothing to replay.', checks: [] });
    return this.present('replay', this.lastAccepted);
  }

  corrupt(id: number): SqnEvent {
    const v = this.issued.find((x) => x.id === id);
    if (!v) throw new RangeError('No such vector.');
    return this.present('corrupt', v);
  }

  /** A home database fault: SEQ_HE jumps past Δ. */
  jump(): SqnEvent {
    this.home.seqHe += DELTA + 1n;
    return this.record({ action: 'jump', vector: null, rand: null, autn: null, result: 'jumped', rule: null, auts: null, text: `The home network’s counter jumped by Δ + 1 = 2^28 + 1. Its next vectors are out of the USIM’s range.`, checks: [] });
  }

  /**
   * §6.3.5, both branches. Step 1: recover SQN_MS from AUTS. Steps 2–3: if the
   * counter's next SQN would already be accepted by the USIM, nothing is reset and
   * MAC-S is not needed (step 6 sends vectors). Otherwise step 4 verifies MAC-S, and
   * only a verified AUTS resets SEQ_HE to SEQ_MS (step 5); a refused AUTS changes
   * nothing. Whenever a new batch is sent the serving network deletes the old
   * vectors, so every unused vector is retired. `forged` flips one bit of MAC-S first.
   */
  resync(forged = false): SqnEvent {
    const action = forged ? 'resync-forged' : 'resync';
    if (!this.lastFailure) return this.record({ action, vector: null, rand: null, autn: null, result: 'nothing-to-do', rule: null, auts: null, text: 'There is no synchronisation failure to recover from.', checks: [] });
    const { rand } = this.lastFailure;
    const auts = Uint8Array.from(this.lastFailure.auts);
    if (forged) auts[13] ^= 0x01;
    const r = homeReadsAuts(this.sub, rand, auts);
    const before = this.home.seqHe;
    const msSeq = splitSqn(r.sqnMs).seq;
    if (this.home.wouldBeAccepted(r.sqnMs)) {
      const checks: CheckRow[] = [
        { key: 'in-range', ok: true, enforced: true, text: `SEQ_HE + 1 = ${before + 1n} is above SEQ_MS = ${msSeq} and within Δ: the USIM will accept the next vector (§6.3.5 steps 2–3)` },
      ];
      this.lastFailure = null;
      for (const v of this.issued) if (!v.used) v.used = true; // the serving network deletes its old vectors
      return this.record({ action, vector: null, rand: toHex(rand), autn: null, result: 'in-range-no-reset', rule: null, auts: toHex(auts), seqHeBefore: before.toString(), text: `SQN_MS = ${toHex(r.sqnMs)} recovered with f5*. The home counter is already in range, so SEQ_HE stays ${before} and MAC-S is not needed: nothing is reset. Unused vectors are discarded; the next one will be accepted.`, checks });
    }
    const checks: CheckRow[] = [
      { key: 'in-range', ok: false, enforced: true, text: `Out of range: SEQ_HE + 1 = ${before + 1n} is not within Δ above SEQ_MS = ${msSeq}, so the counter must be reset and AUTS is verified first (§6.3.5 steps 2–4)` },
      { key: 'mac-s', ok: r.macOk, enforced: true, text: r.macOk ? 'MAC-S = f1*_K(SQN_MS ‖ RAND ‖ 0x0000): the AUTS came from this USIM' : 'MAC-S does not verify: the counter is not reset' },
    ];
    if (!r.macOk) return this.record({ action, vector: null, rand: toHex(rand), autn: null, result: 'resync-refused', rule: null, auts: toHex(auts), seqHeBefore: before.toString(), text: `The home network refused the AUTS. SEQ_HE stays ${before}.`, checks });
    this.home.resetTo(r.sqnMs);
    this.lastFailure = null;
    for (const v of this.issued) if (!v.used) v.used = true; // §6.3.5: old vectors are deleted
    return this.record({ action, vector: null, rand: toHex(rand), autn: null, result: 'resynchronised', rule: null, auts: toHex(auts), seqHeBefore: before.toString(), text: `SQN_MS = ${toHex(r.sqnMs)} recovered with f5*; MAC-S verified; SEQ_HE reset from ${before} to ${msSeq}. Unused vectors are discarded; the next one will be accepted.`, checks });
  }

  snapshot(): { k: string; opc: string; amf: string; ageLimit: string | null; seqMs: string[]; issued: IssuedVector[]; events: SqnEvent[] } {
    return { k: toHex(this.sub.k), opc: toHex(this.sub.opc), amf: toHex(AMF_5G), ageLimit: this.ageLimit === null ? null : this.ageLimit.toString(), seqMs: this.usim.sqn.seqMs.map(String), issued: this.issued.map((v) => ({ ...v })), events: [...this.events] };
  }
}

// ─── Exhibit 05: linked by a failure ───────────────────────────────────────

export interface Phone {
  readonly name: string;
  readonly usim: Usim;
}

/** A phone whose USIM has accepted SEQ values up to `seq` at IND `ind`. */
export function makePhone(name: string, sub: Subscriber, seq: bigint, ind: number): Phone {
  const arr = new UsimSqnArray();
  arr.seqMs[ind] = seq;
  arr.accept(makeSqn(seq + 1n, ind)); // the last value it accepted, so SQN_MS = (seq + 1) ‖ ind
  return { name, usim: { sub, sqn: arr } };
}

/** The home network's vector for `sub` at (seq, ind), with the 5G AMF. */
export function vectorFor(sub: Subscriber, rand: Uint8Array, seq: bigint, ind: number): { rand: Bytes; autn: Bytes; sqn: Bytes } {
  const sqn = makeSqn(seq, ind);
  const m = milenage(sub.k, sub.opc, rand, sqn, AMF_5G);
  return { rand: Uint8Array.from(rand), autn: concat(xor(sqn, m.f5), AMF_5G, m.f1), sqn };
}

/** One authentication at the phone's usual network: the next SEQ at its IND, accepted. */
export function authenticateOnce(p: Phone, random: RandomBytes): void {
  const top = p.usim.sqn.highest();
  const ind = splitSqn(p.usim.sqn.sqnMs()).ind;
  const v = vectorFor(p.usim.sub, random(16), top + 1n, ind);
  const r = usimAuthenticate(p.usim, v.rand, v.autn);
  if (r.kind !== 'accepted') throw new Error('an honest authentication was refused');
}

export interface LinkRow {
  readonly phone: string;
  readonly isTarget: boolean;
  readonly cause: AirFailure['cause'];
  readonly auts: string | null;
  readonly conc: string | null;
  readonly xorBits: number | null;
  readonly linked: boolean;
}

export const OTHER_NAMES = ['Bea', 'Chidi', 'Dara', 'Emeka'] as const;

/**
 * The target (Ada) accepted a challenge the attacker captured. The attacker
 * replays it once at time 1 (Ada refuses it, giving Conc⁰), Ada then makes
 * `calls` authentications elsewhere, and at time 2 the attacker replays it to Ada
 * and to four other phones of the same operator. The attacker's rule: a visible
 * synchronisation failure, or a Conc whose XOR with Conc⁰ spans fewer than 24 bits,
 * means "this is Ada".
 */
export function linkScenario(format: FailureFormat, calls: number, random: RandomBytes = cryptoBytes) {
  const seed = (n: number): bigint => 1000n + (toBig(random(2)) % 50000n) + BigInt(n);
  const target = makePhone('Ada', { k: random(16), opc: random(16) }, seed(0), Number(random(1)[0] % 32));
  const others = OTHER_NAMES.map((name) => makePhone(name, { k: random(16), opc: random(16) }, seed(0), Number(random(1)[0] % 32)));
  // The captured challenge: Ada's next vector, which she accepts.
  const ind = splitSqn(target.usim.sqn.sqnMs()).ind;
  const captured = vectorFor(target.usim.sub, random(16), target.usim.sqn.highest() + 1n, ind);
  const accepted = usimAuthenticate(target.usim, captured.rand, captured.autn, format);
  if (accepted.kind !== 'accepted') throw new Error('the captured challenge was refused');
  const sqnMs1 = toHex(target.usim.sqn.sqnMs());
  const first = overTheAir(usimAuthenticate(target.usim, captured.rand, captured.autn, format), format)!;
  for (let i = 0; i < calls; i++) authenticateOnce(target, random);
  const sqnMs2 = toHex(target.usim.sqn.sqnMs());
  const conc0 = first.auts ? first.auts.slice(0, 6) : null;
  const rowFor = (p: Phone, isTarget: boolean): LinkRow => {
    const air = overTheAir(usimAuthenticate(p.usim, captured.rand, captured.autn, format), format)!;
    const conc = air.auts ? air.auts.slice(0, 6) : null;
    const x = conc && conc0 ? concXor(conc0, conc) : null;
    const linked = air.cause === 'synch-failure' || (x !== null && x.bits < LINK_BITS);
    return { phone: p.name, isTarget, cause: air.cause, auts: air.auts ? toHex(air.auts) : null, conc: conc ? toHex(conc) : null, xorBits: x ? x.bits : null, linked };
  };
  const rows = [rowFor(target, true), ...others.map((p) => rowFor(p, false))];
  return {
    format, calls,
    captured: { rand: toHex(captured.rand), autn: toHex(captured.autn) },
    first: { cause: first.cause, auts: first.auts ? toHex(first.auts) : null },
    truth: { sqnMs1, sqnMs2 },
    keys: [target, ...others].map((p) => ({ phone: p.name, k: toHex(p.usim.sub.k), opc: toHex(p.usim.sub.opc) })),
    rows,
  };
}

/**
 * Borgaonkar et al. §3.2 (Figure 3) and §4.1, with n = 6 and one SEQ step per
 * authentication at a fixed IND. The attacker fetches 2^n + 1 consecutive
 * challenges R0…R_{2^n} for the target, injects R0 (accepted: SQN_UE = X), replays
 * R0 (AUTS c*), then for j = 0…n−1 injects R_{2^j} (accepted) and replays R0 (AUTS
 * c_j). δ_j = c* ⊕ c_j = X ⊕ (X + 2^j) gives X's n low bits (Algorithm 1). After the
 * target makes `calls` more authentications away from the attacker, one more
 * replay of R0 gives X ⊕ (X + 2^(n−1) + calls), hence `calls` modulo 2^n.
 */
export const ACTIVITY_BITS = 6;
export function activityScenario(calls: number, random: RandomBytes = cryptoBytes) {
  const n = ACTIVITY_BITS;
  const sub = { k: random(16), opc: random(16) };
  const seq0 = 1000n + (toBig(random(3)) % 1000000n);
  const ind = 7;
  const phone = makePhone('Ada', sub, seq0 - 1n, ind); // SQN_MS = seq0 ‖ 7
  const fetched = Array.from({ length: (1 << n) + 1 }, (_, i) => vectorFor(sub, random(16), seq0 + 1n + BigInt(i), ind));
  const inject = (v: { rand: Bytes; autn: Bytes }): void => {
    if (usimAuthenticate(phone.usim, v.rand, v.autn).kind !== 'accepted') throw new Error('an injected fresh challenge was refused');
  };
  const replay = (): Bytes => {
    const r = usimAuthenticate(phone.usim, fetched[0].rand, fetched[0].autn);
    if (r.kind !== 'synch-failure') throw new Error('a replay was not refused');
    return r.auts.slice(0, 6);
  };
  inject(fetched[0]);
  const x = seq0 + 1n; // X = SEQ of R0
  const cStar = replay();
  const deltas: bigint[] = [];
  const concs: string[] = [];
  for (let j = 0; j < n; j++) {
    inject(fetched[1 << j]);
    const c = replay();
    concs.push(toHex(c));
    deltas.push(concXor(cStar, c).xor >> 5n); // drop IND (Borgaonkar et al. §3.2.4)
  }
  const inferred = inferLowBits(deltas);
  for (let i = 0; i < calls; i++) authenticateOnce(phone, random);
  const cLater = replay();
  const deltaLater = concXor(cStar, cLater).xor >> 5n;
  const mask = (1n << BigInt(n)) - 1n;
  const after = (inferred.value ^ deltaLater) & mask; // low bits of X + 2^(n−1) + calls
  const callsInferred = Number((after - inferred.value - (1n << BigInt(n - 1)) + (mask + 1n) * 4n) & mask);
  return {
    n, calls, ind, k: toHex(sub.k), opc: toHex(sub.opc), x: x.toString(), fetchedCount: fetched.length,
    replayRand: toHex(fetched[0].rand), replayAutn: toHex(fetched[0].autn),
    cStar: toHex(cStar), concs, deltas: deltas.map(String), inferredBits: inferred.bits, inferredLow: inferred.value.toString(),
    cLater: toHex(cLater), deltaLater: deltaLater.toString(), callsInferred,
  };
}
