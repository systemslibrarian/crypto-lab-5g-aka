/**
 * Sequence numbers (3GPP TS 33.102 V19.1.0 Annex C, profile C.3.2).
 *
 * SQN = SEQ ‖ IND: 43 bits of SEQ, 5 bits of IND. The home network (HE/AuC, the
 * ARPF in 5G) keeps SEQ_HE and adds 1 for every vector (C.1.1.2). The USIM keeps
 * an array SEQ_MS(0…31) of accepted values (C.2.2) and, before the freshness test,
 * refuses any jump larger than Δ (C.2.1). An optional age limit L refuses values
 * far below the highest accepted one. Every refusal is a synchronisation failure
 * that reports SQN_MS, the highest accepted SQN anywhere in the array.
 */
import { fromBig, toBig, type Bytes } from './bytes';

export const IND_BITS = 5;
export const ARRAY_SIZE = 1 << IND_BITS; // a = 32 (C.3.2)
export const DELTA = 2n ** 28n; // Δ (C.3.2)
const SEQ_MAX = 2n ** 43n - 1n;

export const makeSqn = (seq: bigint, ind: number): Bytes => fromBig((seq << BigInt(IND_BITS)) | BigInt(ind), 6);
export const splitSqn = (sqn: Uint8Array): { seq: bigint; ind: number } => {
  const v = toBig(sqn);
  return { seq: v >> BigInt(IND_BITS), ind: Number(v & BigInt(ARRAY_SIZE - 1)) };
};

export type SqnVerdict =
  | { readonly ok: true; readonly seq: bigint; readonly ind: number }
  | { readonly ok: false; readonly rule: 'delta' | 'age' | 'not-fresh'; readonly reason: string; readonly seq: bigint; readonly ind: number };

/** The USIM's sequence-number state. `ageLimit` null means no age limit is applied. */
export class UsimSqnArray {
  readonly seqMs: bigint[];
  constructor(readonly ageLimit: bigint | null = null, initial: readonly bigint[] = new Array(ARRAY_SIZE).fill(0n)) {
    if (initial.length !== ARRAY_SIZE) throw new RangeError('The SQN array has 32 entries.');
    this.seqMs = [...initial];
  }

  highest(): bigint {
    return this.seqMs.reduce((m, v) => (v > m ? v : m), 0n);
  }

  /** SQN_MS: the highest previously accepted sequence number, as reported in AUTS. */
  sqnMs(): Bytes {
    const top = this.highest();
    return makeSqn(top, this.seqMs.indexOf(top));
  }

  /** C.2.1 then C.2.2, without changing state. */
  judge(sqn: Uint8Array): SqnVerdict {
    const { seq, ind } = splitSqn(sqn);
    const top = this.highest();
    if (seq - top > DELTA) return { ok: false, rule: 'delta', reason: `SEQ jumps ${seq - top} past the highest accepted value; the USIM accepts at most Δ = 2^28`, seq, ind };
    if (this.ageLimit !== null && top - seq >= this.ageLimit) return { ok: false, rule: 'age', reason: `SEQ is ${top - seq} below the highest accepted value; the age limit is L = ${this.ageLimit}`, seq, ind };
    if (seq <= this.seqMs[ind]) return { ok: false, rule: 'not-fresh', reason: `SEQ ${seq} is not above SEQ_MS(${ind}) = ${this.seqMs[ind]}: already used or older`, seq, ind };
    return { ok: true, seq, ind };
  }

  /** Record an accepted SQN (call only after judge() said ok). */
  accept(sqn: Uint8Array): void {
    const { seq, ind } = splitSqn(sqn);
    if (seq <= this.seqMs[ind]) throw new Error('accept() called with a value that is not fresh.');
    this.seqMs[ind] = seq;
  }
}

/** The home network's counter (C.1.1.2) with one IND per serving network (C.3.4). */
export class HomeSqnCounter {
  constructor(public seqHe: bigint) {}
  next(ind: number): Bytes {
    if (this.seqHe >= SEQ_MAX) throw new RangeError('SEQ would wrap.');
    this.seqHe += 1n;
    return makeSqn(this.seqHe, ind);
  }
  /** §6.3.5 step 5: reset to the USIM's value after a verified AUTS. */
  resetTo(sqnMs: Uint8Array): void {
    this.seqHe = splitSqn(sqnMs).seq;
  }
}
