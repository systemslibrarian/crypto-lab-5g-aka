/**
 * MILENAGE (3GPP TS 35.206 V19.0.0 §4.1): seven authentication functions built
 * from one 128-bit block cipher E_K (AES-128 here, TS 35.206 §4.2).
 *
 *   OPc  = OP ⊕ E_K(OP)
 *   TEMP = E_K(RAND ⊕ OPc)
 *   IN1  = SQN ‖ AMF ‖ SQN ‖ AMF
 *   OUT1 = E_K(TEMP ⊕ rot(IN1 ⊕ OPc, r1) ⊕ c1) ⊕ OPc
 *   OUTi = E_K(rot(TEMP ⊕ OPc, ri) ⊕ ci) ⊕ OPc          i = 2…5
 *
 * r1…r5 = 64, 0, 32, 64, 96; c1 = 0 and c2…c5 have a single 1 in bit 127, 126,
 * 125, 124 (bit 0 is the most significant). rot(x, r) moves bits r places toward
 * the most significant end.
 *
 * [extension] point — an AlgorithmSet interface (f1…f5* from K, OPc/TOPc) would let
 * TUAK (TS 35.231) sit beside MILENAGE; not built here.
 */
import { aesEncrypt } from './aes';
import { concat, xor, type Bytes } from './bytes';

export const R = [64, 0, 32, 64, 96] as const;
/** c1…c5 as 16-byte strings: c1 = 0, c(i+1) has bit 128 − i set (the last byte 01, 02, 04, 08). */
export const C: readonly Bytes[] = [0, 1, 2, 4, 8].map((last) => {
  const c = new Uint8Array(16);
  c[15] = last;
  return c;
});

/** rot(x, r): cyclic rotation of a 16-byte string by r bits toward the most significant bit. */
export function rot(x: Uint8Array, r: number): Bytes {
  const bytes = (r >> 3) % 16;
  const bits = r & 7;
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    const a = x[(i + bytes) % 16];
    const b = x[(i + bytes + 1) % 16];
    out[i] = bits ? ((a << bits) | (b >> (8 - bits))) & 0xff : a;
  }
  return out;
}

export const opc = (k: Uint8Array, op: Uint8Array): Bytes => xor(op, aesEncrypt(k, op));

export interface MilenageOut {
  readonly opc: Bytes;
  readonly temp: Bytes;
  readonly in1: Bytes;
  /** The five block-cipher inputs and the OUT values, for the step-by-step view. */
  readonly inputs: readonly Bytes[];
  readonly outs: readonly Bytes[];
  readonly f1: Bytes; // MAC-A, 64 bits
  readonly f1s: Bytes; // MAC-S, 64 bits
  readonly f2: Bytes; // RES, 64 bits
  readonly f3: Bytes; // CK, 128 bits
  readonly f4: Bytes; // IK, 128 bits
  readonly f5: Bytes; // AK, 48 bits
  readonly f5s: Bytes; // AK for resynchronisation, 48 bits
}

function check(name: string, v: Uint8Array, n: number): void {
  if (v.length !== n) throw new RangeError(`MILENAGE: ${name} must be ${n} bytes.`);
}

/** All seven functions at once, from K, OPc, RAND, SQN and AMF. */
export function milenage(k: Uint8Array, opcValue: Uint8Array, rand: Uint8Array, sqn: Uint8Array, amf: Uint8Array): MilenageOut {
  check('K', k, 16);
  check('OPc', opcValue, 16);
  check('RAND', rand, 16);
  check('SQN', sqn, 6);
  check('AMF', amf, 2);
  const temp = aesEncrypt(k, xor(rand, opcValue));
  const in1 = concat(sqn, amf, sqn, amf);
  const inputs: Bytes[] = [xor(xor(temp, rot(xor(in1, opcValue), R[0])), C[0])];
  const t = xor(temp, opcValue);
  for (let i = 1; i < 5; i++) inputs.push(xor(rot(t, R[i]), C[i]));
  const outs = inputs.map((x) => xor(aesEncrypt(k, x), opcValue));
  return {
    opc: Uint8Array.from(opcValue),
    temp,
    in1,
    inputs,
    outs,
    f1: outs[0].slice(0, 8),
    f1s: outs[0].slice(8, 16),
    f2: outs[1].slice(8, 16),
    f3: outs[2],
    f4: outs[3],
    f5: outs[1].slice(0, 6),
    f5s: outs[4].slice(0, 6),
  };
}

/** A subscriber's long-term secrets as the USIM and the ARPF hold them. */
export interface Subscriber {
  readonly k: Uint8Array;
  readonly opc: Uint8Array;
}
