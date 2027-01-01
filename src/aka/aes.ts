/**
 * AES-128 encryption (FIPS 197), written out so the block cipher inside MILENAGE
 * is inspectable. Only encryption is needed: MILENAGE never decrypts. Checked in
 * the tests against FIPS 197 Appendix C.1, the 20 Rijndael sets of TS 35.208 §3
 * and node:crypto.
 */
import type { Bytes } from './bytes';

const SBOX = new Uint8Array(256);
(() => {
  // Build the S-box from its definition (FIPS 197 §5.1.1): inverse in GF(2^8), then the affine map.
  let p = 1, q = 1;
  do {
    p = p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0);
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    const x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4));
    SBOX[p] = (x ^ 0x63) & 0xff;
  } while (p !== 1);
  SBOX[0] = 0x63;
})();

export const sbox = (x: number): number => SBOX[x & 0xff];
const xtime = (b: number): number => ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff;

/** The 11 round keys of AES-128 (FIPS 197 §5.2), 176 bytes. */
export function expandKey(key: Uint8Array): Bytes {
  if (key.length !== 16) throw new RangeError('AES-128 takes a 16-byte key.');
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
    if (i % 16 === 0) {
      [t0, t1, t2, t3] = [SBOX[t1] ^ rcon, SBOX[t2], SBOX[t3], SBOX[t0]];
      rcon = xtime(rcon);
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

/** E_K(block): one AES-128 block encryption. */
export function aesEncrypt(key: Uint8Array, block: Uint8Array): Bytes {
  if (block.length !== 16) throw new RangeError('AES encrypts 16-byte blocks.');
  const w = expandKey(key);
  const s = Uint8Array.from(block, (b, i) => b ^ w[i]);
  for (let round = 1; round <= 10; round++) {
    // SubBytes and ShiftRows together: state is column-major, s[r + 4c].
    const t = new Uint8Array(16);
    for (let c = 0; c < 4; c++) for (let r = 0; r < 4; r++) t[r + 4 * c] = SBOX[s[r + 4 * ((c + r) % 4)]];
    if (round < 10) {
      for (let c = 0; c < 4; c++) {
        const a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];
        const all = a0 ^ a1 ^ a2 ^ a3;
        s[4 * c] = a0 ^ all ^ xtime(a0 ^ a1);
        s[4 * c + 1] = a1 ^ all ^ xtime(a1 ^ a2);
        s[4 * c + 2] = a2 ^ all ^ xtime(a2 ^ a3);
        s[4 * c + 3] = a3 ^ all ^ xtime(a3 ^ a0);
      }
    } else s.set(t);
    for (let i = 0; i < 16; i++) s[i] ^= w[16 * round + i];
  }
  return s;
}
