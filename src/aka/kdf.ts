/**
 * The 3GPP key derivation function (TS 33.220 V19.1.0 Annex B.2.0) and the 5G AKA
 * derivations that use it (TS 33.501 Annex A). Every function returns the input
 * string S as well as the output, so the page can show the exact bytes.
 *
 *   S = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 ‖ …     Li = length of Pi in two octets, big-endian
 *   derived key = HMAC-SHA-256(Key, S)
 */
import { concat, utf8, type Bytes } from './bytes';
import { hmacSha256, sha256Bytes } from './sha';

export interface Derivation {
  readonly s: Bytes;
  readonly out: Bytes;
}

/** The FC values TS 33.501 Annex A allocates (A.1.2: 0x69 to 0x76). */
export const FC = { KAUSF: 0x6a, RES_STAR: 0x6b, KSEAF: 0x6c, KAMF: 0x6d } as const;

export function kdfInput(fc: number, ...params: Uint8Array[]): Bytes {
  const parts: Uint8Array[] = [Uint8Array.of(fc)];
  for (const p of params) {
    if (p.length > 0xffff) throw new RangeError('KDF parameter longer than 65535 octets.');
    parts.push(p, Uint8Array.of(p.length >> 8, p.length & 0xff));
  }
  return concat(...parts);
}

export function kdf(key: Uint8Array, fc: number, ...params: Uint8Array[]): Derivation {
  const s = kdfInput(fc, ...params);
  return { s, out: hmacSha256(key, s) };
}

/** A.2: K_AUSF = KDF(CK ‖ IK; 0x6A, serving network name, SQN ⊕ AK). */
export const deriveKausf = (ck: Uint8Array, ik: Uint8Array, snn: string, sqnXorAk: Uint8Array): Derivation =>
  kdf(concat(ck, ik), FC.KAUSF, utf8(snn), sqnXorAk);

/** A.4: (X)RES* = the 128 least significant (right-most) bits of KDF(CK ‖ IK; 0x6B, SNN, RAND, (X)RES). */
export function deriveResStar(ck: Uint8Array, ik: Uint8Array, snn: string, rand: Uint8Array, res: Uint8Array): Derivation {
  const d = kdf(concat(ck, ik), FC.RES_STAR, utf8(snn), rand, res);
  return { s: d.s, out: d.out.slice(16, 32) };
}

/** A.5: H(X)RES* = the 128 least significant bits of SHA-256(RAND ‖ (X)RES*). */
export function deriveHresStar(rand: Uint8Array, resStar: Uint8Array): Derivation {
  const s = concat(rand, resStar);
  return { s, out: sha256Bytes(s).slice(16, 32) };
}

/** A.6: K_SEAF = KDF(K_AUSF; 0x6C, serving network name). */
export const deriveKseaf = (kausf: Uint8Array, snn: string): Derivation => kdf(kausf, FC.KSEAF, utf8(snn));

/** A.7: K_AMF = KDF(K_SEAF; 0x6D, SUPI as a character string, ABBA). */
export const deriveKamf = (kseaf: Uint8Array, supi: string, abba: Uint8Array): Derivation => kdf(kseaf, FC.KAMF, utf8(supi), abba);

/** TS 33.501 §6.1.1.4: the serving network name is "5G:" ‖ SN Id. */
export const servingNetworkName = (mcc: string, mnc: string): string => `5G:mnc${mnc.padStart(3, '0')}.mcc${mcc}.3gppnetwork.org`;
