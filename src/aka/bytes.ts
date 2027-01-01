/** Byte helpers. Every value in this lab is a byte string written as lowercase hex. */
export type Bytes = Uint8Array<ArrayBuffer>;

export const toHex = (bytes: Uint8Array): string => {
  let s = '';
  for (const b of bytes) s += (b < 16 ? '0' : '') + b.toString(16);
  return s;
};

export const fromHex = (hex: string): Bytes => {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new TypeError('Not lowercase hex.');
  return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
};

/** Parse hex typed by a reader: spaces allowed, any case, exactly `bytes` long; null otherwise. */
export function parseHex(text: string, bytes: number): Bytes | null {
  const t = text.replace(/\s+/g, '').toLowerCase();
  if (t.length !== bytes * 2 || !/^[0-9a-f]*$/.test(t)) return null;
  return fromHex(t);
}

export function xor(a: Uint8Array, b: Uint8Array): Bytes {
  if (a.length !== b.length) throw new RangeError('xor: lengths differ.');
  return Uint8Array.from(a, (x, i) => x ^ b[i]);
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export const utf8 = (s: string): Bytes => new TextEncoder().encode(s) as Bytes;

export const equalBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

/** A 48-bit value (SQN, AK) as a bigint and back. */
export const toBig = (b: Uint8Array): bigint => (b.length ? BigInt(`0x${toHex(b)}`) : 0n);
export const fromBig = (v: bigint, bytes: number): Bytes => fromHex(v.toString(16).padStart(bytes * 2, '0').slice(-bytes * 2));

/** Number of significant bits of a non-negative bigint (0 for 0). */
export const bitLength = (v: bigint): number => (v === 0n ? 0 : v.toString(2).length);
