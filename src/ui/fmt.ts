import { toHex } from '../aka/bytes';
import type { Derivation } from '../aka/kdf';
import { h } from './dom';

/** Hex in groups of eight digits, so long values wrap readably. */
export const spaced = (hex: string): string => hex.replace(/(.{8})(?=.)/g, '$1 ');
export const hx = (b: Uint8Array): string => spaced(toHex(b));

/**
 * Split a KDF input S = FC ‖ P0 ‖ L0 ‖ … ‖ Pn ‖ Ln back into its parts, reading the
 * two-byte lengths from the end. Returns null when S is not of that form (e.g. the
 * SHA-256 input of A.5, which has no FC).
 */
export function kdfParts(s: Uint8Array): { fc: number; params: Uint8Array[] } | null {
  let end = s.length;
  const params: Uint8Array[] = [];
  while (end > 1) {
    if (end < 3) return null;
    const len = (s[end - 2] << 8) | s[end - 1];
    const start = end - 2 - len;
    if (start < 1) return null;
    params.unshift(s.slice(start, end - 2));
    end = start;
  }
  return end === 1 && params.length > 0 ? { fc: s[0], params } : null;
}

const printable = (b: Uint8Array): string | null => (b.length > 0 && b.every((x) => x >= 0x20 && x < 0x7f) ? new TextDecoder().decode(b) : null);

/** One derivation: its clause, the input string S labelled part by part, and the output. */
export function derivationBlock(label: string, clause: string, d: Derivation, id?: string): HTMLElement {
  const parts = kdfParts(d.s);
  const sView = parts
    ? h('ol', { class: 'kdf-parts', role: 'list', 'aria-label': `The input string S for ${label}` },
        h('li', {}, h('span', { class: 'kdf-tag' }, 'FC'), h('code', {}, parts.fc.toString(16).padStart(2, '0'))),
        ...parts.params.flatMap((p, i) => [
          h('li', {}, h('span', { class: 'kdf-tag' }, `P${i}`), h('code', {}, toHex(p)), printable(p) ? h('span', { class: 'kdf-text' }, ` “${printable(p)}”`) : null),
          h('li', {}, h('span', { class: 'kdf-tag' }, `L${i}`), h('code', {}, toHex(Uint8Array.of(p.length >> 8, p.length & 0xff))), h('span', { class: 'kdf-text' }, ` ${p.length} bytes`)),
        ]))
    : h('p', { class: 'kdf-plain' }, 'SHA-256 input RAND ‖ RES*: ', h('code', {}, hx(d.s)));
  return h('div', { class: 'derivation', 'data-derivation': label, id },
    h('p', { class: 'derivation-head' }, h('strong', {}, label), h('span', { class: 'derivation-clause' }, ` — ${clause}`)),
    sView,
    h('p', { class: 'derivation-out' }, `${label} = `, h('code', { 'data-field': label }, hx(d.out))),
  );
}

/** A 48-bit value drawn as its bits, most significant first; the text carries the same information. */
export function bitStrip(value: bigint, label: string): HTMLElement {
  const bits = value.toString(2).padStart(48, '0');
  return h('div', { class: 'bit-strip', role: 'img', 'aria-label': `${label}: ${bits.replace(/^0+/, '').length} significant bits` },
    ...[...bits].map((b) => h('span', { class: b === '1' ? 'bs-1' : 'bs-0', 'aria-hidden': 'true' }, b)));
}
