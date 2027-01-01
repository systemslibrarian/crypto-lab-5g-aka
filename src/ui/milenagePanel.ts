import { aesEncrypt } from '../aka/aes';
import { fromHex, toHex } from '../aka/bytes';
import { C, milenage, opc as deriveOpc, R } from '../aka/milenage';
import { FIPS197_C1, MILENAGE_SETS } from '../aka/vectors';
import { checkList } from './checks';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { hx } from './fmt';

const FUNCS = [
  ['f1', 'f1', 'MAC-A, the network’s authentication code in AUTN', 'OUT1 bits 0–63'],
  ['f1s', 'f1*', 'MAC-S, the code in a resynchronisation token', 'OUT1 bits 64–127'],
  ['f2', 'f2', 'RES, the phone’s response', 'OUT2 bits 64–127'],
  ['f3', 'f3', 'CK, the cipher key', 'OUT3'],
  ['f4', 'f4', 'IK, the integrity key', 'OUT4'],
  ['f5', 'f5', 'AK, the mask on SQN in AUTN', 'OUT2 bits 0–47'],
  ['f5s', 'f5*', 'AK for resynchronisation, the mask on SQN in AUTS', 'OUT5 bits 0–47'],
] as const;

export function renderMilenagePanel(root: HTMLElement): void {
  const setSel = select('mil-set', MILENAGE_SETS.map((s) => [String(s.id), `Test Set ${s.id}`]), '1');
  const flip = h('input', { type: 'checkbox', id: 'mil-flip' }) as HTMLInputElement;
  const out = h('div', { id: 'mil-out', 'aria-live': 'polite' });

  function render(): void {
    const s = MILENAGE_SETS.find((x) => String(x.id) === setSel.value)!;
    const k = fromHex(s.k);
    if (flip.checked) k[0] ^= 0x80;
    const op = fromHex(s.op);
    const opcValue = deriveOpc(k, op);
    const m = milenage(k, opcValue, fromHex(s.rand), fromHex(s.sqn), fromHex(s.amf));
    const rows = FUNCS.map(([key, name, what]) => {
      const got = toHex(m[key]);
      const ok = got === s[key];
      return { key, name, what, got, ok };
    });
    const opcOk = toHex(opcValue) === s.opc;
    const allOk = opcOk && rows.every((r) => r.ok);
    const aesOk = toHex(aesEncrypt(fromHex(FIPS197_C1.key), fromHex(FIPS197_C1.plaintext))) === FIPS197_C1.ciphertext;
    out.replaceChildren(
      h('p', { class: 'help', id: 'mil-aes' }, aesOk ? '✓ AES-128 first: FIPS 197 Appendix C.1 encrypts to 69c4e0d8…b4c55a, as the standard says.' : '✕ AES-128 does not match FIPS 197 Appendix C.1.'),
      s.id === 2 ? h('p', { class: 'callout callout-info' }, 'TS 35.208 V19.0.0 prints Set 1’s values again under “Test Set 2”. This is the real Set 2, from TS 35.207 V19.0.0, which the conformance document says it shares.') : '',
      h('h3', {}, 'The inputs'),
      h('dl', { class: 'readout' },
        h('dt', {}, 'K, the subscriber key'), h('dd', {}, h('code', { 'data-field': 'k' }, hx(k)), flip.checked ? h('span', { class: 'row-note' }, 'first bit flipped') : null),
        h('dt', {}, 'OP, the operator’s constant'), h('dd', {}, h('code', {}, hx(op))),
        h('dt', {}, 'RAND'), h('dd', {}, h('code', {}, hx(fromHex(s.rand)))),
        h('dt', {}, 'SQN ‖ AMF'), h('dd', {}, h('code', {}, `${s.sqn} ${s.amf}`)),
      ),
      h('h3', {}, 'Step by step'),
      h('ol', { class: 'steps', role: 'list' },
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, 'OPc = OP ⊕ E_K(OP)'), ' — the operator constant, mixed with this subscriber’s key. It is usually computed once and stored on the SIM.'), h('p', {}, h('code', { 'data-field': 'opc' }, hx(opcValue)), ' ', opcOk ? '✓ matches the specification' : '✕ differs from the specification’s OPc')),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, 'TEMP = E_K(RAND ⊕ OPc)'), ' — one encryption of the challenge, shared by all seven functions.'), h('p', {}, h('code', {}, hx(m.temp)))),
        h('li', { class: 'step' }, h('p', { class: 'step-head' }, h('strong', {}, 'IN1 = SQN ‖ AMF ‖ SQN ‖ AMF'), ' — only f1 and f1* see the sequence number.'), h('p', {}, h('code', {}, hx(m.in1)))),
        ...m.inputs.map((x, i) => h('li', { class: 'step' },
          h('p', { class: 'step-head' }, h('strong', {}, i === 0 ? `OUT1 = E_K(TEMP ⊕ rot(IN1 ⊕ OPc, ${R[0]}) ⊕ c1) ⊕ OPc` : `OUT${i + 1} = E_K(rot(TEMP ⊕ OPc, ${R[i]}) ⊕ c${i + 1}) ⊕ OPc`), ` — rotate by ${R[i]} bits, XOR the constant c${i + 1} = …${toHex(C[i]).slice(-2)}, encrypt.`),
          h('p', {}, 'Block-cipher input ', h('code', {}, hx(x))),
          h('p', {}, `OUT${i + 1} `, h('code', {}, hx(m.outs[i]))))),
      ),
      h('h3', {}, 'The seven functions against the specification'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'MILENAGE outputs compared with the test set', tabindex: '0' },
        h('table', { class: 'kat-table', id: 'mil-table' },
          h('caption', { class: 'sr-caption' }, `Computed outputs and the values in ${s.source}`),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Function'), h('th', { scope: 'col' }, 'What it is'), h('th', { scope: 'col' }, 'Computed here'), h('th', { scope: 'col' }, 'Specification'), h('th', { scope: 'col' }, 'Match'))),
          h('tbody', {}, ...rows.map((r) => h('tr', { 'data-fn': r.key },
            h('th', { scope: 'row' }, r.name), h('td', {}, r.what), h('td', {}, h('code', { 'data-computed': r.key }, r.got)), h('td', {}, h('code', {}, s[r.key])),
            h('td', {}, h('span', { class: r.ok ? 'pill pill-ok' : 'pill pill-bad' }, r.ok ? '✓ equal' : '✕ differs'))))),
        ),
      ),
      checkList('mil-checks', [{ key: 'opc', ok: opcOk, enforced: true, text: 'OPc equals the test set’s OPc' }, ...rows.map((r) => ({ key: r.key, ok: r.ok, enforced: true, text: `${r.name} equals the test set’s value` }))], 'Checks against the test set'),
      allOk
        ? verdict('pass', `ALL SEVEN FUNCTIONS MATCH TEST SET ${s.id} — ${s.source}.`)
        : verdict('fail', `K CHANGED BY ONE BIT — ${rows.filter((r) => !r.ok).length} OF 7 OUTPUTS NO LONGER MATCH TEST SET ${s.id}.`),
      rawData('mil-raw', 'This test set and the computed values as data', { set: s.id, source: s.source, k: toHex(k), op: s.op, rand: s.rand, sqn: s.sqn, amf: s.amf, keyFlipped: flip.checked, opc: toHex(opcValue), temp: toHex(m.temp), outs: m.outs.map(toHex), computed: Object.fromEntries(rows.map((r) => [r.key, r.got])), expected: Object.fromEntries(FUNCS.map(([key]) => [key, s[key]])) }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', allOk ? 'match' : 'key-changed');
  }
  setSel.addEventListener('change', render);
  flip.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'MILENAGE',
      'Your SIM card and your operator share one secret: a 128-bit key K that never leaves either. When the network wants to check it is talking to your SIM, both sides feed K and a random challenge into the same set of functions and compare the results. MILENAGE is the example set 3GPP specifies for them.',
      'It builds seven functions from one block cipher (AES-128): f1 and f1* make message-authentication codes, f2 the response, f3 and f4 the session keys, f5 and f5* masks that hide the sequence number. Pick a 3GPP test set and compare every output with the specification; then flip one bit of K.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Test data'),
      control('mil-set', 'TS 35.208 test set', selectWrap(setSel), 'Sets 1 and 3 to 20 from TS 35.208 V19.0.0; Set 2 from TS 35.207 V19.0.0.'),
      h('div', { class: 'check-control' }, flip, h('label', { for: 'mil-flip' }, 'Flip the first bit of K'))),
    out,
    threatModel({
      attacker: 'Nobody here: this exhibit checks that the functions are the specified ones.',
      access: 'The published test data.',
      trusted: 'AES-128 as FIPS 197 specifies it; the test sets as 3GPP publishes them.',
      success: 'Every output equals the specification’s value.',
      notShown: 'That MILENAGE is secure. Agreement with test vectors shows the code computes the specified functions, nothing more; side-channel attacks on SIM cards are out of scope.',
    }),
  );
  render();
}
