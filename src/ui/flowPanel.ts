import { fromHex, toHex, utf8, xor } from '../aka/bytes';
import { kdf } from '../aka/kdf';
import { milenage } from '../aka/milenage';
import { ITEMS, PARTY_NAMES, type AkaRun, type KeyHandover, type Party, type Step } from '../aka/protocol';
import { SET19, set19Run, SNN_A, SUPI } from '../aka/scenarios';
import { RFC9048 } from '../aka/vectors';
import { checkList } from './checks';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { derivationBlock, hx } from './fmt';

const PARTIES: readonly Party[] = ['ue', 'seaf', 'ausf', 'udm'];

function stepCard(s: Step): HTMLElement {
  return h('li', { class: `step step-${s.actor}`, 'data-step': s.n },
    h('p', { class: 'step-head' }, h('span', { class: 'trace-tag' }, `STEP ${s.n} · ${PARTY_NAMES[s.actor].toUpperCase()}`), h('br', {}), h('strong', {}, s.title)),
    s.values.length ? h('dl', { class: 'msg-fields' }, ...s.values.flatMap((v) => [h('dt', {}, v.label), h('dd', {}, h('code', {}, v.value.length > 20 && /^[0-9a-f]+$/.test(v.value) ? v.value.replace(/(.{8})(?=.)/g, '$1 ') : v.value))])) : null,
    ...s.derivations.map((d) => derivationBlock(d.label, d.clause, d.d)),
    s.checks.length ? checkList(`fl-checks-${s.n}`, s.checks, `Checks in step ${s.n}`) : null,
  );
}

function holdsTable(s: Step): HTMLElement {
  return h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Who holds which secret', tabindex: '0' },
    h('table', { class: 'kat-table compact holds-table', id: 'fl-holds' },
      h('caption', { class: 'sr-caption' }, `Who holds which secret after step ${s.n}`),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, `After step ${s.n}`), ...ITEMS.map((i) => h('th', { scope: 'col' }, i)))),
      h('tbody', {}, ...PARTIES.map((p) => h('tr', { 'data-party': p }, h('th', { scope: 'row' }, PARTY_NAMES[p]),
        ...ITEMS.map((i) => (s.holds[p].includes(i) ? h('td', { 'data-holds': i }, '● holds') : h('td', {}, '–')))))),
    ));
}

function rfcCheck(): HTMLElement {
  const m = milenage(fromHex(SET19.k), fromHex(SET19.opc), fromHex(SET19.rand), fromHex(SET19.sqn), fromHex(SET19.amf));
  const sqnXorAk = xor(fromHex(SET19.sqn), m.f5);
  const autnOk = toHex(Uint8Array.of(...sqnXorAk, ...fromHex(SET19.amf), ...m.f1)) === RFC9048.autn;
  const rows = RFC9048.cases.map((c) => {
    const out = kdf(Uint8Array.of(...m.f3, ...m.f4), 0x20, utf8(c.network), sqnXorAk).out;
    const ok = toHex(out.slice(0, 16)) === c.ckPrime && toHex(out.slice(16)) === c.ikPrime;
    return { key: `rfc-${c.network}`, ok, enforced: true, text: `Network name “${c.network}”: CK′ ‖ IK′ = KDF(CK ‖ IK; 0x20, “${c.network}”, SQN ⊕ AK) ${ok ? 'equals' : 'differs from'} RFC 9048’s published value` };
  });
  return h('details', { class: 'disclosure', id: 'fl-rfc' },
    h('summary', {}, 'Check the KDF against published vectors first (RFC 9048)'),
    h('p', {}, 'No 3GPP document publishes test vectors for the 5G derivations below. RFC 9048 Appendix D does publish the same KDF — same string S, same HMAC-SHA-256 — applied to MILENAGE Test Set 19 with FC 0x20. The page’s own code reproduces it:'),
    checkList('fl-rfc-checks', [{ key: 'rfc-autn', ok: autnOk, enforced: true, text: `AUTN for Test Set 19 ${autnOk ? 'equals' : 'differs from'} RFC 9048’s bb52e91c…5ee351d5` }, ...rows], 'RFC 9048 checks'),
  );
}

export function renderFlowPanel(root: HTMLElement): void {
  const version = select('fl-version', [['v15.2.0', 'TS 33.501 V15.2.0 and later: K_SEAF after confirmation'], ['v15.1.0', 'TS 33.501 V15.1.0 (June 2018): K_SEAF with the challenge']], 'v15.2.0');
  const tamper = h('input', { type: 'checkbox', id: 'fl-tamper' }) as HTMLInputElement;
  const next = h('button', { type: 'button', class: 'btn btn-primary', id: 'fl-next' }, 'Next step');
  const all = h('button', { type: 'button', class: 'btn btn-ghost', id: 'fl-all' }, 'Show every step');
  const restart = h('button', { type: 'button', class: 'btn btn-ghost', id: 'fl-restart' }, 'Start again');
  const progress = h('p', { class: 'step-progress', id: 'fl-progress', role: 'status', 'aria-live': 'polite' });
  const out = h('div', { id: 'fl-out' });
  let run: AkaRun = set19Run({ keyHandover: 'v15.2.0', networkSnn: SNN_A, ueSnn: SNN_A });
  let shown = 1;

  function render(): void {
    const steps = run.steps.slice(0, shown);
    const done = shown >= run.steps.length;
    progress.textContent = `Step ${Math.min(shown, run.steps.length)} of ${run.steps.length}${done ? ' — the run is complete' : ''}`;
    next.toggleAttribute('disabled', done);
    const endBlock = done ? [
      h('h3', {}, 'Both sides, compared'),
      h('dl', { class: 'readout', id: 'fl-compare' },
        h('dt', {}, 'K_SEAF in the UE'), h('dd', {}, h('code', { 'data-field': 'kseaf-ue' }, run.kseafUe ? hx(run.kseafUe) : 'none')),
        h('dt', {}, 'K_SEAF in the SEAF'), h('dd', {}, h('code', { 'data-field': 'kseaf-seaf' }, run.kseafSeaf ? hx(run.kseafSeaf) : 'none')),
        h('dt', {}, 'K_AMF in the UE'), h('dd', {}, h('code', { 'data-field': 'kamf-ue' }, run.kamfUe ? hx(run.kamfUe) : 'none')),
        h('dt', {}, 'K_AMF in the AMF'), h('dd', {}, h('code', { 'data-field': 'kamf-seaf' }, run.kamfSeaf ? hx(run.kamfSeaf) : 'none')),
      ),
      run.outcome === 'authenticated' && run.kamfUe && run.kamfSeaf && toHex(run.kamfUe) === toHex(run.kamfSeaf)
        ? verdict('pass', 'AKA RESPONSE VERIFIED — THE HOME NETWORK CONFIRMED RES*, AND THE UE AND THE SERVING NETWORK DERIVED THE SAME K_SEAF AND K_AMF. NAS KEY CONFIRMATION (THE SECURITY MODE COMMAND) IS NOT MODELLED.')
        : run.kseafSeaf
          ? verdict('alarm', 'REFUSED — YET THE SEAF HOLDS K_SEAF: V15.1.0 HANDED IT OVER IN STEP 5, BEFORE ANY RES* WAS CHECKED.')
          : verdict('fail', 'REFUSED — HRES* ≠ HXRES* AT THE SEAF AND RES* ≠ XRES* AT THE AUSF; NO K_SEAF WAS RELEASED.'),
    ] : [];
    out.replaceChildren(
      h('ol', { class: 'steps', role: 'list', id: 'fl-steps' }, ...steps.map(stepCard)),
      holdsTable(steps[steps.length - 1]),
      ...endBlock,
      rawData('fl-raw', 'This run as data', {
        k: SET19.k, opc: SET19.opc, rand: SET19.rand, sqn: SET19.sqn, amf: SET19.amf, supi: SUPI, snn: SNN_A, keyHandover: version.value, tamperResStar: tamper.checked,
        stepsShown: shown, outcome: done ? run.outcome : null,
        derivations: steps.flatMap((s) => s.derivations.map((d) => ({ step: s.n, label: d.label, s: toHex(d.d.s), out: toHex(d.d.out) }))),
        kseafUe: done && run.kseafUe ? toHex(run.kseafUe) : null, kseafSeaf: done && run.kseafSeaf ? toHex(run.kseafSeaf) : null,
        kamfUe: done && run.kamfUe ? toHex(run.kamfUe) : null, kamfSeaf: done && run.kamfSeaf ? toHex(run.kamfSeaf) : null,
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', run.outcome === 'authenticated' ? 'authenticated' : run.kseafSeaf ? 'refused-key-released' : 'refused');
  }
  function restartRun(): void {
    run = set19Run({ keyHandover: version.value as KeyHandover, networkSnn: SNN_A, ueSnn: SNN_A, tamperResStar: tamper.checked });
    shown = 1;
    render();
  }
  next.addEventListener('click', () => {
    shown = Math.min(shown + 1, run.steps.length);
    render();
  });
  all.addEventListener('click', () => {
    shown = run.steps.length;
    render();
  });
  restart.addEventListener('click', restartRun);
  version.addEventListener('change', restartRun);
  tamper.addEventListener('change', restartRun);
  root.replaceChildren(
    panelIntro(
      'One authentication',
      'When your phone joins a 5G network, three parties take part: your phone, the network you are visiting (the serving network), and your own operator (the home network), which alone knows your key. The home network makes a challenge; the phone answers it; the serving network checks the answer without ever seeing the key.',
      'Step through all twelve steps of TS 33.501 §6.1.3.2 with the values of MILENAGE Test Set 19. Each derived key shows the exact bytes of its input string. Watch the table: which party holds which secret, and when the serving network gets its key.',
    ),
    h('div', { class: 'callout callout-info', id: 'fl-terms' },
      h('p', {}, h('strong', {}, 'Two different AMFs, and who computes what. ')),
      h('dl', { class: 'readout' },
        h('dt', {}, 'AMF in AUTN'), h('dd', {}, 'The Authentication Management Field: 16 bits the home network puts in the challenge. For 5G its separation bit must be 1, and the ME checks it.'),
        h('dt', {}, 'AMF in the network'), h('dd', {}, 'The Access and Mobility Management Function: the serving network’s core function that receives K_AMF. The two uses of the letters are unrelated.'),
        h('dt', {}, 'USIM and ME'), h('dd', {}, 'The USIM (the SIM application) checks AUTN and returns RES, CK and IK. The ME (the rest of the phone) computes RES*, K_AUSF and K_SEAF from them (TS 33.501 step 7). K never leaves the USIM.'),
        h('dt', {}, 'Outside this run'), h('dd', {}, 'How the home network learns who the subscriber is (SUPI, sent concealed as SUCI: see Iron Letter), and the home network’s prior authorisation of the serving network. Neither is simulated here.'))),
    rfcCheck(),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The run'),
      control('fl-version', 'Where K_SEAF travels', selectWrap(version), 'V15.1.0 sent K_SEAF to the serving network with the challenge. V15.2.0 (September 2018) moved it to step 12, after the home network has checked RES*.'),
      h('div', { class: 'check-control' }, tamper, h('label', { for: 'fl-tamper' }, 'Flip one bit of RES* on its way to the SEAF')),
      h('div', { class: 'action-row stepper-controls' }, next, all, restart, progress)),
    out,
    threatModel({
      attacker: 'Here, only someone who alters RES* in transit (the checkbox).',
      access: 'The radio link between the phone and the serving network.',
      trusted: 'The home network; the links between the serving and home networks (TS 33.501 protects them separately).',
      success: 'A serving network that holds keys for an authentication that failed.',
      notShown: 'SUCI and its decryption (see Iron Letter), NAS and radio keys below K_AMF (see Air Stream), EAP-AKA′.',
    }),
  );
  render();
}
