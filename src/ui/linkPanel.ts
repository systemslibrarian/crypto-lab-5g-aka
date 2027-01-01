import { LINK_BITS } from '../aka/resync';
import { activityScenario, linkScenario } from '../aka/scenarios';
import type { FailureFormat } from '../aka/usim';
import { control, evidenceRetired, h, panelIntro, rawData, select, selectWrap, threatModel, toneChip, verdict } from './dom';
import { bitStrip, spaced } from './fmt';

const FORMATS: [FailureFormat, string][] = [
  ['rel15', 'Release 15 formats: MAC failure or synchronisation failure, AUTS only with the second'],
  ['merged', 'One failure message for both causes, always with AUTS (Arapinis et al.’s proposed fix, modelled here)'],
  ['merged-f5ss', 'One failure message, AUTS concealed with f5** (the lab’s own instantiation of TS 33.102 Annex J, which is informative)'],
];

export function renderLinkPanel(root: HTMLElement): void {
  const format = select('lk-format', FORMATS, 'rel15');
  const calls = select('lk-calls', ['0', '1', '3', '10', '40'].map((n) => [n, `${n} authentication${n === '1' ? '' : 's'}`]), '3');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'lk-run' }, 'Replay the captured challenge to five phones');
  const out = h('div', { id: 'lk-out', 'aria-live': 'polite' });
  const acCalls = select('ac-calls', ['0', '5', '17', '42'].map((n) => [n, `${n} authentications`]), '17');
  const acRun = h('button', { type: 'button', class: 'btn btn-primary', id: 'ac-run' }, 'Run the counter attack');
  const acOut = h('div', { id: 'ac-out', 'aria-live': 'polite' });

  let shownFor = '';
  let acShownFor = '';
  function render(): void {
    shownFor = `${format.value}|${calls.value}`;
    const s = linkScenario(format.value as FailureFormat, Number(calls.value));
    const conc0 = s.first.auts ? s.first.auts.slice(0, 12) : null;
    const linkedNames = s.rows.filter((r) => r.linked).map((r) => r.phone);
    const adaLinked = s.rows[0].linked;
    const bySame = s.rows[0].auts !== null && s.rows[0].auts === s.first.auts;
    out.replaceChildren(
      h('p', {}, 'The captured challenge: RAND ', h('code', {}, spaced(s.captured.rand)), ', AUTN ', h('code', {}, spaced(s.captured.autn)), '.'),
      h('p', {}, 'Time 1, Ada refuses it: ', h('strong', { 'data-field': 'first-cause' }, s.first.cause), conc0 ? ', Conc⁰ = ' : '', conc0 ? h('code', { 'data-field': 'conc0' }, conc0) : null, '.'),
      h('p', {}, `Between time 1 and time 2 Ada made ${s.calls} authentication${s.calls === 1 ? '' : 's'} elsewhere. Time 2: the same challenge, replayed to five phones of the same operator.`),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Each phone’s refusal', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'lk-table' },
          h('caption', { class: 'sr-caption' }, 'What each phone sends back, and the XOR of its concealed SQN with Conc⁰'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Phone'), h('th', { scope: 'col' }, 'Cause on the air'), h('th', { scope: 'col' }, 'Conc (first 6 bytes of AUTS)'), h('th', { scope: 'col' }, 'Conc ⊕ Conc⁰'), h('th', { scope: 'col' }, 'The attacker says'))),
          h('tbody', {}, ...s.rows.map((r) => h('tr', { 'data-phone': r.phone, 'data-linked': String(r.linked) },
            h('th', { scope: 'row' }, r.phone + (r.isTarget ? ' (the target)' : '')),
            h('td', {}, r.cause),
            h('td', {}, r.conc ? h('code', {}, r.conc) : 'no AUTS'),
            r.xorBits === null ? h('td', {}, '—') : h('td', {}, bitStrip(BigInt(`0x${r.conc}`) ^ BigInt(`0x${conc0}`), `${r.phone}’s XOR`), h('span', { class: 'row-note' }, `${r.xorBits} significant bits`)),
            h('td', {}, toneChip(r.linked ? 'alarm' : 'ok', r.linked ? 'this is Ada' : 'not Ada', `lk-${r.phone}`)))))),
      ),
      h('p', { class: 'help' }, `The attacker’s rule: a visible synchronisation failure, or an XOR shorter than ${LINK_BITS} bits, means Ada.`),
      h('p', { class: 'callout callout-caveat', id: 'lk-scope' }, h('strong', {}, 'Bounded to this model. '), 'Five simulated phones, one captured challenge and the counter steps you chose. The result says what this model shows for each format. It does not say which refusal format or concealment any live network or operator uses today, and a measured link here is not a measured advantage against a real network.'),
      adaLinked
        ? verdict('alarm', s.format === 'rel15' ? 'ADA LINKED — BY THE FAILURE CAUSE ALONE.' : bySame ? 'ADA LINKED — HER AUTS REPEATED EXACTLY: SQN_MS HAD NOT CHANGED.' : `ADA LINKED — HER TWO CONCEALED SQNs XOR TO A ${s.rows[0].xorBits}-BIT NUMBER; EVERY OTHER PHONE’S FILLS ~48 BITS.`)
        : linkedNames.length === 0 ? verdict('pass', 'NOBODY LINKED IN THIS MODEL — THE MASK CHANGED WITH SQN_MS, SO ADA’S XOR LOOKS LIKE EVERYONE ELSE’S. THIS IS THE LAB’S OWN f5** FOR THE INFORMATIVE ANNEX J, NOT A DEPLOYED FIX.') : verdict('fail', `A WRONG PHONE LINKED: ${linkedNames.join(', ')}.`),
      rawData('lk-raw', 'The five phones’ keys and refusals as data', s),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', adaLinked ? 'linked' : linkedNames.length === 0 ? 'unlinked' : 'wrong');
  }

  function renderActivity(): void {
    acShownFor = acCalls.value;
    const a = activityScenario(Number(acCalls.value));
    const ok = a.callsInferred === a.calls;
    acOut.replaceChildren(
      h('p', {}, `The attacker fetched ${a.fetchedCount} fresh challenges for Ada (R0 to R64), injected R0, R1, R2, R4, … R32 one by one and, after each, replayed R0. Seven AUTS tokens; six differences δᵢ = c* ⊕ cᵢ.`),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Algorithm 1, bit by bit', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'ac-table' },
          h('caption', { class: 'sr-caption' }, 'Each δᵢ in SEQ units, its bits i and i + 1, and the bit of X it gives'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'i'), h('th', { scope: 'col' }, 'δᵢ = X ⊕ (X + 2ⁱ)'), h('th', { scope: 'col' }, 'bit i (always 1)'), h('th', { scope: 'col' }, 'bit i + 1 = bit i of X'))),
          h('tbody', {}, ...a.deltas.map((d, i) => h('tr', { 'data-i': i }, h('th', { scope: 'row' }, String(i)), h('td', {}, h('code', {}, BigInt(d).toString(2))), h('td', {}, String((BigInt(d) >> BigInt(i)) & 1n)), h('td', {}, String(a.inferredBits[i]))))))),
      h('p', {}, 'The six low bits of X (the SEQ of R0), as inferred: ', h('code', { 'data-field': 'inferred' }, BigInt(a.inferredLow).toString(2).padStart(6, '0')), '; the true value: ', h('code', { 'data-field': 'truth' }, (BigInt(a.x) & 63n).toString(2).padStart(6, '0')), '.'),
      h('p', {}, `Ada then made ${a.calls} authentications away from the attacker. One more replay of R0 gives δ = c* ⊕ c = X ⊕ (X + 32 + calls); with X’s low bits known, calls modulo 64 = `, h('strong', { 'data-field': 'calls-inferred' }, String(a.callsInferred)), '.'),
      ok ? verdict('alarm', `ACTIVITY LEAKED — ADA MADE ${a.callsInferred} AUTHENTICATIONS WHILE OUT OF RANGE, READ FROM EIGHT REPLAYS OF ONE CHALLENGE.`) : verdict('fail', 'THE INFERENCE DISAGREES WITH THE TRUTH.'),
      rawData('ac-raw', 'The counter attack as data', a),
    );
    acOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'activity-leaked' : 'mismatch');
  }

  run.addEventListener('click', render);
  acRun.addEventListener('click', renderActivity);
  // A changed choice retires the old result; re-selecting the same value does not.
  for (const sel of [format, calls]) sel.addEventListener('change', () => {
    if (!shownFor || `${format.value}|${calls.value}` === shownFor) return;
    shownFor = '';
    out.replaceChildren(evidenceRetired('The format or the number of calls changed, so the table above no longer applies. Replay again.'));
  });
  acCalls.addEventListener('change', () => {
    if (!acShownFor || acCalls.value === acShownFor) return;
    acShownFor = '';
    acOut.replaceChildren(evidenceRetired('The number of calls changed. Run the counter attack again.'));
  });
  root.replaceChildren(
    panelIntro(
      'Linked by a failure',
      'A phone that refuses a replayed challenge answers over the air, and anyone nearby can listen. In Release 15 the answer even says why: a wrong MAC (this is not my key) or a stale sequence number (this was mine). Merging the two answers hides the reason — but the synchronisation token inside still hides the SIM’s counter with a mask that depends only on the challenge.',
      'Replay one captured challenge of Ada’s to Ada and to four other phones, each with its own key, under three formats. Then run Borgaonkar et al.’s counter attack and read how many calls Ada made while she was away.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The replay'),
      control('lk-format', 'What a refusal carries', selectWrap(format)),
      control('lk-calls', 'Ada’s authentications between the two replays', selectWrap(calls)),
      h('div', { class: 'action-row' }, run)),
    out,
    h('h3', {}, 'How many calls did Ada make? (Algorithm 1)'),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The counter attack, Rel-15 AUTS'),
      control('ac-calls', 'Ada’s authentications while away', selectWrap(acCalls)),
      h('div', { class: 'action-row' }, acRun)),
    acOut,
    threatModel({
      attacker: 'A fake base station that captured one of Ada’s challenges (and, for the counter attack, can request fresh ones with any of her identities).',
      access: 'Replays on the radio link; what each refusal carries.',
      trusted: 'MILENAGE, the USIM’s checks and the home network, all as specified.',
      success: 'Recognising Ada again; learning how many authentications she made.',
      notShown: 'Whether real operators increment SQN by one per authentication (Borgaonkar et al. report that the ones they tested did) or ship f5**; the f5** here is the lab’s own instantiation.',
    }),
  );
}
