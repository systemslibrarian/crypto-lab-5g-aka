import { fromHex } from '../aka/bytes';
import { SqnLab, type SqnEvent } from '../aka/scenarios';
import { ARRAY_SIZE, splitSqn } from '../aka/sqn';
import { checkList } from './checks';
import { control, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { spaced } from './fmt';

const VERDICT: Record<SqnEvent['result'], { state: 'pass' | 'fail' | 'alarm'; text: (e: SqnEvent) => string }> = {
  accepted: { state: 'pass', text: (e) => `ACCEPTED — vector ${e.vector} is fresh; the USIM returns RES and records its SEQ.` },
  'mac-failure': { state: 'pass', text: () => 'REFUSED: MAC FAILURE — the altered challenge fails f1; the USIM sends only the cause.' },
  'synch-failure': { state: 'pass', text: (e) => `REFUSED: SYNCHRONISATION FAILURE (${e.rule === 'delta' ? 'beyond Δ' : e.rule === 'age' ? 'older than the age limit' : 'not fresh'}) — the USIM sends AUTS.` },
  jumped: { state: 'alarm', text: () => 'THE HOME COUNTER JUMPED PAST Δ — its next vectors will be refused until it resynchronises.' },
  'in-range-no-reset': { state: 'pass', text: (e) => `ALREADY IN RANGE — NO RESET: the home counter’s next SQN will be accepted, so SEQ_HE stays ${e.seqHeAfter} and MAC-S is not needed. Old vectors are retired.` },
  resynchronised: { state: 'pass', text: (e) => `OUT OF RANGE — VERIFIED RESET: MAC-S verified, and SEQ_HE now continues from the USIM’s SQN_MS (SEQ ${e.seqHeAfter}). Old vectors are retired.` },
  'resync-refused': { state: 'fail', text: (e) => `AUTS REFUSED — out of range and MAC-S does not verify: nothing is reset, SEQ_HE stays ${e.seqHeAfter}.` },
  'nothing-to-do': { state: 'fail', text: (e) => `NOTHING DONE — ${e.text}` },
};

export function renderSqnPanel(root: HTMLElement): void {
  const age = h('input', { type: 'checkbox', id: 'sq-age' }) as HTMLInputElement;
  let lab = new SqnLab(null);
  const vecSel = select('sq-vector', [], '');
  const issueA = h('button', { type: 'button', class: 'btn btn-primary', id: 'sq-issue-a' }, 'Issue a vector for network A');
  const issueB = h('button', { type: 'button', class: 'btn btn-primary', id: 'sq-issue-b' }, 'Issue a vector for network B');
  const deliver = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-deliver' }, 'Deliver it to the phone');
  const corrupt = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-corrupt' }, 'Deliver it with one MAC bit flipped');
  const replay = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-replay' }, 'Replay the last accepted vector');
  const jump = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-jump' }, 'Home counter jumps past Δ');
  const resync = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-resync' }, 'Resynchronise from the last AUTS');
  const forged = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-resync-forged' }, 'Resynchronise with a forged AUTS (one MAC-S bit flipped)');
  const reset = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sq-reset' }, 'Start again');
  const out = h('div', { id: 'sq-out', 'aria-live': 'polite' });

  function render(last: SqnEvent | null): void {
    const unused = lab.issued.filter((v) => !v.used);
    const keep = vecSel.value;
    vecSel.replaceChildren(...unused.map((v) => h('option', { value: String(v.id) }, `Vector ${v.id} — network ${v.network}, SEQ ${splitSqn(fromHex(v.sqn)).seq}`)));
    if (unused.some((v) => String(v.id) === keep)) vecSel.value = keep;
    else if (unused.length) vecSel.value = String(unused[0].id);
    for (const b of [deliver, corrupt]) b.toggleAttribute('disabled', unused.length === 0);
    const top = lab.usim.sqn.highest();
    out.replaceChildren(
      last ? h('div', { class: 'event-now' },
        h('p', {}, h('strong', {}, `Event ${last.n}. `), last.text),
        last.checks.length ? checkList('sq-checks', last.checks, 'The checks of the last event') : null,
        verdict(VERDICT[last.result].state, VERDICT[last.result].text(last)),
        last.auts ? h('p', {}, 'AUTS = Conc(SQN_MS) ‖ MAC-S: ', h('code', { 'data-field': 'auts' }, spaced(last.auts))) : null,
      ) : h('p', { class: 'help' }, 'Issue a vector to begin. The home network’s counter starts at 0 (TS 33.102 C.3.2).'),
      h('h3', {}, 'The USIM’s array'),
      h('p', { class: 'help' }, `One slot per IND value (0 to 31). Network A’s vectors carry IND 0, network B’s IND 1. Highest accepted SEQ: ${top}. Home counter SEQ_HE: ${lab.home.seqHe}.${lab.ageLimit !== null ? ` Age limit L = ${lab.ageLimit}.` : ''}`),
      h('ol', { class: 'sqn-array', role: 'list', id: 'sq-array', 'aria-label': 'SEQ_MS for each IND' },
        ...Array.from({ length: ARRAY_SIZE }, (_, i) => h('li', { class: lab.usim.sqn.seqMs[i] > 0n ? 'slot slot-used' : 'slot', 'data-ind': i }, h('span', { class: 'slot-ind' }, `IND ${i}`), h('span', { class: 'slot-seq' }, String(lab.usim.sqn.seqMs[i]))))),
      lab.events.length ? h('details', { class: 'disclosure', id: 'sq-log' }, h('summary', {}, `Every event so far (${lab.events.length})`),
        h('ol', { class: 'plain-list', role: 'list' }, ...lab.events.map((e) => h('li', {}, `${e.n}. ${e.text}`)))) : '',
      rawData('sq-raw', 'The array, the vectors and the events as data', lab.snapshot()),
    );
    const v = out.querySelector('.verdict');
    if (v && last) v.setAttribute('data-verdict', last.result);
  }
  const selected = (): number => Number(vecSel.value);
  issueA.addEventListener('click', () => { lab.issue('A'); render(lab.events.at(-1) ?? null); });
  issueB.addEventListener('click', () => { lab.issue('B'); render(lab.events.at(-1) ?? null); });
  deliver.addEventListener('click', () => render(lab.deliver(selected())));
  corrupt.addEventListener('click', () => render(lab.corrupt(selected())));
  replay.addEventListener('click', () => render(lab.replay()));
  jump.addEventListener('click', () => render(lab.jump()));
  resync.addEventListener('click', () => render(lab.resync()));
  forged.addEventListener('click', () => render(lab.resync(true)));
  const restart = (): void => {
    lab = new SqnLab(age.checked ? 3n : null);
    render(null);
  };
  reset.addEventListener('click', restart);
  age.addEventListener('change', restart);
  root.replaceChildren(
    panelIntro(
      'Sequence numbers',
      'A challenge must be used once. Every challenge the home network makes carries a sequence number, SQN, and the SIM remembers the values it has accepted. A replayed challenge, or one the SIM thinks is too old, is refused — and the SIM tells the home network where its counter really is, so the two can get back in step.',
      'Issue challenges for two serving networks and use them in any order; replay one; flip a MAC bit; make the home counter jump; then resynchronise. The SIM here keeps the 32-slot array of TS 33.102 Annex C, refuses jumps above Δ = 2^28, and (optionally) anything more than L = 3 below its highest value.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'The home network and the phone'),
      h('div', { class: 'action-row' }, issueA, issueB),
      control('sq-vector', 'An issued, unused vector', selectWrap(vecSel)),
      h('div', { class: 'action-row' }, deliver, corrupt),
      h('div', { class: 'action-row' }, replay, jump, resync, forged, reset),
      h('div', { class: 'check-control' }, age, h('label', { for: 'sq-age' }, 'Apply an age limit L = 3 (starts again)'))),
    out,
    h('p', { class: 'callout callout-info', id: 'sq-profile' },
      h('strong', {}, 'The modelled profile. '),
      'This is TS 33.102 Annex C’s profile 2 (C.3.2: no time-based SEQ, a = 32, Δ = 2^28, an optional age limit), one choice among those an operator may make. Resynchronisation follows §6.3.5’s two branches. If the home counter’s next SQN would already be accepted, nothing is reset and MAC-S is not needed. Otherwise MAC-S must verify before SEQ_HE is reset, and a refused AUTS changes nothing. The home network sees only SQN_MS, so the lab’s in-range test is “above SEQ_MS and within Δ”. After either branch the serving network deletes its unused vectors.'),
    threatModel({
      attacker: 'Whoever replays a recorded challenge, or alters one.',
      access: 'The radio link.',
      trusted: 'The key K, MILENAGE, and the home network’s counter (until it jumps).',
      success: 'A challenge accepted twice, or an altered one accepted at all.',
      notShown: 'What the refusal itself reveals: exhibit 05.',
    }),
  );
  render(null);
}
