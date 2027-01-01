import { equalBytes, toHex, utf8 } from '../aka/bytes';
import { deriveKseaf } from '../aka/kdf';
import { hmacSha256 } from '../aka/sha';
import { set19Run, SET19, SNN_A, SNN_B, SUPI } from '../aka/scenarios';
import { checkList } from './checks';
import { control, evidenceRetired, h, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';
import { hx } from './fmt';

export const NEGATIVE_CLAIM =
  'A USIM that accepts AUTN has checked that its home network made the challenge and that it is fresh. It has not checked which serving network sent it: AUTN does not depend on the serving network name, so a challenge issued for one network is accepted in another, and the mismatch surfaces only later, in RES* and K_SEAF.';

const NAMES: Record<string, string> = { [SNN_A]: 'network A', [SNN_B]: 'network B' };
/** A stand-in for key confirmation: a MAC under K_SEAF over a fixed label (Basin et al. §5.3.3's second fix; 5G itself confirms at the NAS Security Mode Command). */
const LABEL = utf8('key confirmation');

export function renderSnnPanel(root: HTMLElement): void {
  const requested = select('sn-requested', [[SNN_A, `Network A — ${SNN_A}`], [SNN_B, `Network B — ${SNN_B}`]], SNN_A);
  const believed = select('sn-believed', [[SNN_A, `Network A — ${SNN_A}`], [SNN_B, `Network B — ${SNN_B}`]], SNN_A);
  const send = h('button', { type: 'button', class: 'btn btn-primary', id: 'sn-send' }, 'Send the challenge to the phone');
  const cont = h('button', { type: 'button', class: 'btn btn-ghost', id: 'sn-continue' }, 'Let the run continue');
  const out = h('div', { id: 'sn-out', 'aria-live': 'polite' });
  const later = h('div', { id: 'sn-later', 'aria-live': 'polite' });

  let shownFor = '';
  function render(): void {
    later.replaceChildren();
    const net = requested.value, ue = believed.value;
    shownFor = `${net}|${ue}`;
    const forA = set19Run({ keyHandover: 'v15.2.0', networkSnn: SNN_A, ueSnn: ue, stopAfterUe: true });
    const forB = set19Run({ keyHandover: 'v15.2.0', networkSnn: SNN_B, ueSnn: ue, stopAfterUe: true });
    const run = net === SNN_A ? forA : forB;
    const sameAutn = equalBytes(forA.heAv.autn, forB.heAv.autn);
    const ueChecks = run.steps.find((s) => s.n === 7)!.checks;
    const accepted = run.outcome === 'ue-accepted' && ueChecks.every((c) => c.ok && c.enforced);
    const mismatch = net !== ue;
    out.replaceChildren(
      h('h3', {}, 'The same RAND and SQN, issued for each network'),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'AUTN and XRES* for each network', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'sn-table' },
          h('caption', { class: 'sr-caption' }, 'What the home network issues for network A and for network B'),
          h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Issued for'), h('th', { scope: 'col' }, 'AUTN (goes to the phone)'), h('th', { scope: 'col' }, 'XRES* (kept by the home network)'))),
          h('tbody', {},
            h('tr', { 'data-network': 'A' }, h('th', { scope: 'row' }, 'Network A'), h('td', {}, h('code', {}, hx(forA.heAv.autn))), h('td', {}, h('code', {}, hx(forA.heAv.xresStar)))),
            h('tr', { 'data-network': 'B' }, h('th', { scope: 'row' }, 'Network B'), h('td', {}, h('code', {}, hx(forB.heAv.autn))), h('td', {}, h('code', {}, hx(forB.heAv.xresStar))))))),
      h('p', { id: 'sn-same' }, sameAutn ? '✓ AUTN is byte for byte the same for both networks: nothing in it names the serving network. XRES* differs.' : '✕ AUTN differs between the networks.'),
      h('h3', {}, `The phone, believing it is in ${NAMES[ue]}, receives the challenge issued for ${NAMES[net]}`),
      checkList('sn-checks', ueChecks, 'The checks the USIM and the ME make'),
      accepted
        ? mismatch
          ? verdict('alarm', `AUTN ACCEPTED — AND ISSUED FOR ANOTHER SERVING NETWORK (${NAMES[net].toUpperCase()}, NOT ${NAMES[ue].toUpperCase()}).`)
          : verdict('pass', `AUTN ACCEPTED — ISSUED FOR ${NAMES[ue].toUpperCase()}, THE NETWORK THE PHONE IS IN.`)
        : verdict('fail', 'AUTN REFUSED.'),
      accepted && mismatch ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What accepting AUTN does NOT establish'), h('p', {}, NEGATIVE_CLAIM)) : '',
      h('dl', { class: 'readout' },
        h('dt', {}, `RES* the phone computes (${NAMES[ue]})`), h('dd', {}, h('code', { 'data-field': 'res-star' }, run.me ? hx(run.me.resStar) : 'none')),
        h('dt', {}, `K_SEAF the phone derives (${NAMES[ue]})`), h('dd', {}, h('code', { 'data-field': 'kseaf-ue' }, run.me ? hx(run.me.kseaf) : 'none'))),
      h('div', { class: 'action-row' }, cont),
      later,
      rawData('sn-raw', 'The challenge and the phone’s view as data', {
        k: SET19.k, opc: SET19.opc, rand: SET19.rand, sqn: SET19.sqn, amf: SET19.amf, supi: SUPI, requestedBy: net, phoneBelieves: ue,
        autnForA: toHex(forA.heAv.autn), autnForB: toHex(forB.heAv.autn), xresStarForA: toHex(forA.heAv.xresStar), xresStarForB: toHex(forB.heAv.xresStar),
        resStar: run.me ? toHex(run.me.resStar) : null, kseafUe: run.me ? toHex(run.me.kseaf) : null,
      }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', accepted ? (mismatch ? 'accepted-other-network' : 'accepted') : 'refused');
  }

  function continueRun(): void {
    const net = requested.value, ue = believed.value;
    const full = set19Run({ keyHandover: 'v15.2.0', networkSnn: net, ueSnn: ue });
    const responseOk = full.outcome === 'authenticated';
    const rows = [...full.steps.find((s) => s.n === 9)!.checks, ...full.steps.find((s) => s.n === 11)!.checks];
    // The key comparison is computed only as what it is: a stand-in made after a verified response,
    // or, after a rejected run, a hypothetical diagnostic for a message that is never sent.
    const seafKey = deriveKseaf(full.heAv.kausf, net).out; // the K_SEAF the AUSF holds for the requesting network
    const confirmSent = hmacSha256(seafKey, LABEL);
    const keysAgree = full.me ? equalBytes(hmacSha256(full.me.kseaf, LABEL), confirmSent) : false;
    const keyBlock = responseOk
      ? checkList('sn-key-checks', [{ key: 'key-confirmation', ok: keysAgree, enforced: true, text: keysAgree ? 'Key check (stand-in, after the response was verified): the network’s MAC under its K_SEAF verifies under the phone’s K_SEAF' : 'Key check (stand-in): the network’s MAC under its K_SEAF fails under the phone’s K_SEAF' }], 'The stand-in key check')
      : h('p', { class: 'callout callout-caveat', id: 'sn-hypothetical', 'data-hypothetical': 'true' },
          h('strong', {}, 'Hypothetical diagnostic, not a message. '),
          `The run was already rejected at the SEAF, so no key-confirmation message is sent. Had one been computed, a MAC under the network’s K_SEAF would ${keysAgree ? 'verify' : 'fail'} under the phone’s K_SEAF: the two keys ${keysAgree ? 'agree' : 'differ'}.`);
    const ok = responseOk && keysAgree;
    later.replaceChildren(
      h('h3', {}, 'Later in the run'),
      checkList('sn-later-checks', rows, 'The checks after the phone answers'),
      ok ? verdict('pass', 'AKA RESPONSE VERIFIED — RES* MATCHED AT THE SEAF AND THE AUSF, SO THE NETWORK NAMES AGREED. NAS KEY CONFIRMATION IS NOT MODELLED.') : verdict('fail', 'REFUSED AT THE SEAF — THE PHONE’S RES* WAS COMPUTED UNDER ANOTHER NETWORK’S NAME. THE RUN ENDS HERE: NO LATER PROTECTED MESSAGE IS SENT.'),
      keyBlock,
      h('p', { class: 'help' }, 'The key check is a stand-in: an HMAC-SHA-256 under K_SEAF over a fixed label, in the spirit of Basin et al.’s second fix. In 5G the phone’s assurance about the serving network is implicit: TS 33.501 says it comes from the successful use of the keys afterwards, first in the NAS Security Mode Command, protected with keys below K_AMF. This lab does not derive NAS keys, so it shows response verification, not key confirmation.'),
    );
    later.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'response-verified' : 'refused-later');
  }
  send.addEventListener('click', render);
  // A changed choice retires the old result; re-selecting the same value does not.
  for (const sel of [requested, believed]) sel.addEventListener('change', () => {
    if (`${requested.value}|${believed.value}` === shownFor) return;
    shownFor = '';
    later.replaceChildren();
    out.replaceChildren(evidenceRetired('The networks changed, so the result above no longer applies. Send the challenge again.'));
  });
  cont.addEventListener('click', continueRun);
  root.replaceChildren(
    panelIntro(
      'The serving network name',
      'When the phone accepts a challenge it learns two things: its own operator made it, and it has not been used before. It does not learn which network is asking. The network’s name enters only the phone’s answer (RES*) and the key it derives (K_SEAF) — which are checked later, by someone else.',
      'Choose which network asked the home network for the challenge and which network the phone believes it is in. The first table is computed twice, once for each network. Then send the challenge, and let the run continue.',
    ),
    h('fieldset', { class: 'controls' }, h('legend', {}, 'Two networks'),
      control('sn-requested', 'The challenge was requested by', selectWrap(requested)),
      control('sn-believed', 'The phone believes it is in', selectWrap(believed), 'A fake base station can broadcast any network’s identity.'),
      h('div', { class: 'action-row' }, send)),
    out,
    threatModel({
      attacker: 'A fake base station that relays a challenge requested through another serving network.',
      access: 'The radio link, and a serving network willing to request vectors (a roaming partner, or a compromised one).',
      trusted: 'The home network, MILENAGE and the USIM — all working as specified.',
      success: 'The phone accepts a challenge that was not issued for the network it believes it is talking to.',
      notShown: 'A fix. Basin et al. propose the serving network name inside the MAC, or a key-confirmation message from the serving network; neither is in TS 33.501, and this lab builds neither.',
    }),
  );
  render();
}
