/**
 * The USIM (3GPP TS 33.102 V19.1.0 §6.3.3; TS 33.501 step 7). It receives RAND
 * and AUTN and holds K, OPc and its SQN array — nothing else. It returns RES, CK
 * and IK when it accepts, and a failure (with AUTS for a synchronisation failure)
 * when it does not. It never sees the serving network name.
 */
import { equalBytes, xor, type Bytes } from './bytes';
import { row, type CheckRow } from './checks';
import { milenage, type Subscriber } from './milenage';
import { buildAuts, type Concealment } from './resync';
import type { UsimSqnArray } from './sqn';

export interface Usim {
  readonly sub: Subscriber;
  readonly sqn: UsimSqnArray;
}

/** How a refusal goes back over the air (see exhibit 05). */
export type FailureFormat = 'rel15' | 'merged' | 'merged-f5ss';

export type UsimOutcome =
  | { readonly kind: 'accepted'; readonly sqn: Bytes; readonly res: Bytes; readonly ck: Bytes; readonly ik: Bytes; readonly checks: CheckRow[] }
  | { readonly kind: 'mac-failure'; readonly checks: CheckRow[]; readonly auts: Bytes | null }
  | { readonly kind: 'synch-failure'; readonly reason: string; readonly rule: string; readonly auts: Bytes; readonly checks: CheckRow[] };

export interface ParsedAutn {
  readonly sqnXorAk: Bytes;
  readonly amf: Bytes;
  readonly mac: Bytes;
}
export function parseAutn(autn: Uint8Array): ParsedAutn {
  if (autn.length !== 16) throw new RangeError('AUTN is 16 bytes: SQN ⊕ AK (6), AMF (2), MAC (8).');
  return { sqnXorAk: autn.slice(0, 6), amf: autn.slice(6, 8), mac: autn.slice(8, 16) };
}

/**
 * Run the USIM on (RAND, AUTN). With `commit` the accepted SQN is recorded.
 * `format` only changes what a refusal carries: 'rel15' sends AUTS only with a
 * synchronisation failure; the two merged formats send an AUTS with every failure,
 * concealed with f5* or with the lab's f5**.
 */
export function usimAuthenticate(usim: Usim, rand: Uint8Array, autn: Uint8Array, format: FailureFormat = 'rel15', commit = true): UsimOutcome {
  const { sqnXorAk, amf, mac } = parseAutn(autn);
  const { k, opc } = usim.sub;
  const ak = milenage(k, opc, rand, new Uint8Array(6), new Uint8Array(2)).f5; // f5 reads only K, OPc, RAND
  const sqn = xor(sqnXorAk, ak);
  const m = milenage(k, opc, rand, sqn, amf);
  const concealment: Concealment = format === 'merged-f5ss' ? 'f5starstar' : 'f5star';
  const checks: CheckRow[] = [];
  const macOk = equalBytes(m.f1, mac);
  checks.push(row('mac', macOk, macOk ? 'XMAC = f1_K(SQN ‖ RAND ‖ AMF) equals the MAC in AUTN: the home network made this challenge' : 'XMAC ≠ MAC: this challenge was not made with this USIM’s key'));
  if (!macOk) {
    const auts = format === 'rel15' ? null : buildAuts(usim.sub, rand, usim.sqn.sqnMs(), concealment).auts;
    return { kind: 'mac-failure', checks, auts };
  }
  const verdict = usim.sqn.judge(sqn);
  checks.push(row('sqn', verdict.ok, verdict.ok ? `SQN is fresh: SEQ ${verdict.seq} > SEQ_MS(${verdict.ind}) and within Δ of the highest accepted value` : verdict.reason));
  if (!verdict.ok) {
    const auts = buildAuts(usim.sub, rand, usim.sqn.sqnMs(), concealment).auts;
    return { kind: 'synch-failure', reason: verdict.reason, rule: verdict.rule, auts, checks };
  }
  if (commit) usim.sqn.accept(sqn);
  return { kind: 'accepted', sqn, res: m.f2, ck: m.f3, ik: m.f4, checks };
}

/** What a refusal looks like to anyone listening on the radio. */
export interface AirFailure {
  readonly cause: 'synch-failure' | 'mac-failure' | 'auth-failure';
  readonly auts: Bytes | null;
}
export function overTheAir(outcome: UsimOutcome, format: FailureFormat): AirFailure | null {
  if (outcome.kind === 'accepted') return null;
  if (format === 'rel15') return { cause: outcome.kind, auts: outcome.kind === 'synch-failure' ? outcome.auts : null };
  return { cause: 'auth-failure', auts: outcome.auts };
}
