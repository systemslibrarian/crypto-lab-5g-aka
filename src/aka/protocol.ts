/**
 * 5G AKA (3GPP TS 33.501 V15.20.0 §6.1.3.2, steps 1–12) between
 *   the UE          — the USIM (src/aka/usim.ts) and the ME,
 *   the serving network — the SEAF (with the AMF),
 *   the home network   — the AUSF and the UDM/ARPF.
 *
 * Each party is a function that receives only the messages the specification
 * gives it. `keyHandover` selects where K_SEAF travels: in step 5 with the
 * challenge (V15.1.0, June 2018) or in step 12 after the AUSF has compared RES*
 * with XRES* (V15.2.0, September 2018, and every later version).
 *
 * [extension] point — an AuthMethod slot would let EAP-AKA′ (§6.1.3.1) run here;
 * not built.
 */
import { concat, equalBytes, toHex, xor, type Bytes } from './bytes';
import { row, type CheckRow } from './checks';
import { deriveHresStar, deriveKamf, deriveKausf, deriveKseaf, deriveResStar, type Derivation } from './kdf';
import { milenage, type Subscriber } from './milenage';
import { parseAutn, usimAuthenticate, type Usim, type UsimOutcome } from './usim';

export type KeyHandover = 'v15.1.0' | 'v15.2.0';
export const ABBA = Uint8Array.of(0x00, 0x00); // A.7.1: the SEAF sets ABBA to 0x0000

/** UDM/ARPF, step 1: the 5G home-environment authentication vector. */
export interface HeAv {
  readonly rand: Bytes;
  readonly autn: Bytes;
  readonly xresStar: Bytes;
  readonly kausf: Bytes;
  readonly sqn: Bytes;
  readonly ak: Bytes;
  readonly xres: Bytes;
  readonly ck: Bytes;
  readonly ik: Bytes;
  readonly mac: Bytes;
  readonly dKausf: Derivation;
  readonly dXresStar: Derivation;
}

export function arpfMakeHeAv(sub: Subscriber, rand: Uint8Array, sqn: Uint8Array, amf: Uint8Array, snn: string): HeAv {
  const m = milenage(sub.k, sub.opc, rand, sqn, amf);
  const sqnXorAk = xor(sqn, m.f5);
  const autn = concat(sqnXorAk, amf, m.f1);
  const dKausf = deriveKausf(m.f3, m.f4, snn, sqnXorAk);
  const dXresStar = deriveResStar(m.f3, m.f4, snn, rand, m.f2);
  return { rand: Uint8Array.from(rand), autn, xresStar: dXresStar.out, kausf: dKausf.out, sqn: Uint8Array.from(sqn), ak: m.f5, xres: m.f2, ck: m.f3, ik: m.f4, mac: m.f1, dKausf, dXresStar };
}

/** AUSF, step 4: HXRES* and K_SEAF from the HE AV. */
export function ausfMakeSeAv(heAv: HeAv, snn: string): { hxresStar: Bytes; kseaf: Bytes; dHxres: Derivation; dKseaf: Derivation } {
  const dHxres = deriveHresStar(heAv.rand, heAv.xresStar);
  const dKseaf = deriveKseaf(heAv.kausf, snn);
  return { hxresStar: dHxres.out, kseaf: dKseaf.out, dHxres, dKseaf };
}

/** The AMF separation bit (TS 33.501 step 7): bit 0 of AMF, its most significant bit. */
export const separationBit = (amf: Uint8Array): boolean => (amf[0] & 0x80) !== 0;

export interface MeKeys {
  readonly resStar: Bytes;
  readonly kausf: Bytes;
  readonly kseaf: Bytes;
  readonly dResStar: Derivation;
  readonly dKausf: Derivation;
  readonly dKseaf: Derivation;
}
/** ME, step 7: RES*, K_AUSF and K_SEAF under the serving network name the UE believes in. */
export function meDerive(rand: Uint8Array, autn: Uint8Array, res: Uint8Array, ck: Uint8Array, ik: Uint8Array, snn: string): MeKeys {
  const { sqnXorAk } = parseAutn(autn);
  const dResStar = deriveResStar(ck, ik, snn, rand, res);
  const dKausf = deriveKausf(ck, ik, snn, sqnXorAk);
  const dKseaf = deriveKseaf(dKausf.out, snn);
  return { resStar: dResStar.out, kausf: dKausf.out, kseaf: dKseaf.out, dResStar, dKausf, dKseaf };
}

export type Party = 'ue' | 'seaf' | 'ausf' | 'udm';
export const PARTY_NAMES: Record<Party, string> = { ue: 'UE (USIM + ME)', seaf: 'SEAF (serving network)', ausf: 'AUSF (home network)', udm: 'UDM/ARPF (home network)' };
/** The secrets tracked in the "who holds what" table. */
export const ITEMS = ['K', 'CK ‖ IK', 'XRES*', 'HXRES*', 'K_AUSF', 'K_SEAF', 'SUPI', 'K_AMF'] as const;
export type Item = (typeof ITEMS)[number];

export interface Step {
  readonly n: number;
  readonly actor: Party;
  readonly title: string;
  /** Labelled values this step computes or sends, as hex or text. */
  readonly values: readonly { readonly label: string; readonly value: string }[];
  readonly derivations: readonly { readonly label: string; readonly clause: string; readonly d: Derivation }[];
  readonly checks: readonly CheckRow[];
  /** Who holds which tracked item once this step is done. */
  readonly holds: Readonly<Record<Party, readonly Item[]>>;
}

export interface AkaInput {
  readonly sub: Subscriber;
  readonly usim: Usim;
  readonly supi: string;
  readonly rand: Uint8Array;
  readonly sqn: Uint8Array;
  readonly amf: Uint8Array;
  /** The serving network that asked the home network for the vector. */
  readonly networkSnn: string;
  /** The serving network the UE believes it is attached to. */
  readonly ueSnn: string;
  readonly keyHandover: KeyHandover;
  /** Flip the last bit of RES* on its way from the UE to the SEAF (step 8). */
  readonly tamperResStar?: boolean;
  /** Stop after the UE's step 7 (the §4.1d fixture shows the UE's view alone). */
  readonly stopAfterUe?: boolean;
}

export interface AkaRun {
  readonly steps: readonly Step[];
  readonly heAv: HeAv;
  readonly usim: UsimOutcome;
  readonly me: MeKeys | null;
  readonly separationOk: boolean;
  readonly seafAccepts: boolean | null;
  readonly ausfAccepts: boolean | null;
  /** K_SEAF as each side holds it at the end (null when it never got one). */
  readonly kseafUe: Bytes | null;
  readonly kseafSeaf: Bytes | null;
  readonly kamfUe: Bytes | null;
  readonly kamfSeaf: Bytes | null;
  readonly dKamf: Derivation | null;
  readonly outcome: 'authenticated' | 'usim-refused' | 'me-refused' | 'seaf-refused' | 'ausf-refused' | 'ue-accepted';
}

const hx = (b: Uint8Array): string => toHex(b);

export function runFiveGAka(inp: AkaInput): AkaRun {
  const steps: Step[] = [];
  const hold: Record<Party, Set<Item>> = { ue: new Set(['K']), seaf: new Set(), ausf: new Set(), udm: new Set(['K']) };
  const push = (s: Omit<Step, 'holds'>): void => {
    steps.push({ ...s, holds: Object.fromEntries((Object.keys(hold) as Party[]).map((p) => [p, ITEMS.filter((i) => hold[p].has(i))])) as Record<Party, Item[]> });
  };

  // 1. UDM/ARPF
  const heAv = arpfMakeHeAv(inp.sub, inp.rand, inp.sqn, inp.amf, inp.networkSnn);
  hold.udm.add('CK ‖ IK').add('XRES*').add('K_AUSF').add('SUPI');
  push({
    n: 1, actor: 'udm', title: 'The UDM/ARPF makes a 5G HE AV: RAND, AUTN, XRES*, K_AUSF',
    values: [
      { label: 'SQN', value: hx(heAv.sqn) }, { label: 'AMF (separation bit set)', value: hx(inp.amf) },
      { label: 'AK = f5_K(RAND)', value: hx(heAv.ak) }, { label: 'MAC = f1_K(SQN ‖ RAND ‖ AMF)', value: hx(heAv.mac) },
      { label: 'AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC', value: hx(heAv.autn) }, { label: 'XRES = f2_K(RAND)', value: hx(heAv.xres) },
      { label: 'CK = f3_K(RAND)', value: hx(heAv.ck) }, { label: 'IK = f4_K(RAND)', value: hx(heAv.ik) },
    ],
    derivations: [{ label: 'K_AUSF', clause: 'TS 33.501 A.2', d: heAv.dKausf }, { label: 'XRES*', clause: 'TS 33.501 A.4', d: heAv.dXresStar }],
    checks: [],
  });
  // 2. UDM → AUSF
  hold.ausf.add('XRES*').add('K_AUSF').add('SUPI');
  push({ n: 2, actor: 'udm', title: 'UDM → AUSF: the 5G HE AV, and the SUPI', values: [{ label: 'SUPI', value: inp.supi }], derivations: [], checks: [] });
  // 3, 4. AUSF
  const se = ausfMakeSeAv(heAv, inp.networkSnn);
  push({ n: 3, actor: 'ausf', title: 'The AUSF stores XRES* with the SUPI', values: [{ label: 'XRES* (kept by the AUSF)', value: hx(heAv.xresStar) }], derivations: [], checks: [] });
  hold.ausf.add('HXRES*').add('K_SEAF');
  push({ n: 4, actor: 'ausf', title: 'The AUSF computes HXRES* and K_SEAF', values: [], derivations: [{ label: 'HXRES*', clause: 'TS 33.501 A.5 (SHA-256)', d: se.dHxres }, { label: 'K_SEAF', clause: 'TS 33.501 A.6', d: se.dKseaf }], checks: [] });
  // 5. AUSF → SEAF
  hold.seaf.add('HXRES*');
  let seafKseaf: Bytes | null = null;
  if (inp.keyHandover === 'v15.1.0') {
    hold.seaf.add('K_SEAF');
    seafKseaf = se.kseaf;
  }
  push({
    n: 5, actor: 'ausf',
    title: inp.keyHandover === 'v15.1.0' ? 'AUSF → SEAF: RAND, AUTN, HXRES* and K_SEAF (V15.1.0)' : 'AUSF → SEAF: RAND, AUTN, HXRES* — K_SEAF stays home (V15.2.0 on)',
    values: [{ label: 'RAND', value: hx(heAv.rand) }, { label: 'AUTN', value: hx(heAv.autn) }, { label: 'HXRES*', value: hx(se.hxresStar) }, ...(seafKseaf ? [{ label: 'K_SEAF', value: hx(seafKseaf) }] : [])],
    derivations: [], checks: [],
  });
  // 6. SEAF → UE
  push({ n: 6, actor: 'seaf', title: 'SEAF → UE: Authentication Request (RAND, AUTN, ngKSI, ABBA)', values: [{ label: 'RAND', value: hx(heAv.rand) }, { label: 'AUTN', value: hx(heAv.autn) }, { label: 'ABBA', value: hx(ABBA) }], derivations: [], checks: [] });
  // 7. USIM + ME
  const usim = usimAuthenticate(inp.usim, heAv.rand, heAv.autn);
  const sepOk = separationBit(parseAutn(heAv.autn).amf);
  let me: MeKeys | null = null;
  const ueChecks = [...usim.checks];
  if (usim.kind === 'accepted') {
    ueChecks.push(row('separation', sepOk, sepOk ? 'The AMF separation bit is 1: a vector made for 5G' : 'The AMF separation bit is 0: not a 5G vector; the ME stops'));
    if (sepOk) {
      me = meDerive(heAv.rand, heAv.autn, usim.res, usim.ck, usim.ik, inp.ueSnn);
      hold.ue.add('CK ‖ IK').add('K_AUSF').add('K_SEAF');
      ueChecks.push(row('res-star', true, `RES* computed under the serving network name the UE believes in: ${inp.ueSnn}`));
    }
  }
  push({
    n: 7, actor: 'ue', title: 'The USIM checks AUTN; the ME derives RES*, K_AUSF and K_SEAF',
    values: usim.kind === 'accepted' ? [{ label: 'RES = f2_K(RAND)', value: hx(usim.res) }, { label: 'CK', value: hx(usim.ck) }, { label: 'IK', value: hx(usim.ik) }, { label: 'Serving network name used by the UE', value: inp.ueSnn }] : usim.kind === 'synch-failure' ? [{ label: 'AUTS', value: hx(usim.auts) }] : [],
    derivations: me ? [{ label: 'RES*', clause: 'TS 33.501 A.4', d: me.dResStar }, { label: 'K_AUSF', clause: 'TS 33.501 A.2', d: me.dKausf }, { label: 'K_SEAF', clause: 'TS 33.501 A.6', d: me.dKseaf }] : [],
    checks: ueChecks,
  });
  const base = { steps, heAv, usim, me, separationOk: sepOk, kseafUe: me?.kseaf ?? null, kamfUe: null, dKamf: null } as const;
  if (usim.kind !== 'accepted') return { ...base, seafAccepts: null, ausfAccepts: null, kseafSeaf: seafKseaf, kamfSeaf: null, outcome: 'usim-refused' };
  if (!me) return { ...base, seafAccepts: null, ausfAccepts: null, kseafSeaf: seafKseaf, kamfSeaf: null, outcome: 'me-refused' };
  if (inp.stopAfterUe) return { ...base, seafAccepts: null, ausfAccepts: null, kseafSeaf: seafKseaf, kamfSeaf: null, outcome: 'ue-accepted' };

  // 8. UE → SEAF
  const sent = Uint8Array.from(me.resStar);
  if (inp.tamperResStar) sent[15] ^= 0x01;
  push({ n: 8, actor: 'ue', title: inp.tamperResStar ? 'UE → SEAF: RES* — altered in transit (last bit flipped)' : 'UE → SEAF: Authentication Response with RES*', values: [{ label: 'RES* as received by the SEAF', value: hx(sent) }], derivations: [], checks: [] });
  // 9. SEAF: HRES* vs HXRES*
  const dHres = deriveHresStar(heAv.rand, sent);
  const seafOk = equalBytes(dHres.out, se.hxresStar);
  push({ n: 9, actor: 'seaf', title: 'The SEAF compares HRES* with HXRES*', values: [], derivations: [{ label: 'HRES*', clause: 'TS 33.501 A.5 (SHA-256)', d: dHres }], checks: [row('hres', seafOk, seafOk ? 'HRES* = HXRES*: authentication successful from the serving network’s point of view' : 'HRES* ≠ HXRES*: the SEAF considers the authentication unsuccessful')] });
  // 10, 11. SEAF → AUSF; AUSF compares
  push({ n: 10, actor: 'seaf', title: 'SEAF → AUSF: RES* (authentication confirmation)', values: [{ label: 'RES*', value: hx(sent) }], derivations: [], checks: [] });
  const ausfOk = equalBytes(sent, heAv.xresStar);
  push({ n: 11, actor: 'ausf', title: 'The AUSF compares RES* with XRES*', values: [], derivations: [], checks: [row('xres', ausfOk, ausfOk ? 'RES* = XRES*: successful from the home network’s point of view' : 'RES* ≠ XRES*: unsuccessful from the home network’s point of view')] });
  // 12. AUSF → SEAF; K_AMF
  let kamfSeaf: Bytes | null = null;
  let dKamf: Derivation | null = null;
  if (ausfOk && inp.keyHandover === 'v15.2.0') {
    hold.seaf.add('K_SEAF');
    seafKseaf = se.kseaf;
  }
  if (ausfOk) hold.seaf.add('SUPI');
  if (ausfOk && seafOk && seafKseaf) {
    dKamf = deriveKamf(seafKseaf, inp.supi, ABBA);
    kamfSeaf = dKamf.out;
    hold.seaf.add('K_AMF');
    hold.ue.add('K_AMF');
  }
  const kamfUe = ausfOk && seafOk ? deriveKamf(me.kseaf, inp.supi, ABBA).out : null;
  push({
    n: 12, actor: 'ausf',
    title: ausfOk ? (inp.keyHandover === 'v15.2.0' ? 'AUSF → SEAF: success, K_SEAF and the SUPI; both sides derive K_AMF' : 'AUSF → SEAF: success and the SUPI; both sides derive K_AMF') : 'AUSF → SEAF: failure — no K_SEAF is released',
    values: ausfOk ? [{ label: 'SUPI', value: inp.supi }, ...(inp.keyHandover === 'v15.2.0' ? [{ label: 'K_SEAF', value: hx(se.kseaf) }] : [])] : [],
    derivations: dKamf ? [{ label: 'K_AMF', clause: 'TS 33.501 A.7', d: dKamf }] : [],
    checks: [],
  });
  const outcome = !seafOk ? 'seaf-refused' : !ausfOk ? 'ausf-refused' : 'authenticated';
  return { ...base, seafAccepts: seafOk, ausfAccepts: ausfOk, kseafSeaf: seafKseaf, kamfSeaf, kamfUe, dKamf, outcome };
}
