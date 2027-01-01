import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const TS35206 = 'https://www.3gpp.org/ftp/Specs/archive/35_series/35.206/35206-j00.zip';
const TS35208 = 'https://www.3gpp.org/ftp/Specs/archive/35_series/35.208/35208-j00.zip';
const FIPS197 = '10.6028/NIST.FIPS.197-upd1';
const TS33501 = 'https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-fk0.zip';
const TS33220 = 'https://www.3gpp.org/ftp/Specs/archive/33_series/33.220/33220-j10.zip';
const RFC9048 = '10.17487/RFC9048';
const TS33102 = 'https://www.3gpp.org/ftp/Specs/archive/33_series/33.102/33102-j10.zip';
const BASIN = '10.1145/3243734.3243846';
const ARAPINIS = '10.48550/arXiv.1109.2066';
const BORGAONKAR = '10.2478/popets-2019-0039';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [TS35206]: '3GPP TS 35.206 (MILENAGE)',
  [TS35208]: '3GPP TS 35.208 (test data)',
  [FIPS197]: 'FIPS 197 (AES)',
  [TS33501]: '3GPP TS 33.501 (5G security)',
  [TS33220]: '3GPP TS 33.220 (the KDF)',
  [RFC9048]: 'RFC 9048 (EAP-AKA′)',
  [TS33102]: '3GPP TS 33.102 (3G security)',
  [BASIN]: 'Basin et al. (ACM CCS 2018)',
  [ARAPINIS]: 'Arapinis, Mancini, Ritter and Ryan (2011)',
  [BORGAONKAR]: 'Borgaonkar, Hirschi, Park and Shaik (PoPETs 2019)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-milenage': [
    { paper: TS35206, why: 'Clause 4.1 defines the whole algorithm set on one page: OPc, TEMP, the five rotated and constant-XORed encryptions, and which bits of OUT1 to OUT5 are f1, f1*, f2, f3, f4, f5 and f5*.' },
    { paper: TS35208, why: 'Twenty test sets with every function’s output, and twenty for the block cipher alone. Its Test Set 2 repeats Set 1; the real Set 2 is in the implementers’ test data, TS 35.207, with the intermediate values.' },
    { paper: FIPS197, why: 'AES-128, the block cipher E_K that MILENAGE names as its kernel; Appendix C.1 is the check the page runs first.' },
  ],
  'panel-flow': [
    { paper: TS33501, why: 'Clause 6.1.3.2 lists the twelve steps this exhibit walks, and Annex A gives each derivation’s FC value and inputs: K_AUSF (A.2), RES* (A.4), HRES* (A.5), K_SEAF (A.6), K_AMF (A.7). Version 15.1.0 of the same clause still sent K_SEAF with the challenge.' },
    { paper: TS33220, why: 'Annex B.2.0: the string S = FC, then each parameter followed by its two-byte length, and the derived key HMAC-SHA-256(Key, S).' },
    { paper: RFC9048, why: 'Appendix D runs MILENAGE Test Set 19 and derives CK′ and IK′ through the same KDF: published values the page’s KDF code reproduces before it derives any 5G key.' },
    { paper: BASIN, why: 'A Tamarin model of 5G AKA. Section 5.2.1 shows that when K_SEAF and the SUPI reach the serving network in different messages, it can pair a key with the wrong subscriber unless its channel to the home network is binding.' },
  ],
  'panel-sqn': [
    { paper: TS33102, why: 'Clause 6.3.3 gives the USIM’s order of checks and AUTS; clause 6.3.5 the home network’s resynchronisation; Annex C the SEQ and IND split, the 32-entry array, the limit Δ and the optional age limit.' },
  ],
  'panel-snn': [
    { paper: TS33501, why: 'Clause 6.1.1.4: the serving network name binds the anchor key and RES* to the serving network. AUTN, checked in step 7, does not contain it.' },
    { paper: BASIN, why: 'Section 5.2.2: before key confirmation the subscriber has no agreement with the serving network; section 5.3.3 proposes putting the serving network name inside the MAC, or a key-confirmation message from the serving network. Neither is standardised.' },
  ],
  'panel-link': [
    { paper: ARAPINIS, why: 'Replaying an old challenge makes the owner answer with a synchronisation failure and everyone else with a MAC failure. Their fix sends one error message for both; it was verified in a model without the XOR function.' },
    { paper: BORGAONKAR, why: 'The concealed SQN in AUTS is SQN XOR f5*(K, RAND), so two refusals of one RAND XOR to SQN XOR SQN. Section 3.2 turns that into the counter’s low bits (Algorithm 1), section 4.3 into linking that survives merged failure messages.' },
    { paper: TS33102, why: 'Annex J, informative since version 17: an f5** that also takes MAC-S, so that the mask changes whenever SQN does. MILENAGE defines none; the lab’s instantiation is labelled as its own.' },
    { paper: BASIN, why: 'Section 5.2.3 finds the failure-message traceability attack automatically in 5G AKA.' },
  ],
  challenge: [
    { paper: BORGAONKAR, why: 'The linking attack the merged-format exercise runs, and the limit of their own fix when the counter has not moved.' },
    { paper: ARAPINIS, why: 'The Rel-15 exercise: the failure cause alone names the phone.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-milenage': 'MILENAGE',
  'panel-flow': 'One authentication',
  'panel-sqn': 'Sequence numbers',
  'panel-snn': 'The serving network name',
  'panel-link': 'Linked by a failure',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
