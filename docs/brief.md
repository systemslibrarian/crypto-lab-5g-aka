# Build brief — crypto-lab-5g-aka

Written 1 January 2027, before the build, by the session that built the lab. No brief for this lab
existed in the 2026-11-23 brief set. It was written from the owner's roadmap entry #22,
**"5G Authentication"**: *"5G-AKA: home and serving networks, sequence numbers and
resynchronisation, session-key derivation."* The roadmap adds: *"Iron Letter covers SUCI and Air
Stream the radio ciphers, but neither runs AKA."* The shape follows the 2026-11-23 briefs (for
example `crypto-lab-puf-gate-brief.md`). `_MASTER-TEMPLATE.md` (catalog repo, `audits/`) is the
binding spec for build, teaching, look, accessibility, README and deploy; this brief supplies only
the lab-specific facts.

---

## PRE-FLIGHT (what was checked, and what was found)

1. **Name.** `systemslibrarian/crypto-lab-5g-aka` existed as an empty repository (no commits). No
   card titled "5G AKA" is in the hub `CATALOG.md`, `README.md` or `corpus/labs.jsonl`
   (checked 2027-01-01).
2. **Neighbours found in the hub (2027-01-01), so as not to re-teach them:**
   - `crypto-lab-iron-letter` — its 5G tab conceals the subscriber identity (SUCI, ECIES Profile A),
     catches a tampered SUCI and shows the routing fields that stay visible. This lab does not
     build SUCI; it starts where SUCI ends, with the home network holding the SUPI.
   - `crypto-lab-air-stream` — generates the 4G/5G radio keystreams 128-EEA1/2/3 (SNOW 3G, ZUC,
     AES-CTR) and checks them against their specifications' vectors. This lab stops at K_AMF; it
     derives no NAS or radio keys and runs no radio cipher.
   - `crypto-lab-misty-lens` (KASUMI) and `crypto-lab-lfsr-forge` (historical A5/1) are the
     older mobile ciphers; not touched here.
   - Searching the README catalog table for "AKA", "MILENAGE", "SQN", "AUTS" and "resynch" found
     no lab that runs MILENAGE or the AKA protocol.
3. **Port.** 4784, assigned by the coordinating session for this build (pinning it in the
   catalog's `tools/playwright-ports.json` is the catalog session's step). Never 4173.
4. **Accent.** `#48f880` ("signal green") on the dark theme, `#178040` for the light audit palette.
   Checked (CIE76 ΔE) against every hex accent in the hub corpus and every lab in this container on
   2027-01-01: the nearest are `#00ff66` (Lattice Fault, ΔE 17.3) and `#3ddc84` (LMS Ledger,
   ΔE 18.1). A first choice, orchid `#e6a3d8`, was dropped because Vault Recovery (built the
   day before) took `#e6a4c8`. Contrast: `#48f880` is 13.3:1 against the top bar `#0b1512` and
   12.0:1 under its ink `#062312`; `#178040` is 3.7:1 against the bar and carries white text at
   5.0:1.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-5g-aka
- Short name (H1):   5G AKA
- Subtitle:          MILENAGE · home and serving networks · SQN resynchronisation · K_AUSF → K_SEAF → K_AMF
- One-liner:         Browser-based 5G authentication — MILENAGE f1–f5* checked against the 3GPP test sets, the 5G AKA run between phone, serving network and home network with every key derivation shown byte for byte, the USIM's sequence-number window and resynchronisation, and the replayed challenge whose AUTS still links a phone.
- Concept to teach:  A phone that accepts AUTN has checked that its home network made the challenge and that the challenge is new — nothing more. It has not checked which serving network is asking (only RES* and K_SEAF carry that name, and they are checked later), and when it refuses a replayed challenge its refusal itself — SQN ⊕ AK* under a mask fixed by RAND — lets whoever replayed it recognise the phone again.
- Primitives/spec:   MILENAGE (3GPP TS 35.206 V19.0.0 §4.1; test data TS 35.207 V19.0.0 and TS 35.208 V19.0.0), AES-128 (FIPS 197-upd1; hand-written and checked against FIPS 197 Appendix C.1, the TS 35.208 §3 Rijndael sets and WebCrypto/node:crypto), the 3GPP KDF (TS 33.220 V19.1.0 Annex B.2.0: HMAC-SHA-256 over FC ‖ P0 ‖ L0 ‖ …), 5G AKA (TS 33.501 V15.20.0 §6.1.3.2 and Annex A.2, A.4–A.7; V15.1.0 §6.1.3.2 for the original key hand-over), sequence-number management and resynchronisation (TS 33.102 V19.1.0 §6.3.3, §6.3.5, Annex C, Annex J).
- Level:             advanced
- Accent (--accent): #48f880 (light audit palette #178040)
- Favicon emoji:     📶
- In scope:          see SCOPE
- Non-goals:         see SCOPE

GitHub "About" line: Browser-based 5G authentication — MILENAGE f1–f5*, the home network, serving network and phone, and the K_AUSF → K_SEAF → K_AMF key chain side by side, with 3GPP test-set checks, the USIM sequence-number window and AUTS resynchronisation, and a replayed challenge that still links the phone.

---

## SOURCES AND WHAT EACH IS FOR

Specifications were downloaded from the 3GPP archive (`https://www.3gpp.org/ftp/Specs/archive/`)
on 2027-01-01 and read in the versions named. Papers were checked in OpenAlex (titles, ordered
authors, venue, pages) on 2027-01-01.

| Source | Version / DOI | Catalog | Used for |
|---|---|---|---|
| 3GPP TS 35.206, MILENAGE algorithm specification | V19.0.0, §4.1 | — | f1–f5*, OPc, r1–r5, c1–c5 |
| 3GPP TS 35.207, implementers' test data | V19.0.0, §3–§6 | — | intermediate values (TEMP, rotated inputs, second-encryption outputs) |
| 3GPP TS 35.208, design conformance test data | V19.0.0, §3.3, §4.3 | — | the 20 MILENAGE test sets and 20 Rijndael sets |
| FIPS 197-upd1, AES | doi:10.6028/NIST.FIPS.197-upd1 | CL11485 | the block cipher; Appendix C.1 vector |
| 3GPP TS 33.220, GBA (Annex B: the KDF) | V19.1.0, Annex B.2.0 | — | S = FC ‖ P0 ‖ L0 ‖ …, HMAC-SHA-256 |
| 3GPP TS 33.501, 5G security architecture | V15.20.0 §6.1.1.4, §6.1.3.2, §6.1.3.3, Annex A; V15.1.0 §6.1.3.2 | — | the protocol, the serving network name, the key derivations |
| 3GPP TS 33.102, 3G security architecture | V19.1.0 §6.3.3, §6.3.5, Annex C, Annex J | — | AUTN checks, AUTS, resynchronisation, SQN arrays, f5** |
| RFC 9048, EAP-AKA' | doi:10.17487/RFC9048, Appendix D | — | published vectors: MILENAGE Test Set 19 → CK′/IK′ through the same KDF (FC 0x20) |
| Basin, Dreier, Hirschi, Radomirović, Sasse, Stettler, "A Formal Analysis of 5G Authentication", ACM CCS 2018, 1383–1396 | doi:10.1145/3243734.3243846 | CL10452 | §5.2.1 binding, §5.2.2 missing key confirmation, §5.2.3 failure-message traceability, §5.3.3 fixes |
| Arapinis, Mancini, Ritter, Ryan, "Formal Analysis of UMTS Privacy", arXiv 2011 | doi:10.48550/arXiv.1109.2066 | — | the MAC-failure / synch-failure linkability attack and the "one error message" fix, verified without modelling XOR |
| Borgaonkar, Hirschi, Park, Shaik, "New Privacy Threat on 3G, 4G, and Upcoming 5G AKA Protocols", PoPETs 2019(3), 108–127 | doi:10.2478/popets-2019-0039 | EP2018-1175 (ePrint copy) | §3.1 the XOR in AUTS, §3.2 Algorithm 1, §4.3 linking even with merged failure messages, §7.1 countermeasure |

The CCS 2012 paper by Arapinis et al. ("New privacy issues in mobile telephony: fix and
verification", doi:10.1145/2382196.2382221) is the published version of the linkability result;
no copy could be read from this session (the ACM page is paywalled, the copies found would not
download), so the lab cites the arXiv version it read instead.

---

## FACTS (tests are written from these, not from the code)

1. **MILENAGE** (TS 35.206 §4.1). OPc = OP ⊕ E_K(OP). TEMP = E_K(RAND ⊕ OPc). IN1 = SQN ‖ AMF ‖
   SQN ‖ AMF. OUT1 = E_K(TEMP ⊕ rot(IN1 ⊕ OPc, r1) ⊕ c1) ⊕ OPc; OUTi = E_K(rot(TEMP ⊕ OPc, ri) ⊕ ci) ⊕
   OPc for i = 2…5, with r1…r5 = 64, 0, 32, 64, 96 and c1 = 0, c2…c5 = 0…01, 0…02, 0…04, 0…08.
   f1 = OUT1[0..63] (MAC-A), f1* = OUT1[64..127] (MAC-S), f2 = OUT2[64..127] (RES), f5 = OUT2[0..47]
   (AK), f3 = OUT3 (CK), f4 = OUT4 (IK), f5* = OUT5[0..47]. rot moves bits toward the most
   significant end; bit 0 is the most significant.
2. **The KDF** (TS 33.220 B.2.0): S = FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 ‖ …, each Li the two-octet
   big-endian length of Pi; derived key = HMAC-SHA-256(Key, S). Character strings are UTF-8.
3. **5G AKA keys** (TS 33.501 Annex A):
   - K_AUSF = KDF(CK ‖ IK; FC 0x6A, P0 = serving network name, P1 = SQN ⊕ AK) (A.2).
   - RES*/XRES* = the 128 least significant (right-most) bits of KDF(CK ‖ IK; FC 0x6B, P0 = serving
     network name, P1 = RAND, P2 = RES/XRES) (A.4).
   - HRES*/HXRES* = the 128 least significant bits of SHA-256(RAND ‖ RES*) (A.5).
   - K_SEAF = KDF(K_AUSF; FC 0x6C, P0 = serving network name) (A.6).
   - K_AMF = KDF(K_SEAF; FC 0x6D, P0 = SUPI as a digit string, P1 = ABBA = 0x0000) (A.7).
   - The serving network name is "5G:" followed by the SN Id (§6.1.1.4), here
     `5G:mnc001.mcc001.3gppnetwork.org` and `5G:mnc002.mcc001.3gppnetwork.org`.
4. **Who gets K_SEAF when.** TS 33.501 V15.1.0 (June 2018) step 5: the AUSF returns
   (RAND, AUTN, HXRES*, K_SEAF) to the SEAF, and the SUPI follows in step 12. From V15.2.0
   (September 2018, read in V15.20.0) step 5 returns (RAND, AUTN, HXRES*) only, and step 12 sends
   K_SEAF, with the SUPI, after the AUSF has compared RES* with XRES*. Basin et al. §5.2.1 analysed
   the first: SUPI and K_SEAF in different messages, no binding of the SN–HN channel.
5. **AUTN and the USIM** (TS 33.102 §6.3.3; TS 33.501 step 7): AUTN = (SQN ⊕ AK) ‖ AMF ‖ MAC with
   MAC = f1_K(SQN ‖ RAND ‖ AMF). The USIM recovers SQN, checks MAC (else *MAC failure*), then
   checks SQN is in range (else *synchronisation failure* carrying AUTS). The ME checks the AMF
   separation bit (bit 0, the most significant bit of AMF) is 1. **None of these inputs is the
   serving network name.**
6. **AUTS** (TS 33.102 §6.3.3): AUTS = (SQN_MS ⊕ f5*_K(RAND)) ‖ MAC-S, MAC-S = f1*_K(SQN_MS ‖ RAND ‖
   AMF*) with AMF* = 0x0000. The home network (§6.3.5) recovers SQN_MS with f5*, verifies MAC-S,
   and resets its counter.
7. **SQN freshness** (TS 33.102 Annex C.2 with profile C.3.2): SQN = SEQ ‖ IND, IND 5 bits; the
   USIM keeps SEQ_MS(i) for i = 0…31; it first refuses SEQ − SEQ_MS > Δ = 2^28 (SEQ_MS the highest
   accepted anywhere), then accepts iff SEQ > SEQ_MS(IND); an optional age limit L refuses
   SEQ_MS − SEQ ≥ L. Every refusal is a synchronisation failure reporting SQN_MS = SEQ_MS ‖ IND of
   the highest accepted value. The home network increments SEQ by 1 per vector (C.1.1.2); here
   each serving network keeps its own IND (C.3.4, "same serving node → same index").
8. **The XOR leak** (Borgaonkar et al. §3.1): replaying one (RAND, AUTN) twice gives
   CONC1 ⊕ CONC2 = SQN_MS¹ ⊕ SQN_MS², because f5*_K(RAND) is the same both times. §4.3: even with
   MAC and synchronisation failures merged into one message, CONC0 ⊕ CONC is small for the same
   phone and a 48-bit random-looking value for any other phone.
9. **Annex J's f5\*\*** (TS 33.102 V19.1.0, added in V17.0.0): an informative alternative
   f5**_K(RAND, MAC-S), so that AK differs whenever SQN_MS does. MILENAGE (TS 35.206) defines no
   f5**. **This lab's instantiation**, labelled as such wherever it appears:
   f5**_K(RAND, MAC-S) = f5*_K(RAND ⊕ (MAC-S ‖ MAC-S)). When SQN_MS has not changed, MAC-S has not
   either and AUTS repeats exactly — the same limitation Borgaonkar et al. §7.1 note for their own
   fix.

---

## SCOPE

In scope, as exhibits in this order:

1. **MILENAGE.** Choose a TS 35.208 test set; see OPc, TEMP and the five rotated, constant-XORed
   encryptions; compare f1, f1*, f2, f3, f4, f5, f5* with the specification's values. Flip one bit
   of K and watch every output change. AES-128 is checked against FIPS 197 C.1 on the page.
2. **One authentication.** The twelve steps of TS 33.501 §6.1.3.2 between the UE (USIM + ME),
   the serving network (SEAF/AMF) and the home network (AUSF, UDM/ARPF), stepped one at a time,
   with each KDF input string S shown byte for byte and a table of who holds which key after each
   step. Toggle V15.1.0 / V15.2.0+ key hand-over. Tamper RES* in transit: the SEAF and the AUSF
   both refuse. RFC 9048's published CK′/IK′ recomputed with the same KDF code.
3. **Sequence numbers.** The USIM's 32-slot array, Δ and an optional age limit; vectors issued
   for two serving networks and used out of order; a replay; a corrupted MAC; a home counter that
   jumped past Δ; resynchronisation from AUTS with the home network's own check of MAC-S.
4. **The serving network name.** The same RAND and SQN issued for network A and for network B give
   the same AUTN byte for byte, and different RES* and K_SEAF. A phone that believes it is in A is
   handed B's challenge: every check it makes passes (§4.1d fixture). Continuing the run shows
   where the mismatch is caught: at the SEAF's HRES* check, and at key confirmation.
5. **Linked by a failure.** Replay one captured challenge to the target and to four other phones,
   under three failure formats: Rel-15 (cause visible), one merged failure message (AUTS always
   sent), and merged with f5** (the lab's instantiation of Annex J). The XOR of concealed SQNs,
   bit by bit. Then Borgaonkar et al.'s Algorithm 1: learn the 6 low bits of the target's SEQ from
   8 replays, and from them the number of authentications between two visits.
6. **Challenge (Distinguish).** Is the phone in the cell the subscriber whose challenge you
   captured? Replay it and decide.

Non-goals (named on the page and in the README): SUCI and its ECIES profiles (Iron Letter), EAP-AKA′
as a protocol (only its published KDF vectors are used), NAS and AS key derivation and the radio
ciphers (Air Stream), TUAK (the other 3GPP algorithm set), the 256-bit-K variant, real radio,
real SIM cards, side channels on MILENAGE, and any claim about a real operator's configuration.

---

## SECURITY / CORRECTNESS INVARIANTS

1. MILENAGE, AES-128, SHA-256 and HMAC are hand-written in `src/aka/` and checked against the
   specifications' vectors; every displayed verdict comes from running them.
2. The USIM module receives only RAND, AUTN and its own K, OPc and SQN array; the serving network
   never receives K, CK, IK, XRES* or K_AUSF (module boundary, tested).
3. Each check is reported independently: MAC, SQN freshness, Δ, age limit, separation bit, HRES*,
   RES*, MAC-S.
4. A refused challenge yields no RES*, no CK/IK and no keys.
5. f5** is never called MILENAGE's: it is "the lab's instantiation of TS 33.102 Annex J".
6. The UI draws randomness from `crypto.getRandomValues`; tests inject seeded bytes, and a test
   pins the default to the cryptographic source.

---

## EDGE CASES (each fails closed and says why)

- K, OP or RAND not 32 hex digits; SQN not 12; AMF not 4: refused, nothing computed.
- AMF separation bit 0: the ME refuses before deriving any 5G key.
- SEQ − SEQ_MS > Δ: synchronisation failure, reason named.
- Age limit on and SEQ_MS − SEQ ≥ L: synchronisation failure, reason named.
- AUTS whose MAC-S does not verify: the home network does not reset its counter.
- RES* altered in transit: HRES* ≠ HXRES* at the SEAF and RES* ≠ XRES* at the AUSF; in V15.2.0+
  no K_SEAF is released.
- Challenge: a non-empty argument, a call over the limit, an answer that is not 0 or 1.

---

## EXTENSION SEAMS (shaped, not built)

- `// [extension] point` an `AlgorithmSet` interface in `src/aka/milenage.ts` so TUAK could be added.
- `// [extension] point` a `Concealment` type in `src/aka/resync.ts` for further AUTS fixes
  (Borgaonkar et al.'s F1–F3).
- `// [extension] point` an `AuthMethod` slot in `src/aka/protocol.ts` for EAP-AKA′.

---

## ACCEPTANCE CHECKS — expected values, derived independently

**A. MILENAGE KATs.** All 19 distinct TS 35.208 test sets (Set 2 in V19.0.0 — and already in
V15.0.0 — repeats Set 1's values; TS 35.207's Set 2, `K = 0396eb31…`, is the real second set and is
used instead), every function. TS 35.207 Sets 1 and 2 intermediate rows. Sets 1, 3 and 19 exercise
every function with every input; each set's f1/f1* depends on SQN and AMF, the others on RAND.
**B. AES.** FIPS 197 C.1 (key 000102…0f, plaintext 00112233…ff → 69c4e0d86a7b0430d8cdb78070b4c55a),
all 20 TS 35.208 §3 Rijndael sets, and 64 random blocks against node:crypto.
**C. The KDF against published vectors.** RFC 9048 Appendix D Cases 1 and 2: MILENAGE Test Set 19
gives AUTN `bb52e91c747ac3ab2a5c23d15ee351d5`; KDF(CK ‖ IK; 0x20, "WLAN", SQN ⊕ AK) gives
CK′ `0093962d0dd84aa5684b045c9edffa04`, IK′ `ccfc230ca74fcc96c0a5d61164f5a76c`; with "HRPD",
CK′ `3820f0277fa5f77732b1fb1d90c1a0da`, IK′ `db94a0ab557ef6c9ab48619ca05b9a9f`.
**D. 5G values (brief author's computation,** `docs/reference/derive_5g_vectors.py`: Python with
the `cryptography` package's AES and hashlib/hmac, written from the specification text and first
checked against C). Test Set 19, SQN `16f3b3f70fc2`, AMF `c3ab`, SUPI `001010123456789`, ABBA 0x0000,
serving network `5G:mnc001.mcc001.3gppnetwork.org`:
K_AUSF `6cfaa30e52973c7a72a2577cadc7358c8cf18ce0719e88d4b6f3b6d3f1e0c505`,
XRES* `0a2080921372afef5a5867275635782f`, HXRES* `844852037023b1965fdbb20f1d2adadf`,
K_SEAF `75b5bcfe6b81413a6e181de11a2c69c501a15307ab790d115027f7320c589d7c`,
K_AMF `f36b51be12143798f188afe27a05bc3c56664c099cd6d6969ac4c6a1c90a1420`.
With `5G:mnc002.mcc001.3gppnetwork.org`: XRES* `fa072913e583d8af1df4c572571d2eeb`,
K_SEAF `fac1c8510129fa207a097842edd6590e0d295e9adc9ea0c7dc8c0e80768c1a0e`.
**E. AUTS** (same script): Test Set 19's K and RAND, SQN_MS `000000000a42`: MAC-S
`19eafe06063a9c90`, AUTS `d461bc154d1f19eafe06063a9c90`; with the lab's f5**,
AUTS `e067dc8b96de19eafe06063a9c90`.
**F. The XOR leak.** For one phone and one replayed RAND, CONC1 ⊕ CONC2 = SQN_MS¹ ⊕ SQN_MS²
exactly (an algebraic identity, tested for 100 seeded pairs). With f5** it is not (tested: differs
for every pair where SQN changed). Algorithm 1 recovers X's n low bits exactly (tested against the
known SEQ for 50 seeded phones, n = 6).
**G. Mutations (§4.1c, from a script):** MILENAGE rotation r3 ↔ r4 swapped; c-constants off by
one bit; OPc computed as OP (no encryption); f5 taken from OUT2's low bits; KDF length field one
byte; RES* taken from the left half; HXRES* over XRES* only; SEAF comparing RES* prefix only;
USIM skipping the MAC check; SEQ compared with ≥ instead of >; Δ check removed; AUTS concealed
with f5 instead of f5*; resynchronisation accepting a bad MAC-S; f5** ignoring MAC-S; the linking
test's threshold; Algorithm 1 reading bit i instead of i + 1; both §4.1d bites; an accessibility
bite. Challenge runner: scorer, bit assignment, replay limit, the merged cause, f5**'s MAC-S
input, the idle exercise's k, the answer check, sticky failure, the random source.
**H. Fail-closed paths** — every EDGE CASE above is a named test.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to 5G AKA as TS 33.501 V15.20.0 specifies it: **"A USIM that accepts AUTN has
checked that its home network made the challenge and that it is fresh. It has not checked which
serving network sent it: AUTN does not depend on the serving network name, so a challenge issued
for one network is accepted in another, and the mismatch surfaces only later, in RES* and
K_SEAF."**

Evidence fixture: Exhibit 04 with the vector requested by network B and the phone believing it is
in network A. MAC ✓, SQN fresh ✓, separation bit ✓, RES* computed ✓ — verdict
`AUTN ACCEPTED — AND ISSUED FOR ANOTHER SERVING NETWORK`. Bite tests: delete the negative-claim text
and assertion 3 fails; make a check inside the fixture unenforced and assertion 2 fails. Basin et
al. (§5.2.2, §5.3.3) describe the gap and two fixes (MAC over the serving network name, or a
key-confirmation message from the SN); neither is standardised, and the lab builds neither.

---

## CHALLENGE

Kind **Distinguish**, level Advanced, Tier A (the win condition is a linking attack succeeding).
Contract, predictions and derivations: `docs/attack-challenge.md`.

---

## CARD METADATA TO REPORT BACK (for the catalog session; do not edit the catalog)

Title: 5G AKA. Subtitle as above. Suggested category: PROTOCOLS | PRIVACY. Level: advanced.
Chips: MILENAGE · AES-128 · HMAC-SHA-256 KDF · 5G AKA · AUTS. Accent `#48f880`.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
