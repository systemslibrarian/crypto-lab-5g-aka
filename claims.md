# Claims and their evidence — 5G AKA

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| AES-128 is FIPS 197's | computed | unit `FIPS 197 Appendix C.1 and all 20 TS 35.208 §3 Rijndael sets`, `agrees with node:crypto AES-128-ECB on 64 random blocks` | FIPS 197-upd1; TS 35.208 §3.3 | Encryption only; MILENAGE never decrypts |
| MILENAGE's seven functions equal every TS 35.208 test set; the intermediate values equal TS 35.207's | computed | unit `every function of all 20 test sets…`, `TS 35.207 intermediate values for sets 1 to 6…`; claims `MILENAGE: every output re-derived with node:crypto AES…` | TS 35.206 §4.1; TS 35.207; TS 35.208 §4.3 | Set 2 comes from TS 35.207 because TS 35.208 V19.0.0 repeats Set 1 |
| The KDF matches RFC 9048's published CK′/IK′ vectors | computed | unit `RFC 9048 Appendix D Cases 1 and 2…`; page block "Check the KDF against published vectors first" | TS 33.220 B.2.0; RFC 9048 App. D | Same KDF, FC 0x20; no published vectors exist for FC 0x6A–0x6D |
| K_AUSF, XRES*, HXRES*, K_SEAF, K_AMF for Test Set 19 | computed | unit `K_AUSF, XRES*, HXRES*, K_SEAF, K_AMF for network A…` against `docs/reference/derive_5g_vectors.py`; claims `one authentication: every KDF string rebuilt…` | TS 33.501 Annex A | The reference values are an independent script's, not 3GPP's |
| Both sides derive the same K_SEAF and K_AMF; the SEAF receives K_SEAF only in step 12 (V15.2.0 on), in step 5 under V15.1.0 | computed | unit `both sides end with the brief’s K_SEAF…`, `V15.1.0 hands the SEAF K_SEAF in step 5…`; claims `…K_SEAF reaches the SEAF in step 12` | TS 33.501 V15.20.0 and V15.1.0 §6.1.3.2 | Inter-network links are trusted, as TS 33.501 protects them separately |
| RES* altered in transit is refused by the SEAF and the AUSF | computed | unit `FAIL-CLOSED: RES* altered in transit…` | TS 33.501 §6.1.3.2.2 | — |
| The USIM checks the MAC, then freshness (array, Δ, age limit), and answers with AUTS | computed | unit `The USIM…` block; claims `sequence numbers: every event re-judged…` | TS 33.102 §6.3.3, Annex C.2, C.3.2 | One profile of the informative Annex C |
| The home network recovers SQN_MS, verifies MAC-S and resets its counter | computed | unit `the home network recovers SQN_MS and verifies MAC-S…`, exhibit 03 scenario test | TS 33.102 §6.3.5 | — |
| AUTN is the same for every serving network; the phone accepts another network's challenge with every check green | computed | unit `the serving network name: one AUTN for both networks…`; claims `the negative claim…` | TS 33.501 §6.1.1.4, step 7; Basin et al. §5.2.2 | See below |
| Two refusals of one RAND XOR to SQN_MS¹ ⊕ SQN_MS²; other phones' XOR spans ~48 bits; f5** removes the relation unless SQN_MS is unchanged | computed | unit `brief F…`, `another phone’s Conc is unrelated…`, exhibit 05 scenario test; claims `linked by a failure…` | Borgaonkar et al. §3.1, §4.3; TS 33.102 Annex J | f5** is the lab's instantiation; MILENAGE defines none |
| Algorithm 1 gives X's low bits and the number of calls between visits | computed | unit `Algorithm 1 recovers the 6 low bits…`, `exhibit 05, activity…`; claims `the counter attack…` | Borgaonkar et al. §3.2, Algorithm 1 | SEQ steps of one at a fixed IND, as the paper's base case |
| Challenge: the worked program reaches advantage 1, 1, 0, 1; the control 1, 0, 0, 0; the kit rebuilds the page's games byte for byte | computed | unit `the worked program wins as predicted…`, `the control…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_and_control_win_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted…` | Arapinis et al. 2011; Borgaonkar et al. 2019 | One captured challenge, one other subscriber |

## Negative claim

> A USIM that accepts AUTN has checked that its home network made the challenge and that it is fresh. It has not checked which serving network sent it: AUTN does not depend on the serving network name, so a challenge issued for one network is accepted in another, and the mismatch surfaces only later, in RES* and K_SEAF.

Fixture: exhibit 04, the challenge requested by network B, the phone believing it is in network A. XMAC = MAC ✓, SQN fresh ✓, AMF separation bit 1 ✓, RES* computed ✓ — **AUTN ACCEPTED — AND ISSUED FOR ANOTHER SERVING NETWORK**. The claims suite recomputes AUTN for both networks with node:crypto and finds the same 16 bytes, and confirms the phone's RES* is network A's XRES*, not B's. Only when the run continues does the SEAF's HRES* check fail.

The construction has no failure code to raise at that moment: nothing the USIM receives depends on the serving network name. Basin et al. (§5.3.3) propose two fixes — the name inside the MAC, or a key-confirmation message from the serving network — and neither is in TS 33.501; this lab builds neither.

## Mutations

`scripts/mutate.mjs`: 21 of 21 killed (`mutations/observed.json`). `mutations/check-student-challenge.mjs`: 12 of 12 killed (`docs/evidence/student-challenge-mutations.json`).
