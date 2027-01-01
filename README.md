# 5G AKA

**MILENAGE · home and serving networks · SQN resynchronisation · K_AUSF → K_SEAF → K_AMF**

Browser-based 5G authentication — MILENAGE f1–f5*, the home network, serving network and phone, and the K_AUSF → K_SEAF → K_AMF key chain side by side, with 3GPP test-set checks, the USIM sequence-number window and AUTS resynchronisation, and a replayed challenge that still links the phone.

## What It Is

5G AKA is one of the two primary authentication methods defined for 5G systems (3GPP TS 33.501 §6.1.3.2; EAP-AKA′ is the other). Three parties take part: the phone (its SIM, the USIM, and the rest of the device, the ME), the serving network it is visiting (the SEAF), and its home network (the AUSF and the UDM/ARPF), which alone shares the subscriber key K with the SIM. The home network builds a challenge (RAND, AUTN) with its authentication functions, here MILENAGE, the example algorithm set of TS 35.206 (an operator may use another, such as TUAK); the SIM checks that AUTN was made with its key and is fresh, answers with RES*, and both sides derive the key chain K_AUSF → K_SEAF → K_AMF.

This lab runs all of it in the page. MILENAGE (TS 35.206) is written out over a hand-written AES-128 and checked against every TS 35.208 test set; the 3GPP KDF (TS 33.220 Annex B.2.0, HMAC-SHA-256) is checked against RFC 9048's published vectors before it derives any 5G key; the SIM keeps the 32-slot sequence-number array of TS 33.102 Annex C and answers a stale challenge with a real AUTS. Then it shows two things the protocol does not do: a SIM that accepts AUTN has not checked which serving network sent it, and a SIM that refuses a replayed challenge can still be recognised from its refusal (Borgaonkar et al., 2019).

What is simulated: the phones, SIM cards, networks and radio. What is real: every MILENAGE call, every key derivation, every check. The f5** used in exhibit 05 and the Challenge is **this lab's own instantiation** of TS 33.102 Annex J (which defines f5** only by its inputs; MILENAGE defines none): f5**_K(RAND, MAC-S) = f5*_K(RAND ⊕ (MAC-S ‖ MAC-S)). **Not production software — a teaching demo.**

## Exhibits

1. **MILENAGE** — pick any of the 20 test sets; OPc, TEMP and the five rotated, constant-XORed encryptions; all seven outputs compared with TS 35.208 (Set 2 from TS 35.207, because TS 35.208 V19.0.0 prints Set 1 twice). Flip one bit of K.
2. **One authentication** — the twelve steps of TS 33.501 §6.1.3.2 with MILENAGE Test Set 19, each KDF input string shown byte by byte, a table of who holds which secret after each step, the V15.1.0 / V15.2.0 difference in when the serving network gets K_SEAF, and RES* altered in transit.
3. **Sequence numbers** — vectors for two serving networks used in either order, a replay, a flipped MAC bit, a home counter that jumps past Δ, an optional age limit, and resynchronisation from AUTS in §6.3.5's two branches: already in range, no reset (MAC-S not needed); or out of range, reset only after MAC-S verifies, with a forged AUTS refused and the counter unchanged. The modelled profile is Annex C's C.3.2, not every operator's policy.
4. **The serving network name** — the same challenge issued for network A and for network B has the same AUTN byte for byte; a phone in A accepts B's challenge with every check green (the negative claim); the mismatch surfaces later, at the SEAF. After that rejection no later message is sent; the stand-in key check appears only as a hypothetical diagnostic.
5. **Linked by a failure** — one captured challenge replayed to five phones under three refusal formats, the XOR of the concealed SQNs bit by bit, and Borgaonkar et al.'s Algorithm 1 reading how many calls the target made while away.
6. **Challenge** — `def adversary(oracle) -> int:` in Python: is the phone in your cell the one you are tracking?

## When to Use It

- To see MILENAGE as the one-page construction it is, and check it against the specification yourself.
- To see which 5G party holds which key at each step, and why the serving network's key arrives last.
- To see how a SIM decides a challenge is fresh, and how it and the home network get back in step.
- **Do NOT** read "the SIM accepted AUTN" as "the SIM knows which network it is talking to" (exhibit 04), or "the failure cause is hidden" as "the refusal is unlinkable" (exhibit 05).

## Live Demo

https://systemslibrarian.github.io/crypto-lab-5g-aka/

## What Can Go Wrong

A fake base station can relay a challenge issued for another serving network, and the SIM accepts it: AUTN carries no serving network name, so only RES* and K_SEAF — checked later — reveal the mismatch (Basin et al. 2018, §5.2.2). A SIM that refuses a replayed challenge says why in Release 15, which names the phone (Arapinis et al.); merging the two causes does not help, because the concealed sequence number in AUTS is masked with f5*_K(RAND), the same mask every time the same challenge is replayed, so two refusals XOR to the difference of the counters (Borgaonkar et al. 2019).

## Real-World Usage

- MILENAGE is the example algorithm set of TS 35.206 for the 3GPP authentication functions; TUAK (TS 35.231) is the other set 3GPP specifies. An operator chooses its own.
- 5G AKA is one of the two primary authentication methods of TS 33.501 (the other is EAP-AKA′). TS 33.501 V15.1.0 (June 2018) sent K_SEAF to the serving network with the challenge; from V15.2.0 (September 2018) it is sent only after the home network has confirmed RES*.
- TS 33.102 added the informative f5** annex in V17.0.0 (March 2022), citing Borgaonkar et al.; it is a home-network option, not a mandatory change.

## How to Run Locally

```bash
npm ci
npm run dev          # http://localhost:5173/crypto-lab-5g-aka/
npm test             # unit tests (Vitest)
npm run test:e2e:all # accessibility gate + claims suite (Playwright, builds first)
npm run test:python  # native Python kit and shared fixtures
npm run test:mutations
npm run test:student-mutations
python3 docs/reference/derive_5g_vectors.py   # the brief's independent 5G values (needs the `cryptography` package)
```

## Build & Verify

- **Unit tests (Vitest): 46 tests in 6 files** — AES-128 against FIPS 197 C.1, all 20 TS 35.208 Rijndael sets and node:crypto; SHA-256 and HMAC against node:crypto; MILENAGE: every function of all 20 test sets, and TS 35.207's intermediate values for sets 1 to 6; the KDF against RFC 9048 Appendix D; K_AUSF, XRES*, HXRES*, K_SEAF and K_AMF against the brief's independently computed values; AUTS and resynchronisation; the USIM's MAC, freshness, Δ and age-limit checks; the twelve-step run; the serving-network-name fixture; the XOR identity and Algorithm 1; the Challenge and its fail-closed paths; shared fixtures; the reading list; and from the 2027-01-01 review, §6.3.5's two resynchronisation branches (in range, no reset; out of range, a forged AUTS refused with the counter unchanged, then a verified reset), the in-range test at Δ and Δ + 1, and SQN, SEQ and IND refused at the module boundary.
- **Native Python kit: 14 tests** — its own AES-128 and MILENAGE (checked against three test sets), the same game rebuilt from the page's recorded tapes with every view compared byte for byte, the worked program and control, an oracle that offers `recorded` and `replay` and nothing else in a separate process, caught misuse, answers sent as on the page, async programs, the 4-second limit and the `run_game.py` command. Passes on Python 3.13 and 3.14.
- **Claims suite (Playwright): 25 tests** — ten displayed-claim tests that re-derive each exhibit's published data with node:crypto's AES and HMAC (MILENAGE for three sets and a flipped key, every KDF string and key of the run, every USIM decision, the negative-claim fixture and its retirement, every AUTS and XOR of the linking table, Algorithm 1, both resynchronisation branches re-judged from the raw AUTS, response verification kept apart from key confirmation, and the review's scope and terminology notes), the reading section, and fourteen Challenge tests (identity, exact runs, fail-closed paths, lifecycle, sharing, accessibility states).
- **Maintenance controls: 12 tests** on the workflow, pinning and provenance, run before every build.
- **Mutation ledgers: 39 of 39 killed** — 27 in `scripts/mutate.mjs` (MILENAGE rotations, constants, OPc and f5 bits; the KDF length field, RES*'s half, HXRES*'s input; the SEAF's comparison; the USIM's MAC check, freshness test and Δ; AUTS concealment, MAC-S verification, f5**'s MAC-S input, the linking threshold, Algorithm 1's bit; the step-5 key hand-over; a wrong displayed value; both §4.1d bites; an accessibility bite; and six from the 2027-01-01 review: the in-range branch never taken, a refused AUTS that still resets, the in-range test at Δ + 1, the stand-in key check shown as an actual check after a rejection, IND 32 accepted, the two-AMF note dropped) and 12 in `mutations/check-student-challenge.mjs` (scorer, hidden bit, phone assignment, the recorded AUTS, the f5** and merged formats, the idle target, the replay limit and argument check, the answer check, sticky failure, the random source); evidence in `mutations/observed.json` and `docs/evidence/student-challenge-mutations.json`.
- **Accessibility gate: 4 full-drive tests** — axe-core WCAG 2.1 A/AA, arithmetic and non-text contrast, reflow at 380px, scroll-region and focus oracles over every driven state in dark and light, including both resynchronisation outcomes of TS 33.102 §6.3.5 (already in range, no reset; a forged AUTS refused).

## Claim-to-evidence table

The full table is in [claims.md](claims.md).

## Negative claim

> A USIM that accepts AUTN has checked that its home network made the challenge and that it is fresh. It has not checked which serving network sent it: AUTN does not depend on the serving network name, so a challenge issued for one network is accepted in another, and the mismatch surfaces only later, in RES* and K_SEAF.

Evidence fixture (exhibit 04): the challenge requested by network B, the phone believing it is in network A. MAC ✓, SQN fresh ✓, AMF separation bit ✓, RES* computed ✓ — **AUTN ACCEPTED — AND ISSUED FOR ANOTHER SERVING NETWORK**.

## Notes on the brief

The brief, written before the build, is in [docs/brief.md](docs/brief.md); its independent 5G values come from [docs/reference/derive_5g_vectors.py](docs/reference/derive_5g_vectors.py). The DOI and source checks are in [docs/doi-verification.json](docs/doi-verification.json). The outside review of 2027-01-01 and what changed are in [docs/review-2027-01-01.md](docs/review-2027-01-01.md).

## Performance

Everything runs on the main thread. One MILENAGE call is six AES-128 encryptions; a full 5G AKA run is a few dozen AES blocks and HMACs — well under a millisecond each. The counter attack makes about 150 MILENAGE calls.

## Non-goals

SUCI and its ECIES profiles (see Iron Letter), EAP-AKA′ as a protocol, NAS and radio keys below K_AMF (see Air Stream), TUAK, the 256-bit-key variant, real radio and SIM cards, side channels on MILENAGE, and any claim about a real operator's configuration.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **MILENAGE.** 3GPP, “Specification of the MILENAGE algorithm set: An example algorithm set for the 3GPP authentication and key generation functions f1, f1*, f2, f3, f4, f5 and f5*; Document 2: Algorithm specification,” TS 35.206 V19.0.0 (Release 19), October 2025. [3GPP TS 35.206 V19.0.0](https://www.3gpp.org/ftp/Specs/archive/35_series/35.206/35206-j00.zip). MILENAGE: Clause 4.1 defines the whole algorithm set on one page: OPc, TEMP, the five rotated and constant-XORed encryptions, and which bits of OUT1 to OUT5 are f1, f1*, f2, f3, f4, f5 and f5*.
- **MILENAGE test sets.** 3GPP, “Specification of the MILENAGE algorithm set … Document 4: Design conformance test data,” TS 35.208 V19.0.0 (Release 19), October 2025. [3GPP TS 35.208 V19.0.0](https://www.3gpp.org/ftp/Specs/archive/35_series/35.208/35208-j00.zip). MILENAGE: Twenty test sets with every function’s output, and twenty for the block cipher alone. Its Test Set 2 repeats Set 1; the real Set 2 is in the implementers’ test data, TS 35.207, with the intermediate values.
- **The block cipher.** National Institute of Standards and Technology, “Advanced Encryption Standard (AES),” FIPS 197, November 26, 2001, updated May 9, 2023 (FIPS 197-upd1). [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1). MILENAGE: AES-128, the block cipher E_K that MILENAGE names as its kernel; Appendix C.1 is the check the page runs first.
- **5G AKA.** 3GPP, “Security architecture and procedures for 5G system,” TS 33.501 V15.20.0 (Release 15), June 2026. [3GPP TS 33.501 V15.20.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-fk0.zip). One authentication: Clause 6.1.3.2 lists the twelve steps this exhibit walks, and Annex A gives each derivation’s FC value and inputs: K_AUSF (A.2), RES* (A.4), HRES* (A.5), K_SEAF (A.6), K_AMF (A.7). Version 15.1.0 of the same clause still sent K_SEAF with the challenge. The serving network name: Clause 6.1.1.4: the serving network name binds the anchor key and RES* to the serving network. AUTN, checked in step 7, does not contain it.
- **The KDF.** 3GPP, “Generic Authentication Architecture (GAA); Generic Bootstrapping Architecture (GBA),” TS 33.220 V19.1.0 (Release 19), January 2026, Annex B. [3GPP TS 33.220 V19.1.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.220/33220-j10.zip). One authentication: Annex B.2.0: the string S = FC, then each parameter followed by its two-byte length, and the derived key HMAC-SHA-256(Key, S).
- **Published KDF vectors.** J. Arkko, V. Lehtovirta, V. Torvinen and P. Eronen, “Improved Extensible Authentication Protocol Method for 3GPP Mobile Network Authentication and Key Agreement (EAP-AKA′),” RFC 9048, October 2021. [doi:10.17487/RFC9048](https://doi.org/10.17487/RFC9048). One authentication: Appendix D runs MILENAGE Test Set 19 and derives CK′ and IK′ through the same KDF: published values the page’s KDF code reproduces before it derives any 5G key.
- **A formal analysis.** David Basin, Jannik Dreier, Lucca Hirschi, Saša Radomirovic, Ralf Sasse and Vincent Stettler, “A Formal Analysis of 5G Authentication,” ACM CCS 2018, pp. 1383–1396. [doi:10.1145/3243734.3243846](https://doi.org/10.1145/3243734.3243846). One authentication: A Tamarin model of 5G AKA. Section 5.2.1 shows that when K_SEAF and the SUPI reach the serving network in different messages, it can pair a key with the wrong subscriber unless its channel to the home network is binding. The serving network name: Section 5.2.2: before key confirmation the subscriber has no agreement with the serving network; section 5.3.3 proposes putting the serving network name inside the MAC, or a key-confirmation message from the serving network. Neither is standardised. Linked by a failure: Section 5.2.3 finds the failure-message traceability attack automatically in 5G AKA.
- **Sequence numbers and AUTS.** 3GPP, “3G security; Security architecture,” TS 33.102 V19.1.0 (Release 19), June 2025. [3GPP TS 33.102 V19.1.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.102/33102-j10.zip). Sequence numbers: Clause 6.3.3 gives the USIM’s order of checks and AUTS; clause 6.3.5 the home network’s resynchronisation; Annex C the SEQ and IND split, the 32-entry array, the limit Δ and the optional age limit. Linked by a failure: Annex J, informative since version 17: an f5** that also takes MAC-S, so that the mask changes whenever SQN does. MILENAGE defines none; the lab’s instantiation is labelled as its own.
- **Failure messages that link.** Myrto Arapinis, Loretta Ilaria Mancini, Eike Ritter and Mark Ryan, “Formal Analysis of UMTS Privacy,” arXiv:1109.2066, 2011. [doi:10.48550/arXiv.1109.2066](https://doi.org/10.48550/arXiv.1109.2066). Linked by a failure: Replaying an old challenge makes the owner answer with a synchronisation failure and everyone else with a MAC failure. Their fix sends one error message for both; it was verified in a model without the XOR function. Challenge: The Rel-15 exercise: the failure cause alone names the phone.
- **The XOR in AUTS.** Ravishankar Borgaonkar, Lucca Hirschi, Shinjo Park and Altaf Shaik, “New Privacy Threat on 3G, 4G, and Upcoming 5G AKA Protocols,” Proceedings on Privacy Enhancing Technologies 2019(3), pp. 108–127. [doi:10.2478/popets-2019-0039](https://doi.org/10.2478/popets-2019-0039). Linked by a failure: The concealed SQN in AUTS is SQN XOR f5*(K, RAND), so two refusals of one RAND XOR to SQN XOR SQN. Section 3.2 turns that into the counter’s low bits (Algorithm 1), section 4.3 into linking that survives merged failure messages. Challenge: The linking attack the merged-format exercise runs, and the limit of their own fix when the counter has not moved.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Iron Letter](https://systemslibrarian.github.io/crypto-lab-iron-letter/)
- [Air Stream](https://systemslibrarian.github.io/crypto-lab-air-stream/)
- [Misty Lens](https://systemslibrarian.github.io/crypto-lab-misty-lens/)
- [AKE Ladder](https://systemslibrarian.github.io/crypto-lab-ake-ladder/)

<!-- END GENERATED RELATED DEMOS -->

## Challenge and Python kit

The final tab uses the shared Challenge component and self-hosted Pyodide. You captured a challenge the target accepted and recorded the target refusing it once. Your Python `adversary(oracle)` calls `oracle.recorded()` and `oracle.replay()` and returns 1 if the phone in your cell is the target, 0 if not.

- **Rel-15: the failure cause is on the air** — advantage 1.
- **One failure message for every cause** — advantage 1 (the XOR of the concealed SQNs).
- **f5\*\* (the lab's instantiation)** — advantage 0.
- **f5\*\*, but the target made no call in between** — advantage 1 (the AUTS repeats).

Download `5g-aka-python-kit.zip` from the panel for `oracle.py`, `run_game.py`, the starter, worked solutions, shared fixtures and native tests. The contract and derivations are in [docs/attack-challenge.md](docs/attack-challenge.md).

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
