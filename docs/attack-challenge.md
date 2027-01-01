# Challenge: is the phone in your cell the one you are tracking?

The Challenge tab and the Python kit run the same game. You run a fake base
station. You captured a 5G challenge (RAND, AUTN) that the target's SIM
accepted, and you replayed it once to the target and recorded the refusal. Now
a phone is in your cell. Replay the captured challenge to it and decide whether
it is the target.

## Game contract

- **One game.** The page draws 88 random bytes with one `crypto.getRandomValues`
  call, the kit with one `secrets.token_bytes` call. Byte 0's low bit is the
  hidden bit b (1: the phone is the target). Bytes 1–32 are the target's K and
  OPc, bytes 33–64 another subscriber's, bytes 65–80 the captured RAND, bytes
  81–86 the two SIMs' counters (SEQ between 1 and 65536, IND 0 to 31), byte 87
  the number of authentications the target made in between (1 to 16; 0 in
  `f5ss-idle`). The two builds read the tape identically.
- **What happened before the game.** The target's SIM accepted the captured
  challenge (real MILENAGE, the real checks of TS 33.102 §6.3.3 and Annex C).
  You replayed it: the target refused it, and you recorded the refusal. The
  target then authenticated elsewhere, each time with the next SEQ.
- **Exercises.** `rel15` (the refusal names its cause: `mac-failure`, or
  `synch-failure` with AUTS), `merged` (every refusal is `auth-failure` and
  carries AUTS, Conc = SQN_MS ⊕ f5*_K(RAND)), `f5ss` (merged, Conc = SQN_MS ⊕
  f5**_K(RAND, MAC-S) — the lab's instantiation of TS 33.102 Annex J:
  f5**_K(RAND, MAC-S) = f5*_K(RAND ⊕ (MAC-S ‖ MAC-S))), `f5ss-idle` (as `f5ss`,
  but the target made no call in between).
- **Oracles.** `oracle.recorded()` returns `{"rand", "autn", "first": {"cause",
  "auts"}}`, at most 4 calls. `oracle.replay()` sends the captured challenge to
  the phone in the cell and returns `{"cause", "auts"}`, at most 3 calls. Hex
  strings; `"auts"` is `None` when no AUTS was sent. No arguments.
- **Answer.** `0` or `1` (Python's `True` and `False` arrive as 1 and 0, as the page's Python bridge delivers them). You win when it equals b.
- **Fail-closed.** An argument, a call over a limit, an answer that is not 0 or
  1, an exception or a time-out (4 seconds per game) stops the batch, and the
  batch gives no success rate.

## Predictions derived before implementation

- `rel15`: the target checks the MAC, finds it valid, refuses the old SQN:
  `synch-failure`. The other phone's MAC check fails: `mac-failure`. Reading
  the cause wins every game. Advantage 1.
- `merged`: both phones send `auth-failure` with AUTS. For the target,
  Conc⁰ ⊕ Conc = SQN_MS¹ ⊕ SQN_MS², because f5*_K(RAND) is the same both times;
  both counters are below 2^22, so the XOR is below 2^22. For the other phone the
  XOR involves two independent f5* outputs and is uniform over 48 bits, below
  2^24 with probability 2^-24. The rule "XOR below 2^24 means the target" wins
  with probability 1 − 2^-25. Advantage 1 − 2^-24, which no run of a thousand
  games can tell from 1.
- `f5ss`: the target made at least one authentication, so SQN_MS changed, so
  MAC-S changed, so the mask changed: the XOR is as random for the target as for
  the other phone. Nothing else in the view depends on b. Success ½,
  advantage 0.
- `f5ss-idle`: SQN_MS did not change, so MAC-S and the mask did not: the AUTS
  repeats exactly. Advantage 1. (Borgaonkar et al. §7.1 note the same limit of
  their own fix.)
- **Worked program** (cause if visible, else XOR below 2^24): advantage 1, 1,
  0, 1. **Control** (the cause alone): advantage 1, 0, 0, 0.

The unit suite plays both programs on seeded tapes; the Python suite rebuilds
the page's recorded games from their tapes with its own AES and MILENAGE,
compares every view, and runs both programs through the separate-process
runner.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- An advantage near 0 in `f5ss` describes these programs against this
  instantiation; it does not prove f5** unlinkable, and says nothing about
  other identifiers a real phone sends.
- These results concern this game: one captured challenge, one other
  subscriber, SEQ steps of one.

## Further reading

- **MILENAGE.** 3GPP TS 35.206 V19.0.0. [3GPP TS 35.206 V19.0.0](https://www.3gpp.org/ftp/Specs/archive/35_series/35.206/35206-j00.zip)
- **MILENAGE test sets.** 3GPP TS 35.208 V19.0.0. [3GPP TS 35.208 V19.0.0](https://www.3gpp.org/ftp/Specs/archive/35_series/35.208/35208-j00.zip)
- **The block cipher.** NIST, FIPS 197-upd1. [doi:10.6028/NIST.FIPS.197-upd1](https://doi.org/10.6028/NIST.FIPS.197-upd1)
- **5G AKA.** 3GPP TS 33.501 V15.20.0. [3GPP TS 33.501 V15.20.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-fk0.zip)
- **The KDF.** 3GPP TS 33.220 V19.1.0, Annex B. [3GPP TS 33.220 V19.1.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.220/33220-j10.zip)
- **Published KDF vectors.** Arkko, Lehtovirta, Torvinen and Eronen, RFC 9048, 2021. [doi:10.17487/RFC9048](https://doi.org/10.17487/RFC9048)
- **A formal analysis.** Basin, Dreier, Hirschi, Radomirovic, Sasse and Stettler, “A Formal Analysis of 5G Authentication,” ACM CCS 2018. [doi:10.1145/3243734.3243846](https://doi.org/10.1145/3243734.3243846)
- **Sequence numbers and AUTS.** 3GPP TS 33.102 V19.1.0. [3GPP TS 33.102 V19.1.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.102/33102-j10.zip)
- **Failure messages that link.** Arapinis, Mancini, Ritter and Ryan, “Formal Analysis of UMTS Privacy,” arXiv 2011. [doi:10.48550/arXiv.1109.2066](https://doi.org/10.48550/arXiv.1109.2066)
- **The XOR in AUTS.** Borgaonkar, Hirschi, Park and Shaik, “New Privacy Threat on 3G, 4G, and Upcoming 5G AKA Protocols,” PoPETs 2019. [doi:10.2478/popets-2019-0039](https://doi.org/10.2478/popets-2019-0039)
