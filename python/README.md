# 5G AKA — Python kit

Replay a captured 5G challenge and decide whether the phone in your cell is the
subscriber you are tracking, in plain Python.

```bash
python run_game.py starters/linker.py --exercise rel15
python run_game.py solutions/worked.py --exercise merged --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def adversary(oracle) -> int:`. It may call
`oracle.recorded()` (up to 4 times: the captured RAND and AUTN, and the target's
first refusal) and `oracle.replay()` (up to 3 times: the phone in the cell's
refusal of the captured challenge), and returns 1 if the phone is the target, 0
if it is not.

As on the page, your program runs in a separate Python process. It receives an
oracle with the methods `recorded` and `replay` and nothing else. An argument, a
call over a limit, an answer that is not 0 or 1, an exception or more than 4
seconds ends the whole run.

## Exercises

- `rel15`: the refusal names its cause (MAC failure, or synchronisation failure with AUTS).
- `merged`: one failure message for both causes, always with AUTS; Conc = SQN_MS ⊕ f5*_K(RAND).
- `f5ss`: merged, with AUTS concealed by the lab's instantiation of TS 33.102
  Annex J's f5**: f5**_K(RAND, MAC-S) = f5*_K(RAND ⊕ (MAC-S ‖ MAC-S)).
- `f5ss-idle`: as `f5ss`, but the target made no authentication in between.

## Files

- `labkit/aka.py` — the kit's own AES-128 (FIPS 197), MILENAGE (TS 35.206),
  USIM checks and AUTS, written separately from the page's TypeScript.
- `labkit/game.py` — the game, built from an 88-byte tape exactly as the page builds it.
- `fixtures/cases.json` — sixteen games the page ran, with their tapes and the
  views the worked program saw; the tests rebuild each game from its tape and
  compare every view byte for byte.
- `starters/linker.py` — replays once and guesses.
- `solutions/worked.py` — reads the cause; failing that, XORs the concealed SQNs:
  advantage 1, 1, 0, 1.
- `solutions/control.py` — the cause alone: advantage 1, 0, 0, 0.
