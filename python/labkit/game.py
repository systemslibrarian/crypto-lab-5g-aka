"""Native mirror of the 5G AKA Challenge: is the phone in the cell the target?

The page (src/challenge/link-game.ts) and this kit build the same game from the
same 88-byte tape, each with its own AES-128 and MILENAGE. tests/test_kit.py
rebuilds the page's recorded games and compares every view byte for byte.
"""

import secrets

from .aka import make_phone, over_the_air, split_sqn, vector, xor

GAME_BYTES = 88
MAX_RECORDED = 4
MAX_REPLAYS = 3

EXERCISES = {
    "rel15": {"format": "rel15", "idle": False},
    "merged": {"format": "merged", "idle": False},
    "f5ss": {"format": "merged-f5ss", "idle": False},
    "f5ss-idle": {"format": "merged-f5ss", "idle": True},
}

# The same refusal texts as the page.
NO_ARGS_MESSAGE = "recorded() and replay() take no arguments."
RECORDED_LIMIT_MESSAGE = f"recorded() may be called at most {MAX_RECORDED} times in one game."
REPLAY_LIMIT_MESSAGE = f"replay() may be called at most {MAX_REPLAYS} times in one game."
RETURN_MESSAGE = "Return your guess: 1 if the phone is the target, 0 if it is not."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def setup(exercise, tape):
    """Build the game a tape describes: (bit, captured rand, autn, first view, phone usim, calls)."""
    ex = EXERCISES[exercise]
    fmt = ex["format"]
    bit = tape[0] & 1
    target = make_phone(tape[1:17], tape[17:33], 1 + int.from_bytes(tape[81:83], "big"), tape[85] % 32)
    other = make_phone(tape[33:49], tape[49:65], 1 + int.from_bytes(tape[83:85], "big"), tape[86] % 32)
    rand = tape[65:81]
    calls = 0 if ex["idle"] else 1 + tape[87] % 16
    autn = vector(target.k, target.opc, rand, max(target.seq_ms) + 1, tape[85] % 32)
    if target.authenticate(rand, autn, fmt)[0] != "accepted":
        raise GameError("the captured challenge was refused")
    first = over_the_air(target.authenticate(rand, autn, fmt), fmt)
    for i in range(1, calls + 1):
        _, ind = split_sqn(target.sqn_ms())
        honest_rand = xor(rand, bytes([i]) * 16)
        if target.authenticate(honest_rand, vector(target.k, target.opc, honest_rand, max(target.seq_ms) + 1, ind), fmt)[0] != "accepted":
            raise GameError("an honest authentication was refused")
    return bit, rand, autn, first, (target if bit == 1 else other), calls


class LinkGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle
    with the methods recorded and replay and nothing else, as the page does.
    """

    def __init__(self, exercise="rel15", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        tape = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(tape, (bytes, bytearray)) or len(tape) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._format = EXERCISES[exercise]["format"]
        self._bit, self._rand, self._autn, self._first, self._phone, self.calls = setup(exercise, bytes(tape))
        self._recorded = 0
        self._replays = 0
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    @staticmethod
    def _no_args(argument):
        return argument is None or (type(argument) is list and len(argument) == 0)

    def recorded(self, argument=None):
        self._check_open()
        if not self._no_args(argument):
            self._fail(GameError(NO_ARGS_MESSAGE))
        if self._recorded >= MAX_RECORDED:
            self._fail(GameError(RECORDED_LIMIT_MESSAGE))
        self._recorded += 1
        return {"rand": self._rand.hex(), "autn": self._autn.hex(), "first": dict(self._first)}

    def replay(self, argument=None):
        self._check_open()
        if not self._no_args(argument):
            self._fail(GameError(NO_ARGS_MESSAGE))
        if self._replays >= MAX_REPLAYS:
            self._fail(GameError(REPLAY_LIMIT_MESSAGE))
        self._replays += 1
        return over_the_air(self._phone.authenticate(self._rand, self._autn, self._format), self._format)

    def finish(self, answer):
        """Score once: True when the guess is the hidden bit."""
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return answer == self._bit
