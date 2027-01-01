import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.aka import aes_encrypt, milenage, opc_of  # noqa: E402
from labkit.game import (  # noqa: E402
    CLOSED_MESSAGE,
    EXERCISES,
    GAME_BYTES,
    MAX_REPLAYS,
    NO_ARGS_MESSAGE,
    RECORDED_LIMIT_MESSAGE,
    REPLAY_LIMIT_MESSAGE,
    RETURN_MESSAGE,
    GameError,
    LinkGame,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "linker.py").read_text(encoding="utf-8")
GOOD = "def adversary(oracle):\n    oracle.replay()\n    return 1\n"
h = bytes.fromhex

# TS 35.208 V19.0.0 Test Sets 1 and 19, and TS 35.207 V19.0.0 Test Set 2 (copied from the specifications).
SETS = [
    dict(k="465b5ce8b199b49faa5f0a2ee238a6bc", rand="23553cbe9637a89d218ae64dae47bf35", sqn="ff9bb4d0b607", amf="b9b9",
         op="cdc202d5123e20f62b6d676ac72cb318", opc="cd63cb71954a9f4e48a5994e37a02baf", f1="4a9ffac354dfafb3", f1s="01cfaf9ec4e871e9",
         f2="a54211d5e3ba50bf", f5="aa689c648370", f3="b40ba9a3c58b2a05bbf0d987b21bf8cb", f4="f769bcd751044604127672711c6d3441", f5s="451e8beca43b"),
    dict(k="0396eb317b6d1c36f19c1c84cd6ffd16", rand="c00d603103dcee52c4478119494202e8", sqn="fd8eef40df7d", amf="af17",
         op="ff53bade17df5d4e793073ce9d7579fa", opc="53c15671c60a4b731c55b4a441c0bde2", f1="5df5b31807e258b0", f1s="a8c016e51ef4a343",
         f2="d3a628ed988620f0", f5="c47783995f72", f3="58c433ff7a7082acd424220f2b67c556", f4="21a8c1f929702adb3e738488b9f5c5da", f5s="30f1197061c1"),
    dict(k="5122250214c33e723a5dd523fc145fc0", rand="81e92b6c0ee0e12ebceba8d92a99dfa5", sqn="16f3b3f70fc2", amf="c3ab",
         op="c9e8763286b5b9ffbdf56e1297d0887b", opc="981d464c7c52eb6e5036234984ad0bcf", f1="2a5c23d15ee351d5", f1s="62dae3853f3af9d2",
         f2="28d7b0f2a2ec3de5", f5="ada15aeb7bb8", f3="5349fbe098649f948f5d2e973a81c00f", f4="9744871ad32bf9bbd1dd5ce54e3e2e5a", f5s="d461bc15475d"),
]


def tape(n):
    return lambda size: bytes((n * 97 + i * 61 + (i * i * n) % 251) % 256 for i in range(size))


def wins(exercise, source, games=range(6)):
    with run_game.Runner(source) as runner:
        return [runner.play(LinkGame(exercise, tape(g)))[0] for g in games]


def bits(exercise, games=range(6)):
    return [LinkGame(exercise, tape(g))._bit for g in games]


def play(source, exercise="rel15", n=0):
    return run_game.play(source, exercise, LinkGame(exercise, tape(n)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["adversary"]


class Replay:
    """An oracle that replays views the page recorded."""

    def __init__(self, views):
        self.views = list(views)

    def _next(self, method):
        v = self.views.pop(0)
        assert v["method"] == method, (v["method"], method)
        return v["view"]

    def recorded(self):
        return self._next("recorded")

    def replay(self):
        return self._next("replay")


class KitTests(unittest.TestCase):
    def test_aes_and_milenage_against_the_specifications(self):
        self.assertEqual(aes_encrypt(bytes(range(16)), h("00112233445566778899aabbccddeeff")).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
        for s in SETS:
            self.assertEqual(opc_of(h(s["k"]), h(s["op"])).hex(), s["opc"])
            m = milenage(h(s["k"]), h(s["opc"]), h(s["rand"]), h(s["sqn"]), h(s["amf"]))
            self.assertEqual({k: v.hex() for k, v in m.items()}, {k: s[k] for k in ("f1", "f1s", "f2", "f3", "f4", "f5", "f5s")})

    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        self.assertEqual(len(data["cases"]), 16)
        worked = load(WORKED)
        for case in data["cases"]:
            tape_bytes = h(case["bytes"])
            # The kit rebuilds the page's game from the same tape, with its own AES and MILENAGE:
            # every view must match byte for byte.
            game = LinkGame(case["exercise"], lambda n, t=tape_bytes: t)
            for v in case["worked"]["views"]:
                self.assertEqual(getattr(game, v["method"])([]), v["view"], case["exercise"])
            self.assertEqual(game._bit, case["worked"]["bit"])
            # The page's views, replayed through the kit's program: the same answer.
            self.assertEqual(worked(Replay(case["worked"]["views"])), case["worked"]["answer"], case["exercise"])
            self.assertEqual(case["worked"]["won"], case["worked"]["answer"] == case["worked"]["bit"])

    def test_worked_program_and_control_win_exactly_as_predicted(self):
        for exercise in ("rel15", "merged", "f5ss-idle"):
            self.assertEqual(wins(exercise, WORKED), [True] * 6, exercise)
        self.assertEqual(wins("f5ss", WORKED), [b == 0 for b in bits("f5ss")])
        self.assertEqual(set(bits("f5ss")), {0, 1})
        self.assertEqual(wins("rel15", CONTROL), [True] * 6)
        for exercise in ("merged", "f5ss", "f5ss-idle"):
            self.assertEqual(wins(exercise, CONTROL), [b == 0 for b in bits(exercise)], exercise)
        self.assertEqual(wins("rel15", STARTER), [b == 1 for b in bits("rel15")])

    def test_calls_arguments_answers_and_sticky_failure(self):
        for bad in (1, [0], "x", {"a": 1}):
            game = LinkGame("merged", tape(1))
            with self.assertRaisesRegex(GameError, re.escape(NO_ARGS_MESSAGE)):
                game.replay(bad)
            with self.assertRaisesRegex(GameError, re.escape(NO_ARGS_MESSAGE)):
                game.recorded([])
        many = LinkGame("merged", tape(2))
        for _ in range(MAX_REPLAYS):
            many.replay([])
        with self.assertRaisesRegex(GameError, re.escape(REPLAY_LIMIT_MESSAGE)):
            many.replay([])
        with self.assertRaisesRegex(GameError, re.escape(REPLAY_LIMIT_MESSAGE)):
            many.finish(1)
        rec = LinkGame("merged", tape(2))
        for _ in range(4):
            rec.recorded()
        with self.assertRaisesRegex(GameError, re.escape(RECORDED_LIMIT_MESSAGE)):
            rec.recorded()
        for answer in (2, -1, "1", 0.5, None, [1], True):
            g = LinkGame("rel15", tape(3))
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = LinkGame("rel15", tape(3))
        done.finish(1)
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.replay()
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            LinkGame("rel16", tape(1))
        self.assertEqual(list(EXERCISES), ["rel15", "merged", "f5ss", "f5ss-idle"])

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            LinkGame("rel15")
        source.assert_called_once_with(GAME_BYTES)

    def test_oracle_offers_recorded_and_replay_and_nothing_else(self):
        probe = (
            "def adversary(oracle):\n"
            "    assert dir(oracle) == ['recorded', 'replay'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: recorded, replay>', repr(oracle)\n"
            "    for name in ('_bit', '_phone', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.replay()\n"
            "    return 1\n"
        )
        play(probe, "rel15")

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ in ('LinkGame', 'Usim'):\n"
            "        return True\n"
            "    # The game's state: _bit is 0 or 1. (Python 3.14 keeps a dict of interned names,\n"
            "    # '_bit' -> '_bit', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_bit') if type(value) is dict else None\n"
            "    return type(v) is int and v in (0, 1)\n"
            "def adversary(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.replay()\n"
            "    return 1\n"
        )
        play(search, "rel15")
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = LinkGame("rel15", tape(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["adversary"](game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def adversary(oracle):\n    return oracle.bit\n", "The oracle has no method 'bit'. This game offers: recorded, replay."),
            ("def adversary(oracle):\n    oracle._used = False\n    return 1\n", "The oracle is read-only."),
            ("def adversary(oracle):\n    return oracle.finish(1)\n", "The oracle has no method 'finish'. This game offers: recorded, replay."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def adversary(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return 1\n"
        for before, call, message in (
            ("", "oracle.replay(1)", NO_ARGS_MESSAGE),
            ("    oracle.replay()\n    oracle.replay()\n    oracle.replay()\n", "oracle.replay()", REPLAY_LIMIT_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = LinkGame("merged", tape(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "merged", game)
            with self.assertRaises(GameError):
                game.finish(1)

    def test_answers_travel_as_on_the_page(self):
        self.assertTrue(play("def adversary(oracle):\n    now = oracle.replay()\n    return now['cause'] == 'synch-failure'\n", "rel15")[0])
        for answer, message in (("2", RETURN_MESSAGE), ("'1'", RETURN_MESSAGE), ("[1]", RETURN_MESSAGE),
                                ("0.5", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def adversary(oracle):\n    oracle.replay()\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def adversary(oracle):\n    now = await oracle.replay()\n    return 1 if now['cause'] == 'synch-failure' else 0\n"
        forgotten = "async def adversary(oracle):\n    oracle.replay()\n    return 1\n"
        self.assertTrue(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def adversary(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef adversary(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef adversary(oracle):\n    time.sleep(3)\n    return 1\n", "rel15", LinkGame("rel15", tape(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "merged", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("merged: 5/5 right; success 1.0000; advantage 1.0000", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def adversary(oracle) -> int:\n    return oracle.bit\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "f5ss", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'bit'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "linker.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
