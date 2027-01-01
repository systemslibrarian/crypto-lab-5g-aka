import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createLinkGame, EXERCISES, MAX_REPLAYS, type ExerciseId } from './challenge/link-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `def adversary(oracle) -> int:
    rec = oracle.recorded()
    now = oracle.replay()
    # A visible cause gives the phone away.
    if now["cause"] == "synch-failure":
        return 1
    if now["cause"] == "mac-failure":
        return 0
    # One message for every failure: compare the concealed SQNs.
    # Same phone, same RAND: Conc XOR Conc = SQN_MS XOR SQN_MS, a small number.
    a = int(rec["first"]["auts"][:12], 16)
    b = int(now["auts"][:12], 16)
    return 1 if (a ^ b) < 2 ** 24 else 0
`;

export const PYTHON_CONTROL = `def adversary(oracle) -> int:
    # Control: read the failure cause and nothing else.
    now = oracle.replay()
    return 1 if now["cause"] == "synch-failure" else 0
`;

export const PYTHON_STARTER = `def adversary(oracle) -> int:
    # What you captured: the challenge, and the target's first refusal of it.
    rec = oracle.recorded()
    # rec["rand"], rec["autn"]: hex strings.
    # rec["first"]: {"cause": ..., "auts": hex string or None}
    #
    # Send the captured challenge to the phone in the cell (at most 3 times).
    now = oracle.replay()
    # now["cause"]: "synch-failure", "mac-failure" or "auth-failure"
    # now["auts"]: 28 hex digits (Conc(SQN_MS), then MAC-S) or None
    #
    # TODO: return 1 if the phone is the target, else 0. This guesses.
    return 1
`;

const JS_WORKED = `async function adversary(oracle) {
  const rec = await oracle.recorded();
  const now = await oracle.replay();
  if (now.cause === 'synch-failure') return 1;
  if (now.cause === 'mac-failure') return 0;
  const a = BigInt('0x' + rec.first.auts.slice(0, 12));
  const b = BigInt('0x' + now.auts.slice(0, 12));
  return (a ^ b) < 2n ** 24n ? 1 : 0;
}`;
const JS_CONTROL = `async function adversary(oracle) {
  const now = await oracle.replay();
  return now.cause === 'synch-failure' ? 1 : 0;
}`;
const starter = `async function adversary(oracle) {
  await oracle.recorded();
  await oracle.replay();
  return 1;
}`;

const apiHint = 'async function adversary(oracle) returns 1 (the phone is the target) or 0. await oracle.recorded() returns the captured challenge and the target’s first refusal; await oracle.replay() sends the captured challenge to the phone in the cell.';
const pythonApiHint = `def adversary(oracle) -> int: return 1 if the phone in the cell is the target, else 0. oracle.recorded() returns {"rand", "autn", "first": {"cause", "auts"}} (at most 4 calls). oracle.replay() returns {"cause", "auts"} from the phone in the cell (at most ${MAX_REPLAYS} calls). Hex strings throughout; "auts" is None when no AUTS was sent.`;

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def adversary(oracle) -&gt; int</code>. It returns <code>1</code> if the phone in the cell is the target and <code>0</code> if it is not.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>now = oracle.replay()</code>. A program that starts with <code>async def</code> must write <code>await oracle.replay()</code>.'],
  ['Return shapes', 'Both views are dicts of hex strings. The concealed sequence number is the first 12 hex digits of AUTS: <code>int(now["auts"][:12], 16)</code>; <code>^</code> is XOR.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in hex strings and Python integers. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = '5g-aka';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = '5g-aka';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string; control: string }>> = {
  rel15: { best: 'Advantage 1', why: 'The target checks the MAC, finds it valid and refuses the old SQN: a synchronisation failure. Any other phone’s MAC check fails: a MAC failure. The cause alone names the phone — the attack Arapinis et al. describe and Basin et al. find in 5G AKA.', control: 'Advantage 1: the cause is enough here.' },
  merged: { best: 'Advantage 1 (a false match needs another phone’s 48-bit XOR to fall below 2^24)', why: 'Every failure now sends an AUTS under one cause. But the target conceals SQN_MS with f5*_K(RAND), the same mask both times, so the two concealed values XOR to SQN_MS¹ ⊕ SQN_MS²: a few bits. Another phone’s mask is unrelated, and its XOR fills 48 bits (Borgaonkar et al. §4.3).', control: 'Advantage 0: the cause no longer says anything.' },
  f5ss: { best: 'Advantage 0', why: 'The lab’s instantiation of TS 33.102 Annex J’s f5** mixes MAC-S into the mask. The target has authenticated at least once since your first replay, so SQN_MS, MAC-S and the mask have all changed: the XOR is as random for the target as for anyone.', control: 'Advantage 0.' },
  'f5ss-idle': { best: 'Advantage 1', why: 'The same f5**, but the target made no call between your replays. SQN_MS did not change, so MAC-S did not, so the mask did not: the AUTS repeats exactly. Borgaonkar et al. note the same limit of their own fix.', control: 'Advantage 0.' },
};

function exercise(id: ExerciseId): StudentExercise<0 | 1> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `You captured a challenge (RAND, AUTN) the target accepted, and recorded the target refusing it once. ${ex.idle ? 'The target made no authentication since.' : 'The target has made between 1 and 16 authentications since.'} A phone is in your cell: the target or another subscriber of the same operator, with equal probability. Replay the challenge and decide.`,
    inputHint: 'oracle.replay() returns the phone’s refusal as it appears on the radio: its cause and, when one is sent, its AUTS.',
    apiHint,
    metric: {
      kind: 'distinguishing',
      explanation: `Success rate = right guesses ÷ games; advantage = 2 × success rate − 1. Each game draws two new subscribers (K and OPc), new SQN counters and a new hidden bit. The best possible here: ${e.best}. An advantage near zero describes this program; it does not prove the format unlinkable.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Real MILENAGE and the real USIM checks (TS 33.102 §6.3.3, Annex C): the target’s USIM verifies the MAC, refuses the stale SQN and builds AUTS; the other phone’s MAC check fails. What you see is what the format puts on the air.',
      budget: `oracle.recorded() up to 4 times and oracle.replay() up to ${MAX_REPLAYS} times in each game.`,
      predict: 'Before you run: in which formats can you tell the target from another phone, and what would a format need to stop you?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Read the cause; failing that, XOR the concealed SQNs',
      prediction: e.best,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: the failure cause alone',
        prediction: e.control,
        explanation: 'The control shows what merging the failure causes buys — and, in the second exercise, what it does not.',
      },
    },
    createGame: () => createLinkGame(id),
  };
}

export const linkExercises: readonly StudentExercise<0 | 1>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountLinkChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: linkExercises,
    kind: 'Distinguish',
    level: 'Advanced',
    goal: 'Replay a captured 5G challenge and write a Python program that tells whether the phone in your cell is the subscriber you are tracking — then find the failure format that stops you.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'A phone refuses a challenge it has already used, and the refusal travels over the air. You captured one challenge the target accepted and recorded the target refusing it. Replay it to the phone in your cell and read its refusal. Four exercises change what a refusal carries, from the Release 15 format to this lab’s version of a fix the specification suggests.',
    rules: `Your program may call oracle.recorded() up to 4 times and oracle.replay() up to ${MAX_REPLAYS} times, with no arguments, and must return 0 or 1. You win when the answer matches the hidden bit. A call over the limit, an argument, an answer that is not 0 or 1, an error or a timeout stops the whole batch.`,
    runtimeHint: 'Each game runs your program again from the start, with new subscribers and keys. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, what the phone sent back to your replays.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict the advantage of the worked program and of the control in each exercise.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why merging the two failure causes stops the control but not the worked program.',
        'Exhibit 05 runs the same replays on five phones. Say what the fourth exercise shows about f5**, and what else a fix would need.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured advantages, and one paragraph on what the USIM’s refusal reveals.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-5g-aka/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 20,
    maxTrials: 1000,
    pythonKit: { href: '5g-aka-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: '5g-aka-linking-experiment.json',
    onMount: adaptQuickReference,
  });
}
