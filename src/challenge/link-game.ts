/**
 * The Challenge: is the phone in the cell the subscriber whose challenge you captured?
 *
 * Each game draws a hidden bit b, a target subscriber and one other subscriber of
 * the same operator (fresh K and OPc each, real MILENAGE), and their USIMs' SQN
 * state. The target accepted a challenge (RAND, AUTN) that you captured, and you
 * replayed it to the target once, recording its refusal (oracle.recorded()).
 * The target then made some authentications elsewhere. Now a phone is in your
 * cell: the target if b = 1, the other subscriber if b = 0. oracle.replay() sends
 * it the captured challenge and returns what its refusal looks like on the air.
 * Return your guess for b.
 *
 * Exact best success (derived in docs/attack-challenge.md): rel15 1 (the cause
 * is visible); merged 1 − 2^-25 at most a hair below 1 (the XOR of concealed SQNs);
 * f5ss ½ (the lab's f5** changes the mask whenever SQN_MS changes); f5ss-idle 1
 * (no authentication in between: the AUTS repeats exactly).
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { toBig, toHex, xor } from '../aka/bytes';
import { authenticateOnce, makePhone, vectorFor } from '../aka/scenarios';
import { overTheAir, usimAuthenticate, type FailureFormat } from '../aka/usim';

export const EXERCISES = {
  rel15: { format: 'rel15', idle: false, label: 'Rel-15: the failure cause is on the air' },
  merged: { format: 'merged', idle: false, label: 'One failure message for every cause' },
  f5ss: { format: 'merged-f5ss', idle: false, label: 'One failure message, AUTS concealed with f5** (the lab’s instantiation)' },
  'f5ss-idle': { format: 'merged-f5ss', idle: true, label: 'f5**, but the target made no call in between' },
} as const satisfies Record<string, { format: FailureFormat; idle: boolean; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const MAX_RECORDED = 4;
export const MAX_REPLAYS = 3;
/** bit 1 · target K, OPc 32 · other K, OPc 32 · RAND 16 · two SEQ 4 · two IND 2 · calls 1 */
export const GAME_BYTES = 88;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const NO_ARGS_MESSAGE = 'recorded() and replay() take no arguments.';
export const RECORDED_LIMIT_MESSAGE = `recorded() may be called at most ${MAX_RECORDED} times in one game.`;
export const REPLAY_LIMIT_MESSAGE = `replay() may be called at most ${MAX_REPLAYS} times in one game.`;
export const RETURN_MESSAGE = 'Return your guess: 1 if the phone is the target, 0 if it is not.';
export const CLOSED_MESSAGE = 'This game is already closed.';

/** The game a tape of GAME_BYTES bytes describes. Shared with the Python kit byte for byte. */
export function setupGame(id: ExerciseId, bytes: Uint8Array) {
  const ex = EXERCISES[id];
  const bit = (bytes[0] & 1) as 0 | 1;
  const targetSub = { k: bytes.slice(1, 17), opc: bytes.slice(17, 33) };
  const otherSub = { k: bytes.slice(33, 49), opc: bytes.slice(49, 65) };
  const rand = bytes.slice(65, 81);
  const seqT = 1n + toBig(bytes.slice(81, 83));
  const seqO = 1n + toBig(bytes.slice(83, 85));
  const target = makePhone('target', targetSub, seqT, bytes[85] % 32);
  const other = makePhone('other', otherSub, seqO, bytes[86] % 32);
  const calls = ex.idle ? 0 : 1 + (bytes[87] % 16);
  // The target accepts the challenge you capture…
  const captured = vectorFor(targetSub, rand, target.usim.sqn.highest() + 1n, bytes[85] % 32);
  if (usimAuthenticate(target.usim, captured.rand, captured.autn, ex.format).kind !== 'accepted') throw new Error('the captured challenge was refused');
  // …you replay it once and record the refusal…
  const first = overTheAir(usimAuthenticate(target.usim, captured.rand, captured.autn, ex.format), ex.format)!;
  // …and the target authenticates `calls` times elsewhere (distinct RANDs; their values change nothing you see).
  let i = 0;
  for (let c = 0; c < calls; c++) authenticateOnce(target, () => xor(rand, new Uint8Array(16).fill(++i)));
  return { ex, bit, target, other, captured, first, calls, phone: bit === 1 ? target : other };
}

const noArgs = (a: unknown): boolean => a === undefined || (Array.isArray(a) && a.length === 0);
const air = (f: { cause: string; auts: Uint8Array | null }) => ({ cause: f.cause, auts: f.auts ? toHex(f.auts) : null });

export async function createLinkGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<0 | 1>> {
  if (!EXERCISES[id]) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const g = setupGame(id, bytes);
  const transcript: StudentQuery[] = [];
  let recordedCalls = 0;
  let replays = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): 0 | 1 => {
    checkOpen();
    if (raw !== 0 && raw !== 1) return fail(new TypeError(RETURN_MESSAGE));
    return raw as 0 | 1;
  };
  return {
    oracles: Object.freeze({
      // Zero arguments arrive as [] from Python and as undefined from JavaScript.
      recorded: async (argument: unknown) => {
        checkOpen();
        try {
          if (!noArgs(argument)) throw new TypeError(NO_ARGS_MESSAGE);
          if (recordedCalls >= MAX_RECORDED) throw new RangeError(RECORDED_LIMIT_MESSAGE);
          recordedCalls++;
        } catch (error) {
          return fail(error);
        }
        const view = { rand: toHex(g.captured.rand), autn: toHex(g.captured.autn), first: air(g.first) };
        transcript.push({ method: 'recorded', input: '()', output: `first refusal: ${view.first.cause}${view.first.auts ? `, AUTS ${view.first.auts}` : ''}` });
        return view as unknown as WireValue;
      },
      replay: async (argument: unknown) => {
        checkOpen();
        try {
          if (!noArgs(argument)) throw new TypeError(NO_ARGS_MESSAGE);
          if (replays >= MAX_REPLAYS) throw new RangeError(REPLAY_LIMIT_MESSAGE);
          replays++;
        } catch (error) {
          return fail(error);
        }
        const out = overTheAir(usimAuthenticate(g.phone.usim, g.captured.rand, g.captured.autn, g.ex.format), g.ex.format)!;
        const view = air(out);
        transcript.push({ method: 'replay', input: '()', output: `${view.cause}${view.auts ? `, AUTS ${view.auts}` : ''}` });
        return view as unknown as WireValue;
      },
    }),
    parseResult,
    finish: (answer: 0 | 1) => {
      const guess = parseResult(answer);
      closed = true;
      const won = guess === g.bit;
      return {
        won,
        title: won ? 'Right: you named the phone' : 'Wrong phone',
        detail: `The phone in the cell was ${g.bit === 1 ? 'the target' : 'another subscriber'}; you guessed ${guess === 1 ? 'the target' : 'not the target'}. The target made ${g.calls} authentication${g.calls === 1 ? '' : 's'} between your two replays.`,
        queries: transcript.map((q) => ({ ...q })),
        distinguishing: { bit: g.bit, guess },
        record: { construction: id, replays, calls: g.calls },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
