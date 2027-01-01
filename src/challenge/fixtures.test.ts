/**
 * Shared browser/Python fixtures: games the page ran (real MILENAGE, real USIM
 * checks) from fixed tapes, the views the worked program and the control saw,
 * their answers and whether they won. The Python kit rebuilds each game from the
 * same tape with its own AES and MILENAGE and must produce the same views, and
 * replays the views through its own programs to the same answers.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { toHex } from '../aka/bytes';
import { EXERCISES, GAME_BYTES, createLinkGame, type ExerciseId } from './link-game';
import { control, worked } from './strategies';
import { seededBytes } from '../testing/seeded';

const FILE = resolve('python/fixtures/cases.json');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createLinkGame(id, { randomBytes: () => bytes });
  const views: { method: string; view: unknown }[] = [];
  const oracle = {
    recorded: async () => { const v = await game.oracles.recorded([]); views.push({ method: 'recorded', view: v }); return v; },
    replay: async () => { const v = await game.oracles.replay([]); views.push({ method: 'replay', view: v }); return v; },
  };
  const answer = await strategy(oracle);
  const outcome = await game.finish(answer);
  return { views, answer, won: outcome.won, bit: outcome.distinguishing!.bit };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: 16 real games, the views each program saw, its answer and the outcome', async () => {
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2, 3, 4]) {
          const bytes = seededBytes(1000 + s * 17 + id.length)(GAME_BYTES);
          cases.push({ exercise: id, bytes: toHex(bytes), worked: await record(id, worked, bytes), control: await record(id, control, bytes) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { cases: { exercise: ExerciseId; bytes: string; worked: { views: { method: string; view: unknown }[]; answer: number; won: boolean; bit: number }; control: { answer: number; won: boolean; bit: number } }[] };
    expect(data.cases).toHaveLength(16);
    for (const c of data.cases) {
      // The page, rerun now from the same tape, shows the same views and reaches the same outcome.
      const bytes = Uint8Array.from(c.bytes.match(/../g)!.map((b) => parseInt(b, 16)));
      const again = await record(c.exercise, worked, bytes);
      expect(again, c.exercise).toEqual(c.worked);
      let i = 0;
      const replay = { recorded: async () => c.worked.views.filter((v) => v.method === 'recorded')[0].view, replay: async () => c.worked.views.filter((v) => v.method === 'replay')[i++].view };
      expect(await worked(replay)).toBe(c.worked.answer);
      expect(c.worked.won).toBe(c.worked.answer === c.worked.bit);
    }
    // Exact predictions: worked wins rel15, merged, f5ss-idle always and f5ss exactly when bit = 0.
    for (const c of data.cases) expect(c.worked.won, c.exercise).toBe(c.exercise === 'f5ss' ? c.worked.bit === 0 : true);
    expect(new Set(data.cases.filter((c) => c.exercise === 'f5ss').map((c) => c.worked.bit)).size).toBe(2);
  });
});
