import { describe, expect, it } from 'vitest';
import { CLOSED_MESSAGE, EXERCISES, GAME_BYTES, MAX_REPLAYS, NO_ARGS_MESSAGE, RECORDED_LIMIT_MESSAGE, REPLAY_LIMIT_MESSAGE, RETURN_MESSAGE, createLinkGame, setupGame, type ExerciseId } from './link-game';
import { control, worked } from './strategies';
import { seededBytes } from '../testing/seeded';

const tape = (seed: number) => seededBytes(seed)(GAME_BYTES);
const fixed = (seed: number) => ({ randomBytes: (n: number) => (n === GAME_BYTES ? tape(seed) : new Uint8Array(n)) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<{ won: boolean; bit: 0 | 1 }> {
  const game = await createLinkGame(id, fixed(seed));
  const o = await game.finish(await strategy(game.oracles as never));
  return { won: o.won, bit: o.distinguishing!.bit };
}

describe('The linking Challenge', () => {
  it('the worked program wins as predicted over 24 tapes: rel15, merged and f5ss-idle always; f5ss exactly when the phone is not the target', async () => {
    const bits = new Set<number>();
    for (let seed = 1; seed <= 24; seed++) {
      for (const id of ['rel15', 'merged', 'f5ss-idle'] as const) expect((await play(id, worked, seed)).won, `${id} ${seed}`).toBe(true);
      const f = await play('f5ss', worked, seed);
      bits.add(f.bit);
      expect(f.won, `f5ss ${seed}`).toBe(f.bit === 0);
    }
    expect([...bits].sort()).toEqual([0, 1]);
  });

  it('the control — the failure cause alone — wins rel15 always and elsewhere only when the phone is not the target', async () => {
    for (let seed = 1; seed <= 12; seed++) {
      expect((await play('rel15', control, seed)).won).toBe(true);
      for (const id of ['merged', 'f5ss', 'f5ss-idle'] as const) {
        const r = await play(id, control, seed);
        expect(r.won, `${id} ${seed}`).toBe(r.bit === 0);
      }
    }
  });

  it('the views: Rel-15 shows the cause and sends AUTS only with a synchronisation failure; the merged formats always send AUTS under one cause', async () => {
    for (let seed = 1; seed <= 8; seed++) {
      const rel = setupGame('rel15', tape(seed));
      expect(rel.first.cause).toBe('synch-failure');
      const g = await createLinkGame('rel15', fixed(seed));
      const v = (await g.oracles.replay([])) as { cause: string; auts: string | null };
      if (rel.bit === 1) expect(v.cause).toBe('synch-failure');
      else expect(v).toEqual({ cause: 'mac-failure', auts: null });
      const m = await createLinkGame('merged', fixed(seed));
      const w = (await m.oracles.replay(undefined)) as { cause: string; auts: string | null };
      expect(w.cause).toBe('auth-failure');
      expect(w.auts).toMatch(/^[0-9a-f]{28}$/);
      const rec = (await m.oracles.recorded([])) as { rand: string; autn: string; first: { cause: string; auts: string } };
      expect(rec.rand).toMatch(/^[0-9a-f]{32}$/);
      expect(rec.autn).toMatch(/^[0-9a-f]{32}$/);
      expect(rec.first.cause).toBe('auth-failure');
    }
    expect(setupGame('f5ss-idle', tape(3)).calls).toBe(0);
    for (let seed = 1; seed <= 20; seed++) expect(setupGame('f5ss', tape(seed)).calls).toBeGreaterThanOrEqual(1);
  });

  it('fails closed: arguments, call limits, a bad answer, sticky failure, a closed game', async () => {
    for (const bad of [1, [0], 'x', { a: 1 }, null]) {
      const g = await createLinkGame('merged', fixed(1));
      await expect(g.oracles.replay(bad)).rejects.toThrow(NO_ARGS_MESSAGE);
      await expect(g.oracles.recorded([])).rejects.toThrow(NO_ARGS_MESSAGE);
    }
    const many = await createLinkGame('merged', fixed(2));
    for (let i = 0; i < MAX_REPLAYS; i++) await many.oracles.replay([]);
    await expect(many.oracles.replay([])).rejects.toThrow(REPLAY_LIMIT_MESSAGE);
    expect(() => many.finish(1)).toThrow(REPLAY_LIMIT_MESSAGE);
    const rec = await createLinkGame('merged', fixed(2));
    for (let i = 0; i < 4; i++) await rec.oracles.recorded([]);
    await expect(rec.oracles.recorded([])).rejects.toThrow(RECORDED_LIMIT_MESSAGE);
    for (const bad of [2, -1, '1', 0.5, null, [1], true]) {
      const g = await createLinkGame('rel15', fixed(3));
      expect(() => g.parseResult(bad)).toThrow(RETURN_MESSAGE);
      expect(() => g.parseResult(1)).toThrow(RETURN_MESSAGE);
    }
    const done = await createLinkGame('rel15', fixed(3));
    await done.finish(1);
    await expect(done.oracles.replay([])).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 88 random bytes in one call, and refuses a bad random source or an unknown exercise', async () => {
    let calls = 0;
    await createLinkGame('rel15', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return tape(5); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(88);
    await expect(createLinkGame('rel15', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
    await expect(createLinkGame('nope' as ExerciseId)).rejects.toThrow('Unknown construction');
    expect(Object.keys(EXERCISES)).toEqual(['rel15', 'merged', 'f5ss', 'f5ss-idle']);
  });
});
