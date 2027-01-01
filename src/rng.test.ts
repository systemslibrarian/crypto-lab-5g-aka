import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { cryptoBytes, DEFAULT_BYTES } from './rng';
import { linkScenario, SqnLab } from './aka/scenarios';

describe('Randomness (batch requirement 3)', () => {
  it('the shipped default source is crypto.getRandomValues, and the scenarios use it when given nothing', () => {
    expect(DEFAULT_BYTES).toBe(cryptoBytes);
    const spy = vi.spyOn(crypto, 'getRandomValues');
    expect(cryptoBytes(16)).toHaveLength(16);
    linkScenario('rel15', 1);
    new SqnLab(null).issue('A');
    expect(spy.mock.calls.length).toBeGreaterThanOrEqual(3);
    spy.mockRestore();
  });
  it('no UI module imports the seeded test generator or Math.random', () => {
    const dir = join(__dirname, 'ui');
    for (const f of readdirSync(dir)) expect(readFileSync(join(dir, f), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
    for (const f of ['main.ts', 'aka/scenarios.ts', 'challenge/link-game.ts']) expect(readFileSync(join(__dirname, f), 'utf8')).not.toMatch(/testing\/seeded|Math\.random/);
  });
});
