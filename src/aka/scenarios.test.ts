import { describe, expect, it } from 'vitest';
import { fromHex, toHex, xor } from './bytes';
import { milenage } from './milenage';
import { homeReadsAuts } from './resync';
import { activityScenario, linkScenario, set19Run, SNN_A, SNN_B, SqnLab } from './scenarios';
import { splitSqn } from './sqn';
import { seededBytes } from '../testing/seeded';

describe('exhibit scenarios', () => {
  it('exhibit 03: issue for A and B, use out of order, replay, corrupt, jump past Δ and resynchronise', () => {
    const lab = new SqnLab(null, seededBytes(1));
    const a1 = lab.issue('A'), a2 = lab.issue('A'), b1 = lab.issue('B');
    expect(splitSqn(fromHex(a1.sqn))).toEqual({ seq: 1n, ind: 0 });
    expect(splitSqn(fromHex(b1.sqn))).toEqual({ seq: 3n, ind: 1 });
    expect(lab.deliver(b1.id).result).toBe('accepted');
    expect(lab.deliver(a2.id).result).toBe('accepted');
    expect(lab.deliver(a1.id)).toMatchObject({ result: 'synch-failure', rule: 'not-fresh' });
    expect(lab.replay()).toMatchObject({ result: 'synch-failure', rule: 'not-fresh' });
    const a3 = lab.issue('A');
    expect(lab.corrupt(a3.id).result).toBe('mac-failure');
    expect(lab.deliver(a3.id).result).toBe('accepted');
    lab.jump();
    const far = lab.issue('B');
    expect(lab.deliver(far.id)).toMatchObject({ result: 'synch-failure', rule: 'delta' });
    const r = lab.resync();
    expect(r.result).toBe('resynchronised');
    expect(lab.home.seqHe).toBe(4n);
    expect(lab.deliver(lab.issue('B').id).result).toBe('accepted');
    expect(lab.resync().result).toBe('nothing-to-do');
  });
  it('exhibit 03 with an age limit: a vector more than L below the top is refused', () => {
    const lab = new SqnLab(3n, seededBytes(2));
    const old = lab.issue('A');
    for (let i = 0; i < 4; i++) lab.issue('B');
    expect(lab.deliver(lab.issued[4].id).result).toBe('accepted');
    expect(lab.deliver(old.id)).toMatchObject({ result: 'synch-failure', rule: 'age' });
  });
  it('exhibit 04: AUTN is identical for both networks, RES* is not', () => {
    const a = set19Run({ keyHandover: 'v15.2.0', networkSnn: SNN_A, ueSnn: SNN_A, stopAfterUe: true });
    const b = set19Run({ keyHandover: 'v15.2.0', networkSnn: SNN_B, ueSnn: SNN_A, stopAfterUe: true });
    expect(toHex(a.heAv.autn)).toBe(toHex(b.heAv.autn));
    expect(toHex(a.me!.resStar)).toBe(toHex(b.me!.resStar));
    expect(toHex(b.me!.resStar)).not.toBe(toHex(b.heAv.xresStar));
    expect(toHex(a.me!.resStar)).toBe(toHex(a.heAv.xresStar));
  });
  it('exhibit 05: Rel-15 links by cause; merged links by the XOR; merged + f5** links nobody once Ada has made a call; idle Ada is still linked', () => {
    for (let seed = 1; seed <= 5; seed++) {
      const rel = linkScenario('rel15', 3, seededBytes(seed));
      expect(rel.rows.map((r) => [r.cause, r.linked])).toEqual([['synch-failure', true], ...new Array(4).fill(['mac-failure', false])]);
      const merged = linkScenario('merged', 3, seededBytes(seed));
      expect(merged.rows.every((r) => r.cause === 'auth-failure')).toBe(true);
      expect(merged.rows.map((r) => r.linked)).toEqual([true, false, false, false, false]);
      // Brief F: the target's XOR is exactly the XOR of its two SQN_MS values.
      const t = merged.rows[0];
      expect(toHex(xor(fromHex(merged.first.auts!.slice(0, 12)), fromHex(t.conc!)))).toBe(toHex(xor(fromHex(merged.truth.sqnMs1), fromHex(merged.truth.sqnMs2))));
      const fixed = linkScenario('merged-f5ss', 3, seededBytes(seed));
      expect(fixed.rows.map((r) => r.linked)).toEqual([false, false, false, false, false]);
      const idle = linkScenario('merged-f5ss', 0, seededBytes(seed));
      expect(idle.rows[0].auts).toBe(idle.first.auts);
      expect(idle.rows[0].linked).toBe(true);
    }
  });
  it('exhibit 05: every AUTS the page shows is one the home network accepts (MAC-S verifies)', () => {
    const s = linkScenario('merged', 2, seededBytes(9));
    for (const [i, r] of s.rows.entries()) {
      const key = s.keys[i];
      const sub = { k: fromHex(key.k), opc: fromHex(key.opc) };
      expect(homeReadsAuts(sub, fromHex(s.captured.rand), fromHex(r.auts!)).macOk, r.phone).toBe(true);
    }
    const m = milenage(fromHex(s.keys[0].k), fromHex(s.keys[0].opc), fromHex(s.captured.rand), new Uint8Array(6), new Uint8Array(2));
    expect(m.f5s).toHaveLength(6);
  });
  it('exhibit 05, activity: Algorithm 1 gives X’s 6 low bits and the number of calls between visits (0 to 63), 30 seeds', () => {
    for (let seed = 1; seed <= 30; seed++) {
      const calls = (seed * 7) % 64;
      const a = activityScenario(calls, seededBytes(seed));
      expect(BigInt(a.inferredLow), `seed ${seed}`).toBe(BigInt(a.x) & 63n);
      expect(a.callsInferred, `seed ${seed}`).toBe(calls);
      expect(a.fetchedCount).toBe(65);
    }
  });
});

// Review of 2027-01-01, P1: TS 33.102 §6.3.5 has two branches. Expected values by hand from C.3.2:
// SEQ_HE starts at 0, each vector adds 1, a jump adds Δ + 1 = 2^28 + 1.
describe('review P1: resynchronisation branches (§6.3.5)', () => {
  it('review P1: already in range — a replay’s AUTS leaves SEQ_HE alone, needs no MAC-S and retires old vectors', () => {
    const lab = new SqnLab(null, seededBytes(30));
    const a1 = lab.issue('A');
    const a2 = lab.issue('A');
    expect(lab.deliver(a1.id).result).toBe('accepted');
    expect(lab.replay()).toMatchObject({ result: 'synch-failure', rule: 'not-fresh' });
    const r = lab.resync();
    expect(r.result).toBe('in-range-no-reset'); // next SEQ 3 > SEQ_MS 1, and 2 ≤ Δ
    expect(r.checks.map((c) => c.key)).toEqual(['in-range']);
    expect(lab.home.seqHe).toBe(2n);
    expect(r.seqHeBefore).toBe('2');
    expect(a2.used).toBe(true);
    expect(lab.deliver(lab.issue('A').id).result).toBe('accepted');
  });
  it('review P1: in range, even a forged AUTS changes no counter (nothing is reset, so MAC-S is not consulted)', () => {
    const lab = new SqnLab(null, seededBytes(31));
    expect(lab.deliver(lab.issue('A').id).result).toBe('accepted');
    lab.replay();
    expect(lab.resync(true)).toMatchObject({ result: 'in-range-no-reset', action: 'resync-forged' });
    expect(lab.home.seqHe).toBe(1n);
  });
  it('review P1: out of range — a forged AUTS is refused and changes nothing; the genuine one resets to SEQ_MS', () => {
    const lab = new SqnLab(null, seededBytes(32));
    expect(lab.deliver(lab.issue('A').id).result).toBe('accepted');
    lab.jump();
    const far = lab.issue('B');
    const spare = lab.issue('B');
    expect(lab.deliver(far.id)).toMatchObject({ result: 'synch-failure', rule: 'delta' });
    const before = lab.home.seqHe;
    expect(before).toBe(1n + 2n ** 28n + 1n + 2n);
    const refused = lab.resync(true);
    expect(refused.result).toBe('resync-refused');
    expect(refused.checks.find((c) => c.key === 'mac-s')?.ok).toBe(false);
    expect(lab.home.seqHe).toBe(before);
    expect(spare.used).toBe(false); // no new batch, so nothing was retired
    const ok = lab.resync();
    expect(ok.result).toBe('resynchronised');
    expect(lab.home.seqHe).toBe(1n);
    expect(spare.used).toBe(true);
    expect(lab.deliver(lab.issue('B').id).result).toBe('accepted');
  });
});
