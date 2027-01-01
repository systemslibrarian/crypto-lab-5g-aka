/**
 * The worked program and the control, written once in TypeScript so the unit
 * tests and the shared fixtures run exactly what python/solutions/*.py do.
 */
type Failure = { cause: string; auts: string | null };
type Oracle = { recorded(): Promise<unknown>; replay(): Promise<unknown> };

/** A visible cause decides; otherwise a Conc that XORs with the recorded one to fewer than 24 bits is the target. */
export async function worked(oracle: Oracle): Promise<0 | 1> {
  const rec = (await oracle.recorded()) as { first: Failure };
  const now = (await oracle.replay()) as Failure;
  if (now.cause === 'synch-failure') return 1;
  if (now.cause === 'mac-failure' || !now.auts || !rec.first.auts) return 0;
  const a = BigInt(`0x${rec.first.auts.slice(0, 12)}`);
  const b = BigInt(`0x${now.auts.slice(0, 12)}`);
  return (a ^ b) < 2n ** 24n ? 1 : 0;
}

/** Control: read the failure cause and nothing else. */
export async function control(oracle: Oracle): Promise<0 | 1> {
  const now = (await oracle.replay()) as Failure;
  return now.cause === 'synch-failure' ? 1 : 0;
}
