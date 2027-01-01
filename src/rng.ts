/** Random bytes. The page uses `DEFAULT_BYTES` (crypto.getRandomValues); tests inject seeded bytes. */
export type RandomBytes = (n: number) => Uint8Array;

export const cryptoBytes: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

/** The only source the UI uses. A unit test pins it to `cryptoBytes`. */
export const DEFAULT_BYTES: RandomBytes = cryptoBytes;
