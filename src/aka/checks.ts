/** One check a party makes, reported on its own (icon + text + colour on the page). */
export interface CheckRow {
  readonly key: string;
  readonly ok: boolean;
  /** false when the page shows a check that this configuration does not make. */
  readonly enforced: boolean;
  readonly text: string;
}
export const row = (key: string, ok: boolean, text: string, enforced = true): CheckRow => ({ key, ok, enforced, text });
