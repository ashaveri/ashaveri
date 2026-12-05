import { rm } from 'node:fs/promises';

/**
 * The registered hand-back of a volume a suite drew.
 *
 * A file registers each volume it draws the moment that volume exists, so a case that throws before its own
 * removal still gives the directory back. One removal answering `EBUSY` or `EPERM`, which is what a Windows run
 * produces when a handle is held a moment too long, must then not cost the rest of the batch: the sweep here
 * attempts every name it was given, collects the ones that stayed, and pushes those back onto the registry, so a
 * file that hands the hook again gets another attempt at them. A file whose drain runs once gives no such
 * chance, which is why what stays is printed on every call: a stranded volume is named on the run's own output
 * rather than turned into a failure of a case that passed, and that line is then the whole account of it.
 */

/** A volume the file system would not give up, and the reason it gave. */
export interface Stranded {
  readonly dir: string;
  readonly reason: string;
}

/** What one sweep of a registry did: how many went, and which stayed. */
export interface Release {
  readonly removed: number;
  readonly stranded: readonly Stranded[];
}

/**
 * Remove every volume in `pending`, one failure at a time rather than all of them at once.
 *
 * `pending` is emptied first and the names that stayed are pushed back onto it, so a hook that runs again gets
 * another attempt, and a hook that never runs again leaves every stranded name both in the registry the caller
 * holds and on the printed line, rather than only on the volume.
 *
 * @param pending the registry a test file holds its drawn volumes in
 * @param options.remove stands in for the real removal, for a caller that needs one volume held busy
 * @param options.report stands in for the stranded line, for a caller that reads it rather than stderr
 */
export async function releaseVolumes(
  pending: string[],
  options: {
    readonly remove?: (dir: string) => Promise<unknown>;
    readonly report?: (line: string) => void;
  } = {},
): Promise<Release> {
  const remove = options.remove ?? ((dir: string) => rm(dir, { recursive: true, force: true }));
  const report = options.report ?? ((line: string) => void process.stderr.write(`${line}\n`));
  const batch = pending.splice(0);
  const stranded: Stranded[] = [];
  let removed = 0;
  for (const dir of batch) {
    try {
      await remove(dir);
      removed += 1;
    } catch (error) {
      const code = typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : '';
      const message = error instanceof Error ? error.message : String(error);
      stranded.push({ dir, reason: `${code} ${message}`.trim() });
    }
  }
  if (stranded.length > 0) {
    pending.push(...stranded.map((one) => one.dir));
    const named = stranded.map((one) => `${one.dir} (${one.reason})`).join(', ');
    report(`volumes left on the root: ${named}: they stay registered, so a hook that runs again attempts them, and a file that drains once has named them on this line and nowhere else.`);
  }
  return { removed, stranded };
}
