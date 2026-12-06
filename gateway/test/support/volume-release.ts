import { rm } from 'node:fs/promises';

/**
 * The registered hand-back of a volume a suite drew.
 *
 * A file registers each volume it draws the moment that volume exists, so a case that throws before its own
 * removal still gives the directory back. One removal answering `EBUSY` or `EPERM` must then not cost the
 * rest of the batch: the sweep here attempts every name it was given, collects the ones that stayed, and
 * pushes those back onto the registry, so a file that hands the hook again gets another attempt at them. A
 * file whose drain runs once gives no such
 * chance, which is why what stays is printed on every call: a stranded volume is named on the run's own output
 * rather than turned into a failure of a case that passed, and that line is then the whole account of it.
 *
 * Those two codes are named as they were met rather than as a mechanism. A gateway run on this host logged an
 * `EPERM` against a file inside a volume it had drawn and went on to pass, and a handle the platform had not
 * finished closing is the likeliest reading of that; nothing here timed how long one holds, so the cause is
 * carried as likely and the line is printed for whichever it turns out to be.
 */

/** A volume the file system would not give up, and the reason it gave. */
interface Stranded {
  readonly dir: string;
  readonly reason: string;
}

/**
 * Remove every volume in `pending`, one failure at a time rather than all of them at once.
 *
 * `pending` is emptied first and the names that stayed are pushed back onto it, so a hook that runs again gets
 * another attempt, and a hook that never runs again leaves every stranded name both in the registry the caller
 * holds and on the printed line, rather than only on the volume.
 *
 * Nothing is returned: no caller reads how many went, because a case that failed to give a volume back is not a
 * case that passed. The account of one is the printed line, which is written where a reader of the run's output
 * will find it whether or not they read the exit status.
 *
 * @param pending the registry a test file holds its drawn volumes in
 */
export async function releaseVolumes(pending: string[]): Promise<void> {
  const batch = pending.splice(0);
  const stranded: Stranded[] = [];
  for (const dir of batch) {
    try {
      await rm(dir, { recursive: true, force: true });
    } catch (error) {
      const code = typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : '';
      const message = error instanceof Error ? error.message : String(error);
      stranded.push({ dir, reason: `${code} ${message}`.trim() });
    }
  }
  if (stranded.length > 0) {
    pending.push(...stranded.map((one) => one.dir));
    const named = stranded.map((one) => `${one.dir} (${one.reason})`).join(', ');
    void process.stderr.write(`volumes left on the root: ${named}: they stay registered, so a hook that runs again attempts them, and a file that drains once has named them on this line and nowhere else.\n`);
  }
}
