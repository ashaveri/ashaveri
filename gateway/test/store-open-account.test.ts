import { afterEach, describe, expect, it, vi } from 'vitest';
import { appendFile, mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openFileReceiptStore, RECEIPT_STORE_FILE } from '../src/store.js';

/**
 * An opening's account of its log, read across a repair that failed after the cut it reports.
 *
 * `readStore` resumes from the index, cuts an unfinished tail, and falls back to a fresh walk of the file
 * when anything between those two points refuses. That walk reads a log this opening has already
 * shortened, so an account carried on the scan is rebuilt from the shortened file: the opening then
 * reports lengths that differ by nothing and a repair that never happened to a file nobody had cut.
 *
 * Nothing between that truncate and the return refuses by itself, because `flushSidecar` swallows its own
 * write errors and the statements around it assign nothing. So one failure is injected at the boundary
 * the shortening happens through: `truncate` cuts the file and then answers a refusal, which is what an
 * I/O error that reached the bytes after they moved looks like to this module. The wrapper is a
 * pass-through until the flag is raised, it lives in this file only, and it assumes nothing about the
 * user, the platform or the volume.
 */
const refusal = vi.hoisted(() => ({ on: false, cuts: [] as string[] }));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  const truncate: typeof actual.truncate = async (path, len) => {
    await actual.truncate(path, len);
    if (refusal.on) {
      refusal.cuts.push(String(path));
      throw Object.assign(new Error('the log was cut and the call refused'), { code: 'EIO' });
    }
  };
  return { ...actual, truncate };
});

const RECEIPT = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256));
const OTHER_RECEIPT = Uint8Array.from(Array.from({ length: 48 }, (_, i) => (i * 11) % 256));
const STAMP = 1_780_000_000;
/** Three durable appends and three openings are the cost of these cases; none of them is a deadline. */
const CASE_TIMEOUT = 15_000;

let created: string[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-open-account-'));
  created.push(dir);
  return dir;
}

/**
 * A directory whose log holds two sealed records and one that stops mid-frame, with a checkpoint written
 * under the sealed part. Built per case, because each one reads the volume its own opening left and a
 * shared directory would carry the first case's cut into the second.
 */
async function tornTailBehindCheckpoint(): Promise<{ dir: string; file: string; bytesBefore: number; cut: number }> {
  const dir = await emptyDir();
  const wrote = await openFileReceiptStore({ dir });
  await wrote.put('rcpt_01', RECEIPT, STAMP);
  await wrote.put('rcpt_02', OTHER_RECEIPT, STAMP + 60);
  // An opening is what writes the index, so this second one is what turns the records it read into a
  // checkpoint the next opening resumes from instead of a file it has to walk.
  await openFileReceiptStore({ dir });

  const file = join(dir, RECEIPT_STORE_FILE);
  const sealed = await stat(file);
  const fragment = Buffer.alloc(30, 0xa5);
  await appendFile(file, fragment);
  return { dir, file, bytesBefore: sealed.size + fragment.length, cut: fragment.length };
}

afterEach(() => {
  refusal.on = false;
  refusal.cuts = [];
  const dirs = created;
  created = [];
  return Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('an opening whose repair refused after it cut the log', () => {
  it('reports the cut the refused truncate had already made', { timeout: CASE_TIMEOUT }, async () => {
    const { dir, file, bytesBefore, cut } = await tornTailBehindCheckpoint();

    refusal.on = true;
    const reopened = await openFileReceiptStore({ dir });
    refusal.on = false;

    expect(refusal.cuts, 'nothing cut a tail, so nothing was refused behind a cut').toEqual([file]);
    const report = await reopened.openReport();
    // The volume is the witness that this opening did shorten the log, so an account of a file nobody cut
    // is one these bytes answer as false.
    expect((await stat(file)).size, 'the refused write left the log shorter').toBe(bytesBefore - cut);
    expect(report.bytesBefore, 'an opening reports the length it found, not the one a walk re-read').toBe(bytesBefore);
    expect(report.partialTailBytes, 'an opening that shortened its log reports no cut').toBe(cut);
    expect(report.bytesAfter).toBe(bytesBefore - cut);
    expect(report.bytesAfter).toBe(report.bytesBefore - report.partialTailBytes);
    expect(report.claim, 'a directory this process already holds is no takeover').toBe('already-held');
  });

  it('reports the cut a resumed reading made when its repair wrote', { timeout: CASE_TIMEOUT }, async () => {
    // The same fixture with nothing injected: the index is believed here, so these figures come from the
    // resume rather than from the walk, and this is the case that holds them when no write refuses.
    const { dir, file, bytesBefore, cut } = await tornTailBehindCheckpoint();

    const reopened = await openFileReceiptStore({ dir });
    const report = await reopened.openReport();

    expect(refusal.cuts, 'no write refused in this case').toEqual([]);
    expect(report.bytesBefore).toBe(bytesBefore);
    expect(report.partialTailBytes).toBe(cut);
    expect(report.bytesAfter).toBe(bytesBefore - cut);
    expect(report.bytesAfter).toBe(report.bytesBefore - report.partialTailBytes);
    expect((await stat(file)).size).toBe(bytesBefore - cut);
  });
});
