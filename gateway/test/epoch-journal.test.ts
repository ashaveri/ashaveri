import { chmod, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { hashRequest, signingKeyFromSeed } from '@ashaveri/receipt';
import { mockDeployment } from '../src/deployment.js';
import {
  EPOCH_JOURNAL_FILE,
  EPOCH_JOURNAL_VERSION,
  EpochJournalError,
  openEpochJournal,
  readEpochJournal,
  recordEpochForRun,
  type EpochJournalEntry,
} from '../src/epoch-journal.js';
import { openFileReceiptStore, type TimeSource } from '../src/store.js';
import { fixedClock } from './helpers.js';

/**
 * What the journal beside a receipt volume records, and what it refuses to.
 *
 * A deployment's rotation history is two optional members of a manifest's `keys[]` entry, and the format has
 * carried them since section 4.4 of `docs/receipt-spec.md` described them while nothing in this repository wrote
 * them: the served document held the one key the process stood on, so a rotation published by the shipped
 * binary dropped the predecessor's key and its window, and a receipt from before the rotation stopped
 * verifying. This file is about the writer, and about the reader that shares its file. The rules a writer owes
 * its own readers are stated here: an entry comes from the epoch it describes, an entry already written is
 * never rewritten, a restart records nothing, the instant an entry names is whole seconds and never behind an
 * instant already published, and the clock that read it is named beside it. The reader is held to the one rule
 * its own existence rests on: it answers the entries a volume holds and moves no byte of them, which is the
 * difference between it and the opening that records, and both sides of that difference are asserted below
 * rather than assumed from a name. It is held to the refusals that keep the answer meaning something as well: a
 * path that names no volume is refused, an entry the volume will not read is refused by the name it carries
 * inside that volume rather than the path the caller handed in, and the empty history is earned by a read that
 * named no entry beside a directory that answered a listing of itself, or by a document that states none.
 *
 * The rules about the *shape of a history*, one epoch declared with two starts and starts that do not ascend,
 * are deliberately absent here. Those live in `parseManifest` and are read by every client that reaches a
 * deployment through its document; `test/epoch-journal-serving.test.ts` holds the served document against
 * that one copy rather than restating it a second time.
 */

const FIRST_INSTANT = 1_772_000_000;
const SECOND_INSTANT = 1_772_003_600;

const FIRST_KEY = signingKeyFromSeed(hashRequest(new TextEncoder().encode('ashaveri-epoch-journal-first-key')));
const SECOND_KEY = signingKeyFromSeed(hashRequest(new TextEncoder().encode('ashaveri-epoch-journal-second-key')));
const SEAL_KEY = signingKeyFromSeed(hashRequest(new TextEncoder().encode('ashaveri-epoch-journal-seal-key')));

function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** A clock pinned to an instant a case moves, which is the only way a window opening is knowable in a test. */
function clockAt(start: number): { time: TimeSource; move(to: number): void } {
  const state = { at: start };
  return {
    time: fixedClock(() => state.at, 3),
    move(to: number): void {
      state.at = to;
    },
  };
}

const swept: string[] = [];

/**
 * Volumes whose mode a case changed, put back before the sweep runs.
 *
 * A directory that refuses its own listing cannot be walked into, so the recursive removal below meets it with
 * an error rather than a cleared temporary: the mode has to come back before the volume can be swept away. Each
 * restore and each removal stands on its own, because one call that throws would otherwise leave every volume
 * listed after it at the mode it was set to, and a suite that abandons them fills a runner without naming it.
 */
const restored: Array<() => Promise<void>> = [];

afterEach(async () => {
  const failures: unknown[] = [];
  for (const restore of restored.splice(0)) {
    try {
      await restore();
    } catch (cause) {
      failures.push(cause);
    }
  }
  for (const dir of swept.splice(0)) {
    try {
      await rm(dir, { recursive: true, force: true });
    } catch (cause) {
      failures.push(cause);
    }
  }
  if (failures.length > 0) throw failures[0];
});

/** One volume per case: the journal and the receipt store share it, exactly as a deployment's files do. */
async function volume(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-epoch-journal-'));
  swept.push(dir);
  return dir;
}

async function journalBytes(dir: string, name = EPOCH_JOURNAL_FILE): Promise<Buffer> {
  return readFile(join(dir, name));
}

/** One entry as it is filed, spelled out so a case can move a member of it and prove the refusal. */
interface FiledEntry {
  epk: number;
  kid: string;
  publicKey: string;
  validFrom: number;
  stamped: { name: string; uncertaintySeconds: number | null };
  prev: string;
}

function document(bytes: Buffer): { v: number; entries: FiledEntry[] } {
  return JSON.parse(bytes.toString('utf8')) as { v: number; entries: FiledEntry[] };
}

/**
 * Every name a volume holds, with the size each one carries.
 *
 * A byte test on the journal alone cannot see a file a read left *beside* it, and the append an opening makes
 * goes through exactly such a neighbour: the temporary that is renamed over the journal. Listing the directory
 * on both sides of a call is what turns "the file was not rewritten" into "nothing was written on this volume".
 */
async function volumeState(dir: string): Promise<string[]> {
  const rows: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      rows.push(`${entry.name}/`);
    } else {
      rows.push(`${entry.name} ${String((await stat(join(dir, entry.name))).size)}`);
    }
  }
  return rows.sort();
}

/**
 * Whether the built barrel's declaration hands out one name in an export clause of its own.
 *
 * A type is erased before any case in this file runs, so no call on the built module can witness one dropped
 * from the barrel: the emitted declaration is the only place such a name is readable, and it is what a separate
 * program's compiler opens. The clause is matched rather than the file searched, because a bare substring passes
 * when a name is gone and only a longer one that contains it stayed.
 */
function handedOut(declarations: string, name: string): boolean {
  return new RegExp(`export(?: type)? \\{[^}]*\\b${name}\\b[^}]*\\}`, 'u').test(declarations);
}

/**
 * The error a read threw, or `null` where it answered, so a case can read the refusal's own sentence.
 *
 * A case that only asserted `rejects` could not say which half of the volume the reader blamed, and the half is
 * the whole content of these refusals: the entry the caller named, and the errno the volume gave for it.
 */
async function refusedRead(dir: string): Promise<Error | null> {
  return readEpochJournal(dir).then(
    () => null,
    (error: unknown) => error as Error,
  );
}

/**
 * Whether a permission bit is what refuses a directory listing for this process.
 *
 * Two conditions carry it: the host has to honour the bits at all, and the process has to be one a bit can
 * refuse. A Windows `chmod` reports a mode back and applies none, so refusing a listing there takes a deny
 * access-control entry on listing that leaves traversal, and a process every bit answers is refused by none.
 */
const modeRefusesListings = process.platform !== 'win32' && !(typeof process.getuid === 'function' && process.getuid() === 0);

/**
 * A volume that can be walked through and not counted: the mode a deployment sets on a directory whose contents
 * a reader has no business enumerating.
 *
 * Every case that sets it asks the listing back before it asks the reader anything, so a host honouring no
 * permission bit fails the construction instead of passing a case that proved nothing.
 */
async function unlistable(dir: string): Promise<void> {
  const was = (await stat(dir)).mode & 0o777;
  await chmod(dir, 0o111);
  restored.push(async () => {
    await chmod(dir, was);
  });
}

/** The errno a refused listing answered, or `null` where the volume gave one up. */
async function refusedListing(dir: string): Promise<string | null> {
  return readdir(dir).then(
    () => null,
    (cause: unknown) => (cause as NodeJS.ErrnoException).code ?? 'no errno name',
  );
}

/**
 * What no refusal of this seam carries: a path.
 *
 * The two shapes are tested to a boolean before anything is asserted about it, so a red run prints the claim
 * that failed rather than the message that broke it: a message assertion echoes the drive, the user directory
 * and the temporary root it was handed, which is the very thing the seam refuses to carry.
 */
function namesNoPath(message: string): void {
  expect(/(^|[\s"'(])\//u.test(message), 'the refusal named a rooted path rather than the entry inside the volume').toBe(false);
  expect(/[A-Za-z]:[\\/]/u.test(message), 'the refusal named a drive path rather than the entry inside the volume').toBe(false);
}

/** The two names a program outside this repository needs from the built barrel to use the reader at all. */
const JOURNAL_BARREL_NAMES = ['readEpochJournal', 'EpochJournalEntry'] as const;

describe('a journal recording the epoch it is standing in', () => {
  it('writes exactly one entry on the first boot under a fresh epoch', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const journal = await openEpochJournal({
      dir,
      key: FIRST_KEY,
      epk: 1,
      sealed: true, time: clock.time,
    });
    expect(journal.path).toBe(join(dir, EPOCH_JOURNAL_FILE));
    expect(journal.entries).toHaveLength(1);
    expect(journal.entries[0]).toEqual({
      epk: 1,
      kid: Buffer.from(FIRST_KEY.kid).toString('hex'),
      publicKey: Buffer.from(FIRST_KEY.publicKey).toString('base64url'),
      validFrom: FIRST_INSTANT,
      stamped: { name: 'fixture clock', uncertaintySeconds: 3 },
      prev: expect.stringMatching(/^[0-9a-f]{64}$/u),
    });
    expect(journal.appended).toEqual(journal.entries[0]);
    const filed = document(await journalBytes(dir));
    expect(filed.v).toBe(EPOCH_JOURNAL_VERSION);
    expect(filed.entries).toEqual(journal.entries);
  });

  it('leaves the file byte-identical when the same epoch restarts under the same key', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const first = await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    const before = await journalBytes(dir);
    clock.move(FIRST_INSTANT + 600);
    const again = await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    expect(again.entries).toHaveLength(1);
    // Nothing is rewritten, not merely rewritten to the same value: an entry the same process wrote a
    // moment ago and a rewrite of it are the same bytes, so the claim has to be about the file.
    expect(again.appended).toBeNull();
    expect((await journalBytes(dir)).equals(before)).toBe(true);
    expect(again.entries[0]).toEqual(first.entries[0]);
  });

  it('appends a second epoch beside the first, each entry naming the instant it opened at', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    clock.move(SECOND_INSTANT);
    const second = await openEpochJournal({ dir, key: SECOND_KEY, epk: 2, sealed: true, time: clock.time });
    expect(second.entries.map((entry) => [entry.epk, entry.validFrom])).toEqual([
      [1, FIRST_INSTANT],
      [2, SECOND_INSTANT],
    ]);
    expect(second.entries[1]!.kid).toBe(Buffer.from(SECOND_KEY.kid).toString('hex'));
    expect(second.entries[0]!.kid).toBe(Buffer.from(FIRST_KEY.kid).toString('hex'));
    expect(second.appended).toEqual(second.entries[1]);
  });

  it('records a new key under an epoch it already names, because the pair is what is idempotent', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    clock.move(SECOND_INSTANT);
    const moved = await openEpochJournal({ dir, key: SECOND_KEY, epk: 1, sealed: true, time: clock.time });
    expect(moved.entries.map((entry) => [entry.epk, entry.kid.slice(0, 8)])).toEqual([
      [1, Buffer.from(FIRST_KEY.kid).toString('hex').slice(0, 8)],
      [1, Buffer.from(SECOND_KEY.kid).toString('hex').slice(0, 8)],
    ]);
    expect(moved.appended).not.toBeNull();
  });

  it('starts a fresh journal on a volume that holds none, and adds nothing when the epoch is the one it holds', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const only = await openEpochJournal({ dir, key: FIRST_KEY, epk: 0, sealed: true, time: clock.time });
    expect(only.entries).toHaveLength(1);
    expect(only.entries[0]).toMatchObject({ epk: 0, validFrom: FIRST_INSTANT });
  });

  it('names the source that read the instant, which is the difference between a bound and a silence', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const journal = await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    expect(journal.entries[0]!.stamped).toEqual({ name: 'fixture clock', uncertaintySeconds: 3 });
    const unwired = await openEpochJournal({
      dir,
      file: 'host-clock.json',
      key: SECOND_KEY,
      epk: 1,
      sealed: true,
    });
    // Absent is the shipped state, and it has its own sentence: this host's own claim at a bound nobody
    // measured, which a reader weighs differently from a source somebody bounded.
    expect(unwired.entries[0]!.stamped).toEqual({ name: 'host clock', uncertaintySeconds: null });
  });

  it('floors a second-granular stamp at whole seconds rather than publishing a fraction', async () => {
    const dir = await volume();
    const journal = await openEpochJournal({
      dir,
      key: FIRST_KEY,
      epk: 1,
      sealed: true, time: { name: 'fractional clock', uncertaintySeconds: null, nowSeconds: () => FIRST_INSTANT + 0.75 },
    });
    expect(journal.entries[0]!.validFrom).toBe(FIRST_INSTANT);
    expect(Number.isSafeInteger(journal.entries[0]!.validFrom)).toBe(true);
  });
});

describe('the reader that records nothing', () => {
  it('reading the epoch journal does not record a pair', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    // The one entry is filed by a real opening rather than written by this case, so the bytes the reader is
    // pointed at are bytes this gateway produced, and the pair it states is the pair a process stood on.
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    const before = await journalBytes(dir);
    const beforeFiles = await volumeState(dir);
    // Moved on purpose: the read is asked for at an instant an opening of a new pair would have filed, so the
    // byte test below is taken where writing was possible rather than where a floor already refused it.
    clock.move(SECOND_INSTANT);
    const entries: EpochJournalEntry[] = await readEpochJournal(dir);
    const after = await journalBytes(dir);
    const afterFiles = await volumeState(dir);

    // Both halves of "does not record": the journal it read is the journal it left, and the volume holds no
    // neighbour it did not hold before, which is the temporary an append renames over the file.
    expect(after.equals(before), 'the read left the journal changed').toBe(true);
    expect(afterFiles, 'the read wrote a file beside the journal').toEqual(beforeFiles);
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      epk: 1,
      kid: Buffer.from(FIRST_KEY.kid).toString('hex'),
      publicKey: Buffer.from(FIRST_KEY.publicKey).toString('base64url'),
      validFrom: FIRST_INSTANT,
      stamped: { name: 'fixture clock', uncertaintySeconds: 3 },
    });
    // The answer is the filed document member for member, digest included: a reader that recomputed `prev` on
    // the way out, or dropped the source stamp, would be handing back a history it had edited.
    expect(entries).toEqual(document(before).entries);
  });

  it('opening the journal still records a new pair', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    const before = await journalBytes(dir);
    clock.move(SECOND_INSTANT);
    const opened = await openEpochJournal({ dir, key: SECOND_KEY, epk: 2, sealed: true, time: clock.time });
    const after = await journalBytes(dir);

    // The same byte test run the other way. Without it the case above would pass on a tree where no entry point
    // records anything any more, so this proves the opening changes the file and establishes that the reader not
    // changing it is the reader's own property rather than a property of a volume nothing writes to.
    expect(after.equals(before), 'an opening of a new pair left the journal whole').toBe(false);
    expect(opened.appended).toMatchObject({ epk: 2, validFrom: SECOND_INSTANT });
    expect(opened.entries.map((entry) => entry.epk)).toEqual([1, 2]);
    // And the reader, called after that write and given nothing but the volume, sees it. Two entry points over
    // one file, one of them informed by the other: the read is not served from a copy taken at process start.
    const read: EpochJournalEntry[] = await readEpochJournal(dir);
    expect(read.map((entry) => [entry.epk, entry.validFrom])).toEqual([
      [1, FIRST_INSTANT],
      [2, SECOND_INSTANT],
    ]);
    expect(
      (await journalBytes(dir)).equals(after),
      'the read following a write changed what the write filed',
    ).toBe(true);
  });

  it('reading a volume that holds no journal answers an empty history and files nothing', async () => {
    const dir = await volume();
    const entries: EpochJournalEntry[] = await readEpochJournal(dir);
    // This is the one pairing that earns the empty answer: the read named no entry and the directory gave up a
    // listing of itself, which is what a volume that has never recorded keys actually is. Every other pairing of
    // those two witnesses is refused, so this case states the boundary rather than one arm of a rule. What it
    // holds apart beside the answer is the cost of it: an empty history bought by creating a file would leave
    // the next opening reading its own placeholder.
    expect(entries, 'a volume that answered a listing of itself lost its right to an empty history').toEqual([]);
    expect(await volumeState(dir), 'a read of an unread volume left a file on it').toEqual([]);
    await expect(journalBytes(dir)).rejects.toThrowError(/ENOENT/u);
  });

  it('refuses a volume path that names nothing, rather than answering a fresh volume', async () => {
    // The operator's mistake here is a typed path, and the seam's answer has to be about the volume rather
    // than about the typing. A directory nothing stands in is not a deployment that never rotated a key: read
    // as one, it sends whoever acts on the answer to look for a rotation that was never possible. Only a
    // directory that answered a listing of itself earns the empty history, so this refuses, and it names the
    // entry inside the volume rather than the path the caller handed in.
    const parent = await volume();
    const mistyped = join(parent, 'never-created');

    const refusal = await refusedRead(mistyped);
    expect(refusal, 'the reader stated a history for a directory that names nothing').toBeInstanceOf(Error);
    expect((refusal as Error).name, 'a volume this reading never met was refused by a class naming the format').toBe('Error');
    const message = (refusal as Error).message;
    expect(message, 'the refusal did not name the journal inside the volume').toContain(EPOCH_JOURNAL_FILE);
    expect(message, 'the refusal did not name the errno the missing directory answered').toContain('ENOENT');
    expect(message, 'the refusal named the directory it sits in as well').toContain('refused a listing of itself');
    namesNoPath(message);
    // And a read is still a read: refusing to invent an answer does not invent the volume either.
    expect(await readdir(parent), 'refusing a mistyped volume left a file on it').toEqual([]);
  });

  it('refuses a file named where a volume was meant, rather than answering a fresh volume', async () => {
    // The second way a path is wrong: the operator names a carried copy's file, or any other regular file, where
    // the directory holding the journal was meant. The entry asked for then sits one level below something that
    // cannot hold entries. Where a host lets the read meet that file it names the errno and the listing confirms
    // it; where the read only says the entry is missing, the listing is the witness that tells a file apart from
    // a fresh volume. Either way this is one class of refusal naming the entry, and no path the caller typed.
    const parent = await volume();
    const named = join(parent, 'carried-copy');
    const bytes = 'a file standing where a volume was named';
    await writeFile(named, bytes);

    const refusal = await refusedRead(named);
    expect(refusal, 'the reader answered a file as though it were a volume').toBeInstanceOf(Error);
    expect((refusal as Error).name, 'a file named as a volume was refused by a class naming the format').toBe('Error');
    const message = (refusal as Error).message;
    expect(message, 'the refusal did not name the journal inside the volume').toContain(EPOCH_JOURNAL_FILE);
    expect(message, 'the refusal did not name the errno a listing of a file answers').toContain('ENOTDIR');
    namesNoPath(message);
    expect(await readdir(parent), 'refusing a file as a volume left a file beside it').toEqual(['carried-copy']);
    expect(await readFile(named, 'utf8'), 'the file this reader refused to treat as a volume changed').toBe(bytes);
  });

  it('refuses an entry the volume would not read, naming the entry and the read alone', async () => {
    // The journal's own name holding a directory is what a carried copy leaves behind when a folder is renamed
    // to it: the entry is there, the read refuses it, and the listing of the volume answers all the same. An
    // empty history here would be a fresh volume claimed off a refusal this reading met, and the caller's path
    // in the sentence would be the second half of the same mistake, so the refusal states what the read
    // answered about the file by the name it carries inside the volume.
    const dir = await volume();
    await mkdir(join(dir, EPOCH_JOURNAL_FILE));

    const refusal = await refusedRead(dir);
    expect(refusal, 'an entry no read answered was stated as an empty history').toBeInstanceOf(Error);
    expect((refusal as Error).name, 'an entry no read answered was refused by a class naming the format').toBe('Error');
    const message = (refusal as Error).message;
    expect(message, 'the refusal did not name the journal inside the volume').toContain(EPOCH_JOURNAL_FILE);
    expect(message, 'the refusal did not name the errno the read answered').toContain('EISDIR');
    expect(message, 'the refusal blamed a listing that answered').toContain('the directory it sits in answered a listing of itself');
    expect(message, 'a listing that answered was refused as one that did not').not.toContain('refused a listing');
    namesNoPath(message);
    expect(await readdir(dir), 'refusing an unreadable entry changed the volume').toEqual([EPOCH_JOURNAL_FILE]);
  });

  it.runIf(modeRefusesListings)(
    'answers a volume whose journal is present and whose listing is refused',
    async () => {
      // A volume with entries costs this reader one read and no listing, so a listing it is refused cannot be
      // what the answer rests on: the document arrived, its chain was checked, and the entries are handed back
      // without the second witness being asked anything.
      const dir = await volume();
      const clock = clockAt(FIRST_INSTANT);
      await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
      await unlistable(dir);
      const listingErrno = await refusedListing(dir);
      expect(listingErrno, 'the mode set above did not refuse a listing of this volume').not.toBeNull();

      const entries = await readEpochJournal(dir);
      expect(entries.map((entry) => [entry.epk, entry.validFrom])).toEqual([[1, FIRST_INSTANT]]);
    },
  );

  it.runIf(modeRefusesListings)(
    'answers a journal that is present and empty on a volume whose listing is refused',
    async () => {
      // The read reached the document, so the volume was reached: a listing this reading never asked for cannot
      // turn the journal it is holding into a volume it never met. Keyed on the length of the answer instead,
      // this state is refused a history it has just read, which is the claim the empty answer exists to keep.
      const dir = await volume();
      await writeFile(join(dir, EPOCH_JOURNAL_FILE), JSON.stringify({ v: EPOCH_JOURNAL_VERSION, entries: [] }));
      await unlistable(dir);
      const listingErrno = await refusedListing(dir);
      expect(listingErrno, 'the mode set above did not refuse a listing of this volume').not.toBeNull();

      const entries = await readEpochJournal(dir);
      expect(entries, 'a document this read has in hand was refused as a volume it never reached').toEqual([]);
    },
  );

  it.runIf(modeRefusesListings)(
    'refuses a volume that names no journal and gives up no listing of itself',
    async () => {
      // Neither witness answered for the volume: the read says the entry is not there and the directory will not
      // say what is. That is the state an empty history would mislead about, so the refusal names the entry by
      // the name it carries inside the volume and quotes both errnos rather than the path it was handed.
      const dir = await volume();
      await unlistable(dir);
      const listingErrno = await refusedListing(dir);
      expect(listingErrno, 'the mode set above did not refuse a listing of this volume').not.toBeNull();

      const refusal = await refusedRead(dir);
      expect(refusal, 'a volume that answered neither witness stated an empty history').toBeInstanceOf(Error);
      expect((refusal as Error).name, 'a volume that answered neither witness was refused by a class naming the format').toBe('Error');
      const message = (refusal as Error).message;
      expect(message, 'the refusal did not name the journal inside the volume').toContain(EPOCH_JOURNAL_FILE);
      expect(message, 'the refusal did not name the errno the read answered').toContain('ENOENT');
      expect(message, 'the refusal did not name the errno the listing answered').toContain(listingErrno!);
      namesNoPath(message);
    },
  );

  it.runIf(modeRefusesListings)(
    'refuses an entry the read would not take on a volume that gives up no listing either',
    async () => {
      // Both witnesses refused, and for different reasons: the entry's name stands for a directory the read will
      // not take, and the volume will not say what else is in it. This is the one refusal whose sentence has to
      // carry two errnos that came from two different calls, and a mode over a name holding a directory is the
      // shape that asks for it, which is what a folder renamed into place leaves behind.
      const dir = await volume();
      await mkdir(join(dir, EPOCH_JOURNAL_FILE));
      await unlistable(dir);
      const listingErrno = await refusedListing(dir);
      expect(listingErrno, 'the mode set above did not refuse a listing of this volume').not.toBeNull();

      const refusal = await refusedRead(dir);
      expect(refusal, 'an entry and a volume that both refused stated an empty history').toBeInstanceOf(Error);
      expect((refusal as Error).name, 'a refusal resting on two witnesses was answered by a class naming the format').toBe('Error');
      const message = (refusal as Error).message;
      expect(message, 'the refusal did not name the journal inside the volume').toContain(EPOCH_JOURNAL_FILE);
      expect(message, 'the refusal did not name the errno the read answered').toContain('EISDIR');
      expect(message, 'the refusal did not name the errno the listing answered').toContain(listingErrno!);
      expect(message, 'a listing that refused was not named as one that refused').toContain('refused a listing of itself with');
      namesNoPath(message);
    },
  );
});

describe('a journal that refuses rather than publishes', () => {
  it('refuses a document whose existing entries were rewritten, and names the file it read', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    clock.move(SECOND_INSTANT);
    await openEpochJournal({ dir, key: SECOND_KEY, epk: 2, sealed: true, time: clock.time });
    const path = join(dir, EPOCH_JOURNAL_FILE);
    const edited = document(await readFile(path));
    // The predecessor's key is the entry a reader of a superseded receipt depends on. Moving one byte of
    // it, in place, with the file otherwise well formed, is the edit this check exists to meet.
    edited.entries[0]!.publicKey = edited.entries[1]!.publicKey;
    await writeFile(path, JSON.stringify(edited));
    const third = signingKeyFromSeed(hashRequest(utf8('ashaveri-epoch-journal-third-key')));
    clock.move(SECOND_INSTANT + 600);
    await expect(openEpochJournal({ dir, key: third, epk: 3, sealed: true, time: clock.time })).rejects.toThrowError(
      /rewritten or removed/u,
    );
    await expect(openEpochJournal({ dir, key: third, epk: 3, sealed: true, time: clock.time })).rejects.toThrowError(path);
    // Refused before anything was written: the volume holds the edited document the case made, not a
    // third entry resting on it.
    expect(document(await readFile(path)).entries).toHaveLength(2);
  });

  it('refuses an instant that does not follow the one already recorded, and leaves the file as it was', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    const before = await journalBytes(dir);
    const stepped = signingKeyFromSeed(hashRequest(utf8('ashaveri-epoch-journal-stepped-key')));
    // The same instant the first epoch opened at: an entry there would state two windows opening together,
    // which is a history no reader can walk, so the run stops instead of publishing it.
    await expect(openEpochJournal({ dir, key: stepped, epk: 2, sealed: true, time: clock.time })).rejects.toThrowError(
      /does not follow it/u,
    );
    clock.move(FIRST_INSTANT - 500);
    await expect(openEpochJournal({ dir, key: stepped, epk: 2, sealed: true, time: clock.time })).rejects.toThrowError(
      EpochJournalError,
    );
    expect((await journalBytes(dir)).equals(before)).toBe(true);
  });

  it('refuses a document that is not a journal, and an epoch that is not a whole number', async () => {
    const dir = await volume();
    await writeFile(join(dir, 'not-a-journal.json'), '{ this is not JSON');
    await expect(
      openEpochJournal({ dir, file: 'not-a-journal.json', key: FIRST_KEY, epk: 1, sealed: true, time: fixedClock(() => FIRST_INSTANT) }),
    ).rejects.toThrowError(/not readable as JSON/u);

    await writeFile(join(dir, 'other-version.json'), JSON.stringify({ v: 7, entries: [] }));
    await expect(
      openEpochJournal({ dir, file: 'other-version.json', key: FIRST_KEY, epk: 1, sealed: true, time: fixedClock(() => FIRST_INSTANT) }),
    ).rejects.toThrowError(/states version 7/u);

    await expect(
      openEpochJournal({ dir, key: FIRST_KEY, epk: 1.5, sealed: true, time: fixedClock(() => FIRST_INSTANT) }),
    ).rejects.toThrowError(/epoch 1\.5, which is not a whole number/u);
  });

  it('writes through a temporary file and leaves nothing of the move behind', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    clock.move(SECOND_INSTANT);
    await openEpochJournal({ dir, key: SECOND_KEY, epk: 2, sealed: true, time: clock.time });
    const held = await readFile(join(dir, EPOCH_JOURNAL_FILE), 'utf8');
    expect(held).toContain('"epk":2');
    await expect(journalBytes(dir, `${EPOCH_JOURNAL_FILE}.appending`)).rejects.toThrowError(/ENOENT/u);
  });
});

describe('a journal that is not receipts', () => {
  it('outlives the retirement of every receipt whose epoch it explains', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const journal = await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    const before = await journalBytes(dir);
    // The same volume, the same source, and a period short enough that the store retires what it is given.
    // The journal is operational state about keys, not personal data, so no window on receipts reaches it.
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 60, time: clock.time },
    });
    await store.put('receipt-before-window', utf8('a signed receipt'), FIRST_INSTANT);
    clock.move(FIRST_INSTANT + 120);
    await store.put('receipt-after-window', utf8('a second signed receipt'), FIRST_INSTANT + 120);
    expect(await store.get('receipt-before-window')).toBeNull();
    const window = await store.window();
    expect(window.count).toBe(1);
    expect((await journalBytes(dir)).equals(before)).toBe(true);
    expect(journal.entries[0]).toMatchObject({ epk: 1, validFrom: FIRST_INSTANT });
    // And a second boot over that volume reads the journal the retirement left alone, and appends to it.
    clock.move(SECOND_INSTANT);
    const second = await openEpochJournal({ dir, key: SECOND_KEY, epk: 2, sealed: true, time: clock.time });
    expect(second.entries.map((entry) => entry.epk)).toEqual([1, 2]);
  });
});

describe('the run a binary hands the journal', () => {
  it('records nothing where the run keeps no receipts, and files no journal behind it', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const journal = await recordEpochForRun({
      receiptsDir: undefined,
      mock: false,
      deployment: mockDeployment({ key: FIRST_KEY, manifestKey: SEAL_KEY, epk: 1, time: clock.time }),
      time: clock.time,
    });
    expect(journal).toBeUndefined();
    // A volume that was never pointed at is not written to, so the answer is not a journal of no entries.
    await expect(journalBytes(dir)).rejects.toThrowError(/ENOENT/u);
  });

  it('records nothing for a mock run, because its key is generated with the process and dropped by it', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const journal = await recordEpochForRun({
      receiptsDir: dir,
      mock: true,
      deployment: mockDeployment({ key: FIRST_KEY, manifestKey: SEAL_KEY, epk: 1, time: clock.time }),
      time: clock.time,
    });
    expect(journal).toBeUndefined();
    await expect(journalBytes(dir)).rejects.toThrowError(/ENOENT/u);
  });

  it('records the second epoch for a run holding a sealing key, which is the rotation a deployment performs', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const first = await recordEpochForRun({
      receiptsDir: dir,
      mock: false,
      deployment: mockDeployment({ key: FIRST_KEY, manifestKey: SEAL_KEY, epk: 1, time: clock.time }),
      time: clock.time,
    });
    expect(first?.entries).toHaveLength(1);
    clock.move(SECOND_INSTANT);
    const rotated = await recordEpochForRun({
      receiptsDir: dir,
      mock: false,
      deployment: mockDeployment({ key: SECOND_KEY, manifestKey: SEAL_KEY, epk: 2, time: clock.time }),
      time: clock.time,
    });
    expect(rotated?.entries.map((entry) => entry.epk)).toEqual([1, 2]);
    expect(rotated?.appended).toMatchObject({ epk: 2, validFrom: SECOND_INSTANT });
  });

  it('refuses the same rotation for a run holding no sealing key, and files nothing it could not publish', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await recordEpochForRun({
      receiptsDir: dir,
      mock: false,
      deployment: mockDeployment({ key: FIRST_KEY, epk: 1, time: clock.time }),
      time: clock.time,
    });
    clock.move(SECOND_INSTANT);
    await expect(
      recordEpochForRun({
        receiptsDir: dir,
        mock: false,
        deployment: mockDeployment({ key: SECOND_KEY, epk: 2, time: clock.time }),
        time: clock.time,
      }),
    ).rejects.toThrowError(EpochJournalError);
    // The seal answer is read out of the deployment rather than stated beside it, so a run that was handed no
    // manifest key is the only one that meets this refusal, and the file still holds the one entry recorded.
    expect(document(await journalBytes(dir)).entries.map((entry) => entry.epk)).toEqual([1]);
  });

  it('records the epoch and key of the deployment it is handed, which is the one fact it may not be told', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    const journal = await recordEpochForRun({
      receiptsDir: dir,
      mock: false,
      deployment: mockDeployment({ key: SECOND_KEY, manifestKey: SEAL_KEY, epk: 7, time: clock.time }),
      time: clock.time,
    });
    const entry = journal?.entries[0];
    expect(entry).toMatchObject({
      epk: 7,
      kid: Buffer.from(SECOND_KEY.kid).toString('hex'),
      publicKey: Buffer.from(SECOND_KEY.publicKey).toString('base64url'),
    });
  });
});

describe('the reader as a separate program reaches it', () => {
  it('the built entry point hands out the reader and names its entry', async () => {
    const dir = await volume();
    const clock = clockAt(FIRST_INSTANT);
    await openEpochJournal({ dir, key: FIRST_KEY, epk: 1, sealed: true, time: clock.time });
    const before = await journalBytes(dir);

    // What somebody outside this repository installs is the built barrel, not this checkout's source, so a name
    // that reaches `src` and not `dist` is one no caller can import. The annotations are the other half: a
    // program reading the emitted declarations has to be able to name the entry type the answer arrives under.
    const built: typeof import('../dist/index.js') = await import(new URL('../dist/index.js', import.meta.url).href);
    expect(typeof built.readEpochJournal, 'the built barrel hands out no journal reader').toBe('function');
    const entries: import('../dist/index.js').EpochJournalEntry[] = await built.readEpochJournal(dir);
    const fromSource: EpochJournalEntry[] = await readEpochJournal(dir);

    expect(entries, 'the built reader and this source answer one volume differently').toEqual(fromSource);
    expect(entries[0]).toMatchObject({ epk: 1, kid: Buffer.from(FIRST_KEY.kid).toString('hex') });
    expect((await journalBytes(dir)).equals(before), 'the built reader changed the volume it read').toBe(true);

    // The half no call can reach. A type dropped from the barrel is erased before this file runs, so the
    // assertions above stay green and only the emitted declaration knows the name is gone.
    const declarations = await readFile(fileURLToPath(new URL('../dist/index.d.ts', import.meta.url)), 'utf8');
    expect(declarations, 'the built barrel declared no exports at all').toContain('export');
    for (const name of JOURNAL_BARREL_NAMES) {
      expect(
        handedOut(declarations, name),
        `the built declaration at gateway/dist/index.d.ts hands out no ${name}, so a program that installs this ` +
          'package cannot name what this reader hands it',
      ).toBe(true);
    }
  });
});
