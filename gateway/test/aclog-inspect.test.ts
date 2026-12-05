import { afterEach, describe, expect, it, vi } from 'vitest';
import { chmod, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  inspectFileAccessLog,
  openFileAccessLog,
  openMemoryAccessLog,
  renderAccessLine,
  type AccessLogReader,
  type AccessRecord,
  type AccessWindow,
} from '../src/aclog.js';
import type { JournalPartRef } from '../src/journal.js';

/**
 * An access log read by something that cannot write one.
 *
 * Opening a log directory answers the same questions by changing the volume: it creates the directory if it
 * is not there, replays whatever journal parts a previous run left into the day parts, unlinks those journal
 * parts behind itself, and drains the live journal before every count. Each of those is right for the process
 * that is going to append and wrong for a question about a directory somebody copied, so this seam answers the
 * window and the part list from reads alone and states, in a third member, the journal parts holding a record
 * the day parts do not hold. Those two answers belong together, and reading the ids is what makes them one:
 * a settle moves a line into a day part and leaves the part standing, so a window plus a list of names would
 * count the settled record twice.
 *
 * A directory listing proves a write did not land; it cannot prove one was not attempted, and a replay that
 * rewrote a part with the bytes it already holds changes nothing a listing can see. The recorder below
 * therefore holds every call that could move a byte, naming the file each was aimed at, from before a reader is
 * built until after the case has stopped asking it questions, and every member of the interface is driven in each
 * case that holds a reader and claims nothing moved; the one case where no reader is ever handed back holds the
 * recorder against the single listing the refusal cost. An empty read half means nothing on its own, so each case
 * also names the readings it owes and fails when the recorder holds none of them.
 *
 * The one rule the counting walk keeps from the writer is its own: a line the parser refuses is not counted,
 * and a part that cannot be read is an error rather than a shorter window. Both readers of this union run
 * through that walk, so cases below hold them to the same answer on the same bytes rather than letting two
 * copies of a rule drift apart.
 */
const probe = vi.hoisted(() => ({
  on: false,
  writes: [] as string[],
  reads: [] as string[],
  listingErrno: null as string | null,
  partErrno: null as { name: string; code: string } | null,
}));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  const { basename } = await import('node:path');
  /**
   * The module-level calls that could change the volume. `cp`, `link` and `mkdtemp` are here because a copy
   * of a log ends up somewhere else and is reported as the reading itself, and a repair gets a scratch
   * directory to rewrite a store in. All three are names this file's own fixtures reach for, so a recorder
   * missing one would be blind to exactly the call its helpers make. `lchown` and `mkdtempDisposable` are the
   * no-follow and disposable spellings of two names already here, added for the reason the header gives: the claim
   * is about what the module hands out, not only about what a fixture calls. The set is read back below against the
   * list this file states, so a name added here without a case reaching it is a red run.
   */
  const WRITE_FUNCTIONS = new Set([
    'appendFile',
    'chmod',
    'chown',
    'copyFile',
    'cp',
    'link',
    'lchmod',
    'lchown',
    'lutimes',
    'mkdir',
    'mkdtemp',
    'mkdtempDisposable',
    'rename',
    'rmdir',
    'rm',
    'symlink',
    'truncate',
    'unlink',
    'utimes',
    'writeFile',
  ]);
  /** Which file a call was aimed at: a name alone says something was asked, not what it was asked for. */
  const target = (path: unknown): string => {
    if (typeof path === 'string') {
      return path;
    }
    if (path instanceof URL) {
      return path.pathname;
    }
    return 'a handle';
  };
  const noteRead = (call: string): void => {
    if (probe.on) {
      probe.reads.push(call);
    }
  };
  const noteWrite = (call: string): void => {
    if (probe.on) {
      probe.writes.push(call);
    }
  };
  const readFile = (async (path: Parameters<typeof actual.readFile>[0], options?: unknown) => {
    const call = `readFile(${target(path)})`;
    noteRead(call);
    // One named part answering one errno, which is what a sweep between a listing and a read leaves in the
    // `ENOENT` case and what a volume withholds in the `EACCES` one. The reader is still asked for its own
    // answer; nothing here asserts about the injection.
    if (probe.on && probe.partErrno !== null && basename(target(path)) === probe.partErrno.name) {
      throw Object.assign(new Error(`${probe.partErrno.code}: reading ${target(path)} was refused`), {
        code: probe.partErrno.code,
        path: target(path),
      });
    }
    return actual.readFile(path, options as never);
  }) as typeof actual.readFile;
  const readdir = (async (path: Parameters<typeof actual.readdir>[0], options?: unknown) => {
    const call = `readdir(${target(path)})`;
    noteRead(call);
    // One injected errno, for the state a permission bit cannot produce on every host. The reader is still
    // asked for its own answer; nothing here asserts about the injection.
    if (probe.on && probe.listingErrno !== null) {
      throw Object.assign(new Error(`the volume refused a listing with ${probe.listingErrno}`), {
        code: probe.listingErrno,
      });
    }
    return actual.readdir(path, options as never);
  }) as typeof actual.readdir;
  const open = (async (path: Parameters<typeof actual.open>[0], flags?: string | number, mode?: string | number) => {
    // `'r'` is the one flag that cannot move a byte. A flag this wrapper cannot read as `'r'` is counted
    // as a write, and the flag is named in the row so a case can tell an opening it owes from one it does not.
    const flag = String(flags ?? 'r');
    const call = `open(${flag}, ${target(path)})`;
    if (flag === 'r') {
      noteRead(call);
    } else {
      noteWrite(call);
    }
    return actual.open(path, flags, mode);
  }) as typeof actual.open;
  const wrapped = { ...actual, open, readFile, readdir } as typeof actual & Record<string, unknown>;
  for (const name of WRITE_FUNCTIONS) {
    const original = wrapped[name] as (...args: unknown[]) => unknown;
    wrapped[name] = (...args: unknown[]) => {
      noteWrite(`${name}(${target(args[0])})`);
      return original(...args);
    };
  }
  // Read off the module rather than restated beside it, so the witness below compares a claim against a fact
  // rather than against a second copy of the same claim.
  wrapped.__writeFunctions = [...WRITE_FUNCTIONS];
  return wrapped;
});

/** The mocked module as a namespace, and the names this file states it wraps. */
const fsPromises = (await import('node:fs/promises')) as unknown as {
  __writeFunctions: string[];
  [name: string]: unknown;
};
/** Every module-level call this file expects the recorder to hold a wrapper for. */
const RECORDED_WRITE_CALLS = [
  'appendFile',
  'chmod',
  'chown',
  'copyFile',
  'cp',
  'link',
  'lchmod',
  'lchown',
  'lutimes',
  'mkdir',
  'mkdtemp',
  'mkdtempDisposable',
  'rename',
  'rmdir',
  'rm',
  'symlink',
  'truncate',
  'unlink',
  'utimes',
  'writeFile',
];

/** The instant every record below carries: retention is a distance from now, so a wall clock ages these away. */
const T0 = 1_772_000_000_000;
const DAY = new Date(T0).toISOString().slice(0, 10);
const PART_NAME = `access-${DAY}-000.jsonl`;
const JOURNAL_NAME = 'journal-000.jsonl';

function entry(overrides: Partial<AccessRecord> = {}): AccessRecord {
  return {
    t: T0,
    rid: 'req-1',
    cred: 'svc-1',
    auth: 'pop',
    scope: 'complete',
    m: 'POST',
    p: '/v1/chat/completions',
    rcp: null,
    nce: 'AAAAAAAAAAAAAAAAAAAAAA',
    st: 200,
    end: 'served',
    dur: 12,
    deny: null,
    ...overrides,
  };
}

const swept: string[] = [];
/** Volumes whose mode a case changed, put back before the sweep runs: an unlistable directory cannot be walked into. */
const restored: Array<() => Promise<void>> = [];

afterEach(async () => {
  probe.on = false;
  probe.listingErrno = null;
  probe.partErrno = null;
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

async function volume(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-aclog-inspect-'));
  swept.push(dir);
  return dir;
}

/**
 * Whether a permission bit is what refuses a directory listing for this process.
 *
 * Two conditions carry it: the host has to honour the bits at all, and the process has to be one a bit can
 * refuse. A Windows `chmod` reports a mode back and applies none, so refusing a listing there takes a deny
 * access-control entry that leaves traversal, and a process every bit answers is refused by none.
 */
const modeRefusesListings =
  process.platform !== 'win32' && !(typeof process.getuid === 'function' && process.getuid() === 0);

/** One volume per case: the journal and the day parts share it, exactly as a deployment's files do. */
async function volumeState(dir: string): Promise<string[]> {
  const rows: string[] = [];
  for (const item of await readdir(dir, { withFileTypes: true })) {
    if (item.isDirectory()) {
      rows.push(`${item.name}/`);
    } else {
      rows.push(`${item.name} ${String((await stat(join(dir, item.name))).size)}`);
    }
  }
  return rows.sort();
}

/** A volume that can be walked through and not counted: the mode a deployment sets on a directory nobody may enumerate. */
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

interface Watched {
  readonly writes: string[];
  readonly reads: string[];
}

/** Starts the watch and leaves it open for the whole life of the reader a case is about to hold questions to. */
function startWatching(): void {
  probe.writes = [];
  probe.reads = [];
  probe.listingErrno = null;
  probe.partErrno = null;
  probe.on = true;
}

/**
 * One act a case performs itself, taken off the record it will read. The recorder holds the reader's calls, so
 * a fixture that deleted a volume inside the watch would hand the case a write row the reader never made.
 */
async function withoutWatching<T>(act: () => Promise<T>): Promise<T> {
  const was = probe.on;
  probe.on = false;
  try {
    return await act();
  } finally {
    probe.on = was;
  }
}

function watched(): Watched {
  return { writes: [...probe.writes], reads: [...probe.reads] };
}

/**
 * The two halves of a non-writing witness, in the order they have to be read.
 *
 * The write half is a set compared against the empty one. The read half is what makes it mean anything:
 * `owed` names the readings this reader has to have made for its answer to be an answer at all, and a
 * recorder holding none of them has watched nothing, so an empty write set would then be the recorder's
 * silence rather than the reader's doing.
 */
function expectNoWrites(seen: Watched, owed: string[]): void {
  for (const call of owed) {
    expect(
      seen.reads,
      `the recorder holds none of the readings this reader owes (${call}), so its silence on writes is not ` +
        `evidence: ${seen.reads.length === 0 ? 'nothing at all' : seen.reads.join(', ')}`,
    ).toContain(call);
  }
  expect(seen.writes, `the reader attempted a write: ${seen.writes.join(', ')}`).toEqual([]);
}

/** One call to every member of the reader, made while the watch is open. */
interface ReaderAnswers {
  readonly window: AccessWindow;
  readonly files: string[];
  readonly pending: JournalPartRef[];
  readonly pendingAgain: JournalPartRef[];
}

/**
 * An interface is non-writing member by member or not at all. A case that stops at the construction has
 * proved the entry point and nothing else: `window` reads every part again after it lists them, `files`
 * lists them, and `pendingParts` reaches the journal family a replay would collect. A member that reached a
 * writing primitive shows up here rather than in a listing a successful write would leave unchanged.
 */
async function driveReader(reader: AccessLogReader): Promise<ReaderAnswers> {
  const window = await reader.window();
  const files = await reader.files();
  const pending = await reader.pendingParts();
  const pendingAgain = await reader.pendingParts();
  return { window, files, pending, pendingAgain };
}

/**
 * The refusal an opening handed back rather than the reader it handed out, so a case can read the sentence
 * and the attempt record of one and the same act.
 */
async function refusedInspection(dir: string): Promise<unknown> {
  return inspectFileAccessLog({ dir }).then(
    () => null,
    (error: unknown) => error as Error,
  );
}

/**
 * The refusal a member handed back rather than the answer it handed out, so a case can read the sentence and
 * the attempt record of one and the same call.
 */
async function refusedMember<T>(call: () => Promise<T>): Promise<unknown> {
  return call().then(
    () => null,
    (error: unknown) => error as Error,
  );
}

/**
 * The two shapes of refusal this seam raises, tested to a boolean before anything is said about them: a
 * message assertion echoes the drive, the user directory and the temporary root it was handed, which is the
 * thing the seam refuses to carry back.
 */
function namesNoPath(message: string): void {
  expect(/(^|[\s"'(])\//u.test(message), 'the refusal named a rooted path rather than the volume it sits in').toBe(false);
  expect(/[A-Za-z]:[\\/]/u.test(message), 'the refusal named a drive path rather than the volume it sits in').toBe(false);
}

/**
 * A volume the shipped writer itself left mid-flight: two records settled into a day part by a run that
 * closed cleanly, and a third whose line a second run settled in the journal and never drained, because the
 * scheduler that run was handed never ran a tick. Those are the bytes a crash leaves, written by the code
 * that writes them in production rather than by this file.
 */
async function crashedVolume(): Promise<string> {
  const dir = await volume();
  const settled = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
  await settled.record(entry({ rid: 'settled-one' }));
  await settled.record(entry({ rid: 'settled-two', t: T0 + 60_000 }));
  await settled.close();
  const inflighting = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0, schedule: () => {} });
  await inflighting.record(entry({ rid: 'in-flight', t: T0 + 120_000 }));
  return dir;
}

describe('the reader a volume hands nothing to write', () => {
  it('an access log inspect creates no directory', async () => {
    const parent = await volume();
    const mistyped = join(parent, 'never-created');
    startWatching();
    const refusal = await refusedInspection(mistyped);
    const seen = watched();

    expect(refusal, 'an inspection stated figures for a directory it never reached').toBeInstanceOf(Error);
    // The creating half of an opening, held to twice: the volume the caller mistyped was not made on the way
    // to refusing, and the recorder never saw a mkdir aimed anywhere.
    expect(await readdir(parent), 'inspecting a mistyped volume created it').toEqual([]);
    expectNoWrites(seen, [`readdir(${mistyped})`]);
    expect(
      seen.reads.filter((call) => call.startsWith('mkdir(')).length,
      'the reader reached the directory maker before it refused',
    ).toBe(0);
  });

  it('an access log inspect replays no journal', async () => {
    const dir = await crashedVolume();
    const before = await volumeState(dir);
    const journalBytes = await readFile(join(dir, JOURNAL_NAME));
    const partBytes = await readFile(join(dir, PART_NAME));
    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const answers = await driveReader(reader);
    const seen = watched();

    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${join(dir, PART_NAME)})`]);
    // Nothing a replay does happened: the journal part still holds its own bytes, the day part was not
    // rewritten with them, and no second part was opened to put them in.
    expect(await volumeState(dir), 'an inspection changed the shape of the volume it read').toEqual(before);
    expect((await readFile(join(dir, JOURNAL_NAME))).equals(journalBytes), 'the journal part changed').toBe(true);
    expect((await readFile(join(dir, PART_NAME))).equals(partBytes), 'the day part changed').toBe(true);
    // And the answer says so rather than folding the two halves together: the window is the day part's,
    // short of the line still in the journal, and the journal is named as what is pending.
    expect(answers.window, 'a reader counted the lines a drain would have moved').toEqual({
      from: T0,
      to: T0 + 60_000,
      count: 2,
      partsGone: 0,
    });
    expect(answers.pending.map((part) => part.name)).toEqual([JOURNAL_NAME]);
  });

  it('an access log inspect leaves parts pending', async () => {
    // The case an opening destroys: the replay at the start of a live log unlinks every journal part it has
    // handed to the day parts, and a reader that reached that code loses the receipts of a crash on the way
    // to answering a window. Two calls of one member, because an answer that consumed the journal on the way
    // out would only show up in the second one.
    const dir = await crashedVolume();
    const listingBefore = await readdir(dir);
    expect(
      [...listingBefore].sort(),
      'the crash fixture does not hold the two names the settled one below holds, so the pair proves nothing',
    ).toEqual([PART_NAME, JOURNAL_NAME].sort());
    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const answers = await driveReader(reader);
    const seen = watched();

    expect(answers.pending.map((part) => [part.name, part.seq])).toEqual([[JOURNAL_NAME, 0]]);
    expect(answers.pendingAgain.map((part) => [part.name, part.seq]), 'a second call found fewer parts pending').toEqual(
      answers.pending.map((part) => [part.name, part.seq]),
    );
    expect(await readdir(dir), 'the parts this reader listed are not the parts the volume holds').toEqual(listingBefore);
    expect(
      seen.writes.filter((call) => call.startsWith('unlink(')),
      `the reader collected a part: ${seen.writes.join(', ')}`,
    ).toEqual([]);
    expectNoWrites(seen, [`readdir(${dir})`]);
  });

  it('names no pending part for a journal a settle has already drained', async () => {
    // The ordinary state of a running gateway, and the pairing the interface asks a caller to read as one
    // answer: a drain moves the line into a day part and leaves the journal part standing for the next append,
    // so the name a listing gives up reports a settled record as a leftover and the two figures added together
    // charge it twice. The volume holds the same two names as the crash case above and the answers differ, which
    // is the whole of the difference between a part and a part holding something.
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    await live.record(entry({ rid: 'settled-by-drain' }));
    await live.drain();
    expect(
      (await readdir(dir)).sort(),
      'the drained volume does not hold the shape the crash fixture holds, so the pair proves nothing',
    ).toEqual([PART_NAME, JOURNAL_NAME].sort());

    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const answers = await driveReader(reader);
    const seen = watched();

    expect(answers.window, 'a reader lost the line a settle had moved into the day part').toEqual({
      from: T0,
      to: T0,
      count: 1,
      partsGone: 0,
    });
    expect(answers.pending.map((part) => part.name), 'a record that reached a day part was named as pending').toEqual(
      [],
    );
    expectNoWrites(seen, [
      `readdir(${dir})`,
      `readFile(${join(dir, PART_NAME)})`,
      `readFile(${join(dir, JOURNAL_NAME)})`,
    ]);
    await withoutWatching(() => live.close());
  });

  it('names the parts a start would refuse to take', async () => {
    // The one clause the member's sentence carries for this state: the list is what a crash left, not a promise
    // that an opening would replay it. A torn tail in the older of two parts is the corruption a replay refuses
    // rather than a fragment it may drop, so the same volume answers a full pending list and a refused start, and
    // a reader that promised recovery here would send a carried copy to a run that will not begin.
    const dir = await volume();
    const settled = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    await settled.record(entry({ rid: 'settled-line' }));
    await settled.close();
    const older = join(dir, JOURNAL_NAME);
    const younger = join(dir, 'journal-001.jsonl');
    await writeFile(older, `${renderAccessLine(entry({ rid: 'whole-line' }))}{"t":1772000000000,"ri`, 'utf8');
    await writeFile(younger, renderAccessLine(entry({ rid: 'later-line', t: T0 + 60_000 })), 'utf8');

    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const pending = await reader.pendingParts();
    const answered = await reader.window();
    const named = await reader.files();
    const seen = watched();

    expect(pending.map((part) => [part.name, part.seq]), 'the list named only what a start would take').toEqual([
      [JOURNAL_NAME, 0],
      ['journal-001.jsonl', 1],
    ]);
    // Every member is driven here because this is a case that claims the recorder stayed silent, which is the claim
    // the file's header makes of every such case. The volume holds one day part a run that closed settled and two
    // journal parts this reader only names, so the window owes the settled line and none of the fragments, and the
    // list owes the day family alone. A member that reached the journal with a writing call shows up in the record
    // read below rather than in these two figures.
    expect(answered, 'a reader counted a journal line as a settled record').toEqual({
      from: T0,
      to: T0,
      count: 1,
      partsGone: 0,
    });
    expect(
      named.map((path) => basename(path)),
      'a reader named a journal part as a day part the volume holds',
    ).toEqual([PART_NAME]);
    expectNoWrites(seen, [
      `readdir(${dir})`,
      `readFile(${older})`,
      `readFile(${younger})`,
      `readFile(${join(dir, PART_NAME)})`,
    ]);
    const refusal = await withoutWatching(() =>
      openFileAccessLog({ dir, days: 184, nowMillis: () => T0 }).then(
        () => null,
        (error: unknown) => error as Error,
      ),
    );
    expect(refusal, 'the start took the parts this reader called a leftover').toBeInstanceOf(Error);
    expect((refusal as Error).message, 'the refusal did not say which part ended in a fragment').toContain(
      'ends in a partial line while a later part exists',
    );
    expect((await readFile(older, 'utf8')).endsWith(',"ri'), 'the refused start rewrote the part it refused').toBe(
      true,
    );
  });

  it('window on a reader does not drain', async () => {
    const dir = await crashedVolume();
    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const first = await reader.window();
    const second = await reader.window();
    const listed = await reader.files();
    const pending = await reader.pendingParts();
    const seen = watched();

    // A drain is a write with a different name: it moves the journal's lines into the day parts and unlinks
    // the parts behind them. Twice the same member, because the first call could answer the parts alone and
    // the second meet a volume somebody had already drained. The other two members are driven too, so the
    // silence this case reads from the recorder covers the whole interface rather than the one member.
    expect(second, 'a second window answered something other than the parts the first one counted').toEqual(first);
    expect(first.count, 'the reader counted the line still settled in the journal').toBe(2);
    expect(
      listed.map((path) => basename(path)),
      'the part list named a part the volume does not hold',
    ).toEqual([PART_NAME]);
    expect(
      pending.map((part) => part.name),
      'the line that reached no part was reported as recovered',
    ).toEqual([JOURNAL_NAME]);
    expect(await readdir(dir), 'the journal this reader was handed drained away under it').toContain(JOURNAL_NAME);
    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${join(dir, PART_NAME)})`]);
    // And the live log, opened over the same volume a moment later, does drain: the two entry points differ
    // in exactly this, and a reader that never differed would be a window nobody could tell a copy from.
    // The annotation is the subtyping claim, and the call through it is what makes that claim about the
    // reader's members rather than about a name in a declaration.
    const opened = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    const asReader: AccessLogReader = opened;
    expect(
      (await asReader.window()).count,
      'the live log counted the parts alone, so a start answers what an inspection answers',
    ).toBe(3);
    expect(await readdir(dir), 'the live opening left the crash journal on the volume').not.toContain(JOURNAL_NAME);
    await opened.close();
  });

  it('answers a shorter window for a part the sweep took between the listing and the read', async () => {
    // The forgiveness the shipped prose leans on, reached by the route this file already uses rather than by a
    // race: one named part answers `ENOENT` while the listing still names it. A part that is gone holds
    // nothing, so the count shrinks by its lines; it is no reason to refuse the whole reading, because a
    // routine sweep crossing an inspection would otherwise turn the inspection into a crash.
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, maxBytesPerFile: 250, nowMillis: () => T0 });
    await live.record(entry({ rid: 'first' }));
    await live.record(entry({ rid: 'second', t: T0 + 60_000 }));
    await live.record(entry({ rid: 'third', t: T0 + 120_000 }));
    await live.drain();
    const listed = await live.files();
    await live.close();
    expect(listed.length, 'the fixture rotated into no third part to lose').toBe(3);
    const middle = listed[1] as string;

    startWatching();
    probe.partErrno = { name: basename(middle), code: 'ENOENT' };
    const reader = await inspectFileAccessLog({ dir });
    const answers = await driveReader(reader);
    const seen = watched();

    expect(answers.window, 'a part gone between the listing and the read was answered with the parts that remain and a figure naming it').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 2,
      partsGone: 1,
    });
    expect(answers.files, 'the listing withheld the name the read could not find').toEqual(listed);
    expect(answers.pending, 'a day part the read lost was reported as a journal part').toEqual([]);
    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${middle})`]);
  });

  it('a start answers a shorter window for a part the sweep took between the listing and the read', async () => {
    // The state above, reached on the arm that made the volume: one named part answers `ENOENT` while the listing
    // still names it. A part that is gone holds nothing, so the answer is the shorter figure the surviving parts
    // support and not a refusal, because a sweep crossing its own log between a request's listing and its count
    // would otherwise turn a written line into a failed write path. The list keeps naming the part, because a list
    // is a list, and a count that quietly named its own gaps would be answering a different question than the
    // volume does.
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, maxBytesPerFile: 250, nowMillis: () => T0 });
    await live.record(entry({ rid: 'first' }));
    await live.record(entry({ rid: 'second', t: T0 + 60_000 }));
    await live.record(entry({ rid: 'third', t: T0 + 120_000 }));
    await live.drain();
    const listed = await live.files();
    expect(listed.length, 'the fixture rotated into no third part to lose').toBe(3);
    const middle = listed[1] as string;

    startWatching();
    probe.partErrno = { name: basename(middle), code: 'ENOENT' };
    let refusal: unknown = null;
    const answered: AccessWindow = await live.window().catch((cause: unknown): AccessWindow => {
      refusal = cause;
      return { from: null, to: null, count: -1, partsGone: -1 };
    });
    const stillListed = await live.files();
    await withoutWatching(async () => {
      probe.partErrno = null;
      await live.close();
    });

    expect(refusal, 'a start refused the whole window for a part its own sweep had taken').toBeNull();
    expect(answered, 'the surviving parts did not answer the shorter window this forgiveness owes').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 2,
      partsGone: 1,
    });
    expect(stillListed, 'the start took the armed name off the list it holds').toEqual(listed);
  });

  it('a reading states how many listed parts were gone at the read', async () => {
    // The shorter count above is the number that dropped; this is the figure saying a part is what dropped
    // it. One named part answers `ENOENT` while the listing still names it, which is the state a sweep
    // leaves between a reader's two calls, and the same read after the part comes back answers the whole
    // set with no subtraction, so the figure belongs to the reading rather than to the volume.
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, maxBytesPerFile: 250, nowMillis: () => T0 });
    await live.record(entry({ rid: 'first' }));
    await live.record(entry({ rid: 'second', t: T0 + 60_000 }));
    await live.record(entry({ rid: 'third', t: T0 + 120_000 }));
    await live.drain();
    const listed = await live.files();
    await live.close();
    expect(listed.length, 'the fixture rotated into no third part to lose').toBe(3);
    const middle = listed[1] as string;

    startWatching();
    probe.partErrno = { name: basename(middle), code: 'ENOENT' };
    const reader = await inspectFileAccessLog({ dir });
    const lost = await reader.window();
    probe.partErrno = null;
    const restored = await reader.window();
    const seen = watched();

    expect(lost, 'a reading that lost a part did not say by how many it lost it').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 2,
      partsGone: 1,
    });
    expect(restored, 'the reading carried the loss into the answer after the part came back').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 3,
      partsGone: 0,
    });
    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${middle})`]);
  });

  it('a start states how many listed parts were gone at the read', async () => {
    // The state above on the arm that made the volume, named by the same member: a reader of a copy and the
    // writer of its own log lose a part the same way, and an operator comparing the two figures has to be
    // comparing one thing. The list keeps naming the part, because a count that swallowed its own gaps
    // would answer a different question than the listing does.
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, maxBytesPerFile: 250, nowMillis: () => T0 });
    await live.record(entry({ rid: 'first' }));
    await live.record(entry({ rid: 'second', t: T0 + 60_000 }));
    await live.record(entry({ rid: 'third', t: T0 + 120_000 }));
    await live.drain();
    const listed = await live.files();
    expect(listed.length, 'the fixture rotated into no third part to lose').toBe(3);
    const middle = listed[1] as string;

    startWatching();
    probe.partErrno = { name: basename(middle), code: 'ENOENT' };
    const lost = await live.window();
    probe.partErrno = null;
    const restored = await live.window();
    const seen = watched();
    await withoutWatching(async () => {
      await live.close();
    });

    expect(lost, 'a start that lost a part of its own log did not say by how many it lost it').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 2,
      partsGone: 1,
    });
    expect(restored, 'the start carried the loss into the answer after the part came back').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 3,
      partsGone: 0,
    });
    expect(
      seen.reads.filter((call) => call === `readFile(${middle})`).length,
      'the watch held no read of the part this case armed',
    ).toBeGreaterThanOrEqual(2);
  });

  it('a reading that lost nothing states the zero rather than leaving the figure off', async () => {
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, maxBytesPerFile: 250, nowMillis: () => T0 });
    await live.record(entry({ rid: 'first' }));
    await live.record(entry({ rid: 'second', t: T0 + 60_000 }));
    await live.record(entry({ rid: 'third', t: T0 + 120_000 }));
    await live.drain();
    const oldest = (await live.files())[0] as string;
    await live.close();

    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const answered = await reader.window();
    const seen = watched();

    expect(answered, 'a window with nothing to subtract left the figure off the answer').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 3,
      partsGone: 0,
    });
    expect(Object.keys(answered).sort(), 'the stated zero is not a member of the answer').toEqual([
      'count',
      'from',
      'partsGone',
      'to',
    ]);
    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${oldest})`]);
  });

  it('a start that lost nothing states the zero rather than leaving the figure off', async () => {
    // Paired with the reading above so the zero belongs to both arms on the same bytes, and with the
    // in-memory log below so the member is not a fact only a volume can answer.
    const dir = await volume();
    const live = await openFileAccessLog({ dir, days: 184, maxBytesPerFile: 250, nowMillis: () => T0 });
    await live.record(entry({ rid: 'first' }));
    await live.record(entry({ rid: 'second', t: T0 + 60_000 }));
    await live.record(entry({ rid: 'third', t: T0 + 120_000 }));
    await live.drain();
    const answered = await live.window();
    await withoutWatching(async () => {
      await live.close();
    });

    expect(answered, 'a start with nothing to subtract left the figure off the answer').toEqual({
      from: T0,
      to: T0 + 120_000,
      count: 3,
      partsGone: 0,
    });
    expect(
      JSON.stringify(answered),
      'the figure a caller reads off the wire is not the one the member states',
    ).toBe('{"from":1772000000000,"to":1772000120000,"count":3,"partsGone":0}');
  });

  it('the in-memory log states the same member, and has no part to lose', async () => {
    const memory = openMemoryAccessLog({ days: 184, nowMillis: () => T0 });
    await memory.record(entry({ rid: 'first' }));
    await memory.record(entry({ rid: 'second', t: T0 + 60_000 }));

    expect(await memory.window(), 'the memory arm answered a window with no figure beside it').toEqual({
      from: T0,
      to: T0 + 60_000,
      count: 2,
      partsGone: 0,
    });
  });

  it('the live log still replays a crash journal', async () => {
    // Paired with the reader on purpose. Making a read path is the easy half; this says the recovery the
    // opening performs survived it, so a deployment that restarts after a crash still gets its acknowledged
    // records into the day parts and still reports a window holding them.
    const dir = await crashedVolume();
    const live = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    const held = await live.window();
    const listed = await live.files();

    expect(held, 'the replayed window lost or doubled a record').toEqual({ from: T0, to: T0 + 120_000, count: 3, partsGone: 0 });
    expect(listed, 'the replay wrote a second part where one held the whole day').toEqual([join(dir, PART_NAME)]);
    const lines = (await readFile(join(dir, PART_NAME), 'utf8')).trimEnd().split('\n');
    expect(lines.map((line) => (JSON.parse(line) as { rid: string }).rid)).toEqual([
      'settled-one',
      'settled-two',
      'in-flight',
    ]);
    expect(await readdir(dir), 'the journal parts outlived the replay that drained them').not.toContain(JOURNAL_NAME);
    expect(await live.pendingParts(), 'the live arm named a part the replay collected').toEqual([]);
    await live.close();

    // The live arm of that member driven on both sides of a settle, rather than declared and left alone: a
    // run holding a line in flight names its part, and the close that drains the journal leaves nothing
    // pending. A live `pendingParts` that collected what it listed would answer the second call with the
    // first's names, and nothing else in this file would notice.
    const ticks: Array<() => void> = [];
    const running = await openFileAccessLog({
      dir,
      days: 184,
      nowMillis: () => T0 + 600_000,
      schedule: (task: () => void): void => {
        ticks.push(task);
      },
    });
    await running.record(entry({ rid: 'not-yet-settled', t: T0 + 600_000 }));
    expect(
      (await running.pendingParts()).map((part) => part.name),
      'a live log with a line in flight named no pending part',
    ).toEqual([JOURNAL_NAME]);
    await running.close();
    expect(await running.pendingParts(), 'the settle left the part the live arm had listed').toEqual([]);
    expect(await running.window(), 'the settled line never reached the window the log reports').toEqual({
      from: T0,
      to: T0 + 600_000,
      count: 4,
      partsGone: 0,
    });
  });

  it('a reader lists and counts the parts the live log does', async () => {
    // One walk, two entry points. The same volume is answered twice, once by the log that wrote it and once
    // by a reader that cannot, and the two answers are held equal member for member. A scrub marker sits in
    // the directory as the shape only one of the two patterns matches: counting it would make this case pass
    // on a reader that had been handed the wider sweep pattern instead.
    const dir = await crashedVolume();
    const live = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    await live.window();
    const liveWindow = await live.window();
    const liveFiles = await live.files();
    await live.close();
    await writeFile(
      join(dir, `scrub-${DAY}-000.jsonl`),
      '{"t":1,"credential":"svc-1","removed":0,"files":0}\n',
      'utf8',
    );

    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const answers = await driveReader(reader);
    const seen = watched();

    expect(answers.window, 'the reader and the live log read one union differently').toEqual(liveWindow);
    expect(answers.files, 'the reader and the live log list one volume differently').toEqual(liveFiles);
    expect(answers.files, 'a reader listed the parts the writer lists').toEqual([join(dir, PART_NAME)]);
    expect(answers.pending, 'a settled volume stated parts pending').toEqual([]);
    expect(
      answers.window.count,
      'the reader counted a scrub marker as a part of the window it reports',
    ).toBe(liveWindow.count);
    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${join(dir, PART_NAME)})`]);
  });

  it('the memory log answers a pending list it has no volume for', async () => {
    // `AccessLog extends AccessLogReader` puts this member on every implementation, so the in-memory arm
    // answers it too, and the honest answer for a log that holds records in a list is that nothing is
    // settled anywhere: it files no journal, so it can leave no journal pending.
    const log = openMemoryAccessLog({ nowMillis: () => T0 });
    await log.record(entry({ rid: 'held' }));
    const reader: AccessLogReader = log;

    expect(await reader.pendingParts(), 'an in-memory log stated parts it never wrote').toEqual([]);
    expect(await reader.files(), 'an in-memory log named files it never made').toEqual([]);
    expect(await reader.window(), 'an in-memory log lost the record it holds').toEqual({
      from: T0,
      to: T0,
      count: 1,
      partsGone: 0,
    });
    await log.close();
  });
});

describe('the volume an inspection was handed', () => {
  it('refuses a path that names no volume, rather than answering an empty log', async () => {
    const parent = await volume();
    const mistyped = join(parent, 'never-created');
    startWatching();
    const refusal = await refusedInspection(mistyped);

    expect(refusal, 'a directory that names nothing stated a window of nothing').toBeInstanceOf(Error);
    const message = (refusal as Error).message;
    expect(message, 'the refusal did not say what the listing answered').toContain('ENOENT');
    expect(message, 'the refusal did not say which act it was refusing on').toContain('refused a listing of itself');
    namesNoPath(message);
    expect(await readdir(parent), 'refusing a mistyped volume left a file beside it').toEqual([]);
  });

  it('refuses a volume that went away after the reader was made', async () => {
    // The state a witness at the construction alone never reaches: the reader is handed a directory that
    // answers a listing, and the next call meets one that answers nothing. That is the same state as a path
    // that never named a volume, so it gets the same refusal rather than the figures of a log that held
    // nothing, which is the answer this seam exists to refuse.
    const dir = await crashedVolume();
    const held = await readdir(dir);
    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    await withoutWatching(() => rm(dir, { recursive: true, force: true }));
    const refusals: Record<string, unknown> = {
      window: await refusedMember(() => reader.window()),
      files: await refusedMember(() => reader.files()),
      pending: await refusedMember(() => reader.pendingParts()),
    };
    const seen = watched();

    expect(held.length, 'the fixture left a volume holding no part to lose').toBeGreaterThan(0);
    for (const [member, refusal] of Object.entries(refusals)) {
      expect(refusal, `a member stated figures for a volume it could no longer list (${member})`).toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, `the refusal said nothing about the listing it refused (${member})`).toContain('ENOENT');
      expect(message, `the refusal did not say which act it was refusing on (${member})`).toContain(
        'refused a listing of itself',
      );
      namesNoPath(message);
    }
    expectNoWrites(seen, [`readdir(${dir})`]);
  });

  it('refuses a file named where a volume was meant, rather than answering an empty log', async () => {
    const parent = await volume();
    const named = join(parent, 'carried-copy');
    const bytes = 'a file standing where a volume was named';
    await writeFile(named, bytes);
    startWatching();
    const refusal = await refusedInspection(named);

    expect(refusal, 'a file was answered as a directory holding no parts').toBeInstanceOf(Error);
    const message = (refusal as Error).message;
    expect(message, 'the refusal did not say what the listing answered').toContain('ENOTDIR');
    namesNoPath(message);
    expect(await readdir(parent), 'refusing a file as a volume left a file beside it').toEqual(['carried-copy']);
    expect(await readFile(named, 'utf8'), 'the file this reader refused to treat as a volume changed').toBe(bytes);
  });

  it('answers a volume that listed itself and holds no part', async () => {
    // The boundary the refusals exist to keep: an empty answer is earned by a directory that gave up a
    // listing of itself and named no part, which is what a deployment that has served nothing actually is.
    const dir = await volume();
    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const answers = await driveReader(reader);
    const seen = watched();

    expect(answers.window, 'a volume that answered a listing lost its right to an empty window').toEqual({
      from: null,
      to: null,
      count: 0,
      partsGone: 0,
    });
    expect(answers.files).toEqual([]);
    expect(answers.pending).toEqual([]);
    expect(await volumeState(dir), 'an empty answer was bought by creating a file').toEqual([]);
    expectNoWrites(seen, [`readdir(${dir})`]);
  });

  it('refuses a part the read would not take, rather than answering a shorter window', async () => {
    // A directory wearing a part's name is what a folder renamed into place leaves. The count meets it at the
    // read the walk makes and the list meets it at the listing the volume already gave, so both members refuse the
    // one name the same way rather than one handing back what the other refused. Every member is driven here, and
    // every refusal is this file's own sentence: a volume's error would name the path its caller wrote.
    const dir = await crashedVolume();
    const aged = join(dir, `access-${DAY}-001.jsonl`);
    await mkdir(aged);
    startWatching();
    const reader = await inspectFileAccessLog({ dir });
    const refusals: Record<string, unknown> = {
      window: await refusedMember(() => reader.window()),
      files: await refusedMember(() => reader.files()),
      pending: await refusedMember(() => reader.pendingParts()),
    };
    const seen = watched();

    expect(seen.writes.length, 'the volume was written to before the refusal').toBe(0);
    for (const [member, refusal] of Object.entries(refusals)) {
      expect(refusal, `a part no read answered was counted as no records (${member})`).toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, `the part this reader could not take was named by no errno (${member})`).toContain('EISDIR');
      expect(message, `the refusal did not name the part inside the volume (${member})`).toContain(
        `access-${DAY}-001.jsonl`,
      );
      namesNoPath(message);
    }
    expect(await readFile(join(dir, PART_NAME), 'utf8')).toContain('settled-one');
    expectNoWrites(seen, [`readdir(${dir})`]);
    await rm(aged, { recursive: true, force: true });
  });

  it('refuses a part the volume would not read, rather than shortening the window', async () => {
    // The other answer a listed part can give: the name is there, it is not a directory, and the read is refused.
    // What the volume hands back names the whole path the caller wrote, so the sentence has to come from this
    // file, and the list still names the part because naming is all a list owes. Reached by one injected errno at
    // the seam the code calls, which is the route a permission bit cannot give on every host.
    const dir = await crashedVolume();
    startWatching();
    probe.partErrno = { name: PART_NAME, code: 'EACCES' };
    const reader = await inspectFileAccessLog({ dir });
    const refusals: Record<string, unknown> = {
      window: await refusedMember(() => reader.window()),
      pending: await refusedMember(() => reader.pendingParts()),
    };
    const listed = await reader.files();
    const seen = watched();

    for (const [member, refusal] of Object.entries(refusals)) {
      expect(refusal, `a part the volume refused to read was walked past (${member})`).toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, `the refusal named no errno for the part it refused (${member})`).toContain('EACCES');
      expect(message, `the refusal named no part inside the volume (${member})`).toContain(PART_NAME);
      namesNoPath(message);
    }
    expect(
      listed.map((path) => basename(path)),
      'a read the volume refused took a listed name off the list',
    ).toContain(PART_NAME);
    expectNoWrites(seen, [`readdir(${dir})`, `readFile(${join(dir, PART_NAME)})`]);
  });

  it('refuses a listing the volume refused, on an injected errno', async () => {
    // The second route to a guard: a state no permission bit gives on every host, produced by one errno at
    // the seam the code calls. The assertion is on the answer the reader gives, so a reader that stopped
    // asking for a listing, or asked and ignored the refusal, fails here as it fails on a real mode.
    const dir = await volume();
    startWatching();
    probe.listingErrno = 'EACCES';
    const refusal = await refusedInspection(dir);
    probe.listingErrno = null;

    expect(refusal, 'a listing the volume refused was reported as a volume holding no parts').toBeInstanceOf(Error);
    const message = (refusal as Error).message;
    expect(message, 'the refusal did not name the errno the listing answered').toContain('EACCES');
    namesNoPath(message);
    expect(await volumeState(dir), 'refusing a listing made a file').toEqual([]);
  });

  it.runIf(modeRefusesListings)(
    'refuses a volume whose listing the host withholds',
    async () => {
      // The same guard reached by a real filesystem state rather than by an injection: mode 111 leaves
      // traversal working and takes the listing away, which is the split an empty answer must not read as an
      // empty log. The mode is probed before anything is said about the reader, so a host honouring no bit
      // fails the construction instead of passing a case that proved nothing.
      const dir = await volume();
      await unlistable(dir);
      const listingErrno = await refusedListing(dir);
      expect(listingErrno, 'the mode set above did not refuse a listing of this volume').not.toBeNull();
      startWatching();
      const refusal = await refusedInspection(dir);

      expect(refusal, 'a volume that gave up no listing stated a window').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal did not name the errno the listing answered').toContain(listingErrno!);
      namesNoPath(message);
    },
  );

  it.runIf(modeRefusesListings)(
    'refuses a volume whose parts it could read but not name',
    async () => {
      // The mode leaves traversal working, which the read below establishes before the reader is asked
      // anything: the bytes of a part are reachable, so this refusal cannot be about a log nobody could
      // read. It is about a listing this reader was not given, and a count answered here would be one whose
      // part names had to be invented. Refusing moves nothing, which is the other half of the case.
      const dir = await crashedVolume();
      const held = await readFile(join(dir, PART_NAME), 'utf8');
      expect(held.includes('settled-one'), 'the fixture left no part this host can read').toBe(true);
      await unlistable(dir);
      const listingErrno = await refusedListing(dir);
      expect(listingErrno, 'the mode set above did not refuse a listing of this volume').not.toBeNull();

      const refusal = await refusedInspection(dir);
      expect(refusal, 'a volume holding parts it would not enumerate stated a window of them').toBeInstanceOf(Error);
      expect((refusal as Error).message, 'the refusal did not name the errno the listing answered').toContain(
        listingErrno!,
      );
      expect(
        (await readFile(join(dir, PART_NAME), 'utf8')).includes('settled-one'),
        'a reader that refused to name the parts changed the one it could have read',
      ).toBe(true);
    },
  );
});

describe('what a start answers where an inspection refuses', () => {
  it('names a directory wearing a part name, then answers the volume error at the read', async () => {
    // The interface stops short of saying how each entry point treats a name it cannot read, and the two arms
    // differ here because of who made the directory. A start makes the volume it lists, so a listing that answers
    // nothing is a fact about its own directory rather than a claim it must refuse, and the read meets the name:
    // the errno comes back as the volume gave it, carrying the path the caller wrote. An inspection made nothing
    // in this directory, so it refuses the name at the listing instead of handing it over, which the case above
    // holds. Nothing here asserts the message, because a message assertion echoes the temporary root into a red
    // run: the errno name is the whole of the answer being pinned.
    const dir = await volume();
    const settled = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    await settled.record(entry({ rid: 'settled-one' }));
    await settled.record(entry({ rid: 'settled-two', t: T0 + 60_000 }));
    await settled.close();
    expect(
      await readdir(dir),
      'the settled fixture left a journal part standing, so the start below would replay into it',
    ).not.toContain(JOURNAL_NAME);
    const aged = join(dir, `access-${DAY}-001.jsonl`);
    await mkdir(aged);

    startWatching();
    const live = await openFileAccessLog({ dir, days: 184, nowMillis: () => T0 });
    const listed = await live.files();
    const refusal = await refusedMember(() => live.window());

    expect(
      listed.map((path) => basename(path)),
      'a start took the directory off the list an operator acts on',
    ).toEqual([PART_NAME, `access-${DAY}-001.jsonl`]);
    expect(
      listed.every((path) => path === join(dir, basename(path))),
      'the start named a part by a bare name rather than the full path its list states',
    ).toBe(true);
    expect(refusal, 'a start stated a window across a part it could not read').toBeInstanceOf(Error);
    expect((refusal as NodeJS.ErrnoException).code, 'a start answered something other than the volume error').toBe(
      'EISDIR',
    );
    await withoutWatching(() => live.close());
    await rm(aged, { recursive: true, force: true });
  });
});

describe('the recorder this file reads its silence from', () => {
  it('the watched set holds a name for every call this file reaches for', async () => {
    // The set was written beside the mock, so its own size is an assertion rather than a claim. Each name
    // this file states is reached through the mocked module and looked for in the record, and the set the
    // factory hands out is read back against that list: a name reached and missing from the set is the hole
    // that makes an empty write set meaningless.
    const dir = await volume();
    const declared = new Set(RECORDED_WRITE_CALLS);
    // Each name is reached on a path whose parent is missing, with a second path for the argument the copy and
    // rename families take, so every row is an attempt: `lchown` weighs its owner ids and `mkdtempDisposable` its
    // options before either one looks at the path, so those two answer an argument error rather than `ENOENT`, and
    // no name on the list makes a file, a directory or a link anywhere on this volume.
    const unreachable = join(dir, 'no-such-directory');
    const firstPath = join(unreachable, 'no-such-path');
    const secondPath = join(unreachable, 'no-such-path-either');
    const reached: string[] = [];
    startWatching();
    for (const name of RECORDED_WRITE_CALLS) {
      const call = fsPromises[name];
      expect(call, `the module hands out no \`${name}\` function to reach`).toBeTypeOf('function');
      try {
        await Promise.resolve((call as (...args: unknown[]) => unknown)(firstPath, secondPath));
      } catch {
        // The refusal is the point of the path, not of the case.
      }
      reached.push(name);
    }
    const record = watched();

    expect(reached.length, 'this witness reached no calls, so it proved nothing about the set').toBe(
      RECORDED_WRITE_CALLS.length,
    );
    for (const name of RECORDED_WRITE_CALLS) {
      expect(
        record.writes.filter((call) => call.startsWith(`${name}(`)).length,
        `reaching ${name} through the recorder left no entry naming it, so the watched set holds no wrapper for it`,
      ).toBe(1);
    }
    expect(
      record.writes.length,
      `the recorder reported ${String(record.writes.length)} rows for ${String(RECORDED_WRITE_CALLS.length)} calls: ${record.writes.join(', ')}`,
    ).toBe(RECORDED_WRITE_CALLS.length);
    expect(
      record.writes.every((call) => declared.has(call.slice(0, call.indexOf('(')))),
      'the recorder reported a call this file states no name for',
    ).toBe(true);
    expect(
      [...fsPromises.__writeFunctions].sort(),
      'the watched set and the calls this file reaches are not the same names',
    ).toEqual([...RECORDED_WRITE_CALLS].sort());
    for (const leaf of ['no-such-directory', 'no-such-path', 'no-such-path-either']) {
      expect(await readdir(dir), `reaching \`${leaf}\` left that name on the volume`).not.toContain(leaf);
    }

    // The classifier beside the named calls. `open` is the one entry a reading could take that this recorder
    // cannot follow into the handle, so it weighs the flag instead: an opening for anything but reading is
    // counted as a write attempt whoever the caller is. Both sides are reached here on a path whose parent is
    // missing, so the rows are the attempts and no file is made anywhere on the volume.
    startWatching();
    const opened = secondPath;
    for (const flag of ['r', 'w', 'a']) {
      try {
        await (fsPromises.open as (path: string, flag: string) => unknown)(opened, flag);
      } catch {
        // The missing parent is the point of the path, as it is for the list above.
      }
    }
    const openings = watched();

    expect(
      openings.reads.filter((row) => row === `open(r, ${opened})`).length,
      'an opening asked for reading was not recorded as a reading, so the flag arm sorts nothing',
    ).toBe(1);
    expect(
      openings.writes.filter((row) => row === `open(w, ${opened})` || row === `open(a, ${opened})`).length,
      'an opening asked for a writing flag left no row, so a handle-based reader would pass this recorder',
    ).toBe(2);
    expect(await readdir(dir), 'reaching the opening flags left a name on the volume').toEqual([]);
  });
});

describe('the reader as a separate program reaches it', () => {
  /** What a program outside this repository needs from the built barrel to use this reader at all. */
  const BARREL_NAMES = ['inspectFileAccessLog', 'AccessLogReader', 'AccessWindow', 'JournalPartRef'] as const;

  /**
   * Whether the built declaration hands out one name in an export clause of its own.
   *
   * A type is erased before any case here runs, so no call on the built module witnesses one dropped from
   * the barrel: the emitted declaration is the only place such a name is readable, and it is what a separate
   * program's compiler opens. The clause is matched rather than the file searched, because a bare substring
   * passes when a name is gone and only a longer one containing it stayed.
   */
  function handedOut(declarations: string, name: string): boolean {
    return new RegExp(`export(?: type)? \\{[^}]*\\b${name}\\b[^}]*\\}`, 'u').test(declarations);
  }

  it('the built entry point hands out the reader and names the parts it hands back', async () => {
    const dir = await crashedVolume();
    const before = await volumeState(dir);
    // What somebody outside this repository installs is the built barrel, not this checkout's source, so a
    // name that reaches `src` and not `dist` is one no caller can import.
    const built: typeof import('../dist/index.js') = await import(new URL('../dist/index.js', import.meta.url).href);
    expect(typeof built.inspectFileAccessLog, 'the built barrel hands out no access log reader').toBe('function');

    const builtReader = await built.inspectFileAccessLog({ dir });
    const builtAnswers: {
      window: import('../dist/index.js').AccessWindow;
      files: string[];
      pending: import('../dist/index.js').JournalPartRef[];
    } = {
      window: await builtReader.window(),
      files: await builtReader.files(),
      pending: await builtReader.pendingParts(),
    };
    const sourceReader = await inspectFileAccessLog({ dir });
    const sourceAnswers = await driveReader(sourceReader);

    expect(builtAnswers.window, 'the built reader and this source answer one volume differently').toEqual(
      sourceAnswers.window,
    );
    expect(builtAnswers.files, 'the built reader and this source list one volume differently').toEqual(
      sourceAnswers.files,
    );
    expect(builtAnswers.pending, 'the built reader and this source report one journal differently').toEqual(
      sourceAnswers.pending,
    );
    expect(await volumeState(dir), 'the built reader changed the volume it read').toEqual(before);

    // The half no call can reach. A type dropped from the barrel is erased before this file runs, so every
    // assertion above stays green and only the emitted declaration knows the name is gone.
    const declarations = await readFile(fileURLToPath(new URL('../dist/index.d.ts', import.meta.url)), 'utf8');
    expect(declarations, 'the built barrel declared no exports at all').toContain('export');
    for (const name of BARREL_NAMES) {
      expect(
        handedOut(declarations, name),
        `the built declaration at gateway/dist/index.d.ts hands out no ${name}, so a program that installs this ` +
          'package cannot name what this reader hands it',
      ).toBe(true);
    }
  });
});
