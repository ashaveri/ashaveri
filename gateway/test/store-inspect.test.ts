import { afterEach, describe, expect, it, vi } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  appendFile,
  chmod,
  cp,
  link,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decodeReceipt, ReceiptError } from '@ashaveri/receipt';
import {
  HOST_CLOCK_SOURCE,
  inspectFileReceiptStore,
  openFileReceiptStore,
  readReceiptStoreCheckpoint,
  RECEIPT_OWNER_FILE,
  RECEIPT_OWNER_STALE_FILE,
  RECEIPT_SIDECAR_FILE,
  RECEIPT_STORE_FILE,
  StoreError,
  type ChainState,
  type ReceiptRecordKind,
  type ReceiptRangeRefusal,
  type ReceiptStoreInspector,
  type RetainedWindow,
  type StoreInspection,
  type StoredReceipt,
  type StoreOpenReport,
  type TimeSource,
  type TrimEvent,
} from '../src/store.js';
import { noteSpawn, spawnCeilingForCalls } from './support/spawn-budget.js';
import { fixedClock, receiptStampedBy } from './helpers.js';

/**
 * An inspection of a receipt store directory, by a reader that has no way to write one.
 *
 * Opening the same directory answers its questions by changing the volume: it claims it in
 * `receipts.log.owner`, creates the log when absent, and cuts an unfinished tail off its end. A carried
 * copy is answered none of those honestly, so these cases hold what an inspection reports against what
 * the directory looks like afterwards, and against every call the inspection made on the way.
 *
 * A directory listing proves a write did not land; it cannot prove one was not attempted. A claim that
 * already names this process is answered by the claim helper without touching the volume at all, so a
 * reader that reached it and a reader that never looked leave the same listing. And an index written back
 * as the bytes it already holds changes nothing a listing can see at all. The wrapper below therefore
 * records every call that could move a byte, with the file each one was aimed at, from before a reader is
 * constructed until after the case has stopped asking it questions: reaching a writing primitive is a
 * fact about this case's own record, and a member of a reader is as much the reader as its construction.
 */
const probe = vi.hoisted(() => ({ on: false, writes: [] as string[], reads: [] as string[] }));

vi.mock('node:fs/promises', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs/promises')>();
  const WRITE_HANDLE_METHODS = new Set([
    'appendFile',
    'chmod',
    'chown',
    'createWriteStream',
    'truncate',
    'utimes',
    'write',
    'writeFile',
  ]);
  /**
   * The module-level calls that could change the volume. `lchmod` sits beside `chmod` because the two
   * answer one question about two files, and a recorder missing one of them would let a reader that
   * settled permissions on a copy report as a reader that only read it. `cp`, `link` and `mkdtemp` are
   * here for the same reason at a different scale: each moves or names state on the volume rather than
   * editing one file the reader already had. `cp` and `link` are how a copy of a log ends up somewhere
   * else and is reported as the reading itself, and `mkdtemp` is how a repair gets a scratch directory to
   * rewrite a store in. All three are names this file's own fixtures reach for, so a recorder missing one
   * would be blind to exactly the call its own helpers make. That was proved once, in a run, and nothing
   * in the committed file kept it proved: deleting the three from this set left every case below green.
   * The recorder now carries a case of its own, which reaches each name and asks for the entry.
   */
  const WRITE_FUNCTIONS = new Set([
    'appendFile',
    'chmod',
    'chown',
    'copyFile',
    'cp',
    'link',
    'lchmod',
    'lutimes',
    'mkdir',
    'mkdtemp',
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
    noteRead(`readFile(${target(path)})`);
    return actual.readFile(path, options as never);
  }) as typeof actual.readFile;
  // Counted beside the two openings because a directory listing is the reading an index absence is owed,
  // and a copy whose log went missing is answered from one listing or from two.
  const readdir = (async (path: Parameters<typeof actual.readdir>[0], options?: unknown) => {
    noteRead(`readdir(${target(path)})`);
    return actual.readdir(path, options as never);
  }) as typeof actual.readdir;
  /** A handle that reports each write it is asked for, naming the file it was opened on, and passes every read through. */
  function watching(handle: FileHandle, where: string): FileHandle {
    return new Proxy(handle, {
      get(holder, property) {
        const value = Reflect.get(holder, property, holder);
        if (typeof value !== 'function') {
          return value;
        }
        if (WRITE_HANDLE_METHODS.has(String(property))) {
          return (...args: unknown[]) => {
            noteWrite(`handle.${String(property)}(${where})`);
            return (value as (...inner: unknown[]) => unknown).apply(holder, args);
          };
        }
        return value.bind(holder);
      },
    });
  }
  const open = (async (path: Parameters<typeof actual.open>[0], flags?: string | number, mode?: string | number) => {
    // `'r'` is the one flag that cannot move a byte. A flag this wrapper cannot read as `'r'` is counted
    // as a write, which is the wrong side only about a reader that has already asked for one.
    const flag = String(flags ?? 'r');
    const call = `open(${flag}, ${target(path)})`;
    if (flag === 'r') {
      noteRead(call);
    } else {
      noteWrite(call);
    }
    return watching(await actual.open(path, flags, mode), target(path));
  }) as typeof actual.open;
  const wrapped = { ...actual, open, readdir, readFile } as typeof actual & Record<string, unknown>;
  for (const name of WRITE_FUNCTIONS) {
    const original = wrapped[name] as (...args: unknown[]) => unknown;
    wrapped[name] = (...args: unknown[]) => {
      noteWrite(`${name}(${target(args[0])})`);
      return original(...args);
    };
  }
  // Read off the module rather than restated beside it, because the one thing a case about this recorder
  // has to be able to ask is what the recorder wrapped: a list written a second time below would agree
  // with the set whatever the set held, which is the defect the standing witness is here to close.
  wrapped.__writeFunctions = [...WRITE_FUNCTIONS];
  return wrapped;
});

/**
 * The mocked module as a namespace, and the names this file states it wraps.
 *
 * Reached through the module rather than restated beside it: the recorder's own list is read off
 * `__writeFunctions`, which the factory fills from the set, so the comparison in the witness below is
 * between a claim and a fact rather than between two copies of one claim.
 */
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
  'lutimes',
  'mkdir',
  'mkdtemp',
  'rename',
  'rmdir',
  'rm',
  'symlink',
  'truncate',
  'unlink',
  'utimes',
  'writeFile',
];

/**
 * The clocks and bounds the receipts below disclose. Every record these cases carry is a document this
 * build's decoder reads and is signed by `receiptStampedBy` in `helpers.ts`, because a walk over a copy
 * states each record's own disclosure and reads it off the payload; bytes no decoder admits are their own
 * case below, not an accident of the fixture. The disclosure names a source that is not this machine's
 * clock, which is the pair a carried copy has to keep apart: the stamping source travelled inside the
 * record, the reading machine is here.
 */
const STAMPING_SOURCE = 'stratum clock';
/** The second clock a mixed log discloses, so one record's name cannot stand in for the other's. */
const OTHER_STAMPING_SOURCE = 'harbour clock';
const STAMP = 1_780_000_000;
/** The bound the fixture's payloads disclose, wide enough that weighing it would move an edge verdict. */
const DISCLOSED_BOUND = 3;
/** The other record's disclosed bound, so a carried one is a number the record never stated. */
const OTHER_DISCLOSED_BOUND = 7;

function issuedReceipt(iat: number): Uint8Array {
  return receiptStampedBy({ name: STAMPING_SOURCE, uncertaintySeconds: DISCLOSED_BOUND }, iat);
}

const RECEIPT = issuedReceipt(STAMP);
const OTHER_RECEIPT = issuedReceipt(STAMP + 60);
/** Bytes that chain, seal and serve, yet are no receipt this build's decoder admits. */
const UNDECODABLE = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256));
/**
 * What this build's decoder answers about those bytes, as a published code rather than this file's words.
 *
 * The refusal an inspection raises on an unreadable record is expected to carry it, which is a claim about
 * the walk's answer and not about the decoder's, so the expectation is taken from the decoder and compared
 * against what the walk gave. A refusal that named the record and dropped the code is the shape no case in
 * this file could yet see.
 */
const DECODER_CODE = (() => {
  try {
    decodeReceipt(UNDECODABLE);
    return null;
  } catch (error) {
    return error instanceof ReceiptError ? error.code : null;
  }
})();
/** Two durable appends and one child are the cost of these cases; none of them is a deadline. */
const CASE_TIMEOUT = 15_000;
const PROBE_DEADLINE_MS = 8_000;
/** One store's age bound, stated once, so a case that changes it is a finding rather than a drift. */
const AGE_BOUND_SECONDS = 1_000;
/** How many records the second opening of one directory is asked to hold the file down to. */
const COUNT_BOUND = 1;
/** The clock a stepped fixture reads, named apart from both engines' own sources. */
const FIXTURE_CLOCK = 'fixture clock';
/**
 * The sidecar's framing, read off the layout rather than off the constants the writer keeps to itself: a
 * case that tears a block has to know where one starts and how far an entry runs, and the way to say the
 * bytes this case wrote are bytes a reader will read the same way is to compute the offsets here.
 */
const SIDECAR_HEAD_BYTES = 9;
const SIDECAR_BLOCK_HEAD_BYTES = 12;
const SIDECAR_ENTRY_HEAD_BYTES = 30;
/** The whole of what an inspection answers, and what each of its two blocks holds, in reading order. */
const ANSWER_FIELDS = ['held', 'served', 'residueBytes', 'log', 'index', 'undeterminable', 'head'];
const HELD_FIELDS = ['bytes', 'from', 'records', 'to'];
/**
 * The names a separate program needs from the built barrel to use this seam at all: the function, the
 * interface it hands back, the shape that answer takes, and the bound one entry of that shape carries.
 * A type is erased before any of these cases runs, so the list is read out of the emitted declaration and
 * nowhere else, which is the reason it is written once here rather than beside each name.
 */
const BARREL_NAMES = [
  'inspectFileReceiptStore',
  'ReceiptStoreInspector',
  'StoreInspection',
  'RetentionBound',
  'ReceiptRange',
  'ReceiptRangeRefusal',
];
/** The unfinished record appended to a sealed log, long enough to carry a frame header and no body. */
const TAIL_BYTES = 30;
/** The period a bounded record states, and the kind those cases ask a copy under. */
const BOUND_SECONDS = 90;
const BOUNDED_KIND: ReceiptRecordKind = { kind: 'bounded', boundSeconds: BOUND_SECONDS };
/** The child that writes a claim and goes, shared with the store suite's own gone-holder fixture. */
const OWNER_PROBE = fileURLToPath(new URL('./support/store-owner-probe.mjs', import.meta.url));

let created: string[] = [];
let children: ReturnType<typeof spawn>[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-inspect-'));
  created.push(dir);
  return dir;
}

/**
 * One inspection's worth of the attempt record, taken when the case has stopped asking it questions.
 *
 * `writes` is what an inspection is held to: the set of calls that could have moved a byte, which a clean
 * case answers empty and a dirty one fills in call by call, file by file. `open(r, ...)`, `readFile(...)`
 * and `readdir(...)` are the readings this reader has a use for, since a handle opened to read cannot write,
 * so `reads` is what makes an empty `writes` mean anything: a recorder holding none of the readings this
 * inspection owes has watched nothing.
 */
interface Watched {
  readonly writes: string[];
  readonly reads: string[];
}

/**
 * Starts the watch on one inspection and leaves it open.
 *
 * Cleared here rather than at the end of the construction, because the fixture that built the directory
 * writes on purpose, and everything this file is about happens after the reader is handed back.
 */
function startWatching(): void {
  probe.writes = [];
  probe.reads = [];
  probe.on = true;
}

/** The record as it stands now, so a case that inspects twice holds each inspection to its own calls. */
function watched(): Watched {
  return { writes: [...probe.writes], reads: [...probe.reads] };
}

/**
 * The two halves of a non-writing witness, in the order they have to be read.
 *
 * The write half is a set compared against the empty one. The read half is what makes it mean anything:
 * `reached` names the reading this inspection owes, and a recorder holding none of it has not watched the
 * reader at all, so an empty write set would then be the recorder's silence rather than the reader's
 * doing. `'nothing'` is the honest answer for a refusal raised before the directory is touched, and the
 * listing assertions beside it are what carry that case.
 */
function expectNoWrites(seen: Watched, dir: string, reached: 'the log' | 'the claim' | 'nothing'): void {
  if (reached !== 'nothing') {
    const owed = reached === 'the log'
      ? `open(r, ${join(dir, RECEIPT_STORE_FILE)})`
      : `readFile(${join(dir, RECEIPT_OWNER_FILE)})`;
    expect(
      seen.reads,
      `the recorder holds none of the readings this inspection owes (${owed}), so its silence on writes is ` +
        `not evidence: ${seen.reads.length === 0 ? 'nothing at all' : seen.reads.join(', ')}`,
    ).toContain(owed);
  }
  expect(seen.writes, `the reader attempted a write: ${seen.writes.join(', ')}`).toEqual([]);
}

/** Runs one inspection, watched from before it is built until the case stops reading from it. */
async function inspected(dir: string, receiptKind?: ReceiptRecordKind): Promise<ReceiptStoreInspector> {
  startWatching();
  return await inspectFileReceiptStore(receiptKind === undefined ? { dir } : { dir, receiptKind });
}

/**
 * One inspection expected to refuse: the same watch, and the error handed back rather than thrown, so the
 * case can read the code, the message and the attempt record of one and the same act.
 */
async function refusedInspection(dir: string, receiptKind?: ReceiptRecordKind): Promise<unknown> {
  startWatching();
  try {
    await inspectFileReceiptStore(receiptKind === undefined ? { dir } : { dir, receiptKind });
  } catch (error) {
    return error;
  }
  return null;
}

/** What one reader answered, member by member, in the order an operator asks them. */
interface MemberAnswers {
  readonly got: (Uint8Array | null)[];
  readonly window: RetainedWindow;
  readonly head: Uint8Array;
  readonly chain: ChainState;
  readonly walked: StoredReceipt[];
  readonly refusal: unknown;
  readonly declined: readonly ReceiptRangeRefusal[];
  readonly report: StoreOpenReport;
  readonly inspection: StoreInspection;
}

/**
 * One call to every member of the reader, made while the watch is open.
 *
 * An interface is non-writing member by member or not at all. A case that stops at the construction has
 * proved the entry point and nothing else: `get` and `range` read the file again after it, and `window`,
 * `head`, `chainState`, `openReport` and `inspect` answer from what that reading left, so any of the seven
 * could ask for a byte to be moved and only this walk would show it. A walk that raised keeps its error in
 * `refusal` rather than losing the other six answers with it, and the refusals it stated beside its records
 * arrive in `declined`, which is where a payload this build cannot read is reported now.
 */
async function driveMembers(
  reader: ReceiptStoreInspector,
  ids: string[],
  from: number,
  to: number,
): Promise<MemberAnswers> {
  const got: (Uint8Array | null)[] = [];
  for (const id of ids) {
    got.push(await reader.get(id));
  }
  const window = await reader.window();
  const head = await reader.head();
  const chain = await reader.chainState();
  const walked: StoredReceipt[] = [];
  let refusal: unknown = null;
  const range = reader.range(from, to);
  try {
    for await (const one of range) {
      walked.push(one);
    }
  } catch (error) {
    refusal = error;
  }
  const declined = await range.refusal;
  const report = await reader.openReport();
  const inspection = await reader.inspect();
  return { got, window, head, chain, walked, refusal, declined, report, inspection };
}

/** The directory as an operator sees it: one entry per file, with the length that entry holds. */
async function listing(dir: string): Promise<string[]> {
  const names = (await readdir(dir)).sort();
  return Promise.all(names.map(async (name) => `${name}=${String((await stat(join(dir, name))).size)}`));
}

/**
 * Every name one declaration file hands out, read off the export clauses it carries.
 *
 * Types are erased at runtime, so no call on a built module can see one that was dropped from the barrel:
 * the emitted declaration is the only place a name that never reached a value can be witnessed, and it is
 * what a separate program's compiler reads. The clauses are parsed rather than searched for a substring
 * because the barrel's own names nest (`ReceiptStore` sits inside `ReceiptStoreInspector`, `StoreInspection`
 * inside nothing, `StoreErrorCode` beside `StoreError`), and a substring test passes on a name that was
 * dropped while a shorter one that contains it stayed.
 */
function exportedNames(declarations: string): string[] {
  const names: string[] = [];
  for (const [, clause = ''] of declarations.matchAll(/export(?: type)? \{([^}]*)\}/g)) {
    for (const entry of clause.split(',')) {
      const name = entry.trim().replace(/^type\s+/, '');
      if (name !== '') {
        names.push(name);
      }
    }
  }
  return names;
}

/**
 * A directory written by a real opening: two sealed records, an unfinished third one, and the claim and
 * index that opening left beside them. Built per case, because each one reads the volume its own fixture
 * left, and a shared directory would carry one case's tail into the next.
 */
async function tornTailDir(dir: string): Promise<{ file: string; bytes: Buffer; length: number }> {
  const store = await openFileReceiptStore({ dir });
  await store.put('rcpt_01', RECEIPT, STAMP);
  await store.put('rcpt_02', OTHER_RECEIPT, STAMP + 60);
  const file = join(dir, RECEIPT_STORE_FILE);
  await appendFile(file, Buffer.alloc(TAIL_BYTES, 0xa5));
  const bytes = await readFile(file);
  return { file, bytes, length: bytes.length };
}

/**
 * One synthetic store holding these ids under this kind, sealed by a real opening, and the log it wrote.
 *
 * A copy arrives with records an append sealed, so the fixture opens a directory to make them rather than
 * writing frames by hand; the log is then carried to the directory a case reads, which is the state an
 * operator is in. `stratum` opens the store on a source this process does not read, which is the pair the
 * copy cases keep apart: the stamp's source lives in the payload, the clock here does not.
 */
async function sealedLog(
  ids: string[],
  options: { readonly receiptKind?: ReceiptRecordKind; readonly stratum?: boolean } = {},
): Promise<{ log: Buffer; length: number }> {
  const source = await emptyDir();
  const stratum = { name: STAMPING_SOURCE, uncertaintySeconds: DISCLOSED_BOUND, nowSeconds: () => STAMP };
  const store = await openFileReceiptStore(
    options.receiptKind === undefined
      ? options.stratum === true ? { dir: source, retention: { time: stratum } } : { dir: source }
      : options.stratum === true
        ? { dir: source, receiptKind: options.receiptKind, retention: { time: stratum } }
        : { dir: source, receiptKind: options.receiptKind },
  );
  for (const [at, id] of ids.entries()) {
    await store.put(id, at === 0 ? RECEIPT : OTHER_RECEIPT, STAMP + at * 60);
  }
  const log = await readFile(join(source, RECEIPT_STORE_FILE));
  return { log, length: log.length };
}

/**
 * One sealed log holding exactly these records, in this chain order, under the stamps each one names.
 *
 * `sealedLog` stamps by position, which is the whole of what its cases ask. A walk that has to place one
 * record on each side of a bound, or hand two records disclosures that differ, needs the stamps and the
 * bytes stated one at a time, and still needs them sealed by an opening rather than framed by hand.
 */
async function sealedLogOf(
  entries: readonly (readonly [string, Uint8Array, number])[],
): Promise<{ log: Buffer; length: number }> {
  const source = await emptyDir();
  const store = await openFileReceiptStore({ dir: source });
  for (const [id, receipt, iat] of entries) {
    await store.put(id, receipt, iat);
  }
  const log = await readFile(join(source, RECEIPT_STORE_FILE));
  return { log, length: log.length };
}

/**
 * A log carrying one name twice, reached by the routes this build leaves open rather than by the takeover it
 * now refuses. The name is filed, ages out of the index behind a durability bound, and is filed again with
 * other bytes: `put` refuses the second filing while the index still answers for the id, and a name the bound
 * released is a name the store does not hold. The record the bound gave up stays in the file until a
 * compaction takes it, and none runs here, because one aged record behind two is a prefix smaller than the
 * tail it would have to outweigh. An inspection is asked to keep its two figures apart over exactly these
 * bytes, which is why they are sealed by openings and appends rather than framed by hand.
 */
async function refiledLog(newest: Uint8Array): Promise<{ log: Buffer; length: number }> {
  const source = await emptyDir();
  let now = STAMP;
  const retention = { maxAgeSeconds: 100, time: fixedClock(() => now) };
  const writer = await openFileReceiptStore({ dir: source, retention });
  await writer.put('rcpt_same', RECEIPT, STAMP);
  await writer.put('rcpt_other', OTHER_RECEIPT, STAMP + 60);
  now = STAMP + 120;
  // The opening is what runs the bound against the index before it answers anybody, which is the moment the
  // aged name stops being one the store holds.
  const aged = await openFileReceiptStore({ dir: source, retention });
  // What this read states is the case's precondition, not its proof: a receipt past its period answers null from
  // serving suppression while the index still holds it, so the witness that the bound released the name is the
  // filing below appending rather than refusing.
  expect(await aged.get('rcpt_same'), 'the aged name is served no more before it is filed again').toBeNull();
  await aged.put('rcpt_same', newest, STAMP + 120);
  const log = await readFile(join(source, RECEIPT_STORE_FILE));
  return { log, length: log.length };
}

/**
 * One child that stays alive while a case runs, so its process id is a holder this process can probe and
 * cannot mistake for its own.
 */
async function liveHolderPid(): Promise<number> {
  noteSpawn(PROBE_DEADLINE_MS);
  const child = spawn(process.execPath, ['-e', "process.stdout.write('ready\\n');setTimeout(() => {}, 60_000)"]);
  children.push(child);
  const spoken = await new Promise<string>((resolve, reject) => {
    let text = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      text += chunk;
      if (text.includes('\n')) {
        resolve(text);
      }
    });
    child.once('error', reject);
    child.once('exit', () => reject(new Error(`the holder exited before it reported: ${text}`)));
  });
  if (!spoken.includes('ready')) {
    throw new Error(`the holder reported ${spoken}`);
  }
  const pid = child.pid;
  if (pid === undefined) {
    throw new Error('the holder started without a process id');
  }
  if (pid === process.pid) {
    throw new Error('the holder shares this process id, so it answers no question about a second writer');
  }
  return pid;
}

/**
 * The claim a dead process wrote, in its own bytes.
 *
 * The support probe opens a directory, files one record and exits, and `spawnSync` reaps it before this
 * returns, so the pid the claim names is one this process can say has exited rather than one it has to
 * hope has. The claim is handed over unedited: what a gateway left behind is the fixture, not a sentence
 * this file writes about it.
 */
async function goneHolderClaim(): Promise<{ text: string; pid: number }> {
  const dir = await emptyDir();
  noteSpawn(PROBE_DEADLINE_MS);
  const run = spawnSync(process.execPath, [OWNER_PROBE, dir, 'claim', 'rcpt_child'], {
    encoding: 'utf8',
    timeout: PROBE_DEADLINE_MS,
    killSignal: 'SIGKILL',
  });
  const line = (run.stdout ?? '').trim();
  expect(line, `the gone holder exited with ${String(run.status)}: stdout ${line}, stderr ${run.stderr}`).not.toBe('');
  const answer = JSON.parse(line) as { pid: number; opened: boolean };
  expect(answer.opened, 'the gone holder could not open its directory').toBe(true);
  expect(answer.pid, 'a holder naming this process id says nothing about a gone writer').not.toBe(process.pid);
  const text = await readFile(join(dir, RECEIPT_OWNER_FILE), 'utf8');
  const fields = JSON.parse(text) as Record<string, unknown>;
  expect(fields.pid, 'the probe left no claim naming itself').toBe(answer.pid);
  expect(fields.host, 'a claim from another host is a different answer, and not this one').toBe(hostname());
  return { text, pid: answer.pid };
}

/** One holder's claim, in the three fields the claim file carries. */
function claimText(pid: number): string {
  return `${JSON.stringify({ pid, host: hostname(), claimedAt: new Date().toISOString() })}\n`;
}

/** Stops one holder, and settles whether it was still running when asked or had already gone. */
function stopChild(child: ReturnType<typeof spawn>): Promise<void> {
  return new Promise<void>((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }
    child.once('exit', () => resolve());
    child.kill();
  });
}

/** A file's bytes, digested, so a reading that left the length alone and changed the contents is caught. */
function digestOf(bytes: Buffer): string {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * The log one directory holds, carried to a fresh directory of its own.
 *
 * Carried rather than reopened, because the copy is the state an operator is in: the log travelled and
 * the volume's saved state did not. A directory an opening still holds names this process in its claim,
 * and an inspection refuses that directory as a store being appended to.
 */
async function copyOf(dir: string): Promise<string> {
  const copy = await emptyDir();
  await writeFile(join(copy, RECEIPT_STORE_FILE), await readFile(join(dir, RECEIPT_STORE_FILE)));
  return copy;
}

/**
 * A clock one case steps by hand, and the source a store reads it through.
 *
 * Retirement is a reading of this clock, so which records a compaction gave up is decided here rather
 * than by the platform: a fixture whose clock nobody moved would report a trim of nothing and every
 * assertion beside it would be two zeros agreeing.
 */
function steppedClock(start: number): { readonly source: TimeSource; advance(by: number): void } {
  let at = start;
  return {
    source: { name: FIXTURE_CLOCK, uncertaintySeconds: null, nowSeconds: () => at },
    advance: (by: number) => {
      at += by;
    },
  };
}

/**
 * The number a volume carries for a file, spelled the way the sidecar header spells it.
 *
 * Written out here rather than read from the module because this is a premise of the three arms below, not
 * a member of the answer: a case that asked the reader to name the number it weighed would be asking the
 * thing under test to grade itself.
 */
async function fileNumber(path: string): Promise<string> {
  const stats = await stat(path);
  return `${String(stats.dev)}:${String(stats.ino)}`;
}

/**
 * A directory whose store wrote both files and whose holder has exited, so an inspection reads it.
 *
 * The second opening is what writes the index whole: an append parks its entry until a block fills, and an
 * opening that walks the log writes every entry it found beside it. The claim is then replaced with one
 * naming a process that has been reaped, because an inspection refuses a directory a live process holds.
 * The index header names the log's file number and nothing about the claim, so this is the one state in
 * which a reader meets an index whose own declaration still describes the log it sits beside.
 */
async function heldIndexDir(): Promise<{ dir: string; index: Buffer; number: string }> {
  const dir = await emptyDir();
  const first = await openFileReceiptStore({ dir });
  await first.put('rcpt_01', RECEIPT, STAMP);
  await first.put('rcpt_02', OTHER_RECEIPT, STAMP + 60);
  await openFileReceiptStore({ dir });
  const index = await readFile(join(dir, RECEIPT_SIDECAR_FILE));
  const number = await fileNumber(join(dir, RECEIPT_STORE_FILE));
  const gone = await goneHolderClaim();
  await writeFile(join(dir, RECEIPT_OWNER_FILE), gone.text);
  return { dir, index, number };
}

/**
 * The directory an operator ends up holding: log, index and layout carried across, the claim left behind.
 *
 * Every byte and every name crosses, and what the copy cannot carry is the number the volume happens to
 * hold for the log, which is the one term the index header was written from. The index therefore arrives
 * naming a file the copy does not hold, which is the state a reader has no word for until this member.
 */
async function carriedBeside(dir: string): Promise<string> {
  const root = await emptyDir();
  const carried = join(root, 'carried');
  await cp(dir, carried, { recursive: true });
  await rm(join(carried, RECEIPT_OWNER_FILE), { force: true });
  return carried;
}

/**
 * Whether a permission bit is what withholds a directory listing from this process.
 *
 * Two conditions carry it: the host has to honour the bits at all, and the process has to be one a bit can
 * refuse. Where a `chmod` reports a mode back and applies none, refusing a listing takes something a mode is
 * not, and a case written against the mode would then state nothing about the reader.
 */
const modeRefusesListings =
  process.platform !== 'win32' && !(typeof process.getuid === 'function' && process.getuid() === 0);

/**
 * Whether this volume lets a fixture name a file that no open can reach.
 *
 * A link to nothing is the one entry a listing hands back and an open refuses, which is the state the open
 * arm of a refusal answers. Where a volume refuses the link itself, no fixture of this shape stands in that
 * directory, and the case below is skipped rather than being carried by the read arm's answer.
 */
const symlinksBind = process.platform !== 'win32';

/** The errno name a volume call left behind, which is the half of its answer a refusal quotes. */
function errnoOf(cause: unknown): string {
  const code = cause instanceof Error ? (cause as NodeJS.ErrnoException).code : undefined;
  return code ?? 'no errno name';
}

/**
 * Which reading of a directory this volume refuses, and with what errno.
 *
 * A handle asked of a directory is refused at the open on one volume and handed back there and refused at
 * the read on another. The two are different arms of one refusal in the reader, so the cases that hold a
 * refusal to a sentence ask the volume first: the arm and the errno returned here are what the reader owes
 * on this run, and a volume that refuses neither cannot set either state.
 */
async function directoryRefusal(): Promise<{ arm: 'open' | 'read'; code: string } | null> {
  const dir = await emptyDir();
  const path = join(dir, 'a-directory');
  await mkdir(path);
  let handle: FileHandle;
  try {
    handle = await open(path, 'r');
  } catch (cause) {
    return { arm: 'open', code: errnoOf(cause) };
  }
  try {
    await handle.read(Buffer.alloc(4), 0, 4, 0);
    return null;
  } catch (cause) {
    return { arm: 'read', code: errnoOf(cause) };
  } finally {
    await handle.close();
  }
}

/** The sentence one of the two arms of a refusal states, given the arm this volume forces. */
function refusalSentence(arm: 'open' | 'read', code: string): string {
  return arm === 'open' ? `refused to open with ${code}` : `refused to be read with ${code}`;
}

/** Every listing this reading asked the volume for, in the order it asked. */
function listingsOf(seen: Watched): string[] {
  return seen.reads.filter((call) => call.startsWith('readdir('));
}

/**
 * An index that cannot be believed, in the directory whose log it was written for.
 *
 * Two openings are what put a block in the file: an append parks its entry until a block fills, and the
 * opening that walks the log writes the entries it found, so the bytes torn below are bytes a store
 * sealed over this log. The cut lands inside the first entry of the only block, which is the one tear
 * that leaves no whole block to resume from: the reader stops at the unfinished one, finds nothing it may
 * believe, and refuses. A cut behind a whole block is the other answer, the one the suite that reads a
 * believed index already holds, and it reports its residue instead of withholding it.
 */
async function unbelievedIndex(): Promise<{ dir: string; bytes: Buffer; believedTo: number }> {
  const dir = await emptyDir();
  const first = await openFileReceiptStore({ dir });
  await first.put('rcpt_01', RECEIPT, STAMP);
  await first.put('rcpt_02', OTHER_RECEIPT, STAMP + 60);
  await openFileReceiptStore({ dir });
  const sealed = await readFile(join(dir, RECEIPT_SIDECAR_FILE));
  const head = SIDECAR_HEAD_BYTES + sealed.readUInt16BE(7);
  expect(
    sealed.length,
    'the fixture wrote no block of its own, so there is nothing behind the header to tear',
  ).toBeGreaterThan(head + SIDECAR_BLOCK_HEAD_BYTES + SIDECAR_ENTRY_HEAD_BYTES);
  const bytes = sealed.subarray(0, head + SIDECAR_BLOCK_HEAD_BYTES + 20);
  await writeFile(join(dir, RECEIPT_SIDECAR_FILE), bytes);
  return { dir, bytes, believedTo: head };
}

/**
 * A copy whose store compacted once under one age bound and then kept filing.
 *
 * Four records are filed, the clock steps past the bound, and `kept + 1` more arrive after it: the first of
 * those is the append that retires the four and finds the prefix wide enough to reclaim, and the rest are
 * filed beside it, so the file ends holding more records than that one compaction gave up. `trims` is what
 * the store's own chain states, which every case below reads an answer against.
 */
async function agedCopy(kept: number): Promise<{ dir: string; trims: readonly TrimEvent[] }> {
  const source = await emptyDir();
  const clock = steppedClock(STAMP);
  const store = await openFileReceiptStore({
    dir: source,
    retention: { maxAgeSeconds: AGE_BOUND_SECONDS, time: clock.source },
  });
  for (const at of [0, 1, 2, 3]) {
    await store.put(`rcpt_old_${String(at)}`, at % 2 === 0 ? RECEIPT : OTHER_RECEIPT, STAMP + at);
  }
  clock.advance(AGE_BOUND_SECONDS + 10);
  for (const at of Array.from({ length: kept + 1 }, (_, i) => i)) {
    await store.put(`rcpt_kept_${String(at)}`, at % 2 === 0 ? OTHER_RECEIPT : RECEIPT, STAMP + AGE_BOUND_SECONDS + 10);
  }
  const trims = (await store.chainState()).retired.trims;
  return { dir: await copyOf(source), trims };
}

/**
 * One directory written by two openings under two different bounds, and a copy of the log it left.
 *
 * The bound a trim states came from the configuration in force when that trim was written, and it is in no
 * byte of the copy, so two openings are the only way one file comes to hold two different statements. The
 * age opening retires a prefix wide enough to compact; the count opening gives one more record up to the
 * bound it was handed, which is the second trim.
 */
async function twoBoundCopy(): Promise<{ dir: string; trims: readonly TrimEvent[] }> {
  const source = await emptyDir();
  const clock = steppedClock(STAMP);
  const aged = await openFileReceiptStore({
    dir: source,
    retention: { maxAgeSeconds: AGE_BOUND_SECONDS, time: clock.source },
  });
  for (const at of [0, 1, 2, 3]) {
    await aged.put(`rcpt_old_${String(at)}`, at % 2 === 0 ? RECEIPT : OTHER_RECEIPT, STAMP + at);
  }
  clock.advance(AGE_BOUND_SECONDS + 10);
  await aged.put('rcpt_survivor', RECEIPT, STAMP + AGE_BOUND_SECONDS + 10);
  const counted = await openFileReceiptStore({
    dir: source,
    retention: { maxCount: COUNT_BOUND, time: clock.source },
  });
  await counted.put('rcpt_live', OTHER_RECEIPT, STAMP + AGE_BOUND_SECONDS + 10);
  const trims = (await counted.chainState()).retired.trims;
  return { dir: await copyOf(source), trims };
}

afterEach(async () => {
  probe.on = false;
  probe.writes = [];
  probe.reads = [];
  const stopping = children;
  children = [];
  await Promise.all(stopping.map(stopChild));
  const dirs = created;
  created = [];
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('an inspection that cannot write', () => {
  it('an inspect creates no store file', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await emptyDir();
    const before = await listing(dir);

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_absent'], 0, STAMP + 1_000);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    expect(await listing(dir), 'an inspection leaves an empty directory empty').toEqual(before);
    expect(await readdir(dir), 'no receipts.log was created').toEqual([]);

    // A missing log is answered with an empty log's figures, and none of them is a length this reader
    // invented: it found no bytes and reports no bytes. Every one of the seven members answered above, so
    // the empty write set covers the readings as well as the opening.
    expect(seen.window).toEqual({ from: 0, to: 0, count: 0 });
    expect(seen.got[0], 'a record no log holds is not served from anywhere').toBeNull();
    expect(Array.from(seen.head)).toEqual(Array.from(new Uint8Array(32)));
    expect(Array.from(seen.chain.anchor)).toEqual(Array.from(new Uint8Array(32)));
    expect(seen.chain.retired).toEqual({ byAge: 0, byCount: 0, trims: [] });
    expect(seen.walked.map((one) => one.id), 'a walk over nothing is an empty walk, not a refusal').toEqual([]);
    expect(seen.refusal).toBeNull();
    expect(seen.report).toEqual({
      bytesBefore: 0,
      bytesAfter: 0,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(await listing(dir), 'answering an absent log wrote nothing either').toEqual(before);
  });

  it('an absent log answers the figures of an empty one', { timeout: CASE_TIMEOUT }, async () => {
    // Stated as chosen rather than accidental: a report is what a handle did, and a handle that found no
    // log did the same nothing as one that found an empty log. A later answer that separates the two has
    // to break this case deliberately.
    const absent = await emptyDir();
    const bare = await emptyDir();
    await writeFile(join(bare, RECEIPT_STORE_FILE), Buffer.alloc(0));

    const missing = await inspected(absent);
    const missingSeen = await driveMembers(missing, ['rcpt_absent'], 0, STAMP + 1_000);
    const missingRecord = watched();

    const empty = await inspected(bare);
    const emptySeen = await driveMembers(empty, ['rcpt_absent'], 0, STAMP + 1_000);
    const emptyRecord = watched();

    expectNoWrites(missingRecord, absent, 'the log');
    expectNoWrites(emptyRecord, bare, 'the log');
    expect(missingSeen.window, 'a log that is not there holds nothing').toEqual({ from: 0, to: 0, count: 0 });
    expect(missingSeen.report, 'a log that is not there moved no bytes and took no claim').toEqual({
      bytesBefore: 0,
      bytesAfter: 0,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(emptySeen.window, 'a log that is there and empty holds nothing').toEqual({ from: 0, to: 0, count: 0 });
    expect(emptySeen.report, 'a log that is there and empty moved no bytes and took no claim').toEqual({
      bytesBefore: 0,
      bytesAfter: 0,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(missingSeen.report, 'the absent log is answered as the empty one, not apart from it').toEqual(
      emptySeen.report,
    );
    expect(missingSeen.window, 'the absent log answers the window the empty one answers').toEqual(emptySeen.window);
    expect(await readdir(absent), 'answering a directory that holds nothing created a file').toEqual([]);
    expect(await readdir(bare), 'answering an empty log left the log and no claim beside it').toEqual([
      RECEIPT_STORE_FILE,
    ]);
  });

  it('an inspect takes no claim', { timeout: CASE_TIMEOUT }, async () => {
    // Real record bytes, sealed by an opening that has nothing to do with the directories below, and torn
    // at the end the way an interrupted gateway leaves one: a claim helper that reached this directory
    // would have both written a claim and had a repair to make.
    const source = await emptyDir();
    await tornTailDir(source);
    const log = await readFile(join(source, RECEIPT_STORE_FILE));

    // A directory no process holds, which is where a claim helper writes twice: the create, and the bytes
    // that follow it.
    const unheld = await emptyDir();
    await writeFile(join(unheld, RECEIPT_STORE_FILE), log);
    const unheldBefore = await listing(unheld);

    const first = await inspected(unheld);
    const unheldSeen = await driveMembers(first, ['rcpt_01', 'rcpt_missing'], STAMP - 1, STAMP + 600);
    const unheldRecord = watched();

    expectNoWrites(unheldRecord, unheld, 'the log');
    expect(
      await readdir(unheld),
      'a directory no one holds is still unheld after an inspection of it',
    ).toEqual([RECEIPT_STORE_FILE]);
    expect(await readFile(join(unheld, RECEIPT_STORE_FILE)), 'the log kept its bytes').toEqual(log);
    expect(unheldSeen.report.claim, 'an inspection reports the claim it did not take').toBe('not-taken');
    expect(Array.from(unheldSeen.got[0]!)).toEqual(Array.from(RECEIPT));
    expect(unheldSeen.got[1], 'a record nobody filed is not answered from the configuration').toBeNull();
    expect(unheldSeen.walked.map((one) => one.id)).toEqual(['rcpt_01', 'rcpt_02']);
    expect(await listing(unheld), 'answering a question about the log claimed the directory instead').toEqual(
      unheldBefore,
    );

    // Then the case a listing cannot answer: the claim already names this process, so a reader that
    // reached the claim helper is answered `already-held` and moves no byte at all. Only the record of
    // what it opened the claim file as tells the two readers apart.
    const held = await emptyDir();
    await writeFile(join(held, RECEIPT_STORE_FILE), log);
    await writeFile(join(held, RECEIPT_OWNER_FILE), claimText(process.pid));
    const heldBefore = await listing(held);
    const claimBefore = await readFile(join(held, RECEIPT_OWNER_FILE), 'utf8');

    const second = await inspected(held);
    const heldSeen = await driveMembers(second, ['rcpt_02', 'rcpt_missing'], STAMP - 1, STAMP + 600);
    const heldRecord = watched();

    expectNoWrites(heldRecord, held, 'the log');
    expect(
      heldRecord.reads,
      'the reader that was refused a claim never read it, so its answer is not about the holder',
    ).toContain(`readFile(${join(held, RECEIPT_OWNER_FILE)})`);
    expect(
      await readdir(held),
      `the takeover wrote ${RECEIPT_OWNER_STALE_FILE}`,
    ).toEqual(heldBefore.map((entry) => entry.split('=')[0]!));
    expect(await readFile(join(held, RECEIPT_OWNER_FILE), 'utf8'), 'the holder was left named as it was').toBe(
      claimBefore,
    );
    expect(heldSeen.report.claim, 'a claim naming this process is still not one an inspection takes').toBe(
      'not-taken',
    );
    expect(Array.from(heldSeen.got[0]!)).toEqual(Array.from(OTHER_RECEIPT));
  });

  it('an inspect leaves a partial tail in the file', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await emptyDir();
    const { file, bytes, length } = await tornTailDir(dir);
    const before = await listing(dir);
    const indexBefore = await readFile(join(dir, RECEIPT_SIDECAR_FILE)).catch(() => null);

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    expect(await readFile(file), 'the unfinished record is where the interrupted append left it').toEqual(bytes);
    expect((await stat(file)).size, 'no byte was cut from the end').toBe(length);
    expect(await listing(dir), 'the directory holds exactly the files it held before').toEqual(before);
    expect(
      await readFile(join(dir, RECEIPT_SIDECAR_FILE)).catch(() => null),
      'an inspection that declines the index does not rewrite it either',
    ).toEqual(indexBefore);

    // The account of a reader that cannot cut: the length it found is the length it left, and a tail it
    // read past and left in place is not a tail it moved.
    expect(seen.report).toEqual({
      bytesBefore: length,
      bytesAfter: length,
      partialTailBytes: 0,
      claim: 'not-taken',
    });

    // What `ReceiptStoreReader.openReport` promises in its own docblock, read off the handle rather than
    // off an answer some earlier round of this file was content with: one value, built when the handle was
    // built, frozen, and handed back by every call. Whoever takes that sentence out of the interface, or
    // leaves the handle free to rebuild the account per question, is answered here.
    const askedAgain = await reader.openReport();
    expect(askedAgain, 'one inspection answered two different accounts of the same reading').toBe(seen.report);
    expect(Object.isFrozen(seen.report), 'the account of a reading is editable by whoever holds it').toBe(true);
    expect(Object.isFrozen(askedAgain), 'the account handed to a second caller is editable too').toBe(true);

    // The sealed records are still answered, and the torn one is neither served nor counted.
    expect(seen.window).toEqual({ from: STAMP, to: STAMP + 60, count: 2 });
    expect(Array.from(seen.got[1]!)).toEqual(Array.from(OTHER_RECEIPT));
    expect(seen.walked.map((one) => one.id), 'the walk stops where the bytes stop being whole').toEqual([
      'rcpt_01',
      'rcpt_02',
    ]);
    expect(seen.head.length, 'the head is a digest, however the tail ended').toBe(32);
    expect(seen.chain.retired.trims, 'a reader that retires nothing reports no retirements').toEqual([]);
    expect(await readFile(file), 'reading the records left the tail behind').toEqual(bytes);
  });

  it('a copy\'s record states the clock that stamped it', { timeout: CASE_TIMEOUT }, async () => {
    // A store opened on a source this process does not read, holding one record whose signed payload
    // discloses that source. The copy travelled without the deployment's configuration, so the only
    // place the stamping source still lives is the record's own disclosure, and that is the name the
    // walk owes beside it: the machine reading the copy has its own clock and no say in this record's.
    const { log } = await sealedLog(['rcpt_stratum'], { stratum: true });
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    const seen = await driveMembers(reader, ['rcpt_stratum'], STAMP - 10, STAMP + 10);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(seen.walked.map((one) => one.id), 'the copy serves its one record').toEqual(['rcpt_stratum']);
    const claim = seen.walked[0]!.claim;
    expect(claim.stamped.name, 'the name is the one the record states, not the reader\'s own clock').toBe(
      STAMPING_SOURCE,
    );
    expect(claim.stamped.name, 'the reading machine is not the stamping source').not.toBe(HOST_CLOCK_SOURCE.name);
    expect(claim.state, 'an inspection weighs no edge against a source it cannot reach').toBe('bound-unknown');
    expect(claim.stamped.uncertaintySeconds, 'the payload\'s bound is the source\'s claim there, not this walk\'s').toBeNull();
  });

  it('a copy that changed clocks mid-log states each record\'s own source', { timeout: CASE_TIMEOUT }, async () => {
    // Every other fixture in this file discloses the one name, so a walk that decoded one record and
    // quoted its disclosure for the rest of the log was answering a question no record had asked. Two
    // clocks in one log is the state that tells a per-record reading from a remembered one: each record
    // still states its own disclosure, the pair differ from each other, and neither is this machine's
    // clock, which the copy has no way to have travelled with. The bounds differ too, so the number the
    // walk holds back is each record's own rather than the first one's.
    const early = receiptStampedBy({ name: STAMPING_SOURCE, uncertaintySeconds: DISCLOSED_BOUND }, STAMP);
    const late = receiptStampedBy(
      { name: OTHER_STAMPING_SOURCE, uncertaintySeconds: OTHER_DISCLOSED_BOUND },
      STAMP + 60,
    );
    const { log } = await sealedLogOf([
      ['rcpt_first', early, STAMP],
      ['rcpt_second', late, STAMP + 60],
    ]);
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    const seen = await driveMembers(reader, ['rcpt_first', 'rcpt_second'], STAMP - 10, STAMP + 70);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(seen.refusal, 'a walk over two disclosures stopped at one of them').toBeNull();
    // Ahead of the pin below rather than behind it: a guard that an earlier assertion already settles can
    // never be the one that fails, and its sentence claims it catches a walk that served nothing at all.
    expect(seen.walked.length, 'a walk that served neither record states nothing to check').toBeGreaterThan(0);
    expect(seen.walked.map((one) => one.id)).toEqual(['rcpt_first', 'rcpt_second']);
    const ownSource = new Map([
      ['rcpt_first', STAMPING_SOURCE],
      ['rcpt_second', OTHER_STAMPING_SOURCE],
    ]);
    for (const one of seen.walked) {
      expect(
        one.claim.stamped.name,
        `record ${one.id} was answered with a stamping source it does not disclose`,
      ).toBe(ownSource.get(one.id));
      expect(one.claim.stamped.name, 'a record was answered with this machine\'s own clock').not.toBe(
        HOST_CLOCK_SOURCE.name,
      );
      expect(
        one.claim.stamped.uncertaintySeconds,
        `record ${one.id} carried a bound this reading weighed, or another record's bound was carried onto it`,
      ).toBeNull();
      expect(one.claim.state, `record ${one.id} was given an edge verdict off a bound nobody read here`).toBe(
        'bound-unknown',
      );
    }
    expect(
      seen.walked[1]!.claim.stamped.name,
      'two records disclosing one name are one fixture, not a mixed log',
    ).not.toBe(seen.walked[0]!.claim.stamped.name);
    expect(Array.from(seen.got[0]!)).toEqual(Array.from(early));
    expect(Array.from(seen.got[1]!)).toEqual(Array.from(late));
    expect(seen.window, 'both records are held, however their disclosures differ').toEqual({
      from: STAMP,
      to: STAMP + 60,
      count: 2,
    });
  });

  it('a copy read only answers the same head the live store keeps', { timeout: CASE_TIMEOUT }, async () => {
    // One directory, two code paths. Every other figure this file checks about a copy is one the copy
    // itself states, so nothing has yet said what a head IS: a length of 32 is as true of a walk that
    // answers zeros as of one that recomputed the chain. The expectation here comes from the other path,
    // the opening that wrote these bytes and still holds its index and its claim, and the reader is held
    // to it. Retention is part of the fixture rather than decoration: a store that retired nothing would
    // agree with a reader that retired nothing, and the retirement half would say nothing.
    const dir = await emptyDir();
    let now = STAMP;
    const clock = { name: 'fixture clock', uncertaintySeconds: null, nowSeconds: () => now };
    const live = await openFileReceiptStore({ dir, retention: { maxAgeSeconds: 1_000, time: clock } });
    for (let i = 0; i < 4; i++) {
      await live.put(`rcpt_old_${String(i)}`, RECEIPT, STAMP + i);
    }
    now = STAMP + 1_010;
    await live.put('rcpt_new', OTHER_RECEIPT, now);

    const liveHead = await live.head();
    const liveChain = await live.chainState();
    const liveWindow = await live.window();
    const before = await listing(dir);

    // The fixture, stated as an assertion so a case that quietly stopped compacting is a finding.
    expect(liveChain.retired.trims.length, 'the store never compacted, so its retirement history is empty').toBeGreaterThan(0);
    expect(liveChain.retired.byAge, 'no record aged out, so the figures below compare two zeros').toBe(4);
    expect(Array.from(liveHead), 'a live store that wrote five records has no head').not.toEqual(
      Array.from(new Uint8Array(32)),
    );
    expect(Array.from(liveChain.anchor), 'a chain that kept a record anchors at a digest, not at nothing').not.toEqual(
      Array.from(new Uint8Array(32)),
    );

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_new', 'rcpt_old_0'], 0, now + 10);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    expect(Array.from(seen.head), 'the reader answered a head the file does not chain to').toEqual(
      Array.from(liveHead),
    );
    expect(
      seen.chain.retired,
      'the reader recomputed a retirement history the same bytes do not carry',
    ).toEqual(liveChain.retired);
    expect(Array.from(seen.chain.anchor), 'the reader anchored a walk where the compaction did not').toEqual(
      Array.from(liveChain.anchor),
    );
    expect(seen.window, 'the reader holds a set the live index does not').toEqual(liveWindow);
    expect(seen.walked.map((one) => one.id), 'a retired record is served to a walk that cannot retire it').toEqual(
      ['rcpt_new'],
    );
    expect(Array.from(seen.got[0]!)).toEqual(Array.from(OTHER_RECEIPT));
    expect(seen.got[1], 'the aged record the store gave up is still answered from the file').toBeNull();
    expect(seen.report.claim, 'a directory this process holds is one an inspection took anyway').toBe('not-taken');
    expect(await listing(dir), 'answering about the chain changed the chain').toEqual(before);
  });

  it('a copy hands the edges of a window the way a store does', { timeout: CASE_TIMEOUT }, async () => {
    // The interval is half-open and the window is inclusive, and both promises are the shared helper's:
    // `store.test.ts` pins that helper for the live path, so a change that reaches only this file's walk
    // could leave that suite green. The records are chained in an order their stamps disagree with, so
    // the order a walk returns is the chain's answer rather than the query's, and one record sits on each
    // edge: the one at `from` is served, the one at `to` is not, and the window names both.
    const { log } = await sealedLogOf([
      ['rcpt_last', RECEIPT, STAMP + 240],
      ['rcpt_first', OTHER_RECEIPT, STAMP],
      ['rcpt_middle', RECEIPT, STAMP + 120],
    ]);
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    const edges = await driveMembers(reader, ['rcpt_first', 'rcpt_last'], STAMP, STAMP + 240);
    const every: StoredReceipt[] = [];
    for await (const one of reader.range(0, STAMP + 1_000)) {
      every.push(one);
    }
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(
      edges.walked.map((one) => one.id),
      'the record at the interval start was left out, or the one at its end was included',
    ).toEqual(['rcpt_first', 'rcpt_middle']);
    expect(edges.declined, 'a walk that refused nothing still stated a refusal').toEqual([]);
    expect(edges.window, 'the window is inclusive, so it names the edge the walk handed back').toEqual({
      from: STAMP,
      to: STAMP + 240,
      count: 3,
    });
    expect(every.map((one) => one.id), 'a wide walk came back in some order other than the chain').toEqual([
      'rcpt_last',
      'rcpt_first',
      'rcpt_middle',
    ]);
    expect(every[0]!.iat, 'the first record of a walk is not the one the chain put first').toBe(STAMP + 240);
    expect(Array.from(every[0]!.receipt)).toEqual(Array.from(RECEIPT));
    // One assertion per record, naming it, in the shape the mixed-disclosure case above uses. A fold over
    // the whole walk says that some record was handed an edge verdict and leaves the operator to find
    // which one, which is the answer a per-record loop is the only place this file can give.
    for (const one of every) {
      expect(one.claim.state, `record ${one.id} was weighed against an edge this walk was not owed`).toBe(
        'bound-unknown',
      );
    }
  });

  it('an unreadable record is stated by the walk that hands the rest back', { timeout: CASE_TIMEOUT }, async () => {
    // A log holding bytes this build's decoder refuses. The record before it is still handed over with its
    // own disclosure, the unreadable one is stated beside them as the code its decoder answered with, its
    // count and its name, and the inspection itself stands, because the bytes of every record remain
    // reachable one at a time and the held set was settled by the scan rather than by any decode.
    const source = await emptyDir();
    const store = await openFileReceiptStore({ dir: source });
    await store.put('rcpt_read', RECEIPT, STAMP);
    await store.put('rcpt_blind', UNDECODABLE, STAMP + 1);
    const log = await readFile(join(source, RECEIPT_STORE_FILE));
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    const seen = await driveMembers(reader, ['rcpt_read', 'rcpt_blind'], STAMP - 10, STAMP + 10);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(seen.refusal, 'a copy whose record states no payload still threw out of its walk').toBeNull();
    expect(
      seen.walked.map((one) => one.id),
      'the record proved before the unreadable one is still handed over',
    ).toEqual(['rcpt_read']);
    expect(
      seen.declined,
      'the walk left an operator a shorter answer with no code, no count and no name for what it refused',
    ).toEqual([{ code: DECODER_CODE!, count: 1, ids: ['rcpt_blind'], reader: 'inspection' }]);
    expect(DECODER_CODE, 'the fixture bytes state no decoder refusal, so there is no code to carry').not.toBeNull();
    expect(Array.from(seen.got[1]!), 'the unreadable record keeps its own bytes').toEqual(Array.from(UNDECODABLE));
    expect(seen.window, 'the held set is what the scan found, unreadable or not').toEqual({
      from: STAMP,
      to: STAMP + 1,
      count: 2,
    });
    expect(seen.report.claim, 'a record no decoder reads is still not a claim to take').toBe('not-taken');
  });

  it(
    'an inspect reads a live holder and refuses',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      const pid = await liveHolderPid();
      const source = await emptyDir();
      await tornTailDir(source);
      const log = await readFile(join(source, RECEIPT_STORE_FILE));

      const dir = await emptyDir();
      await writeFile(join(dir, RECEIPT_STORE_FILE), log);
      await writeFile(join(dir, RECEIPT_OWNER_FILE), claimText(pid));
      const before = await listing(dir);
      const claimBefore = await readFile(join(dir, RECEIPT_OWNER_FILE), 'utf8');

      const answer = await refusedInspection(dir);
      const record = watched();

      expect(answer, 'the inspection served a directory another process is appending to').toBeInstanceOf(Error);
      expect((answer as { code?: string }).code, 'a live holder is refused by the code that names one').toBe(
        'STORE_DIRECTORY_OWNED',
      );
      const message = (answer as { message?: string }).message ?? '';
      expect(message, 'a refusal that names no file leaves nothing to act on').toContain(RECEIPT_OWNER_FILE);
      expect(message, 'the holder is named by its process id').toContain(`process ${String(pid)}`);
      expect(message, 'a process id is a fact about one machine, so the refusal says which').toContain(hostname());

      // The row for this code says the refusal is answered before the log is opened, and an attempt record
      // is the only place that claim can be read: after this call there is no listing that differs.
      expect(
        record.reads,
        'the refusal opened the log it says it refused before opening',
      ).not.toContain(`open(r, ${join(dir, RECEIPT_STORE_FILE)})`);
      expectNoWrites(record, dir, 'the claim');
      expect(await listing(dir), 'a refusal is the inspector stopping, not the holder being stopped').toEqual(before);
      expect(await readFile(join(dir, RECEIPT_STORE_FILE)), 'the log kept its bytes').toEqual(log);
      expect(await readFile(join(dir, RECEIPT_OWNER_FILE), 'utf8'), 'the refusal rewrote the holder it refuses').toBe(
        claimBefore,
      );
      expect(await readdir(dir), `the refusal moved the holder's claim aside anyway`).toEqual([
        RECEIPT_STORE_FILE,
        RECEIPT_OWNER_FILE,
      ]);
    },
  );

  it(
    'a claim whose holder has exited is read as a copy',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The stale lock an operator actually meets: a gateway started, filed receipts, and died. A holder
      // this process can see is a refusal; a holder that is gone leaves bytes nobody is appending to,
      // which is the whole of what a copy is. The claim is one a real process wrote and the runner reaped,
      // so the answer is `exited` rather than a pid this file hopes nobody has taken.
      const gone = await goneHolderClaim();
      const source = await emptyDir();
      const { bytes: log, length } = await tornTailDir(source);

      const dir = await emptyDir();
      await writeFile(join(dir, RECEIPT_STORE_FILE), log);
      await writeFile(join(dir, RECEIPT_OWNER_FILE), gone.text);
      const before = await listing(dir);

      const reader = await inspected(dir);
      const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_gone'], STAMP - 1, STAMP + 600);
      const record = watched();

      expectNoWrites(record, dir, 'the log');
      expect(seen.report.claim, 'an inspection took the dead holder\'s claim').toBe('not-taken');
      expect(seen.window, 'the copy answers with its own records').toEqual({ from: STAMP, to: STAMP + 60, count: 2 });
      expect(Array.from(seen.got[0]!)).toEqual(Array.from(RECEIPT));
      expect(seen.got[1], 'the gone holder\'s record that was never filed is not invented').toBeNull();
      expect(seen.walked.map((one) => one.id)).toEqual(['rcpt_01', 'rcpt_02']);
      expect(seen.report).toEqual({
        bytesBefore: length,
        bytesAfter: length,
        partialTailBytes: 0,
        claim: 'not-taken',
      });
      expect(
        (await readdir(dir)).sort(),
        `a reader that declines a dead holder's claim moved it to ${RECEIPT_OWNER_STALE_FILE} anyway`,
      ).toEqual([RECEIPT_STORE_FILE, RECEIPT_OWNER_FILE]);
      expect(
        await readFile(join(dir, RECEIPT_OWNER_FILE), 'utf8'),
        'the dead holder was rewritten rather than read past',
      ).toBe(gone.text);
      expect(await listing(dir), 'reading a stale claim claimed the directory').toEqual(before);
    },
  );

  it(
    'a claim naming a host this process cannot read is read past',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The fifth naming, and the one no case reached: `exited`, `running`, unreadable bytes and an absent
      // file are all answered above, and a claim from another host is answered by nothing this process can
      // check. A process id is a fact about one machine's table, so an opening cannot say whether that
      // holder is gone and refuses to guess at it. An inspection has nothing to take over either, so the
      // answer it gives is the copy's: the claim is read, walked past, left exactly where it is, and
      // reported as a claim this reading did not take.
      //
      // The pid is a child this suite started and can see running. The same bytes naming this host are a
      // refusal, so the two directories below differ in one field and the difference in answer belongs to
      // the host arm rather than to a pid this file hopes nobody has taken.
      const pid = await liveHolderPid();
      const source = await emptyDir();
      const { bytes: log, length } = await tornTailDir(source);
      const claimedAt = new Date().toISOString();
      const here = `${JSON.stringify({ pid, host: hostname(), claimedAt })}\n`;
      const foreign = `${JSON.stringify({ pid, host: 'not-this-host', claimedAt })}\n`;

      const heldDir = await emptyDir();
      await writeFile(join(heldDir, RECEIPT_STORE_FILE), log);
      await writeFile(join(heldDir, RECEIPT_OWNER_FILE), here);

      const refused = await refusedInspection(heldDir);
      const heldRecord = watched();

      expect(refused, 'a claim on this host from a live process was read as a copy').toBeInstanceOf(Error);
      expect((refused as { code?: string }).code).toBe('STORE_DIRECTORY_OWNED');
      expectNoWrites(heldRecord, heldDir, 'the claim');

      const copy = await emptyDir();
      await writeFile(join(copy, RECEIPT_STORE_FILE), log);
      await writeFile(join(copy, RECEIPT_OWNER_FILE), foreign);
      const before = await listing(copy);

      const reader = await inspected(copy);
      const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
      const record = watched();

      expectNoWrites(record, copy, 'the log');
      expect(
        record.reads,
        'the inspection answered about a foreign claim without ever reading it',
      ).toContain(`readFile(${join(copy, RECEIPT_OWNER_FILE)})`);
      expect(seen.walked.map((one) => one.id), 'a claim from another host stopped the walk').toEqual([
        'rcpt_01',
        'rcpt_02',
      ]);
      expect(seen.window, 'bytes naming another machine hold the copy no shorter').toEqual({
        from: STAMP,
        to: STAMP + 60,
        count: 2,
      });
      // What the reader says about that holder is nothing beyond the one word it has for a claim it did not
      // take: it neither adopts the foreign pid nor files a claim aside for a process it cannot see.
      expect(seen.report, 'a foreign holder was answered as something other than a claim left alone').toEqual({
        bytesBefore: length,
        bytesAfter: length,
        partialTailBytes: 0,
        claim: 'not-taken',
      });
      expect(
        await readFile(join(copy, RECEIPT_OWNER_FILE), 'utf8'),
        'a claim this process cannot probe was rewritten',
      ).toBe(foreign);
      expect(
        (await readdir(copy)).sort(),
        `another host's claim was filed aside as ${RECEIPT_OWNER_STALE_FILE}`,
      ).toEqual([RECEIPT_STORE_FILE, RECEIPT_OWNER_FILE]);
      expect(await listing(copy), 'reading past a foreign claim changed the directory').toEqual(before);
    },
  );

  it('a claim this build cannot read is read past, not taken', { timeout: CASE_TIMEOUT }, async () => {
    // The other thing the same file can be. An opening answers bytes that state no holder with
    // `STORE_OWNER_UNCLEAR`, because it means to take the directory and cannot say who it is taking it
    // from. An inspection has nothing to take, so unreadable claim bytes are one more fact about the
    // copy, and the copy is still a copy.
    const source = await emptyDir();
    const { bytes: log, length } = await tornTailDir(source);
    const dir = await emptyDir();
    await writeFile(join(dir, RECEIPT_STORE_FILE), log);
    const unreadable = 'this is no claim: not json, no pid, no host\n';
    await writeFile(join(dir, RECEIPT_OWNER_FILE), unreadable);
    const before = await listing(dir);

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_missing'], STAMP - 1, STAMP + 600);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    expect(
      record.reads,
      'the inspection answered about the claim without ever reading it, so this says nothing about it',
    ).toContain(`readFile(${join(dir, RECEIPT_OWNER_FILE)})`);
    expect(seen.window, 'bytes that state no holder hold the copy no shorter').toEqual({
      from: STAMP,
      to: STAMP + 60,
      count: 2,
    });
    expect(seen.report).toEqual({
      bytesBefore: length,
      bytesAfter: length,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(await readFile(join(dir, RECEIPT_OWNER_FILE), 'utf8'), 'an unreadable claim was rewritten anyway').toBe(
      unreadable,
    );
    expect(
      (await readdir(dir)).sort(),
      `an unreadable claim was filed aside as ${RECEIPT_OWNER_STALE_FILE}`,
    ).toEqual([RECEIPT_STORE_FILE, RECEIPT_OWNER_FILE]);
    expect(await listing(dir), 'declining to read a claim still changed the directory').toEqual(before);
  });

  it('a bounded copy answers the kind its own records state', { timeout: CASE_TIMEOUT }, async () => {
    // The option's other value, and the reason it is an option rather than a guess: where a bounded
    // record's receipt sits in its frame, and how wide the record says it is kept, both come off the kind
    // byte. Read as the kind it was written, the copy serves; the period stays in front of the receipt
    // and no member hands it over as receipt bytes.
    const { log, length } = await sealedLog(['rcpt_b1', 'rcpt_b2'], { receiptKind: BOUNDED_KIND });
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);
    const before = await listing(copy);

    const reader = await inspected(copy, BOUNDED_KIND);
    const seen = await driveMembers(reader, ['rcpt_b1', 'rcpt_b2'], STAMP - 1, STAMP + 600);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(seen.window, 'the bounded kind holds both records').toEqual({ from: STAMP, to: STAMP + 60, count: 2 });
    expect(
      Array.from(seen.got[0]!),
      'a bounded record\'s four period bytes came back with its receipt',
    ).toEqual(Array.from(RECEIPT));
    expect(Array.from(seen.got[1]!)).toEqual(Array.from(OTHER_RECEIPT));
    expect(seen.walked.map((one) => one.id)).toEqual(['rcpt_b1', 'rcpt_b2']);
    expect(
      seen.walked[0]!.claim.stamped.name,
      'the disclosure is read from behind the period, so the name survives the bounded kind',
    ).toBe(STAMPING_SOURCE);
    expect(seen.walked[0]!.claim.state).toBe('bound-unknown');
    expect(seen.report).toEqual({
      bytesBefore: length,
      bytesAfter: length,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(await listing(copy), 'answering under a named kind claimed the directory instead').toEqual(before);
  });

  it('a copy of another kind is refused by the record that says so', { timeout: CASE_TIMEOUT }, async () => {
    // One log holds receipt records of one kind, so the kind option is a claim about the bytes and not a
    // way to read them differently. Both directions of the disagreement are refused out of the file, by
    // the record that carries it, and neither refusal writes.
    const bounded = await sealedLog(['rcpt_b1'], { receiptKind: BOUNDED_KIND });
    const plain = await sealedLog(['rcpt_01']);

    const boundedDir = await emptyDir();
    await writeFile(join(boundedDir, RECEIPT_STORE_FILE), bounded.log);
    const boundedBefore = await listing(boundedDir);
    const asPlain = await refusedInspection(boundedDir);
    const boundedRecord = watched();

    expect(asPlain, 'a bounded copy was served to a reader configured for the kind that states no period').toBeInstanceOf(Error);
    expect((asPlain as { code?: string }).code).toBe('STORE_RECEIPT_KIND_MISMATCH');
    const plainSentence = (asPlain as Error).message;
    expect(plainSentence, 'the refusal does not name the record it stopped at').toContain('rcpt_b1');
    expect(plainSentence, 'the refusal does not say what that record is').toContain(
      `the bounded kind, stating a ${String(BOUND_SECONDS)} second period ahead of its receipt bytes`,
    );
    expect(plainSentence, 'the refusal does not say which byte it stopped at').toContain('at byte 0');
    // The reading-side kind is asserted off behaviour rather than off the words: the caller handed in no
    // kind, so the receipt kind the refusal names for the reading is this reader's own default, and the
    // reader that named it filed nothing. The same bytes answer under the kind they hold, which is what
    // makes the refusal a fact about the reading instead of a fact about a write this call never made.
    expect(
      boundedRecord.reads,
      'the refusal did not read the log it says it refused',
    ).toContain(`open(r, ${join(boundedDir, RECEIPT_STORE_FILE)})`);
    expectNoWrites(boundedRecord, boundedDir, 'the claim');
    expect(await listing(boundedDir), 'a kind refusal repaired the file it refused').toEqual(boundedBefore);

    const heldDir = await emptyDir();
    await writeFile(join(heldDir, RECEIPT_STORE_FILE), bounded.log);
    const heldBefore = await listing(heldDir);
    const held = await inspected(heldDir, BOUNDED_KIND);
    const heldReceipt = await held.get('rcpt_b1');
    expect(heldReceipt, 'the same bytes refused the kind they hold').not.toBeNull();
    expect(Array.from(heldReceipt!), 'the bounded record came back with its period bytes').toEqual(
      Array.from(RECEIPT),
    );
    const heldRecord = watched();
    expectNoWrites(heldRecord, heldDir, 'the claim');
    expect(await listing(heldDir), 'answering under the held kind claimed the directory').toEqual(heldBefore);

    const plainDir = await emptyDir();
    await writeFile(join(plainDir, RECEIPT_STORE_FILE), plain.log);
    const plainBefore = await listing(plainDir);
    const asBounded = await refusedInspection(plainDir, BOUNDED_KIND);
    const plainRecord = watched();

    expect(asBounded, 'an unbounded copy was served to a reader configured for the kind that states a period').toBeInstanceOf(Error);
    expect((asBounded as { code?: string }).code).toBe('STORE_RECEIPT_KIND_MISMATCH');
    const boundedSentence = (asBounded as Error).message;
    expect(boundedSentence, 'the refusal does not name the record it stopped at').toContain('rcpt_01');
    expect(boundedSentence, 'the refusal does not say which byte it stopped at').toContain('at byte 0');
    // The reading-side kind is the caller's argument and nothing else: this log states no period in any of
    // its records, so a number it never carries can only have come from the kind the call was handed. That
    // is the behaviour the old sentence stood for, and it holds with a word the published vectors spell.
    const namedPeriod = 41;
    const namedDir = await emptyDir();
    await writeFile(join(namedDir, RECEIPT_STORE_FILE), plain.log);
    const namedBefore = await listing(namedDir);
    const asNamed = await refusedInspection(namedDir, { kind: 'bounded', boundSeconds: namedPeriod });
    expect((asNamed as { code?: string }).code, 'a caller period changed which code refused').toBe(
      'STORE_RECEIPT_KIND_MISMATCH',
    );
    expect(
      (asNamed as Error).message,
      'the refusal did not state the period the caller named for the reading',
    ).toContain(
      `and the reading was made under the bounded kind, stating a ${String(namedPeriod)} second period ahead of its receipt bytes`,
    );
    const namedRecord = watched();
    expectNoWrites(namedRecord, namedDir, 'the claim');
    expect(await listing(namedDir), 'the refusal that names a caller period wrote to the copy').toEqual(namedBefore);
    expectNoWrites(plainRecord, plainDir, 'the claim');
    expect(await listing(plainDir), 'a kind refusal read the file apart instead of refusing it').toEqual(plainBefore);
  });

  it('a receipt kind no record can state is refused before the directory is read', { timeout: CASE_TIMEOUT }, async () => {
    // The other half of the option: a value the layout has no room for. An opening refuses it before it
    // touches the file, and an inspection that answered one would report figures derived from a record
    // width nobody chose, so the refusal has to come first and cost nothing.
    const unstatable: ReceiptRecordKind = { kind: 'bounded', boundSeconds: 0 };
    const { log } = await sealedLog(['rcpt_01']);
    const dir = await emptyDir();
    await writeFile(join(dir, RECEIPT_STORE_FILE), log);
    await writeFile(join(dir, RECEIPT_OWNER_FILE), claimText(process.pid));
    const before = await listing(dir);

    const answer = await refusedInspection(dir, unstatable);
    const record = watched();

    expect(answer, 'a period no record can carry was accepted').toBeInstanceOf(Error);
    expect((answer as { code?: string }).code, 'the refusal is not the one that names an unstatable period').toBe(
      'RECORD_BOUND_OUT_OF_RANGE',
    );
    expect((answer as Error).message, 'the refusal does not name the number the caller typed').toContain('0');
    expectNoWrites(record, dir, 'nothing');
    expect(record.reads, 'the refusal read the directory it says it refused before refusing').toEqual([]);
    expect(await listing(dir), 'a refusal of a configuration still touched the volume').toEqual(before);
  });

  it('a bound inside a copy weighs no edge here', { timeout: CASE_TIMEOUT }, async () => {
    // What the record states, and what this reading can weigh, are two different things. The payload
    // discloses a source and a bound that source declared about itself where it was read, and the walk
    // owes that name beside the stamp. It owes no edge verdict: the bound was stated an ocean and a
    // configuration away, and a claim of `inside-window` off it would be a satisfied edge nobody here
    // measured. The record is served, and the source's own reading is never asked.
    const { log } = await sealedLog(['rcpt_stratum'], { stratum: true });
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    // Wide enough that the disclosed bound, weighed, would call this stamp well inside the window.
    const seen = await driveMembers(reader, ['rcpt_stratum'], STAMP - 10, STAMP + 10);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(seen.refusal, 'the walk asked a stamped source what time it is').toBeNull();
    expect(seen.walked.map((one) => one.id), 'a record whose bound is held back is still served').toEqual([
      'rcpt_stratum',
    ]);
    const claim = seen.walked[0]!.claim;
    expect(claim.stamped.name, 'the name travels with the record').toBe(STAMPING_SOURCE);
    expect(
      claim.state,
      'a bound nobody read here was weighed, and the edge was called satisfied on the record\'s word',
    ).toBe('bound-unknown');
    expect(
      claim.stamped.uncertaintySeconds,
      `the disclosed bound of ${String(DISCLOSED_BOUND)} was carried into a view this reading weighed`,
    ).toBeNull();
    expect(Array.from(seen.got[0]!)).toEqual(Array.from(RECEIPT));
  });
});

/**
 * The recorder every non-writing witness above reads its empty write set off.
 *
 * Each case that proves an inspection wrote nothing compares one set against the empty one, and that
 * comparison is only worth what the set is filled from: a call the recorder does not wrap leaves no entry
 * whether or not the reader made it. The first rule an earlier round settled and did not leave a witness
 * for is which names the wrapped set holds, so this describes the recorder rather than a reader, and
 * reaches each name the way a repair would.
 */
describe('what the recorder of attempts holds', () => {
  it('the watched set holds the three names that reach a whole file at once', { timeout: CASE_TIMEOUT }, async () => {
    // `mkdtemp`, `cp` and `link` were added to the set and proved once, by planting them in a run. With
    // the three deleted from it this file stayed green, because the only claim on them was a hand's
    // memory: nothing reached a name and asked the recorder whether it had seen it. This case reaches all
    // three, and the set has to answer for each one on every run.
    const dir = await emptyDir();
    const source = join(dir, 'sealed-log');
    const carried = join(dir, 'carried-log');
    const beside = join(dir, 'named-again');
    const bytes = Buffer.from('the bytes a whole-file call moves, or names twice');
    await writeFile(source, bytes);

    startWatching();
    const scratch = await mkdtemp(join(dir, 'scratch-'));
    created.push(scratch);
    await cp(source, carried);
    await link(source, beside);
    const record = watched();

    expect(
      record.writes,
      `the recorder held no name for the temporary directory it was asked to create: ${record.writes.join(', ')}`,
    ).toContain(`mkdtemp(${join(dir, 'scratch-')})`);
    expect(
      record.writes,
      `the recorder held no name for the copy it was asked to make: ${record.writes.join(', ')}`,
    ).toContain(`cp(${source})`);
    expect(
      record.writes,
      `the recorder held no name for the second path it was asked to give one file: ${record.writes.join(', ')}`,
    ).toContain(`link(${source})`);
    // The three calls moved bytes this reader was handed, so the set they landed in is the dirty one, and
    // a witness that could not say so would be a witness about nothing.
    expect(record.writes.length, 'three whole-file calls filled the set with something other than three rows').toBe(3);
    expect(await readFile(carried), 'the copy the recorder reported is not the bytes it was given').toEqual(bytes);
    expect(await readFile(beside), 'the name the recorder reported is not the same file').toEqual(bytes);
    expect((await stat(scratch)).isDirectory(), 'the directory the recorder named is not one').toBe(true);
  });

  it('the watched set holds a name for every call this file reaches for', { timeout: CASE_TIMEOUT }, async () => {
    // The set was written beside the mock and proved once, so its own size was never an assertion. Each
    // name this file states is reached below through the mocked module, and the set the factory hands out
    // is read back against that list: a name in the set no one reaches is a wrapper nobody is sure of, and
    // a name reached and missing from the set is the hole that makes an empty write set meaningless.
    const dir = await emptyDir();
    const source = join(dir, 'sealed-log');
    await writeFile(source, RECEIPT);
    const declared = new Set(RECORDED_WRITE_CALLS);

    startWatching();
    // Two paths, because the two-argument forms are the ones that move a file somewhere, and two absolute
    // ones, because a relative name is resolved against the process working directory. That directory is
    // this package's own, and `appendFile`, `writeFile`, `copyFile`, `cp` and `mkdtemp` answer an absent
    // relative name by creating one there, so the pair below sits under a directory this case never makes.
    // A missing parent is the one state every name on the list refuses, so each call is recorded on its way
    // to an error and no file, directory or link is made anywhere on the volume.
    const unreachable = join(dir, 'no-such-directory');
    const firstPath = join(unreachable, 'no-such-path');
    const secondPath = join(unreachable, 'no-such-path-either');
    const reached: string[] = [];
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
    // The sentence above is a check now rather than a claim. The two relative names reached every write on
    // the list and left `no-such-path` and `no-such-path-either` standing in the package directory, where
    // a listing of the tree shows them as untracked files beside the source. Both the package directory and
    // the directory the process was started in are asked, since those are the two places a relative name
    // can land, and the witness that says nothing was written has to be able to prove it.
    for (const witness of [fileURLToPath(new URL('..', import.meta.url)), process.cwd()]) {
      const entries = await readdir(witness);
      for (const leaf of ['no-such-path', 'no-such-path-either']) {
        expect(
          entries,
          `reaching \`${leaf}\` through the recorder left that name in ${witness}, so the watched-set ` +
            'witness wrote into the tree it claims to have left alone',
        ).not.toContain(leaf);
      }
    }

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
  });
});

/**
 * What an inspection says a directory holds, as distinct from what one handle did to it.
 *
 * Three accounts, kept apart: what the copy holds now, what each compaction in the file gave up and under
 * what bound, and the three questions no byte of a copy can answer. Every case here reads an answer
 * against the bytes that produced it, because the whole use of the seam is weighing a copy against the
 * volume it came from, and a figure that came from a configuration instead is a claim about a deployment
 * this directory has no part in.
 */
describe('what an inspection says the bytes are', () => {
  it('a store that never compacted states no bound', { timeout: CASE_TIMEOUT }, async () => {
    // A count bound and four records: the opening gave one of them up, and the file it never compacted
    // still chains all four. So the copy states no bound and counts every record it holds, which are the
    // two halves of one rule. A bound read off a configuration this directory never saw would answer an
    // entry for the record nobody wrote a trim for, and the empty list below is the fact that it did not.
    const source = await emptyDir();
    const clock = steppedClock(STAMP);
    const store = await openFileReceiptStore({ dir: source, retention: { maxCount: 3, time: clock.source } });
    for (const [at, id] of ['rcpt_01', 'rcpt_02', 'rcpt_03', 'rcpt_04'].entries()) {
      await store.put(id, at % 2 === 0 ? RECEIPT : OTHER_RECEIPT, STAMP + at * 60);
    }
    const liveChain = await store.chainState();
    const liveWindow = await store.window();
    const log = await readFile(join(source, RECEIPT_STORE_FILE));
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    const seen = await driveMembers(reader, ['rcpt_01'], 0, STAMP + 1_000);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    // The fixture, stated rather than assumed: the store gave a record up and wrote no trim down, because
    // nothing was compacted. A fixture that stopped retiring would leave every assertion below comparing
    // two zeros.
    expect(liveWindow.count, 'this store retained all four records, so it states no retirement at all').toBe(3);
    expect(liveChain.retired.trims, 'the store compacted, so this fixture states a bound after all').toEqual([]);
    expect(liveChain.retired.byCount, 'nothing left this store by count, so the file has no retirement nobody wrote down').toBe(1);

    const answer = seen.inspection;
    expect(answer.served, 'a copy with no trim in it was answered a bound nobody wrote down').toEqual([]);
    expect(answer.served.length, 'the bound list is not a list at all').toBe(0);
    // Every record the file chains is held, including the one the deployment gave up and the file kept.
    expect(answer.held.records, 'a record still chained in the file was not counted as held').toBe(4);
    expect(answer.held.bytes, 'the length an inspection reports is not the length the copy holds').toBe(log.length);
    expect(answer.held.from, 'the oldest stamp in the file is not the one the walk found').toBe(STAMP);
    expect(answer.held.to, 'the newest stamp in the file is not the one the walk found').toBe(STAMP + 180);
    expect(answer.head, 'the head an inspection states is not the head the reader chains to').toBe(
      Buffer.from(seen.head).toString('hex'),
    );
  });

  it('a compacted store states the bound it was compacted under', { timeout: CASE_TIMEOUT }, async () => {
    // Four records age out at once and six more are filed beside and after the compaction, so the file
    // holds more than that one trim gave up: the pair an operator weighing a copy actually asks about.
    const { dir, trims } = await agedCopy(5);

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_old_0', 'rcpt_kept_0'], 0, STAMP + 2_000);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    expect(trims.length, 'no compaction wrote a trim, so this copy states no bound either').toBe(1);
    const answer = seen.inspection;
    expect(answer.served.length, 'a file that compacted once was answered more than one bound').toBe(1);
    const one = answer.served[0]!;
    expect(one.under, 'the bound an inspection states is not the one that compaction was configured under').toEqual({
      maxAgeSeconds: AGE_BOUND_SECONDS,
    });
    expect(one.under.maxCount, 'a store with no count configured was answered a count bound').toBeUndefined();
    expect(one.at, 'the trim an inspection reports is not the one at the head of the file').toBe(trims[0]!.at);
    expect(one.records, 'the records an inspection says left are not the ones that trim gave up').toBe(
      trims[0]!.byAge + trims[0]!.byCount,
    );
    expect(answer.held.records, 'the file holds no more records than the compaction gave up, so the fixture moved').toBeGreaterThan(
      one.records,
    );
    expect(answer.held.from, 'a retired stamp still sits in the held span an inspection states').toBe(
      STAMP + AGE_BOUND_SECONDS + 10,
    );
    expect(answer.served.length, 'the bound list states one entry per compaction').toBe(
      seen.chain.retired.trims.length,
    );
  });

  it('trims that state different bounds are not summed', { timeout: CASE_TIMEOUT }, async () => {
    // Two openings and two bounds: the age compaction gives up a prefix the count bound never mentions,
    // and the count compaction gives up a record no age bound reached. One number over the two is a bound
    // nobody configured, and a single entry is a compaction this file wrote down and then forgot.
    const { dir, trims } = await twoBoundCopy();
    expect(
      trims.map((trim) => `${String(trim.byAge)}+${String(trim.byCount)}`),
      'the two openings did not write one trim apiece, so there is one bound to confuse here',
    ).toEqual(['4+0', '0+1']);

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_survivor', 'rcpt_live'], 0, STAMP + 2_000);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    const answer = seen.inspection;
    expect(answer.served.length, 'two compactions were answered as one, or as neither').toBe(2);
    const counts = answer.served.map((one) => one.records);
    expect(counts, 'the two compactions were answered in some other numbers than their own').toEqual([4, 1]);
    expect(answer.served[0]!.under, 'the first trim states a bound the file did not write for it').toEqual({
      maxAgeSeconds: AGE_BOUND_SECONDS,
    });
    expect(answer.served[1]!.under, 'the second trim states a bound the file did not write for it').toEqual({
      maxCount: COUNT_BOUND,
    });
    // The three folds this shape refuses: the later trim alone, the two added, and the two averaged. Each
    // is a number the file never stated, and `held` sits at one of them by accident rather than by rule.
    expect(counts, 'a compaction was dropped from the answer, leaving the last trim alone').not.toEqual([1]);
    expect(counts, 'two compactions were summed into one entry the file never wrote').not.toEqual([5]);
    expect(counts[0], 'the two compactions were folded to one figure each').not.toBe(counts[1]);
    expect(answer.held.records, 'the held set of a twice-compacted copy is not the survivor it should be').toBe(1);
  });

  it('a compaction states only the bounds its own record states', { timeout: CASE_TIMEOUT }, async () => {
    // The difference the per-trim list exists to carry, read off the key list rather than the values: a
    // member a record does not state and a member that states nothing are one answer to a value comparison
    // and two different statements about a file, which is the whole reason an empty list is not the same
    // fact as an entry carrying no bounds. `agedCopy` compacted under a period, so its entry names that
    // period and no other name.
    const aged = await agedCopy(5);
    const agedAnswer = await (await inspected(aged.dir)).inspect();
    expect(agedAnswer.served.length, 'this fixture wrote no trim, so there is no entry to read a bound off').toBe(1);
    expect(Object.keys(agedAnswer.served[0]!.under), 'an entry carries a member its record does not state').toEqual([
      'maxAgeSeconds',
    ]);
    expect(
      agedAnswer.served[0]!.under.maxAgeSeconds,
      'the period an entry names is not the one that compaction ran under',
    ).toBe(AGE_BOUND_SECONDS);

    // A cap of zero is the state a trim record has no spelling for: section 5.2 of `docs/receipt-spec.md`
    // publishes a zero in those four bytes as "no such bound was configured", so a deployment that configured
    // a cap of zero reaches an entry naming neither bound, which is the same answer a compaction that stated
    // nothing gives. The entry states what the record states, and no member of this answer can tell an
    // operator which of the two configurations the bytes came from.
    const source = await emptyDir();
    const clock = steppedClock(STAMP);
    const store = await openFileReceiptStore({ dir: source, retention: { maxAgeSeconds: 0, time: clock.source } });
    for (const [at, id] of ['rcpt_z1', 'rcpt_z2', 'rcpt_z3'].entries()) {
      await store.put(id, at % 2 === 0 ? RECEIPT : OTHER_RECEIPT, STAMP + at);
    }
    clock.advance(10);
    for (const [at, id] of ['rcpt_z4', 'rcpt_z5'].entries()) {
      await store.put(id, at % 2 === 0 ? OTHER_RECEIPT : RECEIPT, STAMP + 10 + at);
    }
    const zeroChain = await store.chainState();
    expect(
      zeroChain.retired.trims.length,
      'this store gave records up without compacting, so there is no trim to read a bound off',
    ).toBe(1);
    const zeroCopy = await copyOf(source);
    const reader = await inspected(zeroCopy);
    const zeroAnswer = await reader.inspect();
    const record = watched();

    expectNoWrites(record, zeroCopy, 'the log');
    expect(zeroAnswer.served.length, 'the copy lost the trim the store wrote down').toBe(1);
    expect(Object.keys(zeroAnswer.served[0]!.under), 'a compaction under a zero cap was answered a bound').toEqual([]);
    expect(zeroAnswer.served[0]!.records, 'the entry counts no records although the trim gave three up').toBe(
      zeroChain.retired.trims[0]!.byAge + zeroChain.retired.trims[0]!.byCount,
    );
  });

  it('no answer sums held and retired', { timeout: CASE_TIMEOUT }, async () => {
    // The rule `docs/receipt-spec.md` states for a manifest's `retained.count` and `retired.byAge`: the two
    // are read beside each other and never added, because a store that never held a receipt and a store
    // that held one and gave it back are two answers an operator acts on differently. This copy did both:
    // ten records were filed, four were reclaimed, six are chained in the file, and none of the figures an
    // inspection prints is their sum.
    const { dir, trims } = await agedCopy(5);
    expect(trims.length, 'no trim was written, so there is nothing here to add to the held set').toBe(1);

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_old_0', 'rcpt_kept_0'], 0, STAMP + 2_000);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    const answer = seen.inspection;
    expect(
      Object.keys(answer).sort(),
      'the answer grew a member, and the rule below is stated over the members an operator reads',
    ).toEqual([...ANSWER_FIELDS].sort());
    expect(Object.keys(answer.held).sort(), 'the held block grew a member').toEqual([...HELD_FIELDS].sort());
    const first = answer.served[0]!;
    expect(Object.keys(first).sort(), 'a trim entry grew a member').toEqual(['at', 'records', 'under']);
    expect(Object.keys(answer).some((name) => /total|combined|overall|sum|all/i.test(name)), 'a member named for a total walked into the answer').toBe(
      false,
    );
    // Then the arithmetic itself, over every number the answer prints: a field added across the two
    // accounts is reachable here even though no name above says that it is one.
    const retired = answer.served.reduce((total, one) => total + one.records, 0);
    const printed = JSON.stringify(answer);
    const numbers = [...printed.matchAll(/[:-]\d+(?:\.\d+)?/g)].map((found) => Number(found[0].slice(1)));
    expect(numbers.length, 'the printed answer holds no numbers, so this read nothing').toBeGreaterThan(5);
    expect(answer.held.records, 'the held set is not the six records the file chains').toBe(6);
    expect(retired, 'the file states no retirement, so there is nothing beside the held set to add').toBe(4);
    expect(
      numbers,
      `an answer about this copy states ${String(answer.held.records + retired)}, which is its held set and` +
        ' the records its trims gave up added together: the two are read beside each other and never' +
        ' summed, because a receipt that left and a receipt that never arrived are different facts',
    ).not.toContain(answer.held.records + retired);
    expect(numbers, 'an answer about this copy states the whole of what was ever filed').not.toContain(
      answer.held.records + retired,
    );
  });

  it('a copy holding nothing states no bounds where its window states zeros', { timeout: CASE_TIMEOUT }, async () => {
    // Observed before this field was typed, and stated here so the type is read against it: the reader's
    // `window()` answers `{ from: 0, to: 0, count: 0 }` for a directory holding no receipt, which is the
    // spelling section 5.3 of `docs/receipt-spec.md` publishes for a retention manifest, where the count
    // member is what decides whether either bound means anything. An inspection carries no count member
    // beside these two, so it states the absence in the bound itself rather than borrowing a zero that a
    // caller has to know to discount.
    const dir = await emptyDir();
    await writeFile(join(dir, RECEIPT_STORE_FILE), Buffer.alloc(0));

    const reader = await inspected(dir);
    const seen = await driveMembers(reader, ['rcpt_none'], 0, STAMP + 1_000);
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    const observed: RetainedWindow = seen.window;
    expect(observed, 'the window an inspection was typed against no longer answers this').toEqual({
      from: 0,
      to: 0,
      count: 0,
    });
    expect(typeof observed.from, 'the manifest bound is no longer the number the type of held copies from').toBe(
      'number',
    );
    const answer = seen.inspection;
    expect(answer.held).toEqual({ records: 0, bytes: 0, from: null, to: null });
    expect(answer.held.from, 'an empty copy answered a bound rather than the absence of one').toBeNull();
    expect(answer.held.to, 'an empty copy answered a bound rather than the absence of one').toBeNull();
    expect(answer.served, 'a copy that compacted nothing states no bound').toEqual([]);
    expect(answer.head, 'the head of a copy holding nothing is not the empty digest a manifest prints').toBe(
      '0'.repeat(64),
    );
    // The zero bounds belong to the manifest alone: a copy that does hold records answers the same two
    // figures through both members, so the null above is the empty set's answer and not a spelling this
    // inspection uses for every window.
    const held = await sealedLog(['rcpt_x', 'rcpt_y']);
    const withRecords = await emptyDir();
    await writeFile(join(withRecords, RECEIPT_STORE_FILE), held.log);
    const other = await inspected(withRecords);
    const windowOfRecords = await other.window();
    const inspectedAnswer = await other.inspect();
    expect(inspectedAnswer.held.from, 'a copy holding records states a bound its own window does not').toBe(
      windowOfRecords.from,
    );
    expect(inspectedAnswer.held.to, 'a copy holding records states a bound its own window does not').toBe(
      windowOfRecords.to,
    );
  });

  it('an id filed twice is counted twice because the chain carries it twice', { timeout: CASE_TIMEOUT }, async () => {
    // `put` refuses a name it holds, so a copy carrying one id twice reaches a reader the way a carried copy
    // does: bytes written by a build that filed the takeover, or a name a durability bound released and the
    // store filed again. This fixture takes the second route, so the shape is one a live store can still
    // leave behind. An inspection says what the bytes are whatever left them there: three records were
    // chained and three records' bytes are in the log, however many names the copy answers under. The two
    // accounts are stated apart rather than folded together, because an operator weighing this against a
    // volume needs the record count to agree with the length.
    const newest = issuedReceipt(STAMP + 120);
    const held = await refiledLog(newest);
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), held.log);

    const reader = await inspected(copy);
    const seen = await driveMembers(reader, ['rcpt_same'], 0, STAMP + 1_000);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    expect(seen.refusal, 'the fixture did not seal a log this reader walks').toBeNull();
    const answer = seen.inspection;
    expect(answer.held.records, 'a re-filed id lost one of its two records from the count').toBe(3);
    expect(answer.held.bytes, 'the length an inspection reports is not the length the copy holds').toBe(held.length);
    // The other account, stated beside it rather than folded into it: the copy answers one id per name, so
    // two of these three records are served and the older one of the pair sits in the bytes alone.
    expect(seen.window.count, 'the copy serves more names than it holds ids').toBe(2);
    expect(
      seen.walked.map((one) => one.id),
      'a re-filed id was served from the record the copy no longer answers under',
    ).toEqual(['rcpt_other', 'rcpt_same']);
    expect(
      Buffer.from(seen.got[0]!),
      'the bytes a re-filed id answers with are not the newest record the chain carries',
    ).toEqual(Buffer.from(newest));
    // And the span follows the served set rather than the file, which is what the two counts apart mean:
    // the shadowed record's stamp is in the bytes and not in the window anybody can ask the copy for.
    expect(answer.held.from, 'a shadowed record still sets the older edge of the span').toBe(STAMP + 60);
    expect(answer.held.to, 'the newest record in the chain is not the edge the copy answers with').toBe(STAMP + 120);
    expect(answer.held.from, 'the span an inspection states and the window it serves disagree').toBe(seen.window.from);
  });
});

/**
 * The two figures the reader could not state, stated where they belong.
 *
 * A report answers what one handle did, and an inspection answers what the bytes are, which is why
 * `openReport()` keeps saying `partialTailBytes: 0` about a tail it read past: nothing was moved. The
 * residue is real, and so is the difference between a directory that lost its log and one that held
 * nothing, so both are carried here rather than back into the account of a reading.
 */
describe('what an inspection says about bytes it could not use', () => {
  it('an unfinished tail is a residue counted, not a repair that happened', { timeout: CASE_TIMEOUT }, async () => {
    // The same bytes a crashed append leaves, carried to a directory nobody holds. The report says no byte
    // moved, and it is right: this reader cannot cut. What it owes besides that is how much of the file no
    // record was, because an operator weighing this copy against the volume it came from asks what the
    // difference between them is made of.
    const source = await emptyDir();
    const { length } = await tornTailDir(source);
    const copy = await copyOf(source);
    const before = await listing(copy);

    const reader = await inspected(copy);
    const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
    const record = watched();

    expectNoWrites(record, copy, 'the log');
    const answer = seen.inspection;
    expect(answer.residueBytes, 'the residue an inspection states is not the length of the tail this copy holds').toBe(
      TAIL_BYTES,
    );
    // The pair the two names are for. The report counts no byte moved, and this counts the bytes that are
    // still where the interrupted append left them: a reader that answered the residue as a repair it had
    // done would state the same figure twice, and one that dropped it would state zero about a file that
    // still holds them.
    expect(
      answer.residueBytes - seen.report.partialTailBytes,
      'the residue counted is not the distance between what the copy holds and what this reading moved',
    ).toBe(TAIL_BYTES);
    expect(seen.report.partialTailBytes, 'the report was changed to carry the residue it never moved').toBe(0);
    expect(answer.held.records, 'the unfinished record was counted as one of the held set').toBe(2);
    expect(answer.held.bytes, 'the held length excludes the residue the same answer reports').toBe(length);
    expect(
      await readFile(join(copy, RECEIPT_STORE_FILE)),
      'the log a residue was counted in is not the log that was carried in',
    ).not.toHaveLength(length - TAIL_BYTES);
    expect(await listing(copy), 'counting a residue cut it off the copy').toEqual(before);
  });

  it('a directory with no log is not a directory with an empty one', { timeout: CASE_TIMEOUT }, async () => {
    // The whole use of this seam is weighing a copy against the volume it came from, and a copy that lost
    // the file in the transfer has to read differently from a store that was opened and issued nothing.
    // The report cannot say which it met, and says so itself, so the difference lives here.
    const missing = await emptyDir();
    const bare = await emptyDir();
    await writeFile(join(bare, RECEIPT_STORE_FILE), Buffer.alloc(0));

    const gone = await inspected(missing);
    const missingSeen = await driveMembers(gone, ['rcpt_none'], 0, STAMP + 1_000);
    const missingRecord = watched();

    const empty = await inspected(bare);
    const emptySeen = await driveMembers(empty, ['rcpt_none'], 0, STAMP + 1_000);
    const emptyRecord = watched();

    expectNoWrites(missingRecord, missing, 'the log');
    expectNoWrites(emptyRecord, bare, 'the log');
    // The figures the two directories share, stated so the member that separates them is the only one
    // doing that work: every held figure, every residue, and every line of the report agrees.
    expect(missingSeen.inspection.held, 'a missing log was answered with a length this reading invented').toEqual({
      records: 0,
      bytes: 0,
      from: null,
      to: null,
    });
    expect(emptySeen.inspection.held, 'an empty log was answered apart from the directory that holds none').toEqual(
      missingSeen.inspection.held,
    );
    expect(
      emptySeen.inspection.residueBytes,
      'the two directories no longer agree about a residue, so the member below is not the only difference',
    ).toBe(missingSeen.inspection.residueBytes);
    expect(missingSeen.inspection.residueBytes, 'neither directory holds a byte, so the agreement above is vacuous').toBe(0);
    expect(emptySeen.report, 'the report was moved to carry what an inspection states').toEqual(
      missingSeen.report,
    );
    expect(
      missingSeen.inspection.log,
      'a copy that lost its file answers the same account of the bytes as a store that held nothing',
    ).toBe('absent');
    expect(
      emptySeen.inspection.log,
      'a directory holding an empty log answers the same account of the bytes as one holding no log at all',
    ).toBe('present');
    expect(await readdir(missing), 'answering a directory that holds nothing created a file').toEqual([]);
    expect(await readdir(bare), 'answering an empty log left a claim beside it').toEqual([RECEIPT_STORE_FILE]);
  });

  it(
    'a path that names no directory is refused, not answered as a copy that lost its log',
    { timeout: CASE_TIMEOUT },
    async () => {
      // The operator's mistake here is a mistyped path, and the seam's answer has to be about the file
      // rather than about the typing. A directory nothing stands in is not a transfer that lost a log: read
      // as one, it sends someone to re-copy bytes that were never there to lose. Only a directory that
      // answered a listing of itself earns the word `absent`, so this refuses and names the errno.
      const missing = join(await emptyDir(), 'never-created');

      const refusal = await refusedInspection(missing);
      const record = watched();

      expect(refusal, 'an inspection stated figures for a directory that names nothing').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal did not name the log inside the copy').toContain(RECEIPT_STORE_FILE);
      expect(message, 'the refusal did not name the errno the missing directory answered').toContain('ENOENT');
      expectNoWrites(record, missing, 'the log');
    },
  );

  it(
    'a file named where a store directory was meant is refused, not answered as a lost log',
    { timeout: CASE_TIMEOUT },
    async () => {
      // The second way a path is wrong: an operator points the inspection at the log itself, or at any other
      // regular file, and the entry it asks for sits one level below something that cannot hold entries. On
      // one platform the open says the entry is missing and only a listing of the named path says that it is
      // a file, so the refusal carries the listing's own errno as well as the open's.
      const dir = await emptyDir();
      const named = join(dir, 'receipts');
      await writeFile(named, 'a file standing where a directory was named');

      const refusal = await refusedInspection(named);
      const record = watched();

      expect(refusal, 'an inspection read a file as though it were a store directory').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal did not name the log inside the copy').toContain(RECEIPT_STORE_FILE);
      expect(message, 'the refusal did not name the errno a listing of a file answers').toContain('ENOTDIR');
      expectNoWrites(record, named, 'the log');
      expect(
        await readFile(named, 'utf8'),
        'the file this inspection refused to read as a directory changed',
      ).toBe('a file standing where a directory was named');
    },
  );

  it(
    'an entry that is a directory is refused, not answered as an unreadable log',
    { timeout: CASE_TIMEOUT },
    async () => {
      // A folder carried under the log's name is the third mistake, and it is the one a volume answers on
      // two different readings: some refuse the open of a directory, some hand back a handle the read then
      // refuses. Which of the two this volume forces is asked of the volume before it is asked of the
      // reader, so the sentence held here is the arm this run witnessed and not the arm one host happened
      // to reach. Reported as bytes that yielded no record, it reads as a store that was opened and issued
      // nothing; reported as an absent log, it reads as a transfer that lost a file.
      const volume = await directoryRefusal();
      expect(volume, 'this volume reads a directory as a file, so neither arm is reachable here').not.toBeNull();

      const dir = await emptyDir();
      await mkdir(join(dir, RECEIPT_STORE_FILE));
      const before = await listing(dir);

      const refusal = await refusedInspection(dir);
      const record = watched();

      expect(refusal, 'an inspection read a directory as though it were the log').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal did not name the log inside the copy').toContain(RECEIPT_STORE_FILE);
      expect(
        message,
        `the refusal did not name the ${volume!.arm} arm this volume forces with ${volume!.code}`,
      ).toContain(refusalSentence(volume!.arm, volume!.code));
      expectNoWrites(record, dir, 'the log');
      expect(await listing(dir), 'refusing a directory named as the log changed the copy').toEqual(before);
    },
  );

  it(
    'an index that cannot be believed states absence rather than a clean end',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The clause `readReceiptStoreCheckpoint` carries in its own docblock, and the one case that could
      // have broken it: an index that is present, holds bytes past its last whole block, and is refused.
      // A directory with no index at all answers the same pair of figures and is a different path, which is
      // why the third assertion below is about the bytes the read left standing.
      const { dir, bytes, believedTo } = await unbelievedIndex();
      const gone = await goneHolderClaim();
      await writeFile(join(dir, RECEIPT_OWNER_FILE), gone.text);
      const digest = digestOf(bytes);
      const log = await readFile(join(dir, RECEIPT_STORE_FILE));

      const checkpoint = await readReceiptStoreCheckpoint(dir);
      const reader = await inspected(dir);
      const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
      const record = watched();

      expectNoWrites(record, dir, 'the log');
      expect(bytes.length - believedTo, 'the fixture holds no bytes past a believed block, so it tests nothing').toBeGreaterThan(
        0,
      );
      expect(checkpoint.present, 'an index that was refused answered a checkpoint').toBe(false);
      expect(checkpoint.tornBlockBytes, 'a refusal reported a residue it never measured').toBe(0);
      const left = await readFile(join(dir, RECEIPT_SIDECAR_FILE));
      expect(left.length, `the read shortened the index from ${String(bytes.length)} bytes`).toBe(bytes.length);
      expect(digestOf(left), 'the index a refused read left is not the index it found').toBe(digest);
      // And what an inspection says about the same directory, which is the answer to a question the index
      // cannot be asked: the residue it counted is in the log, and the held set came from walking the log.
      const answer = seen.inspection;
      expect(answer.held.records, 'an unusable index shortened the set the walk found in the log').toBe(2);
      expect(answer.residueBytes, 'the index residue walked into the figure this reading counts off the log').toBe(0);
      expect(answer.log, 'a directory holding a log answered that it held none').toBe('present');
      expect(Buffer.from(seen.head).toString('hex'), 'the head recomputed from bytes disagrees with the copy itself').toBe(
        answer.head,
      );
      expect(await readFile(join(dir, RECEIPT_STORE_FILE)), 'the log behind a refused index came back changed').toEqual(log);
    },
  );

  it(
    'an index whose header still names this log is stated, and is still declined for every figure',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The arm the folded sentence used to share with two others: a directory read where its writer left
      // it, holding an index that a reader of entries does believe. The inspection says the file is there,
      // says which log its own header speaks for, and takes no figure out of it, which is what the copy of
      // the same log with no index beside it answers the same way as this one.
      const { dir, index, number } = await heldIndexDir();
      const bare = await copyOf(dir);
      const before = await listing(dir);
      const believed = await readReceiptStoreCheckpoint(dir);

      const reader = await inspected(dir);
      const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
      const record = watched();

      const elsewhere = await inspected(bare);
      const carried = await driveMembers(elsewhere, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
      const carriedRecord = watched();

      expectNoWrites(record, dir, 'the log');
      expectNoWrites(carriedRecord, bare, 'the log');
      expect(
        await fileNumber(join(bare, RECEIPT_STORE_FILE)),
        'the logless copy sits under the number the index names, so the comparison below is one the reader makes',
      ).not.toBe(number);
      expect(believed.present, 'no reader believes this index, so the word below states no declined witness').toBe(
        true,
      );
      expect(seen.inspection.index, 'an index naming the log it sits beside was stated as anything else').toBe(
        'for-this-log',
      );
      expect(
        carried.inspection.index,
        'a directory the listing named no index in answered something other than none',
      ).toBe('absent');
      // Two accounts of one set of log bytes, stated apart from the one member that weighs a file neither
      // of them reads a figure out of.
      expect(carried.inspection.held, 'the held set moved with the index this copy declines').toEqual(
        seen.inspection.held,
      );
      expect(carried.inspection.served, 'the retirement list moved with the index this copy declines').toEqual(
        seen.inspection.served,
      );
      expect(seen.inspection.held.records, 'neither directory holds a record, so the agreement above is vacuous').toBe(
        2,
      );
      expect(carried.inspection.residueBytes, 'the residue moved with the index this copy declines').toBe(
        seen.inspection.residueBytes,
      );
      expect(carried.inspection.head, 'the recomputed head moved with the index this copy declines').toBe(
        seen.inspection.head,
      );
      expect(carried.window, 'the held window moved with the index this copy declines').toEqual(seen.window);
      expect(Buffer.from(seen.head).toString('hex'), 'the head this handle recomputes is not the one it reports').toBe(
        seen.inspection.head,
      );
      expect(await readFile(join(dir, RECEIPT_SIDECAR_FILE)), 'the inspection rewrote the index it declines').toEqual(
        index,
      );
      expect(await listing(dir), 'the reading that named the index moved a byte of the copy').toEqual(before);
    },
  );

  it(
    'an index carried to a log that answers under another number is named and believed',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The arm the volume's number used to decide on its own. The log's bytes and the index's bytes crossed
      // to the copy whole, the index arrived under the very name a reader asks for, and only the number the
      // volume carries for the log moved, which is an allocator's answer about a file rather than a fact
      // about a chain. So the witness is there, it is believed, and the naming term is still stated: this
      // case holds both halves at once, the word that says which file the header names, and the figures
      // that say none of them were read out of it.
      const { dir, index, number } = await heldIndexDir();
      const carriedDir = await carriedBeside(dir);
      const before = await listing(carriedDir);
      const carriedNumber = await fileNumber(join(carriedDir, RECEIPT_STORE_FILE));
      expect(
        carriedNumber,
        'the copy left the log under the number the source held, so this case moved no term at all',
      ).not.toBe(number);
      const crossed = await readFile(join(carriedDir, RECEIPT_SIDECAR_FILE));
      expect(digestOf(crossed), 'the copy carries index bytes other than the ones the writer left').toBe(
        digestOf(index),
      );

      const checkpoint = await readReceiptStoreCheckpoint(carriedDir);
      const reader = await inspected(carriedDir);
      const seen = await driveMembers(reader, ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
      const record = watched();

      const logless = await copyOf(dir);
      const apart = await driveMembers(
        await inspected(logless),
        ['rcpt_01', 'rcpt_02'],
        STAMP - 1,
        STAMP + 600,
      );

      expectNoWrites(record, carriedDir, 'the log');
      expect(
        checkpoint.present,
        'the copy carries the chain the index binds to, so the door that weighs a witness believes it',
      ).toBe(true);
      expect(seen.inspection.index, 'a carried index was answered as no index at all').toBe('for-another-file');
      expect(seen.inspection.log, 'the copy holds a log and this word says it does not').toBe('present');
      expect(seen.inspection.held, 'the carried witness was read for a figure').toEqual(apart.inspection.held);
      expect(seen.inspection.head, 'the carried witness was read for the head').toBe(apart.inspection.head);
      expect(
        apart.inspection.index,
        'the copy with no index beside it answered the same word as the one that carried one',
      ).toBe('absent');
      expect(
        seen.inspection.index,
        'the two copies differ in nothing, so the member above states no fact an operator could act on',
      ).not.toBe(apart.inspection.index);
      expect(await readFile(join(carriedDir, RECEIPT_SIDECAR_FILE)), 'the reading cut the index it declined').toEqual(
        crossed,
      );
      expect(await listing(carriedDir), 'the reading that named the index moved a byte of the copy').toEqual(before);
    },
  );

  it(
    'no index file beside the copy is the one witness that states absence',
    { timeout: CASE_TIMEOUT },
    async () => {
      // One word carried by one observation, exactly as `log` states its own absence: the directory answered
      // a listing of itself and named no such entry. A store that ran with the index declined, a transfer
      // that lost the second file, and a directory that holds no log at all are three ways to arrive at a
      // listing that names none, and each of them says none rather than hedging about bytes nobody met.
      const declined = await emptyDir();
      const store = await openFileReceiptStore({ dir: declined, sidecarIndex: false });
      await store.put('rcpt_01', RECEIPT, STAMP);
      await store.put('rcpt_02', OTHER_RECEIPT, STAMP + 60);
      expect(
        await readdir(declined),
        'a store told to decline the index wrote one anyway, so the arm below states nothing',
      ).toContain(RECEIPT_OWNER_FILE);
      expect(await readdir(declined)).not.toContain(RECEIPT_SIDECAR_FILE);

      const withoutIndex = await driveMembers(
        await inspected(await copyOf(declined)),
        ['rcpt_01', 'rcpt_02'],
        STAMP - 1,
        STAMP + 600,
      );
      const built = await heldIndexDir();
      const lost = await driveMembers(
        await inspected(await copyOf(built.dir)),
        ['rcpt_01', 'rcpt_02'],
        STAMP - 1,
        STAMP + 600,
      );
      const nothing = await driveMembers(await inspected(await emptyDir()), ['rcpt_none'], 0, STAMP + 1_000);

      expect(withoutIndex.inspection.index, 'a store that declined its index arrived as a copy holding one').toBe(
        'absent',
      );
      expect(lost.inspection.index, 'a transfer that lost the second file arrived as a copy holding one').toBe(
        'absent',
      );
      expect(nothing.inspection.index, 'a directory holding no log at all answered a witness beside it').toBe(
        'absent',
      );
      expect(withoutIndex.inspection.log, 'the copy that holds a log says it holds none').toBe('present');
      expect(nothing.inspection.log, 'the directory that holds no log says it holds one').toBe('absent');
      expect(withoutIndex.inspection.held.records, 'the absent answers were reached with no records to weigh').toBe(2);
    },
  );

  it(
    'an index the listing named and this reading could not meet is refused, not answered as absent',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The rule the log carries for its own file, held to the index: an entry this reading reached no
      // header of is not a witness the copy lacks, and a word about bytes nobody met sends an operator to
      // re-transfer a file that was never the problem. A folder carried under the index's name is the state
      // a volume refuses on one of the two readings, and which one it is comes from the volume rather than
      // from the host this file was written on.
      const volume = await directoryRefusal();
      expect(volume, 'this volume reads a directory as a file, so neither arm is reachable here').not.toBeNull();

      const { dir } = await heldIndexDir();
      await rm(join(dir, RECEIPT_SIDECAR_FILE), { force: true });
      await mkdir(join(dir, RECEIPT_SIDECAR_FILE));
      const before = await listing(dir);

      const refusal = await refusedInspection(dir);
      const record = watched();

      expect(refusal, 'an inspection read a directory as though it were the index').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal named no entry inside the copy').toContain(RECEIPT_SIDECAR_FILE);
      expect(
        message,
        `the refusal did not name the ${volume!.arm} arm this volume forces with ${volume!.code}`,
      ).toContain(refusalSentence(volume!.arm, volume!.code));
      expect(message, 'the refusal carried the directory it was handed').not.toContain(dir);
      expectNoWrites(record, dir, 'the log');
      expect(await listing(dir), 'refusing an index this reading could not meet changed the copy').toEqual(before);
    },
  );

  it(
    'an index bound to a chain this copy never met is refused by name and leaves the copy as it arrived',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The witness this format makes is a statement about content, so a copy can hold an index that is
      // well formed, readable, and sealed against a chain its own bytes do not state. Flipping one byte
      // of the head the header binds to is the whole of the construction: the magic, the version, the
      // kind and both names still parse, and only the claim about which chain sits beneath them belongs
      // to somebody else. An opening meets that and walks the file, which is what a declined index has
      // always cost. An inspection writes nothing and has no walk to fall back to, so it names the two
      // heads rather than folding the disagreement into the word for another file.
      const { dir } = await heldIndexDir();
      const crossed = Buffer.from(await readFile(join(dir, RECEIPT_SIDECAR_FILE)));
      crossed.writeUInt8((crossed.readUInt8(9) ^ 0xff) & 0xff, 9);
      await writeFile(join(dir, RECEIPT_SIDECAR_FILE), crossed);
      const before = await listing(dir);

      const refusal = await refusedInspection(dir);
      const message = String((refusal as Error)?.message ?? '');

      expect(refusal, 'an index sealed against another chain answered with figures').toBeInstanceOf(Error);
      expect((refusal as { code?: string }).code, 'the refusal answered some other code').toBe(
        'STORE_SIDECAR_SEAL_UNMATCHED',
      );
      expect(message, 'the refusal named no witness').toContain(RECEIPT_SIDECAR_FILE);
      expect(message, 'the refusal named no log to weigh the binding against').toContain(RECEIPT_STORE_FILE);
      expect(message, 'the refusal did not state the head the index binds to').toContain(
        crossed.subarray(9, 41).toString('hex'),
      );
      expect(message, 'the refusal did not state the head this reading recomputed').toContain('00'.repeat(32));
      expect(message, 'the refusal carried the directory it was handed').not.toContain(dir);
      expect(await readFile(join(dir, RECEIPT_SIDECAR_FILE)), 'the refusal rewrote the witness it declined').toEqual(
        crossed,
      );
      expect(await listing(dir), 'the reading that refused moved an entry of the copy').toEqual(before);
    },
  );

  it(
    'an index stating a layout version this build does not read is answered as another file',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The word for a header this reading has no layout for. The index arrived here from the store that
      // sealed it, so its binding, its kind and both names are this copy's own, and the one byte moved is
      // the version the header states for the bytes beneath it. An inspection reads a header and no block,
      // so unlike the opening this refusal needs no chain re-computed around it: the answer is the arm
      // word, and the copy is left exactly as it arrived.
      const { dir, index } = await heldIndexDir();
      const sealed = await driveMembers(
        await inspected(dir),
        ['rcpt_01', 'rcpt_02'],
        STAMP - 1,
        STAMP + 600,
      );
      expect(
        sealed.inspection.index,
        'the index this volume sealed does not answer as its own before the version moves',
      ).toBe('for-this-log');
      const listed = await listing(dir);

      const retired = Buffer.from(index);
      retired.writeUInt16BE(2, 4);
      await writeFile(join(dir, RECEIPT_SIDECAR_FILE), retired);
      const seen = await driveMembers(await inspected(dir), ['rcpt_01', 'rcpt_02'], STAMP - 1, STAMP + 600);
      const record = watched();

      expect(
        seen.inspection.index,
        'a version this build reads no layout for was answered as a header it weighed',
      ).toBe('for-another-file');
      expectNoWrites(record, dir, 'the log');
      expect(await readFile(join(dir, RECEIPT_SIDECAR_FILE)), 'the reading rewrote the header it refused').toEqual(
        retired,
      );
      expect(await listing(dir), 'the refused version moved an entry of the copy').toEqual(listed);
    },
  );

  it.runIf(symlinksBind)(
    'an index a listing named and no open can reach is refused at the open',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The other arm of the same refusal, reached by the entry a volume lists and will not open rather than
      // by a directory. A link left standing at the index's name is the shape a restore produces when the
      // file it pointed at went alone, and the reading that met it has seen no header, so it owes the open's
      // own errno and not a word about the copy's contents.
      const { dir } = await heldIndexDir();
      await rm(join(dir, RECEIPT_SIDECAR_FILE), { force: true });
      await symlink('gone-from-this-volume', join(dir, RECEIPT_SIDECAR_FILE));

      const refusal = await refusedInspection(dir);
      const record = watched();

      expect(refusal, 'an inspection answered for an index no open reached').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal named no entry inside the copy').toContain(RECEIPT_SIDECAR_FILE);
      expect(message, 'the refusal did not name the open it was refused at').toContain('refused to open with ENOENT');
      expect(message, 'the refusal carried the directory it was handed').not.toContain(dir);
      expectNoWrites(record, dir, 'the log');
    },
  );

  it.runIf(modeRefusesListings)(
    'an index in a directory that gave up no listing is refused, not answered as absent',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The listing is the whole witness an absence is owed, so a directory that answers no listing cannot
      // be answered with the word that means it named nothing. Mode 111 is the state an operator reaches by
      // restoring a copy with the traversal bit set and the read bit left off: the log opens by name, so the
      // refusal cannot be about bytes this reading could not read, and the listing is what fails.
      const { dir } = await heldIndexDir();
      const was = (await stat(dir)).mode & 0o777;
      await chmod(dir, 0o111);
      let refusal: unknown;
      let record: Watched;
      try {
        refusal = await refusedInspection(dir);
      } finally {
        // The calls are read out before this file restores the mode. The probe
        // watches `chmod` among the calls that can change a volume, so a bit
        // this case set with its own hand would be counted as the reader's.
        record = watched();
        await chmod(dir, was);
      }

      expect(refusal, 'an inspection stated figures for a directory that gave up no listing').toBeInstanceOf(Error);
      const message = (refusal as Error).message;
      expect(message, 'the refusal named no entry inside the copy').toContain(RECEIPT_SIDECAR_FILE);
      expect(message, 'the refusal does not say the listing is what failed').toContain(
        'refused a listing of itself with',
      );
      expect(message, 'the refusal carried the directory it was handed').not.toContain(dir);
      expectNoWrites(record, dir, 'the log');
    },
  );

  it(
    'an index beside no log states that this copy holds no log for it to speak for',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) + CASE_TIMEOUT },
    async () => {
      // The fourth answer, and the one a transfer that lost the log alone arrives at: the index crossed, its
      // header is a well-formed one, and there is no file here whose number it could be weighed against.
      // Saying `for-another-file` here would be a claim about a comparison this reading never made, and an
      // operator told the index names another volume goes looking at the wrong source. The pair below is the
      // proof that the word is not a restatement of a missing log: the same directory holding an index
      // that states no layout this build reads answers the third word instead.
      const built = await heldIndexDir();
      await rm(join(built.dir, RECEIPT_STORE_FILE), { force: true });
      const orphan = await driveMembers(await inspected(built.dir), ['rcpt_01'], STAMP - 1, STAMP + 600);
      const orphanRecord = watched();

      const junk = await heldIndexDir();
      await rm(join(junk.dir, RECEIPT_STORE_FILE), { force: true });
      await writeFile(
        join(junk.dir, RECEIPT_SIDECAR_FILE),
        Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256)),
      );
      const malformed = await driveMembers(await inspected(junk.dir), ['rcpt_01'], STAMP - 1, STAMP + 600);
      const malformedRecord = watched();

      expect(orphan.inspection.log, 'the fixture left a log standing beside the index').toBe('absent');
      expect(
        orphan.inspection.index,
        'an index beside no log was answered as a header this reading had weighed against a file',
      ).toBe('beside-no-log');
      expect(orphan.inspection.held.records, 'a copy with no log holds records').toBe(0);
      expect(
        listingsOf(orphanRecord),
        'the log and the index of one copy were answered from two listings of one directory',
      ).toEqual([`readdir(${built.dir})`]);
      expect(malformed.inspection.log, 'the second fixture left a log standing too').toBe('absent');
      expect(
        malformed.inspection.index,
        'a header that states no layout this build reads is a refusal of the header, not of the missing log',
      ).toBe('for-another-file');
      expect(listingsOf(malformedRecord), 'the second copy was listed twice as well').toEqual([
        `readdir(${junk.dir})`,
      ]);
    },
  );

  it('one inspection states one account and hands the same one back', { timeout: CASE_TIMEOUT }, async () => {
    // The interface's own sentence, read off the handle: `openReport()` hands back one frozen value, and so
    // does `inspect()`. A figure a later call could rewrite is a number nobody can quote to an operator,
    // and an editable account is one a caller can change for the next reader.
    const dir = await emptyDir();
    await writeFile(join(dir, RECEIPT_STORE_FILE), (await sealedLog(['rcpt_01', 'rcpt_02'])).log);

    const reader = await inspected(dir);
    const first = await reader.inspect();
    const again = await reader.inspect();
    const report = await reader.openReport();
    const record = watched();

    expectNoWrites(record, dir, 'the log');
    expect(again, 'one inspection answered two different accounts of one reading').toBe(first);
    expect(Object.isFrozen(first), 'the account of a reading is editable by whoever holds it').toBe(true);
    expect(Object.isFrozen(first.held), 'the held block of an account is editable beside the account').toBe(true);
    expect(Object.isFrozen(first.served), 'the retirement list is editable beside the account').toBe(true);
    expect(Object.isFrozen(first.undeterminable), 'the three unreachable names are editable').toBe(true);
    expect(Object.isFrozen(report), 'the account of what the handle did is editable').toBe(true);
    expect(await reader.inspect(), 'a third caller was handed a different account again').toBe(first);
  });

  it('the built entry point hands out the inspector and names its answer', { timeout: CASE_TIMEOUT }, async () => {
    // What a separate program installs is the built barrel, not this checkout's source, so a name that
    // reaches `src` and not `dist` is one nobody outside this repository can call. The annotations are the
    // other half: whoever reads the emitted declarations has to be able to name the interface a copy is
    // handed back under and the shape it answers in, or they restate it and the restatement drifts.
    const dir = await emptyDir();
    await writeFile(join(dir, RECEIPT_STORE_FILE), (await sealedLog(['rcpt_01', 'rcpt_02'])).log);

    const built: typeof import('../dist/index.js') = await import(new URL('../dist/index.js', import.meta.url).href);
    startWatching();
    const inspector: import('../dist/index.js').ReceiptStoreInspector = await built.inspectFileReceiptStore({ dir });
    const answer: import('../dist/index.js').StoreInspection = await inspector.inspect();
    const record = watched();
    const fromSource = await (await inspected(dir)).inspect();

    expectNoWrites(record, dir, 'the log');
    expect(typeof built.inspectFileReceiptStore, 'the built barrel hands out no reader').toBe('function');
    expect(typeof inspector.inspect, 'the built reader answers no inspection').toBe('function');
    expect(Object.keys(answer).sort(), 'the shipped answer does not carry the members this seam states').toEqual(
      [...ANSWER_FIELDS].sort(),
    );
    expect(answer, 'the built seam and this source answer the same directory differently').toEqual(fromSource);

    // The other half of the case's own claim, and the half no call on the built module can reach: a type
    // dropped from the barrel is erased before this file runs, so the assertions above stay green and only
    // the emitted declaration knows the name is gone. Whoever installs this package reads that file, so it
    // is read here, and a name missing from it fails this case rather than only the typecheck gate.
    const declarations = await readFile(fileURLToPath(new URL('../dist/index.d.ts', import.meta.url)), 'utf8');
    const handedOut = new Set(exportedNames(declarations));
    expect(
      handedOut.size,
      'the built declaration handed out no names, so the read below proved nothing',
    ).toBeGreaterThan(BARREL_NAMES.length);
    for (const name of BARREL_NAMES) {
      expect(
        handedOut,
        `the built declaration at gateway/dist/index.d.ts hands out no ${name}, so a program that installs ` +
          'this package cannot name what this seam hands it',
      ).toContain(name);
    }
  });
});

/**
 * The one member of an inspection that goes back to the file after the reading which stated its figures:
 * the record asked for by name. A copy an operator is moving is the state this is for, and the refusal
 * names which of the two facts the reader lost, rather than leaving a caller to read a bare ENOENT as an
 * answer about the records.
 */
describe('the log an inspection goes back to', () => {
  it(
    'refuses a record whose file left after the reading stated its figures, and keeps the figures',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      await writeFile(join(dir, RECEIPT_STORE_FILE), (await sealedLog(['rcpt_01', 'rcpt_02'])).log);

      const reader = await inspected(dir);
      expect(Array.from((await reader.get('rcpt_01'))!), 'the record is there to ask for').toEqual(Array.from(RECEIPT));
      const stated = await reader.inspect();
      expectNoWrites(watched(), dir, 'the log');

      // The log goes between one question and the next: a restore over the directory, an archive that
      // unlinks what it took, or a copy mounted out. The reading holds no claim on the volume, so nothing
      // here is refusing a claim it made.
      await rm(join(dir, RECEIPT_STORE_FILE), { force: true });
      const caught: unknown = await reader.get('rcpt_02').then(() => null, (error: unknown) => error);
      expect(caught, 'a record of a log that is gone is refused, not answered with nothing').toBeInstanceOf(StoreError);
      const refusal = caught as StoreError;
      expect(refusal.code, 'the code the row names').toBe('STORE_LOG_UNREACHED');
      expect(refusal.message, 'the sentence says what the reading was going back to do').toContain('to read record rcpt_02');

      // The figures that reading already stated stand, because they were folded off bytes it held rather
      // than inferred from the path it later went back to: this refusal is about a reach, not a record.
      expect(stated.log, 'the account of the reading says what that reading met').toBe('present');
      expect(stated.held.records, 'and it still counts the records that reading held').toBe(2);
      expect((await reader.window()).count, 'the window the same reader states is unchanged').toBe(2);

      // Asked again, the reader answers the same way: the file being gone is not a fact that wears out, and
      // it does not turn into the answer an absent record earns.
      const again: unknown = await reader.get('rcpt_02').then(() => null, (error: unknown) => error);
      expect(again, 'the second ask refuses as the first did').toBeInstanceOf(StoreError);
      expect((again as StoreError).code).toBe('STORE_LOG_UNREACHED');
    },
  );
});
