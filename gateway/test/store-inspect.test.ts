import { afterEach, describe, expect, it, vi } from 'vitest';
import { spawn, spawnSync } from 'node:child_process';
import { appendFile, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  decodeReceipt,
  hashRequest,
  issueReceipt,
  signingKeyFromSeed,
  type ReceiptPayloadV1,
} from '@ashaveri/receipt';
import {
  HOST_CLOCK_SOURCE,
  inspectFileReceiptStore,
  openFileReceiptStore,
  RECEIPT_OWNER_FILE,
  RECEIPT_OWNER_STALE_FILE,
  RECEIPT_SIDECAR_FILE,
  RECEIPT_STORE_FILE,
  type ChainState,
  type ReceiptRecordKind,
  type ReceiptStoreReader,
  type RetainedWindow,
  type StoredReceipt,
  type StoreOpenReport,
} from '../src/store.js';
import { noteSpawn, spawnCeilingForCalls } from './support/spawn-budget.js';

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
   * would be blind to exactly the call its own helpers make.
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
  const wrapped = { ...actual, open, readFile } as typeof actual & Record<string, unknown>;
  for (const name of WRITE_FUNCTIONS) {
    const original = wrapped[name] as (...args: unknown[]) => unknown;
    wrapped[name] = (...args: unknown[]) => {
      noteWrite(`${name}(${target(args[0])})`);
      return original(...args);
    };
  }
  return wrapped;
});

/**
 * One synthetic issuer, and the receipts it signs. Every record these cases carry is a document this
 * build's decoder reads, because a walk over a copy states each record's own disclosure and reads it
 * off the payload; bytes no decoder admits are their own case below, not an accident of the fixture.
 * The disclosure names a source that is not this machine's clock, which is the pair a carried copy
 * has to keep apart: the stamping source travelled inside the record, the reading machine is here.
 */
const fixtureKey = signingKeyFromSeed(hashRequest(Buffer.from('store-inspect:fixture')));
const STAMPING_SOURCE = 'stratum clock';
/** The second clock a mixed log discloses, so one record's name cannot stand in for the other's. */
const OTHER_STAMPING_SOURCE = 'harbour clock';
const STAMP = 1_780_000_000;
/** The bound the fixture's payloads disclose, wide enough that weighing it would move an edge verdict. */
const DISCLOSED_BOUND = 3;
/** The other record's disclosed bound, so a carried one is a number the record never stated. */
const OTHER_DISCLOSED_BOUND = 7;

function issuedUnder(iat: number, name: string, uncertaintySeconds: number): Uint8Array {
  const digest = hashRequest(Buffer.from(`store-inspect:${String(iat)}`));
  const payload: ReceiptPayloadV1 = {
    v: 1, iss: 'inspect-fixture', ins: 'copy-under-test', epk: 0, iat,
    nce: new Uint8Array(16), req: digest, res: digest, mdl: 'inspect-model', wts: digest,
    meas: { tee: 'software', m: digest },
    att: { d: digest, ts: iat, url: 'mock://inspect-fixture' }, tok: { p: 1, c: 1 },
    mk: { sch: 'none', d: hashRequest(new Uint8Array()) },
    sd: { name, uncertaintySeconds },
    cva: {
      collateral: { presence: 'not-taken-in', reason: 'synthetic fixture' },
      validity: { presence: 'not-taken-in', reason: 'synthetic fixture' },
    },
    itm: [{ t: iat, d: digest }],
  };
  return issueReceipt(payload, fixtureKey);
}

function issuedReceipt(iat: number): Uint8Array {
  return issuedUnder(iat, STAMPING_SOURCE, DISCLOSED_BOUND);
}

const RECEIPT = issuedReceipt(STAMP);
const OTHER_RECEIPT = issuedReceipt(STAMP + 60);
/** Bytes that chain, seal and serve, yet are no receipt this build's decoder admits. */
const UNDECODABLE = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256));
/**
 * What this build's decoder says about those bytes, in its own sentence rather than this file's.
 *
 * The refusal an inspection raises on an unreadable record is expected to carry it, which is a claim
 * about the walk's message and not about the decoder's, so the expectation is taken from the decoder and
 * compared against what the walk said. A refusal that named the record and dropped the reason is the
 * shape no case in this file could yet see.
 */
const DECODER_REFUSAL = (() => {
  try {
    decodeReceipt(UNDECODABLE);
    return null;
  } catch (error) {
    return (error as Error).message;
  }
})();
/** Two durable appends and one child are the cost of these cases; none of them is a deadline. */
const CASE_TIMEOUT = 15_000;
const PROBE_DEADLINE_MS = 8_000;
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
 * case answers empty and a dirty one fills in call by call, file by file. `open(r, ...)` and
 * `readFile(...)` are the only readings this reader has a use for, since a handle opened to read cannot
 * write, so `reads` is what makes an empty `writes` mean anything: a recorder holding none of the readings
 * this inspection owes has watched nothing.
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
async function inspected(dir: string, receiptKind?: ReceiptRecordKind): Promise<ReceiptStoreReader> {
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
  readonly report: StoreOpenReport;
}

/**
 * One call to every member of the reader, made while the watch is open.
 *
 * An interface is non-writing member by member or not at all. A case that stops at the construction has
 * proved the entry point and nothing else: `get` and `range` read the file again after it, and `window`,
 * `head`, `chainState` and `openReport` answer from what that reading left, so any of the six could ask
 * for a byte to be moved and only this walk would show it. A refused walk keeps its error in `refusal`
 * rather than losing the other five answers with it.
 */
async function driveMembers(
  reader: ReceiptStoreReader,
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
  try {
    for await (const one of reader.range(from, to)) {
      walked.push(one);
    }
  } catch (error) {
    refusal = error;
  }
  const report = await reader.openReport();
  return { got, window, head, chain, walked, refusal, report };
}

/** The directory as an operator sees it: one entry per file, with the length that entry holds. */
async function listing(dir: string): Promise<string[]> {
  const names = (await readdir(dir)).sort();
  return Promise.all(names.map(async (name) => `${name}=${String((await stat(join(dir, name))).size)}`));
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
    // invented: it found no bytes and reports no bytes. Every one of the six members answered above, so
    // the empty write set covers the reads as well as the opening.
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

    // The account is one measurement of one file, held rather than rebuilt: two callers of one inspection
    // are told the same thing, and nobody holding it can edit an account of what a reading did. A fresh
    // literal per question answers both figures the same and leaves that decision unrecorded.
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
    const early = issuedUnder(STAMP, STAMPING_SOURCE, DISCLOSED_BOUND);
    const late = issuedUnder(STAMP + 60, OTHER_STAMPING_SOURCE, OTHER_DISCLOSED_BOUND);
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
    expect(seen.walked.map((one) => one.id)).toEqual(['rcpt_first', 'rcpt_second']);
    const ownSource = new Map([
      ['rcpt_first', STAMPING_SOURCE],
      ['rcpt_second', OTHER_STAMPING_SOURCE],
    ]);
    expect(seen.walked.length, 'a walk that served neither record states nothing to check').toBeGreaterThan(0);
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
    // answers zeros as of one that recomputed the chain. The expectation here comes from the other path —
    // the opening that wrote these bytes, still holding its index and its claim — and the reader is held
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

  it('a copy hands a bound it named the way a store does', { timeout: CASE_TIMEOUT }, async () => {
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
    expect(every.every((one) => one.claim.state === 'bound-unknown'), 'a walk weighed an edge it was not given').toBe(
      true,
    );
  });

  it('an unreadable record stops the walk naming it', { timeout: CASE_TIMEOUT }, async () => {
    // A log holding bytes this build's decoder refuses: the record before it is still handed over with
    // its own disclosure, the unreadable one refuses by name where the walk reaches it, and the
    // inspection itself stands, because the bytes of every record remain reachable one at a time and
    // the held set was settled by the scan rather than by any decode.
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
    expect(seen.walked.map((one) => one.id), 'the record proved before the unreadable one is still handed over').toEqual(
      ['rcpt_read'],
    );
    expect(seen.refusal, 'a record that cannot state its source is served with a borrowed one').toBeInstanceOf(Error);
    expect((seen.refusal as Error).message, 'the refusal names the record an operator has to go and read').toContain(
      'rcpt_blind',
    );
    expect(DECODER_REFUSAL, 'the fixture bytes state no decoder refusal, so there is no reason to carry').not.toBeNull();
    expect(
      (seen.refusal as Error).message,
      'the refusal states that a record is unreadable and never says what the decoder found',
    ).toContain(DECODER_REFUSAL!);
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
    expect(plainSentence, 'the refusal does not say what this reader was asked to read').toContain(
      'this store writes the receipt kind, which states no period',
    );
    expectNoWrites(boundedRecord, boundedDir, 'the claim');
    expect(await listing(boundedDir), 'a kind refusal repaired the file it refused').toEqual(boundedBefore);

    const plainDir = await emptyDir();
    await writeFile(join(plainDir, RECEIPT_STORE_FILE), plain.log);
    const plainBefore = await listing(plainDir);
    const asBounded = await refusedInspection(plainDir, BOUNDED_KIND);
    const plainRecord = watched();

    expect(asBounded, 'an unbounded copy was served to a reader configured for the kind that states a period').toBeInstanceOf(Error);
    expect((asBounded as { code?: string }).code).toBe('STORE_RECEIPT_KIND_MISMATCH');
    const boundedSentence = (asBounded as Error).message;
    expect(boundedSentence, 'the refusal does not name the record it stopped at').toContain('rcpt_01');
    expect(boundedSentence, 'the refusal does not say what this reader was asked to read').toContain(
      `this store writes the bounded kind, stating a ${String(BOUND_SECONDS)} second period ahead of its receipt bytes`,
    );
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
