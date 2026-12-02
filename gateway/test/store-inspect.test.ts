import { afterEach, describe, expect, it, vi } from 'vitest';
import { spawn } from 'node:child_process';
import { appendFile, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import type { FileHandle } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { hashRequest, issueReceipt, signingKeyFromSeed, type ReceiptPayloadV1 } from '@ashaveri/receipt';
import {
  HOST_CLOCK_SOURCE,
  inspectFileReceiptStore,
  openFileReceiptStore,
  RECEIPT_OWNER_FILE,
  RECEIPT_OWNER_STALE_FILE,
  RECEIPT_SIDECAR_FILE,
  RECEIPT_STORE_FILE,
  type ReceiptRecordKind,
  type ReceiptStoreReader,
  type StoredReceipt,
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
 * reader that reached it and a reader that never looked leave the same listing. The wrapper below records
 * every call that could move a byte, including a create the volume refuses with `EEXIST` and a write on a
 * handle opened for writing, so reaching a writing primitive is a fact about this case's own record.
 */
const probe = vi.hoisted(() => ({ on: false, calls: [] as string[] }));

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
  const WRITE_FUNCTIONS = new Set([
    'appendFile',
    'chmod',
    'chown',
    'copyFile',
    'lutimes',
    'mkdir',
    'rename',
    'rmdir',
    'rm',
    'symlink',
    'truncate',
    'unlink',
    'utimes',
    'writeFile',
  ]);
  const note = (call: string): void => {
    if (probe.on) {
      probe.calls.push(call);
    }
  };
  const readFile = (async (path: Parameters<typeof actual.readFile>[0], options?: unknown) => {
    note('readFile');
    return actual.readFile(path, options as never);
  }) as typeof actual.readFile;
  /** A handle that reports each write it is asked for and passes every read straight through. */
  function watching(handle: FileHandle): FileHandle {
    return new Proxy(handle, {
      get(target, property, receiver) {
        const value = Reflect.get(target, property, receiver);
        if (typeof value !== 'function') {
          return value;
        }
        if (WRITE_HANDLE_METHODS.has(String(property))) {
          return (...args: unknown[]) => {
            note(`handle.${String(property)}`);
            return (value as (...inner: unknown[]) => unknown).apply(target, args);
          };
        }
        return value.bind(target);
      },
    });
  }
  const open = (async (path: Parameters<typeof actual.open>[0], flags?: string | number, mode?: string | number) => {
    note(`open(${String(flags ?? 'r')})`);
    return watching(await actual.open(path, flags, mode));
  }) as typeof actual.open;
  const wrapped = { ...actual, open, readFile } as typeof actual & Record<string, unknown>;
  for (const name of WRITE_FUNCTIONS) {
    const original = wrapped[name] as (...args: unknown[]) => unknown;
    wrapped[name] = (...args: unknown[]) => {
      note(name);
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
const STAMP = 1_780_000_000;

function issuedReceipt(iat: number): Uint8Array {
  const digest = hashRequest(Buffer.from(`store-inspect:${String(iat)}`));
  const payload: ReceiptPayloadV1 = {
    v: 1, iss: 'inspect-fixture', ins: 'copy-under-test', epk: 0, iat,
    nce: new Uint8Array(16), req: digest, res: digest, mdl: 'inspect-model', wts: digest,
    meas: { tee: 'software', m: digest },
    att: { d: digest, ts: iat, url: 'mock://inspect-fixture' }, tok: { p: 1, c: 1 },
    mk: { sch: 'none', d: hashRequest(new Uint8Array()) },
    sd: { name: STAMPING_SOURCE, uncertaintySeconds: 3 },
    cva: {
      collateral: { presence: 'not-taken-in', reason: 'synthetic fixture' },
      validity: { presence: 'not-taken-in', reason: 'synthetic fixture' },
    },
    itm: [{ t: iat, d: digest }],
  };
  return issueReceipt(payload, fixtureKey);
}

const RECEIPT = issuedReceipt(STAMP);
const OTHER_RECEIPT = issuedReceipt(STAMP + 60);
/** Bytes that chain, seal and serve, yet are no receipt this build's decoder admits. */
const UNDECODABLE = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256));
/** Two durable appends and one child are the cost of these cases; none of them is a deadline. */
const CASE_TIMEOUT = 15_000;
const PROBE_DEADLINE_MS = 8_000;
/** The unfinished record appended to a sealed log, long enough to carry a frame header and no body. */
const TAIL_BYTES = 30;

let created: string[] = [];
let children: ReturnType<typeof spawn>[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-inspect-'));
  created.push(dir);
  return dir;
}

/**
 * What an inspection is held to: no call that could move a byte. `open(r)` and `readFile` are the only
 * readings this reader has a use for, since a handle opened to read cannot write.
 *
 * The count is checked first on purpose. A recorder that was never reached by the module under test would
 * report no attempts and answer a clean case, so silence here is only evidence when the same run shows the
 * reads the inspection made.
 */
function writeAttempts(): string[] {
  if (probe.calls.length === 0) {
    throw new Error('the write recorder saw no call at all, so its silence is not evidence that none wrote');
  }
  return probe.calls.filter((call) => call !== 'open(r)' && call !== 'readFile');
}

/** The directory as an operator sees it: one entry per file, with the length that entry holds. */
async function listing(dir: string): Promise<string[]> {
  const names = (await readdir(dir)).sort();
  return Promise.all(names.map(async (name) => `${name}=${String((await stat(join(dir, name))).size)}`));
}

/** Runs one inspection with the write recorder switched on for exactly its own calls. */
async function inspected(dir: string, receiptKind?: ReceiptRecordKind): Promise<ReceiptStoreReader> {
  probe.calls = [];
  probe.on = true;
  try {
    return await inspectFileReceiptStore(receiptKind === undefined ? { dir } : { dir, receiptKind });
  } finally {
    probe.on = false;
  }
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
  probe.calls = [];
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

    expect(writeAttempts(), `the inspection asked for: ${probe.calls.join(', ')}`).toEqual([]);
    expect(await listing(dir), 'an inspection leaves an empty directory empty').toEqual(before);
    expect(await readdir(dir), 'no receipts.log was created').toEqual([]);

    // A missing log is answered with an empty log's figures, and none of them is a length this reader
    // invented: it found no bytes and reports no bytes.
    expect(await reader.window()).toEqual({ from: 0, to: 0, count: 0 });
    expect(await reader.get('rcpt_absent')).toBeNull();
    const head = await reader.head();
    expect(Array.from(head)).toEqual(Array.from(new Uint8Array(32)));
    const chain = await reader.chainState();
    expect(Array.from(chain.anchor)).toEqual(Array.from(new Uint8Array(32)));
    expect(chain.retired).toEqual({ byAge: 0, byCount: 0, trims: [] });
    const walked: string[] = [];
    for await (const one of reader.range(0, STAMP + 1_000)) {
      walked.push(one.id);
    }
    expect(walked).toEqual([]);
    expect(await reader.openReport()).toEqual({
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
    const missingAttempts = writeAttempts();
    const missingReport = await missing.openReport();
    const missingWindow = await missing.window();

    const empty = await inspected(bare);
    const emptyAttempts = writeAttempts();
    const emptyReport = await empty.openReport();
    const emptyWindow = await empty.window();

    expect(missingAttempts, 'the inspection of an absent log asked to write').toEqual([]);
    expect(emptyAttempts, 'the inspection of an empty log asked to write').toEqual([]);
    expect(missingWindow, 'a log that is not there holds nothing').toEqual({ from: 0, to: 0, count: 0 });
    expect(missingReport, 'a log that is not there moved no bytes and took no claim').toEqual({
      bytesBefore: 0,
      bytesAfter: 0,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(emptyWindow, 'a log that is there and empty holds nothing').toEqual({ from: 0, to: 0, count: 0 });
    expect(emptyReport, 'a log that is there and empty moved no bytes and took no claim').toEqual({
      bytesBefore: 0,
      bytesAfter: 0,
      partialTailBytes: 0,
      claim: 'not-taken',
    });
    expect(missingReport, 'the absent log is answered as the empty one, not apart from it').toEqual(emptyReport);
    expect(missingWindow, 'the absent log answers the window the empty one answers').toEqual(emptyWindow);
    expect(await readdir(absent), 'answering a directory that holds nothing created a file').toEqual([]);
    expect(await readdir(bare), 'answering an empty log left the log and no claim beside it').toEqual([
      RECEIPT_STORE_FILE,
    ]);
  });

  it('an inspect takes no claim', { timeout: CASE_TIMEOUT }, async () => {
    // Real record bytes, sealed by an opening that has nothing to do with the directories below.
    const source = await emptyDir();
    await tornTailDir(source);
    const log = await readFile(join(source, RECEIPT_STORE_FILE));

    // A directory no process holds, which is where a claim helper writes twice: the create, and the bytes
    // that follow it.
    const unheld = await emptyDir();
    await writeFile(join(unheld, RECEIPT_STORE_FILE), log);
    const unheldBefore = await listing(unheld);

    const first = await inspected(unheld);

    expect(writeAttempts(), `the inspection asked for: ${probe.calls.join(', ')}`).toEqual([]);
    expect(
      await readdir(unheld),
      'a directory no one holds is still unheld after an inspection of it',
    ).toEqual([RECEIPT_STORE_FILE]);
    expect(await readFile(join(unheld, RECEIPT_STORE_FILE)), 'the log kept its bytes').toEqual(log);
    expect((await first.openReport()).claim, 'an inspection reports the claim it did not take').toBe('not-taken');
    expect(Array.from((await first.get('rcpt_01'))!)).toEqual(Array.from(RECEIPT));
    expect(await listing(unheld), 'answering a question about the log claimed the directory instead').toEqual(unheldBefore);

    // Then the case a listing cannot answer: the claim already names this process, so a reader that
    // reached the claim helper is answered `already-held` and moves no byte at all. Only the record of
    // what it opened the claim file as tells the two readers apart.
    const held = await emptyDir();
    await writeFile(join(held, RECEIPT_STORE_FILE), log);
    await writeFile(join(held, RECEIPT_OWNER_FILE), claimText(process.pid));
    const heldBefore = await listing(held);
    const claimBefore = await readFile(join(held, RECEIPT_OWNER_FILE), 'utf8');

    const second = await inspected(held);

    expect(writeAttempts(), `the inspection reached a writing primitive: ${probe.calls.join(', ')}`).toEqual([]);
    expect(
      await readdir(held),
      `the takeover wrote ${RECEIPT_OWNER_STALE_FILE}`,
    ).toEqual(heldBefore.map((entry) => entry.split('=')[0]!));
    expect(await readFile(join(held, RECEIPT_OWNER_FILE), 'utf8'), 'the holder was left named as it was').toBe(claimBefore);
    expect((await second.openReport()).claim).toBe('not-taken');
    expect(Array.from((await second.get('rcpt_02'))!)).toEqual(Array.from(OTHER_RECEIPT));
  });

  it('an inspect leaves a partial tail in the file', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await emptyDir();
    const { file, bytes, length } = await tornTailDir(dir);
    const before = await listing(dir);
    const indexBefore = await readFile(join(dir, RECEIPT_SIDECAR_FILE)).catch(() => null);

    const reader = await inspected(dir);

    expect(writeAttempts(), `the inspection asked for: ${probe.calls.join(', ')}`).toEqual([]);
    expect(await readFile(file), 'the unfinished record is where the interrupted append left it').toEqual(bytes);
    expect((await stat(file)).size, 'no byte was cut from the end').toBe(length);
    expect(await listing(dir), 'the directory holds exactly the files it held before').toEqual(before);
    expect(
      await readFile(join(dir, RECEIPT_SIDECAR_FILE)).catch(() => null),
      'an inspection that declines the index does not rewrite it either',
    ).toEqual(indexBefore);

    // The account of a reader that cannot cut: the length it found is the length it left, and a tail it
    // read past and left in place is not a tail it moved.
    expect(await reader.openReport()).toEqual({
      bytesBefore: length,
      bytesAfter: length,
      partialTailBytes: 0,
      claim: 'not-taken',
    });

    // The sealed records are still answered, and the torn one is neither served nor counted.
    expect(await reader.window()).toEqual({ from: STAMP, to: STAMP + 60, count: 2 });
    expect(Array.from((await reader.get('rcpt_02'))!)).toEqual(Array.from(OTHER_RECEIPT));
    const walked: string[] = [];
    for await (const one of reader.range(STAMP - 1, STAMP + 600)) {
      walked.push(one.id);
    }
    expect(walked, 'the walk stops where the bytes stop being whole').toEqual(['rcpt_01', 'rcpt_02']);
    expect(await readFile(file), 'reading the records left the tail behind').toEqual(bytes);
  });

  it('a copy\'s record states the clock that stamped it', { timeout: CASE_TIMEOUT }, async () => {
    // A store opened on a source this process does not read, holding one record whose signed payload
    // discloses that source. The copy travelled without the deployment's configuration, so the only
    // place the stamping source still lives is the record's own disclosure, and that is the name the
    // walk owes beside it: the machine reading the copy has its own clock and no say in this record's.
    const source = await emptyDir();
    const store = await openFileReceiptStore({
      dir: source,
      retention: { time: { name: STAMPING_SOURCE, uncertaintySeconds: 3, nowSeconds: () => STAMP } },
    });
    await store.put('rcpt_stratum', RECEIPT, STAMP);
    const log = await readFile(join(source, RECEIPT_STORE_FILE));
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), log);

    const reader = await inspected(copy);
    const walked: StoredReceipt[] = [];
    for await (const one of reader.range(STAMP - 10, STAMP + 10)) {
      walked.push(one);
    }

    expect(walked.map((one) => one.id), 'the copy serves its one record').toEqual(['rcpt_stratum']);
    expect(writeAttempts(), `the inspection asked for: ${probe.calls.join(', ')}`).toEqual([]);
    const claim = walked[0]!.claim;
    expect(claim.stamped.name, 'the name is the one the record states, not the reader\'s own clock').toBe(STAMPING_SOURCE);
    expect(claim.stamped.name, 'the reading machine is not the stamping source').not.toBe(HOST_CLOCK_SOURCE.name);
    expect(claim.state, 'an inspection weighs no edge against a source it cannot reach').toBe('bound-unknown');
    expect(claim.stamped.uncertaintySeconds, 'the payload\'s bound is the source\'s claim there, not this walk\'s').toBeNull();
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
    const walked: string[] = [];
    let refusal: unknown = null;
    try {
      for await (const one of reader.range(STAMP - 10, STAMP + 10)) {
        walked.push(one.id);
      }
    } catch (error) {
      refusal = error;
    }

    expect(walked, 'the record proved before the unreadable one is still handed over').toEqual(['rcpt_read']);
    expect(refusal, 'a record that cannot state its source is served with a borrowed one').toBeInstanceOf(Error);
    expect((refusal as Error).message, 'the refusal names the record an operator has to go and read').toContain('rcpt_blind');
    expect(Array.from((await reader.get('rcpt_blind'))!), 'the unreadable record keeps its own bytes').toEqual(Array.from(UNDECODABLE));
    expect(await reader.window(), 'the held set is what the scan found, unreadable or not').toEqual({
      from: STAMP,
      to: STAMP + 1,
      count: 2,
    });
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

      let answer: unknown;
      probe.calls = [];
      probe.on = true;
      try {
        await inspectFileReceiptStore({ dir });
      } catch (error) {
        answer = error;
      } finally {
        probe.on = false;
      }

      expect(answer, 'the inspection served a directory another process is appending to').toBeInstanceOf(Error);
      expect((answer as { code?: string }).code, 'a live holder is refused by the code that names one').toBe(
        'STORE_DIRECTORY_OWNED',
      );
      const message = (answer as { message?: string }).message ?? '';
      expect(message, 'a refusal that names no file leaves nothing to act on').toContain(RECEIPT_OWNER_FILE);
      expect(message, 'the holder is named by its process id').toContain(`process ${String(pid)}`);
      expect(message, 'a process id is a fact about one machine, so the refusal says which').toContain(hostname());

      expect(writeAttempts(), `the refused inspection asked for: ${probe.calls.join(', ')}`).toEqual([]);
      expect(await listing(dir), 'a refusal is the inspector stopping, not the holder being stopped').toEqual(before);
      expect(await readFile(join(dir, RECEIPT_STORE_FILE)), 'the log kept its bytes').toEqual(log);
    },
  );
});
