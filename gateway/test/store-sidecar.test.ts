import { afterEach, describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { appendFile, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  HOST_CLOCK_SOURCE,
  openFileReceiptStore,
  readReceiptStoreCheckpoint,
  RECEIPT_OWNER_FILE,
  RECEIPT_SIDECAR_FILE,
  RECEIPT_STORE_FILE,
  SIDECAR_BLOCK_RECORDS,
  type ReceiptRecordKind,
  type ReceiptRetention,
} from '../src/store.js';
import { fixedClock, receiptStampedBy, storeGoesQuiet } from './helpers.js';

/**
 * The disposable sidecar index a durable receipt store keeps beside `receipts.log`, and the checkpoint
 * inside it.
 *
 * These cases are written as comparisons, because that is the claim: the store file is the authority,
 * so an opening served by the sidecar has to answer what an opening that re-derived the whole file
 * answers. `answer()` makes that one statement per case, returning everything an opening reports, a
 * refusal included, as one string, and the declined opening (which neither reads nor writes a sidecar)
 * is the ground truth. That shape is what the store did before a sidecar existed at all.
 *
 * The sidecar's layout is read here by a second copy of it, the way `store.test.ts` reads the record
 * frames, so a case that corrupts one field cannot be fooled by the writer and the reader agreeing with
 * each other about a byte neither was told to write.
 */

/** The instant every record here is filed at, and the disclosure each one states about its stamp. */
const STAMP = 1_780_000_000;
/**
 * The receipts these fixtures file, sixty seconds apart so a walk can tell them by their bytes.
 *
 * They are signed documents and not a filler pattern because a served range states each record's own
 * stamping source and refuses to state one for bytes no decoder of this build reads, which is what every
 * walk in `answer()` asks the store. The disclosure is the shipped fallback's, since no case here weighs a
 * claim: the cases that do live beside the clock that decides them.
 */
const RECEIPT = receiptStampedBy(HOST_CLOCK_SOURCE, STAMP);
const OTHER_RECEIPT = receiptStampedBy(HOST_CLOCK_SOURCE, STAMP + 60);
/** A receipt of the same framed width as `RECEIPT`, so a replacement file holds equal frames. */
const FOREIGN = receiptStampedBy(HOST_CLOCK_SOURCE, STAMP + 1);
const IDS = ['rcpt_01', 'rcpt_02', 'rcpt_03'];
/** A bounded store's configuration, and the one period every case below states in its records. */
const BOUNDED: ReceiptRecordKind = { kind: 'bounded', boundSeconds: 300 };
/**
 * The two receipt kind bytes, spelled out of the framing rather than imported from the store, the same
 * way this file reads the frame and sidecar layouts from its own second copy of them.
 */
const RECEIPT_RECORD_KIND = 0;
const BOUNDED_RECORD_KIND = 2;
/**
 * Durable appends are what these fixtures are made of and each one fsyncs. The widest case here writes
 * fifteen of them and opens the store three times, measured at 0.4s; the stop is the one
 * `store.test.ts` carries for ten durable appends and an open, which is the same order of volume.
 */
const CASE_TIMEOUT = 15_000;

/**
 * The whole volume of a store that declined its index: the log, and the claim beside it naming the
 * process that holds the directory. Declining the index has never declined the store's own name on the
 * directory, so the two files are what "nothing else was written" means here. Sorted already, because
 * `readdir` answers in no promised order.
 */
const DECLINED_STORE_FILES = [RECEIPT_STORE_FILE, RECEIPT_OWNER_FILE];

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

const hex = (bytes: Uint8Array | undefined): string =>
  bytes === undefined ? 'absent' : Buffer.from(bytes).toString('hex');

/** Splits a store file into whole length-prefixed records, from the frame layout rather than the store. */
function frames(bytes: Buffer): Buffer[] {
  const out: Buffer[] = [];
  let at = 0;
  while (at + 4 <= bytes.length) {
    const length = bytes.readUInt32BE(at);
    out.push(bytes.subarray(at, at + 4 + length));
    at += 4 + length;
  }
  return out;
}

function readFrame(frame: Buffer): {
  kind: number;
  prev: Buffer;
  iat: number;
  id: string;
  payload: Buffer;
  digest: Buffer;
} {
  const idLength = frame.readUInt16BE(45);
  return {
    kind: frame.readUInt8(4),
    prev: frame.subarray(5, 37),
    iat: Number(frame.readBigUInt64BE(37)),
    id: frame.subarray(47, 47 + idLength).toString('utf8'),
    payload: frame.subarray(47 + idLength, frame.length - 32),
    digest: frame.subarray(frame.length - 32),
  };
}

const frameDigest = (frame: Buffer): Buffer => Buffer.from(sha256(frame.subarray(4, frame.length - 32)));

/** The byte a record the sidecar indexes ends at, from the widths the store's own layout states. */
function endOfRecord(start: number, id: string, payloadLen: number): number {
  return start + 4 + 1 + 32 + 8 + 2 + Buffer.byteLength(id) + payloadLen + 32;
}

/** One entry of the sidecar, with the offset in the sidecar file where it starts. */
interface SidecarEntry {
  readonly at: number;
  readonly recordStart: number;
  readonly seq: number;
  readonly iat: number;
  readonly payloadLen: number;
  readonly id: string;
  readonly digest: Buffer;
}

interface Sidecar {
  readonly magic: string;
  readonly version: number;
  /** Which kind of receipt record the entries below the header index. */
  readonly recordKind: number;
  readonly identity: string;
  /** The chain head the sealed run chains from, which is what an opening believes this index for. */
  readonly sealHead: string;
  /** The disclosure pair every record beneath this header states, and null when the header names none. */
  readonly sealed: { readonly name: string; readonly uncertaintySeconds: number | null } | null;
  readonly entries: SidecarEntry[];
}

/** The header widths this file reads the layout at, spelled out of the layout rather than imported. */
const HEAD_BYTES = 4 + 2 + 1 + 2 + 32 + 1 + 4 + 2;
/** The one layout version this build reads, held here as the second copy the rest of the layout is. */
const SIDECAR_LAYOUT_VERSION = 3;
const SEAL_HEAD_AT = 9;
const BOUND_STATE_AT = SEAL_HEAD_AT + 32;
const BOUND_SECONDS_AT = BOUND_STATE_AT + 1;
const SOURCE_LEN_AT = BOUND_SECONDS_AT + 4;

/**
 * `magic:4 || version:u16 || receiptKind:u8 || identityLen:u16 || sealHead:32 || boundState:u8 ||
 * boundSeconds:u32 || sourceNameLen:u16 || identity || sourceName`, then blocks, each one
 * `recordCount:u32 || checkpointBytes:u64` followed by that many entries and a 32 byte check. An entry is
 * `recordStart:u64 || seq:u64 || iat:u64 || payloadLen:u32 || idLen:u16 || id || digest:32`.
 */
function readSidecar(bytes: Buffer): Sidecar {
  const identityLength = bytes.length >= 9 ? bytes.readUInt16BE(7) : 0;
  const sourceLength = bytes.length >= SOURCE_LEN_AT + 2 ? bytes.readUInt16BE(SOURCE_LEN_AT) : 0;
  const boundState = bytes.length >= BOUND_STATE_AT + 1 ? bytes.readUInt8(BOUND_STATE_AT) : 0;
  const header = {
    magic: bytes.subarray(0, 4).toString('utf8'),
    version: bytes.readUInt16BE(4),
    recordKind: bytes.readUInt8(6),
    identity: bytes.subarray(HEAD_BYTES, HEAD_BYTES + identityLength).toString('utf8'),
    sealHead: bytes.subarray(SEAL_HEAD_AT, SEAL_HEAD_AT + 32).toString('hex'),
    sealed:
      sourceLength === 0
        ? null
        : {
            name: bytes
              .subarray(HEAD_BYTES + identityLength, HEAD_BYTES + identityLength + sourceLength)
              .toString('utf8'),
            uncertaintySeconds: boundState === 1 ? bytes.readUInt32BE(BOUND_SECONDS_AT) : null,
          },
  };
  const entries: SidecarEntry[] = [];
  let at = HEAD_BYTES + identityLength + sourceLength;
  while (at + 12 <= bytes.length) {
    const count = bytes.readUInt32BE(at);
    at += 12;
    for (let i = 0; i < count; i++) {
      const start = at;
      const recordStart = Number(bytes.readBigUInt64BE(at));
      const seq = Number(bytes.readBigUInt64BE(at + 8));
      const iat = Number(bytes.readBigUInt64BE(at + 16));
      const payloadLen = bytes.readUInt32BE(at + 24);
      const idLen = bytes.readUInt16BE(at + 28);
      if (at + 30 + idLen + 32 > bytes.length) {
        return { ...header, entries };
      }
      at += 30;
      const id = bytes.subarray(at, at + idLen).toString('utf8');
      at += idLen;
      const digest = bytes.subarray(at, at + 32);
      at += 32;
      entries.push({ at: start, recordStart, seq, iat, payloadLen, id, digest });
    }
    if (at + 32 > bytes.length) {
      return { ...header, entries };
    }
    at += 32;
  }
  return { ...header, entries };
}

/** Where one sidecar entry keeps a given field, so a case can name the byte it means to change. */
function fieldAt(entry: SidecarEntry, field: 'recordStart' | 'seq' | 'iat' | 'payloadLen' | 'id' | 'digest'): number {
  const offsets = { recordStart: 0, seq: 8, iat: 16, payloadLen: 24, id: 30, digest: 30 + Buffer.byteLength(entry.id) };
  return entry.at + offsets[field];
}

let created: string[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-sidecar-'));
  created.push(dir);
  return dir;
}

const storeFile = (dir: string): string => join(dir, RECEIPT_STORE_FILE);
const sidecarFile = (dir: string): string => join(dir, RECEIPT_SIDECAR_FILE);
const sidecarBytes = (dir: string): Promise<Buffer> => readFile(sidecarFile(dir));

/** Flips one byte of a file in place, leaving its length and the volume's answer for it alone. */
async function poison(path: string, at: number): Promise<void> {
  const bytes = await readFile(path);
  bytes[at] = (bytes[at]! + 1) % 256;
  await writeFile(path, bytes);
}

interface Asking {
  /** Open as if no sidecar existed: neither read nor written. */
  readonly declined?: boolean;
  readonly retention?: ReceiptRetention;
  /** Which kind of receipt record the opening writes, and so which kind it reads its file for. */
  readonly receiptKind?: ReceiptRecordKind;
  readonly ids?: readonly string[];
}

/**
 * Everything one opening answers, as one string: the window, the head, the anchor and the retirement
 * history, every receipt a walk over the whole store hands over, and what `get` says of each id named.
 * A refusal is part of the answer rather than an exception out of it, so two openings can be compared on
 * a file one of them objects to. The code is the answer's shape and the message is its content: a
 * refusal that named the right code and the wrong record would be two openings agreeing about nothing,
 * so both are carried.
 */
async function answer(dir: string, asking: Asking = {}): Promise<string> {
  const options = {
    dir,
    ...(asking.declined === true ? { sidecarIndex: false } : {}),
    ...(asking.retention === undefined ? {} : { retention: asking.retention }),
    ...(asking.receiptKind === undefined ? {} : { receiptKind: asking.receiptKind }),
  };
  const opened = await openFileReceiptStore(options).then(
    (store) => ({ store, refused: null as string | null, refusedDetail: null as string | null }),
    (error: unknown) => ({
      store: null,
      refused: String((error as { code?: string }).code),
      refusedDetail: (error as Error).message,
    }),
  );
  if (opened.store === null) return JSON.stringify({ refused: opened.refused, refusedDetail: opened.refusedDetail });

  const store = opened.store;
  const asked: Record<string, string> = {};
  for (const id of asking.ids ?? []) {
    asked[id] = await store.get(id).then(
      (found) => (found === null ? 'absent' : hex(found)),
      (error: unknown) => `refused: ${(error as Error).message}`,
    );
  }
  const walked: { id: string; iat: number; receipt: string }[] = [];
  let walkRefused: string | null = null;
  try {
    for await (const item of store.range(0, 2_000_000_000)) {
      walked.push({ id: item.id, iat: item.iat, receipt: hex(item.receipt) });
    }
  } catch (error) {
    walkRefused = (error as Error).message;
  }
  const state = await store.chainState();
  return JSON.stringify({
    refused: null,
    window: await store.window(),
    head: hex(await store.head()),
    anchor: hex(state.anchor),
    retired: state.retired,
    walked,
    walkRefused,
    asked,
  });
}

/**
 * Writes `ids` receipts a minute apart, and opens the store once more afterwards. The opening is what
 * leaves the index speaking for the whole file: an append's entry waits for a block of them, so a
 * store that has been restarted since it was written is the state a checkpoint is built for.
 */
async function fileWith(
  dir: string,
  ids: readonly string[],
  payload: Uint8Array = RECEIPT,
  declined = false,
  receiptKind?: ReceiptRecordKind,
): Promise<void> {
  const options = {
    dir,
    ...(declined ? { sidecarIndex: false } : {}),
    ...(receiptKind === undefined ? {} : { receiptKind }),
  };
  const store = await openFileReceiptStore(options);
  for (const [i, id] of ids.entries()) {
    await store.put(id, payload, STAMP + i * 60);
  }
  await openFileReceiptStore(options);
}

/** The volume's own answer to which file the store file is, read the way the store reads it. */
async function serial(path: string): Promise<string> {
  const found = await stat(path);
  return `${String(found.dev)}:${String(found.ino)}`;
}

afterEach(async () => {
  const dirs = created;
  created = [];
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('the store file is the only authority', () => {
  it(
    'serves the same store with the sidecar deleted mid-life as with it never written',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      await fileWith(dir, IDS);
      const neverDir = await emptyDir();
      await fileWith(neverDir, IDS, RECEIPT, true);
      const asking = { ids: IDS };
      expect((await readdir(neverDir)).sort()).toEqual(DECLINED_STORE_FILES);

      await rm(sidecarFile(dir));
      expect((await readdir(dir)).sort()).toEqual(DECLINED_STORE_FILES);
      expect(await answer(dir, asking)).toBe(await answer(neverDir, { ...asking, declined: true }));
      // And the walk that answered has left a sidecar behind, which is what makes the next opening cheap.
      expect((await stat(sidecarFile(dir))).size).toBeGreaterThan(0);
    },
  );

  it(
    'states the same retirement arithmetic across two compactions, sidecar or no sidecar',
    { timeout: CASE_TIMEOUT },
    async () => {
      // Ten receipts aged out, four kept, then a restart and one more receipt, which retires and
      // compacts again: the file ends with a run of two trim records and one receipt, so the anchor, the
      // trim history and the served set are all reported from a prefix no reader holds.
      const run = async (dir: string, declined: boolean): Promise<void> => {
        let now = STAMP;
        const retention: ReceiptRetention = { maxAgeSeconds: 1_000, time: fixedClock(() => now) };
        const options = { dir, retention, ...(declined ? { sidecarIndex: false } : {}) };
        const first = await openFileReceiptStore(options);
        for (let i = 0; i < 10; i++) {
          await first.put(`old_${String(i)}`, RECEIPT, now + i);
        }
        now = STAMP + 1_010;
        for (let i = 0; i < 4; i++) {
          await first.put(`new_${String(i)}`, OTHER_RECEIPT, now + i);
        }
        const second = await openFileReceiptStore(options);
        await second.put('only', RECEIPT, now + 1_010);
      };
      const sidecarDir = await emptyDir();
      const walkedDir = await emptyDir();
      await run(sidecarDir, false);
      await run(walkedDir, true);

      expect((await readdir(walkedDir)).sort()).toEqual(DECLINED_STORE_FILES);
      const retention: ReceiptRetention = { maxAgeSeconds: 1_000, time: fixedClock(() => STAMP + 2_020) };
      const asking = { retention, ids: ['old_0', 'new_0', 'only'] };
      expect(await readFile(storeFile(sidecarDir))).toEqual(await readFile(storeFile(walkedDir)));
      expect(await answer(sidecarDir, asking)).toBe(await answer(walkedDir, { ...asking, declined: true }));
    },
  );

  it('writes no index beside the store file when the sidecar is declined', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, RECEIPT, true);
    expect((await readdir(dir)).sort()).toEqual(DECLINED_STORE_FILES);
    // Declining is not a read-only opening: the store still answers, and answers the same.
    const first = await answer(dir, { declined: true, ids: IDS });
    expect(JSON.parse(first).refused).toBeNull();
    expect(await answer(dir, { declined: true, ids: IDS })).toBe(first);
  });

  it(
    'refuses a store whose middle record was removed, sidecar or no sidecar',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      await fileWith(dir, IDS);
      const records = frames(await readFile(storeFile(dir)));
      expect(records).toHaveLength(3);
      // Taking the middle record out shortens the file, which is one of the ways a checkpoint learns it
      // no longer speaks for what is there.
      await writeFile(storeFile(dir), Buffer.concat([records[0]!, records[2]!]));

      const truth = await answer(dir, { declined: true, ids: IDS });
      expect(JSON.parse(truth).refused).toBe('STORE_CHAIN_BROKEN');
      expect(await answer(dir, { ids: IDS })).toBe(truth);
    },
  );

  it(
    'keeps a receipt retention dropped from the served set, so a clock that steps back serves what the walk serves',
    { timeout: CASE_TIMEOUT },
    async () => {
      // Why the index is written from the records the file holds rather than from the served set: a
      // pruned receipt is still bytes in the file until a compaction takes them, and an opening that
      // re-derives the file indexes it again. Forward both openings retire it; back, both serve it.
      // The kept receipts outweigh the retired one, which is the condition a compaction needs before it
      // rewrites the file and makes the retirement permanent in bytes as well as in the served set.
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      await store.put('aged', RECEIPT, STAMP);
      for (let i = 0; i < 3; i++) {
        await store.put(`kept_${String(i)}`, OTHER_RECEIPT, STAMP + 5_000 + i);
      }
      const ids = ['aged', 'kept_0', 'kept_1', 'kept_2'];

      const forward = { retention: { maxAgeSeconds: 1_000, time: fixedClock(() => STAMP + 5_002) }, ids };
      expect(await answer(dir, forward)).toBe(await answer(dir, { ...forward, declined: true }));
      expect(JSON.parse(await answer(dir, forward)).window.count).toBe(3);
      expect(JSON.parse(await answer(dir, forward)).asked.aged).toBe('absent');

      const back = { retention: { maxAgeSeconds: 1_000, time: fixedClock(() => STAMP) }, ids };
      expect(await answer(dir, back)).toBe(await answer(dir, { ...back, declined: true }));
      expect(JSON.parse(await answer(dir, back)).window.count).toBe(4);
      expect(JSON.parse(await answer(dir, back)).asked.aged).toBe(hex(RECEIPT));
    },
  );

  it(
    'hands a bounded store back its receipts whole from an index it believes',
    { timeout: CASE_TIMEOUT },
    async () => {
      // The other half of the one-kind rule. A refusal is one answer a kind declaration gets; this is the
      // answer it gets when the opening goes ahead: every receipt behind the checkpoint is then read from
      // a location the index supplied rather than one a scan derived, and an entry carries a payload's
      // width without carrying a kind, so the four period bytes have to be stepped past off the header's
      // declaration alone. Step that wrong and the store serves a receipt with its own period in front of
      // it, or four bytes short of itself, and the guard that hashes each served frame never notices,
      // because the frame is intact and only the slice taken out of it is not.
      const dir = await emptyDir();
      await fileWith(dir, IDS, RECEIPT, false, BOUNDED);
      const sidecar = readSidecar(await sidecarBytes(dir));
      expect(sidecar.recordKind).toBe(BOUNDED_RECORD_KIND);
      expect(sidecar.entries.map((entry) => entry.id)).toEqual(IDS);
      // The index speaks for every byte of the file, which is what makes the opening below believe it
      // rather than read the records it is answering from.
      const file = await readFile(storeFile(dir));
      const lastEntry = sidecar.entries[sidecar.entries.length - 1]!;
      expect(endOfRecord(lastEntry.recordStart, lastEntry.id, lastEntry.payloadLen)).toBe(file.length);

      const asking = { receiptKind: BOUNDED, ids: IDS };
      const report = JSON.parse(await answer(dir, asking)) as {
        refused: string | null;
        asked: Record<string, string>;
        walked: { id: string; receipt: string }[];
      };
      expect(report.refused).toBeNull();
      for (const id of IDS) expect(report.asked[id], id).toBe(hex(RECEIPT));
      expect(report.walked.map((item) => `${item.id}:${item.receipt}`)).toEqual(
        IDS.map((id) => `${id}:${hex(RECEIPT)}`),
      );
      // And an opening that re-derives every record from the file answers the same, which is the claim
      // this file is written around: the receipts came from the file either way, and only the route to
      // their bytes differed.
      expect(await answer(dir, asking)).toBe(await answer(dir, { ...asking, declined: true }));
    },
  );
});

describe('a sidecar that does not agree with the store file is discarded', () => {
  /** Three receipts, and the sidecar that speaks for the whole of the file holding them. */
  async function prepared(): Promise<string> {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.id)).toEqual(IDS);
    return dir;
  }

  // The two cases below that rewrite a store file in place read a whole replacement rather than a short
  // one, which holds only while `FOREIGN` is framed at `RECEIPT`'s width. A signed record one second away
  // crosses a wider CBOR integer encoding at a stamp nobody chose, so the width is asserted and not assumed.
  it('files its foreign receipt at the width the original one holds', () => {
    expect(FOREIGN.length).toBe(RECEIPT.length);
  });

  /** Every opening of the poisoned directory answers what the walk alone answers. */
  async function agreesWithWalk(dir: string): Promise<void> {
    const truth = await answer(dir, { declined: true, ids: IDS });
    expect(JSON.parse(truth).refused).toBeNull();
    expect(await answer(dir, { ids: IDS })).toBe(truth);
  }

  it('discards one truncated in the middle of an entry, and serves the file', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const bytes = await readFile(sidecarFile(dir));
    await writeFile(sidecarFile(dir), bytes.subarray(0, bytes.length - 20));
    await agreesWithWalk(dir);
  });

  it('discards one that is empty, and serves the file', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    await writeFile(sidecarFile(dir), Buffer.alloc(0));
    await agreesWithWalk(dir);
  });

  it('discards one whose checkpoint claims more bytes than the file holds', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const records = frames(await readFile(storeFile(dir)));
    // The newest receipt is gone and what remains still chains to itself, so the walk has an answer and
    // it is not the answer the checkpoint would have let the opening give.
    await writeFile(storeFile(dir), Buffer.concat([records[0]!, records[1]!]));
    const truth = await answer(dir, { declined: true, ids: IDS });
    expect(JSON.parse(truth).window.count).toBe(2);
    expect(JSON.parse(truth).asked.rcpt_03).toBe('absent');
    expect(await answer(dir, { ids: IDS })).toBe(truth);
  });

  it('discards one whose header was edited, because the first block chains from those bytes', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    // Where this poison lands is the whole of the claim. The fixed header runs to byte 48, so byte 49 is
    // inside the identity field and byte 10, the offset this case used while the header was nine bytes,
    // sits inside the chain head the header states. Neither offset can decline an index for what it names:
    // every byte of the header is inside the digest the first block chains from, so an edit anywhere in it
    // is a broken block before it is anything else. The checkpoint answer below is that break, and the
    // belief an index earns or loses on one header field is the other case's subject, stated apart from it.
    const dir = await prepared();
    const sealed = readSidecar(await sidecarBytes(dir));
    expect(sealed.identity).toBe(await serial(storeFile(dir)));
    await poison(sidecarFile(dir), HEAD_BYTES + 1);
    // The two lines below are the offset's own proof rather than a comment about arithmetic: the field this
    // title names moved, and the field the retired offset sat in did not, so what follows declines on the
    // block that chains from both and on nothing else.
    const edited = readSidecar(await sidecarBytes(dir));
    expect(edited.identity, 'the poison did not land in the identity field').not.toBe(sealed.identity);
    expect(edited.sealHead, 'the poison reached the chain head as well as the name').toBe(sealed.sealHead);
    expect(
      (await readReceiptStoreCheckpoint(dir)).present,
      'an index whose header was edited was believed',
    ).toBe(false);
    await agreesWithWalk(dir);
  });

  it('discards one whose record digest was changed', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const entry = readSidecar(await sidecarBytes(dir)).entries[1]!;
    await poison(sidecarFile(dir), fieldAt(entry, 'digest'));
    await agreesWithWalk(dir);
  });

  it('discards one whose chain position was changed', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const entry = readSidecar(await sidecarBytes(dir)).entries[2]!;
    await poison(sidecarFile(dir), fieldAt(entry, 'seq'));
    await agreesWithWalk(dir);
  });

  it('discards one whose record position was changed', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const entry = readSidecar(await sidecarBytes(dir)).entries[1]!;
    await poison(sidecarFile(dir), fieldAt(entry, 'recordStart'));
    await agreesWithWalk(dir);
  });

  it('discards one whose receipt stamp was changed', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const entry = readSidecar(await sidecarBytes(dir)).entries[0]!;
    await poison(sidecarFile(dir), fieldAt(entry, 'iat'));
    await agreesWithWalk(dir);
  });

  it('discards one whose payload length was changed', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await prepared();
    const entry = readSidecar(await sidecarBytes(dir)).entries[1]!;
    await poison(sidecarFile(dir), fieldAt(entry, 'payloadLen'));
    await agreesWithWalk(dir);
  });

  it('discards one whose id was changed, and serves the receipts the file names', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await prepared();
    const entry = readSidecar(await sidecarBytes(dir)).entries[1]!;
    await poison(sidecarFile(dir), fieldAt(entry, 'id'));
    const truth = await answer(dir, { declined: true, ids: IDS });
    expect(await answer(dir, { ids: IDS })).toBe(truth);
    expect(JSON.parse(await answer(dir, { ids: IDS })).asked[IDS[1]!]).toBe(hex(RECEIPT));
  });

  it('discards a store file rewritten in place, same length and same volume pair, and serves the new receipts', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await prepared();
    const before = await stat(storeFile(dir));
    const other = await emptyDir();
    await fileWith(other, IDS, FOREIGN);
    const foreign = await readFile(storeFile(other));
    expect(foreign.length).toBe(before.size);

    // Through the store's own name rather than beside it, so the volume keeps its answer for which file
    // this is: only the bytes the checkpoint ends on can say the index is stale.
    await writeFile(storeFile(dir), foreign);
    const after = await stat(storeFile(dir));
    expect(`${String(after.dev)}:${String(after.ino)}`).toBe(`${String(before.dev)}:${String(before.ino)}`);
    expect(after.size).toBe(before.size);

    const truth = await answer(dir, { declined: true, ids: IDS });
    expect(JSON.parse(truth).refused).toBeNull();
    expect(JSON.parse(truth).walked.map((item: { id: string }) => item.id)).toEqual(IDS);
    expect(await answer(dir, { ids: IDS })).toBe(truth);
    // Discarding is a walk, and the walk leaves a sidecar for the bytes that answered.
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => hex(entry.digest))).toEqual(
      frames(foreign).map((frame) => hex(frameDigest(frame))),
    );
  });

  it('discards one carried from a different store file, and serves the file it was given', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await prepared();
    const other = await emptyDir();
    await fileWith(other, IDS, FOREIGN);
    await writeFile(sidecarFile(dir), await sidecarBytes(other));
    const truth = await answer(dir, { declined: true, ids: IDS });
    expect(await answer(dir, { ids: IDS })).toBe(truth);
    expect(JSON.parse(truth).walked[0].receipt).toBe(hex(RECEIPT));
  });

  it(
    'writes a fresh sidecar that speaks for the whole file after discarding one',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await prepared();
      await writeFile(sidecarFile(dir), Buffer.alloc(0));
      await answer(dir, { ids: IDS });

      const file = await readFile(storeFile(dir));
      const written = readSidecar(await readFile(sidecarFile(dir)));
      expect(written.magic).toBe('ASRI');
      expect(written.version).toBe(SIDECAR_LAYOUT_VERSION);
      // The header names the kind of receipt record the entries index, because an entry carries a
      // payload's width and not a kind: this one byte is what lets an opening say whether the index
      // below it speaks for the records it is configured to read.
      expect(written.recordKind).toBe(RECEIPT_RECORD_KIND);
      expect(written.identity).toBe(await serial(storeFile(dir)));
      // The head the sealed run chains from, stated in the header so a reading can weigh it against the
      // log's own bytes. A store with no trim record in front of its receipts chains from the empty head,
      // and that is the binding its index states.
      expect(written.sealHead).toBe('00'.repeat(32));
      // The disclosure pair the sealing read off every record beneath this header, in the words the
      // receipts themselves carry it in: these fixtures file `RECEIPT`, which states the shipped source
      // and no measured bound.
      expect(written.sealed).toEqual({ name: HOST_CLOCK_SOURCE.name, uncertaintySeconds: null });
      expect(written.entries).toHaveLength(3);
      expect(endOfRecord(written.entries[2]!.recordStart, IDS[2]!, written.entries[2]!.payloadLen)).toBe(
        file.length,
      );
    },
  );

  it(
    'serves receipts written past the checkpoint a sidecar speaks for',
    { timeout: CASE_TIMEOUT },
    async () => {
      // The state a lost checkpoint leaves behind: the file holds five records and the sidecar was last
      // written when it held three. Only the two past the checkpoint may be read out of the file, and
      // every receipt has to be served either way.
      const dir = await emptyDir();
      await fileWith(dir, IDS);
      const behind = await sidecarBytes(dir);
      const store = await openFileReceiptStore({ dir });
      await store.put('rcpt_04', RECEIPT, STAMP + 180);
      await store.put('rcpt_05', OTHER_RECEIPT, STAMP + 240);
      await writeFile(sidecarFile(dir), behind);

      const asking = { ids: [...IDS, 'rcpt_04', 'rcpt_05'] };
      const truth = await answer(dir, { ...asking, declined: true });
      const served = await answer(dir, asking);
      expect(served).toBe(truth);
      expect(JSON.parse(served).walked.map((item: { id: string }) => item.id)).toEqual([
        ...IDS,
        'rcpt_04',
        'rcpt_05',
      ]);
    },
  );
});

/**
 * What one header field is worth to a reading, stated apart from the block that chains from it.
 *
 * The case above shows why these cases cannot be a byte flip: a header edit left standing declines at the
 * first block's check and never reaches the terms an opening weighs an index on. Each case here restates one
 * header field and recomputes every block check beneath it, so the index stays internally consistent and the
 * answer belongs to that field alone.
 */
describe('an index is believed for the chain it states and not for the file it names', () => {
  /** Three receipts filed by a store that kept its index, which is the state a header binds a run in. */
  async function sealed(): Promise<string> {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.id)).toEqual(IDS);
    return dir;
  }

  /**
   * Writes the sidecar `edit` left in the buffer, with each block check re-chained from the header it now
   * holds. The entries, the checkpoint each block states and the store file are untouched, so the only
   * thing a reading can object to is what the header says about these bytes.
   */
  async function resealed(dir: string, edit: (bytes: Buffer) => void): Promise<Buffer> {
    const bytes = Buffer.from(await sidecarBytes(dir));
    edit(bytes);
    const headerEnd = HEAD_BYTES + bytes.readUInt16BE(7) + bytes.readUInt16BE(SOURCE_LEN_AT);
    let previous = Buffer.from(sha256(bytes.subarray(0, headerEnd)));
    let at = headerEnd;
    while (at + 12 <= bytes.length) {
      const count = bytes.readUInt32BE(at);
      const bodyStart = at;
      at += 12;
      for (let i = 0; i < count; i++) {
        at += 30 + bytes.readUInt16BE(at + 28) + 32;
      }
      previous = Buffer.from(sha256(Buffer.concat([previous, bytes.subarray(bodyStart, at)])));
      previous.copy(bytes, at);
      at += 32;
    }
    await writeFile(sidecarFile(dir), bytes);
    return bytes;
  }

  it('believes an index naming a file the store file is not', { timeout: CASE_TIMEOUT }, async () => {
    // The pair a header carries for its store file is which file the sealing had open, an allocator's
    // answer a copy cannot carry and no reader trusts. Moved here on its own, with the head these entries
    // chain from left stating this log's own, it is the one header field that decides nothing: a reading
    // that weighed it, as it did before this layout, would decline and say nothing about the chain.
    const dir = await sealed();
    const before = readSidecar(await sidecarBytes(dir));
    expect(before.identity).toBe(await serial(storeFile(dir)));

    const named = Buffer.from(before.identity, 'utf8');
    const other = `${before.identity.slice(0, -1)}${String(((Number(before.identity.slice(-1)) + 1) % 10))}`;
    const bytes = await resealed(dir, (file) => {
      Buffer.from(other, 'utf8').copy(file, HEAD_BYTES);
    });
    const stated = readSidecar(bytes);
    expect(Buffer.byteLength(other)).toBe(named.length);
    expect(stated.identity).toBe(other);
    expect(stated.identity).not.toBe(await serial(storeFile(dir)));
    expect(stated.sealHead).toBe(before.sealHead);
    expect(stated.entries.map((entry) => entry.id)).toEqual(IDS);

    expect(
      (await readReceiptStoreCheckpoint(dir)).present,
      'an opening declined an index for the file its header named',
    ).toBe(true);
    expect(await answer(dir, { ids: IDS })).toBe(await answer(dir, { declined: true, ids: IDS }));
  });

  it(
    'walks the store file for an index binding its run to another chain, and states no checkpoint',
    { timeout: CASE_TIMEOUT },
    async () => {
      // The term belief rests on, isolated: the blocks chain, the entries speak for these records, the
      // layout and the kind and the name are all this build's, and the head the header binds the sealed run
      // to belongs to another chain. What the opening answers is what a declined index has always cost, so
      // the case states the answer rather than a refusal: the file walked, no checkpoint stated for the
      // witness, and a re-derived index left behind stating the head these bytes recompute.
      const dir = await sealed();
      const bytes = await resealed(dir, (file) => {
        file.writeUInt8((file[SEAL_HEAD_AT]! ^ 0xff) & 0xff, SEAL_HEAD_AT);
      });
      expect(readSidecar(bytes).sealHead).not.toBe('00'.repeat(32));
      expect(
        readSidecar(bytes).identity,
        'the fixture moved a field besides the head it means to state',
      ).toBe(await serial(storeFile(dir)));

      expect(
        (await readReceiptStoreCheckpoint(dir)).present,
        'an index bound to another chain was believed',
      ).toBe(false);
      const truth = await answer(dir, { declined: true, ids: IDS });
      expect(JSON.parse(truth).refused).toBeNull();
      expect(await answer(dir, { ids: IDS })).toBe(truth);
      expect(readSidecar(await sidecarBytes(dir)).sealHead).toBe('00'.repeat(32));
      expect(
        (await readReceiptStoreCheckpoint(dir)).present,
        'the index the walk re-derived was not believed',
      ).toBe(true);
    },
  );

  it(
    'walks the store file for an index stating a layout version this build does not read',
    { timeout: CASE_TIMEOUT },
    async () => {
      // Version 2 stated no pair and no head, so it is refused as a layout rather than reinterpreted by a
      // parser guessing at what an absent byte meant. Re-chaining the blocks is what makes this a case
      // about the version check: the bytes underneath the refused field are a well formed index whose chain
      // this log states, so widen the check and this index is believed on a head no version 2 sealing could
      // have written. Refusing is not a dead end, and the last line is the repair.
      const dir = await sealed();
      const bytes = await resealed(dir, (file) => {
        file.writeUInt16BE(SIDECAR_LAYOUT_VERSION - 1, 4);
      });
      expect(readSidecar(bytes).version).toBe(SIDECAR_LAYOUT_VERSION - 1);
      expect(readSidecar(bytes).sealHead).toBe('00'.repeat(32));

      expect(
        (await readReceiptStoreCheckpoint(dir)).present,
        'a header stating a layout this build refuses was believed',
      ).toBe(false);
      const truth = await answer(dir, { declined: true, ids: IDS });
      expect(await answer(dir, { ids: IDS })).toBe(truth);
      expect(readSidecar(await sidecarBytes(dir)).version).toBe(SIDECAR_LAYOUT_VERSION);
    },
  );
});

describe('no byte leaves without the guard checking it', () => {
  it(
    'refuses a receipt edited inside the checkpointed prefix, and serves its neighbours',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      await fileWith(dir, IDS);
      const records = frames(await readFile(storeFile(dir)));
      const edited = Buffer.from(await readFile(storeFile(dir)));
      // One byte of the middle receipt's payload. The file keeps its length, the volume keeps its answer
      // for which file this is, and the record the checkpoint ends on is untouched, so nothing an opening
      // can check at the boundary of what it speaks for has moved.
      const second = records[1]!;
      const payloadAt = records[0]!.length + second.length - 32 - readFrame(second).payload.length;
      edited[payloadAt] = (edited[payloadAt]! + 1) % 256;
      await writeFile(storeFile(dir), edited);

      const report = JSON.parse(await answer(dir, { ids: IDS })) as {
        refused: string | null;
        asked: Record<string, string>;
        walked: { id: string }[];
        walkRefused: string | null;
      };
      // The receipt whose bytes disagree with the index is refused, the two around it are served, and a
      // walk stops at the record it cannot check rather than handing it over.
      expect(report.refused).toBeNull();
      expect(report.asked.rcpt_01).toBe(hex(RECEIPT));
      expect(report.asked.rcpt_03).toBe(hex(RECEIPT));
      expect(report.asked.rcpt_02).toContain('STORE_INDEX_DISAGREES: receipt rcpt_02 is indexed at byte');
      expect(report.asked.rcpt_02).toContain('does not hold the record that index was read from');
      expect(report.walked.map((item) => item.id)).toEqual(['rcpt_01']);
      expect(report.walkRefused).toContain('STORE_INDEX_DISAGREES');
      expect(report.walkRefused).toContain('does not hold the record that index was read from');

      // The same bytes re-derived from the file are what the store has always called a broken chain, so
      // what a checkpoint skips is the re-derivation and never the check on a served byte.
      expect(JSON.parse(await answer(dir, { declined: true, ids: IDS })).refused).toBe('STORE_CHAIN_BROKEN');
    },
  );

  it('refuses a receipt a walk reaches through a checkpoint the same way a get does', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    const records = frames(await readFile(storeFile(dir)));
    const edited = Buffer.from(await readFile(storeFile(dir)));
    // The first record this time, which is the one a reader of a pack starts from.
    const first = records[0]!;
    edited[first.length - 33] = (edited[first.length - 33]! + 1) % 256;
    await writeFile(storeFile(dir), edited);

    const report = JSON.parse(await answer(dir, { ids: IDS })) as {
      walked: { id: string }[];
      walkRefused: string | null;
      asked: Record<string, string>;
    };
    expect(report.walked).toEqual([]);
    expect(report.walkRefused).toContain('STORE_INDEX_DISAGREES');
    expect(report.walkRefused).toContain('does not hold the record that index was read from');
    expect(report.asked.rcpt_01).toContain('refused:');
    expect(report.asked.rcpt_03).toBe(hex(RECEIPT));
  });
});

describe('a compaction invalidates the sidecar in the right direction', () => {
  /** Ten receipts aged out and four kept, so the file ends with a trim record and a new seam. */
  async function compacted(
    dir: string,
    declined: boolean,
  ): Promise<{ anchorBefore: string; sidecarBefore: Buffer }> {
    let now = STAMP;
    const retention: ReceiptRetention = { maxAgeSeconds: 1_000, time: fixedClock(() => now) };
    const options = { dir, retention, ...(declined ? { sidecarIndex: false } : {}) };
    const store = await openFileReceiptStore(options);
    for (let i = 0; i < 10; i++) {
      await store.put(`old_${String(i)}`, RECEIPT, now + i);
    }
    // The store that wrote the aged receipts still holds the handle its last window went through, and a
    // rename over the path is refused while any handle of this process is on it. The opening below is
    // the one that compacts, so the first store has to be quiet before it does.
    await storeGoesQuiet();
    // The opening in the middle of the run is what writes an index for the file as it stands, so what
    // comes back from it is the stale statement a later compaction has to make untrue.
    const reopened = await openFileReceiptStore(options);
    const anchorBefore = hex((await reopened.chainState()).anchor);
    const sidecarBefore = declined ? Buffer.alloc(0) : await sidecarBytes(dir);
    now = STAMP + 1_010;
    for (let i = 0; i < 4; i++) {
      await reopened.put(`new_${String(i)}`, OTHER_RECEIPT, now + i);
    }
    return { anchorBefore, sidecarBefore };
  }

  const AFTER = { maxAgeSeconds: 1_000, time: fixedClock(() => STAMP + 1_013) };

  it('reports the seam a compaction moved to, not the chain before it', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await emptyDir();
    const before = await compacted(dir, false);
    const report = JSON.parse(await answer(dir, { retention: AFTER, ids: ['old_0', 'new_0'] })) as {
      anchor: string;
      head: string;
      walked: { id: string; iat: number; receipt: string }[];
    };
    const file = frames(await readFile(storeFile(dir)));
    const seam = hex(readFrame(file[0]!).payload.subarray(0, 32));

    // The anchor is the seam the trim record states, read out of the file rather than remembered, and the
    // chain before it is gone: a reader recomputing forward from the anchor lands on the head.
    expect(report.anchor).toBe(seam);
    expect(report.anchor).not.toBe(before.anchorBefore);
    expect(report.walked.map((item) => item.id)).toEqual(['new_0', 'new_1', 'new_2', 'new_3']);
    let prev = Buffer.from(report.anchor, 'hex');
    for (const item of report.walked) {
      const receipt = Buffer.from(item.receipt, 'hex');
      const idBytes = Buffer.from(item.id, 'utf8');
      const body = Buffer.alloc(1 + 32 + 8 + 2 + idBytes.length + receipt.length);
      Buffer.from(prev).copy(body, 1);
      body.writeBigUInt64BE(BigInt(item.iat), 33);
      body.writeUInt16BE(idBytes.length, 41);
      idBytes.copy(body, 43);
      receipt.copy(body, 43 + idBytes.length);
      prev = Buffer.from(sha256(body));
    }
    expect(hex(prev)).toBe(report.head);
  });

  it('does not report a pre-compaction chain when the stale sidecar is planted back', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await emptyDir();
    const { sidecarBefore } = await compacted(dir, false);
    const walkedDir = await emptyDir();
    await compacted(walkedDir, true);

    const asking = { retention: AFTER, ids: ['old_0', 'new_0'] };
    const truth = await answer(walkedDir, { ...asking, declined: true });
    expect(await answer(dir, asking)).toBe(truth);

    // The sidecar the file used to have, written back over the one the compaction replaced: it names a
    // store file of a length and an identity that are no longer there.
    await writeFile(sidecarFile(dir), sidecarBefore);
    const after = JSON.parse(await answer(dir, asking)) as { anchor: string; refused: string | null };
    expect(after.refused).toBeNull();
    expect(await answer(dir, asking)).toBe(truth);
    expect(after.anchor).toBe(JSON.parse(truth).anchor);
  });

  it('leaves an index that speaks for every receipt the compacted file holds', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await emptyDir();
    await compacted(dir, false);
    await answer(dir, { retention: AFTER, ids: ['old_0', 'new_0'] });
    const file = await readFile(storeFile(dir));
    const sidecar = readSidecar(await sidecarBytes(dir));
    const receipts = frames(file).filter((frame) => readFrame(frame).kind === 0);
    // File faithful: one entry per receipt the compaction left, the newest ending exactly where the file
    // ends, and nothing indexed for the prefix the trim record retired.
    expect(sidecar.entries.map((entry) => entry.id)).toEqual(receipts.map((frame) => readFrame(frame).id));
    const last = sidecar.entries[sidecar.entries.length - 1]!;
    expect(endOfRecord(last.recordStart, last.id, last.payloadLen)).toBe(file.length);
    expect(sidecar.entries[0]!.recordStart).toBe(file.length - receipts.reduce((n, f) => n + f.length, 0));
  });
});

describe('the sidecar is maintained by an append, not rebuilt', () => {
  it('carries one entry per record in the file, including a receipt refiled under an id already used', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    // The name has to leave the index before a filing under it appends, because `put` refuses one the store
    // still answers for. A durability bound read at an opening is the route this build leaves, and a bound
    // gives up a prefix, so the name filed twice here is the first record in the file.
    const since = STAMP + 180;
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 130, time: fixedClock(() => since) },
    });
    // The read is a precondition this case states for itself rather than the proof of it: serving suppression
    // answers the same null for a name the index still holds, so what witnesses the release is the filing below
    // appending rather than refusing.
    expect(await store.get(IDS[0]!), 'the aged name is served no more before this filing takes it back')
      .toBeNull();
    await store.put(IDS[0]!, FOREIGN, since);
    await answer(dir, { ids: IDS });

    const file = await readFile(storeFile(dir));
    const sidecar = readSidecar(await sidecarBytes(dir));
    expect(sidecar.entries).toHaveLength(4);
    expect(sidecar.entries.map((entry) => entry.id)).toEqual([...IDS, IDS[0]!]);
    let at = 0;
    expect(sidecar.entries.map((entry) => entry.recordStart)).toEqual(
      frames(file).map((frame) => {
        const start = at;
        at += frame.length;
        return start;
      }),
    );
    // The served answer is the later record, and it is the same whichever way the opening got there.
    expect(await answer(dir, { ids: IDS })).toBe(await answer(dir, { declined: true, ids: IDS }));
    expect(JSON.parse(await answer(dir, { ids: IDS })).asked.rcpt_01).toBe(hex(FOREIGN));
  });

  it('reads receipts appended since the index was written out of the store file, then indexes them', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_04', RECEIPT, STAMP + 180);
    // An append's entry waits for a block, so the fourth receipt is not in the index yet and the one
    // it is written into is read from the file. What the opening answers cannot depend on that.
    expect(readSidecar(await sidecarBytes(dir)).entries).toHaveLength(3);

    const asking = { ids: [...IDS, 'rcpt_04'] };
    const served = await answer(dir, asking);
    expect(served).toBe(await answer(dir, { ...asking, declined: true }));
    expect(JSON.parse(served).walked.map((item: { id: string }) => item.id)).toEqual([...IDS, 'rcpt_04']);

    const file = await readFile(storeFile(dir));
    const sidecar = readSidecar(await sidecarBytes(dir));
    expect(sidecar.entries).toHaveLength(4);
    const last = sidecar.entries[3]!;
    expect(endOfRecord(last.recordStart, last.id, last.payloadLen)).toBe(file.length);
    expect(last.digest).toEqual(frames(file)[3]!.subarray(frames(file)[3]!.length - 32));
  });

  it(
    'writes an appended block without waiting for another opening',
    // Two hundred and fifty six durable appends, one per record a block carries, measured at 0.9s here.
    { timeout: 60_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      const ids = Array.from({ length: SIDECAR_BLOCK_RECORDS - 1 }, (_, i) => `rcpt_${String(i)}`);
      for (const [i, id] of ids.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      // Nothing has reached the index: a block is the unit it is written in, and this is the unit's size.
      expect(readSidecar(await sidecarBytes(dir)).entries).toHaveLength(0);
      await store.put(`rcpt_${String(SIDECAR_BLOCK_RECORDS - 1)}`, OTHER_RECEIPT, STAMP + ids.length);

      const file = await readFile(storeFile(dir));
      const sidecar = readSidecar(await sidecarBytes(dir));
      expect(sidecar.entries).toHaveLength(SIDECAR_BLOCK_RECORDS);
      const last = sidecar.entries[sidecar.entries.length - 1]!;
      expect(endOfRecord(last.recordStart, last.id, last.payloadLen)).toBe(file.length);
      expect(await answer(dir, { declined: true, ids: ['rcpt_0'] })).toBe(await answer(dir, { ids: ['rcpt_0'] }));
    },
  );

  it('drops a sidecar that disagrees and rebuilds it from the file, leaving the answers unchanged', {
    timeout: CASE_TIMEOUT,
  }, async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    await writeFile(sidecarFile(dir), Buffer.from('ASRI', 'utf8'));
    const asking = { ids: IDS };
    const truth = await answer(dir, { ...asking, declined: true });
    expect(await answer(dir, asking)).toBe(truth);
    expect(readSidecar(await sidecarBytes(dir)).entries).toHaveLength(3);
  });
});

/**
 * The one record kind rule and the checkpoint. An index that is believed is an opening that did not read
 * the records it indexes, and a bounded record's payload is four bytes wider than the receipt it carries,
 * so the kind has to be answered twice: for the records past the checkpoint, which are read out of the
 * file, and for the ones the index speaks for, which the header declares.
 */
describe('a checkpointed opening refuses a log of the kind it does not write', () => {
  /**
   * The frames of a file written by a store of the kind named, taken out of a directory of its own so a
   * case can append them somewhere else. A foreign record is a record some store sealed, not a shape a
   * test drew, which is the only way the reading under test has real bytes to disagree with.
   */
  async function framesFrom(receiptKind: ReceiptRecordKind | undefined): Promise<Buffer[]> {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, ...(receiptKind === undefined ? {} : { receiptKind }) });
    for (const [i, id] of IDS.entries()) {
      await store.put(id, RECEIPT, STAMP + i * 60);
    }
    return frames(await readFile(storeFile(dir)));
  }

  it(
    'refuses a foreign record appended past the byte the index speaks for',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      // A bounded store, its three records, and an index left speaking for the whole of that file.
      await fileWith(dir, IDS, RECEIPT, false, BOUNDED);
      expect(readSidecar(await sidecarBytes(dir)).recordKind).toBe(BOUNDED_RECORD_KIND);
      const foreign = (await framesFrom(undefined))[0]!;
      await appendFile(storeFile(dir), foreign);
      const mixed = await readFile(storeFile(dir));
      const asking = { receiptKind: BOUNDED, ids: IDS };

      const withIndex = await answer(dir, asking);
      expect(JSON.parse(withIndex).refused).toBe('STORE_RECEIPT_KIND_MISMATCH');
      // The record the index does not speak for is the one read out of the file, and it is named by id.
      expect(JSON.parse(withIndex).refusedDetail).toContain(IDS[0]!);
      expect(JSON.parse(withIndex).refusedDetail).toBe(JSON.parse(await answer(dir, { ...asking, declined: true })).refusedDetail);
      // Refusing leaves the mixture on the volume, and rebuilds nothing behind it.
      expect(await readFile(storeFile(dir))).toEqual(mixed);
    },
  );

  it(
    'refuses an index that declares records of a kind this store does not write',
    { timeout: CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      await fileWith(dir, IDS);
      // Nothing was appended and nothing was edited: the log holds one kind, and the store opening it now
      // was configured for the other. The records here are inside the checkpoint, so an index that stated
      // no kind would be believed and would shave four bytes off every receipt it served.
      expect(readSidecar(await sidecarBytes(dir)).recordKind).toBe(RECEIPT_RECORD_KIND);

      const asking = { receiptKind: BOUNDED, ids: IDS };
      const withIndex = await answer(dir, asking);
      expect(JSON.parse(withIndex).refused).toBe('STORE_RECEIPT_KIND_MISMATCH');
      expect(JSON.parse(withIndex).refusedDetail).toContain(IDS[0]!);
      expect(withIndex).toBe(await answer(dir, { ...asking, declined: true }));
      // A refused opening does not rewrite the declaration it refused: the index still speaks for the
      // records on the volume, and the store that reads them next is the one that wrote them.
      expect(readSidecar(await sidecarBytes(dir)).recordKind).toBe(RECEIPT_RECORD_KIND);
      // And the kind this store does write answers the same file the declined opening answers.
      expect(await answer(dir, { ids: IDS })).toBe(await answer(dir, { declined: true, ids: IDS }));
    },
  );
});

/**
 * What an opening that declines the index still writes, and what the option's own comment promises.
 *
 * `sidecarIndex: false` declines one file. The opening that takes it goes on to claim the directory, to
 * create the store file when the directory holds none, and to cut a partial trailing record off the end
 * of the log it is reading, because a record whose bytes never all arrived cannot chain and hides every
 * record appended behind it. Two cases hold those facts together: one reads the comment a reader meets
 * above the option, the other reads the volume an opening leaves behind. The second passes whether the
 * prose says so or not, which is why it sits beside the first: the behaviour is pinned by bytes, and the
 * sentence that describes it is pinned to the behaviour.
 */
describe('what an opening that declines the index still writes', () => {
  /**
   * The comment above one declaration, taken from that declaration back to the docblock that opens it.
   * Isolated rather than searched over the whole file, because a true sentence elsewhere in the module
   * is not the sentence a reader of the option meets, and an option that lost its docblock is this
   * case's failure rather than a search that fell through to other prose.
   */
  function docblockAbove(source: string, declaration: string): string {
    const at = source.indexOf(declaration);
    if (at === -1) {
      throw new Error(`store.ts carries no line \`${declaration}\``);
    }
    const opens = source.lastIndexOf('/**', at);
    const closes = source.lastIndexOf('*/', at);
    if (opens === -1 || closes < opens) {
      throw new Error(`store.ts carries no docblock above \`${declaration}\``);
    }
    return source.slice(opens, closes);
  }

  /**
   * Everything a block about the declined index has to carry, read over each place the false promise
   * lived rather than over one of them. A guard on the option alone leaves the sentence a reader meets in
   * `readCheckpoint` free to call this opening a visit that reaches one file, which is the defect these
   * cases exist to keep out of the module.
   */
  function expectStatesWhatTheOpeningWrites(block: string, where: string): void {
    // The claim both blocks were guilty of: an option that excuses the opening from every file but the log
    // is a comment about a read-only store, and no opening of this store is one. One pattern cannot hold
    // that, because the same promise walks back in under another verb, another word order, or no verb at
    // all, so each shape the sentence has taken or can take is refused on its own line.
    expect(block, `${where} promises a visit that reaches one file`).not.toMatch(/(touches|writes|reads)[^.]*only/i);
    expect(block, `${where} promises the log is the file it reaches`).not.toMatch(/only[^.]*\blog\b/i);
    expect(block, `${where} promises the log as all an opening writes`).not.toMatch(/nothing (?:but|except)/i);
    expect(block, `${where} promises a read that touches nothing`).not.toMatch(/without touching/i);
    // Then the four facts that sentence has to carry.
    expect(block, `${where} never names what the option declines`).toMatch(/declines the sidecar index/i);
    expect(block, `${where} never names the claim the opening takes`).toContain(RECEIPT_OWNER_FILE);
    expect(block, `${where} never says the store file is created when absent`).toMatch(/creat[a-z]*[^.]*absent/i);
    expect(block, `${where} never says a partial trailing record is dropped`).toMatch(/partial trailing record/i);
    // And the order a reader meets those four facts in, which no assertion above checks: the same facts
    // permuted answer every `toMatch` here, so the offsets themselves are what holds the sequence.
    const at = [
      block.search(/declines the sidecar index/i),
      block.indexOf(RECEIPT_OWNER_FILE),
      block.search(/creat[a-z]*[^.]*absent/i),
      block.search(/partial trailing record/i),
    ];
    expect(at[0]!, `${where} names the claim before it names what the option declines`).toBeLessThan(at[1]!);
    expect(at[1]!, `${where} says the store file is created before it names the claim`).toBeLessThan(at[2]!);
    expect(at[2]!, `${where} cuts the partial tail before it says the store file is created`).toBeLessThan(at[3]!);
  }

  it('the sidecarIndex comment says what the opening writes', () => {
    const source = readFileSync(new URL('../src/store.ts', import.meta.url), 'utf8');
    const comment = docblockAbove(source, 'readonly sidecarIndex?: boolean;');
    const other = docblockAbove(source, 'async function readCheckpoint(');
    expectStatesWhatTheOpeningWrites(comment, 'the sidecarIndex docblock');
    expectStatesWhatTheOpeningWrites(other, 'the readCheckpoint docblock');
  });

  it('the option that declines the index still writes the claim and the log', { timeout: CASE_TIMEOUT }, async () => {
    // Real bytes, taken from a store that wrote them, so the record this case cuts is one some opening
    // sealed rather than a frame a test drew.
    const source = await emptyDir();
    await fileWith(source, IDS, RECEIPT, true);
    const records = frames(await readFile(storeFile(source)));
    expect(records).toHaveLength(3);

    // A directory holding nothing but a log whose last record stops mid-frame, as an append caught by a
    // crash leaves it.
    const dir = await emptyDir();
    const partial = records[2]!.subarray(0, Math.floor(records[2]!.length / 2));
    const log = Buffer.concat([records[0]!, records[1]!, partial]);
    await writeFile(storeFile(dir), log);
    expect(await readdir(dir)).toEqual([RECEIPT_STORE_FILE]);

    const store = await openFileReceiptStore({ dir, sidecarIndex: false });

    // One: the claim is here, so the opening named this process as the directory's holder.
    expect(await readdir(dir), `the opening left no ${RECEIPT_OWNER_FILE}`).toContain(RECEIPT_OWNER_FILE);
    // Two: the log shrank, because the record that never finished was cut off its end.
    const after = await readFile(storeFile(dir));
    expect(after.length).toBeLessThan(log.length);
    expect(after).toEqual(Buffer.concat([records[0]!, records[1]!]));
    // Three: the index is the one thing that was declined, and the only thing that is missing.
    expect((await readdir(dir)).sort()).toEqual(DECLINED_STORE_FILES);
    await expect(readFile(sidecarFile(dir))).rejects.toThrow();
    // Four: an index that is not there is not believed, and the coupling the checkpoint's field states is
    // that an answer of `present: false` carries no residue count with it.
    const checkpoint = await readReceiptStoreCheckpoint(dir);
    expect(checkpoint.present, 'a store with no index answered a checkpoint').toBe(false);
    expect(checkpoint.tornBlockBytes, 'an absent index reported a residue it never measured').toBe(0);

    // And the repair cost exactly the record nobody was handed an id for: the two whole receipts before
    // it are served, and the cut one is simply not there.
    expect(await store.get(IDS[0]!)).toEqual(RECEIPT);
    expect(await store.get(IDS[1]!)).toEqual(RECEIPT);
    expect(await store.get(IDS[2]!)).toBeNull();
  });

  it('an opening that walks its log states what it read and what it cut', { timeout: CASE_TIMEOUT }, async () => {
    // Declining the index is the route that walks: with nothing to resume from, every figure comes from
    // the reading itself, so each is stated against these bytes rather than against the other two.
    const source = await emptyDir();
    await fileWith(source, IDS, RECEIPT, true);
    const records = frames(await readFile(storeFile(source)));
    const dir = await emptyDir();
    const partial = records[2]!.subarray(0, Math.floor(records[2]!.length / 2));
    const log = Buffer.concat([records[0]!, records[1]!, partial]);
    await writeFile(storeFile(dir), log);

    const store = await openFileReceiptStore({ dir, sidecarIndex: false });
    const report = await store.openReport();
    const left = await readFile(storeFile(dir));

    expect(report.bytesBefore, 'a walk reported a length it never read').toBe(log.length);
    expect(report.partialTailBytes, 'the tail this walk cut is counted as nothing').toBe(log.length - left.length);
    expect(report.partialTailBytes, 'a log the opening shortened reports no bytes cut').toBeGreaterThan(0);
    expect(report.bytesAfter).toBe(left.length);
    expect(report.bytesAfter).toBe(report.bytesBefore - report.partialTailBytes);
  });
});

/**
 * What a checkpoint costs the volume it is read off.
 *
 * `readReceiptStoreCheckpoint` is the door an operator is pointed at for a look at a store, and it reaches
 * the checkpoint through the same reader an opening does. A block whose bytes never all arrived is the
 * ordinary state of a volume that lost power mid-append, so the unfinished one is what a look finds. A
 * look keeps both files at the bytes they were found at and carries the unfinished block in the answer as
 * a count, so a copy carried off for an assessment holds what it held when it was taken. Reporting the
 * residue is the reader's job; removing it belongs to the opening that holds the claim on the directory.
 */
describe('a checkpoint read costs the volume nothing', () => {
  /**
   * Where an index's last block starts, walked block by block from the layout `readSidecar` states, the way
   * the reader walks it, so the answer holds whatever entry count the last block carries.
   */
  function lastBlockStart(bytes: Buffer): number {
    let at = HEAD_BYTES + bytes.readUInt16BE(7) + bytes.readUInt16BE(SOURCE_LEN_AT);
    let start = at;
    while (at + 12 <= bytes.length) {
      start = at;
      const count = bytes.readUInt32BE(at);
      at += 12;
      for (let i = 0; i < count && at + 30 <= bytes.length; i++) {
        at += 30 + bytes.readUInt16BE(at + 28) + 32;
      }
      at += 32;
    }
    return start;
  }

  /**
   * An index of two whole blocks whose second one is cut off partway through, the way an append that
   * never finished leaves it. Both blocks come from the store's own writer, so the bytes the case shortens
   * are bytes some opening sealed and chained.
   */
  async function tornIndex(): Promise<{ dir: string; sealed: Buffer; bytes: Buffer; torn: number }> {
    const dir = await emptyDir();
    await fileWith(dir, IDS);
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_04', RECEIPT, STAMP + 180);
    // The record appended after an opening reaches the index as a block of its own on the next one, so the
    // block this case cuts is a second one with a whole one behind it.
    await answer(dir, { ids: [...IDS, 'rcpt_04'] });
    const sealed = await sidecarBytes(dir);
    const entries = readSidecar(sealed).entries;
    expect(entries.map((entry) => entry.id)).toEqual([...IDS, 'rcpt_04']);
    const start = lastBlockStart(sealed);
    // The cut lands inside the block's 32 byte check, so the reader stops on an unfinished block and counts
    // it, rather than comparing a whole check over shortened bytes and refusing the index outright.
    const bytes = sealed.subarray(0, sealed.length - 20);
    expect(bytes.length, 'the cut has to land inside the last block').toBeGreaterThan(start);
    await writeFile(sidecarFile(dir), bytes);
    return { dir, sealed, bytes, torn: bytes.length - start };
  }

  it('the checkpoint reader leaves an unfinished index block where it is', { timeout: CASE_TIMEOUT }, async () => {
    const { dir, bytes, torn } = await tornIndex();
    const recorded = await stat(sidecarFile(dir));
    expect(recorded.size, 'the unfinished block was not left where the cut put it').toBe(bytes.length);
    const digest = hex(sha256(bytes));
    const log = await readFile(storeFile(dir));
    const logDigest = hex(sha256(log));

    const checkpoint = await readReceiptStoreCheckpoint(dir);

    expect(checkpoint.present).toBe(true);
    const after = await readFile(sidecarFile(dir));
    expect(
      after.length,
      `the read cut the index from ${String(bytes.length)} bytes to ${String(after.length)}`,
    ).toBe(bytes.length);
    expect(hex(sha256(after)), 'the index a read left is not the index it found').toBe(digest);
    // The same claim covers the file the read opens: the store file is stat-ed and its last record hashed,
    // and neither reaches it with a write.
    const afterLog = await readFile(storeFile(dir));
    expect(
      afterLog.length,
      `the read changed the store file from ${String(log.length)} bytes to ${String(afterLog.length)}`,
    ).toBe(log.length);
    expect(hex(sha256(afterLog)), 'the store file a read left is not the store file it found').toBe(logDigest);
    expect(torn, 'the fixture holds no unfinished block').toBeGreaterThan(0);
    expect(checkpoint.tornBlockBytes).toBe(torn);
  });

  it('a live store still chains from its last whole block', { timeout: CASE_TIMEOUT }, async () => {
    const { dir, sealed } = await tornIndex();

    await openFileReceiptStore({ dir });

    // An opening that resumed from the checkpoint is the process holding the claim on the directory, and
    // cutting the unfinished block is what lets its own next block chain from the last whole one. The index
    // comes back the bytes the store had sealed before the append was lost: same length, same chain.
    const after = await sidecarBytes(dir);
    expect(after).toEqual(sealed);
    expect(readSidecar(after).entries.map((entry) => entry.id)).toEqual([...IDS, 'rcpt_04']);

    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_05', OTHER_RECEIPT, STAMP + 240);
    const asking = { ids: [...IDS, 'rcpt_04', 'rcpt_05'] };
    // The head an opening that resumed from a torn block reports is the head a full walk of the file
    // reports, which is the answer the cut existed to keep true.
    expect(await answer(dir, asking)).toBe(await answer(dir, { ...asking, declined: true }));
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.id)).toEqual([
      ...IDS,
      'rcpt_04',
      'rcpt_05',
    ]);
  });
});

/**
 * A checkpoint states the run its index sealed, which is not always the run its log holds.
 *
 * An index is a saving, and a saving falls behind the file beneath it as soon as a record is appended that no
 * sealing has reached. Two ordinary routes leave one: a deployment mixing an opening that keeps an index with
 * one that declined it, and a copy carried off between the two. Neither moves a byte of the chain, and every
 * term of belief holds throughout, so the loader returns the shorter run the index speaks for and the probe
 * reports it.
 *
 * These cases record that as the measured reach of a checkpoint arm. A refusal on "the log runs past the
 * index" was written here and withdrawn: it reddens the unfinished-block case above and the last leg of
 * `checkpoint-evidence-drill.test.ts`, because a live store holding records its next sealing has not reached
 * is byte for byte the same shape, and that lag is precisely what the drill reconciles against the customer's
 * ledger. Nothing either door can weigh separates a saving the next sealing catches up with from a saving
 * carried in from a volume that stopped earlier, and the two cases below are that division stated as bytes:
 * one run that repairs itself, and one figure that only the opening would have corrected.
 */
describe('a checkpoint states the run its index sealed and not the run its log holds', () => {
  /** A log of two receipts whose index sealed while it held one and was never rewritten. */
  async function lagging(): Promise<string> {
    const dir = await emptyDir();
    await fileWith(dir, ['rcpt_01']);
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.seq)).toEqual([0]);
    const grew = await openFileReceiptStore({ dir, sidecarIndex: false });
    await grew.put('rcpt_02', OTHER_RECEIPT, STAMP + 60);
    expect(frames(await readFile(storeFile(dir))).length, 'the log the fixture means to state').toBe(2);
    return dir;
  }

  it('states the sealed run beside a log that holds a record past it', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await lagging();
    const before = await readdir(dir);
    const log = await readFile(storeFile(dir));
    const index = await sidecarBytes(dir);

    const checkpoint = await readReceiptStoreCheckpoint(dir);
    expect(checkpoint.present, 'a saving behind its own log was refused outright').toBe(true);
    expect(checkpoint.lastSequence, 'the arm stated an end its own log has moved past').toBe(0);

    // The narrowing belongs to the arm and to nothing the store serves. Opened rather than probed, the same
    // volume reports both receipts, which is why a reader of a checkpoint arm is reading saved state.
    const truth = JSON.parse(await answer(dir, { ids: ['rcpt_01', 'rcpt_02'], declined: true }));
    expect(truth.window.count, 'the log the probe read held only one record').toBe(2);

    // And the look that stated the short run changed neither file to state it.
    expect(await readdir(dir), 'weighing a lagging saving wrote into the directory').toEqual(before);
    expect(await readFile(storeFile(dir)), 'the reading touched the log').toEqual(log);
    expect(await sidecarBytes(dir), 'the reading rewrote the index it reported').toEqual(index);
  });

  it('is widened back to the file by the next sealing, which no reading can be asked to predict', { timeout: CASE_TIMEOUT }, async () => {
    // The other half of the division: a live volume repairs this figure by itself, the moment anything opens
    // it with the index kept. A probe that refused a lagging saving would refuse the ordinary state of every
    // store between two sealings, which is what the case above pins and what the drill's last leg depends on.
    const dir = await lagging();
    expect((await readReceiptStoreCheckpoint(dir)).lastSequence).toBe(0);

    await openFileReceiptStore({ dir });
    const widened = await readReceiptStoreCheckpoint(dir);
    expect(widened.present, 'the sealing this volume runs did not leave an index behind').toBe(true);
    expect(widened.lastSequence, 'the re-derived index still speaks for less than the log beside it').toBe(1);
  });
});

/**
 * What a keeping store leaves in its index when the tail it just read discloses a source that header names none for.
 *
 * A header may state one disclosure pair: the pair every record beneath it carries. An append disclosing another
 * takes the index out of maintenance, because the sealing that wrote that header checked neither of the two, and
 * the records past the checkpoint have to be read out of the store file before any index can speak for them. What
 * an opening does with the reading it has already made is the whole difference these cases pin. Left returning the
 * resumed state, the index on disk keeps stating the run its header sealed while the log beside it holds one more
 * record, and every later opening reads that record out of the file, declines it for the header, and returns the
 * same short run: the checkpoint shortens once and never widens again, whatever the store serves. Re-sealed, the
 * index states the run the file holds and names no pair at all, because a mixed run states none.
 *
 * None of these is the unfinished tail. Nothing here refuses a saving because its log outgrew it, which is the
 * shape the block above pins and the drill's last leg depends on: the third case below files a record no sealing
 * has reached, watches the arm stay short beside a longer log, and shows the next sealing widening it by itself.
 */
describe('an opening that cannot extend its index re-seals it from the file', () => {
  /** A source this store never read, which is what a deployment that rotated its clock leaves behind. */
  const ROTATED = { name: 'a source this store does not read', uncertaintySeconds: null };
  const FIRST_DISCLOSURE = receiptStampedBy(HOST_CLOCK_SOURCE, STAMP, 'under the sealed header');
  const SECOND_DISCLOSURE = receiptStampedBy(ROTATED, STAMP + 60, 'past the sealed header');
  const THIRD_DISCLOSURE = receiptStampedBy(ROTATED, STAMP + 120, 'filed after the re-seal');

  /**
   * One receipt under the source this store reads, sealed by a second opening, then one under a source it does
   * not, filed by that same second opening. Every opening here asked for its index and every header on the volume
   * was written by this store, so the shortening these cases read has no foreign byte and no declined index in it.
   */
  async function rotatedPastTheSeal(): Promise<string> {
    const dir = await emptyDir();
    const first = await openFileReceiptStore({ dir });
    await first.put('rcpt_01', FIRST_DISCLOSURE, STAMP);
    await storeGoesQuiet();
    // The reopening is what seals the index: an append's entry waits for a block of them, so a store that has
    // been restarted since it wrote is the state a checkpoint is built for.
    const sealed = await openFileReceiptStore({ dir });
    await storeGoesQuiet();
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.id), 'the fixture sealed two records').toEqual(['rcpt_01']);

    await sealed.put('rcpt_02', SECOND_DISCLOSURE, STAMP + 60);
    await storeGoesQuiet();
    expect(frames(await readFile(storeFile(dir))).length, 'the log these cases state').toBe(2);
    return dir;
  }

  it('does not leave a checkpoint stating a run its own opening read past', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await rotatedPastTheSeal();
    expect((await readReceiptStoreCheckpoint(dir)).lastSequence, 'the fixture did not start narrowed').toBe(0);

    // The opening that reads the tail out of the file and cannot answer for it beneath that header.
    await openFileReceiptStore({ dir });
    await storeGoesQuiet();

    const checkpoint = await readReceiptStoreCheckpoint(dir);
    expect(checkpoint.present, 'the opening that re-sealed left no index a reading can believe').toBe(true);
    expect(checkpoint.lastSequence, `the index still states the run before a record this store read: ${JSON.stringify(checkpoint)}`).toBe(1);
    expect(
      readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.id),
      'the re-sealed index does not name every record the log holds',
    ).toEqual(['rcpt_01', 'rcpt_02']);
    // The repair is a figure the index reached and not a byte the store moved: the log holds what it held, and
    // the set the store serves is the set the arm now speaks for.
    expect(frames(await readFile(storeFile(dir))).length, 'the re-sealing changed the log').toBe(2);
    const truth = JSON.parse(await answer(dir, { ids: ['rcpt_01', 'rcpt_02'], declined: true }));
    expect(truth.window.count, 'the arm states more records than the store serves').toBe(2);
    expect(truth.walked.map((one: { id: string }) => one.id)).toEqual(['rcpt_01', 'rcpt_02']);
  });

  it('seals no disclosure pair over a run whose records disclose two', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await rotatedPastTheSeal();
    await openFileReceiptStore({ dir });
    await storeGoesQuiet();

    const written = readSidecar(await sidecarBytes(dir));
    expect(written.entries.map((entry) => entry.id)).toEqual(['rcpt_01', 'rcpt_02']);
    // A header stating the older record's source over a run holding both would be a claim about bytes no
    // sealing checked, and a walk reading claims off that header would name a clock the newer record never
    // stated. Stating none is what keeps every claim below an index re-sealed this way the record's own.
    expect(written.sealed, 'the index re-sealed over a mixed run still states one pair').toBeNull();

    const store = await openFileReceiptStore({ dir });
    const named: string[] = [];
    for await (const each of store.range(STAMP - 10, STAMP + 200)) named.push(`${each.id}:${each.claim.stamped.name}`);
    expect(named, 'a walk over the re-sealed run borrowed one record clock for the other').toEqual([
      `rcpt_01:${HOST_CLOCK_SOURCE.name}`,
      `rcpt_02:${ROTATED.name}`,
    ]);
  });

  it('still leaves a saving the next sealing reaches, and refuses nothing for the lag', { timeout: CASE_TIMEOUT }, async () => {
    const dir = await rotatedPastTheSeal();
    const resealed = await openFileReceiptStore({ dir });
    await storeGoesQuiet();
    expect((await readReceiptStoreCheckpoint(dir)).lastSequence, 'the repair these cases state did not happen').toBe(1);

    // One more record, filed by the store that just re-sealed. Its entry waits for a block of them, so the index
    // on disk is once again shorter than the log beside it, and that is the designed state: a lag the reader
    // reports rather than refuses, which is the rule this change must not turn into a refusal.
    await resealed.put('rcpt_03', THIRD_DISCLOSURE, STAMP + 120);
    await storeGoesQuiet();
    const lagging = await readReceiptStoreCheckpoint(dir);
    expect(lagging.present, 'a saving one record short of its log was refused outright').toBe(true);
    expect(lagging.lastSequence, 'a lagging saving stopped being reported as the index own run').toBe(1);
    expect(frames(await readFile(storeFile(dir))).length, 'the log the lag is measured against').toBe(3);

    await openFileReceiptStore({ dir });
    await storeGoesQuiet();
    const widened = await readReceiptStoreCheckpoint(dir);
    expect(widened.lastSequence, 'the sealing after the lag did not reach it by itself').toBe(2);
    expect(readSidecar(await sidecarBytes(dir)).entries.map((entry) => entry.id)).toEqual(['rcpt_01', 'rcpt_02', 'rcpt_03']);
  });
});
