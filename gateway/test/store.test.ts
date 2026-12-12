import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFile, mkdtemp, readFile, readdir, rename, rm, stat, utimes, writeFile } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  HOST_CLOCK_SOURCE,
  inspectFileReceiptStore,
  openFileReceiptStore,
  openMemoryReceiptStore,
  readReceiptStoreCheckpoint,
  receiptsNeededForWindow,
  retentionBoundsFault,
  durabilityForTesting,
  failNextSyncForTesting,
  RECEIPT_OWNER_FILE,
  RECEIPT_OWNER_STALE_FILE,
  RECEIPT_SIDECAR_FILE,
  RECEIPT_STORE_FILE,
  renameWhenVolumeAllows,
  COMPACTION_RENAME_WAIT_MILLISECONDS,
  StoreError,
  servedBatches,
  type HoldSuspension,
  type ReceiptRecordKind,
  type ReceiptRetention,
  type ReceiptServing,
  type ReceiptStore,
  type ReceiptStoreReader,
  type RetainedWindow,
  type StampDeclaration,
  type WindowClaim
} from '../src/store.js';
import { RECEIPT_ID_CHARS } from '../src/access.js';
import { daysToSeconds } from '../src/duty-window.js';
import { noteSpawn, spawnCeilingForCalls } from './support/spawn-budget.js';
import { fixedClock, receiptStampedBy, storeGoesQuiet } from './helpers.js';

/**
 * The two payloads these cases file, one instant apart so a walk can tell them by their bytes.
 *
 * They are receipts rather than a filler pattern because a served range states each record's own stamping
 * source and refuses to state one for bytes no decoder of this build reads, which is what every walk below
 * asks the store to answer. The disclosure is the shipped fallback's, since no case here weighs a claim;
 * the cases that do live beside the clock that decides them.
 */
const RECEIPT = receiptStampedBy(HOST_CLOCK_SOURCE, 1_780_000_000);
const OTHER_RECEIPT = receiptStampedBy(HOST_CLOCK_SOURCE, 1_780_000_060);
const ZERO_HEAD = new Uint8Array(32);

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash('sha256').update(bytes).digest());
}

/**
 * `digest = sha256(kind || prev || iat || idLen || id || receipt)` from the record layout, built
 * here rather than read out of the store so a change to the layout has to be made twice to pass.
 */
function digestOf(prev: Uint8Array, iat: number, id: string, receipt: Uint8Array): Uint8Array {
  const idBytes = Buffer.from(id, 'utf8');
  const body = Buffer.alloc(1 + 32 + 8 + 2 + idBytes.length + receipt.length);
  body[0] = 0;
  Buffer.from(prev).copy(body, 1);
  body.writeBigUInt64BE(BigInt(iat), 33);
  body.writeUInt16BE(idBytes.length, 41);
  idBytes.copy(body, 43);
  Buffer.from(receipt).copy(body, 43 + idBytes.length);
  return sha256(body);
}

/**
 * Splits the file into whole length-prefixed records. Written from the frame layout rather than
 * the store's own reader, so a test that removes a record cannot be fooled by the store agreeing
 * with itself about where the records start.
 */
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

/**
 * One frame read straight out of the layout, so a test can name the bytes a store is making a
 * claim from. The payload is what the record's own digest covers along with its header, and the
 * digest is the trailing 32 bytes of the frame.
 */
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

/**
 * One record's digest recomputed from its own bytes, so a test can check a link between two
 * records without asking the store to agree with itself about what it wrote.
 */
function frameDigest(frame: Buffer): Uint8Array {
  return sha256(frame.subarray(4, frame.length - 32));
}

/**
 * One record written straight out of the framing, with the `kind` byte and the payload a store never
 * appends, sealed over its own bytes. A case that needs a frame no writer produces has to hand-seal it,
 * because a store that would write such a record is a store that reads one back without objecting.
 */
function handSealedFrame(kind: number, prev: Uint8Array, iat: number, id: string, payload: Buffer): Buffer {
  const idBytes = Buffer.from(id, 'utf8');
  const body = Buffer.alloc(1 + 32 + 8 + 2 + idBytes.length + payload.length);
  body.writeUInt8(kind, 0);
  Buffer.from(prev).copy(body, 1);
  body.writeBigUInt64BE(BigInt(iat), 33);
  body.writeUInt16BE(idBytes.length, 41);
  idBytes.copy(body, 43);
  payload.copy(body, 43 + idBytes.length);
  const digest = Buffer.from(sha256(body));
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(body.length + digest.length);
  return Buffer.concat([prefix, body, digest]);
}

/** A trim record's report, read out of the payload at the offsets the layout states. */
function readTrimReport(payload: Buffer): {
  seam: Buffer;
  byAge: number;
  byCount: number;
  maxAgeSeconds: number;
  maxCount: number;
} {
  return {
    seam: payload.subarray(0, 32),
    byAge: payload.readUInt32BE(32),
    byCount: payload.readUInt32BE(36),
    maxAgeSeconds: payload.readUInt32BE(40),
    maxCount: payload.readUInt32BE(44),
  };
}

let created: string[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-store-'));
  created.push(dir);
  return dir;
}

/**
 * An id as long as the ones the gateway's own namespace mints, so a record is weighed at the width a
 * deployment writes rather than at the width a fixture found convenient.
 */
function mintedId(index: number): string {
  return Array.from(sha256(new TextEncoder().encode(`volume record ${String(index)}`)))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, RECEIPT_ID_CHARS);
}

/**
 * A store that has compacted twice, so its file begins with a run of two trim records and ends with
 * the one receipt the second retirement left. The timestamps are fixed because a caller states the
 * window it expects back.
 */
async function twiceCompacted(): Promise<string> {
  const dir = await emptyDir();
  let now = 1_780_000_000;
  const retention = { maxAgeSeconds: 1_000, time: fixedClock(() => now) };
  const first = await openFileReceiptStore({ dir, retention });
  for (let i = 0; i < 10; i++) {
    await first.put(`old_${i}`, RECEIPT, now + i);
  }
  now = 1_780_001_010;
  for (let i = 0; i < 4; i++) {
    await first.put(`new_${i}`, RECEIPT, now + i);
  }
  now = 1_780_002_020;
  // The second store is the one that compacts here, and a rename over the path is refused while the
  // first still holds the handle its last window wrote through.
  await storeGoesQuiet();
  const second = await openFileReceiptStore({ dir, retention });
  await second.put('only', OTHER_RECEIPT, now);
  return dir;
}

afterEach(async () => {
  const dirs = created;
  created = [];
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('receipt store', () => {
  it('serves a receipt written by a previous process', async () => {
    const dir = await emptyDir();
    const first = await openFileReceiptStore({ dir });
    await first.put('rcpt_01', RECEIPT, 1_780_000_000);

    const reopened = await openFileReceiptStore({ dir });
    const bytes = await reopened.get('rcpt_01');
    expect(bytes).not.toBeNull();
    expect(Array.from(bytes!)).toEqual(Array.from(RECEIPT));
  });

  it('states the retained window as its inclusive bounds and a count', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    expect(await store.window()).toEqual({ from: 0, to: 0, count: 0 });

    // Written newest first, so a store that read insertion order would state the bounds backwards.
    await store.put('rcpt_01', RECEIPT, 1_780_000_120);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_000);
    expect(await store.window()).toEqual({ from: 1_780_000_000, to: 1_780_000_120, count: 2 });
  });

  it('yields a half-open range in the order the receipts were chained', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    // Written newest first, so the order a range comes back in cannot be the order of its stamps.
    await store.put('rcpt_03', RECEIPT, 1_780_000_240);
    await store.put('rcpt_01', OTHER_RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', RECEIPT, 1_780_000_120);

    const excluded: string[] = [];
    for await (const item of store.range(1_780_000_000, 1_780_000_240)) {
      excluded.push(item.id);
    }
    expect(excluded).toEqual(['rcpt_01', 'rcpt_02']);

    // A window is a statement about time, so the interval is the stamps'. A reader recomputing one
    // digest per receipt has to visit them the way the store did, so the order is the chain's, and
    // these three come back with their dates running backwards.
    const every: { id: string; iat: number; receipt: Uint8Array }[] = [];
    for await (const item of store.range(0, 2_000_000_000)) {
      every.push(item);
    }
    expect(every.map((item) => item.id)).toEqual(['rcpt_03', 'rcpt_01', 'rcpt_02']);
    expect(every[0]!.iat).toBe(1_780_000_240);
    expect(Array.from(every[0]!.receipt)).toEqual(Array.from(RECEIPT));
  });

  it('stops serving a receipt once it falls outside the retention window', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 3_600, time: fixedClock(() => 1_780_000_000) },
    });
    await store.put('expired', RECEIPT, 1_779_996_399);
    await store.put('edge', OTHER_RECEIPT, 1_779_996_400);
    await store.put('recent', RECEIPT, 1_780_000_000);

    expect(await store.get('expired')).toBeNull();
    expect(await store.get('edge')).not.toBeNull();
    expect(await store.window()).toEqual({ from: 1_779_996_400, to: 1_780_000_000, count: 2 });
  });

  it('keeps the newest receipts when the count cap binds before the age window', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 3_600, maxCount: 2, time: fixedClock(() => 1_780_000_000) },
    });
    await store.put('first', RECEIPT, 1_779_999_000);
    await store.put('second', OTHER_RECEIPT, 1_779_999_500);
    await store.put('third', RECEIPT, 1_780_000_000);

    const window = await store.window();
    expect(window).toEqual({ from: 1_779_999_500, to: 1_780_000_000, count: 2 });
    expect(await store.get('first')).toBeNull();
    expect(await store.get('second')).not.toBeNull();
    // The cap announces itself: an age-only window cannot start later than its own cutoff,
    // so a retention manifest can say which bound bit without being told.
    expect(window.from).toBeGreaterThan(1_780_000_000 - 3_600);
  });

  it('refuses to open a store whose middle record was removed', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    await store.put('rcpt_03', RECEIPT, 1_780_000_120);

    const file = join(dir, RECEIPT_STORE_FILE);
    const records = frames(await readFile(file));
    expect(records).toHaveLength(3);
    // Two whole, well-framed records that simply do not chain: this is the edit a store with
    // no chain would never notice.
    await writeFile(file, Buffer.concat([records[0]!, records[2]!]));

    const opened = openFileReceiptStore({ dir });
    await expect(opened).rejects.toThrow(/chain/u);
    await opened.catch((error: unknown) => {
      expect(error).toMatchObject({ code: 'STORE_CHAIN_BROKEN' });
    });
  });

  it('refuses to open a store whose frame length was edited, and keeps the bytes it objects to', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    await store.put('rcpt_03', RECEIPT, 1_780_000_120);

    const file = join(dir, RECEIPT_STORE_FILE);
    const records = frames(await readFile(file));
    // A frame no record can be, with every byte of the file still in place: an edit, not an
    // append that never finished. The third receipt is still there to be read around it.
    records[1]!.writeUInt32BE(2, 0);
    const edited = Buffer.concat(records);
    await writeFile(file, edited);

    await expect(openFileReceiptStore({ dir })).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });
    // Refusing has to leave the file as found. Truncating the tail here would destroy the very
    // evidence the record was edited to hide, which no edit could otherwise accomplish outright.
    expect(await readFile(file)).toEqual(edited);
  });

  it('drops the partial record an interrupted append leaves at the tail', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);

    const file = join(dir, RECEIPT_STORE_FILE);
    // A frame header promising more bytes than arrived: what a crash mid-append leaves behind.
    await appendFile(file, Buffer.alloc(30, 0xa5));

    const reopened = await openFileReceiptStore({ dir });
    expect(await reopened.get('rcpt_02')).not.toBeNull();

    await reopened.put('rcpt_03', RECEIPT, 1_780_000_120);
    const afterRestart = await openFileReceiptStore({ dir });
    expect(await afterRestart.get('rcpt_03')).not.toBeNull();
    expect(frames(await readFile(file))).toHaveLength(3);
  });

  it('an opening reports the tail it dropped', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    // The opening that made this directory read a log of no bytes, so both lengths are ones it measured
    // rather than a figure the file never had.
    expect(await store.openReport()).toMatchObject({ claim: 'created', bytesBefore: 0, bytesAfter: 0, partialTailBytes: 0 });

    const file = join(dir, RECEIPT_STORE_FILE);
    const whole = await readFile(file);
    // A frame header promising more bytes than arrived, so the cut is a known length rather than a
    // number the report is asked to invent: the same shape the case above leaves on the volume.
    const fragment = Buffer.alloc(30, 0xa5);
    await appendFile(file, fragment);

    const reopened = await openFileReceiptStore({ dir });
    const report = await reopened.openReport();
    expect(report.partialTailBytes).toBe(fragment.length);
    expect(report.bytesBefore).toBe(whole.length + fragment.length);
    expect(report.bytesAfter).toBe(whole.length);
    expect(report.bytesAfter).toBe(report.bytesBefore - report.partialTailBytes);
    // The tail and the claim are two answers about one opening: this one cut a record off a directory it
    // already held, which is the suite's ordinary restart rather than a takeover.
    expect(report.claim).toBe('already-held');

    // The report is the opening's own account, so bytes this store wrote afterwards do not walk it back.
    await reopened.put('rcpt_03', RECEIPT, 1_780_000_120);
    expect(await reopened.openReport()).toEqual(report);
    // One account per opening, and every caller reaches the same one: an editable figure is a record a
    // reader can change for the next one.
    expect(Object.isFrozen(report), 'a caller can write over the account this opening left').toBe(true);
  });

  it('chains two receipts written while each other is in flight', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    // Two simultaneous completions issue two receipts, and both appends are in the air at once:
    // a store that reads which record it follows only after its own write has settled appends
    // two records naming the same predecessor, and the next open rightly calls that a break.
    await Promise.all([store.put('rcpt_a', RECEIPT, 1_780_000_000), store.put('rcpt_b', OTHER_RECEIPT, 1_780_000_060)]);

    const reopened = await openFileReceiptStore({ dir });
    expect(Array.from((await reopened.get('rcpt_a'))!)).toEqual(Array.from(RECEIPT));
    expect(Array.from((await reopened.get('rcpt_b'))!)).toEqual(Array.from(OTHER_RECEIPT));
    expect(await reopened.window()).toEqual({ from: 1_780_000_000, to: 1_780_000_060, count: 2 });
  });

  it('reclaims the space a trimmed prefix occupied without disturbing the chain', async () => {
    const dir = await emptyDir();
    let now = 1_780_000_000;
    const retention: ReceiptRetention = { maxAgeSeconds: 1_000, time: fixedClock(() => now) };
    const store = await openFileReceiptStore({ dir, retention });
    for (let i = 0; i < 10; i++) {
      await store.put(`old_${i}`, RECEIPT, now + i);
    }
    const sizeBeforeTrim = (await stat(join(dir, RECEIPT_STORE_FILE))).size;

    // The window passes over all ten, and four receipts arrive behind it. Ten dead records
    // against four live ones is the point where an append-only file has to give ground.
    now = 1_780_001_010;
    for (let i = 0; i < 4; i++) {
      await store.put(`new_${i}`, RECEIPT, now + i);
    }
    const window = await store.window();
    const head = await store.head();
    expect(window).toEqual({ from: 1_780_001_010, to: 1_780_001_013, count: 4 });
    expect((await stat(join(dir, RECEIPT_STORE_FILE))).size).toBeLessThan(sizeBeforeTrim);

    const reopened = await openFileReceiptStore({ dir, retention });
    expect(await reopened.window()).toEqual(window);
    expect(Array.from(await reopened.head())).toEqual(Array.from(head));
    expect(await reopened.get('old_0')).toBeNull();
    expect(await reopened.get('new_0')).not.toBeNull();
  });

  it('compacts under a count cap and keeps appending after the move', async () => {
    // A count cap retires far enough to trigger the store's own rewrite, which moves a new file over the
    // path between two appends, so a receipt that lands after it belongs to the file the move left.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxCount: 10, time: fixedClock(() => 1_780_000_000) },
    });
    for (let i = 0; i < 30; i++) {
      await store.put(mintedId(i), RECEIPT, 1_780_000_000);
    }
    const { trims } = (await store.chainState()).retired;
    expect(trims.length, 'a compaction ran').toBeGreaterThan(0);
    expect((await store.window()).count, 'the cap held through the rewrite').toBe(10);
    // Read back rather than counted: an append that went to the file the move replaced would have left
    // the index agreeing with itself, and only the bytes show which file took the record.
    expect(Array.from((await store.get(mintedId(29)))!)).toEqual(Array.from(RECEIPT));
  });

  it('carries a chain head that is the digest of the record just written', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    expect(Array.from(await store.head())).toEqual(Array.from(ZERO_HEAD));

    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    const afterFirst = digestOf(ZERO_HEAD, 1_780_000_000, 'rcpt_01', RECEIPT);
    expect(Array.from(await store.head())).toEqual(Array.from(afterFirst));

    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    expect(Array.from(await store.head())).toEqual(
      Array.from(digestOf(afterFirst, 1_780_000_060, 'rcpt_02', OTHER_RECEIPT)),
    );
  });

  it('makes the head a function of the records and nothing else', async () => {
    // The whole value of publishing a head is that a restore reproduces it. Anything the store
    // folds in besides the records it was handed, a path or an open time or a per-file nonce,
    // would make a faithful rebuild look like a forgery.
    const written = async (dir: string): Promise<Uint8Array> => {
      const store = await openFileReceiptStore({ dir });
      await store.put('rcpt_01', RECEIPT, 1_780_000_000);
      await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
      return store.head();
    };
    const first = await written(await emptyDir());
    expect(Array.from(await written(await emptyDir()))).toEqual(Array.from(first));

    // A rebuild that left a record out chains perfectly, so this is the only thing at the store
    // seam that says so. The removed-record test above is the half the walk does catch.
    const shortened = await openFileReceiptStore({ dir: await emptyDir() });
    await shortened.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    expect(Array.from(await shortened.head())).not.toEqual(Array.from(first));
    expect(await shortened.get('rcpt_02')).not.toBeNull();
  });
});

describe('trim records', () => {
  it('chains from the empty digest and carries the seam the survivors start from', async () => {
    // A trim record describes the records that were in front of it, and the slot it has been using
    // to say so is the one every other record spends on the digest it follows. That is why a file
    // could only ever hold one: a second has nowhere to put what it knows.
    const dir = await emptyDir();
    let now = 1_780_000_000;
    const store = await openFileReceiptStore({ dir, retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) } });
    for (let i = 0; i < 10; i++) {
      await store.put(`old_${i}`, RECEIPT, now + i);
    }
    now = 1_780_001_010;
    for (let i = 0; i < 4; i++) {
      await store.put(`new_${i}`, RECEIPT, now + i);
    }

    const records = frames(await readFile(join(dir, RECEIPT_STORE_FILE)));
    expect(records).toHaveLength(5);
    const trim = readFrame(records[0]!);
    const survivor = readFrame(records[1]!);
    expect(trim.kind).toBe(1);
    expect(trim.id).toBe('');
    expect(Array.from(trim.prev)).toEqual(Array.from(ZERO_HEAD));
    expect(Array.from(survivor.prev)).toEqual(Array.from(trim.payload.subarray(0, 32)));
    // The seam is the digest of the last record the file no longer holds, and it is the whole
    // claim the record makes, so a test that accepted zeros here would pass without checking it.
    expect(Array.from(survivor.prev)).not.toEqual(Array.from(ZERO_HEAD));
  });

  it('keeps every retirement it has ever written down, chained in the order they happened', async () => {
    // A compaction that overwrote the record the last one left would forget why the earlier
    // receipts had gone, and a store that had to say so twice had nowhere to say it. Both are the
    // same missing thing: a run of records that chain to each other instead of to the survivors.
    const dir = await twiceCompacted();
    const records = frames(await readFile(join(dir, RECEIPT_STORE_FILE)));
    expect(records).toHaveLength(3);
    const older = readFrame(records[0]!);
    const newer = readFrame(records[1]!);
    const survivor = readFrame(records[2]!);
    expect([older.kind, newer.kind, survivor.kind]).toEqual([1, 1, 0]);
    expect(Array.from(older.prev)).toEqual(Array.from(ZERO_HEAD));
    expect(Array.from(newer.prev)).toEqual(Array.from(frameDigest(records[0]!)));
    expect(Array.from(newer.digest)).toEqual(Array.from(frameDigest(records[1]!)));
    expect(Array.from(survivor.prev)).toEqual(Array.from(newer.payload.subarray(0, 32)));
    expect(Array.from(older.payload.subarray(0, 32))).not.toEqual(Array.from(survivor.prev));

    const reopened = await openFileReceiptStore({ dir });
    expect(Array.from((await reopened.get('only'))!)).toEqual(Array.from(OTHER_RECEIPT));
    expect(await reopened.window()).toEqual({ from: 1_780_002_020, to: 1_780_002_020, count: 1 });
  });

  it('names the bound that retired each receipt and the policy it retired under', async () => {
    // A surviving window cannot say which bound emptied it, and the window is all a manifest would
    // otherwise have to go on. The compaction is the one moment that knows, and the only record
    // that survives a restart knowing it, so both the pair and the policy behind it go in the file.
    const agedDir = await emptyDir();
    let now = 1_780_000_000;
    const byAge = await openFileReceiptStore({ dir: agedDir, retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) } });
    for (let i = 0; i < 10; i++) {
      await byAge.put(`old_${i}`, RECEIPT, now + i);
    }
    now = 1_780_001_010;
    for (let i = 0; i < 4; i++) {
      await byAge.put(`new_${i}`, RECEIPT, now + i);
    }

    const frame = frames(await readFile(join(agedDir, RECEIPT_STORE_FILE)))[0]!;
    const trimmed = readFrame(frame);
    expect(trimmed.payload).toHaveLength(48);
    const aged = readTrimReport(trimmed.payload);
    expect(aged.byAge).toBe(10);
    expect(aged.byCount).toBe(0);
    expect(aged.maxAgeSeconds).toBe(1_000);
    // Zero is how the record says no cap was configured. A cap of one is a different store, and a
    // reader that cannot tell the two apart cannot tell a full window from an uncapped one.
    expect(aged.maxCount).toBe(0);

    const cappedDir = await emptyDir();
    const byCount = await openFileReceiptStore({
      dir: cappedDir,
      retention: { maxCount: 4, time: fixedClock(() => 1_780_000_000) },
    });
    for (let i = 0; i < 9; i++) {
      await byCount.put(`rcpt_${i}`, RECEIPT, 1_780_000_000 + i);
    }

    const capped = readTrimReport(readFrame(frames(await readFile(join(cappedDir, RECEIPT_STORE_FILE)))[0]!).payload);
    expect(capped.byAge).toBe(0);
    expect(capped.byCount).toBe(5);
    expect(capped.maxAgeSeconds).toBe(0);
    expect(capped.maxCount).toBe(4);
  });

  it('refuses to open a store whose trim history was edited', async () => {
    // The run is the only account the file gives of the receipts it no longer holds, so it is worth
    // deleting for someone who wants a store to look smaller than it was. Each record in it names
    // the digest of the one in front of it, and the survivors name the newest seam, so taking
    // either out of a two record run leaves a link that does not close.
    const dir = await twiceCompacted();
    const file = join(dir, RECEIPT_STORE_FILE);
    const records = frames(await readFile(file));
    expect(records).toHaveLength(3);

    await writeFile(file, Buffer.concat([records[0]!, records[2]!]));
    await expect(openFileReceiptStore({ dir })).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });

    await writeFile(file, Buffer.concat([records[1]!, records[2]!]));
    await expect(openFileReceiptStore({ dir })).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });
  });
});

/**
 * A store's log holds receipt records of one kind. The bounded kind states, inside the record and inside
 * the digest the chain folds, how long that record is kept; the unbounded kind states nothing about a
 * single record. The two are read from different offsets, so a file holding both has no answer to what
 * the deployment keeps, and a store that could serve one of them would be serving bytes it had
 * interpreted by the wrong layout.
 */
describe('one record kind per store', () => {
  const BOUND_SECONDS = 300;
  const BOUNDED: ReceiptRecordKind = { kind: 'bounded', boundSeconds: BOUND_SECONDS };
  /** The whole number range the 4 byte period in a bounded record can state. */
  const WIDEST_BOUND = 4294967295;

  /**
   * The first record of a file a store writing `kind` sealed, taken out of a directory of its own. A
   * case that wants a foreign-kind record is handed bytes a real store wrote rather than a description
   * of them, which is the only way the reading under test has anything to disagree with.
   */
  async function frameSealedBy(kind: ReceiptRecordKind, id: string, receipt: Uint8Array, iat: number): Promise<Buffer> {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, receiptKind: kind });
    await store.put(id, receipt, iat);
    const frame = frames(await readFile(join(dir, RECEIPT_STORE_FILE)))[0];
    if (frame === undefined) throw new Error(`a store writing ${kind.kind} sealed no record for ${id}`);
    return frame;
  }

  const UNBOUNDED: ReceiptRecordKind = { kind: 'receipt' };

  it('reopens a store that wrote the bounded kind and serves the receipts it was given', async () => {
    const dir = await emptyDir();
    const first = await openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await first.put('rcpt_01', RECEIPT, 1_780_000_000);
    await first.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    const head = await first.head();

    const reopened = await openFileReceiptStore({ dir, receiptKind: BOUNDED });
    expect(await reopened.head()).toEqual(head);
    expect(Array.from((await reopened.get('rcpt_01'))!)).toEqual(Array.from(RECEIPT));
    expect(Array.from((await reopened.get('rcpt_02'))!)).toEqual(Array.from(OTHER_RECEIPT));
    expect(await reopened.window()).toEqual({ from: 1_780_000_000, to: 1_780_000_060, count: 2 });

    const walked: string[] = [];
    for await (const item of reopened.range(0, 2_000_000_000)) {
      walked.push(item.id);
    }
    expect(walked).toEqual(['rcpt_01', 'rcpt_02']);

    // What the file actually holds: the bounded kind's byte, the period ahead of the receipt, and the
    // receipt whole behind it. Read here from the layout rather than through the store, because the
    // claim being made is about the bytes a reader with no store has to be able to interpret.
    const records = frames(await readFile(join(dir, RECEIPT_STORE_FILE))).map(readFrame);
    expect(records.map((record) => record.kind)).toEqual([2, 2]);
    expect(records[0]!.payload.readUInt32BE(0)).toBe(BOUND_SECONDS);
    expect(Array.from(records[0]!.payload.subarray(4))).toEqual(Array.from(RECEIPT));
    expect(records[1]!.payload.readUInt32BE(0)).toBe(BOUND_SECONDS);
    expect(Array.from(records[1]!.payload.subarray(4))).toEqual(Array.from(OTHER_RECEIPT));
  });

  it('chains a bounded record the same way in both engines', async () => {
    // The mock run is a reading of the durable one, so the head it reports for the same writes has to be
    // the digest the file engine sealed over the same kind, period, stamps and ids.
    const dir = await emptyDir();
    const written = await openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await written.put('rcpt_01', RECEIPT, 1_780_000_000);
    await written.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);

    const memory = openMemoryReceiptStore({ receiptKind: BOUNDED });
    await memory.put('rcpt_01', RECEIPT, 1_780_000_000);
    await memory.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);

    expect(await memory.head()).toEqual(await written.head());
    expect(await memory.get('rcpt_01')).toEqual(Uint8Array.from(RECEIPT));
    // And the two kinds do not seal one head, which is what makes the kind byte part of the claim.
    const unbounded = openMemoryReceiptStore();
    await unbounded.put('rcpt_01', RECEIPT, 1_780_000_000);
    await unbounded.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    expect(await unbounded.head()).not.toEqual(await memory.head());
  });

  it('refuses a store whose log holds one record of the kind it does not write', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);

    const file = join(dir, RECEIPT_STORE_FILE);
    const foreign = await frameSealedBy(BOUNDED, 'rcpt_99', OTHER_RECEIPT, 1_780_000_060);
    await appendFile(file, foreign);
    const mixed = await readFile(file);

    const opened = openFileReceiptStore({ dir });
    await expect(opened).rejects.toMatchObject({ code: 'STORE_RECEIPT_KIND_MISMATCH' });
    // The record it objected to, named by id: a log with a hundred receipts and one foreign record is
    // refused for that record, and an operator has to be told which one the file does not run.
    await opened.catch((error: unknown) => {
      expect((error as Error).message).toContain('rcpt_99');
      expect((error as Error).message).toContain('bounded');
    });
    // Refusing leaves the file as found, because the mixture is the evidence the refusal is read from.
    expect(await readFile(file)).toEqual(mixed);
  });

  it('refuses the same mixture seen from the other store', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);

    const file = join(dir, RECEIPT_STORE_FILE);
    const foreign = await frameSealedBy(UNBOUNDED, 'rcpt_legacy', OTHER_RECEIPT, 1_780_000_060);
    await appendFile(file, foreign);

    const opened = openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await expect(opened).rejects.toMatchObject({ code: 'STORE_RECEIPT_KIND_MISMATCH' });
    await opened.catch((error: unknown) => {
      expect((error as Error).message).toContain('rcpt_legacy');
    });
  });

  it('refuses a log that holds only the kind this store does not write', async () => {
    // Not a mixture, and refused for the same reason: the store would be reading a period off bytes that
    // state none, and serving four bytes of a receipt as part of the record before it.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);

    const opened = openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await expect(opened).rejects.toMatchObject({ code: 'STORE_RECEIPT_KIND_MISMATCH' });
    await opened.catch((error: unknown) => {
      expect((error as Error).message).toContain('rcpt_01');
    });
  });

  it('refuses a kind byte the framing defines no reading for, once a frame verifies', async () => {
    // The framing states three `kind` values, so a fourth is a byte no reading of a payload follows
    // from. No store writes one, so a reader only ever meets it in bytes something else put on the
    // volume, and the case has to be a record that tells the truth about itself: an edited kind byte
    // alone stops at the digest, which is the other refusal, and the reading below arrives behind it.
    const UNDEFINED_KIND = 3;
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    const log = await readFile(join(dir, RECEIPT_STORE_FILE));

    const edited = Buffer.from(await frameSealedBy(UNBOUNDED, 'rcpt_unreadable', OTHER_RECEIPT, 1_780_000_060));
    edited.writeUInt8(UNDEFINED_KIND, 4);
    const resealed = Buffer.from(edited);
    Buffer.from(frameDigest(resealed)).copy(resealed, resealed.length - 32);

    const editedDir = await emptyDir();
    await writeFile(join(editedDir, RECEIPT_STORE_FILE), Buffer.concat([log, edited]));
    await expect(openFileReceiptStore({ dir: editedDir })).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });

    const foreignDir = await emptyDir();
    await writeFile(join(foreignDir, RECEIPT_STORE_FILE), Buffer.concat([log, resealed]));
    const opened = openFileReceiptStore({ dir: foreignDir });
    await expect(opened).rejects.toMatchObject({ code: 'STORE_RECEIPT_KIND_MISMATCH' });
    await opened.catch((error: unknown) => {
      // Named by id and byte like any other kind refusal, and spelled as what it is rather than as one
      // of the two kinds, because a reader that guessed which kind the writer meant would be guessing.
      const message = (error as Error).message;
      expect(message).toContain('rcpt_unreadable');
      expect(message).toContain(`kind ${String(UNDEFINED_KIND)}, which this record layout defines no reading for`);
    });
  });

  it('refuses a bounded record whose payload is shorter than the period its kind states', async () => {
    // Every check that reads this frame's shape passes: its length, its digest and its link are its own.
    // What cannot be read out of it is its receipt, because the kind byte says a 4 byte period sits at
    // the front of a payload with room for 2 bytes in it. Past that answer the store would place the
    // receipt four bytes behind the payload's start and hand back nothing.
    const BOUNDED_KIND_BYTE = 2;
    const stubPayload = Buffer.from(RECEIPT.subarray(0, 2));
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    const log = await readFile(join(dir, RECEIPT_STORE_FILE));
    const last = frames(log).at(-1)!;
    const truncated = handSealedFrame(
      BOUNDED_KIND_BYTE,
      last.subarray(last.length - 32),
      1_780_000_060,
      'rcpt_no_period_room',
      stubPayload,
    );
    await writeFile(join(dir, RECEIPT_STORE_FILE), Buffer.concat([log, truncated]));

    const opened = openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await expect(opened).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });
    await opened.catch((error: unknown) => {
      const message = (error as Error).message;
      expect(message).toContain(`at byte ${String(log.length)}`);
      expect(message).toContain('carries 2 payload bytes, which is fewer than the 4 its own period needs');
    });

    // How wide a payload has to be comes off the record's own kind byte rather than off the
    // configuration, so a store running the other kind answers the same bytes with the same refusal and
    // never reaches the kind question: a frame lying about itself is settled before whose log it is.
    const foreignDir = await emptyDir();
    await writeFile(
      join(foreignDir, RECEIPT_STORE_FILE),
      handSealedFrame(BOUNDED_KIND_BYTE, ZERO_HEAD, 1_780_000_000, 'rcpt_no_period_room', stubPayload),
    );
    const foreign = openFileReceiptStore({ dir: foreignDir });
    await expect(foreign).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });
    await foreign.catch((error: unknown) => {
      expect((error as Error).message).toContain('carries 2 payload bytes, which is fewer than the 4 its own period needs');
    });

    // And refusing leaves the bytes on the volume, as every other chain refusal does.
    expect(await readFile(join(dir, RECEIPT_STORE_FILE))).toEqual(Buffer.concat([log, truncated]));
  });

  it('reads a run of trim records as the store\'s own bookkeeping and not as a second kind', async () => {
    // Two retirements and one receipt, which is one kind of receipt record. The refusal below is raised
    // at the receipt and not at the run in front of it, which is the difference between a rule about
    // kinds and a rule that counts whatever a scan happened to meet first.
    const dir = await twiceCompacted();
    const reopened = await openFileReceiptStore({ dir });
    expect(Array.from((await reopened.get('only'))!)).toEqual(Array.from(OTHER_RECEIPT));
    expect((await reopened.chainState()).retired.trims).toHaveLength(2);

    const file = join(dir, RECEIPT_STORE_FILE);
    const records = frames(await readFile(file));
    const trimBytes = records[0]!.length + records[1]!.length;

    const opened = openFileReceiptStore({ dir, receiptKind: BOUNDED });
    await expect(opened).rejects.toMatchObject({ code: 'STORE_RECEIPT_KIND_MISMATCH' });
    await opened.catch((error: unknown) => {
      const message = (error as Error).message;
      expect(message).toContain('only');
      // The byte the refusal names is the one the trim run ends at: the run was read, accepted, and
      // never counted as a kind of receipt record.
      expect(Number(/at byte (\d+)/u.exec(message)![1])).toBe(trimBytes);
    });
  });

  it('round-trips the whole range the period can state', async () => {
    for (const boundSeconds of [1, BOUND_SECONDS, WIDEST_BOUND]) {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, receiptKind: { kind: 'bounded', boundSeconds } });
      await store.put('rcpt_01', RECEIPT, 1_780_000_000);
      const payload = readFrame(frames(await readFile(join(dir, RECEIPT_STORE_FILE)))[0]!).payload;
      expect(payload.readUInt32BE(0)).toBe(boundSeconds);
      expect(Array.from(payload.subarray(4))).toEqual(Array.from(RECEIPT));
    }
  });

  it('refuses a bound at or above the store\'s own durability window', async () => {
    const dir = await emptyDir();
    // Equal to the window, and longer than it: the window is what retires the record, so in both cases
    // the file drops the record no later than the instant its own period says to keep it, and the stated
    // bound could never be seen to bind. Honouring it as written would widen the window the deployment
    // declared to fit a bound nobody asked the store to enforce.
    for (const boundSeconds of [100, 101, 86_400]) {
      await expect(
        openFileReceiptStore({ dir, retention: { maxAgeSeconds: 100 }, receiptKind: { kind: 'bounded', boundSeconds } }),
      ).rejects.toMatchObject({ code: 'RECORD_BOUND_REDUNDANT' });
    }

    // One second inside the window is a statement the window does not make, and the store opens.
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 100, time: fixedClock(() => 1_780_000_000) },
      receiptKind: { kind: 'bounded', boundSeconds: 99 },
    });
    await store.put('aged', OTHER_RECEIPT, 1_779_999_800);
    await store.put('fresh', RECEIPT, 1_780_000_000);
    // What retires the aged receipt is the window, and nothing reads the period off the record: the
    // bound a bounded record states is that record's own statement, and the retention manifest reports
    // the window rather than the period.
    expect(await store.get('aged')).toBeNull();
    expect(Array.from((await store.get('fresh'))!)).toEqual(Array.from(RECEIPT));
  });

  it('refuses a bound the record\'s field cannot state, before it writes anything', async () => {
    const dir = await emptyDir();
    for (const boundSeconds of [0, -1, 1.5, WIDEST_BOUND + 1, Number.MAX_SAFE_INTEGER, Number.NaN]) {
      await expect(
        openFileReceiptStore({ dir, receiptKind: { kind: 'bounded', boundSeconds } }),
      ).rejects.toMatchObject({ code: 'RECORD_BOUND_OUT_OF_RANGE' });
    }
    // Saturating the way a trim's counters do would publish a period nobody chose, and leaving it to the
    // buffer would surface a range error from inside an append. Neither reaches the volume: the pairing is
    // refused before a byte of the store file is opened, so a deployment that mistyped a bound has
    // created nothing to explain later.
    expect(await readdir(dir)).toEqual([]);
  });

  it('refuses the same two bounds in the memory engine', async () => {
    // The twin takes the choice at configuration too, so a pairing that cannot be read off a file cannot
    // be constructed in memory either, and a mock run cannot reach a state the durable one refuses.
    expect(() => openMemoryReceiptStore({ receiptKind: { kind: 'bounded', boundSeconds: 0 } })).toThrow(
      /RECORD_BOUND_OUT_OF_RANGE/u,
    );
    expect(() =>
      openMemoryReceiptStore({ retention: { maxAgeSeconds: 60 }, receiptKind: { kind: 'bounded', boundSeconds: 60 } }),
    ).toThrow(/RECORD_BOUND_REDUNDANT/u);

    const store = openMemoryReceiptStore({ receiptKind: { kind: 'bounded', boundSeconds: 30 } });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    expect(Array.from((await store.get('rcpt_01'))!)).toEqual(Array.from(RECEIPT));
  });
});

describe('chain state', () => {
  const STAMP = 1_780_000_000;

  it('anchors an empty store at its own head, so a reader has one rule not two', async () => {
    // With nothing retained there is no oldest record to take a predecessor from. Reporting the
    // head means recomputing forward over zero items returns the anchor unchanged and the check
    // the populated case passes is the same check this one passes.
    const store = openMemoryReceiptStore();
    const state = await store.chainState();
    expect(Array.from(state.anchor)).toEqual(Array.from(await store.head()));
    expect(state.retired).toEqual({ byAge: 0, byCount: 0, trims: [] });
  });

  it('credits a retirement to the age bound that caused it', async () => {
    // window() can only report what survives, and a window that starts after its own cutoff is
    // equally consistent with an old quiet store and with a cap that evicted most of a young one.
    // Only the code that dropped the record knows which, so that is where the split has to come from.
    const store = openMemoryReceiptStore({
      retention: { maxAgeSeconds: 3_600, maxCount: 100, time: fixedClock(() => 1_780_000_000) },
    });
    await store.put('expired', RECEIPT, 1_779_996_399);
    await store.put('recent', OTHER_RECEIPT, 1_780_000_000);

    expect((await store.window()).count).toBe(1);
    expect(await store.chainState()).toMatchObject({
      retired: { byAge: 1, byCount: 0, trims: [] },
    });
  });

  it('publishes an anchor the retained receipts chain forward to the head from', async () => {
    // The whole reason an anchor is worth publishing is that a reader holding a pack and nothing
    // else can start at the anchor, recompute a digest per receipt, and land on the head. That is
    // a proof rather than a promise, and it only works if the anchor is the predecessor of the
    // oldest retained receipt rather than wherever the chain happens to have finished.
    const store = openMemoryReceiptStore({ retention: { maxCount: 2, time: fixedClock(() => 1_780_000_000) } });
    await store.put('rcpt_01', RECEIPT, 1_780_000_000);
    await store.put('rcpt_02', OTHER_RECEIPT, 1_780_000_060);
    await store.put('rcpt_03', RECEIPT, 1_780_000_120);

    const retained: { id: string; iat: number; receipt: Uint8Array }[] = [];
    for await (const item of store.range(0, 2_000_000_000)) {
      retained.push(item);
    }
    expect(retained.map((item) => item.id)).toEqual(['rcpt_02', 'rcpt_03']);

    let prev = (await store.chainState()).anchor;
    for (const item of retained) {
      prev = digestOf(prev, item.iat, item.id, item.receipt);
    }
    expect(Array.from(prev)).toEqual(Array.from(await store.head()));
  });

  it('retires a prefix of the chain even when the timestamps do not line up that way', async () => {
    // Three completions whose stamps were taken out of order: the oldest-dated receipt sits in the
    // middle of the chain, so a policy that reads it as the oldest record would leave a hole where
    // it stood. A hole is what the chain exists to make visible, and a retained set with one in it
    // cannot be walked from any anchor to any head, so the store has to retire up to the chain and
    // no further than the chain.
    const store = openMemoryReceiptStore({ retention: { maxCount: 2, time: fixedClock(() => 1_780_000_000) } });
    await store.put('rcpt_c', RECEIPT, 1_780_000_120);
    await store.put('rcpt_a', OTHER_RECEIPT, 1_780_000_000);
    await store.put('rcpt_b', RECEIPT, 1_780_000_060);

    const retained: { id: string; iat: number; receipt: Uint8Array }[] = [];
    for await (const item of store.range(0, 2_000_000_000)) {
      retained.push(item);
    }
    const state = await store.chainState();
    let prev = state.anchor;
    for (const item of retained) {
      prev = digestOf(prev, item.iat, item.id, item.receipt);
    }
    expect(Array.from(prev)).toEqual(Array.from(await store.head()));
  });

  it('walks a compacted store from its anchor to its head after a restart', async () => {
    // The anchor is only worth publishing if a reader holding nothing but the pack can start at it
    // and land on the head, and the store cannot answer that from memory: the receipts the chain
    // starts from are no longer in the file, so the digest has to have been written down before
    // they went.
    const dir = await emptyDir();
    let now = 1_780_000_000;
    const retention = { maxAgeSeconds: 1_000, time: fixedClock(() => now) };
    const written = await openFileReceiptStore({ dir, retention });
    for (let i = 0; i < 10; i++) {
      await written.put(`old_${i}`, RECEIPT, now + i);
    }
    now = 1_780_001_010;
    for (let i = 0; i < 4; i++) {
      await written.put(`new_${i}`, OTHER_RECEIPT, now + i);
    }

    const store = await openFileReceiptStore({ dir, retention });
    const retained: { id: string; iat: number; receipt: Uint8Array }[] = [];
    for await (const item of store.range(0, 2_000_000_000)) {
      retained.push(item);
    }
    expect(retained.map((item) => item.id)).toEqual(['new_0', 'new_1', 'new_2', 'new_3']);

    let prev = (await store.chainState()).anchor;
    for (const item of retained) {
      prev = digestOf(prev, item.iat, item.id, item.receipt);
    }
    expect(Array.from(prev)).toEqual(Array.from(await store.head()));
  });

  it('states what a restarted store retired, and why', async () => {
    // Nothing in the surviving window says which bound emptied it, and the process that applied the
    // bound is gone. This is the one place the answer outlives it.
    const dir = await emptyDir();
    let now = 1_780_000_000;
    const retention = { maxAgeSeconds: 1_000, maxCount: 100, time: fixedClock(() => now) };
    const written = await openFileReceiptStore({ dir, retention });
    for (let i = 0; i < 10; i++) {
      await written.put(`old_${i}`, RECEIPT, now + i);
    }
    now = 1_780_001_010;
    for (let i = 0; i < 4; i++) {
      await written.put(`new_${i}`, RECEIPT, now + i);
    }

    const store = await openFileReceiptStore({ dir, retention });
    const state = await store.chainState();
    expect(state.retired.trims).toEqual([
      { at: 1_780_001_010, byAge: 10, byCount: 0, under: { maxAgeSeconds: 1_000, maxCount: 100 } },
    ]);
    expect(state.retired.byAge).toBe(10);
    expect(state.retired.byCount).toBe(0);
    // The equation a pack generator can assert and a verifier can re-check without being told the
    // traffic: what is served plus what left is everything that was ever issued.
    expect((await store.window()).count + state.retired.byAge + state.retired.byCount).toBe(14);
  });

  it('attributes the same retirements after the walk is rewritten', async () => {
    // Twenty records, five of them older than the age bound and the whole set above the count bound: one
    // prefix leaves, and which records left for age and which for count is what a retention manifest reports.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 60, maxCount: 12, time: fixedClock(() => STAMP + 100) },
    });
    for (let i = 0; i < 20; i++) await store.put(mintedId(i), RECEIPT, STAMP + i * 8);
    const retired = await store.chainState();
    expect(retired.retired.byAge).toBe(5);
    expect(retired.retired.byCount).toBe(3);
    expect((await store.window()).count).toBe(12);
  });

  it('retires a prefix and never a hole when two stamps are out of order', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 60, maxCount: 10, time: fixedClock(() => STAMP + 100) },
    });
    await store.put(mintedId(0), RECEIPT, STAMP + 500);
    await store.put(mintedId(1), RECEIPT, STAMP);
    await store.put(mintedId(2), RECEIPT, STAMP + 10);
    const window = await store.window();
    expect(window.count, 'the old record behind a fresh one is kept, not cut out').toBe(3);
    expect(await store.get(mintedId(0)), 'the first record still serves').not.toBeNull();
  });

  it('retires to the count cap when the records over it are not the oldest-dated', async () => {
    // A cap speaks about how many receipts are served, so a stamp out of chain order cannot buy a record a
    // place in the retained set: the retirement stops at the first record it keeps, and what is left fits.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 60, maxCount: 1, time: fixedClock(() => STAMP + 100) },
    });
    await store.put(mintedId(0), RECEIPT, STAMP + 100);
    await store.put(mintedId(1), RECEIPT, STAMP);
    await store.put(mintedId(2), RECEIPT, STAMP + 90);
    expect((await store.window()).count, 'a retained set above its cap is a cap that did not bind').toBe(1);
    expect(await store.get(mintedId(2)), 'the record the prefix leaves is the one still served').not.toBeNull();
    expect(await store.get(mintedId(0)), 'the front gave way to the cap, not to its stamp').toBeNull();
  });
});

/**
 * A suspension is a deployment's answer about one record, handed to the store and held by nothing in
 * it. Every case here opens a real store and appends through it, because what a hold owes is the set a
 * store serves and the bytes it writes, not a predicate's return value.
 */
describe('a retirement the store is told to suspend', () => {
  const STAMP = 1_780_000_000;
  /** Every case configures the same window, so the only variable is what covers a stamp. */
  const WINDOW_SECONDS = 1_000;
  /** One instant past the whole aged run, so each `old_` record is outside the window when read. */
  const AGED_AT = STAMP + WINDOW_SECONDS + 10;

  /** The suspension a case wants: it covers exactly the stamps it is handed. */
  function holding(stamps: Iterable<number>): HoldSuspension {
    const covered = new Set(stamps);
    return { covers: (iat: number) => covered.has(iat) };
  }

  /** Ten receipts past their window and four inside it, chained in that order. */
  async function agedThenFresh(store: ReceiptStore): Promise<void> {
    for (let i = 0; i < 10; i++) {
      await store.put(`old_${i}`, RECEIPT, STAMP + i);
    }
    for (let i = 0; i < 4; i++) {
      await store.put(`new_${i}`, OTHER_RECEIPT, AGED_AT + i);
    }
  }

  it('keeps the whole prefix when the front of the chain is covered', async () => {
    // The walk stops at the first record the policy may not give up, so a hold naming one aged receipt
    // keeps every aged record chained after it too. That is the prefix rule's own conservative half: a
    // chain tolerates losing a prefix and nothing else, so a store cannot keep one aged record without
    // keeping the run behind it.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: WINDOW_SECONDS, time: fixedClock(() => AGED_AT) },
      hold: holding([STAMP]),
    });
    await agedThenFresh(store);

    expect(await store.window()).toEqual({ from: STAMP, to: AGED_AT + 3, count: 14 });
    expect(await store.get('old_5'), 'past its window, and served, because its predecessor is held').not.toBeNull();
    expect((await store.chainState()).retired).toEqual({ byAge: 0, byCount: 0, trims: [] });
  });

  it('leaves a count cap unmet when the front of the chain is covered', async () => {
    // A cap counts what a caller would be served, so it cannot be met by retiring past a record the
    // deployment is holding. The cap reading short is the same cost as the aged records above, and it
    // falls on the side that keeps data.
    const retention: ReceiptRetention = { maxCount: 4, time: fixedClock(() => STAMP) };
    const heldDir = await emptyDir();
    const held = await openFileReceiptStore({ dir: heldDir, retention, hold: holding([STAMP]) });
    for (let i = 0; i < 9; i++) {
      await held.put(`rcpt_${i}`, RECEIPT, STAMP + i);
    }
    expect((await held.window()).count, 'a cap that bound past a held record bound the wrong set').toBe(9);
    expect((await held.chainState()).retired).toEqual({ byAge: 0, byCount: 0, trims: [] });

    const unheldDir = await emptyDir();
    const unheld = await openFileReceiptStore({ dir: unheldDir, retention });
    for (let i = 0; i < 9; i++) {
      await unheld.put(`rcpt_${i}`, RECEIPT, STAMP + i);
    }
    expect((await unheld.window()).count, 'the same nine receipts answer the cap with nothing held').toBe(4);
  });

  it('writes the same file when the suspension covers nothing', async () => {
    // An answer of false has to be indistinguishable from no suspension at all, down to the bytes: the
    // predicate is asked about every record the walk reaches, and a store that kept a receipt nobody
    // held would serve a set that depends on a wiring detail rather than on a deployment's instruction.
    const written = async (hold: HoldSuspension | undefined): Promise<Buffer> => {
      const dir = await emptyDir();
      let now = STAMP;
      const retention: ReceiptRetention = { maxAgeSeconds: WINDOW_SECONDS, time: fixedClock(() => now) };
      const store = await openFileReceiptStore({ dir, retention, ...(hold === undefined ? {} : { hold }) });
      for (let i = 0; i < 10; i++) {
        await store.put(`old_${i}`, RECEIPT, STAMP + i);
      }
      now = AGED_AT;
      for (let i = 0; i < 4; i++) {
        await store.put(`new_${i}`, RECEIPT, now + i);
      }
      return readFile(join(dir, RECEIPT_STORE_FILE));
    };

    expect(await written({ covers: () => false })).toEqual(await written(undefined));
  });

  it('states the policy it was configured with in the trim record, held or not', async () => {
    // The half a suspension must not reach: keeping a receipt is not a longer window. The period and
    // the cap a compaction writes down are the ones the deployment configured, and they are what a
    // reader weighs a duty against, so numbers moved by a hold would extend a stated period in silence.
    const write = async (hold: HoldSuspension | undefined): Promise<{ file: Buffer; served: number; from: number }> => {
      const dir = await emptyDir();
      let now = STAMP;
      const retention: ReceiptRetention = { maxAgeSeconds: WINDOW_SECONDS, time: fixedClock(() => now) };
      const store = await openFileReceiptStore({ dir, retention, hold });
      for (let i = 0; i < 20; i++) {
        await store.put(`old_${i}`, RECEIPT, now + i);
      }
      // The instant moves only once the aged run is filed, so retirement falls on the whole run at the
      // append that sees it: one prefix, and one compaction to write it down.
      now = STAMP + 1_100;
      for (let i = 0; i < 10; i++) {
        await store.put(`new_${i}`, RECEIPT, now + i);
      }
      const window = await store.window();
      return {
        file: await readFile(join(dir, RECEIPT_STORE_FILE)),
        served: window.count,
        from: window.from,
      };
    };

    // Held at the last aged record, so both stores retire a prefix, both compact, and only the length
    // of what left differs.
    const withHold = await write(holding([STAMP + 19]));
    const without = await write(undefined);
    const heldTrim = readTrimReport(readFrame(frames(withHold.file)[0]!).payload);
    const plainTrim = readTrimReport(readFrame(frames(without.file)[0]!).payload);
    expect({ maxAgeSeconds: heldTrim.maxAgeSeconds, maxCount: heldTrim.maxCount }).toEqual({
      maxAgeSeconds: WINDOW_SECONDS,
      maxCount: 0,
    });
    expect([heldTrim.maxAgeSeconds, heldTrim.maxCount]).toEqual([plainTrim.maxAgeSeconds, plainTrim.maxCount]);
    expect([heldTrim.byAge, heldTrim.byCount, plainTrim.byAge, plainTrim.byCount]).toEqual([19, 0, 20, 0]);
    expect(withHold.served).toBe(11);
    expect(without.served).toBe(10);
    expect(withHold.from, 'the held record is the oldest one its store serves').toBe(STAMP + 19);
    expect(without.from, 'the same file with nothing held starts at the fresh run').toBe(STAMP + 1_100);
  });

  it('holds the same prefix in the in-process engine', async () => {
    // Two engines and one rule: a mock run serving a different set from the durable one would stop
    // being a reading of it, and `--mock` is how a deployment rehearses the store it is about to open.
    const retention: ReceiptRetention = { maxAgeSeconds: WINDOW_SECONDS, time: fixedClock(() => AGED_AT) };
    const memory = openMemoryReceiptStore({ retention, hold: holding([STAMP]) });
    await agedThenFresh(memory);
    const ids: string[] = [];
    for await (const item of memory.range(0, 2_000_000_000)) {
      ids.push(item.id);
    }
    expect(ids).toEqual([
      ...Array.from({ length: 10 }, (_, i) => `old_${i}`),
      ...Array.from({ length: 4 }, (_, i) => `new_${i}`),
    ]);
    expect((await memory.chainState()).retired).toEqual({ byAge: 0, byCount: 0, trims: [] });

    const dir = await emptyDir();
    const fileStore = await openFileReceiptStore({ dir, retention, hold: holding([STAMP]) });
    await agedThenFresh(fileStore);
    expect(await memory.window()).toEqual(await fileStore.window());
  });

  it('consults the suspension at the opening, over a file that aged while nothing was running', async () => {
    // A deployment that was down over a weekend has aged receipts on a volume, and the opening is the
    // only caller that prunes them. A hold wired into the append path alone would let that restart
    // serve nothing, which is as good as the deletion the hold exists to prevent.
    const dir = await emptyDir();
    // Written under no retention at all, so every one of the fourteen records reaches the file.
    const written = await openFileReceiptStore({ dir });
    await agedThenFresh(written);
    const retention: ReceiptRetention = { maxAgeSeconds: WINDOW_SECONDS, time: fixedClock(() => AGED_AT) };

    const held = await openFileReceiptStore({ dir, retention, hold: holding([STAMP]) });
    expect((await held.window()).count, 'the prefix survived the opening it was held through').toBe(14);

    const unheld = await openFileReceiptStore({ dir, retention });
    expect((await unheld.window()).count, 'the same file answers its window with nothing held').toBe(4);
  });

  it('refuses the opening of a held set that stands past its durability bound', async () => {
    // The pairing the opening refuses by, arrived at through a suspension rather than through traffic:
    // the held prefix survives, the set stands one receipt past the bound configured beside the same
    // period, and that period takes more receipts than the bound holds. A run that has reached this
    // state has already answered the question, so the refusal belongs here, before a completion is
    // served from a set the deployment cannot keep, and not at the first request that asks.
    const dir = await emptyDir();
    const written = await openFileReceiptStore({ dir });
    await agedThenFresh(written);
    const file = join(dir, RECEIPT_STORE_FILE);
    const bytes = await readFile(file);
    // Fourteen retained receipts span 1,013 seconds and the period asks for 1,000 of them, so the rate
    // these stamps state takes ceil(13 * 1000 / 1013) + 1 = 14 receipts and the bound is thirteen.
    const retention: ReceiptRetention = {
      maxAgeSeconds: WINDOW_SECONDS,
      maxCount: 13,
      time: fixedClock(() => AGED_AT),
    };

    const message = await openFileReceiptStore({ dir, retention, hold: holding([STAMP]) }).then(
      () => 'opened, no refusal',
      (error: unknown) => (error as Error).message,
    );
    // Both counts, printed as the two numbers they are, so the set is legible off the line beside the
    // bound it stands past, and the shortfall the same arithmetic worked out.
    expect(message).toContain('holds 14 receipts against its durability bound of 13 receipts');
    expect(message).toContain('the configured period is 1000 seconds, which takes 14 receipts');
    expect(message).toContain('short by 1 receipts');
    expect(message).toContain('RETENTION_WINDOW_UNHOLDABLE');
    // The held set is the evidence the refusal reads, so a refused opening leaves it byte for byte.
    expect(await readFile(file)).toEqual(bytes);
  });

  it('opens the same volume below the bound the held set stands past', async () => {
    // The unheld pairing of one file and the same two bounds, which is the state this door refuses
    // never: the prefix retires as its period says, the set sits under the bound, and a store shedding
    // what it was configured to shed has nothing asked of it however narrow its stamps are.
    const dir = await emptyDir();
    const written = await openFileReceiptStore({ dir });
    await agedThenFresh(written);
    const retention: ReceiptRetention = {
      maxAgeSeconds: WINDOW_SECONDS,
      maxCount: 13,
      time: fixedClock(() => AGED_AT),
    };

    const reopened = await openFileReceiptStore({ dir, retention });
    expect(await reopened.window()).toEqual({ from: AGED_AT, to: AGED_AT + 3, count: 4 });
  });

  it('counts the retained entries a suspension keeps that its bounds would have given up', async () => {
    // The reading the gateway's refusal quotes, taken off the store's own index rather than off the
    // predicate: the held pairing keeps the ten aged receipts its period says to shed, and the same
    // file with nothing handed to it answers zero beside a set of four. The bound is set wide enough
    // here that this is the count being read, not the opening being refused.
    const dir = await emptyDir();
    const written = await openFileReceiptStore({ dir });
    await agedThenFresh(written);
    const retention: ReceiptRetention = {
      maxAgeSeconds: WINDOW_SECONDS,
      maxCount: 20,
      time: fixedClock(() => AGED_AT),
    };

    const held = await openFileReceiptStore({ dir, retention, hold: holding([STAMP]) });
    expect(await held.retainedBySuspension(), 'the aged prefix is what the suspension kept').toBe(10);

    const unheld = await openFileReceiptStore({ dir, retention });
    expect(await unheld.retainedBySuspension(), 'nothing was handed, so nothing was kept by it').toBe(0);

    // The count cap is the other bound a suspension leaves unmet, and the same reading counts it: nine
    // receipts against a cap of four, the whole run held back from the walk by one covered stamp.
    const capped = openMemoryReceiptStore({
      retention: { maxCount: 4, time: fixedClock(() => STAMP) },
      hold: holding([STAMP]),
    });
    for (let i = 0; i < 9; i++) {
      await capped.put(`rcpt_${String(i)}`, RECEIPT, STAMP + i);
    }
    expect(await capped.retainedBySuspension(), 'the cap would have given up five of the nine').toBe(5);
  });

  it('consults it on the append that lands, and on the append after a release', async () => {
    // The other moment a prefix is applied is the instant a record lands, and a hold that arrives or
    // leaves between two appends has to be read at each one rather than once at the opening.
    const covered = new Set<number>();
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: WINDOW_SECONDS, time: fixedClock(() => AGED_AT) },
      hold: { covers: (iat: number) => covered.has(iat) },
    });
    for (let i = 0; i < 3; i++) {
      await store.put(`old_${i}`, RECEIPT, STAMP + i);
    }
    expect((await store.window()).count, 'an aged record retires as fast as it arrives when nothing covers it').toBe(0);

    covered.add(STAMP + 9);
    await store.put('held', RECEIPT, STAMP + 9);
    expect((await store.window()).count, 'the covered record stops the append path as it stops the opening').toBe(1);

    covered.clear();
    // Aged, and landing behind the held record, so the walk reaches the held one first: the release
    // gives up the prefix, and the record that arrived after it leaves with the prefix.
    await store.put('last', RECEIPT, STAMP + 5);
    expect((await store.window()).count, 'a released suspension retires the prefix on the next append').toBe(0);
  });
});

describe('a stamp the record cannot state', () => {
  /** Four instants the 8-byte field has no spelling for, and the largest one it has a spelling for. */
  const REFUSED = [1.5, -1, Number.MAX_SAFE_INTEGER + 1, Number.NaN];

  it('is refused by the file engine before a byte reaches the file', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    for (const iat of REFUSED) {
      await expect(store.put('rcpt_bad', RECEIPT, iat)).rejects.toMatchObject({
        code: 'RECORD_STAMP_OUT_OF_RANGE',
      });
    }
    // Refusing has to cost nothing. An append that stopped after its first bytes is the one shape the
    // walk repairs rather than reports, so a record written and then objected to would read back as an
    // interrupted append and take its own tail off the file.
    expect((await stat(join(dir, RECEIPT_STORE_FILE))).size).toBe(0);
    expect(await store.window()).toEqual({ from: 0, to: 0, count: 0 });
    expect(Array.from(await store.head())).toEqual(Array.from(ZERO_HEAD));

    await store.put('rcpt_max', RECEIPT, Number.MAX_SAFE_INTEGER);
    expect(await store.window()).toEqual({ from: Number.MAX_SAFE_INTEGER, to: Number.MAX_SAFE_INTEGER, count: 1 });
    // Reopening is the check that the refusals left a file rather than a promise: the walk has to read
    // the one record back and call the chain whole.
    const reopened = await openFileReceiptStore({ dir });
    expect(Array.from((await reopened.get('rcpt_max'))!)).toEqual(Array.from(RECEIPT));
  });

  it('is refused by the memory engine without moving the chain', async () => {
    const store = openMemoryReceiptStore();
    await store.put('rcpt_first', RECEIPT, 1_780_000_000);
    const head = await store.head();
    for (const iat of REFUSED) {
      await expect(store.put('rcpt_bad', RECEIPT, iat)).rejects.toMatchObject({
        code: 'RECORD_STAMP_OUT_OF_RANGE',
      });
    }
    // The receipt before them still chains, and the refused id was never filed under it: a head that
    // moved on a record nobody holds the id for would be a hole the chain exists to make visible.
    expect(Array.from(await store.head())).toEqual(Array.from(head));
    expect(await store.get('rcpt_bad')).toBeNull();
    expect((await store.window()).count).toBe(1);
  });
});

describe('the window a store is configured to hold', () => {
  /** Five years of whole 365-day years, the multi-year period a count bound is asked to cover. */
  const FIVE_YEARS_SECONDS = 5 * 365 * 24 * 60 * 60;
  /**
   * The volume this repository states for one gateway address: 6,000 requests a minute, which
   * `DEFAULT_PEER_RATE` in `gateway/src/access.ts` and section 1 of `docs/access-control.md` both read
   * as a hundred requests a second sustained. A receipt is issued per admitted request, so a single busy
   * address fills a store at this rate and a deployment behind one reverse proxy, which is the shape that
   * document names, serves all of its traffic through it. Past one address the store fills faster, which
   * only ever raises the count a window takes.
   *
   * This number is used at the arithmetic, not at the disk. The file store fsyncs every append it makes,
   * which is the durability the receipts depend on and is not the thing these cases are about, so a
   * fixture that wrote a second of measured traffic through the store spent its budget on syncs: at a
   * hundred appends two of the cases below exceeded the runner's default window while the same rules pass
   * on ten. The rate rule is therefore asserted whole, at this number, in the case that derives a count
   * from a period and a spacing with no file in sight.
   */
  const MEASURED_RECEIPTS_PER_SECOND = 100;
  /** Receipts in a fixture that ends up at its bound: ten, the size every other case here writes. */
  const FIXTURE_RECEIPTS = 10;
  /** The bound those fixtures sit at, so the pairing this unit refuses is the one being exercised. */
  const FIXTURE_BOUND = FIXTURE_RECEIPTS / 2;
  /** One instant, because a burst inside a second does not cross a second boundary. */
  const STAMP = 1_780_000_000;
  /**
   * The stop for a case that opens a real file: ten durable appends and up to three opens cost well under
   * a tenth of this locally, and the runner is slower per sync by a wide margin, so this is the room to
   * reach the stop rather than a ceiling raised to hide a slow case.
   */
  const FILE_CASE_TIMEOUT = 15_000;

  /** `count` receipts, all stamped at one instant. */
  async function burst(store: ReceiptStore, count: number): Promise<void> {
    for (let i = 0; i < count; i++) {
      await store.put(`rcpt_${String(i).padStart(3, '0')}`, RECEIPT, STAMP);
    }
  }

  it('refuses to open a bound that cannot hold the five-year period beside it', { timeout: FILE_CASE_TIMEOUT }, async () => {
    // The pairing this unit exists to stop: a period configured in years and a storage bound
    // configured in receipts, with the traffic to show that the second cannot cover the first. It is
    // the reopening that knows, because the rate is the file's own.
    const dir = await emptyDir();
    const retention: ReceiptRetention = {
      maxAgeSeconds: FIVE_YEARS_SECONDS,
      maxCount: FIXTURE_BOUND,
      time: fixedClock(() => STAMP + 10),
    };
    const written = await openFileReceiptStore({ dir, retention });
    await burst(written, FIXTURE_RECEIPTS);
    expect(await written.window()).toEqual({ from: STAMP, to: STAMP, count: FIXTURE_BOUND });

    const file = join(dir, RECEIPT_STORE_FILE);
    const bytes = await readFile(file);
    await expect(openFileReceiptStore({ dir, retention })).rejects.toMatchObject({
      code: 'RETENTION_WINDOW_UNHOLDABLE',
    });
    // A refused opening has to leave the file as it found it: this is the one moment an operator learns
    // the pairing was wrong, and the receipts are the evidence for it.
    expect(await readFile(file)).toEqual(bytes);
    expect(frames(bytes)).toHaveLength(FIXTURE_RECEIPTS);
  });

  it('names the period, the bound and the count the period takes in the refusal', { timeout: FILE_CASE_TIMEOUT }, async () => {
    const dir = await emptyDir();
    const retention: ReceiptRetention = {
      maxAgeSeconds: FIVE_YEARS_SECONDS,
      maxCount: FIXTURE_BOUND,
      time: fixedClock(() => STAMP + 10),
    };
    const written = await openFileReceiptStore({ dir, retention });
    await burst(written, FIXTURE_RECEIPTS);

    const message = await openFileReceiptStore({ dir, retention }).then(
      () => 'opened, no refusal',
      (error: unknown) => (error as Error).message,
    );
    // The two quantities that disagree, and the derived number that decides between them, in one
    // sentence: an operator raising the bound has to be able to see what they are raising it to. The
    // count is written out rather than recomputed here, and it is the derivation the refusal states:
    // five retained receipts stamped at one instant are read as the fastest traffic a file can report,
    // so the window has to hold one receipt for each of the four gaps between them per second, which is
    // 4 * 157,680,000 = 630,720,000 receipts, plus the one stamped at its older edge.
    expect(message).toContain(`${String(FIVE_YEARS_SECONDS)} seconds`);
    expect(message).toContain('bound of 5 receipts');
    expect(message).toContain('630720001 receipts');
    expect(message).toContain('RETENTION_WINDOW_UNHOLDABLE');
  });

  it('names both counts where a set stands exactly at its bound', { timeout: FILE_CASE_TIMEOUT }, async () => {
    // The state this door was written for, read once more with the retained count in front of it: at
    // the bound the two counts are the same figure, so the sentence that serves a set past its bound
    // says nothing different about one that is at it, and a reader can see that no second keeping is
    // what put these receipts here.
    const dir = await emptyDir();
    const retention: ReceiptRetention = {
      maxAgeSeconds: FIVE_YEARS_SECONDS,
      maxCount: FIXTURE_BOUND,
      time: fixedClock(() => STAMP + 10),
    };
    const written = await openFileReceiptStore({ dir, retention });
    await burst(written, FIXTURE_RECEIPTS);

    const message = await openFileReceiptStore({ dir, retention }).then(
      () => 'opened, no refusal',
      (error: unknown) => (error as Error).message,
    );
    expect(message).toContain('holds 5 receipts against its durability bound of 5 receipts');
    expect(message).toContain('short by 630719996 receipts');
  });

  it('opens the same five-year period on a bound the burst cannot reach', { timeout: FILE_CASE_TIMEOUT }, async () => {
    // The refusal is about a pairing, not about a long period: configured the other half, the same
    // traffic and the same five years start.
    const dir = await emptyDir();
    const written = await openFileReceiptStore({
      dir,
      // The widest bound the trim record can state, which is what "the burst cannot reach" means here
      // now that a bound past the field's width is refused rather than silently rounded down.
      retention: { maxAgeSeconds: FIVE_YEARS_SECONDS, maxCount: 4_294_967_295, time: fixedClock(() => STAMP + 10) },
    });
    await burst(written, FIXTURE_RECEIPTS);
    const reopened = await openFileReceiptStore({
      dir,
      // The widest bound the trim record can state, which is what "the burst cannot reach" means here
      // now that a bound past the field's width is refused rather than silently rounded down.
      retention: { maxAgeSeconds: FIVE_YEARS_SECONDS, maxCount: 4_294_967_295, time: fixedClock(() => STAMP + 10) },
    });
    expect(await reopened.window()).toEqual({ from: STAMP, to: STAMP, count: FIXTURE_RECEIPTS });
  });

  /** The largest number the 4 byte field a trim record writes can carry. */
  const WIDEST_BOUND = 4_294_967_295;

  it('refuses to open on a bound its own trim record cannot state, and writes no file', async () => {
    // `counter()` saturates rather than failing, so a bound above the field's width would be filed as
    // 4,294,967,295 and read back as a number nobody set, beside a retention manifest that holds the
    // true one. Refusing at the door is what keeps the two artifacts stating one configuration, and it
    // happens before the file is read, so nothing is pruned or truncated by a doomed configuration.
    for (const configured of [
      { maxAgeSeconds: WIDEST_BOUND + 1, maxCount: 100 },
      { maxAgeSeconds: FIVE_YEARS_SECONDS, maxCount: WIDEST_BOUND + 1 },
      { maxAgeSeconds: WIDEST_BOUND + 1, maxCount: WIDEST_BOUND + 1 },
    ]) {
      const dir = await emptyDir();
      const message = await openFileReceiptStore({
        dir,
        retention: { ...configured, time: fixedClock(() => STAMP) },
      }).then(
        () => 'opened, no refusal',
        (error: unknown) => (error as Error).message,
      );
      expect(message).toContain('RETENTION_BOUND_OUT_OF_RANGE');
      expect(message).toContain(String(WIDEST_BOUND));
      expect(await readdir(dir), 'a refused configuration left no store behind').toEqual([]);
    }
  });

  it('opens on a bound exactly at the width the trim record states', async () => {
    // The line is drawn at what the field can carry, not below it: the widest honest bound still
    // starts, and nothing about it is rounded.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: WIDEST_BOUND, maxCount: WIDEST_BOUND, time: fixedClock(() => STAMP) },
    });
    await store.put('r1', Uint8Array.from([1, 2, 3]), STAMP);
    expect(await store.window()).toEqual({ from: STAMP, to: STAMP, count: 1 });
  });

  it('refuses the same bound to the in-process engine, which has no file to be gentle about', () => {
    expect(() => openMemoryReceiptStore({ retention: { maxAgeSeconds: WIDEST_BOUND + 1 } })).toThrow(
      /RETENTION_BOUND_OUT_OF_RANGE/,
    );
    expect(() => openMemoryReceiptStore({ retention: { maxCount: WIDEST_BOUND + 1 } })).toThrow(
      /RETENTION_BOUND_OUT_OF_RANGE/,
    );
  });

  it('names the fault the same way from either caller', () => {
    // The CLI answers with this sentence and the store throws it, so one wording is the source and a
    // reader cannot be told two things about one bound.
    expect(retentionBoundsFault({ maxCount: WIDEST_BOUND + 1 })).toContain('--receipts-keep');
    expect(retentionBoundsFault({ maxAgeSeconds: WIDEST_BOUND + 1 })).toContain('--receipts-days');
    expect(retentionBoundsFault({ maxAgeSeconds: WIDEST_BOUND, maxCount: WIDEST_BOUND })).toBeUndefined();
    expect(retentionBoundsFault({})).toBeUndefined();
    expect(retentionBoundsFault(undefined)).toBeUndefined();
  });

  it('holds a window its bound does cover, on either side of the line', async () => {
    // Fifty receipts sharing one stamp is a store at its bound either way. What separates the two
    // cases is the period asked for: one second is inside what those stamps cover, two seconds is not.
    const held = async (maxAgeSeconds: number): Promise<string> => {
      const dir = await emptyDir();
      const retention: ReceiptRetention = { maxAgeSeconds, maxCount: 10, time: fixedClock(() => STAMP) };
      const store = await openFileReceiptStore({ dir, retention });
      await burst(store, 10);
      return openFileReceiptStore({ dir, retention }).then(
        () => 'opened',
        (error: unknown) => String((error as { code?: string }).code),
      );
    };
    expect(await held(1)).toBe('opened');
    expect(await held(2)).toBe('RETENTION_WINDOW_UNHOLDABLE');
  });

  it('leaves a store below its bound alone, however narrow its stamps are', async () => {
    // Three receipts in one second say nothing about a five-year window: nothing is being shed, and
    // the traffic that would decide the question has not arrived. Refusing here would refuse a quiet
    // deployment for being quiet.
    const dir = await emptyDir();
    const retention: ReceiptRetention = { maxAgeSeconds: FIVE_YEARS_SECONDS, maxCount: 10, time: fixedClock(() => STAMP) };
    const store = await openFileReceiptStore({ dir, retention });
    await burst(store, 3);
    const reopened = await openFileReceiptStore({ dir, retention });
    expect(await reopened.window()).toEqual({ from: STAMP, to: STAMP, count: 3 });
  });

  it('asks nothing of a store bounded on one side only', async () => {
    // A configuration with no age bound asks the store to hold no span of time, and one with no count
    // bound asks it to hold every receipt it has. Neither has a pairing to contradict, so neither is
    // asked, and both are opened here at the same traffic the cases above refuse at: ten receipts at the
    // bound, all of them inside one second.
    const atBound = async (retention: ReceiptRetention): Promise<string> => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, retention });
      await burst(store, 10);
      return openFileReceiptStore({ dir, retention }).then(
        () => 'opened',
        (error: unknown) => String((error as { code?: string }).code),
      );
    };
    expect(await atBound({ maxCount: 10, time: fixedClock(() => STAMP) })).toBe('opened');
    expect(await atBound({ maxAgeSeconds: FIVE_YEARS_SECONDS, time: fixedClock(() => STAMP) })).toBe('opened');
  });

  it(
    'keeps a long period and answers a short query on the same volume',
    // Ten durable appends, two opens and ten reads, measured here at 32ms: the same volume as the
    // cases above, so the same stop, which the comment on `FILE_CASE_TIMEOUT` measures.
    { timeout: FILE_CASE_TIMEOUT },
    async () => {
      // The pairing the split was for. The durability bound holds the period, the serving bound holds
      // the query, and neither asks the other for room: ten receipts one second apart are exactly what
      // a store that keeps ten receipts and is asked to keep nine seconds of them has to hold, and a
      // walk over all ten is resolved two at a time.
      const dir = await emptyDir();
      const spaced: ReceiptRetention = { maxAgeSeconds: 9, maxCount: FIXTURE_RECEIPTS, time: fixedClock(() => STAMP + 9) };
      const serving: ReceiptServing = { maxServedReceipts: 2 };
      const written = await openFileReceiptStore({ dir, retention: spaced, serving });
      for (let i = 0; i < FIXTURE_RECEIPTS; i++) {
        await written.put(`rcpt_${String(i).padStart(2, '0')}`, RECEIPT, STAMP + i);
      }
      expect(await written.window()).toEqual({
        from: STAMP,
        to: STAMP + FIXTURE_RECEIPTS - 1,
        count: FIXTURE_RECEIPTS,
      });

      // Reopened rather than kept, because the question this answers is one a volume is asked at a
      // start. Compare against the old single number, which was two here, and this store does not open.
      const reopened = await openFileReceiptStore({ dir, retention: spaced, serving });
      const walked: string[] = [];
      for await (const item of reopened.range(0, 2_000_000_000)) {
        walked.push(item.id);
      }
      // Every receipt the store kept, in the order they were chained, from a walk that was never held
      // more than two of them at a time.
      expect(walked).toEqual(
        Array.from({ length: FIXTURE_RECEIPTS }, (_, i) => `rcpt_${String(i).padStart(2, '0')}`),
      );
    },
  );

  it(
    'refuses on the durability bound and names the serving bound as not the short one',
    { timeout: FILE_CASE_TIMEOUT },
    async () => {
      const dir = await emptyDir();
      const retention: ReceiptRetention = {
        maxAgeSeconds: FIVE_YEARS_SECONDS,
        maxCount: FIXTURE_BOUND,
        time: fixedClock(() => STAMP + 10),
      };
      // A serving bound ten times the durability bound, which is a lawful pairing and the one a single
      // number could not state: what one query may hold says nothing about what the file keeps.
      const serving: ReceiptServing = { maxServedReceipts: 100 };
      const written = await openFileReceiptStore({ dir, retention, serving });
      await burst(written, FIXTURE_RECEIPTS);

      const message = await openFileReceiptStore({ dir, retention, serving }).then(
        () => 'opened, no refusal',
        (error: unknown) => (error as Error).message,
      );
      // One line, read by an operator with two counts in front of them: the bound that is short, the
      // count the period takes, the shortfall, and which of the two numbers raising fixes nothing.
      expect(message).toContain('RETENTION_WINDOW_UNHOLDABLE');
      expect(message).toContain('durability bound of 5 receipts');
      // Five retained receipts stamped at one instant are read as the fastest traffic a file can
      // report, so the window takes 4 * 157,680,000 = 630,720,000 receipts plus the one stamped at its
      // older edge, which is 630,719,996 more than the bound this store was opened with holds.
      expect(message).toContain('630720001 receipts');
      expect(message).toContain('short by 630719996 receipts');
      expect(message).toContain('the serving bound of 100 receipts is not the number to raise');
    },
  );

  it('derives the count a window takes from the period and the traffic, and declines to guess', () => {
    const at = (count: number, from: number, to: number): RetainedWindow => ({ from, to, count });
    // The receipt at the older edge is the `+ 1`: ten receipts one second apart span nine seconds, so
    // a ten second window at that rate needs the eleventh that lands on the far edge of it.
    expect(receiptsNeededForWindow(10, at(10, 1_000, 1_009))).toBe(11);
    // The same traffic asked to hold one second needs only the two receipts on either side of it.
    expect(receiptsNeededForWindow(1, at(10, 1_000, 1_009))).toBe(2);
    // Stamps covering no time at all are read as one second, the fastest traffic a file can report, so
    // the number derived is the smallest a refusal could rest on rather than an infinity.
    expect(receiptsNeededForWindow(2, at(10, 1_000, 1_000))).toBe(19);
    // Null both times: one record measures no rate, and a window bounded only by count asks for no
    // span of time to hold.
    expect(receiptsNeededForWindow(10, at(1, 1_000, 1_000))).toBeNull();
    expect(receiptsNeededForWindow(0, at(10, 1_000, 1_009))).toBeNull();
    // The measured volume, at the arithmetic rather than on disk. A hundred receipts sharing one instant
    // is one second of traffic at the rate `docs/access-control.md` states for an address, and a
    // five-year window at that rate takes 99 * 157,680,000 = 15,610,320,000 receipts plus the one at
    // its older edge, which is 1.56 million times the bound of ten thousand this CLI opens.
    expect(receiptsNeededForWindow(FIVE_YEARS_SECONDS, at(MEASURED_RECEIPTS_PER_SECOND, STAMP, STAMP))).toBe(
      15_610_320_001,
    );
    // The same hundred receipts with their older and newer edges ninety-nine seconds apart ask for a
    // ninety-ninth of that: the derivation reads the file's own spacing, which is why a quiet store and a
    // busy one get different answers and why neither answer is a constant anybody configured.
    expect(receiptsNeededForWindow(FIVE_YEARS_SECONDS, at(MEASURED_RECEIPTS_PER_SECOND, STAMP, STAMP + 99))).toBe(
      157_680_001,
    );
  });
});

/**
 * The five-year window, weighed at the traffic this gateway is held to.
 *
 * Section 1 of `docs/access-control.md` states a connection's bound as 6,000 requests a minute and
 * reads that as a hundred requests a second sustained. A receipt is filed for every admitted completion,
 * so a deployment carrying that traffic from one address files a hundred receipts a second, and the
 * period beside it is what `--receipts-days` names: five years of whole days is 1826 of them. What
 * these cases settle is what that pairing asks a flat file to hold, in receipts and in bytes, whether
 * any value of `--receipts-keep` can hold it, and what the two readings say when it cannot.
 *
 * Nothing here is timed, and nothing here waits. Every count is derived by
 * `receiptsNeededForWindow`, the function the opening refusal refuses by and the admission guard quotes,
 * and every byte is counted off a file the store's own writer made, so a machine that appends more
 * slowly is not a machine that needs fewer receipts.
 */
describe('a five-year window at the traffic one address is held to', () => {
  /** Five calendar years carrying one leap day, the shortest whole-day spelling of the period. */
  const FIVE_YEAR_FLAG_DAYS = 1826;
  /** The period that flag names, taken through the one place days become seconds. */
  const FIVE_YEAR_SECONDS = daysToSeconds(FIVE_YEAR_FLAG_DAYS);
  /** The rate `docs/access-control.md` states for one address, in receipts a second. */
  const ADDRESS_RATE = 100;
  /** The durability bound `gateway/src/cli.ts` ships, and the number to compare a five-year window with. */
  const SHIPPED_BOUND = 10_000;
  /** The smallest durability bound that can measure a hundred receipts a second: a hundred gaps to one second. */
  const ONE_SECOND_BOUND = ADDRESS_RATE + 1;
  /** One instant, because a burst inside a second crosses no boundary. */
  const STAMP = 1_780_000_000;

  /** A retained set of `count` receipts whose two end stamps are `from` and `to`. */
  const held = (count: number, from: number, to: number): RetainedWindow => ({ from, to, count });

  /**
   * The retained set of a volume that has carried `ADDRESS_RATE` receipts a second for `seconds` and
   * says so with its own two end stamps.
   */
  const atRate = (seconds: number): RetainedWindow => held(ADDRESS_RATE * seconds + 1, STAMP, STAMP + seconds);

  /** The same rate read off the fastest traffic a file can report: a burst sharing one instant. */
  const burstAtRate = (): RetainedWindow => held(ONE_SECOND_BOUND, STAMP, STAMP);

  /** How many bytes the store's own writer puts on the volume for one record of this id and payload. */
  async function widthOf(id: string, payload: Uint8Array): Promise<number> {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put(id, payload, STAMP);
    return (await stat(join(dir, RECEIPT_STORE_FILE))).size;
  }

  it('asks for the period the flag names and the count that period takes at that rate', () => {
    // 1826 days of 86,400 seconds, which is the only unit the store's age bound reads.
    expect(FIVE_YEAR_SECONDS).toBe(157_766_400);
    // A volume that filed a hundred receipts a second and says so across its own hundred seconds: the
    // window holds one receipt for every second of the period, plus the one stamped at its older edge.
    expect(receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100))).toBe(15_776_640_001);
    // The same rate read off a burst inside one instant, which the store reads as one second of traffic.
    expect(receiptsNeededForWindow(FIVE_YEAR_SECONDS, burstAtRate())).toBe(15_776_640_001);
    // At the durability bound this CLI ships, which a volume reaches after a hundred seconds at that
    // rate. Ten thousand receipts whose end stamps are ninety-nine seconds apart measure a hundred and
    // one a second, so the window the same period asks for is a hundred and one times its seconds.
    expect(receiptsNeededForWindow(FIVE_YEAR_SECONDS, held(SHIPPED_BOUND, STAMP, STAMP + 99))).toBe(15_934_406_401);
    // The shipped source declares no uncertainty, and that is the smallest figure a refusal can rest
    // on. A source with a measured bound supports a narrower span between the same two stamps, so the
    // same window asks for more receipts rather than fewer: measuring the clock is not a way to reach
    // five years, which is why the count below is above the one above.
    expect(receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100), fixedClock(() => STAMP, 3))).toBe(16_783_659_576);
    expect(receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100), HOST_CLOCK_SOURCE)).toBe(
      receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100)),
    );
  });

  it('weighs the window in bytes at the width one of its own records carries', async () => {
    // The width comes off the writer: a record's framing is the length prefix, the kind, the
    // predecessor, the stamp, the id's own width and the digest, then the id and the payload.
    const bare = await widthOf(mintedId(0), new Uint8Array(0));
    const filled = await widthOf(mintedId(1), RECEIPT);
    expect(mintedId(2)).toHaveLength(RECEIPT_ID_CHARS);
    expect(bare - RECEIPT_ID_CHARS).toBe(79);
    expect(filled - bare).toBe(RECEIPT.length);
    // Fifteen billion receipts at that width, in whole bytes, taken as BigInt so the figure is the
    // figure rather than a rounded float: a five-year window at one address's traffic is past what a
    // number that fits in 53 bits can state honestly about a volume. One record of a signed receipt is
    // 810 bytes, the 127 the framing carries around a payload plus the 683 a receipt of this shape is.
    const needed = receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100));
    expect(needed).not.toBeNull();
    expect((BigInt(needed ?? 0) * BigInt(filled)).toString()).toBe('12779078400810');
    // The shipped bound is what the same volume holds after a hundred seconds, and its bytes are the
    // ones an operator has on a volume today.
    expect((BigInt(filled) * BigInt(SHIPPED_BOUND)).toString()).toBe('8100000');
  });

  it('refuses to open a volume at the bound that a five-year window at that rate overshoots', async () => {
    // A hundred and one receipts sharing one instant, on a durability bound of a hundred and one, under
    // the period `--receipts-days 1826` names: the retained set is at its bound and measures the rate
    // one address is held to, which is the pairing the opening refuses by.
    const dir = await emptyDir();
    const frames: Buffer[] = [];
    let prev: Uint8Array = ZERO_HEAD;
    for (let index = 0; index < ONE_SECOND_BOUND; index++) {
      const frame = handSealedFrame(0, prev, STAMP, mintedId(index), Buffer.from(RECEIPT));
      prev = frame.subarray(frame.length - 32);
      frames.push(frame);
    }
    const bytes = Buffer.concat(frames);
    // The volume this case writes is the one the writer writes: same id width, same payload, same
    // framing, so the refusal below is about a pairing and not about a fixture in a shape of its own.
    expect(bytes).toHaveLength(ONE_SECOND_BOUND * (await widthOf(mintedId(900), RECEIPT)));
    await writeFile(join(dir, RECEIPT_STORE_FILE), bytes);

    const retention: ReceiptRetention = {
      maxAgeSeconds: FIVE_YEAR_SECONDS,
      maxCount: ONE_SECOND_BOUND,
      time: fixedClock(() => STAMP),
    };
    const message = await openFileReceiptStore({ dir, retention }).then(
      () => 'opened, no refusal',
      (error: unknown) => String((error as Error).message),
    );
    expect(message).toContain('RETENTION_WINDOW_UNHOLDABLE');
    expect(message).toContain(`durability bound of ${String(ONE_SECOND_BOUND)} receipts`);
    expect(message).toContain(`${String(FIVE_YEAR_SECONDS)} seconds`);
    // The count the period takes, and the shortfall beside it, in the sentence the operator reads
    // rather than in a number this case could have made up.
    expect(message).toContain('15776640001 receipts');
    expect(message).toContain('short by 15776639900 receipts');
    // That shortfall is advice only while an operator can type the number, and this one cannot: the
    // count the period takes is past the widest a 4 byte field states, so raising the bound to it meets
    // `RETENTION_BOUND_OUT_OF_RANGE` on the next start. The refusal says so and states the period the
    // ceiling does cover, which is the field's 4,294,967,295 minus the one receipt at the older edge,
    // spread over the hundred gaps between a hundred and one receipts that share one instant.
    expect(message).toContain('past 4294967295, the widest a trim record states');
    expect(message).toContain('holds 42949672 seconds');
  });

  it('files the widest bound its trim record can state without rounding it down', async () => {
    // A count past the field used to be written as the field's largest value, which is the silent clamp
    // this change refuses at the door, so what is left to hold is the honest half: the widest bound that
    // does open is filed as the number configured, and the record and the configuration agree. The
    // arithmetic the clamp was witness to stays pinned here, because it is the reason the refusal above
    // has to say what a ceiling covers: at a hundred receipts a second that ceiling is 497 days of
    // retained traffic, the period under it reconciles with the count, the period a day past it does
    // not, and five years is nowhere near either.
    const dir = await emptyDir();
    const needed = receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100));
    expect(needed).not.toBeNull();
    expect(needed!).toBeGreaterThan(0xffffffff);
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 10, maxCount: 0xffffffff, time: fixedClock(() => STAMP + 100) },
    });
    await store.put(mintedId(0), RECEIPT, STAMP);
    await store.put(mintedId(1), RECEIPT, STAMP + 50);
    const stated = readTrimReport(readFrame(frames(await readFile(join(dir, RECEIPT_STORE_FILE)))[0]!).payload);
    expect(stated.byAge).toBe(1);
    expect(stated.maxAgeSeconds).toBe(10);
    expect(stated.maxCount).toBe(0xffffffff);
    // The store's own reader reports the same number the configuration holds, so neither artifact of this
    // deployment states a bound the other cannot see.
    expect((await store.chainState()).retired.trims.at(-1)?.under.maxCount).toBe(0xffffffff);
    expect(receiptsNeededForWindow(daysToSeconds(497), atRate(100))).toBeLessThanOrEqual(stated.maxCount);
    expect(receiptsNeededForWindow(daysToSeconds(498), atRate(100))).toBeGreaterThan(stated.maxCount);
    expect(receiptsNeededForWindow(FIVE_YEAR_SECONDS, atRate(100))).toBeGreaterThan(stated.maxCount);
  });
});

/**
 * The serving bound and the durability bound govern two different things, so these cases hold one still
 * and move the other. The durability bound is what a store keeps and the only bound retirement reads;
 * the serving bound is what one walk holds at a time and retires nothing, so a walk over a window
 * holding more receipts than it returns every receipt the store kept, in the order they were chained,
 * resolved in batches. That equivalence is the claim: a bound that changed which receipts a caller is
 * told about would be a shorter window wearing a different name.
 *
 * The in-process engine carries most of them, because the claim is about a walk and not about a volume
 * and an engine with nothing behind it answers the same question in milliseconds. The one case that is
 * about a volume is the last: it runs a retirement and a compaction underneath a walk in flight, which
 * is the moment a walk that resolved positions rather than ids would read a receipt from where it no
 * longer sits.
 */
describe('the serving bound', () => {
  const STAMP = 1_780_000_000;
  const WALKED = 12;

  /** `count` receipts, stamped a second apart and named for the order they are chained in. */
  async function filled(store: ReceiptStore, count: number): Promise<string[]> {
    const ids: string[] = [];
    for (let i = 0; i < count; i++) {
      const id = `rcpt_${String(i).padStart(2, '0')}`;
      ids.push(id);
      await store.put(id, RECEIPT, STAMP + i);
    }
    return ids;
  }

  /** Every receipt a walk over the whole store hands back, in the order it hands them back. */
  async function walked(store: ReceiptStoreReader): Promise<string[]> {
    const seen: string[] = [];
    for await (const item of store.range(0, 2_000_000_000)) {
      seen.push(item.id);
    }
    return seen;
  }

  it('batches a walk at the bound and not at the window it matches', () => {
    // The walk's arithmetic, at the numbers and with no file behind it: a store keeping a quarter of a
    // million receipts is what a durability bound is for, and a question about all of them is what the
    // serving bound is for. Nothing is written here, so the case costs the same at any size, which is
    // the point of asserting the batching at the arithmetic rather than by counting syncs.
    const total = 250_000;
    const index = new Map<string, { iat: number; seq: number }>();
    for (let i = 0; i < total; i++) {
      index.set(`rcpt_${String(i)}`, { iat: 1_000 + (i % 500), seq: i });
    }
    const batches = [...servedBatches(index.entries(), 0, 2_000, total, 512)];
    // No batch is larger than the bound, and every position still arrives: the bound sizes a walk's
    // working set and chooses nothing about what a caller is told.
    expect(batches.length).toBe(Math.ceil(total / 512));
    for (const batch of batches) {
      expect(batch.length).toBeLessThanOrEqual(512);
    }
    const served = batches.flat().map(([id]) => id);
    expect(served).toEqual(Array.from({ length: total }, (_, i) => `rcpt_${String(i)}`));
    // With no bound configured the walk resolves the whole window it matches before it yields, which is
    // the shape a store that never bounded a query asked for.
    expect([...servedBatches(index.entries(), 0, 2_000, total, undefined)].map((batch) => batch.length)).toEqual(
      [total],
    );
    // And the position the walk was asked for at cuts off everything written after it, however far into
    // the batches the walk is.
    const before = total - 100_000;
    expect(
      [...servedBatches(index.entries(), 0, 2_000, before, 512)].flat().map(([id]) => id),
    ).toHaveLength(before);
  });

  it('serves the whole retained window at every serving bound, in the chain order', async () => {
    const expected = await filled(openMemoryReceiptStore(), WALKED);
    // One is the smallest bound there can be and the widest is the whole retained set, so the row of
    // them is the arithmetic of the batching with no file and no clock in the way.
    for (const maxServedReceipts of [1, 2, 5, WALKED, WALKED * 10, undefined]) {
      const store = openMemoryReceiptStore({ serving: maxServedReceipts === undefined ? {} : { maxServedReceipts } });
      await filled(store, WALKED);
      expect(await walked(store), `a serving bound of ${String(maxServedReceipts)} is a walk's own room`).toEqual(
        expected,
      );
    }
  });

  it(
    'serves the same receipts in the same order at every serving bound, from the file',
    { timeout: 15_000 },
    async () => {
      /** Everything one walk over this file hands back at one serving bound, bytes and all. */
      async function servedAt(
        dir: string,
        maxServedReceipts: number | undefined,
      ): Promise<{ id: string; receipt: Uint8Array }[]> {
        const store = await openFileReceiptStore({
          dir,
          serving: maxServedReceipts === undefined ? {} : { maxServedReceipts },
        });
        const out: { id: string; receipt: Uint8Array }[] = [];
        for await (const item of store.range(0, 2_000_000_000)) {
          out.push({ id: item.id, receipt: item.receipt });
        }
        return out;
      }

      const dir = await emptyDir();
      const seed = await openFileReceiptStore({ dir });
      // Two payload widths, so a batch's frames are not all one size and a run is cut where the file
      // holds them rather than where a fixed stride would have put the same number of records.
      for (let i = 0; i < 30; i++) {
        await seed.put(mintedId(i), i % 2 === 0 ? RECEIPT : OTHER_RECEIPT, STAMP + i);
      }
      const whole = await servedAt(dir, undefined);
      expect(whole.map((item) => item.id)).toEqual(Array.from({ length: 30 }, (_, i) => mintedId(i)));
      for (const maxServedReceipts of [1, 3, 7, 20, 512]) {
        expect(
          await servedAt(dir, maxServedReceipts),
          `a serving bound of ${String(maxServedReceipts)} sizes what a walk holds and chooses nothing about what it hands over`,
        ).toEqual(whole);
      }
    },
  );

  it('retires nothing, however far below the retained set it sits', async () => {
    const store = openMemoryReceiptStore({
      retention: { maxCount: 100, time: fixedClock(() => STAMP + 10) },
      serving: { maxServedReceipts: 1 },
    });
    await filled(store, 5);
    // Five receipts kept, a query allowed one at a time, and a retirement report that says nothing left.
    expect(await store.window()).toEqual({ from: STAMP, to: STAMP + 4, count: 5 });
    expect(await store.chainState()).toMatchObject({ retired: { byAge: 0, byCount: 0 } });
    expect(await walked(store)).toHaveLength(5);
  });

  it('leaves the durability bound the only bound that drops a prefix', async () => {
    const store = openMemoryReceiptStore({
      retention: { maxCount: 3, time: fixedClock(() => STAMP) },
      serving: { maxServedReceipts: 1 },
    });
    for (let i = 0; i < 5; i++) {
      await store.put(`rcpt_${String(i)}`, RECEIPT, STAMP);
    }
    // The count bound took the front of the chain and the tail is intact, which is the shape a chain
    // can prove: a serving bound of one receipt did not reach into the retained set at all.
    expect(await walked(store)).toEqual(['rcpt_2', 'rcpt_3', 'rcpt_4']);
    expect(await store.chainState()).toMatchObject({ retired: { byCount: 2, byAge: 0 } });
  });

  it('holds a walk to the receipts issued before it was asked for', async () => {
    const store = openMemoryReceiptStore({ serving: { maxServedReceipts: 2 } });
    const expected = await filled(store, 6);
    const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
    const seen: string[] = [];
    let step = await walk.next();
    // Issued while the walk is paused with one batch behind it: these belong to the next window, which
    // is what a store that is still signing completions owes a reader recomputing a chain head.
    await store.put('rcpt_late_0', RECEIPT, STAMP);
    await store.put('rcpt_late_1', RECEIPT, STAMP);
    while (!step.done) {
      seen.push(step.value.id);
      step = await walk.next();
    }
    expect(seen).toEqual(expected);
    expect(await store.window()).toEqual({ from: STAMP, to: STAMP + 5, count: 8 });
    expect(await walked(store)).toEqual([...expected, 'rcpt_late_0', 'rcpt_late_1']);
  });

  it(
    'reads a receipt from where it lies after a compaction moved it under the walk',
    // Eight durable appends and one open, the last of them landing while a walk is parked between two
    // yields, measured here at 26ms. The stop is the one the cases in the describe above carry, which is
    // ten durable writes and an open at 15s.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      let now = STAMP;
      const store = await openFileReceiptStore({
        dir,
        retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) },
        serving: { maxServedReceipts: 1 },
      });
      // Four receipts that the next clock reading ages out, three that it keeps, and the ages chosen so
      // the dead prefix outweighs the live tail: that is when a compaction runs, and it rewrites every
      // survivor to a new offset while the walk below is parked between two yields.
      for (let i = 0; i < 4; i++) {
        await store.put(`aged_${String(i)}`, RECEIPT, STAMP);
      }
      for (let i = 0; i < 3; i++) {
        await store.put(`kept_${String(i)}`, OTHER_RECEIPT, STAMP + 2_000);
      }
      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      const seen: string[] = [];
      let step = await walk.next();
      now = STAMP + 2_000;
      await store.put('kept_later', RECEIPT, now);
      while (!step.done) {
        seen.push(step.value.id);
        step = await walk.next();
      }
      // The first receipt the walk had already reached, then the three that survived the retirement,
      // read from the offsets the compaction gave them. `aged_1` onward left the store while the walk
      // was parked, which is what its window had already said it kept, and `kept_later` was issued
      // after the walk was asked for.
      expect(seen).toEqual(['aged_0', 'kept_0', 'kept_1', 'kept_2']);
      expect(await walked(store)).toEqual(['kept_0', 'kept_1', 'kept_2', 'kept_later']);
    },
  );
});

/**
 * A served read answers from the file its own index was read from, and from no other. This path
 * answers from one handle that a walk holds, and establishes two things before it hands a byte over:
 * which file the handle is on, and whether the bytes at the position the index names are the record
 * the index read there. What these cases have to show is that both establishing steps are real.
 *
 * A restore is the case that does it, and a restore arrives two ways: written beside the store and
 * moved over it, which the volume's pair notices, and written straight through the store's own name,
 * which leaves the pair exactly as it was and can only be noticed by reading the receipts. A
 * compaction is the rewrite the store does itself, and it is here too, because that is the rewrite
 * the per record open was named for and the walk still has to come back with the right receipts from
 * a file it opened before the move.
 */
describe('a rewrite landing underneath a walk', () => {
  const STAMP = 1_780_000_000;
  const IDS = ['rcpt_01', 'rcpt_02', 'rcpt_03'];
  /**
   * A receipt of the same framed width as `RECEIPT`, so a file written with them holds records of exactly
   * the same sizes at exactly the same positions as a file written with `RECEIPT`, and differs only in the
   * bytes inside those records. That is what makes an answer out of the wrong file a whole receipt rather
   * than a short read, and a signed document taken one second later is the only thing that is both.
   */
  const FOREIGN = receiptStampedBy(HOST_CLOCK_SOURCE, STAMP + 1);

  /**
   * The premise the sentence above states, held to by a case rather than by how the two payloads happened
   * to come out: a signed record one second away is the same width only while neither stamp crosses a
   * wider CBOR integer encoding, which is a fact about the encoder at a chosen instant and not one this
   * file can assume across a fixture change.
   */
  it('files its foreign receipt at the width the original one holds', () => {
    expect(FOREIGN.length).toBe(RECEIPT.length);
  });

  /**
   * Either half of the guard refuses a file the index was not built from: the volume's pair when the
   * replacement answers as a different file, the record's own digest when it answers as the same one.
   * Which half answers for a file moved over the path is the allocator's business, so a case about
   * that swap holds either refusal to be the right answer.
   */
  const REFUSED = /not the file its index was read from|does not hold the record that index was read from/u;

  /**
   * Both halves of that guard answer through one published code, and the sentence is what says which half
   * met the file: the code is what a caller branches on, the text is what sends an operator to a position.
   * Reading the code off the caught refusal is the half of these cases a message match cannot do, because a
   * row of `docs/error-codes.md` is about the answer a caller reads rather than the words wrapped around it.
   */
  async function refusedByIndex(ask: Promise<unknown>, said: RegExp): Promise<void> {
    const caught: unknown = await ask.then(() => null, (error: unknown) => error);
    expect(caught, 'the read refused rather than answering').toBeInstanceOf(StoreError);
    const refusal = caught as StoreError;
    expect(refusal.code, 'the code the refusal carries').toBe('STORE_INDEX_DISAGREES');
    expect(refusal.message, 'the sentence that says which half met the file').toMatch(said);
  }

  /** The store file `ids` leave behind when every one of them carries `payload`. */
  async function fileOf(payload: Uint8Array, ids: readonly string[]): Promise<Buffer> {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    for (const [i, id] of ids.entries()) {
      await store.put(id, payload, STAMP + i);
    }
    return readFile(join(dir, RECEIPT_STORE_FILE));
  }

  /** Moves `bytes` over the store file, written beside it and moved onto it as a rewrite is. */
  async function rewrite(dir: string, bytes: Buffer): Promise<void> {
    const file = join(dir, RECEIPT_STORE_FILE);
    const temp = `${file}.restored`;
    await writeFile(temp, bytes);
    await rename(temp, file);
  }

  /**
   * The volume's own answer to which file the store file is, read off a `Stats` the way `serialOf`
   * reads it, so a case can say what a guard built out of it would have noticed.
   */
  async function serial(path: string): Promise<string> {
    const found = await stat(path);
    return `${String(found.dev)}:${String(found.ino)}`;
  }

  /** Every receipt a walk hands over, id and bytes together, because the bytes are the claim here. */
  async function served(store: ReceiptStoreReader): Promise<{ id: string; receipt: Uint8Array }[]> {
    const out: { id: string; receipt: Uint8Array }[] = [];
    for await (const item of store.range(0, 2_000_000_000)) {
      out.push({ id: item.id, receipt: item.receipt });
    }
    return out;
  }

  it(
    'refuses a receipt whose file was replaced between the index and the read',
    // Three durable appends, three more in the file that replaces them, one opening and a walk of
    // three records: measured at 23ms here, against the 15s the file backed cases in the describe
    // above carry for the same volume of appends.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 1 } });
      for (const [i, id] of IDS.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      const foreign = await fileOf(FOREIGN, IDS);

      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      // Quiet, because the file the store wrote its last window through is still open to it and a
      // rename over a path with an open handle is refused: nothing about the walk below changes by
      // waiting, since the walk has read no byte yet.
      await storeGoesQuiet();
      await rewrite(dir, foreign);
      await refusedByIndex(walk.next(), REFUSED);

      // The refusal is about which file the index was built from, not about the shape of the record:
      // read the same positions out of the file that replaced the store's own and each holds a whole
      // receipt, which a store opened on that file says as much. Answering from it under the old
      // index would have handed back a receipt for an id the store filed against the other file, with
      // nothing to tell anyone.
      const reopened = await openFileReceiptStore({ dir });
      expect(Array.from((await reopened.get(IDS[0]!))!)).toEqual(Array.from(FOREIGN));
      const replaced = await served(reopened);
      expect(replaced.map((item) => item.id)).toEqual(IDS);
      for (const item of replaced) {
        expect(Array.from(item.receipt)).toEqual(Array.from(FOREIGN));
      }
    },
  );

  it(
    'refuses a receipt whose file was rewritten in place over the indexed file',
    // Three durable appends, one rewrite of the same number of bytes through the same name, one walk
    // that reads nothing and one read that does: measured at 25ms here, on the same stop as the case
    // above.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 1 } });
      for (const [i, id] of IDS.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      const file = join(dir, RECEIPT_STORE_FILE);
      const foreign = await fileOf(FOREIGN, IDS);
      expect(foreign.length).toBe((await stat(file)).size);

      // A rewrite that goes through the store's own name instead of beside it leaves the volume with
      // nothing to change: same file, same pair, same length, and every receipt in it different. A
      // guard built on the pair has no fact left to notice the swap by, and a replacement store
      // self-verifies record by record, so the bytes have to be checked against the index.
      const identity = await serial(file);
      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      await writeFile(file, foreign);
      expect(await serial(file)).toBe(identity);

      await refusedByIndex(walk.next(), /does not hold the record that index was read from/u);
      // The single record path is refused for the same reason, so no served path is left answering
      // from whatever the path happens to name.
      await refusedByIndex(store.get(IDS[0]!), /does not hold the record that index was read from/u);

      const reopened = await openFileReceiptStore({ dir });
      const replaced = await served(reopened);
      expect(replaced.map((item) => item.id)).toEqual(IDS);
      for (const item of replaced) {
        expect(Array.from(item.receipt)).toEqual(Array.from(FOREIGN));
      }
    },
  );

  it(
    'refuses a receipt edited in place where the file is otherwise as the index left it',
    // Three durable appends, one byte flipped inside the second receipt, one walk that serves the
    // first and reads nothing after it: measured at 25ms here, on the same stop as the cases above.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 1 } });
      for (const [i, id] of IDS.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      const file = join(dir, RECEIPT_STORE_FILE);
      const asIndexed = await readFile(file);
      const edited = Buffer.from(asIndexed);
      const records = frames(asIndexed);
      const second = records[1]!;
      // The second receipt's first payload byte, at the offset its frame gives the payload.
      const payloadAt = records[0]!.length + second.length - 32 - readFrame(second).payload.length;
      edited[payloadAt] = (edited[payloadAt]! + 1) % 256;
      expect(edited.filter((byte, at) => byte !== asIndexed[at]).length).toBe(1);

      // One byte of one receipt, with that record's own digest left where it was and every other
      // record untouched. The file keeps its length, the volume keeps its number for it, and the
      // record the index would read the tail of the file from still hashes to what the index
      // remembers, so nothing an opening look at the file could answer has moved.
      const tailAt = records[0]!.length + second.length;
      expect(edited.length).toBe(asIndexed.length);
      expect(edited.subarray(tailAt).equals(asIndexed.subarray(tailAt))).toBe(true);
      const identity = await serial(file);
      await writeFile(file, edited);
      expect(await serial(file)).toBe(identity);
      expect((await stat(file)).size).toBe(asIndexed.length);

      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      expect((await walk.next()).value.id).toBe(IDS[0]);
      await refusedByIndex(walk.next(), /does not hold the record that index was read from/u);
    },
  );

  it(
    'refuses the batch a short span lands in rather than serving a record out of what the buffer holds',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 6 } });
      const ids: string[] = [];
      for (let i = 0; i < 12; i++) {
        ids.push(mintedId(i));
        await store.put(mintedId(i), RECEIPT, STAMP + i);
      }
      await replaceStoreFileWithADifferentChain(dir);
      const seen: string[] = [];
      // The batch the missing record sits in is refused whole: the buffer that read spans went through
      // holds the bytes of the spans read before it, and a record cut out of those is a receipt the file
      // never held, delivered as though the index and the file still agreed.
      await refusedByIndex(
        (async () => {
          for await (const each of store.range(STAMP, STAMP + 100)) seen.push(each.id);
        })(),
        /bytes short of the span its index claims/u,
      );
      expect(seen, 'the batches before the short one stand, and the short one serves nothing').toEqual(ids.slice(0, 6));
    },
  );

  it(
    'refuses a batch a reopened path still disagrees with, naming the batch and not the record',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const ids = ['rcpt_00', 'rcpt_01', 'rcpt_02', 'rcpt_03', 'rcpt_04', 'rcpt_05'];
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 3 } });
      for (const [i, id] of ids.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      // A restore moved beside the path and onto it before the walk has read anything, so the first
      // batch opens the path, finds a file the index was not built from, and is refused whole. The
      // sentence names the batch it refused rather than one record: no position in this batch is safe,
      // and a caller reading the refusal has to know which receipts went unanswered.
      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      await storeGoesQuiet();
      await rewrite(dir, await fileOf(FOREIGN, ids));
      await refusedByIndex(walk.next(), /is not the file its index was read from, so none of the 3 receipts/u);
      await expect(walk.next()).resolves.toMatchObject({ done: true });
    },
  );

  it(
    'carries a walk across a compaction at a bound wider than one receipt',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      let now = STAMP;
      const store = await openFileReceiptStore({
        dir,
        retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) },
        serving: { maxServedReceipts: 4 },
      });
      // Six receipts the next clock reading ages out and four it keeps, so the dead prefix outweighs the
      // live tail at the moment the walk below is parked between its first batch and its second: the
      // compaction that follows moves every survivor and drops the two aged records the second batch
      // had already been told about.
      for (let i = 0; i < 6; i++) {
        await store.put(`aged_${String(i)}`, RECEIPT, STAMP);
      }
      for (let i = 0; i < 4; i++) {
        await store.put(`kept_${String(i)}`, OTHER_RECEIPT, STAMP + 2_000);
      }
      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      const out: { id: string; receipt: Uint8Array }[] = [];
      let step = await walk.next();
      now = STAMP + 2_000;
      await store.put('kept_later', RECEIPT, now);
      expect(
        (await store.chainState()).retired.trims.length,
        'the rewrite the walk carries across actually ran',
      ).toBeGreaterThan(0);
      while (!step.done) {
        out.push({ id: step.value.id, receipt: step.value.receipt });
        step = await walk.next();
      }
      // The four aged receipts of the batch read before the move, the two that were retired while the
      // walk was parked answered by nothing, and the four survivors read from the offsets they were
      // rewritten to. `kept_later` was issued after the walk was asked for and belongs to the next window.
      expect(out.map((item) => item.id)).toEqual([
        'aged_0',
        'aged_1',
        'aged_2',
        'aged_3',
        'kept_0',
        'kept_1',
        'kept_2',
        'kept_3',
      ]);
      for (const item of out) {
        expect(Array.from(item.receipt)).toEqual(Array.from(item.id.startsWith('kept_') ? OTHER_RECEIPT : RECEIPT));
      }
    },
  );

  it(
    'reads one record through the held handle without weakening the identity proof',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      for (let i = 0; i < 200; i++) await store.put(mintedId(i), RECEIPT, STAMP + i);
      expect(await store.get(mintedId(7))).toEqual(RECEIPT);
      await replaceStoreFileWithADifferentChain(dir);
      // The record the file lost is refused, and the records it still holds are answered: a read that
      // disagrees about one position does not put the store's handle out of use, and the proof that
      // refused it is the record's own digest, which no sharing of a read can reach.
      await refusedByIndex(store.get(mintedId(199)), /bytes short of the span its index claims/u);
      expect(await store.get(mintedId(3))).toEqual(RECEIPT);
    },
  );

  it(
    'drops the read handle it took for one record once reads stop arriving, leaving the file free',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      for (const [i, id] of IDS.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      // The handle this read goes through is the store's own and outlives the read, so one receipt costs
      // a stat and a positioned read rather than an open and a close.
      expect(Array.from((await store.get(IDS[0]!))!)).toEqual(Array.from(RECEIPT));
      // It goes down when the store sits idle rather than when the read ends: a single record costs an
      // open and a close each time it is asked for if the handle goes down between every two of them,
      // and the reopen is dearer than the read it would save.
      await new Promise((resolve) => setTimeout(resolve, 400));
      expect(Array.from((await store.get(IDS[1]!))!)).toEqual(Array.from(RECEIPT));
      await new Promise((resolve) => setTimeout(resolve, 400));
      // The rename that lands now is the witness that the handle went down again. What the store says
      // about its own index afterwards is the other half: the file the path names is not the one the
      // receipts were indexed from, so the receipts in it are refused rather than read out of it.
      await rewrite(dir, await fileOf(FOREIGN, IDS));
      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      await refusedByIndex(walk.next(), REFUSED);
    },
  );

  it(
    'serves every receipt of a walk whose file only had its timestamps moved',
    // Three durable appends, one utimes and a walk of three records: measured at 24ms here, on the
    // same stop as the two cases above.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 1 } });
      for (const [i, id] of IDS.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      const file = join(dir, RECEIPT_STORE_FILE);

      // A backup, an archiver or a restore that sets attributes and touches no byte, which is an
      // ordinary thing to happen to a file this one is meant to live beside for years. Whatever the
      // index keeps about its file, a timestamp a reader did not write is not part of it, because a
      // guard that refused receipts until the process restarted would be worse than the swap it was
      // written to catch.
      const touched = new Date(1_000_000_000);
      await utimes(file, touched, touched);

      const out = await served(store);
      expect(out.map((item) => item.id)).toEqual(IDS);
      for (const item of out) {
        expect(Array.from(item.receipt)).toEqual(Array.from(RECEIPT));
      }
      await store.put('rcpt_04', RECEIPT, STAMP + 3);
      expect(Array.from((await store.get('rcpt_04'))!)).toEqual(Array.from(RECEIPT));
    },
  );

  /**
   * A store file one record shorter than the index says it is: the same framing rule and the same
   * bytes up to the cut, so the index and the path disagree by exactly one record.
   */
  async function replaceStoreFileWithADifferentChain(dir: string): Promise<void> {
    const bytes = await readFile(join(dir, RECEIPT_STORE_FILE));
    await writeFile(join(dir, RECEIPT_STORE_FILE), bytes.subarray(0, bytes.length - 191));
  }

  it(
    'refuses a served range whose file moved underneath the index, naming one batch not one record',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 4 } });
      for (let i = 0; i < 12; i++) await store.put(mintedId(i), RECEIPT, STAMP + i);
      await replaceStoreFileWithADifferentChain(dir);
      const seen: string[] = [];
      await refusedByIndex(
        (async () => {
          for await (const each of store.range(STAMP, STAMP + 100)) seen.push(each.id);
        })(),
        /not the file its index was read from|does not hold the record|bytes short of the span its index claims/u,
      );
      expect(seen.length, 'the walk refused rather than serving bytes from a file nothing indexed').toBeLessThan(12);
    },
  );

  it(
    'serves a walk from the file a compaction moved it into, and the bytes each receipt has',
    // Eight durable appends, one of them landing while a walk is parked, two openings and a restart
    // that re-reads the file: measured at 26ms here, against the 15s the cases above carry for ten
    // durable appends and an open.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      let now = STAMP;
      const store = await openFileReceiptStore({
        dir,
        retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) },
        serving: { maxServedReceipts: 1 },
      });
      // Four receipts the next clock reading ages out and three it keeps. The dead prefix outweighs the
      // live tail at that moment, which is when a compaction runs, and it writes a new file over this
      // one: every survivor moves, and the walk below is parked between two yields holding a handle on
      // the file that is about to stop being the store's.
      for (let i = 0; i < 4; i++) {
        await store.put(`aged_${String(i)}`, RECEIPT, STAMP);
      }
      for (let i = 0; i < 3; i++) {
        await store.put(`kept_${String(i)}`, OTHER_RECEIPT, STAMP + 2_000);
      }

      const walk = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      const out: { id: string; receipt: Uint8Array }[] = [];
      let step = await walk.next();
      now = STAMP + 2_000;
      await store.put('kept_later', RECEIPT, now);
      while (!step.done) {
        out.push({ id: step.value.id, receipt: step.value.receipt });
        step = await walk.next();
      }

      expect(out.map((item) => item.id)).toEqual(['aged_0', 'kept_0', 'kept_1', 'kept_2']);
      for (const item of out) {
        expect(Array.from(item.receipt)).toEqual(
          Array.from(item.id.startsWith('kept_') ? OTHER_RECEIPT : RECEIPT),
        );
      }

      // A reader that starts after the move says the same thing about the receipts it kept, which is
      // the only outside voice a walk has: the walk and a fresh opening agree on ids and on bytes.
      const reopened = await openFileReceiptStore({
        dir,
        retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) },
      });
      const again = await served(reopened);
      expect(again.map((item) => item.id)).toEqual(['kept_0', 'kept_1', 'kept_2', 'kept_later']);
      for (const item of again) {
        expect(Array.from(item.receipt)).toEqual(
          Array.from(item.id === 'kept_later' ? RECEIPT : OTHER_RECEIPT),
        );
      }
    },
  );

  it(
    'leaves the file free for a rewrite the moment the walk is over',
    // Three durable appends, three more in the replacing file, and one walk of three records: measured
    // at 21ms here, on the same stop as the two cases above.
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir, serving: { maxServedReceipts: 1 } });
      for (const [i, id] of IDS.entries()) {
        await store.put(id, RECEIPT, STAMP + i);
      }
      const foreign = await fileOf(FOREIGN, IDS);

      const first = await served(store);
      expect(first.map((item) => item.id)).toEqual(IDS);
      for (const item of first) {
        expect(Array.from(item.receipt)).toEqual(Array.from(RECEIPT));
      }

      // The walk ran out of receipts, so it is holding nothing and this rename lands. A handle left
      // standing by a finished walk is refused by the volume before it is anything else, which is how
      // this case says the handle went down rather than merely failing to notice it did not. The wait
      // is for the other handle, the one the appends went through: it goes down on an interval rather
      // than with the walk, and a rename over the path would be refused while it was up whatever the
      // walk had left behind.
      await storeGoesQuiet();
      await rewrite(dir, foreign);
      const second = store.range(0, 2_000_000_000)[Symbol.asyncIterator]();
      await refusedByIndex(second.next(), REFUSED);
    },
  );
});

/**
 * The rewrite a served store runs on its own file reads the spans its indexing claims, so it is the same
 * disagreement a served read answers with, met at the point where the store is the reader of its volume.
 * The row of that code says the refusal lands before the compacted bytes reach the volume beside the file,
 * which is the half of the claim these cases can disagree with: a rewrite that got as far as writing would
 * leave both a trim record and a temp file behind.
 */
describe('the compaction whose file is shorter than its own indexing', () => {
  const STAMP = 1_780_000_000;

  it(
    'answers the filing caller with the code a served read answers with, and files no trim',
    { timeout: 15_000 },
    async () => {
      const dir = await emptyDir();
      let now = STAMP;
      const store = await openFileReceiptStore({ dir, retention: { maxAgeSeconds: 1_000, time: fixedClock(() => now) } });
      for (let i = 0; i < 12; i++) {
        await store.put(mintedId(i), RECEIPT, STAMP + i);
      }
      // Eight of the twelve are past their period now, so the dead prefix outweighs the tail and the next
      // append is the one the store reclaims space for.
      now = STAMP + 1_008;
      const file = join(dir, RECEIPT_STORE_FILE);
      const bytes = await readFile(file);
      const frame = bytes.length / 12;
      // One record taken off the end by a hand other than this store's, while the store still speaks for
      // the length it wrote: the spans a compaction copies are read through that indexing.
      await writeFile(file, bytes.subarray(0, bytes.length - 191));
      expect((await stat(file)).size, 'the file the store is about to read is one record shorter').toBe(bytes.length - 191);

      const caught: unknown = await store.put(mintedId(12), RECEIPT, now).then(() => null, (error: unknown) => error);
      expect(caught, 'the append whose rewrite refused is answered').toBeInstanceOf(StoreError);
      const refusal = caught as StoreError;
      expect(refusal.code, 'the code the refusal carries').toBe('STORE_INDEX_DISAGREES');
      expect(refusal.message, 'the sentence that says how far short the span came').toMatch(/bytes short of the span its index claims/u);

      // The refused rewrite ran no further than the read that refused it: the window's own bytes are on the
      // volume, which is why the caller is told not to re-send, and neither a trim record nor a temp file
      // beside the log was written by a rewrite that never got past copying.
      expect((await stat(file)).size, 'the refused rewrite wrote nothing past the append that landed').toBe(bytes.length - 191 + frame);
      expect((await store.chainState()).retired.trims.length, 'no trim record was filed by the refused rewrite').toBe(0);
      const beside = (await readdir(dir)).filter((name) => name.endsWith('.compacting'));
      expect(beside, 'no compacted bytes were written beside the file').toEqual([]);
    },
  );
});

/**
 * The second of the two fields a handed value can make unspeakable, and the reason it is a code rather
 * than a sentence: the store is told the width it was asked for and the width its own record states a name
 * in, and which of the two a caller has to move is the whole of what the answer is for.
 */
describe('an id the record layout has no spelling for', () => {
  const STAMP = 1_780_000_000;
  /** The widest id a record's 2 byte length field states, taken from the same bound the refusal prints. */
  const CEILING = 65_535;

  it('refuses at the call that files on both engines, and moves neither chain', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    await store.put(mintedId(0), RECEIPT, STAMP);
    const head = Buffer.from(await store.head()).toString('hex');
    const id = 'r'.repeat(CEILING + 1);

    const caught: unknown = await store.put(id, RECEIPT, STAMP + 1).then(() => null, (error: unknown) => error);
    expect(caught, 'an unstatable id is refused rather than written short').toBeInstanceOf(StoreError);
    const refusal = caught as StoreError;
    expect(refusal.code, 'the code the refusal carries').toBe('RECORD_ID_OUT_OF_RANGE');
    expect(
      refusal.message,
      'the sentence prints both the width asked for and the width the field holds',
    ).toContain(`receipt id of ${String(CEILING + 1)} bytes exceeds the ${String(CEILING)} byte record limit`);

    // Nothing was written and nothing was chained: the refusal lands before the record is encoded, which is
    // what the row says about the cost of meeting it.
    expect(Buffer.from(await store.head()).toString('hex'), 'the chain head is the one the filed record left').toBe(head);
    expect((await store.window()).count, 'the refused append is not in the retained set').toBe(1);

    // The engine that files nothing answers the same ask through the same rule, reached at the encoding
    // every record of both engines goes through.
    const memory = openMemoryReceiptStore({});
    const memoryCaught: unknown = await memory.put(id, RECEIPT, STAMP).then(() => null, (error: unknown) => error);
    expect(memoryCaught, 'the in-memory engine refuses as well').toBeInstanceOf(StoreError);
    expect((memoryCaught as StoreError).code, 'and with the same code').toBe('RECORD_ID_OUT_OF_RANGE');
    expect((await memory.window()).count, 'nothing was filed in memory either').toBe(0);

    // An id at the ceiling is a record the layout can state, so the bound is the field's and not a narrower
    // choice this file made beside it.
    await expect(store.put('r'.repeat(CEILING), RECEIPT, STAMP + 2)).resolves.toBeUndefined();
    expect((await store.window()).count, 'the id the field can state filed').toBe(2);
  });
});

/**
 * The name a write arrives under, weighed against the name the store already files.
 *
 * `RECORD_ID_OUT_OF_RANGE` above refuses a name the record layout cannot spell. This is the refusal of a
 * name the layout spells well and the index already answers for, beside the two answers that stand in front
 * of it: a name nobody has filed appends, and a name handed back the bytes that name already denotes
 * settles as nothing, because the record it asks for is already durable. The guard asks the index and
 * nothing else, so what an index states is what these cases measure: a name retirement released is a name
 * free to be filed again, and a name an index met again after a restart is held again, whichever of the two
 * readers filed it.
 */
describe('an id the store already files', () => {
  const STAMP = 1_780_000_000;

  /**
   * Every file in the directory, hashed. A refusal that moved no byte and a replay that cost no byte are
   * both stated here as nothing moving, across the log, the index beside it and the claim, rather than
   * across the one of them a passing read would notice.
   */
  async function volumeState(dir: string): Promise<Record<string, string>> {
    const out: Record<string, string> = {};
    for (const name of (await readdir(dir)).sort()) {
      out[name] = Buffer.from(sha256(await readFile(join(dir, name)))).toString('hex');
    }
    return out;
  }

  /**
   * What one engine answers five asks against one name, in the order they are made.
   *
   * An answer is read off what the call did to the store rather than off the promise, because a no-op and
   * an append are both a settled call: the head the chain reached and the size of the retained set are what
   * tell them apart. `REFUSED` is the code the row names, and anything else the ask raised is the ask
   * failing for a reason this block never asked for.
   */
  async function answersOf(store: ReceiptStore): Promise<string[]> {
    const name = mintedId(0);
    const other = mintedId(1);
    const out: string[] = [];
    const ask = async (label: string, id: string, receipt: Uint8Array, iat: number): Promise<void> => {
      const head = Buffer.from(await store.head()).toString('hex');
      const kept = (await store.window()).count;
      const caught = await store.put(id, receipt, iat).then(() => null, (error: unknown) => error);
      if (caught !== null) {
        expect(caught, `${label}: the ask raised something rather than answering`).toBeInstanceOf(StoreError);
        expect((caught as StoreError).code, `${label}: the refusal carries the row's code`).toBe('STORE_ID_TAKEN');
        out.push(`${label} refused`);
        return;
      }
      const moved =
        Buffer.from(await store.head()).toString('hex') !== head || (await store.window()).count !== kept;
      out.push(`${label} ${moved ? 'appended' : 'cost nothing'}`);
    };
    await ask('a name never filed', name, RECEIPT, STAMP);
    // A second record behind the first, so the name under test is not where the chain has reached when its
    // replay arrives. The fold has to land on the record the index files under that name, which is a record
    // chained from the empty digest, and not on a record chained from the head.
    await ask('a second name', other, OTHER_RECEIPT, STAMP + 1);
    await ask('the same bytes', name, RECEIPT, STAMP);
    // Other bytes under a name the store files, and the same bytes under a later stamp: a record is its
    // stamp, its name, its payload and its place in the chain together, so both are second records.
    await ask('other bytes', name, OTHER_RECEIPT, STAMP);
    await ask('another stamp', name, RECEIPT, STAMP + 2);
    return out;
  }

  it('appends a free name, settles a replay for nothing and refuses other bytes, alike on both engines', async () => {
    const dir = await emptyDir();
    const fileAnswers = await answersOf(await openFileReceiptStore({ dir }));
    const memoryAnswers = await answersOf(openMemoryReceiptStore({}));

    expect(fileAnswers, 'what the durable engine answered').toEqual([
      'a name never filed appended',
      'a second name appended',
      'the same bytes cost nothing',
      'other bytes refused',
      'another stamp refused',
    ]);
    expect(memoryAnswers, 'the two engines answer the same five asks the same way').toEqual(fileAnswers);
  });

  it('leaves the volume byte-identical on both answers that file nothing', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    const name = mintedId(0);
    await store.put(name, RECEIPT, STAMP);
    await store.put(mintedId(1), OTHER_RECEIPT, STAMP + 1);
    const filed = await volumeState(dir);
    const head = Buffer.from(await store.head()).toString('hex');
    const logBytes = (await readFile(join(dir, RECEIPT_STORE_FILE))).length;

    await expect(store.put(name, RECEIPT, STAMP)).resolves.toBeUndefined();
    await expect(store.put(name, OTHER_RECEIPT, STAMP)).rejects.toMatchObject({ code: 'STORE_ID_TAKEN' });

    // Neither answer moved a byte of anything in the directory: not the log, not the index sealed beside it,
    // not the claim. A window was never opened, which is the shape `put` states for a refusal.
    expect(await volumeState(dir), 'the volume after a replay and a refusal').toEqual(filed);
    expect(
      (await readFile(join(dir, RECEIPT_STORE_FILE))).length,
      'the log grew no byte for a replay that filed nothing and a refusal that filed nothing',
    ).toBe(logBytes);
    expect(Buffer.from(await store.head()).toString('hex'), 'the chain head the two answers left').toBe(head);
    expect((await store.window()).count, 'the retained set the two answers left').toBe(2);
    expect(Array.from((await store.get(name))!), 'the earlier receipt is what the name still answers')
      .toEqual(Array.from(RECEIPT));

    // And the store keeps filing after both, which is what the row's "nothing was written" has to mean: the
    // refused append is gone from the file, so the next record chains from the head the last filed one left.
    await store.put(mintedId(2), RECEIPT, STAMP + 2);
    const framesOf = frames(await readFile(join(dir, RECEIPT_STORE_FILE)));
    expect(framesOf.map((frame) => readFrame(frame).id), 'the log the store wrote').toEqual([
      name,
      mintedId(1),
      mintedId(2),
    ]);
    for (const [at, frame] of framesOf.entries()) {
      const before = at === 0 ? Buffer.alloc(32) : framesOf[at - 1]!.subarray(-32);
      expect(readFrame(frame).prev, `record ${String(at)} names the record in front of it`).toEqual(before);
    }
  });

  /**
   * A store whose first name aged out of the index while its bytes stayed in the file, plus a tail long
   * enough that the dead prefix is not worth a rewrite: the shape the guard's own question sits on, since
   * retirement is the one route that leaves a name unheld in front of bytes the log still carries.
   */
  async function retiredOnce(): Promise<{ dir: string; name: string; now: () => number }> {
    const dir = await emptyDir();
    let now = STAMP;
    const retention = { maxAgeSeconds: 1_000, time: fixedClock(() => now) };
    const store = await openFileReceiptStore({ dir, retention });
    const name = mintedId(0);
    await store.put(name, RECEIPT, now);
    for (let i = 1; i <= 6; i++) {
      await store.put(mintedId(i), RECEIPT, STAMP + 1_500);
    }
    // The window that runs the retirement: the first record's stamp is a period behind the clock, and the
    // six behind it are inside it, so one prefix record leaves the index and the rewrite stays cheap.
    now = STAMP + 2_000;
    await store.put(mintedId(7), OTHER_RECEIPT, now);
    return { dir, name, now: () => now };
  }

  it('files a name retirement gave up again, and then holds it', async () => {
    const { dir, name, now } = await retiredOnce();
    const reopened = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 1_000, time: fixedClock(now) },
    });
    expect(await reopened.get(name), 'the aged record is served no more').toBeNull();

    // The index holds no entry for the name, so the guard does not meet it: filing other bytes under an id
    // the store released appends, and the log carries the name twice while the index answers it once.
    await expect(reopened.put(name, OTHER_RECEIPT, now() + 1)).resolves.toBeUndefined();
    const framesOf = frames(await readFile(join(dir, RECEIPT_STORE_FILE)));
    expect(
      framesOf.filter((frame) => readFrame(frame).id === name).length,
      'a retired name re-filed left one record in the log',
    ).toBe(2);
    expect((await reopened.window()).count, 'the retained set counts the name once').toBe(8);

    // The re-filed name is held by its new record, and the guard answers through that record: other bytes
    // refuse, and the bytes the name now denotes cost nothing.
    await expect(reopened.put(name, RECEIPT, now() + 1)).rejects.toMatchObject({ code: 'STORE_ID_TAKEN' });
    const filed = await volumeState(dir);
    await expect(reopened.put(name, OTHER_RECEIPT, now() + 1)).resolves.toBeUndefined();
    expect(await volumeState(dir), 'the replay of a re-filed name cost no byte').toEqual(filed);
  });

  it('answers a replay the same from either reader of a rebuilt index', async () => {
    const { dir, name, now } = await retiredOnce();
    // One name, two records, nothing released since: the log disagrees with nothing about the name, and the
    // index both readers build names the newer record. The replay is answered off that entry, so it has to
    // fold the same whether the resume read it out of the sealed index or the walk re-derived it.
    const refiled = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: 1_000, time: fixedClock(now) },
    });
    await storeGoesQuiet();
    await refiled.put(name, OTHER_RECEIPT, now() + 1);
    const head = Buffer.from(await refiled.head()).toString('hex');

    for (const sidecarIndex of [true, false]) {
      // The arm below is only `resumed` if an index was there for the opening to believe, and the checkpoint is
      // the store's own view of that. A seal the opening cannot weigh, or a block that never finished, sends it
      // to the log walk, where every ask still answers the same way and the case goes green over one route.
      if (sidecarIndex) {
        expect((await readReceiptStoreCheckpoint(dir)).present, 'the resumed arm found an index to believe').toBe(true);
      }
      const rebuilt = await openFileReceiptStore({
        dir,
        sidecarIndex,
        retention: { maxAgeSeconds: 1_000, time: fixedClock(now) },
      });
      const filed = await volumeState(dir);
      await expect(
        rebuilt.put(name, RECEIPT, now() + 1),
        'other bytes under the name',
      ).rejects.toMatchObject({ code: 'STORE_ID_TAKEN' });
      await expect(rebuilt.put(name, OTHER_RECEIPT, now() + 1), 'the bytes the name denotes').resolves.toBeUndefined();
      expect(await volumeState(dir), `the ${sidecarIndex ? 'resumed' : 'walked'} replay moved nothing`).toEqual(filed);
      expect(Buffer.from(await rebuilt.head()).toString('hex'), 'and left the head where it was').toBe(head);
    }
  });

  it('folds a replay at the seam a trim run left, from either reader', async () => {
    // A file whose only receipt is chained from a trim record rather than from the empty digest. The index
    // both readers build has to carry that predecessor for the entry, because the record a replay asks for
    // is that one: a resume seeding it with the empty digest, or a walk seeding it with anything the run in
    // front of the receipts does not state, turns the no-op into a refusal.
    const dir = await twiceCompacted();
    await storeGoesQuiet();
    const kept = { maxAgeSeconds: 1_000, time: fixedClock(() => 1_780_002_020) };
    for (const sidecarIndex of [true, false]) {
      // As in the rebuilt-index case above: the seam this file leaves is only read out of the index when an
      // index is there to be believed, and a declined one quietly makes both arms a walk.
      if (sidecarIndex) {
        expect((await readReceiptStoreCheckpoint(dir)).present, 'the resumed arm found an index to believe').toBe(true);
      }
      const store = await openFileReceiptStore({ dir, sidecarIndex, retention: kept });
      const filed = await volumeState(dir);
      expect((await store.window()).count, `the ${sidecarIndex ? 'resumed' : 'walked'} store kept one receipt`)
        .toBe(1);
      await expect(store.put('only', RECEIPT, 1_780_002_020), 'other bytes under the survivor').rejects
        .toMatchObject({ code: 'STORE_ID_TAKEN' });
      await expect(store.put('only', OTHER_RECEIPT, 1_780_002_020), 'the bytes the survivor holds').resolves
        .toBeUndefined();
      expect(await volumeState(dir), `the ${sidecarIndex ? 'resumed' : 'walked'} answers moved no byte`).toEqual(filed);
    }
  });
});

/**
 * Why the three disclosure refusals carry no published code.
 *
 * Each sits in the `nowSeconds` of a `TimeSource` that a reading builds out of a record's own disclosure,
 * and each is reached only by a caller that holds that view. This case is the reach claim kept testable
 * rather than merely stated: every reader walked here runs to completion over records that disclose a
 * pair, which none of them can do if any arm of a walk ever asks a disclosure view for an instant, and
 * every answer that carries a stamp source is weighed for the two fields a claim is built out of and no
 * reading member. If a later change handed one of these views back to a caller, or read a clock off one,
 * this goes red at the arm that did it, and the sentence explaining the new code is written against a
 * reader who can meet it.
 */
describe('the disclosure views a reading builds and keeps', () => {
  const STAMP = 1_780_000_000;
  /** A source with a stated width, so a claim built beside a record carries both of its fields. */
  const STAMPING = { name: 'fixture attester', uncertaintySeconds: 30 };

  /** One walk's whole answer, with each record's claim beside it. */
  async function claimsOf(reader: ReceiptStoreReader): Promise<WindowClaim[]> {
    const out: WindowClaim[] = [];
    for await (const item of reader.range(0, 2_000_000_000)) out.push(item.claim);
    return out;
  }

  /** The two fields a claim states, and nothing that reads an instant. */
  function statesNoReadingMember(answer: StampDeclaration, said: string): void {
    expect(Object.keys(answer).sort(), `${said}: a name and a width, and no clock to read`).toEqual([
      'name',
      'uncertaintySeconds',
    ]);
  }

  it('walks every reader without asking a disclosure view for an instant', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, retention: { maxAgeSeconds: 1_000, time: fixedClock(() => STAMP) } });
    for (let i = 0; i < 4; i++) {
      await store.put(mintedId(i), receiptStampedBy(STAMPING, STAMP + i), STAMP + i);
    }

    // The opening that filed the run: an append takes the sealed pair out of the state its walks read
    // claims from, so this walk builds every view out of a payload rather than out of the header it left
    // beside the file. The header is there, and this arm reads none of it.
    const filed = await claimsOf(store);
    expect(filed.length, 'the opening that filed walked to completion').toBe(4);

    // The sealed-index arm, reached the only way a served store reaches it: a second opening by the same
    // holder over the same directory, which folds the header the sealing left and answers every claim from
    // the pair that header states without decoding a record beneath it. Which of the two served views a
    // walk reads is settled by that folded header, so the leg above and this one are the two arms rather
    // than one arm measured twice.
    const reopened = await openFileReceiptStore({ dir, retention: { maxAgeSeconds: 1_000, time: fixedClock(() => STAMP) } });
    const sealed = await claimsOf(reopened);
    expect(sealed.length, 'the reopening walked the run its header sealed').toBe(4);

    // The un-indexed opening, the inspection and the in-memory twin: the other three ways a reading reaches
    // a disclosure view. A walk that ever asked one for an instant would not come back here at all.
    const plainDir = await emptyDir();
    const plain = await openFileReceiptStore({ dir: plainDir, sidecarIndex: false });
    const inspector = await inspectFileReceiptStore({ dir });
    const memory = openMemoryReceiptStore({});
    for (const [each, count] of [
      [plain, 4],
      [memory, 2],
    ] as const) {
      for (let i = 0; i < count; i++) {
        await each.put(mintedId(i), receiptStampedBy(STAMPING, STAMP + i), STAMP + i);
      }
    }

    // An index file is what makes the reopening's fold possible and is what the declined opening never
    // writes, which is the difference these two assertions state. Neither one settles which served view a
    // walk reads: the opening that filed the run keeps a header beside its file and reads none of it.
    expect(
      (await readdir(dir)).includes(RECEIPT_SIDECAR_FILE),
      'the indexed run left a header for a reopening to fold',
    ).toBe(true);
    expect((await readdir(plainDir)).includes(RECEIPT_SIDECAR_FILE), 'the declined one wrote none').toBe(false);

    const arms: readonly [readonly WindowClaim[], string, boolean][] = [
      [filed, 'the per-record arm of the opening that filed the run', true],
      [sealed, 'the sealed index arm of a reopening that folded its header', true],
      [await claimsOf(plain), 'the per-record arm of an un-indexed opening', true],
      [await claimsOf(inspector), 'the inspection arm', false],
      [await claimsOf(memory), 'the engine that files nothing', true],
    ];
    for (const [claims, said, statesTheWidth] of arms) {
      expect(claims.length, `${said}: the walk served its whole run rather than refusing it`).toBeGreaterThan(0);
      for (const claim of claims) {
        expect(claim.stamped.name, `${said}: the source a claim states is the record's own`).toBe(STAMPING.name);
        // The bound is the one place the two readers differ, and it differs by rule rather than by
        // accident: an inspection holds no measurement of the source a carried copy discloses, so it
        // declines the width and every edge verdict with it. A name without a width is not a narrower
        // claim, and a case that let the inspection state one would be reading a clock it never held.
        expect(
          claim.stamped.uncertaintySeconds,
          `${said}: ${statesTheWidth ? 'a served claim weighs the edge against the width the record states' : 'an inspection states no width and weighs no edge'}`,
        ).toBe(statesTheWidth ? STAMPING.uncertaintySeconds : null);
        if (!statesTheWidth) {
          expect(claim.state, `${said}: and the verdict that null buys`).toBe('bound-unknown');
        }
        statesNoReadingMember(claim.stamped, said);
      }
    }

    // The one member a caller may ask about a clock answers the pair for the reading that holds the store,
    // and still hands out nothing that reads an instant.
    statesNoReadingMember(store.timeSource(), 'an opening states its own source');
    statesNoReadingMember(reopened.timeSource(), 'a reopening states its own source and no view of a record');
    statesNoReadingMember(plain.timeSource(), 'indexed or not changes what it names, not what it carries');
    statesNoReadingMember(memory.timeSource(), 'and the in-memory engine answers the same shape');
  });
});

/**
 * What a caller of `put` is owed before it is answered: the volume holds its record. The sync that
 * earns an answer is the one thing an append may not trade away, so these cases name the callers a
 * sync answers for and the callers a refused sync refuses.
 */
describe('the sync an append waits for', () => {
  const STAMP = 1_780_000_000;
  /**
   * One receipt record's whole frame at `mintedId`'s width and `RECEIPT`'s payload: the 127 bytes of kind,
   * predecessor digest, stamp, id length, id, record digest and framing that stand around a payload.
   */
  const FRAME = 127 + RECEIPT.length;

  it('refuses exactly the appends a failed sync was covering, and nobody behind them', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    failNextSyncForTesting(store);
    // Every append is asked for in one turn, so all forty reach the store before its first sync begins.
    // That sync is covering the front of the chain and nothing else: the appends behind it are answered
    // by a sync of their own, which is the queue's rule kept at the width of whatever one sync reached.
    const ids = Array.from({ length: 40 }, (_, i) => mintedId(i));
    const answers = await Promise.all(
      ids.map((id, i) =>
        store.put(id, RECEIPT, STAMP + i).then(
          () => true,
          () => false,
        ),
      ),
    );
    const refused = ids.filter((_, i) => !answers[i]);
    const kept = ids.filter((_, i) => answers[i]);

    expect(refused.length, 'a refused sync refuses somebody').toBeGreaterThan(0);
    expect(refused.length, 'and no more than one window of appends').toBeLessThanOrEqual(32);
    expect(kept.length, 'an append behind the refused window is answered on its own sync').toBeGreaterThan(0);
    expect(refused, 'the refusals are the front of the chain, which is what the failed sync covered').toEqual(
      ids.slice(0, refused.length),
    );

    // A refused append is not retained: an answer that a record is not on the volume and an index that
    // serves it anyway are two statements about one receipt, and the store makes only the first.
    for (const id of refused) {
      expect(await store.get(id), `${id} was refused and is not in the index`).toBeNull();
    }
    expect((await store.window()).count).toBe(kept.length);
  });

  it('does not answer a put before the sync covering its bytes completed', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    const file = join(dir, RECEIPT_STORE_FILE);
    const ids = Array.from({ length: 64 }, (_, i) => mintedId(i));
    await Promise.all(
      ids.map(async (id, i) => {
        await store.put(id, RECEIPT, STAMP + i);
        // Read at the instant this caller was answered, so a promise that settled ahead of the bytes it
        // was answering for fails here rather than agreeing with the index the store wrote itself.
        const size = (await stat(file)).size;
        expect(size, `${id} was answered before its record was on the volume`).toBeGreaterThanOrEqual(
          (i + 1) * FRAME,
        );
      }),
    );
    // Sixty-four answered appends are sixty-four frames on the volume, and all of them are served.
    expect((await stat(file)).size).toBe(64 * FRAME);
    expect((await store.window()).count).toBe(64);
  });

  it('weighs an answer against the sync the store says it completed, not against the file', async () => {
    // The file's length is written's reach and not synced's, and a window of appends is exactly the
    // shape in which the two part: every record of a window is on the volume before the one sync that
    // answers for the window is done. So the store is asked what it knows, at the instant each of its
    // own callers was answered, and the two numbers it gives are weighed against each other.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    const ids = Array.from({ length: 48 }, (_, i) => mintedId(i));
    await Promise.all(
      ids.map(async (id, i) => {
        await store.put(id, RECEIPT, STAMP + i);
        const durable = durabilityForTesting(store, id);
        expect(durable, `${id} was answered, so the store indexes its record`).not.toBeNull();
        expect(
          durable!.syncedThrough,
          `${String(i)} was answered before a sync had reached the bytes of its own record`,
        ).toBeGreaterThanOrEqual(durable!.recordEnd);
      }),
    );
    // Forty-eight appends in one turn are two windows, and the last sync reached the end of the file.
    expect((await stat(join(dir, RECEIPT_STORE_FILE))).size).toBe(48 * FRAME);
    expect((await store.window()).count).toBe(48);
  });

  it('refuses the appends one failed sync covered, and answers every one behind them', async () => {
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    failNextSyncForTesting(store);
    // All forty are asked for in one turn, so the store's first window holds as many appends as a window
    // holds and the refused sync answers for all of them. The appends behind that window are written and
    // synced after it, and their callers are answered by a sync that reached their bytes.
    const ids = Array.from({ length: 40 }, (_, i) => mintedId(i));
    const answers = await Promise.all(
      ids.map((id, i) =>
        store.put(id, RECEIPT, STAMP + i).then(
          () => true,
          () => false,
        ),
      ),
    );
    const refused = ids.filter((_, i) => !answers[i]);
    const kept = ids.filter((_, i) => answers[i]);
    // The count a refused sync covers is the window's own business, so it is stated here and not
    // asserted: the case is about which callers a sync answered for, and that is decided by the bytes.
    console.log(`sync-failure: ${String(refused.length)} refused, ${String(kept.length)} answered behind them`);

    expect(refused.length, 'a sync that refuses answers for somebody').toBeGreaterThan(0);
    expect(refused.length, 'and for no more than one window of appends').toBeLessThanOrEqual(32);
    expect(kept.length, 'an append behind a refused window is answered by a sync of its own').toBeGreaterThan(0);
    expect(refused, 'the refusals are the front of the chain, which is what the refused sync covered').toEqual(
      ids.slice(0, refused.length),
    );

    // The callers whose bytes reached a later completed sync are answered, and the store says so about
    // each of them; the refused ones are records nothing indexes, so no later reader can be handed a
    // receipt whose own caller was told it did not happen.
    for (const id of kept) {
      const durable = durabilityForTesting(store, id);
      expect(durable, `${id} was answered by a sync, so the store indexes its record`).not.toBeNull();
      expect(durable!.syncedThrough, `${id} was answered past the reach of any completed sync`).toBeGreaterThanOrEqual(
        durable!.recordEnd,
      );
    }
    for (const id of refused) {
      expect(durabilityForTesting(store, id), `${id} was refused and is not a record the store indexes`).toBeNull();
      expect(await store.get(id), `${id} was refused and does not serve`).toBeNull();
    }
    expect((await store.window()).count).toBe(kept.length);
  });

  it('leaves a refused window out of the file, the chain and the next opening', async () => {
    // Per-record syncs cannot leave a record that no caller was answered for; a shared window can, and
    // this is the failure that has to be impossible. Three readings of one store say the same thing:
    // what the volume holds, what the chain head is the digest of, and what a process that came after
    // this one finds when it opens the same directory.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    const file = join(dir, RECEIPT_STORE_FILE);
    failNextSyncForTesting(store);
    const ids = Array.from({ length: 40 }, (_, i) => mintedId(i));
    const answers = await Promise.all(
      ids.map((id, i) =>
        store.put(id, RECEIPT, STAMP + i).then(
          () => true,
          () => false,
        ),
      ),
    );
    const refused = ids.filter((_, i) => !answers[i]);
    const kept = ids.filter((_, i) => answers[i]);
    console.log(`sync-failure: ${String(refused.length)} refused left ${String(kept.length)} frames on the volume`);

    // The refused records were written before the sync that refused, so the store takes them back out:
    // bytes no caller was answered for are not something the next opening should be able to chain onto.
    expect((await stat(file)).size, 'the refused frames are not on the volume').toBe(kept.length * FRAME);

    // The head is the digest of the last record that was synced, folded from the ids the callers were
    // answered for and from nothing else, and rebuilt by the layout rather than by the store's memory.
    const headOfKept = kept.reduce(
      (previous, id) => digestOf(previous, STAMP + ids.indexOf(id), id, RECEIPT),
      ZERO_HEAD as Uint8Array,
    );
    expect(Array.from(await store.head()), 'the chain head names no refused record').toEqual(
      Array.from(headOfKept),
    );

    const reopened = await openFileReceiptStore({ dir });
    const served: string[] = [];
    for await (const each of reopened.range(STAMP, STAMP + 100)) {
      served.push(each.id);
    }
    expect(served, 'a walk of the reopened store hands back the answered receipts and nothing else').toEqual(kept);
    for (const id of refused) {
      expect(await reopened.get(id), `${id} was refused and a later process does not serve it`).toBeNull();
    }
    expect(Array.from(await reopened.head())).toEqual(Array.from(headOfKept));
  });

  it('drops the handle appends went through once appends stop arriving, leaving the file free', async () => {
    // A handle held for the life of the process is a handle a restore has to wait out, because a volume
    // refuses to move a file over one an open handle is on. It goes down when the store has written
    // nothing for a while, and the rename that lands then is the witness seen from outside the store.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    const file = join(dir, RECEIPT_STORE_FILE);
    const ids = Array.from({ length: 3 }, (_, i) => mintedId(i));
    for (const [i, id] of ids.entries()) {
      await store.put(id, RECEIPT, STAMP + i);
    }
    await storeGoesQuiet();
    const bytes = await readFile(file);
    const temp = `${file}.restored`;
    await writeFile(temp, bytes);
    await rename(temp, file);
    // The append after the drop costs a reopen and not a refusal, and the records the restored file
    // holds are the ones the index was built from: the handle comes back up on the other side of it.
    await store.put('rcpt_after_the_drop', RECEIPT, STAMP + 3);
    expect(Array.from((await store.get('rcpt_after_the_drop'))!)).toEqual(Array.from(RECEIPT));
    expect(Array.from((await store.get(ids[0]!))!)).toEqual(Array.from(RECEIPT));
  });
});

/**
 * One writer per store directory.
 *
 * The state under test is a claim made by a process this suite is not, so the second opening is a real
 * child rather than a second store object: an opening that finds its own process named on the directory
 * carries on, which is the restart every case in this file is built on, and only a name from elsewhere
 * can answer whether the holder is still there. The child runs the built store for the same reason the
 * CLI cases run the built entry point.
 */
describe('one writer per store directory', () => {
  const STAMP = 1_780_000_000;
  /** One child's patience, the same allowance the CLI cases give one run of their own. */
  const PROBE_DEADLINE_MS = 8_000;
  const PROBE = fileURLToPath(new URL('./support/store-owner-probe.mjs', import.meta.url));

  interface ProbeAnswer {
    readonly pid: number;
    readonly opened: boolean;
    readonly code: string | null;
    readonly message: string | null;
  }

  /** One child making one opening over `dir`, and the single line it answered with. */
  function probe(dir: string, mode: 'attempt' | 'claim', id: string): ProbeAnswer {
    noteSpawn(PROBE_DEADLINE_MS);
    const run = spawnSync(process.execPath, [PROBE, dir, mode, id], {
      encoding: 'utf8',
      timeout: PROBE_DEADLINE_MS,
      killSignal: 'SIGKILL',
    });
    const line = run.stdout.trim();
    expect(line, `the probe exited with ${String(run.status)}: stdout ${line}, stderr ${run.stderr}`).not.toBe('');
    return JSON.parse(line) as ProbeAnswer;
  }

  /** A claim on the volume, read as the fields it states about the process that wrote it. */
  async function claimOf(dir: string, name: string = RECEIPT_OWNER_FILE): Promise<Record<string, unknown>> {
    return JSON.parse(await readFile(join(dir, name), 'utf8')) as Record<string, unknown>;
  }

  it(
    'refuses a second process opening a claimed directory, naming the file and the holder it found',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      await store.put('rcpt_holder', RECEIPT, STAMP);

      const answer = probe(dir, 'attempt', 'rcpt_second');
      expect(answer.opened, answer.message ?? 'the second process opened a claimed directory').toBe(false);
      expect(answer.code).toBe('STORE_DIRECTORY_OWNED');
      expect(answer.message ?? '', 'a refusal that names no file leaves nothing to act on').toContain(
        RECEIPT_OWNER_FILE,
      );
      // The holder is stated by the two things that identify it: a process id, and the machine the id is
      // an id on. A sentence naming neither sends an operator to stop a run by guesswork.
      expect(answer.message ?? '').toContain(`process ${String(process.pid)}`);
      expect(answer.message ?? '').toContain(hostname());
    },
  );

  it(
    'leaves the holder serving after a refusal, with the bytes and the claim it already had',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) },
    async () => {
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      await store.put('rcpt_holder', RECEIPT, STAMP);
      const file = join(dir, RECEIPT_STORE_FILE);
      const bytesBefore = await readFile(file);
      const windowBefore = await store.window();

      expect(probe(dir, 'attempt', 'rcpt_second').code).toBe('STORE_DIRECTORY_OWNED');

      // The refusal is the second process stopping, not the first one being stopped: the log is the bytes
      // it was, the claim still names this process, and the holder files and serves on the other side of
      // it. A refusal that cost the holder its claim would be a teardown wearing the word owned.
      expect(await readFile(file)).toEqual(bytesBefore);
      expect(await claimOf(dir)).toMatchObject({ pid: process.pid });
      await store.put('rcpt_after', OTHER_RECEIPT, STAMP + 1);
      expect(Array.from((await store.get('rcpt_after'))!)).toEqual(Array.from(OTHER_RECEIPT));
      expect(await store.window()).toEqual({ from: windowBefore.from, to: STAMP + 1, count: windowBefore.count + 1 });
    },
  );

  it(
    'takes over a claim whose holder has exited, leaving the displaced claim where a reader can see it',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) },
    async () => {
      // The gone-holder branch of the rule, and the one a restart reaches: the child wrote its claim,
      // filed one record and exited, and the runner reaped it, so the pid its claim names is a pid this
      // opening can say has exited rather than one it has to hope has.
      const dir = await emptyDir();
      const filed = probe(dir, 'claim', 'rcpt_child');
      expect(filed.opened, filed.message ?? 'the claiming process could not open the directory').toBe(true);

      const store = await openFileReceiptStore({ dir });
      expect(Array.from((await store.get('rcpt_child'))!)).toEqual(Array.from(Uint8Array.from([1, 2, 3])));
      expect(await claimOf(dir)).toMatchObject({ pid: process.pid, host: hostname() });
      expect(await claimOf(dir, RECEIPT_OWNER_STALE_FILE)).toMatchObject({ pid: filed.pid, host: hostname() });
      expect((await readdir(dir)).sort(), 'one displaced claim kept, and never a growing pile').toEqual([
        RECEIPT_STORE_FILE,
        RECEIPT_SIDECAR_FILE,
        RECEIPT_OWNER_FILE,
        RECEIPT_OWNER_STALE_FILE,
      ]);
    },
  );

  it('an opening reports the claim it took over', async () => {
    // A claim naming a process no table on this host can hold: what a directory whose holder died looks
    // like, and the rename that files it as stale is the last moment its holder is readable here.
    const dir = await emptyDir();
    const gone = { pid: 2_147_483_647, host: hostname(), claimedAt: '2026-11-30T00:00:00.000Z' };
    await writeFile(join(dir, RECEIPT_OWNER_FILE), `${JSON.stringify(gone)}\n`);

    const store = await openFileReceiptStore({ dir });
    const report = await store.openReport();
    expect(report.claim).toBe('taken-over');
    expect(report.tookOverFrom).toEqual(gone);
    expect(report.tookOverFrom?.pid, 'a takeover that names no pid names nothing an operator can look up').toBe(
      gone.pid,
    );
    // The holder is named field by field, not copied whole: an exported value spread out of a
    // module-private one carries whatever that one holds beside the three this report states.
    expect(Object.keys(report.tookOverFrom!), 'the report carries more of the displaced claim than it names').toEqual([
      'pid',
      'host',
      'claimedAt',
    ]);
    expect(Object.isFrozen(report), 'a caller can write over the account this opening left').toBe(true);
    expect(Object.isFrozen(report.tookOverFrom), 'the named holder is a value a caller can edit').toBe(true);

    // The branch a takeover is not: this process's own claim is already on the directory, so the second
    // opening holds what the first wrote, cuts no tail, and displaced nobody whose name it could state.
    const again = await openFileReceiptStore({ dir });
    const second = await again.openReport();
    expect(second.claim).toBe('already-held');
    expect(second.partialTailBytes, 'an opening that read a whole log reported a tail it never cut').toBe(0);
    expect(second.tookOverFrom, 'an opening that displaced nobody names a holder').toBeUndefined();
  });

  it('refuses a claim it cannot read as a holder, and one naming a host it cannot probe', async () => {
    // The branch a takeover is not: bytes that state no holder, and a holder on a machine whose process
    // table this opening cannot read. Both refuse, because the alternative is to overwrite a claim on a
    // reading that was never certain, which is the fork the claim exists to keep out.
    const unreadable = await emptyDir();
    await writeFile(join(unreadable, RECEIPT_OWNER_FILE), '{"pid":999999,"started":"unknown"}\n');
    const first = await openFileReceiptStore({ dir: unreadable }).then(
      (opened) => opened,
      (error: unknown) => error as Error,
    );
    expect(first instanceof Error, 'an unclear claim was served beside').toBe(true);
    expect((first as Error).message).toContain('STORE_OWNER_UNCLEAR');
    expect((first as Error).message).toContain(RECEIPT_OWNER_FILE);
    expect(await readdir(unreadable), 'a claim refused as unclear was neither served nor taken over').toEqual([
      RECEIPT_OWNER_FILE,
    ]);

    const otherHost = await emptyDir();
    await writeFile(
      join(otherHost, RECEIPT_OWNER_FILE),
      `${JSON.stringify({ pid: process.pid, host: 'a-host-this-process-is-not-on', claimedAt: 'now' })}\n`,
    );
    await expect(openFileReceiptStore({ dir: otherHost })).rejects.toMatchObject({ code: 'STORE_OWNER_UNCLEAR' });
    expect(await readdir(otherHost)).toEqual([RECEIPT_OWNER_FILE]);
  });

  it('takes back the claim it wrote when the opening that wrote it refuses', async () => {
    // A log whose second record names the wrong predecessor: the reading refuses, and the claim this
    // opening had already written would name a process that serves nothing if it were left behind. A
    // deployment whose own failed start keeps it from starting again is not a safe deployment.
    const dir = await emptyDir();
    const frames = [
      handSealedFrame(0, ZERO_HEAD, STAMP, 'rcpt_first', Buffer.from(RECEIPT)),
      handSealedFrame(0, ZERO_HEAD, STAMP + 1, 'rcpt_second', Buffer.from(RECEIPT)),
    ];
    await writeFile(join(dir, RECEIPT_STORE_FILE), Buffer.concat(frames));

    await expect(openFileReceiptStore({ dir })).rejects.toMatchObject({ code: 'STORE_CHAIN_BROKEN' });
    expect(await readdir(dir), 'the claim came back with the opening that failed').toEqual([RECEIPT_STORE_FILE]);
  });

  it('admits the next opening by the process whose name is already on the directory', async () => {
    // A holder does not fork the chain against itself, and this suite's ordinary restart is a second
    // opening by the same process. Refusing that would refuse every case in this file that reopens, and
    // would say the claim is about handles rather than about the one writer a directory may have.
    const dir = await emptyDir();
    const first = await openFileReceiptStore({ dir });
    await first.put('rcpt_first', RECEIPT, STAMP);

    const again = await openFileReceiptStore({ dir });
    expect(Array.from((await again.get('rcpt_first'))!)).toEqual(Array.from(RECEIPT));
    await again.put('rcpt_second', OTHER_RECEIPT, STAMP + 1);
    expect(await claimOf(dir)).toMatchObject({ pid: process.pid, host: hostname() });
  });

  it(
    'refuses a second writer while its own handles are down',
    { timeout: spawnCeilingForCalls(1, PROBE_DEADLINE_MS) },
    async () => {
      // The claim cannot be an open handle: a store puts both its handles down when it goes quiet, so
      // that an operator can restore over a live deployment, and an idle process that stopped refusing
      // would be the second writer this refuses. The witness that the handles are down is the rename a
      // volume refuses over an open handle, landing here with the log's own bytes moved back over it.
      const dir = await emptyDir();
      const store = await openFileReceiptStore({ dir });
      const file = join(dir, RECEIPT_STORE_FILE);
      await store.put('rcpt_before_the_drop', RECEIPT, STAMP);
      expect(Array.from((await store.get('rcpt_before_the_drop'))!)).toEqual(Array.from(RECEIPT));

      await storeGoesQuiet();
      const bytes = await readFile(file);
      const temp = `${file}.restored`;
      await writeFile(temp, bytes);
      await rename(temp, file);

      const answer = probe(dir, 'attempt', 'rcpt_second');
      expect(answer.opened, 'a store that went quiet let a second writer in').toBe(false);
      expect(answer.code).toBe('STORE_DIRECTORY_OWNED');
      expect(answer.message ?? '').toContain(`process ${String(process.pid)}`);

      // Still the same holder on the other side of the wait, the rename and the refusal.
      await store.put('rcpt_after_the_drop', OTHER_RECEIPT, STAMP + 1);
      expect(Array.from((await store.get('rcpt_after_the_drop'))!)).toEqual(Array.from(OTHER_RECEIPT));
      expect(await claimOf(dir)).toMatchObject({ pid: process.pid });
    },
  );
});

describe('a compaction whose rename the volume refuses', () => {
  const refusing = (code: string): Error => Object.assign(new Error(`${code}: operation not permitted`), { code });

  it('moves the file once the reader that held it has let go', async () => {
    // A second store over the same directory, or any other process that has read it, holds a handle for the
    // length of its idle interval, and a Windows volume answers a rename over that handle with EPERM. The
    // compaction is the gateway's own next write waiting on a reader that is already on its way out, so it
    // waits rather than failing the completion it was asked to record.
    let calls = 0;
    const moved: Array<[string, string]> = [];
    await renameWhenVolumeAllows(
      'receipts.log.compacting',
      'receipts.log',
      async (from, to) => {
        calls += 1;
        if (calls < 3) throw refusing('EPERM');
        moved.push([from, to]);
      },
      { waitMilliseconds: 500, pauseMilliseconds: 1 },
    );
    expect(calls).toBe(3);
    expect(moved).toEqual([['receipts.log.compacting', 'receipts.log']]);
  });

  it('gives up inside the bound it was given, and answers with the code that names the held file', async () => {
    let calls = 0;
    const refusal = await renameWhenVolumeAllows(
      'receipts.log.compacting',
      'receipts.log',
      async () => {
        calls += 1;
        throw refusing('EPERM');
      },
      { waitMilliseconds: 40, pauseMilliseconds: 5 },
    ).then(() => null, (error: unknown) => error as StoreError);
    expect(refusal).toBeInstanceOf(StoreError);
    expect(refusal?.code).toBe('STORE_COMPACTION_HELD_BY_READER');
    expect(refusal?.message).toContain('holding the file open');
    // The bound is honoured rather than merely present: at one ask per pause, the asks cannot outnumber
    // the intervals the bound holds, and a loop that forgot to test the clock would run far past them.
    expect(calls).toBeGreaterThan(1);
    expect(calls).toBeLessThanOrEqual(Math.ceil(40 / 5) + 1);
  });

  it('does not wait on a volume refusal that no reader explains', async () => {
    // ENOENT is the temp file missing, ENOSPC the volume full, EROFS a read-only mount and EISDIR the path
    // being a directory. None of them becomes true by waiting, so each is answered on the spot with the
    // system's own error rather than with a store code that would blame a reader for a full volume.
    for (const code of ['ENOENT', 'EISDIR', 'EROFS', 'ENOSPC']) {
      let calls = 0;
      const refusal = await renameWhenVolumeAllows(
        'a',
        'b',
        async () => {
          calls += 1;
          throw refusing(code);
        },
        { waitMilliseconds: 500, pauseMilliseconds: 1 },
      ).then(() => null, (error: unknown) => error as Error);
      expect(refusal, code).not.toBeInstanceOf(StoreError);
      expect((refusal as { code?: unknown }).code, code).toBe(code);
      expect(calls, code).toBe(1);
    }
  });

  it('ships a wait of four idle intervals of a reader', () => {
    // A reader puts its handle down a quarter of a second after its last read, and every read restarts that
    // interval, so the bound is a few intervals rather than one: long enough to outlast a reader that
    // looked at the file twice, short enough that a completion whose compaction cannot land is refused in
    // about a second rather than left waiting on a volume.
    expect(COMPACTION_RENAME_WAIT_MILLISECONDS).toBe(1000);
  });
});
