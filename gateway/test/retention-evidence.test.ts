import { afterEach, describe, expect, it } from 'vitest';
import { appendFile, cp, mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { toHex } from '../src/digest.js';
import {
  openFileReceiptStore,
  readReceiptStoreCheckpoint,
  HOST_CLOCK_SOURCE,
  RECEIPT_OWNER_FILE,
  RECEIPT_SIDECAR_FILE,
  RECEIPT_STORE_FILE,
  type ReceiptRetention,
} from '../src/store.js';
import { readRetentionEvidence } from '../src/retention-evidence.js';
import { fixedClock, receiptStampedBy } from './helpers.js';

/**
 * Reading retention assessment evidence out of a store directory.
 *
 * The claim these cases hold is about the door, not the verdict: what a store states, this reader reports as
 * the evidence, and where a store states nothing the evidence says so rather than quietly inventing a witness.
 * Three store shapes exercise the whole branch a producer reads. A store that keeps its sidecar index states
 * a checkpoint, and the evidence carries one sequence run the store observed, that same range acknowledged, the
 * one checkpoint, and the head the store closed on. A store that declines its index states no checkpoint, and
 * the evidence offers only a span between the oldest and newest survivors and no observed head, which the
 * reader over a document built from it reads as indeterminate. A store that holds nothing offers no coverage at
 * all. The last block holds the store's own window report to that same standard in every arm, including the arm
 * whose coverage names sequences rather than stamps.
 *
 * Each case compares the evidence against the store's own answers, read straight off `openFileReceiptStore`:
 * the head the checkpoint names is the head the store reports, and the span's two ends are the window and the
 * chain endpoints the store holds. That is what keeps a reader from shipping a document its own store
 * contradicts.
 *
 * The second and third blocks hold the door to what it owes the directory it reads and the document it hands
 * back. It is a reading of the operator's store rather than a second opening of it, so it writes neither a
 * claim nor a log nor an index nor a cut end. The case that holds that sentence reads through a directory
 * carried by copy off the store this file wrote, and asks the listing, the log's length and the bytes of both
 * store files before and after one reading, so the sentence is witnessed on a copy and not on the volume that
 * made it. That a directory still holds an index is a different answer from that a reading believes it, and the
 * last pair here drives both arms over one set of bytes: a carried copy holds the same log, the same index and
 * the same names, and answers under another file number, which is the term the index is believed on. The pair
 * keeps the door's sentence about reading an index it would not write from being read as a promise that a
 * deployment keeping one is always seen to keep one. The deployment's durability bound is not carried into any
 * walk either: the window the evidence states is the volume's held set, which is wider than what a bounded
 * deployment serves, and the bound is named beside it so that difference is stated rather than silently read as
 * the deployment's own keeping. Where the caller gave the reader neither a period nor a count, the evidence
 * says so itself, because a span read from a file nobody bounded is not the deployment's own duty.
 */

const RECEIPT = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256));
const STAMP = 1_780_000_000;
const IDS = ['rcpt_01', 'rcpt_02', 'rcpt_03'];
/** Ten receipts sharing one instant at a durability bound of ten: a store exactly at its bound. */
const BURST = Array.from({ length: 10 }, (_, i) => `rcpt_${String(i).padStart(3, '0')}`);
/**
 * The bytes an interrupted append leaves past a log's last whole record: a declared length with no record
 * behind it, so no walk can chain it and no reader can serve it.
 */
const RESIDUE = Buffer.alloc(40, 0xa5);

const DECLARATION = {
  subject: { kind: 'deployment', id: 'evidence-deployment' },
  duty: { article: '19(1)', requiredSeconds: 10_000 },
  period: { from: STAMP, to: STAMP + 200 },
  expectedHead: { sha256: null, pinnedBy: 'none', reason: 'the customer held no head for this assessment' },
  maxIntervalSeconds: 3_600,
} as const;

let created: string[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-retention-evidence-'));
  created.push(dir);
  return dir;
}

/** Writes `ids` receipts a minute apart with the sidecar choice the case names, then reopens once. */
async function fileWith(dir: string, ids: readonly string[], declined: boolean): Promise<void> {
  const store = await openFileReceiptStore({ dir, ...(declined ? { sidecarIndex: false } : {}) });
  for (const [i, id] of ids.entries()) {
    await store.put(id, RECEIPT, STAMP + i * 60);
  }
  await openFileReceiptStore({ dir, ...(declined ? { sidecarIndex: false } : {}) });
}

afterEach(async () => {
  const dirs = created;
  created = [];
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('readRetentionEvidence', () => {
  it('reads a maintained index as the checkpoint the store states, against the store head', async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);
    const reference = await openFileReceiptStore({ dir });
    const head = toHex(await reference.head());

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.checkpoints).toHaveLength(1);
    const receipt = evidence.coverage.checkpoints[0]!;
    expect(receipt.head).toBe(head);
    expect(receipt.range).toEqual({ from: 0, to: 2 });
    expect(receipt.at).toBe(STAMP + 120);
    expect(evidence.coverage.observedHead).toEqual({ sequence: 2, sha256: head });
    expect(evidence.coverage.runs).toEqual([{ from: 0, to: 2 }]);
    expect(evidence.coverage.acknowledged).toEqual([{ from: 0, to: 2 }]);
    expect(evidence.coverage.span).toBeNull();
    // The intake range is derived from what the store observed, and the scope is the deployment's declaration
    // with the store's own clock basis beside it.
    expect(evidence.scope.intake).toEqual({ from: 0, to: 2, expectedHead: DECLARATION.expectedHead });
    expect(evidence.scope.timeBasis).toEqual({ source: 'host clock', uncertaintySeconds: null });
    expect(evidence.scope.checkpoint).toEqual({ holder: 'customer', eachCompletedBatch: true, maxIntervalSeconds: 3_600 });
  });

  it('reads a declined index as no checkpoint, offering only a span', async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, true);
    const reference = await openFileReceiptStore({ dir, sidecarIndex: false });
    const head = toHex(await reference.head());
    const anchor = toHex((await reference.chainState()).anchor);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.checkpoints).toEqual([]);
    expect(evidence.coverage.observedHead).toBeNull();
    expect(evidence.coverage.runs).toEqual([]);
    expect(evidence.coverage.span).toEqual({ from: STAMP, to: STAMP + 120, oldestHead: anchor, newestHead: head });
  });

  it('reads a store that holds nothing as no coverage at all', async () => {
    const dir = await emptyDir();
    // Opened and left empty: no append, so no record to state a checkpoint over and no span to draw.
    await openFileReceiptStore({ dir });

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.runs).toEqual([]);
    expect(evidence.coverage.checkpoints).toEqual([]);
    expect(evidence.coverage.observedHead).toBeNull();
    expect(evidence.coverage.span).toBeNull();
  });

  it('honours a declared intake wider than the store observed', async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);
    const evidence = await readRetentionEvidence({ dir, intake: { from: 0, to: 10 }, ...DECLARATION });
    expect(evidence.scope.intake.from).toBe(0);
    expect(evidence.scope.intake.to).toBe(10);
    // The store still states only what it holds: the observed run and head are the store's, not the claim.
    expect(evidence.coverage.observedHead).not.toBeNull();
    expect(evidence.coverage.observedHead!.sequence).toBe(2);
  });
});

describe('what the door owes the directory it reads', () => {
  /**
   * The sorted names in a store directory, so a case can show what a read left behind.
   *
   * Sorted because a directory has no order an operating system owes a reader, and a listing that moved
   * between two runs of the same case would be a difference in the volume rather than in the door.
   */
  async function listing(dir: string): Promise<string[]> {
    return (await readdir(dir)).sort();
  }

  /** Writes `ids` receipts all at one instant under the retention the case names, keeping the index. */
  async function burstUnder(dir: string, ids: readonly string[], retention: ReceiptRetention): Promise<void> {
    const store = await openFileReceiptStore({ dir, retention });
    for (const id of ids) {
      await store.put(id, RECEIPT, STAMP);
    }
  }

  it('answers the pairing a gateway refuses at startup from the bytes rather than refusing it', async () => {
    // Ten receipts sharing one instant are a store exactly at its durability bound, and a two second period
    // takes more receipts at that traffic than the bound allows, so a gateway asked to serve this directory
    // refuses to start on it. This door starts nothing: it retires no record and compacts nothing, so the
    // pairing costs no byte and the held set comes back whole. What the deployment undertook is stated beside
    // it, because an answer about a volume is not an answer about a serving window.
    const dir = await emptyDir();
    const retention: ReceiptRetention = { maxAgeSeconds: 2, maxCount: 10, time: fixedClock(() => STAMP) };
    await burstUnder(dir, BURST, retention);

    const evidence = await readRetentionEvidence({ dir, retention, ...DECLARATION });
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP, count: BURST.length });
    expect(evidence.readerBound).toEqual({ stated: 'given', maxAgeSeconds: 2, maxCount: 10 });
  });

  it('reports the window the volume holds, which is wider than a bounded deployment serves', async () => {
    // Three receipts a minute apart, and a deployment that keeps a period shorter than the gap between the
    // first two: a store opened on that bound ages the oldest out of what it serves, and it is the opening
    // that does the aging, not this door. The reading states the three survivors the file holds, because the
    // bound it was handed retires nothing it can see, and the span it draws runs from the oldest byte on the
    // volume. The clock is injected because the bound is a statement about an instant.
    const dir = await emptyDir();
    const retention: ReceiptRetention = { maxAgeSeconds: 70, maxCount: 10, time: fixedClock(() => STAMP + 120) };
    await fileWith(dir, IDS, true);

    const evidence = await readRetentionEvidence({ dir, retention, ...DECLARATION });
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 120, count: IDS.length });
    expect(evidence.coverage.span).toEqual({
      from: STAMP,
      to: STAMP + 120,
      oldestHead: expect.any(String),
      newestHead: expect.any(String),
    });
    // The other half of the answer: the door states the bound it was handed, so the wider span cannot leave
    // this file as a claim about what the deployment undertakes to keep.
    expect(evidence.readerBound).toEqual({ stated: 'given', maxAgeSeconds: 70, maxCount: 10 });
  });

  it('leaves no new file in a store directory that holds no index', async () => {
    // The store is written by openings that all declined the index, so the volume holds the log and the
    // claim an opening writes beside it, and no index. A read of that directory is then asked to leave it
    // as it found it: the index an opening would bootstrap is a file in the operator's evidence directory,
    // and a door that came to look at a directory has no member that could add one to it.
    const dir = await emptyDir();
    await fileWith(dir, IDS, true);
    const before = await listing(dir);
    expect(before).toEqual([RECEIPT_STORE_FILE, RECEIPT_OWNER_FILE]);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(await listing(dir)).toEqual(before);
    // A volume with no index states no checkpoint, which the evidence says so, and the span it offers in its
    // place is drawn from the records the log chains.
    expect(evidence.coverage.checkpoints).toEqual([]);
    expect(evidence.coverage.span).not.toBeNull();
  });

  /**
   * The one directory an operator brings to a reading: a recursive copy of a store this file wrote, a log whose
   * last append never finished, the index that log earned, and no claim, because the claim names a process on
   * the volume it came from.
   *
   * The crossing is the point of the helper. Every byte and every name of the writer's directory arrives in the
   * copy, the residue past the last whole record among them, and only the claim is taken back out: an opening
   * this file ran wrote it, and a door handed a directory that already holds a claim would be asked to leave a
   * file it found rather than one it wrote. The two digests returned are the source's own, read before the
   * crossing, so the case below can tell a copy that carried these bytes from a copy that carried others. What
   * no copy brings across is the number the volume happens to have for the log, and that number is a term the
   * index states, so a reading taken through the copy is answered without a checkpoint.
   */
  async function carriedCopy(dir: string): Promise<{
    readonly dir: string;
    readonly log: string;
    readonly index: string;
    readonly bytes: Buffer;
    readonly digest: string;
    readonly indexDigest: string;
  }> {
    await fileWith(dir, IDS, false);
    const sourceLog = join(dir, RECEIPT_STORE_FILE);
    await appendFile(sourceLog, RESIDUE);
    const bytes = await readFile(sourceLog);
    const sourceIndex = await readFile(join(dir, RECEIPT_SIDECAR_FILE));
    const carried = join(await emptyDir(), 'carried');
    await cp(dir, carried, { recursive: true });
    await rm(join(carried, RECEIPT_OWNER_FILE), { force: true });
    return {
      dir: carried,
      log: join(carried, RECEIPT_STORE_FILE),
      index: join(carried, RECEIPT_SIDECAR_FILE),
      bytes,
      digest: createHash('sha256').update(bytes).digest('hex'),
      indexDigest: createHash('sha256').update(sourceIndex).digest('hex'),
    };
  }

  it('leaves a carried directory exactly as it found it', async () => {
    // An opening answers a directory's questions by writing to it: it takes the claim beside the log, it cuts
    // whatever will not chain off the end, and it rewrites the index it had to re-derive. Each of those is
    // right for the process that means to append, and each is an answer about a store this door is not going to
    // become, so the listing, the log's length and the bytes of both files are asked about here, before and
    // after one reading taken through the carried directory rather than the one this file wrote.
    const dir = await emptyDir();
    const carried = await carriedCopy(dir);
    const before = await listing(carried.dir);
    expect(
      before,
      'the copy arrived holding something other than the log and the index the writer left',
    ).toEqual([RECEIPT_STORE_FILE, RECEIPT_SIDECAR_FILE]);
    expect(
      createHash('sha256').update(await readFile(carried.log)).digest('hex'),
      'the copy carried other log bytes than the ones the writer left',
    ).toBe(carried.digest);
    expect(
      createHash('sha256').update(await readFile(carried.index)).digest('hex'),
      'the copy carried no index under the name this reader asks for, so this case holds nothing to leave',
    ).toBe(carried.indexDigest);

    const evidence = await readRetentionEvidence({ dir: carried.dir, ...DECLARATION });

    expect(await listing(carried.dir), 'the reading wrote a claim into the directory it came to look at').toEqual(before);
    expect((await stat(carried.log)).size, 'the reading cut the unfinished record off the end of the log').toBe(carried.bytes.length);
    expect(
      createHash('sha256').update(await readFile(carried.log)).digest('hex'),
      'the reading left other bytes on the log than the ones it read',
    ).toBe(carried.digest);
    expect(
      createHash('sha256').update(await readFile(carried.index)).digest('hex'),
      'the reading rewrote the index that crossed into the copy',
    ).toBe(carried.indexDigest);

    // What the residue costs is a count, not a rewrite: the sealed records are answered and the unfinished
    // bytes are neither served nor counted. The index crossed whole and is believed, because the chain it
    // binds to is the chain these bytes state rather than the number this volume happens to hold for them,
    // so the checkpoint the writer earned travels with the records it was earned over.
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 120, count: IDS.length });
    expect(evidence.coverage.checkpoints).toHaveLength(1);
    // The head observed and the span are the same question answered twice: a believed checkpoint is the
    // index's own account of the run it sealed, which this copy carried with the bytes, so the coverage
    // states one sequence run with an observed head and builds no span beside it. The unfinished record
    // at the end of the log costs the residue count, which is what the assertions above are for.
    expect(evidence.coverage.observedHead).not.toBeNull();
    expect(evidence.coverage.span).toBeNull();
  });

  it('asks a directory that holds no log to stay without one', async () => {
    // Creating the file a store is going to append to is what an opening is for, and a reading has no file
    // to create. The answer such a directory gets is the answer an empty log gets, because each yielded no
    // record: what has to survive the reading is the difference an operator can still see afterwards.
    const dir = await emptyDir();

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });

    expect(await readdir(dir), 'the reading created the log it was asked to read').toEqual([]);
    expect(evidence.retained).toEqual({ from: 0, to: 0, count: 0 });
    expect(evidence.coverage.checkpoints).toEqual([]);
    expect(evidence.coverage.span).toBeNull();
  });

  it('reads the index the volume holds without asking to write one', async () => {
    // Declining to write an index is not declining to read one. The store kept its sidecar, so the checkpoint
    // the deployment states reaches the coverage whether or not a caller named an index, which is the whole of
    // what a reader of evidence can ask for: the arm the evidence lands in is decided by the volume, and a
    // door that came to look has no member that could move a store from a span into a checkpoint.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);
    const before = await listing(dir);
    const indexBefore = await readFile(join(dir, RECEIPT_SIDECAR_FILE));

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.checkpoints).toHaveLength(1);
    expect(await listing(dir), 'a reading that writes no index wrote one anyway').toEqual(before);
    expect(await readFile(join(dir, RECEIPT_SIDECAR_FILE)), 'the index was rewritten by the reading').toEqual(indexBefore);
  });

  /**
   * The number a volume carries for a file, spelled the way the sidecar header spells it.
   *
   * Written out here rather than read from the module because this is the premise of the pair below, not a
   * member of the answer: a case that asked the store to name the number it believed would be asking the
   * thing under test to grade itself.
   */
  async function fileNumber(path: string): Promise<string> {
    const stats = await stat(path);
    return `${String(stats.dev)}:${String(stats.ino)}`;
  }

  /**
   * A byte-for-byte recursive copy of a directory this process wrote, sitting beside the one it came from.
   *
   * Every byte and every name crosses over, and the claim does not: it names a process, and the directory an
   * operator brings to a reading has none on it, which is the reason `carriedCopy` gives beside its own name.
   * What a copy cannot carry across is the number the volume happens to have for the log, and that number is
   * the one the index states, so the copy is the one place these cases can move that term and no other.
   */
  async function carriedBeside(dir: string): Promise<string> {
    const root = await emptyDir();
    const carried = join(root, 'carried');
    await cp(dir, carried, { recursive: true });
    await rm(join(carried, RECEIPT_OWNER_FILE), { force: true });
    return carried;
  }

  it('believes the index whose binding the log beside it recomputes to', async () => {
    // The believed arm, stated with the term belief rests on. The header names the chain head its records
    // chain from, the log in front of it states that head out of its own bytes, and the two agree, so the
    // checkpoint the store states reaches the coverage as one sequence run with an observed head, and no
    // span is built beside it.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const believed = await readReceiptStoreCheckpoint(dir);
    expect(believed).toMatchObject({ present: true, firstSequence: 0, lastSequence: IDS.length - 1 });

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.checkpoints).toHaveLength(1);
    expect(evidence.coverage.observedHead).not.toBeNull();
    expect(evidence.coverage.span).toBeNull();
  });

  it('believes the index of a copy whose log answers under another number', async () => {
    // The arm the volume's number used to decide on its own. The log's bytes and the index's bytes cross
    // to the copy unchanged and the index arrives under the name this reader asks for, so what moved is
    // the number an allocator hands out for a file and nothing about the chain beneath it. Belief rests
    // on the head the header states agreeing with the head these bytes recompute, so the copy is answered
    // with the checkpoint the source earned and the span a refused reading fell back to is not built.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);
    const carried = await carriedBeside(dir);

    const sourceNumber = await fileNumber(join(dir, RECEIPT_STORE_FILE));
    const carriedNumber = await fileNumber(join(carried, RECEIPT_STORE_FILE));
    expect(
      carriedNumber,
      'the copy left the log under the same number, so this case moved nothing',
    ).not.toBe(sourceNumber);
    expect(
      createHash('sha256').update(await readFile(join(carried, RECEIPT_STORE_FILE))).digest('hex'),
      'the copy carried other log bytes than the ones the volume holds',
    ).toBe(createHash('sha256').update(await readFile(join(dir, RECEIPT_STORE_FILE))).digest('hex'));
    expect(
      await readFile(join(carried, RECEIPT_SIDECAR_FILE)),
      'the copy holds no index under the name the reader asks for, so this case proves nothing about belief',
    ).toEqual(await readFile(join(dir, RECEIPT_SIDECAR_FILE)));

    const checkpoint = await readReceiptStoreCheckpoint(carried);
    const earned = await readReceiptStoreCheckpoint(dir);
    expect(checkpoint.present, 'a copy carrying the same chain was refused for a number').toBe(true);
    // Every figure the source's own door states is the copy's, because the two directories hold the same
    // bytes. What a copy cannot carry across is the number the volume holds for the file, and the number
    // decides nothing here: the torn residue and the head come from the index and the log between them.
    expect(checkpoint).toEqual(earned);

    const evidence = await readRetentionEvidence({ dir: carried, ...DECLARATION });
    expect(evidence.coverage.checkpoints).toHaveLength(1);
    expect(evidence.coverage.observedHead).not.toBeNull();
    expect(evidence.coverage.span).toBeNull();
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 120, count: IDS.length });
  });
});

describe('what the evidence states about the bound it was given', () => {
  it('states that no bound was given to the reader when the request named neither a period nor a count', async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.readerBound).toEqual({
      stated: 'none',
      sentence: 'no bound was given to the reader',
    });
  });

  it('states that no bound was given when the request handed over an empty retention object', async () => {
    // Passing the object is not passing a bound: every field of `ReceiptRetention` is optional, and each
    // absent one is documented as nothing aging out or nothing shed by count. A reader given `{}` was given
    // a configuration that bounds nothing, and the evidence has to say so rather than let the object read
    // as an answer about what the deployment keeps.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({ dir, retention: {}, ...DECLARATION });
    expect(evidence.readerBound).toEqual({
      stated: 'none',
      sentence: 'no bound was given to the reader',
    });
  });

  it('names the period it was given and states that it was given no count', async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({
      dir,
      retention: { maxAgeSeconds: 600, time: fixedClock(() => STAMP) },
      ...DECLARATION,
    });
    expect(evidence.readerBound).toEqual({ stated: 'given', maxAgeSeconds: 600, maxCount: null });
  });

  it('names the count it was given and states that it was given no period', async () => {
    // A count alone is a capacity number and covers no span of time, which is why the pairing the opening
    // refuses is a period beside a count and why this arm states the period it does not have.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({ dir, retention: { maxCount: 10_000 }, ...DECLARATION });
    expect(evidence.readerBound).toEqual({ stated: 'given', maxAgeSeconds: null, maxCount: 10_000 });
  });

  it('carries the clock the caller declared, with the bound stated on it', async () => {
    // A reading has no clock of its own to consult, and a record's bytes name the source that stamped them
    // without stating the uncertainty declared on that source. So the basis the scope carries is the one the
    // caller handed the door, named in its own words, and an answer read off the store would have been a
    // figure this reading invented.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({
      dir,
      retention: { maxAgeSeconds: 600, time: fixedClock(() => STAMP, 3) },
      ...DECLARATION,
    });
    expect(evidence.scope.timeBasis).toEqual({ source: 'fixture clock', uncertaintySeconds: 3 });
  });

  it('names both when the deployment configured both', async () => {
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({
      dir,
      retention: { maxAgeSeconds: 600, maxCount: 10_000, time: fixedClock(() => STAMP) },
      ...DECLARATION,
    });
    expect(evidence.readerBound).toEqual({ stated: 'given', maxAgeSeconds: 600, maxCount: 10_000 });
  });
});

describe('what the evidence states about the window the store reported', () => {
  it('carries the window the store reported even where the coverage states a checkpoint', async () => {
    // The checkpoint arm answers in intake sequences, so this is the only place the stamps the store holds
    // survive the reading. A caller that needed them had nothing to read them from until now, and a figure
    // measured in stamps cannot be derived from a sequence range.
    const dir = await emptyDir();
    await fileWith(dir, IDS, false);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.span, 'the sidecar stated a checkpoint, so no span was built').toBeNull();
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 120, count: IDS.length });
  });

  it('carries the same window over a declined index, where the coverage states it as a span', async () => {
    // The two arms have to agree on the stamps, because the coverage states them as evidence about continuity
    // and the window states them as the store's own report. One reading that disagreed with the other would
    // tell a caller which arm the door took rather than what the volume holds.
    const dir = await emptyDir();
    await fileWith(dir, IDS, true);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    const span = evidence.coverage.span;
    expect(span).not.toBeNull();
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 120, count: IDS.length });
    expect([evidence.retained.from, evidence.retained.to], 'the span and the window state one pair of stamps')
      .toEqual([span?.from, span?.to]);
  });

  it('states the zero window of a store that holds nothing rather than leaving the member out', async () => {
    // An empty store answers the zero window, and the fold that measures how far back evidence reaches has to
    // be able to tell "nothing" from "not stated": the first is this report, and a missing member would be the
    // second, which no store's answer can be.
    const dir = await emptyDir();
    await fileWith(dir, [], false);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.retained).toEqual({ from: 0, to: 0, count: 0 });
    expect(evidence.coverage.span, 'nothing survives, so no span is stated either').toBeNull();
  });
});

/**
 * The one figure a checkpoint arm can be wrong about, stated where the door leaves it.
 *
 * A saving falls behind its log as soon as a record arrives that no sealing has reached, and the probe reports
 * the run the index sealed rather than the run the file holds. `store-sidecar.test.ts` holds the byte-level
 * witness for that, including the case where the next opening widens it again. This case holds the consequence
 * for the evidence, because it is the evidence a document is composed from: two members of one answer disagree
 * about how many receipts the volume holds, the arm says one and the window says two, and nothing in either
 * says which of them came from saved state. It is recorded here rather than repaired because no term this door
 * can weigh separates a lagging saving from a carried one, and the lag is the ordinary state of a live store.
 */
describe('what a checkpoint arm states when its index has fallen behind its log', () => {
  it('carries the sealed run and the held count side by side, without reconciling them', async () => {
    const dir = await emptyDir();
    await fileWith(dir, ['rcpt_01'], false);
    const grew = await openFileReceiptStore({ dir, sidecarIndex: false });
    await grew.put('rcpt_02', RECEIPT, STAMP + 60);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.runs, 'the arm did not state the run the index sealed').toEqual([{ from: 0, to: 0 }]);
    expect(evidence.coverage.observedHead?.sequence).toBe(0);
    expect(evidence.retained, 'the window no longer reports what the bytes hold').toEqual({ from: STAMP, to: STAMP + 60, count: 2 });
  });
});

/**
 * What the window counts and what the store hands over are two answers, and the door owes both.
 *
 * `retained` is the volume's held set, drawn from the store's own report of the bytes it keeps, and it is
 * deliberately wider than what a deployment serves: nothing this reading retires, and no bound it was handed
 * prunes. That is the right figure for a duty measured in what a store keeps. It is the wrong figure for a
 * caller who reads it as what a store can produce, because a record whose payload this build cannot open is
 * still held and is never handed over, and the walk that serves it says so by name since the refusals came
 * beside the records.
 *
 * So the door states the second count beside the first rather than choosing between them. Refusing to call an
 * unreadable record retained would be the false answer: the bytes are there, the store reports them, and the
 * fault is in a decoder rather than in a volume. Leaving the figure out altogether is what let a held count be
 * quoted as a served one, which is the claim these cases put a number against.
 */
describe('what the evidence states about the records the store declines', () => {
  /**
   * One receipt a reader of this build opens, beside `count` receipts it does not, all inside one index.
   *
   * The decodable record is the witness that the refusals below are about payloads rather than about the walk:
   * a door that declined everything, or nothing, would state a count that no volume of this shape produced.
   */
  async function mixed(dir: string, declined: number): Promise<void> {
    const store = await openFileReceiptStore({ dir });
    await store.put('rcpt_01', receiptStampedBy(HOST_CLOCK_SOURCE, STAMP), STAMP);
    for (let i = 1; i <= declined; i++) {
      await store.put(`rcpt_${String(i + 1).padStart(3, '0')}`, RECEIPT, STAMP + i * 60);
    }
    await openFileReceiptStore({ dir });
  }

  it('names the records the served walk declines, beside the count the window holds', async () => {
    const dir = await emptyDir();
    await mixed(dir, 2);

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.retained, 'the held set stopped being the held set').toEqual({ from: STAMP, to: STAMP + 120, count: 3 });
    expect(evidence.declined.count, 'a walk that opened one of three records stated no refusals').toBe(2);
    expect(evidence.declined.by).toEqual([{ code: 'MALFORMED_CBOR', count: 2 }]);
  });

  it('states no refusals for a volume whose records this build opens', async () => {
    // The zero is the answer of a healthy volume and not of a door that never asked: the case above is what
    // separates the two, because a reading that skipped the walk would be green in both places.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir });
    for (const [i, id] of IDS.entries()) {
      await store.put(id, receiptStampedBy(HOST_CLOCK_SOURCE, STAMP + i * 60), STAMP + i * 60);
    }
    await openFileReceiptStore({ dir });

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 120, count: IDS.length });
    expect(evidence.declined).toEqual({ count: 0, by: [] });
  });

  it('carries the refusals over a store that states no checkpoint either', async () => {
    // The declined count belongs to the window and not to the arm the coverage took: an indexless volume is
    // read byte for byte and its payloads are opened or declined on the same terms, so the figure has to
    // survive the fallback rather than ride on the checkpoint.
    const dir = await emptyDir();
    const store = await openFileReceiptStore({ dir, sidecarIndex: false });
    await store.put('rcpt_01', receiptStampedBy(HOST_CLOCK_SOURCE, STAMP), STAMP);
    await store.put('rcpt_02', RECEIPT, STAMP + 60);
    await openFileReceiptStore({ dir, sidecarIndex: false });

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.coverage.checkpoints).toEqual([]);
    expect(evidence.retained).toEqual({ from: STAMP, to: STAMP + 60, count: 2 });
    expect(evidence.declined).toEqual({ count: 1, by: [{ code: 'MALFORMED_CBOR', count: 1 }] });
  });

  it('answers the directory holding no log with the zero it answers everything else with', async () => {
    // No bytes, no records, and so no refusals either: the member is a count over what the walk reached
    // rather than a statement that a walk ran.
    const dir = await emptyDir();

    const evidence = await readRetentionEvidence({ dir, ...DECLARATION });
    expect(evidence.retained).toEqual({ from: 0, to: 0, count: 0 });
    expect(evidence.declined).toEqual({ count: 0, by: [] });
  });
});
