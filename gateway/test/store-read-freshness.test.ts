import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { intakeGuardRefusal, type ReceiptIntakeGuard } from '../src/server.js';
import {
  inspectFileReceiptStore,
  openFileReceiptStore,
  openMemoryReceiptStore,
  RECEIPT_STORE_FILE,
  type HoldSuspension,
  type ReceiptRetention,
  type ReceiptStore,
  type StampDeclaration,
} from '../src/store.js';
import { fixedClock, receiptStampedBy } from './helpers.js';

/**
 * What the store's read paths answer about a retained set that has aged since the last write.
 *
 * `store.ts` applies the retention policy in two places, both of them writes: an opening prunes the
 * index it has just read, and a put prunes the record it has just filed. A deployment that is quiet
 * over its own period therefore keeps answering from the last write's leftover: `get` hands back a
 * receipt the period has passed, `range` walks it into a pack, and `window` reports it as retained,
 * which is the retention duty the receipt states being reported as honoured while it is not.
 *
 * Every cell here moves the clock and writes nothing. That is the whole point: a case that appends
 * after ageing proves the write path, which already worked, and hides the read path, which did not.
 *
 * The last two cells hold the two acts apart. Serving an expiry is a read answering as though a
 * record were gone; retiring it moves the index, the tally a trim record attests, and eventually the
 * bytes. A record is never both at once, and the file's length across a set of reads is the
 * measurement that says so.
 */

/** One instant, so every fixture's retained set spans no seconds and only the clock can age it. */
const STAMP = 1_780_000_000;
/** The period every fixture opens with, in seconds. */
const PERIOD = 60;
/** One second past the period: the instant at which every stamp above is out of its duty. */
const AFTER = STAMP + PERIOD + 1;

/**
 * The source every fixture record discloses: the name `fixedClock` answers with, stating no measurement. A
 * served claim is built from the pair inside the record, so a disclosure that matches what the store was
 * configured with leaves the instant its clock reads as the only variable in this file, and a claim whose
 * name differed from `timeSource()` would be a second thing under test here rather than a constant.
 */
const STAMPING: StampDeclaration = { name: 'fixture clock', uncertaintySeconds: null };

/**
 * One record's bytes: a signed payload carrying that disclosure, with the id as its label.
 *
 * A filler pattern is not a payload. A served claim names the source its own record discloses, so a walk
 * over bytes this build cannot decode hands back the records it proved and names those bytes in its
 * `refusal` answer instead of ageing anything: a fixture of fillers is a case about that refusal rather than
 * one about the clock. The label is what keeps three records stamped at one instant three documents: the
 * walk orders the ids each was chained under, so the label buys distinct payloads and is not itself what a
 * cell observes.
 */
function recordFor(id: string, at: number): Uint8Array {
  return receiptStampedBy(STAMPING, at, id);
}

const directories: string[] = [];

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-read-freshness-'));
  directories.push(dir);
  return dir;
}

afterEach(async () => {
  const dirs = directories.splice(0);
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

/**
 * The two engines over one clock. A mock run rehearses the durable one, so every claim about what a
 * read serves has to hold on both or it is a claim about a file format.
 */
interface Engine {
  readonly name: string;
  /** A store over its own policy and the shared clock, with `count` receipts filed at `STAMP`. */
  open(retention: ReceiptRetention, hold?: HoldSuspension): Promise<ReceiptStore>;
}

const engines: Engine[] = [
  {
    name: 'the file store',
    async open(retention, hold) {
      const dir = await emptyDir();
      return openFileReceiptStore({ dir, retention, ...(hold === undefined ? {} : { hold }) });
    },
  },
  {
    name: 'the in-process store',
    async open(retention, hold) {
      return openMemoryReceiptStore({ retention, ...(hold === undefined ? {} : { hold }) });
    },
  },
];

function ids(count: number): string[] {
  return Array.from({ length: count }, (_, index) => `rcpt_aged_${String(index)}`);
}

/** Files `count` receipts, all at one instant, and returns them in the order they were chained. */
async function file(store: ReceiptStore, count: number): Promise<string[]> {
  const written = ids(count);
  for (const id of written) {
    await store.put(id, recordFor(id, STAMP), STAMP);
  }
  return written;
}

/** Every id a walk of the whole reachable span hands back. */
async function walked(store: ReceiptStore): Promise<string[]> {
  const seen: string[] = [];
  for await (const item of store.range(0, STAMP + 10 * PERIOD)) {
    seen.push(item.id);
  }
  return seen;
}

describe('a store that receives no writes once its period has passed', () => {
  for (const engine of engines) {
    it(`serves nothing aged and reports nothing retained on ${engine.name}`, async () => {
      const clock = (() => {
        let at = STAMP;
        return { time: fixedClock(() => at), age: () => { at = AFTER; } };
      })();
      const store = await engine.open({ maxAgeSeconds: PERIOD, maxCount: 10, time: clock.time });
      const written = await file(store, 3);

      // The state before the clock moves, so the assertions below cannot be satisfied by a store
      // that served nothing at any instant.
      expect(await store.window()).toEqual({ from: STAMP, to: STAMP, count: 3 });
      for (const id of written) {
        expect(await store.get(id), id).not.toBeNull();
      }
      expect(await walked(store)).toEqual(written);

      clock.age();

      for (const id of written) {
        expect(await store.get(id), `${id} past its period, with no write between`).toBeNull();
      }
      expect(await walked(store), 'a pack walk over an idle aged store').toEqual([]);
      expect(await store.window(), 'the figure a retention manifest states').toEqual({
        from: 0,
        to: 0,
        count: 0,
      });
    });

    it(`keeps an aged prefix a hold covers, on ${engine.name}`, async () => {
      // The same walk the write path runs, run at a read: a suspension is asked before either bound,
      // so the first record it covers ends the retirement prefix and everything newer is served with
      // it. A read-side view that ignored the hold would serve less than the store's own policy.
      const holdsAgedPrefix: HoldSuspension = { covers: (iat: number) => iat <= STAMP };
      const clock = (() => {
        let at = STAMP;
        return { time: fixedClock(() => at), age: () => { at = AFTER; } };
      })();
      const held = await engine.open(
        { maxAgeSeconds: PERIOD, maxCount: 10, time: clock.time },
        holdsAgedPrefix,
      );
      const written = await file(held, 2);
      clock.age();
      expect(await held.window()).toEqual({ from: STAMP, to: STAMP, count: 2 });
      expect(await walked(held)).toEqual(written);
      expect(await held.get('rcpt_aged_0')).not.toBeNull();
      expect(await held.retainedBySuspension(), 'both receipts stand because the instruction said so').toBe(2);
    });

    it(`tallies a retirement on the write and never on the read, on ${engine.name}`, async () => {
      const clock = (() => {
        let at = STAMP;
        return { time: fixedClock(() => at), age: () => { at = AFTER; } };
      })();
      const store = await engine.open({ maxAgeSeconds: PERIOD, maxCount: 10, time: clock.time });
      const written = await file(store, 3);
      expect(await walked(store), 'the set before the clock moves').toEqual(written);
      const before = (await store.chainState()).retired;
      expect({ byAge: before.byAge, byCount: before.byCount }).toEqual({ byAge: 0, byCount: 0 });

      clock.age();
      // Every read path is asked first: the figures below are the answer a caller gets while the
      // store's own index still holds the records.
      expect(await walked(store)).toEqual([]);
      expect(await store.get('rcpt_aged_0')).toBeNull();
      expect(await store.window()).toEqual({ from: 0, to: 0, count: 0 });
      const afterReads = (await store.chainState()).retired;
      expect(
        { byAge: afterReads.byAge, byCount: afterReads.byCount },
        'a read served an expiry; nothing was retired',
      ).toEqual({ byAge: 0, byCount: 0 });

      // The write applies the policy to the index, and only now does the store say it retired them.
      await store.put('rcpt_fresh', recordFor('rcpt_fresh', AFTER), AFTER);
      const afterWrite = (await store.chainState()).retired;
      expect({ byAge: afterWrite.byAge, byCount: afterWrite.byCount }).toEqual({ byAge: 3, byCount: 0 });
      expect(await store.window()).toEqual({ from: AFTER, to: AFTER, count: 1 });
      // The equation a pack generator asserts and a verifier re-checks: served plus given up is all
      // of it, measured at the one instant both figures were earned.
      expect((await store.window()).count + afterWrite.byAge + afterWrite.byCount).toBe(4);
    });
  }

  it('a live store names the set it serves and an inspection the set a copy holds', async () => {
    // One member answering two different sets, where which one a caller gets depends on which reader it
    // asked. A live arm cuts the set by the instant its own source reads, so an idle store past its period
    // answers the zero that reading states rather than the figures its last write left behind. An
    // inspection is handed no clock and no configuration, so the same log answers it as the bytes a copy
    // holds. A case driving one arm alone would let either half of that go false quietly.
    const dir = await emptyDir();
    let at = STAMP;
    const store = await openFileReceiptStore({
      dir,
      retention: { maxAgeSeconds: PERIOD, maxCount: 10, time: fixedClock(() => at) },
    });
    const written = await file(store, 3);

    // The copy is taken while the live store still holds its claim on the directory, so the bytes an
    // inspection reads are the ones this opening filed and not a log a second opening went on to compact.
    const copy = await emptyDir();
    await writeFile(join(copy, RECEIPT_STORE_FILE), await readFile(join(dir, RECEIPT_STORE_FILE)));
    const inspection = await inspectFileReceiptStore({ dir: copy });

    expect(await store.window(), 'the set before the clock moves').toEqual({
      from: STAMP,
      to: STAMP,
      count: 3,
    });
    at = AFTER;
    expect(await store.window(), 'a live store names the set it serves at the instant asked').toEqual({
      from: 0,
      to: 0,
      count: 0,
    });
    expect(await inspection.window(), 'an inspection names the bytes the copy holds, aged or not').toEqual({
      from: STAMP,
      to: STAMP,
      count: written.length,
    });
    expect((await inspection.inspect()).held.records, 'the copy states the same count').toBe(written.length);
  });

  it('leaves the bytes of an aged set in the file across every read', async () => {
    // The serving half of the pair, measured on the volume. Physical erasure is a compaction's act,
    // this store does not perform it from a read, and the file's length is the witness: three records
    // and their digests are still there after every read path has declined them.
    const dir = await emptyDir();
    let at = STAMP;
    const retention: ReceiptRetention = { maxAgeSeconds: PERIOD, maxCount: 10, time: fixedClock(() => at) };
    const store = await openFileReceiptStore({ dir, retention });
    const written = await file(store, 3);
    const path = join(dir, RECEIPT_STORE_FILE);
    const filedBytes = (await stat(path)).size;

    at = AFTER;
    expect(await store.window()).toEqual({ from: 0, to: 0, count: 0 });
    for (const id of written) {
      expect(await store.get(id)).toBeNull();
    }
    expect(await walked(store)).toEqual([]);
    expect((await stat(path)).size, 'a read retired no byte').toBe(filedBytes);
  });

  it('recovers a capacity refusal when the period passes with nothing written', async () => {
    // The compounding half of the defect: a store refused at admission never reaches the put that
    // would have refreshed its expiry, so a refusal that rested on a stale retained figure could not
    // end on its own. The guard reads `window()`, so once that figure ages the refusal ages with it.
    const dir = await emptyDir();
    let at = STAMP;
    const retention: ReceiptRetention = { maxAgeSeconds: PERIOD, maxCount: 3, time: fixedClock(() => at) };
    const guard: ReceiptIntakeGuard = { retention };
    const store = await openFileReceiptStore({ dir, retention });
    await file(store, 3);

    // Three receipts at one instant, bounded at three: the period takes far more of them than the
    // bound holds, which is the pairing this deployment cannot honour while its traffic holds.
    expect(await store.window()).toEqual({ from: STAMP, to: STAMP, count: 3 });
    expect(intakeGuardRefusal(guard, await store.window())).toMatchObject({ retained: 3, bound: 3 });

    at = AFTER;
    expect(await store.window(), 'nothing was written between the two readings').toEqual({
      from: 0,
      to: 0,
      count: 0,
    });
    expect(intakeGuardRefusal(guard, await store.window())).toBeNull();
  });
});
