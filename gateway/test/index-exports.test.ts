import { describe, expect, it } from 'vitest';
import {
  decideDutyWindow,
  MINIMUM_RETENTION_SECONDS,
  openMemoryReceiptStore,
  receiptsNeededForWindow,
  RECEIPT_STORE_FILE,
  StoreError,
  type DutyWindowGap,
  type ReceiptServing,
  type ReceiptStore,
} from '../src/index.js';
import { fixedClock, receiptStampedBy } from './helpers.js';

/**
 * The evidence-pack generator is a separate program that reads a live store through this package's
 * entry point, so the entry point is a public interface even though nothing imports it from inside
 * this repository. These tests are what make removing one of these exports a decision rather than a
 * tidy-up.
 */
describe('the package entry point', () => {
  it('hands out the one decision a window and a stated period are weighed by', () => {
    // A bound configured in one program is refused by another, and a comparison written down twice is one
    // renamed constant away from answering the same pairing two ways, so the decision itself travels
    // through the entry point rather than being copied beside whoever sets a number. The annotations are
    // the second half of this case: the gap shape has to be nameable by a reader that did not write it.
    const held: DutyWindowGap | null = decideDutyWindow(10, 10);
    expect(held).toBeNull();
    const short: DutyWindowGap | null = decideDutyWindow(10, 30);
    expect(short).toEqual({ windowSeconds: 10, statedSeconds: 30, shortBySeconds: 20 });
  });

  it('hands out the same store engine the gateway opens', async () => {
    const store: ReceiptStore = openMemoryReceiptStore();
    await store.put('r1', Uint8Array.from([1, 2, 3]), 1_000);
    await store.put('r2', Uint8Array.from([4, 5, 6]), 2_000);

    expect(await store.window()).toEqual({ from: 1_000, to: 2_000, count: 2 });
    expect(await store.get('r1')).toEqual(Uint8Array.from([1, 2, 3]));

    const head = await store.head();
    const chain = await store.chainState();
    expect(head.length).toBe(32);
    expect(chain.anchor.length).toBe(32);
    expect(chain.retired).toEqual({ byAge: 0, byCount: 0, trims: [] });
  });

  it('names the file an operator backs up and the floor the manifest copies', () => {
    expect(RECEIPT_STORE_FILE).toBe('receipts.log');
    expect(MINIMUM_RETENTION_SECONDS).toBe(184 * 24 * 60 * 60);
  });

  it('carries the three codes a store refuses with', () => {
    // Three, because there are three things a store can object to: the file it was handed, the value a
    // caller is asking it to write now, and the pairing a configuration asked it to open with. A
    // refusal that reached a caller under the first name when the second or third was meant would send
    // an operator to the volume with nothing wrong on it.
    expect(new StoreError('STORE_CHAIN_BROKEN', 'record 3 does not chain').code).toBe('STORE_CHAIN_BROKEN');
    expect(new StoreError('RECORD_STAMP_OUT_OF_RANGE', 'a stamp of 1.5 is not a whole second').code).toBe(
      'RECORD_STAMP_OUT_OF_RANGE',
    );
    expect(
      new StoreError('RETENTION_WINDOW_UNHOLDABLE', 'this store is at its bound of 50 receipts').code,
    ).toBe('RETENTION_WINDOW_UNHOLDABLE');
  });

  it('hands out the arithmetic a refusing store refuses by', async () => {
    // The count bound is configuration and the refusal is derived from it, so the arithmetic behind the
    // message has to be readable by whoever sets the number. A second copy of it where the number is
    // written would drift from the one here, and the message an operator acts on would stop naming the
    // count the store actually needed.
    //
    // The retained set is one receipt a second across ten seconds, so the traffic the store reports is
    // one receipt a second and a ten second window takes the eleventh that lands past its older edge.
    // The clock is injected because these are instants in 1970, and an age bound read against the
    // platform clock would retire every one of them before the window was asked for.
    const store: ReceiptStore = openMemoryReceiptStore({
      retention: { maxAgeSeconds: 10, maxCount: 11, time: fixedClock(() => 1_009) },
    });
    for (let i = 0; i < 10; i++) {
      await store.put(`r${String(i)}`, Uint8Array.from([i]), 1_000 + i);
    }
    expect(receiptsNeededForWindow(10, await store.window())).toBe(11);
  });

  it('names the bound that sizes a query and retires nothing', async () => {
    // A program reading a store to assemble an evidence pack has to bound its own working set, and the
    // number that bounds it must be the serving bound and never the retention one. So the type is
    // exported, and this asserts what it means: a query window of five held against a serving bound of
    // one answers all five, because the bound sizes the walk rather than the answer, and it retires
    // nothing, because only the durability bound decides what a store keeps.
    const serving: ReceiptServing = { maxServedReceipts: 1 };
    const stamping = fixedClock(() => 1_004);
    const store: ReceiptStore = openMemoryReceiptStore({
      retention: { maxAgeSeconds: 1_000, maxCount: 10, time: stamping },
      serving,
    });
    // Signed records rather than filler: a served walk states each record's own stamping source, so bytes
    // that disclose none are named in its refusal answer and the records proved on the way there are the
    // answer this case asks about.
    for (let i = 0; i < 5; i++) {
      await store.put(`r${String(i)}`, receiptStampedBy(stamping, 1_000 + i), 1_000 + i);
    }

    const served: string[] = [];
    for await (const one of store.range(1_000, 1_005)) {
      served.push(one.id);
    }
    expect(served).toEqual(['r0', 'r1', 'r2', 'r3', 'r4']);
    expect((await store.window()).count).toBe(5);
    expect((await store.chainState()).retired).toEqual({ byAge: 0, byCount: 0, trims: [] });
  });

  it('keeps the seams that trade away durability off the surface a deployment reaches', async () => {
    // A store that can be told to refuse its own sync is a way to lose a receipt, and a store that will
    // say where its last completed sync reached is a way for a caller to measure a promise it was never
    // owed. Both live with the suite that asks for them and nowhere else: the store module exports them
    // because the cases are about the store's own answers, and this says the entry point carries neither
    // on, nor anything else named for the asking.
    const surface = Object.keys(await import('../src/index.js'));
    expect(surface, 'a deployment must not be able to make a gateway refuse its syncs').not.toContain(
      'failNextSyncForTesting',
    );
    expect(
      surface.filter((name) => name.endsWith('ForTesting')),
      'a deployment must not be able to reach a seam at all',
    ).toEqual([]);
  });
});
