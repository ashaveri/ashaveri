import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeReceipt, ReceiptError } from '@ashaveri/receipt';
import {
  HOST_CLOCK_SOURCE,
  openFileReceiptStore,
  openMemoryReceiptStore,
  type ReceiptRetention,
  type ReceiptStore,
  type StoredReceipt,
  type TimeSource,
} from '../src/store.js';
import { receiptStampedBy, receiptWithNoItems } from './helpers.js';

/**
 * What a served range states about the clock behind a stamp.
 *
 * Membership of a window is the raw stamp's, and no case here moves it. What these cases hold is the
 * claim that travels beside the record: it names a source and weighs the nearer edge against that
 * source's declared width, so both halves have to come from the same witness the stamp came from. The
 * record's own payload is that witness. A deployment's configuration says what *this* opening reads, and
 * an opening is not where a past stamp's instant was taken: a rotation, or a record that arrived in a
 * carried copy, leaves the two naming different clocks, and a claim built from the configuration then
 * names a clock that never made the stamp while weighing the edge against a width the record never
 * declared.
 *
 * An inspection of a copy already answers this way, because a copy travels with its records' disclosures
 * and none of the reading deployment's configuration. These cases put the same rule on the two paths that
 * serve customers today, which is where a rotated deployment meets it.
 */

/** The source the fixtures disclose, named apart from this host's own clock. */
const FIRST_SOURCE = 'stratum clock';
/** The second disclosed source, so one record's disclosure cannot stand in for the other's. */
const SECOND_SOURCE = 'harbour clock';
/** One instant for every stamp here, so a window's edges are the only thing moving. */
const STAMP = 1_780_000_000;
/** The half-open window every walk here asks for, wide enough that only the bound decides an edge. */
const WINDOW_FROM = STAMP;
const WINDOW_TO = STAMP + 10_000;
/**
 * A stamp six seconds clear of the older edge, which is the margin the claim counts from it: the edge
 * belongs to the window, so the slack is `iat - from + 1`. Two disclosed bounds straddle that number
 * under the pairwise factor, which is the whole of what the second case below is built to show.
 */
const NEAR_EDGE = STAMP + 5;
/** The narrow bound: a source that can be away by one second resolves six as a difference. */
const NARROW_BOUND = 1;
/** The wide bound: a source that can be away by nine resolves nothing within eighteen. */
const WIDE_BOUND = 9;
/** The store's own clock for these cases: the shipped fallback, which states no bound at all. */
const UNMEASURED = HOST_CLOCK_SOURCE;
/** A durable append and a reopen are the slow half of these cases, and neither is a deadline. */
const CASE_TIMEOUT = 15_000;

/**
 * Every record here is signed by `receiptStampedBy` in `helpers.ts`, which frames the payload around the
 * disclosure its caller hands it. The pair inside `sd` is the only place the answer these cases check
 * exists, so a record states a source this process holds no reading of rather than the one its signer ran
 * under. The `iat` inside the payload and the stamp the record is filed under are passed apart on purpose:
 * what a disclosure states is where an instant came from and how wide that source can be, and neither
 * turns on which second the store keyed the record at.
 */

/** Bytes that chain, file and serve, yet are no receipt this build's decoder admits. */
const UNREADABLE = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 7) % 256));
/**
 * The code the decoder answers those bytes with, taken off the reader rather than written here.
 *
 * A refusal that names a record and drops the published answer its decoder gave is a different answer from
 * one that carries both, so the expectation the served cases hold is the reader's own code.
 */
const DECODER_CODE = refusalCodeOf(UNREADABLE);

const created: string[] = [];

afterEach(async () => {
  const dirs = created.splice(0, created.length);
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

async function emptyDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-clock-claim-'));
  created.push(dir);
  return dir;
}

/**
 * The clock the durable arm of the pair below files under, named apart from the one its reopening reads.
 * A store configured with nothing answers `HOST_CLOCK_SOURCE`, so this is the source a rotated deployment
 * no longer holds and a record can still name.
 */
const STAMPING: TimeSource = { name: FIRST_SOURCE, uncertaintySeconds: NARROW_BOUND, nowSeconds: () => STAMP };

/**
 * The two engines that serve a range, under the same options.
 *
 * Both hands a claim to a caller, so a rule that reached one path and not the other would leave the
 * mock deployment answering a question the durable one refuses. Every case below that a path can witness
 * is run over the pair.
 *
 * `rotated` hands back one engine reading a clock apart from the one the record it holds states, which is
 * the state a served claim has to survive. The two arms reach it differently because only one of them can
 * outlive an opening: the durable engine files under the source it was configured with and is read back
 * through a second opening that configures nothing, so the record's payload is the only place the name it
 * states still exists on that path; the in-memory engine has no reopen to lose, so its rotated state is
 * one handle configured on the shipped fallback around a record that names another source. What both
 * answer is the same sentence: the claim beside a served record is written from the record.
 */
const SERVED: readonly {
  readonly label: string;
  readonly open: (options: { readonly retention?: ReceiptRetention }) => Promise<ReceiptStore>;
  readonly rotated: (record: Uint8Array) => Promise<ReceiptStore>;
}[] = [
  {
    label: 'the file store',
    open: async ({ retention }) => await openFileReceiptStore({ dir: await emptyDir(), retention }),
    rotated: async (record) => {
      const dir = await emptyDir();
      const written = await openFileReceiptStore({ dir, retention: { time: STAMPING } });
      await written.put('rcpt_stratum', record, STAMP);
      return await openFileReceiptStore({ dir });
    },
  },
  {
    label: 'the memory engine',
    open: async ({ retention }) => openMemoryReceiptStore({ retention }),
    rotated: async (record) => {
      const store = openMemoryReceiptStore({});
      await store.put('rcpt_stratum', record, STAMP);
      return store;
    },
  },
];

/** What one walk handed back, and the refusal it ended on, kept apart so both are assertable. */
async function walked(store: ReceiptStore, from: number, to: number): Promise<{ seen: StoredReceipt[]; refusal: unknown }> {
  const seen: StoredReceipt[] = [];
  let refusal: unknown = null;
  try {
    for await (const item of store.range(from, to)) {
      seen.push(item);
    }
  } catch (error) {
    refusal = error;
  }
  return { seen, refusal };
}

/** The disclosure a record carries, read off its own bytes by this file rather than by the store. */
function disclosed(receipt: Uint8Array): { name: string; uncertaintySeconds: number | null } {
  return decodeReceipt(receipt).payload.sd;
}

/**
 * The code this build's decoder answers a record with, taken off the reader rather than written here.
 *
 * A case that holds a served refusal to a code is holding it to the reader's own answer, so the expectation
 * has to come from that reader: a constant spelled in this file would stay green while the package moved the
 * code and the walk followed it. Null is the failure this case states before it asks the store anything.
 */
function refusalCodeOf(receipt: Uint8Array): string | null {
  try {
    decodeReceipt(receipt);
    return null;
  } catch (error) {
    return error instanceof ReceiptError ? error.code : null;
  }
}

describe('the source a served range names beside a stamp', () => {
  it('a rotated source does not rename a record it never stamped', { timeout: CASE_TIMEOUT }, async () => {
    // Two clocks and one record. It was filed under a source this process holds no reading of, and its
    // payload says so; the store that serves it reads this host's own clock. A claim that named the
    // configured source here would name a clock that never made the stamp, and the operator weighing an
    // erasure or a handover would be handed that name as the record's own.
    for (const engine of SERVED) {
      const store = await engine.rotated(receiptStampedBy({ name: FIRST_SOURCE, uncertaintySeconds: NARROW_BOUND }, STAMP));
      expect(
        store.timeSource().name,
        `${engine.label}: this store reads the source the record states, so the names below cannot differ`,
      ).toBe(UNMEASURED.name);

      const { seen, refusal } = await walked(store, WINDOW_FROM, WINDOW_TO);
      expect(refusal, `${engine.label}: a walk over a record that states its source was refused`).toBeNull();
      expect(seen.map((one) => one.id), `${engine.label}: the rotated store served no record`).toEqual(['rcpt_stratum']);
      const claim = seen[0]!.claim;
      const stated = disclosed(seen[0]!.receipt);
      expect(stated.name, `${engine.label}: the fixture filed a record that discloses no source`).toBe(FIRST_SOURCE);
      expect(
        claim.stamped.name,
        `${engine.label}: the claim names a source the record does not: ` + String(claim.stamped.name),
      ).toBe(stated.name);
      expect(claim.stamped.name, `${engine.label}: the claim was built from the clock this opening reads`).not.toBe(
        store.timeSource().name,
      );
      expect(
        claim.stamped.uncertaintySeconds,
        `${engine.label}: the width weighed was not the width the record states`,
      ).toBe(stated.uncertaintySeconds);
    }
  });

  it('a record states the width its edge is weighed against', { timeout: CASE_TIMEOUT }, async () => {
    // Two records, one window, one stamp six seconds clear of the older edge, and two disclosed bounds:
    // one narrow enough that the margin is a difference, one wide enough that nothing this close is.
    // Neither store states a bound of its own, so a walk that weighed the edge against the configuration
    // would hand both records the same third answer, and the two states below would never appear.
    for (const engine of SERVED) {
      const store = await engine.open({});
      await store.put(
        'rcpt_narrow',
        receiptStampedBy({ name: FIRST_SOURCE, uncertaintySeconds: NARROW_BOUND }, NEAR_EDGE),
        NEAR_EDGE,
      );
      await store.put(
        'rcpt_wide',
        receiptStampedBy({ name: SECOND_SOURCE, uncertaintySeconds: WIDE_BOUND }, NEAR_EDGE),
        NEAR_EDGE,
      );
      expect(store.timeSource().uncertaintySeconds, `${engine.label} states a bound this case did not configure`).toBe(
        UNMEASURED.uncertaintySeconds,
      );

      const { seen, refusal } = await walked(store, WINDOW_FROM, WINDOW_TO);
      expect(refusal, `${engine.label}: a walk over two disclosures was refused`).toBeNull();
      expect(seen.map((one) => one.id), `${engine.label}: neither record was served`).toEqual([
        'rcpt_narrow',
        'rcpt_wide',
      ]);
      const states = new Map(seen.map((one) => [one.id, one.claim.state]));
      expect(states.get('rcpt_narrow'), `${engine.label}: a narrow bound did not clear the edge`).toBe(
        'inside-window',
      );
      expect(states.get('rcpt_wide'), `${engine.label}: a wide bound did not hedge the edge`).toBe('at-edge');
      const wide = seen[1]!.claim;
      expect(wide.state === 'at-edge' ? wide.marginSeconds : null, `${engine.label}: the margin is not the edge`).toBe(
        NEAR_EDGE - WINDOW_FROM + 1,
      );
      for (const one of seen) {
        const stated = disclosed(one.receipt);
        expect(one.claim.stamped.name, `${engine.label}: record ${one.id} names a source it does not state`).toBe(
          stated.name,
        );
        expect(
          one.claim.stamped.uncertaintySeconds,
          `${engine.label}: record ${one.id} was weighed against a bound it does not state`,
        ).toBe(stated.uncertaintySeconds);
      }
      expect(
        seen[0]!.claim.stamped.name,
        `${engine.label}: two records disclosing one name are one fixture, not two`,
      ).not.toBe(seen[1]!.claim.stamped.name);
    }
  });

  it('a record nobody can read stops the served range naming it', { timeout: CASE_TIMEOUT }, async () => {
    // The third answer a served walk can be given: bytes that state no payload this build reads, so no
    // source and no width. Borrowing the configured clock for that record is the defect this whole file
    // is about, arrived at from the other side: not a rotation the deployment forgot, a record it cannot
    // read at all. The walk therefore stops there and names it, after the records it proved on the way
    // there have been handed over, which is what the inspection's walk already does for a copy.
    expect(DECODER_CODE, 'the fixture bytes state no decoder refusal, so there is no code to carry').not.toBeNull();
    for (const engine of SERVED) {
      const store = await engine.open({});
      await store.put(
        'rcpt_first',
        receiptStampedBy({ name: FIRST_SOURCE, uncertaintySeconds: NARROW_BOUND }, STAMP),
        STAMP,
      );
      await store.put('rcpt_blind', UNREADABLE, STAMP + 1);
      await store.put(
        'rcpt_last',
        receiptStampedBy({ name: SECOND_SOURCE, uncertaintySeconds: WIDE_BOUND }, STAMP + 2),
        STAMP + 2,
      );

      const { seen, refusal } = await walked(store, WINDOW_FROM, WINDOW_TO);
      expect(refusal, `${engine.label}: an unreadable record was served with a borrowed clock`).toBeInstanceOf(Error);
      const sentence = (refusal as Error).message;
      expect(sentence, `${engine.label}: the refusal does not name the record it stopped at`).toContain('rcpt_blind');
      // Which reader declined is half of the sentence an operator acts on: a store that cannot state a
      // claim for one of its own records is a different fix from a copy that was handed over unreadable.
      expect(
        sentence,
        `${engine.label}: the refusal does not say the store declined, so it reads as the inspection's answer`,
      ).toContain('so this store can state no claim');
      expect(
        (refusal as ReceiptError).code,
        `${engine.label}: the refusal carries no code, so the wrapper threw the decoder's answer away`,
      ).toBe(DECODER_CODE!);
      expect(seen.map((one) => one.id), `${engine.label}: the record proved before it was withheld`).toEqual([
        'rcpt_first',
      ]);
      for (const one of seen) {
        const stated = disclosed(one.receipt);
        expect(one.claim.stamped, `${engine.label}: record ${one.id} carries a source it does not state}`).toEqual(
          stated,
        );
      }
      expect(
        seen.some((one) => one.claim.stamped.name === store.timeSource().name),
        `${engine.label}: a claim was built from the clock this opening reads`,
      ).toBe(false);
      expect(await store.get('rcpt_blind'), `${engine.label}: the unreadable record lost its own bytes`).toEqual(
        UNREADABLE,
      );
    }
  });

  it('a refused payload answers with the code its decoder stated', { timeout: CASE_TIMEOUT }, async () => {
    // The walk above is stopped by bytes that are no CBOR document at all. These are the other half: a
    // receipt this build's writer signed, whose payload states an item list the format carries no value
    // for. The refusal `decodeReceipt` answers with is a published one, `BAD_PAYLOAD`, and the wrapper that
    // turned it into a sentence threw the code away, so an operator holding the answer could read that a
    // record was unreadable and not which question about it the reader could not answer.
    const blind = receiptWithNoItems({ name: FIRST_SOURCE, uncertaintySeconds: NARROW_BOUND }, STAMP);
    expect(
      refusalCodeOf(blind),
      'the fixture bytes state no payload refusal, so there is no code to carry',
    ).toBe('BAD_PAYLOAD');
    for (const engine of SERVED) {
      const store = await engine.open({});
      await store.put('rcpt_first', receiptStampedBy({ name: FIRST_SOURCE, uncertaintySeconds: NARROW_BOUND }, STAMP), STAMP);
      await store.put('rcpt_blind', blind, STAMP + 1);

      const { seen, refusal } = await walked(store, WINDOW_FROM, WINDOW_TO);
      expect(refusal, `${engine.label}: a refused payload was served with a borrowed clock`).toBeInstanceOf(Error);
      expect(
        (refusal as ReceiptError).code,
        `${engine.label}: the refusal carries no code, so the wrapper threw the decoder's answer away`,
      ).toBe('BAD_PAYLOAD');
      expect((refusal as Error).message, `${engine.label}: the refusal does not name the record it stopped at`).toContain(
        'rcpt_blind',
      );
      expect(
        (refusal as Error).message,
        `${engine.label}: the refusal does not say the store declined, so it reads as the inspection's answer`,
      ).toContain('so this store can state no claim');
      expect(seen.map((one) => one.id), `${engine.label}: the record proved before it was withheld`).toEqual([
        'rcpt_first',
      ]);
    }
  });
});
