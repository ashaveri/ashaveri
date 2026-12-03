import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_RECEIPT_RECORD_KIND,
  HOST_CLOCK_SOURCE,
  openFileReceiptStore,
  readReceiptStoreCheckpoint,
  readRetentionEvidence,
  toHex,
} from '@ashaveri/signerd';
import { assessRetention, produceRetentionAssessment, SdkError } from '@ashaveri/sdk';

/**
 * The gateway-to-SDK evidence seam, exercised by one test against a real store.
 *
 * A store is opened through `openFileReceiptStore`, read as evidence through `readRetentionEvidence`, and that
 * evidence is fed straight into `produceRetentionAssessment` without a hand-restated shape in between, because
 * the seam this suite exists to guard is the one where a caller takes what the gateway answers and hands it to
 * the producer. `@ashaveri/fixtures` is the only in-repo package that already holds a dependency on both
 * `@ashaveri/signerd` and `@ashaveri/sdk`, so it is where the composition can be run end to end.
 *
 * Nothing here recomputes what the implementation computes. The assertions compare the produced document and
 * its reading against numbers read out of the store's own methods: the head `store.head()` recomputes and the
 * range and instant `readReceiptStoreCheckpoint` reports. The clock basis is no such number, because a reading
 * is not asked what clock it runs on: the door takes the source the caller's `retention` names, so this suite
 * declares one the store was never opened with and the comparison carries a name no default supplies. The
 * reader's outcome is read back, not derived from the rule, and the dishonest claim is shown refused rather
 * than restated as arithmetic. A drift in the gateway evidence shape would move one of those numbers or stop
 * the producer, which is what makes the case falsifiable.
 */

const RECEIPT = Uint8Array.from(Array.from({ length: 64 }, (_, i) => (i * 11) % 256));
const STAMP = 1_780_000_000;
const IDS = ['rcpt_01', 'rcpt_02', 'rcpt_03'];
const PERIOD = { from: STAMP, to: STAMP + 200 };
const NO_PIN = { sha256: null, pinnedBy: 'none', reason: 'the customer held no head for this assessment' } as const;
/**
 * The clock the caller declares. The store behind these cases is opened with no source of its own, so it
 * answers the host clock: naming another one here is what keeps the carried basis a reading of the request
 * rather than two defaults agreeing with each other.
 */
const DECLARED_CLOCK = { source: 'seam declared clock', uncertaintySeconds: 7 } as const;

let created: string[] = [];

async function storeDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'ashaveri-retention-seam-'));
  created.push(dir);
  return dir;
}

/** Writes three receipts a minute apart with a maintained index, then reopens so the checkpoint is flushed. */
async function maintainedStore(dir: string): Promise<void> {
  const store = await openFileReceiptStore({ dir });
  for (const [i, id] of IDS.entries()) {
    await store.put(id, RECEIPT, STAMP + i * 60);
  }
  await openFileReceiptStore({ dir });
}

/**
 * The declared scope the evidence reader is handed: a duty, a period, no head pinned by anyone, and the clock
 * the caller says the stamps rest on. Neither durability field is given, so the bound the door states stays the
 * one it was given none of, and the reading never asks the declared source for an instant.
 */
function request(dir: string): Parameters<typeof readRetentionEvidence>[0] {
  return {
    dir,
    retention: {
      time: {
        name: DECLARED_CLOCK.source,
        uncertaintySeconds: DECLARED_CLOCK.uncertaintySeconds,
        nowSeconds: () => STAMP,
      },
    },
    subject: { kind: 'deployment', id: 'seam-deployment' },
    duty: { article: '19(1)', requiredSeconds: 200 },
    period: PERIOD,
    expectedHead: NO_PIN,
    maxIntervalSeconds: 3_600,
  };
}

afterEach(async () => {
  const dirs = created;
  created = [];
  await Promise.all(dirs.map((dir) => rm(dir, { recursive: true, force: true })));
});

describe('store evidence composed into a produced assessment', () => {
  it('carries the head and checkpoint range the store states into the produced bytes', async () => {
    const dir = await storeDir();
    await maintainedStore(dir);

    const reference = await openFileReceiptStore({ dir });
    const headHex = toHex(await reference.head());
    const source = reference.timeSource();
    const checkpoint = await readReceiptStoreCheckpoint(dir, DEFAULT_RECEIPT_RECORD_KIND);
    expect(checkpoint.present).toBe(true);
    // The store agrees with itself: the head the index checkpoint names is the head the store recomputes.
    expect(checkpoint.head).toBe(headHex);

    const evidence = await readRetentionEvidence(request(dir));
    const produced = produceRetentionAssessment({ scope: evidence.scope, coverage: evidence.coverage, claim: 'indeterminate' });

    // The bytes the writer handed back re-read to the same assessment the writer's own round trip reached.
    const reread = assessRetention(JSON.parse(produced.bytes));
    expect(reread).toEqual(produced.assessment);

    // Every number the assessment rests on is the store's own, taken off its methods, not a figure computed
    // here. The clock basis is the one member that comes from the caller instead of from the volume.
    expect(produced.document.coverage.observedHead).toEqual({ sequence: checkpoint.lastSequence, sha256: headHex });
    expect(produced.document.coverage.checkpoints).toEqual([
      { range: { from: checkpoint.firstSequence, to: checkpoint.lastSequence }, at: checkpoint.at, head: headHex },
    ]);
    expect(produced.document.coverage.runs).toEqual([{ from: checkpoint.firstSequence, to: checkpoint.lastSequence }]);
    expect(produced.document.scope.intake).toEqual({
      from: checkpoint.firstSequence,
      to: checkpoint.lastSequence,
      expectedHead: NO_PIN,
    });
    expect(produced.document.scope.timeBasis).toEqual({
      source: DECLARED_CLOCK.source,
      uncertaintySeconds: DECLARED_CLOCK.uncertaintySeconds,
    });
    // The two sides of that line are named on purpose: this store was opened with no source of its own, so its
    // own answer is the host clock, and a door that copied the store rather than accepted the declaration would
    // have carried that name into the document instead.
    expect(source.name).toBe(HOST_CLOCK_SOURCE.name);
    expect(source.name).not.toBe(DECLARED_CLOCK.source);

    // The outcome the shipped reader reaches over the produced bytes is the one the store state supports.
    expect(produced.assessment.outcome).toBe('indeterminate');
    expect(reread.coverage.result).toBe('indeterminate');
  });

  it('refuses to write the same store evidence up as met, because the store states one checkpoint and no pin', async () => {
    const dir = await storeDir();
    await maintainedStore(dir);
    const evidence = await readRetentionEvidence(request(dir));

    let failure: unknown = null;
    try {
      produceRetentionAssessment({ scope: evidence.scope, coverage: evidence.coverage, claim: 'met' });
    } catch (error) {
      failure = error;
    }
    expect(failure).toBeInstanceOf(SdkError);
    expect((failure as SdkError).code).toBe('RETENTION_ASSESSMENT_DISAGREES');
  });

  it('keeps the door\'s statement about the bound it was given outside the published document', async () => {
    // The door now says, of itself, when its caller gave it neither a period nor a count, which is the arm this
    // request lands in by naming a clock and no bound, and that statement belongs to the evidence rather than
    // to the assessment: the layout `retention-assessment-v1` defines is four members and the producer takes a
    // scope and a coverage, so the statement has no way into the bytes and no reason to. A reader of a document
    // therefore still reads the deployment's declared scope and the store's coverage, while whoever composed the
    // evidence from an unbounded reading can see that the wider span it wrote up was nobody's bound.
    const dir = await storeDir();
    await maintainedStore(dir);
    const evidence = await readRetentionEvidence(request(dir));
    expect(evidence.readerBound).toEqual({ stated: 'none', sentence: 'no bound was given to the reader' });

    const produced = produceRetentionAssessment({
      scope: evidence.scope,
      coverage: evidence.coverage,
      claim: 'indeterminate',
    });
    expect(Object.keys(produced.document)).toEqual(['v', 'scope', 'coverage', 'assessment']);
    expect(produced.bytes).not.toContain('readerBound');
    expect(assessRetention(JSON.parse(produced.bytes))).toEqual(produced.assessment);
  });
});
