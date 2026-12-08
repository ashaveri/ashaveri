import type { ReceiptErrorCode } from '@ashaveri/receipt';
import { toHex } from './digest.js';
import {
  DEFAULT_RECEIPT_RECORD_KIND,
  HOST_CLOCK_SOURCE,
  inspectFileReceiptStore,
  readReceiptStoreCheckpoint,
  type ReceiptRecordKind,
  type ReceiptRetention,
  type ReceiptStoreCheckpoint,
  type ReceiptStoreReader,
} from './store.js';

/**
 * Reading the evidence a deployment's store already holds for a retention assessment.
 *
 * `assessRetention` reads a `retention-assessment-v1` document and `produceRetentionAssessment` assembles one
 * from evidence; this module is the door between a store directory and that evidence. It reads the directory
 * through the store's own non-writing reader and the checkpoint through the store's own sidecar loader, then
 * reports what those two answer as the coverage a producer can write up. It re-implements no record framing
 * and no block parser, and it writes no byte: the only bytes it reads for itself are the sidecar's, and that
 * only through `readReceiptStoreCheckpoint`, which chains from the loader every normal opening already uses.
 *
 * The scope is the deployment's declaration, not this reader's arithmetic: the subject, the duty, the period,
 * the intake range, the checkpoint schedule and the expected head are handed in, because a store directory
 * holds none of them. The clock basis is handed in with them, because a reading is not asked what clock it
 * runs on: it is the source the caller's `retention` names, or the host clock where the caller names none, so
 * an assessment rests on the bound the receipts were stamped under rather than on a figure this door could
 * invent from the volume. A record's own bytes name the source that stamped them and state the period one
 * record is kept for, and neither carries the uncertainty declared on that source. The checkpoint is the
 * store's own statement - where it states one, that checkpoint is the evidence; where it states none, the
 * evidence says so by leaving the receipts empty and offering only a span, which the reader over it reads as
 * indeterminate rather than a pass.
 *
 * The shape returned mirrors the published assessment scope and coverage member for member, written here
 * because a gateway that imported those types from another package would be a gateway that reached outside
 * this repository's signing stack. The composition from this evidence into a document, and the reading of that
 * document, belong to a caller that holds both the store and the assessment reader; this evidence reader
 * states no verdict about the store.
 *
 * Three things this reader owes the directory it reads, which is the store the deployment serves from. It
 * writes nothing there: no claim, no log, no index, no cut end, so a listing taken before a reading and one
 * taken after it answer the same question, and a copy carried off a volume is still the copy it was when the
 * reading finished. And a reader that writes nothing retires nothing, which is the half of this evidence no
 * reading of a directory can answer for a live store: the window stated here is the volume's held set, and
 * where the deployment's own period would have aged a survivor out long before the append path compacted it
 * away, that set is wider than what the deployment serves. The evidence names the bound it was handed rather
 * than leaving that difference to inference. It declines the sidecar index outright and still reads one the
 * volume holds, which are the two halves of owing a directory nothing: a reader has no member that writes an
 * index, so no ask could change either answer. Which of the two coverage shapes the evidence takes is the
 * `present` member of what `readReceiptStoreCheckpoint` answers, and `present` states that an index was
 * believed rather than that one was kept: one term of believing is that the index names the file number the
 * log it speaks for answers under, so a copy carried off its volume states no checkpoint and the coverage
 * falls back to a span. That refusal is about the number the index names and not about whether the volume
 * kept one: a copy can carry its index under the very name this reader asks for and still be answered no
 * checkpoint, and the reader leaves that index where it found it, byte for byte. Third, where the caller gave
 * the reader neither a period nor a count, the evidence says so of itself, so that a span nobody bounded cannot
 * read outward as the deployment's own duty. That statement rides beside the scope and the coverage rather than
 * inside the scope, whose members and version belong to the published document and not to this reader.
 */

/** An inclusive range of intake sequences, or of unix seconds for a period and a span. */
export interface EvidenceRange {
  readonly from: number;
  readonly to: number;
}

/** One checkpoint receipt: the sequence range it covers, the instant it was taken and the head it names. */
export interface EvidenceCheckpointReceipt {
  readonly range: EvidenceRange;
  readonly at: number;
  readonly head: string;
}

/** The head the intake observed, beside the expected head the scope pins. */
export interface EvidenceObservedHead {
  readonly sequence: number;
  readonly sha256: string;
}

/** The two ends a span can state, with the head at each. */
export interface EvidenceSpan {
  readonly from: number;
  readonly to: number;
  readonly oldestHead: string;
  readonly newestHead: string;
}

/** The head the scope expects and who pinned it, spelled the way the assessment layout enumerates it. */
export interface EvidenceExpectedHead {
  readonly sha256: string | null;
  readonly pinnedBy: 'customer' | 'external-holder' | 'subject' | 'none';
  readonly reason: string | null;
}

/**
 * The declared scope, copied from the deployment's request.
 *
 * `checkpoint.eachCompletedBatch` is the schedule's own word, and a completed batch is a sealed block of the
 * store's index: the run of records a sealing chains, whose witness is the checkpoint that sealing leaves behind.
 * Sealing has two actors. The append path closes a block once `SIDECAR_BLOCK_RECORDS` entries stand pending, and
 * every act that re-reads the log through `scan` writes the index whole, which is an opening and a compaction's
 * re-scan after it moves the file over its own temp. So a sealed block is a batch whatever its length, since a
 * re-scan of a store bounded below the block size seals one short run, and what is not a batch is the tail no
 * sealing has reached: it carries no witness until some sealing leaves one, and none leaves one here, because this
 * door writes nothing. The checkpoint this coverage reports is the one the index already holds, and an index a
 * reading had widened would no longer be the state a writer left behind.
 */
export interface EvidenceScope {
  readonly subject: { readonly kind: 'deployment' | 'provider'; readonly id: string };
  readonly duty: { readonly article: '19(1)' | '19(2)' | '26(6)'; readonly requiredSeconds: number };
  readonly period: EvidenceRange;
  readonly intake: { readonly from: number; readonly to: number; readonly expectedHead: EvidenceExpectedHead };
  readonly checkpoint: { readonly holder: 'customer'; readonly eachCompletedBatch: true; readonly maxIntervalSeconds: number };
  readonly timeBasis: { readonly source: string; readonly uncertaintySeconds: number | null };
  readonly excludes: readonly string[];
}

/** What the store observed, in the order the coverage block writes it. */
export interface EvidenceCoverage {
  readonly runs: readonly EvidenceRange[];
  readonly acknowledged: readonly EvidenceRange[];
  readonly checkpoints: readonly EvidenceCheckpointReceipt[];
  readonly observedHead: EvidenceObservedHead | null;
  readonly span: EvidenceSpan | null;
  readonly gaps: readonly (EvidenceRange & { readonly reason: string })[];
  readonly duplicates: readonly { readonly sequence: number; readonly count: number }[];
  readonly rollbacks: readonly { readonly sequence: number; readonly observedHead: string; readonly restoredHead: string }[];
  readonly suffixLoss: (EvidenceRange & { readonly reason: string }) | null;
}

/**
 * The durability bound this evidence was read under, stated by the evidence rather than left to inference.
 *
 * `ReceiptRetention` makes every field optional and documents an absent period as nothing aging out and an
 * absent count as nothing shed by count, so the object reaching the door is not the same claim as a bound
 * reaching it. A caller can hand over a configuration that bounds nothing; a reading then retires nothing,
 * the window it reports is whatever the file still holds, and that span is wider than any answer about what
 * the deployment undertakes to keep. Stated here, in the arm the reader lands in, is what keeps a span nobody
 * bounded from reading as the deployment's own duty.
 *
 * It sits on the evidence a producer is handed, and not inside `scope`: the scope's layout is the published
 * `retention-assessment-v1` shape, whose members and version are the estate's to move and not this reader's.
 * A serving bound is no part of this statement, because it retires nothing and shortens no window - it sizes
 * one walk - so it cannot widen the span an assessment reads.
 */
export type EvidenceReaderBound =
  | { readonly stated: 'none'; readonly sentence: 'no bound was given to the reader' }
  | { readonly stated: 'given'; readonly maxAgeSeconds: number | null; readonly maxCount: number | null };

/** The evidence a producer assembles a document from: a declared scope and the store's observed coverage. */
export interface RetentionEvidence {
  readonly scope: EvidenceScope;
  readonly coverage: EvidenceCoverage;
  /**
   * What the volume holds right now, in the reader's own inclusive framing.
   *
   * The coverage states the same set as evidence about continuity, which is a different question and a
   * different unit: the checkpoint arm answers in intake sequences and carries one stamp, so a caller that
   * measures anything in seconds could not read it out of the coverage. This member is what the file answers
   * carried across unchanged, which also means a directory that yielded no record states the zero window here
   * rather than leaving the member out: the zero is this walk's own answer over whatever the volume yielded,
   * and a door that had not walked it would be a door that did not ask. A log holding no record and a
   * directory holding no log both answer that zero, and only one of them has bytes, so this member states
   * neither which of the two the volume was. A listing of the directory the caller holds says so, and so does
   * the `log` member of `StoreInspection`. It is not the set a deployment serves, and no bound the caller
   * named shortened it, which is the difference `readerBound` is stated for.
   */
  readonly retained: { readonly from: number; readonly to: number; readonly count: number };
  /**
   * How much of that held set this build's own reader declined to open, and under which codes. It is a second
   * answer rather than a correction of the first: the records are in the volume, and the fault that stops them
   * being handed over is in a decoder rather than in a directory. Beside `retained` is where a caller measuring
   * what a store can produce has to look, because nothing in the held count separates the two.
   */
  readonly declined: EvidenceDeclined;
  /** Which bound, if any, the caller gave the reader that read this store. */
  readonly readerBound: EvidenceReaderBound;
}

/** What a caller hands this reader: the directory to read and the scope the deployment declares about it. */
export interface ReadRetentionEvidenceRequest {
  readonly dir: string;
  /** The receipt record kind this reading is made under, so the checkpoint is read for the right log. */
  readonly receiptKind?: ReceiptRecordKind;
  /**
   * The deployment's durability bound, stated to the evidence rather than carried into an opening.
   *
   * Two answers come from it. Its `time` member is the clock basis the scope carries, and the bound itself is
   * what `readerBound` names, so that whoever composes a document can see which undertaking a span was read
   * beside. Neither answer is a pruning: this reading retires no record, so the window it reports is the
   * volume's held set, and a deployment whose period would have aged a survivor out before the append path
   * compacted it away serves less than the evidence states. A caller that needs the served set weighs the
   * bound and the stamps itself, which is what a reading of bytes can honestly offer and what a door that
   * wrote to the volume would have quietly decided instead.
   *
   * Absent is not a bound of no length. Every field of `ReceiptRetention` is optional, and each absent one
   * is documented as nothing aging out or nothing shed by count, so passing the object is not the same as
   * passing a bound and the evidence says, of itself, whether it was given one.
   */
  readonly retention?: ReceiptRetention;
  readonly subject: EvidenceScope['subject'];
  readonly duty: EvidenceScope['duty'];
  readonly period: EvidenceRange;
  /** The intake range the assessment is about. Absent means the range the store's own records span. */
  readonly intake?: { readonly from: number; readonly to: number };
  readonly expectedHead: EvidenceExpectedHead;
  readonly maxIntervalSeconds: number;
  readonly excludes?: readonly string[];
}

/** The store's answers and the checkpoint it states, read once and shared by the two coverage shapes. */
interface StoreReading {
  readonly window: { readonly from: number; readonly to: number; readonly count: number };
  readonly declined: EvidenceDeclined;
  readonly head: Uint8Array;
  readonly anchor: Uint8Array;
  readonly source: string;
  readonly uncertaintySeconds: number | null;
  readonly checkpoint: ReceiptStoreCheckpoint;
}

/**
 * Reads the store's answers and the checkpoint it states, once, with no way to write either.
 *
 * Nothing here opens a store. An opening answers a directory's questions by changing it: it takes the claim in
 * `receipts.log.owner`, creates `receipts.log` where the volume holds none, cuts whatever will not chain off
 * the end of the log, and writes an index when the caller asks for one. Each of those is right for a process
 * that means to append and wrong for a question about a copy, so the three answers come from the store's own
 * reader, which is a type that hands its caller nothing to write with, and the checkpoint comes from the
 * loader every opening uses. A directory held by a process this one can see running is refused rather than
 * read, because those bytes are a store being appended to and no answer about them is an answer about a copy.
 *
 * No durability bound travels into that reading, because there is no opening to carry it into: the window is
 * the volume's held set, which is as wide as the bytes and never narrower than what the deployment serves.
 * That is a difference the evidence states rather than hides, in `readerBound`, and a caller that measures a
 * duty in what a store hands back has to weigh the bound it named itself against the stamps reported here. A
 * pairing of period and count that a gateway would refuse to start on is answered from the bytes rather than
 * refused, which costs no record: a reading compacts nothing, so the pairing shortens no window.
 *
 * The clock the stamps rest on is no more in the bytes than the bounds are, and it never was: it is the source
 * the caller's own `retention` names, or the host clock where the caller names none, which is the same
 * declaration the opening this door replaced echoed back through `timeSource`. A record's bytes name the source
 * that stamped it and state the period it is kept for; neither states the uncertainty declared on that source,
 * so the only honest home for it is the caller's declaration, read here and reported beside the scope.
 */
async function readOnce(
  request: ReadRetentionEvidenceRequest,
  receiptKind: ReceiptRecordKind,
): Promise<StoreReading> {
  // Typed as the reader rather than as the handle the store hands back: this function answers from what a
  // directory holds, and a handle that could report what a reading changed, or append to the file it read,
  // would let an answer about a copy depend on a member no inspection is owed.
  const reader: ReceiptStoreReader = await inspectFileReceiptStore({ dir: request.dir, receiptKind });
  const window = await reader.window();
  const head = await reader.head();
  const chain = await reader.chainState();
  const declared = request.retention?.time ?? HOST_CLOCK_SOURCE;
  const checkpoint = await readReceiptStoreCheckpoint(request.dir, receiptKind);
  return {
    window,
    declined: await declinedByServing(reader, window),
    head,
    anchor: chain.anchor,
    source: declared.name,
    uncertaintySeconds: declared.uncertaintySeconds,
    checkpoint,
  };
}

/**
 * What this reading declined to open, counted off the store's own served walk.
 *
 * `retained` is a figure about the volume: the records its file holds and this door retires nothing from. A
 * record whose payload this build cannot read is inside that set and outside the set the store hands over, and
 * the walk that serves states which of its own codes it met, per record, rather than shortening its answer and
 * saying nothing. Carrying the refusal count beside the held count is what keeps the first from being quoted as
 * the second: a caller weighing a duty in what a store can produce has a number for the gap and a code to
 * branch on, and a caller weighing it in what a store keeps reads `count: 0` and is done.
 *
 * The codes are the reader's own, carried across untouched rather than merged here, so records declined under
 * two answers arrive as two entries. The ids are left behind on purpose: this is a count for a document to
 * state, and the names are what `range()` hands a caller that means to go and look.
 */
export interface EvidenceDeclined {
  readonly count: number;
  readonly by: readonly { readonly code: ReceiptErrorCode; readonly count: number }[];
}

/** Reads what one store directory declined to hand over, across the whole set its window states it holds. */
async function declinedByServing(
  reader: ReceiptStoreReader,
  window: { readonly from: number; readonly to: number; readonly count: number },
): Promise<EvidenceDeclined> {
  if (window.count === 0) {
    return { count: 0, by: [] };
  }
  // Half-open at the newer edge, so the last stamp the window states is inside the interval asked for. The
  // walk is drained rather than abandoned: an iterator left part way through settles `refusal` over the
  // records it never reached, and the receipts themselves are not what this counts.
  const range = reader.range(window.from, window.to + 1);
  for await (const _served of range) {
    // Bound and unread on purpose: it is the walk that settles the refusals, not the receipts.
  }
  const by = (await range.refusal).map((each) => ({ code: each.code, count: each.count }));
  return { count: by.reduce((total, each) => total + each.count, 0), by };
}

/** The coverage a store whose index states a checkpoint gives: one run, acknowledged, and its one receipt. */
function coverageFromCheckpoint(reading: StoreReading): EvidenceCoverage {
  const checkpoint = reading.checkpoint;
  const range: EvidenceRange = { from: checkpoint.firstSequence, to: checkpoint.lastSequence };
  const receipt: EvidenceCheckpointReceipt = { range, at: checkpoint.at, head: checkpoint.head };
  return {
    runs: [range],
    acknowledged: [range],
    checkpoints: [receipt],
    observedHead: { sequence: checkpoint.lastSequence, sha256: checkpoint.head },
    span: null,
    gaps: [],
    duplicates: [],
    rollbacks: [],
    suffixLoss: null,
  };
}

/** The coverage a store that states no checkpoint gives: a span between its oldest and newest survivors. */
function coverageFromSpan(reading: StoreReading): EvidenceCoverage {
  if (reading.window.count === 0) {
    return { runs: [], acknowledged: [], checkpoints: [], observedHead: null, span: null, gaps: [], duplicates: [], rollbacks: [], suffixLoss: null };
  }
  const span: EvidenceSpan = {
    from: reading.window.from,
    to: reading.window.to,
    oldestHead: toHex(reading.anchor),
    newestHead: toHex(reading.head),
  };
  return { runs: [], acknowledged: [], checkpoints: [], observedHead: null, span, gaps: [], duplicates: [], rollbacks: [], suffixLoss: null };
}

/**
 * Which arm the reader landed in: the period and count it was given, or the statement that it was given none.
 *
 * The test is on the two fields, not on the object, because a `ReceiptRetention` with nothing in it is a
 * configuration that bounds nothing and the opening it describes prunes nothing. An absent field is stated as
 * null rather than left out, so a reader of this evidence can tell a bound the deployment never set apart from
 * a bound this reader forgot to look up.
 */
function readerBoundOf(retention: ReceiptRetention | undefined): EvidenceReaderBound {
  const maxAgeSeconds = retention?.maxAgeSeconds;
  const maxCount = retention?.maxCount;
  if (maxAgeSeconds === undefined && maxCount === undefined) {
    return { stated: 'none', sentence: 'no bound was given to the reader' };
  }
  return { stated: 'given', maxAgeSeconds: maxAgeSeconds ?? null, maxCount: maxCount ?? null };
}

/**
 * Reads a store directory as retention assessment evidence.
 *
 * The scope is the caller's declaration with the clock basis the caller declared beside it; the coverage is
 * what the store answers. A store whose sidecar states a checkpoint yields a sequence run the store observed,
 * the same range acknowledged, that one checkpoint, and the head it closed on; a store that states none yields
 * a span between its oldest and newest survivors and nothing else, and a store that holds nothing yields no
 * coverage at all. None of those three is a verdict: each is the evidence, which the reader over the produced
 * document weighs. A broken chain, a mixture of record kinds, a log this reading could not reach, or a
 * directory a running process holds comes back from the reader unchanged, because there is no honest
 * assessment of a store that cannot tell what it holds. A directory holding no log at all is answered with the
 * same figures as one holding an empty log, and stays without one: which of the two the volume was is left
 * for whoever holds the directory to see, rather than written so that the reading cannot be told apart from
 * the store. Beside the two shapes the caller declared and the store answered, the result states which bound
 * this reader was given, or that it was given neither, so that a caller composing a document from it cannot
 * hand a span the deployment never bounded out as the deployment's own keeping. It carries the store's own
 * window report beside all of that, because the coverage states the same set in whichever unit its arm chose
 * and a caller measuring reach in seconds needs the stamps the store named rather than a sequence range
 * standing in for them.
 */
export async function readRetentionEvidence(request: ReadRetentionEvidenceRequest): Promise<RetentionEvidence> {
  const receiptKind = request.receiptKind ?? DEFAULT_RECEIPT_RECORD_KIND;
  const reading = await readOnce(request, receiptKind);
  const checkpoint = reading.checkpoint;
  const coverage = checkpoint.present ? coverageFromCheckpoint(reading) : coverageFromSpan(reading);
  const intake = request.intake ?? (checkpoint.present ? { from: checkpoint.firstSequence, to: checkpoint.lastSequence } : { from: 0, to: 0 });
  const scope: EvidenceScope = {
    subject: request.subject,
    duty: request.duty,
    period: request.period,
    intake: { from: intake.from, to: intake.to, expectedHead: request.expectedHead },
    checkpoint: { holder: 'customer', eachCompletedBatch: true, maxIntervalSeconds: request.maxIntervalSeconds },
    timeBasis: { source: reading.source, uncertaintySeconds: reading.uncertaintySeconds },
    excludes: request.excludes ?? [],
  };
  return { scope, coverage, retained: { ...reading.window }, declined: reading.declined, readerBound: readerBoundOf(request.retention) };
}
