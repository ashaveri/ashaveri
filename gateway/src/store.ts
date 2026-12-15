import { appendFile, open, readdir, readFile, rename, rm, truncate, type FileHandle } from 'node:fs/promises';
import type { Stats } from 'node:fs';
import { hostname } from 'node:os';
import { join } from 'node:path';
import { decodeReceipt, ReceiptError, type ReceiptErrorCode } from '@ashaveri/receipt';
import { sha256 } from './digest.js';

/**
 * Receipts appended to one file, and rewritten only when retention retires a prefix. Every
 * record carries the digest of the record before it, so deleting a middle record breaks every
 * digest after it and rewriting one breaks its own. The chain is what makes removal detectable;
 * durability alone would only answer whether a receipt is still there. The one thing that is
 * repaired instead of reported is a partial record at the tail, which is an append that never
 * finished rather than a receipt anyone was given the id for.
 *
 * Retention may only drop a prefix, and a prefix is the one thing a chain cannot speak for:
 * nothing after it changes. So a policy that would evict a record sitting in the middle of the
 * chain stops short of it, and a compaction appends a trim record to the run at the front of the
 * file, naming the digest the surviving chain starts from, which bound retired how many, and the
 * policy it retired under. A hole in the middle stays a broken link; a retired prefix stays a
 * statement that every later compaction leaves in place.
 *
 * Two numbers bound this store and they bound different things. The durability bound is how long the
 * file keeps records, stated as a period and as a count, and it is the only bound retirement reads.
 * The serving bound is how many records one range query holds at once, and it is the only bound a
 * walk reads: nothing leaves the file because a query is small, and a query over a window wider than
 * the serving bound is answered in batches and returns all of it. A deployment that keeps half a year
 * of traffic and answers a question about an hour of it needs both, which is why neither is a setting
 * of the other and why only the first is ever refused against a period.
 *
 * A third bound is a record's own, and it is a kind rather than a number on the store: a receipt record
 * can carry the period it is kept for, ahead of the receipt bytes and inside the digest the chain folds.
 * One log holds records of one kind, and the kind is decided when the store opens, because "what does
 * this deployment keep" has to have one answer readable off the file. A log that mixes the two kinds is
 * refused at the reading, at the record where the disagreement first shows, rather than served with a
 * retention statement that depends on which record a reader picked up. Trim records are not one of the
 * two kinds and never make a mixture: they are this store's own bookkeeping about a prefix it retired.
 *
 * Answering what a store holds means reading every byte of `receipts.log` and hashing every record in
 * it, so without a second file the cost of starting a process grows with the store and never stops. A
 * store keeps that second file beside it, `receipts.log.index`, holding the positions and digests an
 * opening would otherwise re-derive, and a checkpoint saying how much of the store file it speaks for.
 * The store file remains the only authority: the second file is written by the code that reads the
 * first, is thrown away at the first disagreement with it, and can be declined outright. What a
 * checkpoint changes is stated at `loadSidecar`, and it is the one thing an operator needs to know
 * about these two files: the receipts are in one of them, and the other only says where to look. A
 * third file, named at `RECEIPT_OWNER_FILE`, speaks for neither of them: it is one process's claim on
 * the directory, and it is what refuses a second writer before either has appended a record.
 */

/** The file a deployment backs up. Named because an operator needs to know which one it is. */
export const RECEIPT_STORE_FILE = 'receipts.log';

/**
 * The index the same store keeps beside that file, and restores from it. Disposable: deleting it costs
 * an opening the full walk over the store file, and changes nothing else about the answers.
 */
export const RECEIPT_SIDECAR_FILE = 'receipts.log.index';

/**
 * The claim a store leaves beside its log naming the process that holds the directory.
 *
 * Two processes appending to one log fork the chain, and a forked chain is this store's own claim
 * that removal is detectable broken by its own deployment, so an opening refuses a directory another
 * live process holds before it reads a byte of the log.
 *
 * A file carries the claim rather than an open handle, because a handle is no longer a witness of a
 * serving process in this store: the append handle and the read handle both go down when it goes
 * quiet, so that an operator can restore over a live deployment. What stays true while the handles
 * are down is the name this process wrote and the process id inside it, and neither depends on the
 * store being busy.
 */
export const RECEIPT_OWNER_FILE = 'receipts.log.owner';

/**
 * The claim a takeover moved aside, left under this name so that a reader of the directory can see
 * who was displaced rather than learn it from nothing at all. One file, replaced by the next
 * takeover: a directory that restarted a hundred times is not where a hundred claims belong.
 */
export const RECEIPT_OWNER_STALE_FILE = 'receipts.log.owner.stale';

const KIND_BYTES = 1;
const PREV_BYTES = 32;
const IAT_BYTES = 8;
const ID_LEN_BYTES = 2;
const FRAME_LEN_BYTES = 4;
const DIGEST_BYTES = 32;
const COUNT_BYTES = 4;
/** seam + two causes + the two bounds that produced them. */
const TRIM_PAYLOAD_BYTES = PREV_BYTES + 4 * COUNT_BYTES;
/** The width of the period a bounded receipt record states ahead of its receipt bytes. */
const BOUND_BYTES = COUNT_BYTES;
/** kind + prev + iat + idLen + digest, with the id and the payload still to come. */
const MIN_BODY_BYTES = KIND_BYTES + PREV_BYTES + IAT_BYTES + ID_LEN_BYTES + DIGEST_BYTES;
/** Everything before the id in a record body. */
const HEADER_BYTES = KIND_BYTES + PREV_BYTES + IAT_BYTES + ID_LEN_BYTES;
const MAX_ID_BYTES = 0xffff;
const MAX_COUNTER = 0xffffffff;
const KIND_RECEIPT = 0;
const KIND_TRIM = 1;
/**
 * The second kind of receipt record: the same frame, with a retention period of its own stated in
 * front of the receipt bytes. `payload = boundSeconds:u32 || receipt`, so a reader holding one record
 * can say how long that record is kept without asking the deployment, which is the question a
 * store-wide window cannot answer record by record.
 *
 * The period is written, not enforced: retirement reads the durability bound and nothing else, so a
 * record stating a period is a statement about that record rather than a bound this file acts on.
 * Kind 0 states no period at all and keeps the byte layout, the digests and the served payload it
 * always had; the two kinds differ only in what sits between the id and the receipt bytes.
 *
 * A store's log holds receipt records of one kind and never both. A file that mixes them makes "what
 * does this deployment keep" unanswerable from the retention manifest, because the answer would depend
 * on which records came from which configuration, so the mixture is refused at the reading rather than
 * tolerated and reported. `KIND_TRIM` markers are not a mixture and are not counted as a kind of
 * receipt record: a trim is the store's own bookkeeping about a prefix it retired, it addresses no
 * receipt, and it is refused for sitting anywhere but at the front of the file for reasons that have
 * nothing to do with which receipt kind the reading was made under. That is why the check below compares a
 * record's kind against that kind and never asks how many distinct kinds it has met: the second
 * reading would have to remember which trims it passed to keep a retirement out of the tally, and a
 * rule that depends on what a scan happened to see first is an accident of ordering rather than a rule.
 */
const KIND_RECEIPT_BOUNDED = 2;

/**
 * The sidecar's own layout: `magic:4 || version:u16 || receiptKind:u8 || identityLen:u16 || sealHead:32 ||
 * boundState:u8 || boundSeconds:u32 || sourceNameLen:u16 || identity || sourceName`, then blocks, each one
 * `recordCount:u32 || checkpointBytes:u64` followed by that many entries and a closing check. An entry is
 * `recordStart:u64 || seq:u64 || iat:u64 || payloadLen:u32 || idLen:u16 || id || digest:32`. Nothing is
 * rewritten in place: a block is appended, and the whole file is replaced only when the store file it speaks
 * for has been replaced, which is the only moment its header stops being true.
 *
 * The header states three facts about the run of records beneath it, each of which an entry carries no
 * witness of on its own.
 *
 * It names which kind of receipt record the index speaks for, because an entry carries the width of a
 * payload and nothing about the kind that width belongs to, and a bounded record's payload is four bytes
 * wider than the receipt it carries. An index whose declaration disagrees with the configuration is an
 * index that cannot be believed for the records it indexes, so the opening falls back to the store file,
 * where the kind of every record is read off the bytes.
 *
 * It states the disclosure pair - the source name and the bound that source declared about itself - that
 * every record under this header carries in its own payload. A served claim is written from that pair, so
 * a walk that reads it here hands over 20,000 receipts without opening 20,000 payloads. The header may
 * state it only because the sealing read it off every record it filed and found one answer throughout:
 * a run that mixes two sources, or holds bytes this build's decoder does not open, seals a header naming
 * no source at all, which is what leaves the per-record path standing as the fallback rather than as a
 * guess.
 *
 * It states the chain head the sealed run chains from, so the index is tied to the content it sealed rather
 * than to the number a volume happened to hold for a file. A reading recomputes that head from the log's own
 * leading trim run and believes the index when the two agree, whichever file the bytes are sitting in.
 *
 * Version 1 stated no kind, version 2 stated no pair and no head, and a header under either is refused by
 * the version check rather than reinterpreted by a parser that would have to guess what an absent byte
 * meant: no index this repository publishes carries those bytes, and an opening that declines one re-derives
 * the whole file from the log, which is what a declined index has always cost.
 */
const SIDECAR_MAGIC = 'ASRI';
const SIDECAR_VERSION = 3;
/**
 * magic, version, the one byte naming the receipt kind the indexed records are, the width of the volume
 * pair this sidecar names its store file by, the head the sealed run chains from, the byte that says
 * whether a bound was measured, the bound, and the width of the source name.
 */
const SIDECAR_HEADER_BYTES = 4 + 2 + 1 + 2 + PREV_BYTES + 1 + 4 + 2;
/** Where the header starts stating the content it sealed, rather than the file it was written beside. */
const SIDECAR_SEAL_HEAD_OFFSET = 9;
/** Whether the sealing measured a bound on the source it names, which is the difference a claim turns on. */
const SIDECAR_BOUND_STATE_OFFSET = SIDECAR_SEAL_HEAD_OFFSET + PREV_BYTES;
const SIDECAR_BOUND_SECONDS_OFFSET = SIDECAR_BOUND_STATE_OFFSET + 1;
const SIDECAR_SOURCE_LEN_OFFSET = SIDECAR_BOUND_SECONDS_OFFSET + 4;
const SIDECAR_BOUND_UNMEASURED = 0;
const SIDECAR_BOUND_MEASURED = 1;
/** The widest source name the header's length field states; a longer name seals no pair rather than a lie. */
const MAX_SIDECAR_SOURCE_NAME_BYTES = 0xffff;

/** Everything of an entry that is not the id it names or the digest it carries. */
const SIDECAR_ENTRY_HEAD_BYTES = 8 + 8 + 8 + 4 + 2;
/** How many entries a block counts, and the byte of the store file the block speaks for. */
const SIDECAR_BLOCK_HEAD_BYTES = 4 + 8;
/**
 * Records per block. A block is the unit the index hashes once and appends once, so this number trades
 * the cost of reading an index against the cost of keeping one: hashing each entry on its own costs an
 * opening more than the walk it saves, and hashing a few hundred at a time does not. An append's entry
 * waits for a block, and a record waiting for one is read from the store file by the next opening, so
 * what this costs is a walk of up to this many records after a process was killed, and nothing at all
 * to a receipt.
 */
export const SIDECAR_BLOCK_RECORDS = 256;

/** One record's place in the store file, as the sidecar keeps it. */
interface CheckpointEntry {
  /** The byte the record's length prefix starts at. */
  readonly recordStart: number;
  /** Its position in the chain, which is the order a reader has to walk it in. */
  readonly seq: number;
  readonly iat: number;
  readonly id: string;
  readonly idLength: number;
  /** The payload's width, which with the id width gives the frame's width. */
  readonly length: number;
  readonly digest: Buffer;
}

/** The sidecar speaks for the store file up to the byte one past this entry's frame. */
function endOfEntry(entry: CheckpointEntry): number {
  return entry.recordStart + FRAME_LEN_BYTES + HEADER_BYTES + entry.idLength + entry.length + DIGEST_BYTES;
}

/**
 * Where one entry's record sits in the file, in the terms the served paths read.
 *
 * `boundBytes` is how many of this record's payload bytes belong to the period a bounded record states
 * rather than to the receipt. The entry's `length` stays the payload's width, because the index speaks
 * for the file's bytes and the frame's width comes off it; the location's offset and length step past
 * the period, because they are what a read takes back to a caller, and the two together still land the
 * frame on the digest: a read of `offset - recordStart` plus `length` plus the digest is the whole frame
 * whether or not a period sits at its front.
 *
 * `prev` is the digest this record names as its predecessor, and it is the half of the record the write
 * guard cannot recover from anything else the index keeps: see the member's own sentence. Every reader of
 * this layout already has the value in hand for a reason of its own, so the index takes it from there
 * rather than from the entry's frame: a walk has the predecessor it is about to check the record against,
 * a resumed index has the entry in front of it, and a window of appends has the digest it just chained.
 */
function locationOf(entry: CheckpointEntry, boundBytes: number, prev: Buffer): Location {
  return {
    iat: entry.iat,
    seq: entry.seq,
    recordStart: entry.recordStart,
    offset: entry.recordStart + FRAME_LEN_BYTES + HEADER_BYTES + entry.idLength + boundBytes,
    length: entry.length - boundBytes,
    digest: entry.digest,
    prev,
  };
}

/**
 * A count written into a record's own body, which has room for nothing wider than 4 bytes.
 *
 * The two bounds this is called with are refused at the door, so what is left able to saturate is a
 * compaction's own retirement counts. Each trim states the receipts that one compaction dropped rather
 * than a running total, so a saturating write would take a single compaction of more than
 * `MAX_COUNTER` receipts. Widening the field is a store-layout decision, so the ceiling stays where the
 * layout puts it and this says what it does.
 */
function counter(value: number): Buffer {
  const out = Buffer.alloc(COUNT_BYTES);
  out.writeUInt32BE(value > MAX_COUNTER ? MAX_COUNTER : value);
  return out;
}

/** Everything one trim record says, in the two places the layout keeps it. */
interface TrimRecord {
  readonly prev: Uint8Array;
  readonly at: number;
  readonly seam: Uint8Array;
  readonly byAge: number;
  readonly byCount: number;
  readonly maxAgeSeconds: number;
  readonly maxCount: number;
}

/** Where one receipt sits in the file, and what the file said about those bytes when it was read. */
interface Location {
  readonly iat: number;
  /** This record's position in the chain, which is the order a reader has to walk it in. */
  readonly seq: number;
  /** The byte the record's length prefix starts at, so dead space is measurable. */
  readonly recordStart: number;
  /** The byte the receipt itself starts at, past the period a bounded record states ahead of it. */
  readonly offset: number;
  /** How many bytes the receipt runs to, which is the payload less whatever period states it. */
  readonly length: number;
  /**
   * The digest this record carried in its own frame, copied out of the file the index was read from.
   * A served read hashes the bytes it is about to hand over against this, because this is the only
   * statement in the index about the file's contents rather than about which file the volume named.
   */
  readonly digest: Buffer;

  /**
   * The digest this record names as its predecessor, which is the digest of the record in front of it, or
   * the empty digest at the head of a chain nothing has retired and the seam at the head of one that has.
   *
   * The write guard reads a replay through this and nothing else reads it. A record is its stamp, its
   * name, its payload and its place in the chain together, so saying that the name at an id already
   * denotes the record being handed over means folding the handed bytes at the predecessor that record
   * stated and weighing the answer against the digest the frame carried. Without the predecessor here the
   * guard would have to compare payloads, which is the one comparison an index of digests exists to make
   * unnecessary, or read the record back out of the file to find it.
   */
  readonly prev: Buffer;
}

interface StoreState {
  records: Map<string, Location>;
  /** The digest the next appended receipt names as its predecessor. */
  head: Buffer;
  size: number;
  /**
   * Which file the volume had open when this index was read, in the volume's own terms. A served read
   * compares its handle against this before it takes any bytes, which is what lets one handle stand
   * where an open per record would otherwise be, and what lets a walk follow the file a compaction
   * moved into this path instead of refusing it. It is not a statement about the bytes: see `serialOf`.
   * It is no longer what an index is believed for, either. The header states the chain head the records
   * beneath it chain from, and a reading weighs that against the head the log recomputes to, which is a
   * fact about content this number cannot carry and a copy does not lose: what is left here is which
   * file the sealing had open, an allocator's answer that a transfer cannot move and no reader trusts.
   */
  identity: string;
  /** The position the next chained record takes, which is one past the last record ever written. */
  nextSeq: number;
  /**
   * The disclosure pair the store's index states in its header, and which every record this store can
   * serve therefore carries in its own payload. A served claim is written from it without opening the
   * record. Null is the whole of the other cases read together: no index, an index that claims no pair,
   * an index the store stopped maintaining because a record it filed disclosed another. On null the walk
   * reads each claim off the record it is about to hand over, which is what it did before a header could
   * state one and is the fallback the format keeps on purpose.
   */
  stamped: StampDeclaration | null;
  /** Bytes the leading run of trim records occupies, so a compaction keeps them rather than eats them. */
  trimRunEnd: number;
  /** The digest the oldest surviving receipt was chained from, which is the newest seam. */
  anchor: Buffer;
  /** What each compaction wrote down, oldest first. */
  trims: TrimEvent[];
  /** Receipts retired by retention since the last trim was written, by cause. */
  dropped: { byAge: number; byCount: number };
  /**
   * The log's length as the opening that read it found it, and the unfinished tail it cut off the end.
   * Both come from that opening's own account, which a later reading of the file cannot rewrite.
   */
  logBytesBefore: number;
  logPartialTailBytes: number;
}

/**
 * Where a store's instants come from: one named source, and the distance between two of its own
 * readings that no verdict here may report as a difference.
 *
 * The name and the bound travel together because a reading without them is a number nobody can weigh.
 * A deployment that wires a source of its own takes both with it, and a deployment that wires nothing
 * gets `HOST_CLOCK_SOURCE`, which says plainly that the instant is this host's own claim and that
 * nobody measured how far that claim can be.
 */
export interface TimeSource {
  /** What this process reads, in the operator's own words: `host clock` is the shipped answer. */
  readonly name: string;
  /**
   * Seconds a reading of this source can be away from the instant it names, as far as anyone has
   * measured. Null means nobody measured it, which is a different sentence from zero: a bound of zero
   * is a claim this source is right, and a null is a statement that nothing here knows.
   */
  readonly uncertaintySeconds: number | null;
  /**
   * The next reading, in whole Unix seconds, which is the unit every stamp this store writes, compares
   * and retires by is written in. A source that reads in another unit is this function's to convert.
   */
  readonly nowSeconds: () => number;
}

/**
 * The source a deployment that configures nothing reads: this host's own clock, at the bound nobody
 * measured. Every whole-second stamp in this package falls back to it, which is why it is a value
 * rather than a comment: a reader that wants to know what an unstamped deployment rests on is reading
 * the same three fields the process does, and `docs/configured-values.md` quotes this line whole.
 */
export const HOST_CLOCK_SOURCE: TimeSource = { name: 'host clock', uncertaintySeconds: null, nowSeconds: () => Math.floor(Date.now() / 1000) };

/** Two readings of one source, weighed against what that source can resolve between them. */
export type ReadingsApart =
  | {
      readonly state: 'indistinguishable';
      readonly apartSeconds: number;
      readonly resolutionSeconds: number;
      readonly uncertaintySeconds: number;
      readonly source: string;
    }
  | {
      readonly state: 'apart';
      readonly apartSeconds: number;
      readonly resolutionSeconds: number;
      readonly uncertaintySeconds: number;
      readonly source: string;
    }
  | { readonly state: 'unmeasured'; readonly apartSeconds: number; readonly source: string };

/**
 * How many times a source's bound has to fit into a distance between two of its own readings before
 * this package calls that distance a difference. Each reading may be away from the instant it names by
 * the whole bound and the two may lean opposite ways, so the factor is written once, here.
 */
const PAIRWISE_FACTOR = 2;

/**
 * How far apart two readings of one source are, in that source's own terms. One sentence for the
 * arithmetic and for what an operator is quoted, because both go through the one factor above.
 */
export function readingsApart(source: TimeSource, first: number, second: number): ReadingsApart {
  const apartSeconds = Math.abs(first - second);
  const bound = source.uncertaintySeconds;
  if (bound === null) {
    return { state: 'unmeasured', apartSeconds, source: source.name };
  }
  const resolutionSeconds = PAIRWISE_FACTOR * bound;
  return {
    state: apartSeconds <= resolutionSeconds ? 'indistinguishable' : 'apart',
    apartSeconds,
    resolutionSeconds,
    uncertaintySeconds: bound,
    source: source.name,
  };
}

/**
 * The durability bound: how long this file keeps the records it holds.
 *
 * Both halves are bounds on what the file keeps, and retirement acts on either by dropping a prefix.
 * Neither is a bound on what one query may ask for, which is `ReceiptServing`. The pair is a
 * deployment's own decision, and no value of either is checked against a period anyone owes: what a
 * period is owed for, to whom, and whether a receipt is one of the logs a duty counts, are questions
 * this interface does not hold the facts to answer.
 */
export interface ReceiptRetention {
  /**
   * The period records are kept for: a receipt is retained, and so served, while its `iat` is at or
   * after `now - maxAgeSeconds`. Absent means nothing ages out, and a short period is a deployment's
   * own choice rather than a value this store argues with.
   */
  readonly maxAgeSeconds?: number;
  /**
   * The number of receipts the file keeps, which is the ceiling that stops a volume filling. It is a
   * capacity number and not a memory one: past it the oldest-dated receipts leave as a prefix. Absent
   * means nothing is shed by count.
   *
   * `openFileReceiptStore` reads this count against the period configured beside it and refuses the
   * pairing when the count cannot hold the period at the traffic the file has already carried, which
   * is the only claim about this number this store is able to make.
   */
  readonly maxCount?: number;
  /**
   * The instant this store ages records against, and the source that instant comes from. Absent means
   * `HOST_CLOCK_SOURCE`, which is this host's clock at a bound nobody measured.
   *
   * It is one named thing rather than a reading function because a six month window is a statement
   * about time, and a statement about time that does not say where its numbers come from cannot be
   * weighed by whoever reads it. It is injectable because a six month window is otherwise only
   * testable by waiting.
   */
  readonly time?: TimeSource;
}

/**
 * The question a store asks about one record before either retention bound acts on it: does something
 * other than this policy keep it.
 *
 * It is an injected predicate and not a record type, because the store holds no facts about why a
 * receipt would be kept. Which instruction names it, what span that instruction covers and whether it
 * still stands are a deployment's own, and weighing them where retirement reads them keeps one rule
 * rather than two. `TimeSource` is wired the same way for the same reason: the store reads a number it
 * did not derive and cannot argue with, and a window stated in years is only testable because the
 * instant can be handed to it.
 *
 * Both instants arrive because an answer can turn on either one: the record's stamp decides what a span
 * covers, and the instant the policy is read at decides whether that answer still stands.
 */
export interface HoldSuspension {
  /** Whether a suspension keeps the record stamped `iat` at the instant `now` the policy reads at. */
  covers(iat: number, now: number): boolean;
}

/**
 * The serving bound: how many records one range query may hold at once.
 *
 * It bounds the working set of a walk over the retained set and nothing else. Receipt bytes are read
 * one at a time whichever way a walk is configured, so what this caps is how many records a query has
 * resolved into an ordered list before it hands the first one over. Nothing retires because of it: a
 * store keeping more receipts than this answers a query over all of them in batches of this size and
 * returns every one of them, which is the reason it is a separate number from the durability bound
 * rather than a second name for it.
 *
 * The value appears in no record, no pack and no document. A bound a third party had to read in order
 * to check a verdict would place a deployment's memory setting inside the artifact that carries the
 * store's claim about what left the file, so the trim record states the policy a prefix retired under,
 * which is the durability bound, and says nothing about how a query is walked.
 */
export interface ReceiptServing {
  /**
   * The largest number of records one range walk holds at a time. Absent, or anything that is not a
   * positive whole number, means the walk resolves the whole window it matches before it yields the
   * first receipt, which is what a store that never bounded a query does.
   */
  readonly maxServedReceipts?: number;
}

/**
 * What a deployment keeps by default, and which rule the default answers to. Article 19(1) requires
 * providers of a high-risk AI system to keep the logs such a system generates automatically under
 * Article 12(1), to the extent those logs are under their control, for a period appropriate to the
 * system's intended purpose and of at least six months. Article 26(6) states the same duty for a
 * deployer. This default treats a receipt as one of those logs, which is an assumption the code
 * cannot check: whether a per-request receipt is an Article 12(1) log turns on the system and the
 * actor, and neither is settled by anything in this file.
 *
 * Two qualifiers travel with the number. Both articles yield to applicable Union or national law,
 * "in particular in Union law on the protection of personal data", so a data-protection rule can cut
 * this window as well as lengthen it. And where the operator is itself a financial institution,
 * Articles 19(2) and 26(6) maintain those logs as part of the documentation kept under the relevant
 * financial-services law instead, where the applicable period is longer and is not this project's to name.
 *
 * A deployer inside that law raises this period together with the durability count beside it, because
 * a count is a bound on storage and nothing more: `gateway/src/cli.ts` ships one of 10,000 receipts,
 * which is a hundred seconds of the hundred requests a second that `docs/access-control.md` states for
 * one address, and under a week at one receipt a minute, so it closes a multi-year window however long
 * this period is set to. The two are not free to contradict each other in silence, so
 * `openFileReceiptStore` compares the window a configuration asks for with the window the receipts it
 * holds actually cover, and refuses to open when the durability count cannot hold the period. That
 * refusal is the reason the count is its own number rather than the serving bound under another name:
 * what a query holds at once cannot shorten a window, so only what the file keeps is measured against
 * one. Rounded up to whole days past the shortest six months, so the configured window is never shorter
 * than the floor it answers to. What that floor is owed to, and whether a receipt is one of the logs
 * the article speaks of, is settled elsewhere and not by this number: a store that opens has said what
 * it serves, which is a different question from a duty discharged.
 */
export const MINIMUM_RETENTION_SECONDS = 184 * 24 * 60 * 60;

/**
 * Which kind of receipt record a store appends, and the period the bounded kind states in every one of
 * them.
 *
 * The two arms are the two answers a reader of a store file can be given, and one reading cannot
 * carry both. `{ kind: 'receipt' }` writes the layout that has always been published: a record whose
 * payload is the receipt bytes and which states nothing about how long it is kept. `{ kind: 'bounded',
 * boundSeconds }` writes the same frame with the period ahead of the receipt bytes, so the answer to
 * "how long is this record kept" travels inside the record and is readable by whoever holds one record
 * rather than a manifest. The field is a record's own width in the file, so a store cannot state a
 * period on one receipt and not another: the kind is a property of the log and is chosen once.
 *
 * What a bounded record's period says is what the deployment that wrote the record states it is
 * kept for, written where whoever holds one record and no manifest can read it. Nothing acts on it:
 * retirement reads `ReceiptRetention` and no period off a record. Where a durability window is configured,
 * the pairing refused below additionally demands the record's period sit below it, so retirement by age
 * cannot drop a bounded record before the instant that record names. A prefix retired by count is held
 * back by no period, and a store running no window has no period to sit below, so in both of those the
 * field states a duration the file does not promise. The field is a statement the record carries about its
 * deployment, which is what a later reader of a lone record has to be able to recover, and not a limit this
 * store applies to anything.
 *
 * `openFileReceiptStore` and `openMemoryReceiptStore` refuse a period at or above their durability
 * window because the window is what retires the record, so a bound stated at or above it could never be
 * seen to bind: it would be a byte a reader weighs against a number that decides the same question, and
 * the pair would then disagree in silence.
 */
export type ReceiptRecordKind =
  | { readonly kind: 'receipt' }
  | { readonly kind: 'bounded'; readonly boundSeconds: number };

/**
 * The kind a deployment that named none writes, and the one every published vector and every store file
 * already on a volume is made of. It is a value rather than a defaulting `undefined` because
 * `docs/configured-values.md` quotes the line the code actually reads, and a reader asking what an
 * unstamped deployment keeps is answered by a name in the same table that answers the clock question.
 */
export const DEFAULT_RECEIPT_RECORD_KIND: ReceiptRecordKind = { kind: 'receipt' };

/** The largest period a bounded record's 4 byte field can state. */
const MAX_BOUND_SECONDS = MAX_COUNTER;

export interface FileReceiptStoreOptions {
  readonly dir: string;
  /** Absent means nothing is evicted, which is the right default for a fixture store. */
  readonly retention?: ReceiptRetention;
  /**
   * Suspends retirement for the records it covers, which are then kept whatever their window says.
   * Absent means nothing is suspended: the store retires exactly the prefix its `retention` states,
   * which is the answer every store file this repository has published was written under.
   *
   * The option belongs to one opening and not to the file. Another process asking for a directory a
   * gateway holds is refused before it reads anything (`STORE_DIRECTORY_OWNED`), so the openings that
   * can pair a hold differently are the ones one process makes in turn: an opening without one serves
   * the shorter set beside one that holds records, because the held prefix returns to what `retire`
   * gives up while its bytes stay in the file until the append path compacts. An opening that drops a
   * held prefix therefore claims only what its own pairing kept, and claims nothing about what the
   * deployment undertakes to keep.
   */
  readonly hold?: HoldSuspension;
  /** Absent means a range query resolves the whole window it is asked for. */
  readonly serving?: ReceiptServing;
  /**
   * Which kind of receipt record this store appends. Absent means `DEFAULT_RECEIPT_RECORD_KIND`: the
   * layout that states no period, which is what every store file this repository has published is made
   * of. A store whose file already holds receipt records of the other kind refuses to open, because one
   * log holds one kind and a deployment that mixed them has no single answer to what it keeps.
   */
  readonly receiptKind?: ReceiptRecordKind;
  /**
   * Declines the sidecar index. The store then reads all of `receipts.log` at every opening and
   * re-hashes every record in it, which is the cost the index exists to avoid and the only way to
   * make the proof an opening rests on come from the bytes rather than from saved state. The index is
   * the one file this declines, and not the only file an opening writes: the same opening takes the
   * claim on the directory, the `receipts.log.owner` beside the log, creates the store file when it is
   * absent, and cuts a partial trailing record off the end of the log, because bytes that never all
   * arrived cannot chain and would hide every record appended behind them. Absent, or true, means keep
   * and use the index. It is an option rather than an environment variable because the process that
   * has to answer for a chain claim is the one that opens the store.
   */
  readonly sidecarIndex?: boolean;
}

/** One retained receipt as the store hands it out: what to check, and when it was issued. */
export interface StoredReceipt {
  readonly id: string;
  readonly iat: number;
  readonly receipt: Uint8Array;
  /** What the source that stamped this record supports about its place in the window asked for. */
  readonly claim: WindowClaim;
}

/**
 * One published decoder answer a walk met, and the records it met it under.
 *
 * `code` is the answer the reader of those payloads gave, carried out of it untouched rather than settled
 * on here, so records refused under two codes arrive as two entries rather than as one merged fault. `ids`
 * are the names in the order the chain reached them, and `count` is theirs. A caller that has to weigh what
 * it got against what the file holds adds this count to the records it was handed and reads those names
 * from the file, which is what `get` still answers byte for byte.
 *
 * `reader` names which of the two readers this seam hands out declined, because a caller holding a
 * `ReceiptStoreReader` holds no handle that says which it was given, and the two are different things to go
 * and fix: a store that cannot read one of its own records has a volume to look at, and a copy whose record
 * arrived unreadable has a transfer to redo. One walk declines in one voice, so the name is the same beside
 * every entry of one answer, and entries from two walks stay tellable once they are filed together.
 */
export interface ReceiptRangeRefusal {
  readonly code: ReceiptErrorCode;
  readonly count: number;
  readonly ids: readonly string[];
  readonly reader: 'store' | 'inspection';
}

/**
 * What one `range()` call hands back: the records it proved, and what it refused beside them.
 *
 * A walk that reaches a payload this build cannot read states that rather than raising out of the middle of
 * itself, because the records it proved are its answer and whoever holds them is owed the reason the answer
 * is shorter than the window it asked for. `refusal` settles when the walk ends, whether it ended by running
 * out of records, by being abandoned, or by raising on a broken chain, and an empty list is the stated
 * absence that says nothing was refused. A walk nobody started hands a promise that never settles: nothing
 * was read, so there is no account to give.
 *
 * The refusals stand beside the records rather than inside one of them because they are not a fact about a
 * record the caller holds: the refused bytes were never handed over with a claim, and an entry filed among
 * the served set would be a claim about a record this walk declined.
 */
export interface ReceiptRange extends AsyncIterable<StoredReceipt> {
  readonly refusal: Promise<readonly ReceiptRangeRefusal[]>;
}

/**
 * A stamp's source, as that source is stated: a name, and how far its readings can be from the instants
 * they name. `timeSource()` states the pair for a live store, from the source its configuration names. A
 * served record states the pair its own payload discloses, which is the witness that outlives a rotated
 * time source and the only one a carried copy holds. An inspection of a copy states that record's name
 * and no width, because the copy carries no reading of the source a bound would be measured on. Null is
 * not a small bound. It says nobody measured, and every report that carries it has to say so rather than
 * let the absence read as accuracy.
 */
export interface StampDeclaration {
  readonly name: string;
  readonly uncertaintySeconds: number | null;
}

/**
 * What one record's stamp supports about the half-open window it was read out of.
 *
 * Membership is the raw stamp's, and this changes nothing about it: a store serves the receipts its
 * index matches, because a walk that dropped a record whose stamp sits near an edge would be deleting
 * evidence on a guess about the clock. What this adds is the honesty of the claim beside the record, in
 * the two cases a reader can act on differently.
 *
 * `inside-window` is the only state here that supports "this record's instant is inside the span asked
 * for": the stamp is further from both edges than the source's own resolution, so no reading of that
 * source could have put the record elsewhere. `at-edge` says the nearest edge is inside what the source
 * can resolve, so the record may or may not belong to the span and nothing in the store can say which.
 * `bound-unknown` says no bound stands behind an edge verdict here, and which witness was missing is a
 * different sentence on each arm. A served record disclosing no measurement answers with it, because the
 * claim is written from the record and the shipped source discloses none, so a stamp taken under it is
 * weighed against nothing. An inspection of a carried copy answers with it for every record, a stated
 * bound or none, because that walk names the stamping source off a payload and holds no live reading of
 * it to weigh an edge against. Either way this is neither of the two states above, and it is never
 * reported as a satisfied claim.
 */
export type WindowClaim =
  | { readonly state: 'inside-window'; readonly stamped: StampDeclaration }
  | {
      readonly state: 'at-edge';
      /**
       * Seconds the stamp has before the nearer edge, counted so that 1 is the edge itself: the older
       * edge belongs to the window, so a stamp sitting on it has one second of slack and no more.
       */
      readonly marginSeconds: number;
      readonly stamped: StampDeclaration;
    }
  | { readonly state: 'bound-unknown'; readonly stamped: StampDeclaration };

/**
 * The claim one record's stamp supports against one half-open window, read through the source that
 * wrote the stamp.
 *
 * Both edges are measured because the window is bounded at both: `from` is included and `to` is not, so
 * a stamp at the older edge is in the span by the rule itself and a stamp one second below the newer
 * edge is in by one second. That asymmetry is why the margin below counts the edge's own second rather
 * than the bare distance to it, and why a source declaring an exact clock reports every stamp it wrote
 * as inside rather than hedging the ones that sit on an edge. The nearer of the two is the whole
 * question, and it is weighed against the same `PAIRWISE_FACTOR` a distance between two readings is
 * weighed against, so an edge claim and a span measurement cannot drift apart.
 */
function windowClaim(source: TimeSource, iat: number, from: number, to: number): WindowClaim {
  const stamped = declarationOf(source);
  const bound = source.uncertaintySeconds;
  if (bound === null) {
    return { state: 'bound-unknown', stamped };
  }
  const marginSeconds = Math.min(iat - from + 1, to - iat);
  return marginSeconds > PAIRWISE_FACTOR * bound
    ? { state: 'inside-window', stamped }
    : { state: 'at-edge', marginSeconds, stamped };
}

/**
 * Fourteen refusals, answering questions about five different things: the file on the
 * volume, the index beside it, a value being written now, the configuration it was opened with, and who
 * holds the directory.
 *
 * `STORE_CHAIN_BROKEN` is about the file on the volume: what is there no longer chains to itself, and
 * there is no safe way to serve from it. A short read, an unreadable volume and a corrupt file are
 * different answers to different questions, and only this one has no safe response.
 * `RECORD_STAMP_OUT_OF_RANGE` is about a value being written now: the stamp a caller is filing a
 * receipt under is not a whole number of Unix seconds this record layout can hold. It is reachable
 * because the stamp is handed to the store rather than read off a clock the store owns, and it belongs
 * to this union because the layout's 8-byte field is what sets the bound. An operator told their chain
 * is broken when the caller's time source is unreadable would go looking at the volume.
 * `RETENTION_WINDOW_UNHOLDABLE` is about a configuration: the durability bound and the period this store
 * was opened with cannot both be honoured at the traffic the file has already carried. It says which
 * bound is short and by how much, and it is refused at the opening rather than left for whoever reads
 * the shortfall out of the retained window afterwards.
 * `STORE_RECEIPT_KIND_MISMATCH` is about a file and a configuration that do not belong to each other: the log
 * holds a receipt record of a kind the reading was not made under, so its payload is not the receipt the
 * reading was made for and a period read out of it belongs to the other kind. Refused at the reading, at
 * the record where the disagreement first shows, because the mixture is the state where the deployment's
 * retention answer stops being readable off the artifact.
 * `RECORD_BOUND_OUT_OF_RANGE` and `RECORD_BOUND_REDUNDANT` are both about the one number a bounded
 * record states, and they are kept apart because the operator's fix is different for each: one is a
 * number no 4 byte field can hold, the other is a number at or above the store's own durability window,
 * which is what retires the record, so the file drops it no later than the instant the record claims to
 * still be kept and a bound stated that way could never be seen to bind. The first is refused for the
 * same reason `RECORD_STAMP_OUT_OF_RANGE` is: a value the layout cannot state is not a value a reading
 * of these bytes can be believed for, and on either arm that appends, a saturating write would publish a
 * period nobody chose.
 * `RETENTION_BOUND_OUT_OF_RANGE` is the same saturating field asked of the other number: the durability
 * bound a store was opened with, wider than the 4 byte field a trim record files a bound in, so the ceiling
 * would be filed as the setting and read back as a configuration nobody chose while the retention manifest
 * beside it copied the true number. It is answered at the opening, at the call that constructs the in-memory
 * twin, and on the command line as a usage refusal naming the flag an operator typed, all of them before a
 * byte of the file is touched. It is not either of the two record bounds above, which refuse a period a
 * record is being filed with and answer at the encoding that record goes through, and it is not
 * `RETENTION_WINDOW_UNHOLDABLE`, which weighs two configured numbers against the traffic the file has already
 * carried while this one weighs one number against a field.
 * `STORE_DIRECTORY_OWNED` and `STORE_OWNER_UNCLEAR` are both about the directory rather than about a
 * byte in it, and they are kept apart because the operator's road out is different for each. The first
 * names a holder the caller can see is running: two processes appending to one log fork the chain, so
 * one of the two has to stop, and it is the one that arrived. The second names a claim this opening
 * could not read as a holder at all, which is neither safe to serve beside nor safe to overwrite on a
 * guess, because a takeover of a claim that was not stale is the same fork wearing the words recovery.
 * Both refusals are raised before the log is opened, so neither has read a record or moved a byte, and
 * the first is what an inspection of a copy answers a live holder with as well as an opening.
 * `STORE_SIDECAR_SEAL_UNMATCHED` is about the index rather than the log, and it is the one refusal here
 * that says a witness was found and declined for what it claims rather than for being unreadable. An
 * index binds itself to the chain it sealed by naming the head that run chains from, and a reading
 * recomputes that head from the log's own bytes: where the two agree the index speaks for this content
 * whichever file it sits in, and where they do not the index was sealed against bytes this copy never
 * held. An opening answers that by walking the file, which is what every declined index costs and needs no
 * code; the refusal belongs to the inspection of a carried copy, which writes nothing, re-derives the
 * whole chain to answer at all, and has no walk to fall back to. It is raised after the log was read and
 * no byte was moved, and the copy is left exactly as it arrived.
 * `STORE_COMPACTION_HELD_BY_READER` is about a reader rather than a writer, and it is raised after the
 * wait that a reader can be sat out rather than instead of it. A compaction puts down every handle this
 * store holds before it moves the compacted bytes over the live file, so a volume that still refuses the
 * move is refusing somebody else's open handle: another store over the same directory in this process,
 * or a process reading the file to audit or back it up. A Windows volume answers that with a refusal and
 * a POSIX one completes the move underneath the handle, which is why the wait is the whole of the fix on
 * one platform and untestable on the other. The refusal is the limit of the wait stated as a code rather
 * than left as whatever the volume's own error string happens to say.
 * `STORE_INDEX_DISAGREES` is about the index beside the file rather than about either half on its own: the
 * reading holds positions the store derived from one set of bytes and the read answered from another, so the
 * record at that position is not the record that indexing named. It is the short read the first paragraph
 * above declines to call a broken chain, and it is not `STORE_SIDECAR_SEAL_UNMATCHED` either, because that
 * one weighs a seal a carried copy's header states and this one weighs a position the reading already
 * trusted. Either reader meets it: an opening at its own record reads and at the rewrite it runs after a
 * window, and an inspection at the single record it reads back.
 * `STORE_LOG_UNREACHED` is about the file on the volume being there or not: an inspection read the log, said
 * so in its own answer, and then found nothing at that path when a record was asked of it. The chain figures
 * it already stated stand, because they were read off bytes it held, and what is refused is one record this
 * reading can no longer reach. An opening never answers with it, because an opening that cannot open the path
 * has no inspection to complete.
 * `STORE_ID_TAKEN` is about the name a write is handed rather than about the bytes behind it, and it is the
 * one refusal here that weighs that name against what the store's own index states. It answers at the
 * caller's turn, before a byte of the record in question is read or written, which is the turn the two
 * refusals of a field no record can state answer at too; what is this one's own is that the answer comes off
 * what the store files rather than off a width a record holds. The refusal follows a name the index states,
 * because that name is what a later read asks for, so a second record behind it would be a receipt nobody can
 * ask for, chained and unreachable. A name is taken at the turn the append that first spoke it was settled, so
 * a filing arriving before that answer is not yet a name the durable index states, and `put` states that
 * boundary in full. Bytes identical to the record the name denotes answer the caller with nothing done, because
 * the record they ask for is already on the volume; any other bytes are refused at the turn their caller
 * asked, and the message names where the filed record sits: a byte offset into the log on the durable engine,
 * a chain position on the in-memory one. It is not `RECORD_ID_OUT_OF_RANGE`, which refuses a name the layout
 * cannot spell at all rather than one already spoken, and not `STORE_INDEX_DISAGREES`, which is the index
 * failing to describe the file rather than a write arriving for a name the index states it holds.
 * `RECORD_ID_OUT_OF_RANGE` is about a value being written now, the sibling of
 * `RECORD_STAMP_OUT_OF_RANGE` for the other field a record states in a bounded width: an id longer than the
 * layout's 2-byte length field cannot be spelled in a record at all, and it is handed to the store rather
 * than derived by it, which is what makes it the caller's to fix. Nothing was written and no chain moved.
 */
export type StoreErrorCode =
  | 'STORE_CHAIN_BROKEN'
  | 'RECORD_STAMP_OUT_OF_RANGE'
  | 'RECORD_ID_OUT_OF_RANGE'
  | 'RETENTION_WINDOW_UNHOLDABLE'
  | 'STORE_RECEIPT_KIND_MISMATCH'
  | 'RECORD_BOUND_OUT_OF_RANGE'
  | 'RECORD_BOUND_REDUNDANT'
  | 'RETENTION_BOUND_OUT_OF_RANGE'
  | 'STORE_DIRECTORY_OWNED'
  | 'STORE_OWNER_UNCLEAR'
  | 'STORE_SIDECAR_SEAL_UNMATCHED'
  | 'STORE_INDEX_DISAGREES'
  | 'STORE_LOG_UNREACHED'
  | 'STORE_ID_TAKEN'
  | 'STORE_COMPACTION_HELD_BY_READER';

export class StoreError extends Error {
  readonly code: StoreErrorCode;

  constructor(code: StoreErrorCode, detail: string) {
    super(`${code}: ${detail}`);
    this.name = 'StoreError';
    this.code = code;
  }
}

/**
 * The two bounds one compaction ran under, as a reading of a store's bytes states them. Both members are
 * optional because absence is the statement that the record named no such bound, and a trim record has one
 * spelling for the two states behind that: section 5.2 of `docs/receipt-spec.md` publishes a zero in a
 * trim's four bound bytes as "no such bound was configured", which is what `trimEvent` folds to an absent
 * member, and section 5.3 publishes the document this shape mirrors. A reader moving between the two
 * converts that one thing and nothing else.
 *
 * So a deployment that configured a cap of zero and one that configured nothing at all reach a reading as
 * one record and as one answer here: nothing in a trim record, and nothing in this shape, separates a store
 * that undertook to keep nothing from one that undertook to keep nothing in particular. That is a limit of
 * the published layout rather than of this reading, and whoever needs the distinction asks the configuration
 * that travelled with none of these bytes.
 */
export interface RetentionBound {
  readonly maxAgeSeconds?: number;
  readonly maxCount?: number;
}

/** One compaction: when space was reclaimed, what left, and under what policy it left. */
export interface TrimEvent {
  readonly at: number;
  readonly byAge: number;
  readonly byCount: number;
  readonly under: RetentionBound;
}

/**
 * What a retention manifest states about the chain and about the receipts no longer in it.
 *
 * `anchor` is the digest the oldest retained receipt was chained from, which is where a reader
 * holding only a pack starts recomputing forward to `head()`. `retired` is the only place the
 * store says which bound removed what, because `window()` reports the surviving set and cannot
 * report why anything is missing from it.
 */
export interface ChainState {
  readonly anchor: Uint8Array;
  readonly retired: {
    readonly byAge: number;
    readonly byCount: number;
    readonly trims: readonly TrimEvent[];
  };
}

/** What a store's retained set says about the window it is holding, bounds inclusive. */
export interface RetainedWindow {
  readonly from: number;
  readonly to: number;
  readonly count: number;
}

/**
 * What one opening did to the directory it was handed, stated from the moment it did it.
 *
 * A log that loses an unfinished record comes back shorter with no byte in it saying so, so an operator
 * comparing a carried copy to the volume it came from has only this account to weigh the difference by.
 */
export interface StoreOpenReport {
  /**
   * Bytes the log held when this opening read it. Zero where it held nothing, whether this opening
   * created the file or found it empty, because no member of this report tells the two apart.
   */
  readonly bytesBefore: number;
  /** Bytes the log held when this opening stopped with it. */
  readonly bytesAfter: number;
  /** Bytes of unfinished record cut off the log's end, and zero where nothing was cut. */
  readonly partialTailBytes: number;
  /**
   * How this opening came to hold the directory. `not-taken` describes a reader that writes no claim and
   * a store with no directory behind it; a live holder is a refusal rather than an outcome here.
   */
  readonly claim: 'created' | 'taken-over' | 'already-held' | 'not-taken';
  /** The claim a takeover moved aside, copied out of it before the move rather than read back after. */
  readonly tookOverFrom?: { readonly pid: number; readonly host: string; readonly claimedAt: string };
}

/**
 * What a receipt store answers about the bytes it holds, and the whole of what an inspection is able to
 * answer.
 *
 * No member of the handle `inspectFileReceiptStore` hands back moves a byte of the file it reports on, and
 * that is a fact about what that function opens the file as rather than something this type takes away
 * from a member: a store is this plus the members that append, retire and claim, so a live store is a
 * reader wherever one is wanted and a reader is never a store. The guarantee a type can hold is the one
 * beside the caller: a value of this type hands it no member to repair what it is reading with, so every
 * figure it reports is a figure it read. The subset is a type rather than a convention for that reason,
 * because an inspection reports the deployment's figures from a copy, and a caller that could produce them
 * would be reporting a number it had made.
 */
export interface ReceiptStoreReader {
  get(id: string): Promise<Uint8Array | null>;

  /**
   * The window a reader answers, as inclusive bounds and a count.
   *
   * Which set that is turns on which reader answers, and the two are kept apart on purpose. The file
   * engine and the memory engine are the two live arms: each cuts the set by the instant its own source
   * reads, together with the age and count bounds it was configured with, so what it names is the set it
   * serves at the moment it is asked. A store idle past its period answers zero bounds beside a count of
   * zero rather than the figures its last write left behind. The handle `inspectFileReceiptStore` hands
   * back answers the other set: a copy carries no reading of a clock and no configuration to age against,
   * so its window is whatever its bytes hold, never narrower than what the deployment serves and wider
   * whenever a stamp aged out before the append path compacted it away.
   *
   * Neither answer turns on how wide a query is. The serving bound sizes a walk's working set and retires
   * nothing, which is the rule `range()` states for its own membership, and only a durability bound
   * chooses the set either arm names. A live arm answers for its own clock rather than for its last write
   * because a retention manifest quotes these figures to a reader that cannot tell the two apart, and an
   * inspection quotes them of bytes it can retire nothing from.
   */
  window(): Promise<RetainedWindow>;

  /** Head of the hash chain. Publishing it is what makes deletion detectable. */
  head(): Promise<Uint8Array>;

  /** The anchor and the retirement history, which `window()` and `head()` cannot supply. */
  chainState(): Promise<ChainState>;

  /**
   * Every receipt stamped in a half-open interval, in the order they were chained, for packs.
   *
   * The set is the store's retained set intersected with the interval, whatever the serving bound is:
   * the bound sizes a walk's working set and does not choose which receipts a caller is told about.
   *
   * Two clock questions are settled on this path and they have different witnesses, so a reader is
   * better off not conflating them. Whether a record is named at all is the store's own reading of its
   * clock: the retained set is cut by the instant this opening's source reads and by the age and count
   * bounds it was configured with, and neither cut weighs a stamp against a declared width, so a record
   * this store keeps is named whatever its payload says about where its stamp came from.
   *
   * What the claim beside a named record states depends on which of the three readers answers, and the
   * three say different things on purpose. The file engine and the memory engine are the two live arms:
   * each carries the source the record's payload discloses and weighs the nearer edge against the width
   * that same disclosure states, so a store that rotated its time source serves the earlier records under
   * the clock they were stamped from rather than under the one now configured. The handle
   * `inspectFileReceiptStore` hands back is the third answer: it states the name a record carries and
   * declines the width, because a copy holds no live reading of that source to weigh an edge against, so
   * its claim is `bound-unknown` with a null bound even where the record states one.
   *
   * A name beside a record that differs from what `timeSource()` answers is what a healthy rotation looks
   * like on the two live arms, and neither of them reconciles it. The handle an inspection hands back
   * answers no `timeSource()` at all, which is why its claim states a name and declines a width.
   *
   * A record whose payload this build cannot decode is declined rather than served under a borrowed clock: a
   * claim has no honest source to state for a stamp no reader can open, and the configured clock is not one
   * that record was read from. The walk still hands over every record it proved, including the ones that
   * stand behind the declined one in the chain, and states what it declined beside them as `refusal`, in the
   * shape `ReceiptRange` gives.
   */
  range(from: number, to: number): ReceiptRange;

  /**
   * What one reading of the store changed, stated from the moment it was done.
   *
   * For the handle `inspectFileReceiptStore` hands back that reading moved no byte: the claim on the
   * directory is read and answered as `not-taken` whatever it named, the log is answered as long as the
   * inspection found it, and a tail read past and left in place is no bytes moved rather than the length
   * of a residue nobody moved. A directory holding no log is answered by the same figures as one holding
   * an empty log, because each is a log that yielded no record and no figure here turns on which. Which
   * of the two a directory was, and how many bytes its last whole record left behind, are an
   * inspection's to state: a report says what one handle did, and an inspection says what the bytes are.
   *
   * That handle answers with one value, built when the handle was built, frozen, and handed back by every
   * call: two callers of one inspection are told one account of one reading, and nobody holding it can
   * edit a figure after it was stated. An engine that never met a file answers the same members from a
   * fresh literal per call, and stays doing so, because there is no reading of a volume for a single
   * value to be the account of.
   */
  openReport(): Promise<StoreOpenReport>;
}

/**
 * What one inspection says the bytes of a copy are, in three accounts kept apart on purpose.
 *
 * A report states what one handle did to a directory. This states what a directory holds, and every figure
 * in it is answered from the whole log rather than from anything the volume saved about it: no figure here
 * is read out of the index beside that log. One member is read off that saved state and decides no other:
 * `index` states which file the header names, and which chain it binds itself to, as two facts about bytes
 * this reading neither wrote nor weighed a number against. It is not a verdict on whether the witness is
 * believed. Belief belongs to the door that reads a checkpoint, and it rests on the head the header states
 * agreeing with the head this log's own bytes recompute, which is why a copy whose index crossed unchanged
 * from the volume that wrote it answers `for-another-file` about the file the header names and is still
 * believed for its chain. The three quiet arms say what was met rather than what was trusted: this log's
 * number, another file's number, and no log whose number to ask. Where the binding matches no head this
 * reading reached, there is no arm, because the answer is a refusal naming the two heads: an inspection
 * writes nothing, re-derives the whole chain to answer at all, and has no walk to fall back to.
 *
 * The accounts are not added to each other anywhere. `held` is what this reading found chained in the
 * file, `served` is one entry per compaction the file wrote down, and the three names of
 * `undeterminable` are what no byte of a copy can say. Section 5.3 of `docs/receipt-spec.md` keeps a
 * manifest's `retained` and `retired` apart as two members for the same reason this shape does: one states
 * what the store holds and the other what left, so a store that gave receipts back and a store that never
 * held them are two states a deployment answers for differently, and one integer across both is a figure
 * nobody can weigh against a volume.
 */
export interface StoreInspection {
  /**
   * What the copy holds now, and the span its stamps cover.
   *
   * `records` counts the receipt records the walk chained, and `bytes` is the length of the log they were
   * read out of, which is more bytes than those records occupy: a leading run of trim records is bytes,
   * and so is the unfinished tail `residueBytes` states. The count is of records rather than of names
   * because the two are not one number wherever a name was filed twice, and a name can be filed twice in a
   * log this seam is asked to weigh: `put` refuses a taken id outright now, but it answers a name only
   * while its own index holds it, so re-filing one retirement gave up appends a second record behind the
   * name the index already released, and a copy carried from a build that wrote the takeover holds two
   * under a name it never released. Either way the chain carries both records and the index keeps one entry,
   * so a copy holding two records under one name answers two held records and one served window entry. The
   * two are read beside each other and never folded, because the fold would be a count no volume has.
   *
   * `from` and `to` are the inclusive bounds of the set the copy answers for, one entry per id, and a copy
   * holding no receipt answers null for both.
   * `window()` answers zero for the same directory, because a retention manifest states zero bounds beside
   * a count of zero and names the count as the member that decides whether `from` means anything, which is
   * section 5.3's rule for `retained`. An inspection is not a manifest and has no count member doing that
   * work beside these two, so it states the absence in the field rather than in a second field whoever
   * reads it has to remember to consult.
   */
  readonly held: {
    readonly records: number;
    readonly bytes: number;
    readonly from: number | null;
    readonly to: number | null;
  };

  /**
   * One entry per compaction this file wrote down, oldest first, each stating the bound that compaction
   * ran under off its own record.
   *
   * An empty list is the stated absence: nothing was compacted. It is not the same fact as a list of
   * entries whose `under` names no bound, which is a file whose compactions each wrote a record stating
   * none, and a shape that could hold only one of the two could not tell an operator which of the two
   * happened. The names are the whole of that difference, so an entry states a bound by carrying its name:
   * a member left present with nothing behind it says the same thing twice and answers nothing.
   *
   * What a record has no spelling for is a cap of zero. Section 5.2 publishes a zero in a trim's four bound
   * bytes as "no such bound was configured", so a compaction that ran under a zero period and one that ran
   * under no period at all arrive as one entry naming nothing, and this answer states the record rather than
   * guessing at the configuration behind it.
   *
   * `records` is what that one compaction gave up, its two causes counted together, because the record
   * beside it states which of the two bounds was in force and the count that left is the figure an
   * operator weighs against a window. No total is taken across entries: the trims a file holds can be
   * four compactions under four different bounds, and one number over them is a bound nobody configured.
   */
  readonly served: readonly {
    readonly at: number;
    readonly records: number;
    readonly under: RetentionBound;
  }[];

  /**
   * Bytes this reading found past the log's last whole record, counted and left exactly where it found
   * them.
   *
   * It is named apart from `partialTailBytes` because the two answer different questions and only one of
   * them is about a repair: that member counts bytes an opening cut off an end, and this counts bytes an
   * inspection read past and could not chain. A reader that reported this figure as a tail it moved would
   * be telling an operator that a copy was shortened when nothing was taken from it.
   */
  readonly residueBytes: number;

  /**
   * Whether the directory held a log at all.
   *
   * A copy whose file went missing in the transfer and a store that was opened and never issued a receipt
   * answer the same `held` figures, and the whole of what this seam is for is weighing a copy against the
   * volume it came from. One word says which of the two the operator is looking at; nothing else in this
   * answer, and nothing in `StoreOpenReport`, does.
   *
   * `'absent'` is carried by one witness and nothing else: the directory answered a listing of itself and
   * named no such entry. A path that names no directory, a file named where a directory was meant, a
   * directory that cannot be listed and an entry that cannot be read are four different mistakes and none of
   * them is a transfer that lost a file, so each raises and names the errno the volume gave rather than
   * adding a third word for a reading that has no bytes to state. A hedge about bytes nobody met is a
   * sentence an operator acts on with the wrong file in hand.
   */
  readonly log: 'present' | 'absent';

  /**
   * Whether this copy holds an index beside its log, and which file that index's own header speaks for.
   *
   * The answer is read off two things and nothing else: a listing of the directory, and the header of the
   * file that listing names. `'absent'` carries the one witness `log` carries its own absence on, that the
   * directory answered a listing of itself and named no such entry. `'for-this-log'` states that a header
   * this reading met declares this layout, the record kind this reading was made under, and the number this
   * volume carries for the log it read, and that the chain head it binds its run to is the head these bytes
   * recompute. `'for-another-file'` is every other header the reading met: one naming another file while
   * stating this copy's own chain, one stating a version or a kind this build reads no entries for, one too
   * short to state either. `'beside-no-log'` is a header that states this layout and this kind and has no log here
   * to be weighed against: the copy holds the second file and not the first, so the number in that header is
   * a claim about a file this reading never met the number of. An entry the listing named and this reading
   * could not open or read is refused and names the errno, which is the same rule `log` states a mistake
   * under, and a directory that gave up no listing is refused the same way for both files at once.
   *
   * Nothing in this answer is read out of what the index says the log holds. One thing is weighed against
   * it: the head a version 3 header binds its run to, against the head this reading recomputes from the
   * log's own bytes, and a binding that matches no head this copy reached is refused by name rather than
   * answered with a word. Believing an index for its entries takes chaining every block beneath this header
   * and re-hashing the record its checkpoint ends on, which is what an opening holding the claim on the
   * directory does and what a reading that writes no byte never will. So this member states that a witness
   * sits here, and leaves what it witnesses to a reader that can complete the proof.
   */
  readonly index: 'for-this-log' | 'for-another-file' | 'beside-no-log' | 'absent';

  /**
   * The three things a copy cannot be asked, named rather than left absent.
   *
   * `hold` is the suspension an opening is handed, `serving` is the bound that sizes a query's working
   * set, and `timeSource` is the clock the reading deployment consults. Each belongs to a configuration
   * that travelled with none of these bytes, which is why they are stated here instead of answered: the
   * period a bounded record carries is a store's decision about one record, and a payload's `sd` names the
   * source that stamped one record, and neither is the deployment's answer to any of the three.
   *
   * A fixed tuple rather than a list computed from what the walk found, because the three names do not
   * come and go with the bytes, and a type that states all three is what stops a later change from
   * defaulting one of them quietly and reporting the default as a reading.
   */
  readonly undeterminable: readonly ['hold', 'serving', 'timeSource'];

  /** The chain head this reading recomputed, in lowercase hex: the same 64 characters a manifest writes. */
  readonly head: string;
}

/**
 * The one value `undeterminable` answers with, written down once so a name cannot be dropped from an
 * answer without dropping it from the type too.
 */
const UNDETERMINABLE: readonly ['hold', 'serving', 'timeSource'] = Object.freeze(['hold', 'serving', 'timeSource'] as const);

/**
 * The reader, and the one question that belongs to a carried copy and to nothing else.
 *
 * `inspect()` is deliberately not a member of `ReceiptStoreReader`. That interface is what a live store
 * already satisfies, and a live store was configured: it knows the hold it was handed, the serving bound
 * it walks against and the clock it reads, so forcing these three names on it would make it state a thing
 * about itself that is false. The names are unreachable from the bytes of a copy, not from a process that
 * read the clock this morning, and this is the interface of the one that only has the bytes.
 *
 * Nothing a live engine gains: a store satisfies the reader and answers the reader's six members, and an
 * inspector is what `inspectFileReceiptStore` hands back, which is the handle that cannot write and so has
 * no configuration to answer from.
 */
export interface ReceiptStoreInspector extends ReceiptStoreReader {
  /**
   * What the bytes of this copy are, answered without reading a clock, consulting a configuration or
   * writing a byte.
   *
   * One value, built when this handle was built and handed back by every call, for the reason
   * `openReport()` gives beside its own sentence: two inspections of one copy are one account of one
   * reading, and nobody holding the answer can edit a figure after it was stated.
   */
  inspect(): Promise<StoreInspection>;
}

export interface ReceiptStore extends ReceiptStoreReader {
  /**
   * Files one receipt and settles once a sync has reached the bytes of its record.
   *
   * One sync answers for the run of appends whose bytes it reached, so several callers can be settled by
   * one sync and none is settled by a sync that stopped short of its record. A sync that refuses settles
   * the callers it was covering and leaves the callers behind it to a sync of their own.
   *
   * An id this store already files answers three ways, and both engines answer them alike once the index
   * states the name. A name the index does not hold appends, as any first record does. A name it holds,
   * handed bytes that fold to the digest the index holds for it, is answered as a no-op: the record asked
   * for is on the volume already, so no record is written, no entry moves and the log does not grow. A name
   * it holds, handed other bytes, is refused with `STORE_ID_TAKEN` at the turn its caller asked, and the
   * volume is left exactly as it was: no frame, no entry moved, no head advanced. What a record is made of,
   * and why the fold is the answer, is the `prev` member's own sentence. A name retirement gave up is a
   * name this store does not hold, and filing it again appends, which is how one id comes to sit twice in a
   * log the index counts once. The fold is weighed against that index and nothing else, and the two engines
   * fill theirs at different instants: the in-memory one at the call, this one when the window carrying the
   * bytes has been answered, because a record names a predecessor and a window that refuses takes its bytes
   * back out of the file, so no fold fixed before the answer is one this store stands by. So two calls for
   * one id arriving before an answer append twice here where the in-memory engine refuses the second, and a
   * name is taken at the turn the append that first spoke it was settled.
   */
  put(id: string, receipt: Uint8Array, iat: number): Promise<void>;

  /**
   * How many entries of the retained set the suspension this opening was handed keeps that the
   * configured bounds alone would have given up. Zero where no suspension was handed, because a store
   * that consulted nothing keeps exactly what its own bounds say.
   *
   * It is a reading beside `window()` rather than a member of it: that one is what a retention manifest
   * states, and a count derived from a predicate this file never inspects belongs to no published
   * format. The answer is the unheld pairing of the same index at the same instant, so what a caller is
   * told is this store's own arithmetic rather than a number somebody passed in beside it.
   */
  retainedBySuspension(): Promise<number>;

  /**
   * The source this store reads, as it was declared when the store opened.
   *
   * Two witnesses state where a stamp's instant came from, and this member is the deployment's half of
   * the pair rather than the record's. The signed payload carries the other: section 3's member table in
   * `docs/receipt-spec.md` states `sd` as where the issuance instant came from and what that source declares
   * about itself, so the pair a served claim is written from is read out of the record's own bytes, and a
   * `range()` walk needs nothing handed to it beside them. This member answers what the opening was
   * configured to read: the instant that ages the retained set, and the width an opening weighs a held
   * window against. Where the two differ, this deployment changed its clock after a stamp was taken, and
   * neither answer corrects the other. The period a bounded receipt record carries is a third thing and
   * has its own byte: it states how long the record is kept, which is the store's decision about that
   * record, and never how far the stamp on it can be from the instant it names.
   */
  timeSource(): StampDeclaration;

  /**
   * What this opening changed, as it was recorded at the change rather than read off the file again.
   *
   * Asked whenever a caller wants to know, and answered from the opening: bytes appended since are not
   * this answer, because a log's length says nothing about what a repair cut from its end. The three
   * figures measure a log file, so an engine with none behind it answers the zeros an empty log answers
   * with, whatever records it is holding.
   */
  openReport(): Promise<StoreOpenReport>;
}

/**
 * A record's stamp is written by a caller that chose the instant, so the store has to say what it can
 * hold rather than discover the answer in a Buffer range error after the receipt was signed and, on a
 * stream, after the bytes reached the client.
 *
 * The bound is the largest integer a JavaScript number carries exactly, not the 8-byte field's own
 * maximum. A stamp past it would fit the field and still be a different instant than the one the
 * caller named, because the number arriving here has already been rounded, and a chain that records a
 * rounded stamp cannot be recomputed from what a reader holds. Fractions and negatives are refused for
 * the same reason in the other direction: the layout has no spelling for either, and a stamp the record
 * cannot state is not a stamp.
 */
function assertStamp(iat: number): void {
  if (!Number.isInteger(iat) || iat < 0 || iat > Number.MAX_SAFE_INTEGER) {
    throw new StoreError(
      'RECORD_STAMP_OUT_OF_RANGE',
      `a receipt stamp of ${String(iat)} is not a whole number of Unix seconds between 0 and ${String(Number.MAX_SAFE_INTEGER)}, so no record this store writes can state it`,
    );
  }
}

/**
 * The byte a record's `kind` field carries for one configured kind of receipt record, and how many of
 * that record's payload bytes the period this kind states takes.
 *
 * Both are read off one byte rather than off the configuration, because the two answers have to agree
 * for every record a scan touches whether or not the configuration does: a width that disagrees between
 * the scan, the index, the append and a checkpoint's re-read serves a receipt from the wrong byte of the
 * file rather than failing loudly, and four sites deriving it from the same ternary is four chances to
 * write a fifth.
 */
function receiptKindByte(kind: ReceiptRecordKind): number {
  return kind.kind === 'bounded' ? KIND_RECEIPT_BOUNDED : KIND_RECEIPT;
}

function boundBytesOf(kindByte: number): number {
  return kindByte === KIND_RECEIPT_BOUNDED ? BOUND_BYTES : 0;
}

/**
 * The sentence one kind earns in a refusal, with the period the bounded kind states beside it.
 *
 * One sentence for both sides of a disagreement, because the store's own configuration and a record's
 * bytes answer the same question, and a message that spelled the unbounded kind two ways would leave a
 * reader wondering whether the second spelling meant something the first did not. A kind byte the
 * framing defines no reading for is named as such rather than thrown for: it is a byte out of a file,
 * the answer to it is a refusal this store already raises, and a second failure on the way to saying the
 * first would leave the operator with a message about nothing.
 */
function kindSentence(kindByte: number, boundSeconds: number | null): string {
  if (kindByte === KIND_RECEIPT) return 'the receipt kind, which states no period';
  if (kindByte === KIND_RECEIPT_BOUNDED) {
    return `the bounded kind, stating a ${String(boundSeconds)} second period ahead of its receipt bytes`;
  }
  return `kind ${String(kindByte)}, which this record layout defines no reading for`;
}

/**
 * What the reading was made under, in the same sentence a record's bytes are given. Both readers reach this
 * sentence, so it names no actor: an opening states the kind it appends, an inspection the kind its caller named.
 * A refusal states both sides because one of the two is wrong and the file cannot say which: name only the
 * record and an operator goes looking for an edit in the log, name only the configuration and they go
 * looking in their own config.
 */
function configuredKindSentence(kind: ReceiptRecordKind): string {
  return kindSentence(receiptKindByte(kind), kind.kind === 'bounded' ? kind.boundSeconds : null);
}

/**
 * The bytes a receipt record carries: the receipt whole for the kind that states no period, and the
 * period ahead of the receipt for the kind that does.
 *
 * The field is written rather than handed over as bytes, so the store that states a period is the only
 * thing that can put one in front of a receipt, and a caller filing a receipt cannot choose a kind by
 * accident of what it passed to `put`.
 */
function receiptPayload(receipt: Uint8Array, kind: ReceiptRecordKind): Buffer {
  if (kind.kind === 'receipt') {
    return Buffer.from(receipt);
  }
  const bound = Buffer.alloc(BOUND_BYTES);
  bound.writeUInt32BE(kind.boundSeconds);
  return Buffer.concat([bound, Buffer.from(receipt)]);
}

/**
 * Refuses a per-record period that no record should state.
 *
 * Two conditions, and the second is the one the ruling is for. A period outside the 4 byte field's
 * reach, or not a whole number of seconds, is a number the layout cannot carry: written as a saturating
 * counter it would state a period nobody chose, and left to `writeUInt32BE` it would surface as a Buffer
 * range error from inside an append, which is the same failure a stamp already refuses by name. And a
 * period at or above the store's own durability window states a bound that could never be reached:
 * retirement acts on `maxAgeSeconds`, so the window ends a record's life at or before the instant the
 * record says it should still be kept, and what is left is a bound nothing can test rather than a
 * statement about the file. Refusing keeps the two readings apart rather than letting a reader widen the
 * window to fit the record.
 *
 * A store with no durability period configured has no window for a period to reach, so any period the
 * field can hold is the whole of the retention statement that record carries.
 */
function assertReceiptKind(kind: ReceiptRecordKind, retention: ReceiptRetention | undefined): void {
  if (kind.kind === 'receipt') {
    return;
  }
  const boundSeconds = kind.boundSeconds;
  if (!Number.isInteger(boundSeconds) || boundSeconds < 1 || boundSeconds > MAX_BOUND_SECONDS) {
    throw new StoreError(
      'RECORD_BOUND_OUT_OF_RANGE',
      `a per-record retention bound of ${String(boundSeconds)} is not a whole number of seconds between 1 and ` +
        `${String(MAX_BOUND_SECONDS)}, which is all a bounded receipt record's 4 byte period can state`,
    );
  }
  const maxAgeSeconds = retention?.maxAgeSeconds;
  if (maxAgeSeconds === undefined || maxAgeSeconds > boundSeconds) {
    return;
  }
  throw new StoreError(
    'RECORD_BOUND_REDUNDANT',
    `a per-record retention bound of ${String(boundSeconds)} seconds sits at or above this store's ` +
      `durability window of ${String(maxAgeSeconds)} seconds, so the window retires the record first ` +
      `and the period could never bind: retirement drops a prefix at the window and reads no period off ` +
      `a record. Raise the window above the bound, set a bound below it, or run the receipt kind that ` +
      `states none`,
  );
}

/**
 * Refuses what no record can carry, whatever it chains from or lands at.
 *
 * An append is objected to at these two before its bytes join a run of appends: a record whose own
 * fields have no spelling would stop a window that was written beside eleven good ones, and a refusal
 * that reaches the caller asking is the one refusal that costs nothing.
 */
function assertRecordable(idBytes: number, iat: number): void {
  if (idBytes > MAX_ID_BYTES) {
    throw new StoreError(
      'RECORD_ID_OUT_OF_RANGE',
      `receipt id of ${String(idBytes)} bytes exceeds the ${String(MAX_ID_BYTES)} byte record limit`,
    );
  }
  assertStamp(iat);
}

/**
 * `Record = len:u32 || kind:u8 || prev:32 || iat:u64 || idLen:u16 || id || payload || digest:32`,
 * with `digest = sha256(everything between len and digest)`. `len` covers kind through digest.
 */
function encode(kind: number, prev: Uint8Array, iat: number, id: string, payload: Uint8Array): { frame: Buffer; digest: Buffer } {
  const idBytes = Buffer.from(id, 'utf8');
  assertRecordable(idBytes.length, iat);
  const stamp = Buffer.alloc(IAT_BYTES);
  stamp.writeBigUInt64BE(BigInt(iat));
  const idLength = Buffer.alloc(ID_LEN_BYTES);
  idLength.writeUInt16BE(idBytes.length);
  const body = Buffer.concat([Buffer.from([kind]), Buffer.from(prev), stamp, idLength, idBytes, Buffer.from(payload)]);
  const digest = Buffer.from(sha256(body));
  const prefix = Buffer.alloc(FRAME_LEN_BYTES);
  prefix.writeUInt32BE(body.length + DIGEST_BYTES);
  return { frame: Buffer.concat([prefix, body, digest]), digest };
}

/**
 * A compaction written down. The predecessor the record names is the digest of whatever physically
 * precedes it, which is the previous trim or the empty digest at the start of the file, so the run
 * of them chains and a reader can tell a removed or reordered retirement from an edited one.
 *
 * `payload = seam:32 || byAge:u32 || byCount:u32 || maxAgeSeconds:u32 || maxCount:u32`. The seam is
 * the digest the receipts the compaction kept were chained from, which no surviving record carries
 * and no reader can recompute. A bound of zero says none was configured: the field has no other way
 * to say it, and a reader has to tell "no cap" apart from a cap of one.
 */
function encodeTrimRecord(record: TrimRecord): Buffer {
  return encode(
    KIND_TRIM,
    record.prev,
    record.at,
    '',
    Buffer.concat([
      Buffer.from(record.seam),
      counter(record.byAge),
      counter(record.byCount),
      counter(record.maxAgeSeconds),
      counter(record.maxCount),
    ]),
  ).frame;
}

function decodeTrimRecord(prev: Uint8Array, at: number, payload: Buffer): TrimRecord {
  return {
    prev,
    at,
    seam: payload.subarray(0, PREV_BYTES),
    byAge: payload.readUInt32BE(32),
    byCount: payload.readUInt32BE(36),
    maxAgeSeconds: payload.readUInt32BE(40),
    maxCount: payload.readUInt32BE(44),
  };
}

/** The record states a bound of zero where the configuration states none, and the two meet here. */
function trimEvent(record: TrimRecord): TrimEvent {
  return {
    at: record.at,
    byAge: record.byAge,
    byCount: record.byCount,
    under: {
      maxAgeSeconds: record.maxAgeSeconds === 0 ? undefined : record.maxAgeSeconds,
      maxCount: record.maxCount === 0 ? undefined : record.maxCount,
    },
  };
}

/**
 * Which file a handle is on, in the volume's own terms: the volume it belongs to and the number that
 * volume carries for the file. Read off a handle rather than off a name, so it answers "which file is
 * this handle on" and never "which file does the path name right now".
 *
 * It is a fast path and not an identity, for two reasons no volume's number can answer away. The
 * number is an allocator's: delete one file and create another and the new one can be handed the
 * number the old one had. And it comes back through a JavaScript number, which on this host carries
 * the file reference past `Number.MAX_SAFE_INTEGER`, where representable values are two apart, so two
 * files living at once can be reported with the same number as easily as two dead ones can. What the
 * pair does answer is whether this handle is on the file the store last wrote, which is what lets a
 * walk follow the file a compaction moved over the path instead of refusing it, and the bytes a walk
 * then takes are checked against the index by `provedReceipt`.
 *
 * Size and the timestamps are deliberately not part of the pair. The store grows the file as a matter
 * of course, so a handle discarded for a different size would be an open per record again under
 * another name, and a backup or an archiver that only sets attributes moves a timestamp while leaving
 * every byte alone, which is an ordinary thing to happen to a log meant to live for years and is not a
 * reason to refuse a receipt.
 */
function serialOf(stats: Stats): string {
  return `${String(stats.dev)}:${String(stats.ino)}`;
}

/** What a scan has read so far, in the order the file holds it. */
interface Scan {
  readonly records: Map<string, Location>;
  readonly trims: TrimEvent[];
  /**
   * The kind of receipt record this scan was made under, which on the writing arm is the kind the store
   * appends and every receipt record in its file has to state. Carried on the scan rather than re-derived
   * from what the scan has met, because the refusal is about the configuration and the byte, not about
   * which record a reader happened to reach first: a trim record is not one of the two kinds and is not
   * counted against this.
   */
  readonly receiptKind: ReceiptRecordKind;
  /** What the next receipt has to name as its predecessor: the newest seam while the run lasts, then a digest. */
  expectedPrev: Buffer;
  /** The digest of the last record read, which is what the next trim record has to name. */
  lastDigest: Buffer;
  anchor: Buffer;
  /** The position the next record takes, which is one past the last record read. */
  seq: number;
  /**
   * The disclosure every receipt record this run has stated about its own stamp, or null while nothing has
   * been read that could state one. A walk that is filing an index sets it from each record's payload and
   * gives it up to null at the first record stating another pair, or one whose payload this build's decoder
   * does not open: the header a sealing writes carries this value, so a served walk can name a record's
   * stamp source off the header only where the sealing read that source off every record beneath it. A
   * reading that files no index decodes no payload for it and leaves this null, which is why the field is
   * settled where the entries are collected rather than at the scan.
   */
  sealed: StampDeclaration | null;
  trimRunEnd: number;
  /** The byte past the last complete record this scan read. */
  end: number;
}

function emptyScan(receiptKind: ReceiptRecordKind): Scan {
  const none = Buffer.alloc(PREV_BYTES);
  return {
    records: new Map<string, Location>(),
    trims: [],
    receiptKind,
    expectedPrev: none,
    lastDigest: none,
    anchor: none,
    sealed: null,
    seq: 0,
    trimRunEnd: 0,
    end: 0,
  };
}

/**
 * What one opening did to the end of its log, kept beside the opening rather than inside a scan: a
 * reading that fails after a truncate hands the file to a fresh walk, and the account outlives it.
 */
interface LogAccount {
  /** Bytes the log held before this opening touched it, and null until one of its readings measured it. */
  bytesBefore: number | null;
  /** Bytes between that length and where the reading this opening finished on stopped. */
  partialTailBytes: number;
}

/** Keeps the first length an opening measured, so a walk of a log it already cut cannot replace it. */
function foundLogBytes(account: LogAccount, length: number): void {
  account.bytesBefore ??= length;
}

/**
 * Notes the end a truncate is cutting the log down to, stated before the write runs because the bytes are
 * gone whether or not the call that took them reports it, and zero where the reading stopped past the
 * length the opening first measured.
 */
function cutLogTail(account: LogAccount, end: number): void {
  account.partialTailBytes = Math.max(0, (account.bytesBefore ?? end) - end);
}

/** The index, the head and the retirement state a scan read out of the file, in the store's own terms. */
function stateOf(scan: Scan, identity: string, account: LogAccount): StoreState {
  return {
    records: scan.records,
    head: scan.expectedPrev,
    size: scan.end,
    identity,
    nextSeq: scan.seq,
    stamped: sealedOf(scan),
    trimRunEnd: scan.trimRunEnd,
    anchor: scan.anchor,
    trims: scan.trims,
    dropped: { byAge: 0, byCount: 0 },
    logBytesBefore: account.bytesBefore ?? scan.end,
    logPartialTailBytes: account.partialTailBytes,
  };
}

/**
 * What a read state says about its chain: where a reader holding only a pack starts recomputing forward,
 * and everything that left before it. One function rather than one copy per engine, because the second
 * arithmetic drifts from the one that decides the answer.
 */
function chainStateOf(state: StoreState): ChainState {
  return {
    anchor: new Uint8Array(state.records.size === 0 ? state.head : state.anchor),
    retired: {
      byAge: state.trims.reduce((total, trim) => total + trim.byAge, state.dropped.byAge),
      byCount: state.trims.reduce((total, trim) => total + trim.byCount, state.dropped.byCount),
      trims: [...state.trims],
    },
  };
}

/**
 * Parses every complete record in `bytes`, which begins at position `base` in the store file, into
 * `scan`, and collects one entry per receipt when an index is being written beside the file.
 *
 * A scan can start anywhere that begins a record, given the state the records in front of it left
 * behind, which is what lets an opening resume from a checkpoint instead of reading from the first
 * byte. `base` is only ever what an error says the position of a record was: a record is indexed by
 * where the file holds it, not by where the buffer this scan was handed starts.
 *
 * From the first byte the chain has three rules and they are checked here, nowhere else: a receipt
 * record is of the kind the reading was made under, a receipt names the digest of the record the chain runs
 * through, and a trim names the digest of the record physically in front of it. All three are checked
 * against what the bytes say, so a hole in the middle of the chain, an edited digest and a log holding
 * two kinds of receipt record are refusals rather than a shorter history or a payload read from the
 * wrong offset.
 */
function parseRecords(bytes: Buffer, base: number, scan: Scan, entries: CheckpointEntry[] | null): void {
  // The byte of the kind the reading was made under, settled once: it does not change record to
  // record, and the refusal below reads a record's kind against it rather than against whatever the
  // scan has met.
  const readingKindByte = receiptKindByte(scan.receiptKind);
  const readingSentence = configuredKindSentence(scan.receiptKind);
  let at = 0;
  while (at + FRAME_LEN_BYTES <= bytes.length) {
    const position = base + at;
    const length = bytes.readUInt32BE(at);
    const body = at + FRAME_LEN_BYTES;
    const end = body + length;
    // Missing bytes are the one signature an interrupted append cannot fake, so this is the only
    // stop that is not a refusal: every record after it is unnamed, and a partial record nobody
    // holds an id for is worth less than the receipts sitting behind it.
    if (end > bytes.length) {
      break;
    }
    // From here the frame is whole, so anything that cannot be read out of it was written wrong
    // rather than cut short. Truncating here would delete the tail an editor meant to hide.
    if (length < MIN_BODY_BYTES) {
      throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a record claims a frame ${length} bytes long, which is too short to hold its own header`);
    }
    const idLength = bytes.readUInt16BE(body + KIND_BYTES + PREV_BYTES + IAT_BYTES);
    const idStart = body + HEADER_BYTES;
    const payloadStart = idStart + idLength;
    const payloadEnd = end - DIGEST_BYTES;
    if (payloadStart > payloadEnd) {
      throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a record's ${idLength} byte id does not fit inside its own frame`);
    }
    const kind = bytes.readUInt8(body);
    const prev = bytes.subarray(body + KIND_BYTES, body + KIND_BYTES + PREV_BYTES);
    const iat = Number(bytes.readBigUInt64BE(body + KIND_BYTES + PREV_BYTES));
    const digest = bytes.subarray(payloadEnd, end);
    if (!digest.equals(Buffer.from(sha256(bytes.subarray(body, payloadEnd))))) {
      throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a record's digest does not match its own bytes`);
    }
    if (kind === KIND_TRIM) {
      // A retirement is a fact about where the surviving receipts start, which is the front of the
      // file. Anywhere else it describes a hole in the middle as if it were intended.
      if (scan.seq !== 0) {
        throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a trim record follows a receipt`);
      }
      if (!prev.equals(scan.lastDigest)) {
        throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a trim record names a predecessor that is not the record in front of it`);
      }
      if (payloadEnd - payloadStart !== TRIM_PAYLOAD_BYTES) {
        throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a trim record carries ${payloadEnd - payloadStart} bytes where the layout states ${TRIM_PAYLOAD_BYTES}`);
      }
      const trim = decodeTrimRecord(prev, iat, bytes.subarray(payloadStart, payloadEnd));
      scan.trims.push(trimEvent(trim));
      // The survivors chain from the seam, not from the record that states it. Copied because a
      // view of the file read would hold the whole file open for as long as the store is.
      const seam = Buffer.from(trim.seam);
      scan.expectedPrev = seam;
      scan.anchor = seam;
      scan.lastDigest = Buffer.from(digest);
      scan.trimRunEnd = base + end;
    } else {
      const id = bytes.subarray(idStart, payloadStart).toString('utf8');
      const payloadBytes = payloadEnd - payloadStart;
      // How much of this record's payload belongs to the period it states rather than to the receipt,
      // read off the byte in the frame rather than off the configuration: this record's width is a fact
      // about its own bytes, and a walk made under the other kind still has to know how wide the
      // period it claims is before it can say whether the frame is telling the truth about itself.
      const boundBytes = boundBytesOf(kind);
      if (payloadBytes < boundBytes) {
        throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a bounded receipt record carries ${payloadBytes} payload bytes, which is fewer than the ${BOUND_BYTES} its own period needs`);
      }
      // The kind is settled before the chain link, because a record of the kind this walk was not made
      // under is not a record whose predecessor anything can interpret, and an operator told the file is
      // broken when the file belongs to a different kind of store would go looking for an edit that
      // never happened.
      if (kind !== readingKindByte) {
        throw new StoreError(
          'STORE_RECEIPT_KIND_MISMATCH',
          `receipt store refuses record ${id} at byte ${position}: it is ` +
            `${kindSentence(kind, kind === KIND_RECEIPT_BOUNDED ? bytes.readUInt32BE(payloadStart) : null)}, ` +
            `and the reading was made under ${readingSentence}. A store's log holds receipt records of one kind, ` +
            `because what the deployment keeps has to be readable off the file it keeps it in; trim ` +
            `records are the store's own bookkeeping and are not one of the two kinds`,
        );
      }
      if (!prev.equals(scan.expectedPrev)) {
        throw new StoreError('STORE_CHAIN_BROKEN', `receipt store chain is broken at byte ${position}: a record names a predecessor that is not the one before it`);
      }
      const entry: CheckpointEntry = {
        recordStart: position,
        seq: scan.seq,
        iat,
        id,
        idLength,
        length: payloadBytes,
        // Copied out of the file read for the same reason the seam is: a view of it would keep the
        // whole file alive for as long as the store is.
        digest: Buffer.from(digest),
      };
      // The predecessor this record names, taken before the walk moves on and read off the run in front of
      // it rather than off the frame: the two were just weighed against each other, and the frame's half is
      // a view of bytes this reading read whole while the index outlives them.
      const predecessor = scan.expectedPrev;
      scan.expectedPrev = entry.digest;
      scan.lastDigest = entry.digest;
      scan.records.set(entry.id, locationOf(entry, boundBytes, predecessor));
      // Read for an index only: a sealing that means to state one disclosure pair in its header has to
      // have read what every record beneath that header says, and a reading that files no entries is asked
      // for no such statement. The receipt bytes start where the period this kind states ends.
      if (entries !== null) {
        noteDisclosure(scan, disclosedSourceOf(bytes.subarray(payloadStart + boundBytes, payloadEnd)));
      }
      entries?.push(entry);
      scan.seq += 1;
    }
    at = end;
    scan.end = base + end;
  }
}

/**
 * Reads every complete record of the store file and checks that they chain.
 *
 * A trailing partial record is repaired rather than failed: it is what an append interrupted by
 * a crash leaves behind, and it can never verify because its bytes never all arrived. Left in
 * place it would cost more than the one record it is, because the walk stops where it cannot
 * read and so hides every record appended after it. Dropping it costs a receipt nobody was
 * given the id for.
 */
async function walk(path: string, file: FileHandle, entries: CheckpointEntry[] | null, receiptKind: ReceiptRecordKind, account: LogAccount): Promise<StoreState> {
  // Taken before the bytes, from the same handle that reads them, so the index and this statement
  // about which file it describes are answers about one and the same file.
  const identity = serialOf(await file.stat());
  const bytes = await file.readFile();
  const scan = emptyScan(receiptKind);
  // The length this walk read, taken from the same buffer the records are parsed out of, so the figure
  // an opening reports is one the file was measured at rather than one inferred from what survived.
  foundLogBytes(account, bytes.length);
  parseRecords(bytes, 0, scan, entries);
  if (scan.end < bytes.length) {
    // By path, not through the handle: an append-mode handle cannot set the end of a file.
    cutLogTail(account, scan.end);
    await truncate(path, scan.end);
  }
  return stateOf(scan, identity, account);
}

/** Reads a span of the store file, or as much of it as the file actually holds. */
async function readSpan(file: FileHandle, from: number, length: number): Promise<Buffer> {
  if (length <= 0) {
    return Buffer.alloc(0);
  }
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await file.read(buffer, 0, length, from);
  return bytesRead === length ? buffer : buffer.subarray(0, bytesRead);
}

/** What one sidecar header states, read by the only two readers that weigh it. */
interface SidecarHeader {
  /** The byte the first block starts at, which is also what the first block chains from. */
  readonly headerEnd: number;
  /** The volume pair the sealing had open, in the store's own terms. A statement about a file, not about bytes. */
  readonly identity: string;
  /** The chain head the sealed run chains from, which is what a reading weighs its own recomputation against. */
  readonly sealHead: Buffer;
  /** The disclosure pair every record beneath this header states, or null when the header claims none. */
  readonly sealed: StampDeclaration | null;
}

/**
 * Reads one sidecar header, or says that this build reads no such layout.
 *
 * The whole of the guard is here so that an opening resuming from an index and an inspection of a carried
 * copy ask the same questions of the same bytes and cannot drift into two dialects about what a header
 * states. Nothing on this path weighs the header against the log: the caller holds the log, the number, or
 * neither, and decides what a header it can read is good for.
 *
 * A header naming no store file is refused rather than read as naming an empty one, because the field is
 * the index's own statement of what it sits beside and an index that says nothing about that was not
 * written by this store. `boundState` and the bound beside it are read as one statement: a header that
 * says nobody measured and carries a number anyway states two, and the reader that guessed between them
 * would be choosing a claim about a clock. Nothing here asks whether a block follows the names: that is a
 * question about what the file holds beyond the header, and only the reader that goes on to walk blocks
 * has an interest in it.
 */
function readSidecarHeader(bytes: Buffer, receiptKind: ReceiptRecordKind): SidecarHeader | null {
  if (
    bytes.length < SIDECAR_HEADER_BYTES ||
    bytes.subarray(0, 4).toString('utf8') !== SIDECAR_MAGIC ||
    bytes.readUInt16BE(4) !== SIDECAR_VERSION ||
    bytes.readUInt8(6) !== receiptKindByte(receiptKind)
  ) {
    return null;
  }
  const identityLength = bytes.readUInt16BE(7);
  const sourceLength = bytes.readUInt16BE(SIDECAR_SOURCE_LEN_OFFSET);
  const boundState = bytes.readUInt8(SIDECAR_BOUND_STATE_OFFSET);
  const boundSeconds = bytes.readUInt32BE(SIDECAR_BOUND_SECONDS_OFFSET);
  const headerEnd = SIDECAR_HEADER_BYTES + identityLength + sourceLength;
  const unmeasured = boundState === SIDECAR_BOUND_UNMEASURED && boundSeconds === 0;
  if (
    identityLength === 0 ||
    (boundState !== SIDECAR_BOUND_MEASURED && !unmeasured) ||
    (sourceLength === 0 && !unmeasured)
  ) {
    return null;
  }
  const identity = bytes.subarray(SIDECAR_HEADER_BYTES, SIDECAR_HEADER_BYTES + identityLength).toString('utf8');
  if (identity === '') {
    return null;
  }
  const sealHead = Buffer.from(bytes.subarray(SIDECAR_SEAL_HEAD_OFFSET, SIDECAR_SEAL_HEAD_OFFSET + PREV_BYTES));
  const sealed =
    sourceLength === 0
      ? null
      : {
          name: bytes.subarray(SIDECAR_HEADER_BYTES + identityLength, headerEnd).toString('utf8'),
          uncertaintySeconds: boundState === SIDECAR_BOUND_MEASURED ? boundSeconds : null,
        };
  return { headerEnd, identity, sealHead, sealed };
}

/**
 * The header every block chains from: which store file this index speaks for, in what layout, which kind
 * of receipt record the entries underneath it index, the chain head those entries chain from, and the
 * disclosure pair every one of them states in its own payload.
 *
 * `sealed` is what the sealing read off the records, not what this opening's configuration reads: a header
 * naming a source no record under it names would let a served claim state a stamp source the receipt never
 * disclosed. Null is the honest answer for a run that mixed two sources or held bytes this build's decoder
 * does not open, and it is spelled as a name of no bytes, which is the one spelling that keeps the
 * per-record path in place rather than making a statement no record agrees with.
 */
function sidecarHeader(identity: string, recordKind: number, sealHead: Uint8Array, sealed: StampDeclaration | null): Buffer {
  const name = Buffer.from(identity, 'utf8');
  const source = sealed === null ? EMPTY_NAME : Buffer.from(sealed.name, 'utf8');
  const seconds = sealed === null ? null : sealed.uncertaintySeconds;
  const out = Buffer.alloc(SIDECAR_HEADER_BYTES + name.length + source.length);
  out.write(SIDECAR_MAGIC, 0, 'utf8');
  out.writeUInt16BE(SIDECAR_VERSION, 4);
  out.writeUInt8(recordKind, 6);
  out.writeUInt16BE(name.length, 7);
  Buffer.from(sealHead).copy(out, SIDECAR_SEAL_HEAD_OFFSET);
  out.writeUInt8(seconds === null ? SIDECAR_BOUND_UNMEASURED : SIDECAR_BOUND_MEASURED, SIDECAR_BOUND_STATE_OFFSET);
  out.writeUInt32BE(seconds ?? 0, SIDECAR_BOUND_SECONDS_OFFSET);
  out.writeUInt16BE(source.length, SIDECAR_SOURCE_LEN_OFFSET);
  name.copy(out, SIDECAR_HEADER_BYTES);
  source.copy(out, SIDECAR_HEADER_BYTES + name.length);
  return out;
}

/** The spelling of "this header names no source", which is a name of no bytes rather than a short one. */
const EMPTY_NAME = Buffer.alloc(0);

/**
 * Whether one disclosure fits the header that would state it.
 *
 * Two fields bound this, and neither is allowed to saturate: a name wider than the u16 in front of it, or a
 * bound wider than the u32 holding it, would have to be filed as a number nobody chose, which is the failure
 * `retentionBoundsFault` refuses for a trim record's bounds. A sealing that meets either states no pair at
 * all, which costs the served walk its fast path and costs a receipt nothing it was going to say.
 */
function statableInHeader(declared: StampDeclaration): boolean {
  return (
    Buffer.byteLength(declared.name, 'utf8') <= MAX_SIDECAR_SOURCE_NAME_BYTES &&
    (declared.uncertaintySeconds === null ||
      (Number.isInteger(declared.uncertaintySeconds) && declared.uncertaintySeconds <= MAX_COUNTER))
  );
}

/** Whether two disclosures are the one statement a header can carry for a whole run of records. */
function sameDeclaration(first: StampDeclaration, second: StampDeclaration): boolean {
  return first.name === second.name && first.uncertaintySeconds === second.uncertaintySeconds;
}

/** Whether two headers-state-no-pair answers, or two pairs, are the same claim about a run of records. */
function sameSealed(first: StampDeclaration | null, second: StampDeclaration | null): boolean {
  return first === null ? second === null : second !== null && sameDeclaration(first, second);
}

function entryBytes(entry: CheckpointEntry): Buffer {
  const out = Buffer.alloc(SIDECAR_ENTRY_HEAD_BYTES + entry.idLength + DIGEST_BYTES);
  out.writeBigUInt64BE(BigInt(entry.recordStart), 0);
  out.writeBigUInt64BE(BigInt(entry.seq), 8);
  out.writeBigUInt64BE(BigInt(entry.iat), 16);
  out.writeUInt32BE(entry.length, 24);
  out.writeUInt16BE(entry.idLength, 28);
  out.write(entry.id, SIDECAR_ENTRY_HEAD_BYTES, 'utf8');
  entry.digest.copy(out, SIDECAR_ENTRY_HEAD_BYTES + entry.idLength);
  return out;
}

/** A block's own bytes, chained from the block before it: the only hashing the index does. */
function blockCheck(previous: Buffer, body: Buffer): Buffer {
  return Buffer.from(sha256(Buffer.concat([previous, body])));
}

/**
 * One block: how many records it carries, the byte of the store file it speaks for, the entries, and
 * the check that closes it. The checkpoint is stated rather than left to be inferred so that a sidecar
 * whose checkpoint disagrees with the records it carries is a disagreement a reader can see without
 * the store file in front of it.
 */
function encodeBlock(previous: Buffer, chunk: readonly CheckpointEntry[]): { bytes: Buffer; check: Buffer } {
  const last = chunk.at(-1);
  if (last === undefined) {
    throw new Error('an index block is only ever written when it carries a record');
  }
  const head = Buffer.alloc(SIDECAR_BLOCK_HEAD_BYTES);
  head.writeUInt32BE(chunk.length, 0);
  head.writeBigUInt64BE(BigInt(endOfEntry(last)), 4);
  const body = Buffer.concat([head, ...chunk.map(entryBytes)]);
  const check = blockCheck(previous, body);
  return { bytes: Buffer.concat([body, check]), check };
}

/** The index this store keeps beside its file, or nothing at all when the opening declined one. */
interface SidecarState {
  readonly path: string;
  /**
   * The kind of receipt record this store writes, declared in the header of the index it writes. An
   * entry carries a payload's width and no kind, so this one byte is what lets an opening say whether
   * the index below it speaks for the records this store reads: a disagreement sends the opening back to
   * the store file, where every record's kind is on the record itself.
   */
  readonly recordKind: number;
  /**
   * The disclosure pair this index states in its header, which is the pair every record beneath it carries
   * in its payload, read off those records by the sealing that wrote the header. Null says the header names
   * no source: either the run beneath it mixed two, or held bytes this build's decoder does not open, or
   * holds nothing. It is what the served walk reads instead of decoding a record, and an append that
   * discloses another pair takes it away from the whole run, because a header may not state a fact about a
   * record filed after the sealing that checked it.
   */
  sealed: StampDeclaration | null;
  /**
   * The check the last block on disk closed with, which the next block chains from. Null says the
   * index is not being maintained any more, either because it was never written or because a write
   * refused, and it stays null until an opening rebuilds it from the store file.
   */
  previous: Buffer | null;
  /** Entries written since the last block, so a lost one costs an opening a walk of its own records. */
  pending: CheckpointEntry[];
}

/**
 * Writes the index whole: a header naming the store file, the head the sealed run chains from and the
 * disclosure every record beneath it states, then a block per run of entries.
 *
 * `sealHead` is not copied out of the entries, which would make it a claim an index could support with
 * nothing outside itself: it is the chain head the sealing recomputed from the store file's own leading
 * trim run, the same figure the next reading recomputes to decide whether it may believe these bytes.
 */
async function writeSidecar(
  sidecar: SidecarState,
  identity: string,
  sealHead: Uint8Array,
  sealed: StampDeclaration | null,
  entries: readonly CheckpointEntry[],
): Promise<void> {
  try {
    const header = sidecarHeader(identity, sidecar.recordKind, sealHead, sealed);
    let previous: Buffer = Buffer.from(sha256(header));
    const file = await open(sidecar.path, 'w');
    try {
      await file.write(header);
      for (let at = 0; at < entries.length; at += SIDECAR_BLOCK_RECORDS) {
        const block = encodeBlock(previous, entries.slice(at, at + SIDECAR_BLOCK_RECORDS));
        await file.write(block.bytes);
        previous = block.check;
      }
    } finally {
      await file.close();
    }
    sidecar.previous = previous;
    sidecar.sealed = sealed;
    sidecar.pending = [];
  } catch {
    // A store whose index could not be written serves its file, which is all it ever promised. The
    // next opening reads the whole file and tries again, so a full volume is a slow start and not a
    // refusal, and nothing about the receipts depends on this having worked.
    sidecar.previous = null;
    sidecar.sealed = null;
  }
}

/** Appends the entries written since the last block as one more block, chained from the one before. */
async function flushSidecar(sidecar: SidecarState): Promise<void> {
  const previous = sidecar.previous;
  if (previous === null || sidecar.pending.length === 0) {
    return;
  }
  const block = encodeBlock(previous, sidecar.pending);
  sidecar.pending = [];
  try {
    // Deliberately not synced. The record this entry indexes is already durable, and an index that
    // was never told is a store file with an opening that reads a few more records from it.
    await appendFile(sidecar.path, block.bytes);
    sidecar.previous = block.check;
  } catch {
    sidecar.previous = null;
    sidecar.sealed = null;
  }
}

/**
 * Notes one appended record. Costs a put nothing until the entries fill a block.
 *
 * `stated` is the disclosure this record carries in its own payload, which the append read off the bytes it
 * was already holding. It decides whether the index may go on stating the pair its header names: a header
 * cannot answer for a record filed after the sealing that checked the ones beneath it, so an append
 * disclosing anything else takes the index out of maintenance and leaves the served walk reading each claim
 * off the record it hands over, which is what it did before a header could state a pair. The next opening
 * re-reads the log and seals a header for the run it finds there.
 *
 * Declining to index is the whole of the cost. The record is filed, served, and refused for a claim exactly
 * as it would have been beside an index that was never written, and a payload no decoder of this build
 * opens costs the pair rather than the receipt.
 */
async function noteEntry(sidecar: SidecarState | null, entry: CheckpointEntry, stated: StampDeclaration | null): Promise<void> {
  if (sidecar === null || sidecar.previous === null) {
    return;
  }
  if (sidecar.sealed !== null && (stated === null || !sameDeclaration(sidecar.sealed, stated))) {
    sidecar.previous = null;
    sidecar.sealed = null;
    sidecar.pending = [];
    return;
  }
  sidecar.pending.push(entry);
  if (sidecar.pending.length >= SIDECAR_BLOCK_RECORDS) {
    await flushSidecar(sidecar);
  }
}

/** What a usable index says before a single record of the store file has been read. */
interface Checkpoint {
  /** The scan holding every record the index speaks for, parked at the byte the index ends at. */
  readonly scan: Scan;
  /** The byte of the store file the index speaks for: everything past this is read from the file. */
  readonly checkpointBytes: number;
  readonly previous: Buffer;
  /**
   * The byte the index file can be cut back to, which is where its last whole block ends. Reading is not
   * what cuts it: only an opening holding the claim on the directory writes these bytes.
   */
  readonly indexWholeBytes: number;
  /**
   * How many bytes at the end of the index belong to a block whose check never arrived, zero when the
   * file ends on a whole block. Stated rather than removed so a reader can report the gap it saw.
   */
  readonly tornBlockBytes: number;
  /**
   * The disclosure pair this header states, which the served walk reads in place of a record's payload, or
   * null when the header states none and every claim has to be read off the record it travels beside.
   */
  readonly sealed: StampDeclaration | null;
}

/**
 * Reads the index beside the store file and returns what it may be believed for, or nothing.
 *
 * Any refusal is a fallback rather than an error out of the store: nothing comes back from here that
 * makes an opening fail, because an index that cannot be read is a store that reads its file instead.
 * That includes an error of this function's own, which is swallowed rather than reported.
 */
async function loadSidecar(file: FileHandle, path: string, fileSize: number, receiptKind: ReceiptRecordKind): Promise<Checkpoint | null> {
  try {
    return await readCheckpoint(file, path, fileSize, receiptKind);
  } catch {
    return null;
  }
}

/**
 * Decides whether the index may be believed, which is the whole of what an opening that does not
 * re-derive the file owes the file.
 *
 * What is checked, and what is not. Every byte of the index is hashed, block by block, so a changed
 * position, stamp, id or digest anywhere in it is a disagreement and not an answer. The index declares
 * which kind of receipt record the entries below it index, states the disclosure pair every one of those
 * records carries in its payload, names the chain head the sealed run chains from, and the byte it speaks
 * for has to be inside the file that is there now. A declaration that disagrees with the configuration this
 * opening was handed is an index speaking for records this store would read from the wrong offset, so it is
 * refused here and the store file is walked instead, which is where the kind of every record is met. The
 * leading run of trim records is read out of the store file and re-verified, so the anchor and the
 * retirement history an opening reports are recomputed from bytes and never remembered, and that same
 * reading is what supplies the head the header's binding is weighed against: the belief rests on content,
 * which is why an index survives its log being renamed, copied or moved over by a compaction and does not
 * survive the chain beneath it being another chain. The number a volume holds for a file is deliberately
 * not a term of belief any more: it is an allocator's answer, reused when a file is deleted and created, and
 * it says which file the sealing had open rather than which bytes it sealed. The record the index ends on is
 * still read back out of the store file and hashed, because it is the far end of the same tie, and because
 * it fixes the checkpoint at a real record boundary, so a resume can never truncate a file on the strength
 * of a number it was handed.
 *
 * What is not checked is the claim the rest of the index carries, which is that the records it indexes
 * before that boundary still hold the bytes they held when the index was written. That is the residual a
 * checkpoint is: the proof for the prefix rests on saved state rather than on recomputation, so whoever
 * can write the index can shorten the proof an opening makes. It is not a byte served unchecked, which
 * is the other half of the same trade: a location out of the index is read through `readReceipt`, which
 * hashes the bytes it is about to hand over against the digest the index holds and refuses if they
 * disagree. What an index can change for an opening is what that opening refuses at the opening, never what
 * it serves: the resume reads past the checkpoint and files what it finds there, so a saving the log has
 * outgrown costs that opening a walk and no figure, and the window, the head and the anchor an opening reports
 * are the file's own. `readReceiptStoreCheckpoint` is the other reader of these bytes and it is not an
 * opening. It states the run the index sealed as the whole of its answer, with no resume behind it to widen
 * one, so an index that stopped short of its log narrows what that door states and this reading repairs
 * nothing. A saving an opening fell behind because its next block never ran is widened back by that block.
 * A saving whose header cannot answer for the tail the file now holds is repaired by the opening that read
 * that tail and gave the index up, which is the one shortening a keeping store can settle for itself, and
 * what a lagging volume and a carried one hold stay the same bytes to a probe: only the process holding the
 * claim on the directory can tell them apart. That is why the residue at the end of an index is reported
 * rather than refused, and why the run a checkpoint probe states is read as the index's own account of the
 * log and not as a re-derivation of it.
 * The disclosure pair its header states is the one exception, and it is bounded by how it was obtained:
 * only a sealing that read that pair off every record beneath the header writes it, so a served claim
 * named from the header is a claim some earlier reading of these bytes proved record by record.
 * `FileReceiptStoreOptions.sidecarIndex` declines the sidecar index outright, which is how an operator
 * who needs the whole chain recomputed asks for it. Recomputing it is not a visit that writes nothing:
 * the same opening takes the claim on the directory, the `receipts.log.owner` beside the log, creates
 * the store file when it is absent, and cuts a partial trailing record off the end of the log it is
 * reading. The option declines the index file, and never the reading of the store file.
 */
async function readCheckpoint(file: FileHandle, path: string, fileSize: number, receiptKind: ReceiptRecordKind): Promise<Checkpoint | null> {
  const bytes = await readFile(path).catch(() => null);
  if (bytes === null) {
    return null;
  }
  const stated = readSidecarHeader(bytes, receiptKind);
  if (stated === null) {
    return null;
  }
  const { headerEnd } = stated;
  // Whether an index worth walking follows this header is a question about the blocks rather than about
  // the header, so the reader that walks them asks it. An inspection of a carried copy reads the header
  // and no block, and the two readers must not disagree about what a well-formed header is.
  if (bytes.length < headerEnd + SIDECAR_BLOCK_HEAD_BYTES) {
    return null;
  }
  // How many payload bytes of an indexed record belong to the period its kind states rather than to the
  // receipt. The declaration above is what makes this one answer good for every entry in the index.
  const boundBytes = boundBytesOf(receiptKindByte(receiptKind));

  // The index is read straight into the state an opening resumes from, one block at a time: what an
  // opening that trusts the index allocates is that state and the block it is checking, so reading a
  // hundred thousand records out of the index costs no more than the records themselves.
  const scan = emptyScan(receiptKind);
  let first: CheckpointEntry | undefined;
  let last: CheckpointEntry | undefined;
  let previous: Buffer = Buffer.from(sha256(bytes.subarray(0, headerEnd)));
  // The predecessor the next indexed entry names, seeded with the head this header binds its run to and
  // then carried from entry to entry, and the predecessor the last entry indexed named. Copied because the
  // header's half is a view of the index file this reading read whole and the entries outlive it.
  let nextPrev: Buffer = Buffer.from(stated.sealHead);
  let lastPrev: Buffer = nextPrev;
  let at = headerEnd;
  /** The byte the index file can be cut back to when the block that follows it never finished. */
  let whole = headerEnd;
  let checkpointBytes = 0;
  while (at + SIDECAR_BLOCK_HEAD_BYTES <= bytes.length) {
    const bodyStart = at;
    const count = bytes.readUInt32BE(at);
    const claimed = Number(bytes.readBigUInt64BE(at + 4));
    at += SIDECAR_BLOCK_HEAD_BYTES;
    const block: CheckpointEntry[] = [];
    let torn = false;
    for (let i = 0; i < count; i++) {
      if (at + SIDECAR_ENTRY_HEAD_BYTES + DIGEST_BYTES > bytes.length) {
        torn = true;
        break;
      }
      const idLength = bytes.readUInt16BE(at + 28);
      if (at + SIDECAR_ENTRY_HEAD_BYTES + idLength + DIGEST_BYTES > bytes.length) {
        torn = true;
        break;
      }
      const entry: CheckpointEntry = {
        recordStart: Number(bytes.readBigUInt64BE(at)),
        seq: Number(bytes.readBigUInt64BE(at + 8)),
        iat: Number(bytes.readBigUInt64BE(at + 16)),
        length: bytes.readUInt32BE(at + 24),
        idLength,
        id: bytes.subarray(at + SIDECAR_ENTRY_HEAD_BYTES, at + SIDECAR_ENTRY_HEAD_BYTES + idLength).toString('utf8'),
        digest: Buffer.from(bytes.subarray(at + SIDECAR_ENTRY_HEAD_BYTES + idLength, at + SIDECAR_ENTRY_HEAD_BYTES + idLength + DIGEST_BYTES)),
      };
      at += SIDECAR_ENTRY_HEAD_BYTES + idLength + DIGEST_BYTES;
      // Records are contiguous in the file and their chain positions are consecutive, because both are
      // the order the store appended them in. An index that describes anything else describes a file it
      // never read.
      const before = block.at(-1) ?? last;
      if (before === undefined ? entry.seq !== 0 : entry.recordStart !== endOfEntry(before) || entry.seq !== before.seq + 1) {
        return null;
      }
      block.push(entry);
    }
    if (torn || at + DIGEST_BYTES > bytes.length) {
      // A block whose check never arrived says nothing: its records are past the checkpoint and are read
      // out of the store file, which is the other thing an index is not trusted for.
      break;
    }
    const check = Buffer.from(bytes.subarray(at, at + DIGEST_BYTES));
    at += DIGEST_BYTES;
    const end = block.at(-1);
    if (
      end === undefined ||
      !blockCheck(previous, bytes.subarray(bodyStart, at - DIGEST_BYTES)).equals(check) ||
      claimed !== endOfEntry(end) ||
      claimed > fileSize
    ) {
      return null;
    }
    for (const entry of block) {
      // The index lists its entries in the order the store appended them, so the predecessor a record
      // names is the digest of the entry in front of it, and at the very front of the index it is the head
      // the header binds this run to: the one the run above the receipts is weighed against below.
      scan.records.set(entry.id, locationOf(entry, boundBytes, nextPrev));
      lastPrev = nextPrev;
      nextPrev = entry.digest;
    }
    first ??= block[0];
    last = end;
    previous = check;
    checkpointBytes = claimed;
    whole = at;
  }
  // An index with nothing in it is not worth an opening's time: what it speaks for is a file with no
  // receipts in it, which is the cheapest walk there is.
  if (first === undefined || last === undefined) {
    return null;
  }

  // What the index supplied is the receipts. The run in front of them, and the record the checkpoint
  // ends on, come from the store file, because those are the two facts an index cannot vouch for.
  try {
    // The run is read from the file rather than taken from the index, so the seam an opening reports is
    // the one the trim records state and not the one the index was last told.
    const run = emptyScan(receiptKind);
    parseRecords(await readSpan(file, 0, first.recordStart), 0, run, null);
    if (run.seq !== 0 || run.records.size !== 0 || run.trimRunEnd !== first.recordStart) {
      return null;
    }
    // The binding, weighed against the head this reading recomputed out of the log's own bytes: the head
    // the record at `first.recordStart` names as its predecessor, which `parseRecords` above has just
    // checked against that record's frame. This is the term belief moved to. It says that the chain this
    // index indexes is the chain in front of it, which is a statement about content a file number cannot
    // make and a path cannot: an index whose log was renamed, copied or moved over by a compaction keeps
    // this answer, and an index written beside a different chain loses it.
    if (!run.expectedPrev.equals(stated.sealHead)) {
      return null;
    }
    // The record the checkpoint ends on, hashed as though it were about to be served. This is the tie
    // between the index and the bytes, and without it a store file rewritten through its own name
    // would answer out of an index that was written for what used to be there.
    await readReceipt(file, locationOf(last, boundBytes, lastPrev), last.id);
    scan.trims.push(...run.trims);
    scan.anchor = run.anchor;
    scan.trimRunEnd = run.trimRunEnd;
    // Seeded with the header's own claim, so the records a resume reads out of the file after the
    // checkpoint are weighed against it rather than allowed to restate the run. A header stating no pair
    // stays a header stating no pair whatever the tail discloses, and a header stating one gives the pair
    // up at the first tail record disclosing another.
    scan.sealed = stated.sealed ?? NO_SEALED_SOURCE;
  } catch {
    return null;
  }

  scan.expectedPrev = last.digest;
  scan.lastDigest = last.digest;
  scan.seq = last.seq + 1;
  scan.end = checkpointBytes;
  return { scan, checkpointBytes, previous, indexWholeBytes: whole, tornBlockBytes: bytes.length - whole, sealed: stated.sealed };
}

/**
 * The checkpoint a store's sidecar states about the records it speaks for, in the terms a retention
 * assessment reads: the sequence range the index covers, the instant of the last record it covers, and the
 * chain head at that record.
 *
 * This is the store's own checkpoint, read through `readCheckpoint`, which is the only code in this package
 * that understands the index layout: an opening that declines the index, or whose index cannot be believed,
 * states no checkpoint and `present` is false. The head is the digest of the last record the index speaks for,
 * so a store whose index covers the whole file reports the same value `head()` does, and a reader comparing a
 * pinned head against this one is comparing it against a digest this store recomputed from bytes rather than a
 * number it was handed. The range is stated in the store's own chain positions, the order the records were
 * appended in; a deployment that assesses a wider intake than the store observed says so by declaring that
 * range, not by widening this answer.
 */
export interface ReceiptStoreCheckpoint {
  readonly present: boolean;
  /** The lowest chain position the index speaks for; meaningless when `present` is false. */
  readonly firstSequence: number;
  /** The highest chain position the index speaks for; meaningless when `present` is false. */
  readonly lastSequence: number;
  /** The unix stamp of the highest record the index speaks for. */
  readonly at: number;
  /** The chain head at that record, lowercase hex; empty when `present` is false. */
  readonly head: string;
  /**
   * How many bytes at the end of the index belong to a block that never finished: zero when it ends on a
   * whole one, and zero when no checkpoint was believed at all, which a consumer separates by reading
   * `present` first. Reported and left in place: a read of the checkpoint cuts nothing, because the process
   * that shortens an index is the one holding the claim.
   */
  readonly tornBlockBytes: number;
}

const ABSENT_CHECKPOINT: ReceiptStoreCheckpoint = {
  present: false,
  firstSequence: 0,
  lastSequence: -1,
  at: 0,
  head: '',
  tornBlockBytes: 0,
};

/**
 * Reads the checkpoint a store directory states, or none, without re-deriving the whole file.
 *
 * Neither file is written from here: the store file is opened read-only and the index is read, so a probe
 * of a copy leaves that copy the size it was. An index that is believed is reported as found, an unfinished
 * block at its end counted into `tornBlockBytes`; an index that cannot be believed answers `present: false`
 * with `tornBlockBytes` zero, a stated absence rather than a measurement, so a residue standing past its
 * last whole block goes unreported. An opening that rebuilds the index, and cuts the block that never
 * finished so the next one chains from a whole one, belongs to `openFileReceiptStore`, not to an assessment
 * probe. A missing store file, a missing index, and an index that `readCheckpoint` refuses all answer the
 * same way, with no checkpoint, so a deployment running without the sidecar is seen to hold no temporal
 * witness rather than a broken one.
 */
export async function readReceiptStoreCheckpoint(
  dir: string,
  receiptKind: ReceiptRecordKind = DEFAULT_RECEIPT_RECORD_KIND,
): Promise<ReceiptStoreCheckpoint> {
  const storeFile = join(dir, RECEIPT_STORE_FILE);
  let file: FileHandle;
  try {
    file = await open(storeFile, 'r');
  } catch {
    return ABSENT_CHECKPOINT;
  }
  try {
    const stats = await file.stat();
    const loaded = await readCheckpoint(file, join(dir, RECEIPT_SIDECAR_FILE), stats.size, receiptKind);
    if (loaded === null) return ABSENT_CHECKPOINT;
    let firstSequence = Number.MAX_SAFE_INTEGER;
    let lastSequence = -1;
    let at = 0;
    let head: string | null = null;
    for (const record of loaded.scan.records.values()) {
      if (record.seq < firstSequence) firstSequence = record.seq;
      if (record.seq > lastSequence) {
        lastSequence = record.seq;
        at = record.iat;
        head = record.digest.toString('hex');
      }
    }
    if (head === null || lastSequence < 0) return ABSENT_CHECKPOINT;
    return { present: true, firstSequence, lastSequence, at, head, tornBlockBytes: loaded.tornBlockBytes };
  } finally {
    await file.close();
  }
}

/**
 * Reads what the store file holds, from the index where the index speaks for it and from the file where
 * it does not, and leaves the index speaking for the whole of the file either way.
 */
async function readStore(path: string, file: FileHandle, sidecar: SidecarState | null, receiptKind: ReceiptRecordKind): Promise<StoreState> {
  const stats = await file.stat();
  const identity = serialOf(stats);
  // The opening's own account of its log, held here rather than on either scan below, because the walk
  // that follows a refused reading reads a file this opening may already have shortened.
  const account: LogAccount = { bytesBefore: null, partialTailBytes: 0 };
  if (sidecar !== null) {
    const loaded = await loadSidecar(file, sidecar.path, stats.size, receiptKind);
    if (loaded !== null) {
      try {
        // The block that never finished sits behind the checkpoint, and this opening holds the claim on
        // the directory. Cutting it off is what lets the next appended block chain from the last whole one.
        if (loaded.tornBlockBytes > 0) {
          await truncate(sidecar.path, loaded.indexWholeBytes);
        }
        const tail: CheckpointEntry[] = [];
        const bytes = await readSpan(file, loaded.checkpointBytes, stats.size - loaded.checkpointBytes);
        parseRecords(bytes, loaded.checkpointBytes, loaded.scan, tail);
        // The resume reads from the checkpoint onward, so the log's length is the stat the span was cut
        // from: the whole file, which is what an opening reports it found.
        foundLogBytes(account, stats.size);
        if (loaded.scan.end < stats.size) {
          cutLogTail(account, loaded.scan.end);
          await truncate(path, loaded.scan.end);
        }
        sidecar.previous = loaded.previous;
        sidecar.pending = tail;
        sidecar.sealed = loaded.sealed;
        // The header's claim covers the records beneath it, and the records past the checkpoint are being
        // filed by this opening rather than by the sealing that wrote that header. If they disclose
        // another pair, the index this store holds would state one pair over records disclosing another, so
        // this opening stops maintaining it and lets the served walk read each claim off its own record.
        const extendable = sameSealed(sealedOf(loaded.scan), loaded.sealed);
        if (!extendable) {
          // The resets are what the flush below runs against. Leaving `previous` and `pending` set would
          // append this tail beneath a header that names a pair its own run contradicts, and a process
          // dying before the walk re-seals would hand the next opening an index that reads as extendable.
          // No case sees this state, because the walk reaches the same end bytes either way, so the
          // reason lives here rather than in a test: the window is the defect, not the end state.
          sidecar.previous = null;
          sidecar.sealed = null;
          sidecar.pending = [];
        }
        await flushSidecar(sidecar);
        const resumed = stateOf(loaded.scan, identity, account);
        if (sidecar.previous === null) {
          resumed.stamped = null;
        }
        if (extendable) {
          return resumed;
        }
        // Declining to extend an index is not a licence to leave one standing. The record this opening read
        // past the checkpoint is in the file, and a saving that stops short of it states a shorter run to
        // every reading of the checkpoint after this one while the same store serves the longer run: the arm
        // narrows once and never widens again, whatever later openings find there. What the published framing
        // already promises is the repair, not the residue: `docs/receipt-spec.md` states the sidecar as an
        // accelerator that is "discarded and rewritten from the log at any disagreement", and a disagreement
        // this opening has just read is one. So the walk below seals a new index from the bytes, stating the
        // whole run and no disclosure pair, since a run that mixed two states none. That is the route every
        // other reason an index cannot be believed already takes, and what it costs this opening is one more
        // read of a file it has measured.
      } catch {
        // Past the checkpoint the file answers for itself, and a tail that cannot be read is read again
        // from the first byte rather than refused: the store file is the authority here. A record whose
        // kind this store does not write is refused from there as certainly as from the tail, because
        // the walk below reads the same bytes and asks the same question of them.
        sidecar.previous = null;
        sidecar.sealed = null;
        sidecar.pending = [];
      }
    }
  }
  const entries: CheckpointEntry[] = [];
  const state = await walk(path, file, sidecar === null ? null : entries, receiptKind, account);
  if (sidecar !== null) {
    // The head the sealed run chains from, recomputed from the bytes this walk just read, and the one
    // disclosure pair every one of those bytes stated. A store that filed no receipt seals a binding no
    // reader is asked to believe, because an index holding no record is refused before it is read.
    await writeSidecar(sidecar, identity, state.anchor, state.stamped, entries);
    if (sidecar.previous === null) {
      state.stamped = null;
    }
  }
  return state;
}

/** Opens the store file, creating it when absent, and closes it once the reading is done. */
async function scan(path: string, sidecar: SidecarState | null, receiptKind: ReceiptRecordKind): Promise<StoreState> {
  const file = await open(path, 'a+');
  try {
    return await readStore(path, file, sidecar, receiptKind);
  } finally {
    await file.close();
  }
}

/** The ids each bound of a retention policy retired, kept apart because the cause is the report. */
interface Retirement {
  readonly byAge: string[];
  readonly byCount: string[];
}

/**
 * The receipts a retention policy retires, which are always a prefix of the chain.
 *
 * Membership is the policy's: everything older than the window, then the oldest-dated of what is
 * left until the count cap fits. The shape is the chain's: a hash chain tolerates losing a prefix
 * and nothing else, so the retirement walks the records in the order they were chained and stops
 * at the first one the policy would keep.
 *
 * That stop is the whole reason a stamp taken out of order cannot cost a receipt. Retiring a
 * record in the middle of the chain leaves the hole the chain exists to make visible, and no
 * reader could tell it apart from someone deleting evidence. Holding a receipt past its window by
 * the skew of its neighbours is the same rule's cost, and it falls on the side that keeps data.
 *
 * A suspension is asked at that same stop and before either bound: the first record it covers ends the
 * prefix, and every record newer than that one is kept with it. A held receipt therefore keeps receipts
 * the policy alone would have retired, which is the skew rule's cost above and falls on the same side.
 * No number a deployment stated moves with it: `ReceiptRetention` is reported as configured, and the
 * period and the count cap are the two figures a suspension never touches. The set the store serves is
 * where the longer span shows, and the shorter drop shows with it, in the trim record's `byAge` and
 * `byCount` and in `chainState().retired`.
 */
function retire(
  entries: ReadonlyMap<string, { iat: number }>,
  retention: ReceiptRetention | undefined,
  now: number,
  hold: HoldSuspension | undefined,
): Retirement {
  const byAge: string[] = [];
  const byCount: string[] = [];
  if (retention === undefined) {
    return { byAge, byCount };
  }
  const cutoff = retention.maxAgeSeconds === undefined ? Number.NEGATIVE_INFINITY : now - retention.maxAgeSeconds;
  const max = retention.maxCount;
  // The index is inserted in chain order and a record's stamp is never older than its predecessor's in
  // a file this writer makes, so the front of the map is its oldest-dated end: the prefix, and which
  // bound gave each record up, are both read off the walk itself rather than sorted out of the set.
  // `kept` is what a caller would still be served if the walk stopped at this record, which is the
  // number a count cap speaks about, so the cap fits the moment kept no longer exceeds it.
  let kept = entries.size;
  for (const [id, where] of entries) {
    // Asked before either bound, so a covered record ends the prefix instead of joining it.
    if (hold !== undefined && hold.covers(where.iat, now)) {
      break;
    }
    if (where.iat < cutoff) {
      byAge.push(id);
    } else if (max === undefined || kept <= max) {
      break;
    } else {
      byCount.push(id);
    }
    kept -= 1;
  }
  return { byAge, byCount };
}

/**
 * How many entries of a retained set a suspension keeps that the configured bounds alone would have
 * given up. The answer is the same walk run without it, so a caller is told what this file's own policy
 * says of the stamps it holds rather than of anything the suspension was asked about, and the count
 * covers both bounds: a prefix the period still covers and a set the cap still has room for.
 *
 * Zero where no suspension was handed. Nothing is kept by a rule that was never consulted.
 */
function keptBySuspension(
  entries: ReadonlyMap<string, { iat: number }>,
  retention: ReceiptRetention | undefined,
  now: number,
  hold: HoldSuspension | undefined,
): number {
  if (hold === undefined) {
    return 0;
  }
  const givenUp = retire(entries, retention, now, undefined);
  return givenUp.byAge.length + givenUp.byCount.length;
}

/**
 * The records a read must not serve at `now`, which are the ones `prune` would take out of the index
 * at that instant: the same walk over the same policy, run as a question rather than as an act.
 *
 * This serves an expiry and erases nothing. It deletes no byte, moves no tally and leaves the index
 * standing, so a store that has taken no write since its period passed answers for its clock instead
 * of for its last append, and the retirement figures keep reporting only the retirements the store
 * actually performed. That separation is the point: the trim record a compaction writes attests an
 * act on the file, and a reader cannot earn one by asking a question.
 *
 * The walk is cheap where it agrees with the index. `retire` stops at the first record the policy
 * keeps, so a store inside its period asks once and gets an empty set back, and the cost of the
 * reading is the size of what has aged out rather than the size of the retained set.
 */
function unservedIds(
  entries: ReadonlyMap<string, { iat: number }>,
  retention: ReceiptRetention | undefined,
  now: number,
  hold: HoldSuspension | undefined,
): ReadonlySet<string> {
  const { byAge, byCount } = retire(entries, retention, now, hold);
  if (byAge.length === 0 && byCount.length === 0) {
    return NOTHING_UNSERVED;
  }
  return new Set([...byAge, ...byCount]);
}

const NOTHING_UNSERVED: ReadonlySet<string> = new Set();

/** The index less everything a reading of the policy at one instant gives up. */
function* kept<T extends { iat: number }>(
  entries: ReadonlyMap<string, T>,
  unserved: ReadonlySet<string>,
): Generator<T> {
  for (const [id, where] of entries) {
    if (!unserved.has(id)) yield where;
  }
}

/**
 * Applies the policy, and the suspension a hold hands it, to the index and tallies what fell out of it.
 * Dropping from the index is what makes a receipt unserved; the bytes stay in the file until a
 * compaction takes them, which is the only rewrite this store ever performs.
 *
 * Retires, which is a different act from the reading above: this is where a receipt is given up, where
 * the tally a trim record attests moves, and where the bytes become reachable by a compaction.
 *
 * The tally is held here rather than left to the trim run because retirement and compaction are not
 * the same moment: a reader asking what the store retired has to get an answer in between.
 */
function prune(
  state: StoreState,
  retention: ReceiptRetention | undefined,
  now: number,
  hold: HoldSuspension | undefined,
): void {
  const { byAge, byCount } = retire(state.records, retention, now, hold);
  for (const id of byAge) {
    state.records.delete(id);
  }
  for (const id of byCount) {
    state.records.delete(id);
  }
  state.dropped.byAge += byAge.length;
  state.dropped.byCount += byCount.length;
}

/** A span the file's own indexing claims is there. A short read is a failure, never a short file. */
async function readRange(file: FileHandle, length: number, position: number): Promise<Buffer> {
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await file.read(buffer, 0, length, position);
  if (bytesRead !== length) {
    throw new StoreError(
      'STORE_INDEX_DISAGREES',
      `store file ended ${length - bytesRead} bytes short of the span its index claims`,
    );
  }
  return buffer;
}

/**
 * Rewrites the file as its own trim run, one more trim record, and the receipts retention kept.
 *
 * It runs only when the dead prefix outweighs the live tail, which amortizes the copy across many
 * appends instead of paying it on every one. Because it drops a prefix, no surviving record's
 * digest changes and the head the next pack publishes is the head before it.
 *
 * What the rewrite cannot do is keep the chain honest about the records it removed, which is why it
 * says so in a record rather than leaving a hole for a reader to explain. The run is copied rather
 * than rewritten so every retirement the file has ever made stays in it and chained: a store that
 * replaced its trim record on each compaction would forget the reason for all of the earlier ones
 * the moment it reset the counter they were counted with.
 *
 * `releaseHeld` puts down every handle the store is holding over the file it is replacing: the walks',
 * its own read handle, and the append handle the last window went through. It has to happen before the
 * rename: a volume refuses to move a file over one a handle still reads, and a volume that allowed it
 * would leave that handle answering from the bytes that used to be there while the index had already
 * moved to the new ones.
 *
 * The index beside the file is rewritten by the reading that follows the move, which is the right
 * direction for it to be invalidated in: the new file is a different file by the volume's own answer,
 * so an opening that came after this one finds an index that does not name it and re-derives the chain
 * from the run of trim records this one just appended.
 */
async function compact(
  path: string,
  state: StoreState,
  trimmedAt: number,
  retention: ReceiptRetention | undefined,
  releaseHeld: () => Promise<void>,
  sidecar: SidecarState | null,
  receiptKind: ReceiptRecordKind,
): Promise<void> {
  let first = state.size;
  for (const where of state.records.values()) {
    first = Math.min(first, where.recordStart);
  }
  const dead = first;
  if (dead === state.trimRunEnd || dead <= state.size - dead) {
    return;
  }
  const file = await open(path, 'r');
  let run: Buffer;
  let tail: Buffer;
  try {
    run = await readRange(file, state.trimRunEnd, 0);
    tail = await readRange(file, state.size - dead, dead);
  } finally {
    await file.close();
  }
  // The digest the retained chain starts from: the first surviving record names it in its own
  // prev, and a fully retired file names the last record the file held.
  const seam =
    tail.length === 0
      ? state.head
      : tail.subarray(FRAME_LEN_BYTES + KIND_BYTES, FRAME_LEN_BYTES + KIND_BYTES + PREV_BYTES);
  // A trim follows the file rather than the chain, so it names whatever byte sits in front of it.
  const prev = run.length === 0 ? new Uint8Array(PREV_BYTES) : run.subarray(run.length - DIGEST_BYTES);
  const trimmed = Buffer.concat([
    run,
    encodeTrimRecord({
      prev,
      at: trimmedAt,
      seam,
      byAge: state.dropped.byAge,
      byCount: state.dropped.byCount,
      maxAgeSeconds: retention?.maxAgeSeconds ?? 0,
      maxCount: retention?.maxCount ?? 0,
    }),
    tail,
  ]);
  // Written beside the file and moved over it, so an interrupted compaction leaves the
  // pre-compaction store intact rather than half a store.
  const temp = `${path}.compacting`;
  const out = await open(temp, 'w');
  try {
    await out.writeFile(trimmed);
    await out.sync();
  } finally {
    await out.close();
  }
  // Every handle this store holds over the file goes down before the move, the walks' and the append
  // handle alike. A volume refuses to move a file over one an open handle still reads, so this is what
  // keeps a compaction possible while a caller is mid-window, and a volume that allowed it would leave
  // that handle answering from the bytes that used to be there while the index below had already moved
  // to the new offsets.
  await releaseHeld();
  await renameWhenVolumeAllows(temp, path);
  const recovered = await scan(path, sidecar, receiptKind);
  state.records = recovered.records;
  state.head = recovered.head;
  state.size = recovered.size;
  state.identity = recovered.identity;
  state.nextSeq = recovered.nextSeq;
  state.trimRunEnd = recovered.trimRunEnd;
  state.anchor = recovered.anchor;
  state.trims = recovered.trims;
  // The rewrite left a shorter file and a fresh index behind it, so the pair a served claim may state off
  // that header is whatever the sealing that wrote the new one read off these bytes.
  state.stamped = recovered.stamped;
  state.dropped = { byAge: 0, byCount: 0 };
}

/**
 * The retained set as a retention manifest states it: inclusive bounds and a count. Zero bounds
 * mean nothing is retained, and the count is what says so.
 */
function windowOf(retained: Iterable<{ iat: number }>): RetainedWindow {
  let from = Number.POSITIVE_INFINITY;
  let to = Number.NEGATIVE_INFINITY;
  let count = 0;
  for (const where of retained) {
    from = Math.min(from, where.iat);
    to = Math.max(to, where.iat);
    count += 1;
  }
  return count === 0 ? { from: 0, to: 0, count: 0 } : { from, to, count };
}

/**
 * How many receipts it takes to hold a window of `maxAgeSeconds` at the rate a store's own retained
 * receipts measure, or null when those receipts measure nothing.
 *
 * The rate is read off the records a store holds because that is the only issuance rate this package
 * has. Nothing here is told how many completions a deployment serves, and a number written into this
 * file would be one whoever edited it last chose, which is how a bound on storage comes to be read as a
 * promise about time. Two stamps and the receipts between them are a measurement: the count over the
 * span they cover is the rate, and a window holds that many receipts for every second it is asked to
 * hold, plus the one stamped at its older edge.
 *
 * The span is the source's, so it is read through the source. Two of its own readings a bound apart are
 * not a span of the distance between them: the true distance is smaller by up to twice the bound, and a
 * smaller span is a faster rate and a larger count, so the count this derives is the one the pairing
 * supports rather than the one the two numbers print. A source carrying no bound has nothing to narrow
 * by, and the count it derives is then a reading of the stamps and not a measurement, which every report
 * that names it has to say. `HOST_CLOCK_SOURCE` is that case, and it is the shipped one.
 *
 * A span no wider than the source can resolve is read as one second rather than as a rate of infinity,
 * which is the oldest state of this rule and the same decision: receipts sharing an instant, or close
 * enough to one for the source to be unable to tell, is the fastest traffic a file can report, so the
 * count derived from it is the smallest one a refusal could rest on, and possibly far fewer than truth.
 *
 * Null is not a pass. It says there is nothing to measure, either because fewer than two receipts have
 * ever been filed or because no period was configured, and a store that has measured nothing of its
 * own traffic cannot be refused for holding less than it was asked to.
 */
export function receiptsNeededForWindow(
  maxAgeSeconds: number,
  held: RetainedWindow,
  source: TimeSource = HOST_CLOCK_SOURCE,
): number | null {
  if (maxAgeSeconds <= 0 || held.count < 2) {
    return null;
  }
  return Math.ceil(((held.count - 1) * maxAgeSeconds) / measurableSpanSeconds(held, source)) + 1;
}

/**
 * The span a store's two end stamps support, in seconds, narrowed by whatever its source declares and
 * never below one. This is the denominator the rate above is taken over, so it is where a bound enters
 * the arithmetic: a source that can be away by seconds narrows what its own two readings can claim, and
 * a source nobody measured claims the distance printed.
 *
 * Exported beside `receiptsNeededForWindow` for the same reason that one is: a refusal that quotes a span
 * has to quote the span the count was derived over, and a second copy of this line where the sentence is
 * written would drift from the number the operator is told to raise.
 */
export function measurableSpanSeconds(held: RetainedWindow, source: TimeSource): number {
  const apart = readingsApart(source, held.from, held.to);
  return Math.max(apart.apartSeconds - (apart.state === 'unmeasured' ? 0 : apart.resolutionSeconds), 1);
}

/**
 * A source as a stamp states it: the name and the bound, which is all of a source either projection
 * writes down. It lives beside both types it maps between because an evidence bundle and a window claim
 * each carry a `StampDeclaration`, and a copy of these two field reads in each of them is one renamed
 * field away from drifting.
 */
export function declarationOf(source: TimeSource): StampDeclaration {
  return { name: source.name, uncertaintySeconds: source.uncertaintySeconds };
}

/**
 * The source as a refusal names it, with the bound it declared or the sentence that there is none. An
 * operator raising a count has to know which of the two the number was derived under, because the same
 * stamps give a wider need under a measured bound than under one nobody took. Exported because the
 * admission refusal in `server.ts` quotes the same span and must not re-derive the wording.
 */
export function sourceSentence(declared: StampDeclaration): string {
  const bound = declared.uncertaintySeconds;
  if (bound === null) {
    return `the source named ${declared.name}, on which nobody measured an uncertainty`;
  }
  return (
    `the source named ${declared.name}, whose readings can each be away from the instant they name by ` +
    `${String(bound)} seconds, so two of its own readings resolve no distance above ` +
    `${String(PAIRWISE_FACTOR * bound)} seconds`
  );
}

/**
 * Why a configured bound cannot be written down, in the one sentence both edges print, or nothing when
 * it can.
 *
 * A trim record states its two causes and the two bounds that produced them in 4 byte fields, and
 * `counter()` saturates rather than failing, so a bound above `MAX_COUNTER` is filed as 4,294,967,295:
 * the store then reports a configuration nobody chose, beside a retention manifest that copies the true
 * number as JSON, and the two artifacts of one deployment disagree about one setting. Saturating is the
 * failure this refuses. The reading side is the reason it is a refusal rather than a warning: a reader
 * that finds the ceiling in a trim record cannot tell a wide configuration from one that hit the limit.
 *
 * Both callers are answered from here. `gateway/src/cli.ts` quotes the sentence on the usage exit, so
 * the operator who typed the number sees the flag they typed, and the store throws it, so a library
 * caller that never touched a command line is refused by the code that owns the layout.
 */
export function retentionBoundsFault(retention: ReceiptRetention | undefined): string | undefined {
  if (retention?.maxAgeSeconds !== undefined && retention.maxAgeSeconds > MAX_COUNTER) {
    return (
      `the store's durability window of ${String(retention.maxAgeSeconds)} seconds is past ` +
      `${String(MAX_COUNTER)}, which is all the 4 byte field a trim record states a bound in: a window ` +
      `that wide cannot be filed honestly, and --receipts-days is the flag that sets it, in whole days, ` +
      `of which ${String(Math.floor(MAX_COUNTER / 86_400))} is the widest the field can carry`
    );
  }
  if (retention?.maxCount !== undefined && retention.maxCount > MAX_COUNTER) {
    return (
      `the store's durability bound of ${String(retention.maxCount)} receipts is past ` +
      `${String(MAX_COUNTER)}, which is all the 4 byte field a trim record states a bound in: a count ` +
      `that wide cannot be filed honestly, and --receipts-keep is the flag that sets it`
    );
  }
  return undefined;
}

/** The same refusal as a fault, for the code that is about to write a record with the number in it. */
function assertBoundsStatable(retention: ReceiptRetention | undefined): void {
  const fault = retentionBoundsFault(retention);
  if (fault !== undefined) {
    throw new StoreError('RETENTION_BOUND_OUT_OF_RANGE', fault);
  }
}

/**
 * Refuses an opening where the durability bound cannot hold the period the same configuration asks for.
 *
 * Three conditions keep this from refusing a deployment that is simply quiet. A policy bounded only by
 * count, or only by a period, has no pairing to contradict and is never checked here. A retained set
 * below its durability bound is keeping everything its period asked for, however few receipts that
 * turned out to be: nothing is being shed, and the traffic that would decide the question has not
 * arrived. And a store at or past its durability bound whose stamps do span the configured period holds
 * what it asked for at the rate it has been carrying, so it starts.
 *
 * That leaves the case this is for: a store at or past its durability bound whose retained stamps span
 * less time than the period it was configured with, which means the bound is what cut the window short
 * and the next receipt will cut it shorter. The count that pairing needs is derived above from the
 * configured period and the traffic this file has actually carried, so the refusal names two quantities
 * that disagree rather than repeating a number an operator could raise until the message went away, and it
 * names the shortfall as well so the number to set is readable off the line rather than worked out.
 *
 * The door weighs a set at the bound and a set past it by the same arithmetic, because a set past the
 * bound is already the shortfall rather than a forecast of one: whatever kept these records is asked the
 * same question as the traffic, and it is a question this file answers from stamps. What the suspension
 * that kept them is, and for whom, is not stated here, because this file holds no facts that would make
 * the sentence true; the process that hands the predicate names the instruction each record was read
 * from in its own start-up report.
 *
 * The comparison is with the durability bound alone, which is the case a deployment that configures
 * both counts can ask for and the one the split is for. One number standing for both how much the file
 * keeps and how much one query holds would let one sentence answer for two quantities, so an operator
 * could raise either and read the same message. A serving bound cannot shorten a window, because it
 * retires nothing and a walk over a wider window is simply answered in more batches, so it is refused
 * here never: the message says which of the two is short, and when a serving bound is configured it
 * says that that one is not the number to raise.
 *
 * A store that starts has not kept anything for anyone. This compares a period with a count, and whether
 * a period is owed, to whom, and for how long, is not a question this file holds the facts to answer.
 */
function assertWindowHeldable(
  retention: ReceiptRetention | undefined,
  serving: ReceiptServing | undefined,
  held: RetainedWindow,
): void {
  const maxAgeSeconds = retention?.maxAgeSeconds;
  const maxCount = retention?.maxCount;
  // A set standing past the bound is not one the bound put there, and the pairing it contradicts is the
  // same one a set at the bound does, so both are weighed by one rule rather than two.
  if (maxAgeSeconds === undefined || maxCount === undefined || held.count < maxCount) {
    return;
  }
  const source = retention?.time ?? HOST_CLOCK_SOURCE;
  const needed = receiptsNeededForWindow(maxAgeSeconds, held, source);
  if (needed === null || needed <= maxCount) {
    return;
  }
  const maxServed = serving?.maxServedReceipts;
  // The count this derives is advice only while an operator can configure it. A trim record files a
  // durability bound in 4 bytes, so a need past `MAX_COUNTER` is a number that cannot be typed without
  // meeting `RETENTION_BOUND_OUT_OF_RANGE` on the next start, and a refusal that told an operator to
  // raise the bound to it would be a dead end wearing the shape of an instruction. What this can state
  // is the period that ceiling does cover at the traffic this file reported, so the choice the refusal
  // leaves is between that and a slower rate, not between two settings.
  const unstatable =
    needed > MAX_COUNTER
      ? `, and no durability bound this store can write down covers that period: the count it takes is ` +
        `past ${String(MAX_COUNTER)}, the widest a trim record states, which at the rate this file has ` +
        `carried holds ${String(
          Math.floor(((MAX_COUNTER - 1) * measurableSpanSeconds(held, source)) / (held.count - 1)),
        )} seconds`
      : '';
  throw new StoreError(
    'RETENTION_WINDOW_UNHOLDABLE',
    // The retained count travels beside the bound, because the two are not always one number: a set
    // standing past its bound has to be readable off the line it is refused by, or the sentence would
    // tell an operator a shortfall the file does not show.
    `this store holds ${String(held.count)} receipts against its durability bound of ` +
      `${String(maxCount)} receipts, and they span ` +
      `${String(held.to - held.from)} seconds as read from ${sourceSentence(source)}, which leaves ` +
      `${String(measurableSpanSeconds(held, source))} of those seconds this store can derive a rate from, while ` +
      `the configured period is ${String(maxAgeSeconds)} seconds, which takes ${String(needed)} receipts ` +
      `at the rate this store has been carrying: the durability bound is short by ` +
      `${String(needed - maxCount)} receipts` +
      unstatable +
      // Two counts on one screen is the moment an operator needs to know which one the sentence is
      // about, because raising the serving bound changes what a query holds and nothing about what the
      // file keeps.
      (maxServed === undefined
        ? ''
        : `, and the serving bound of ${String(maxServed)} receipts is not the number to raise`),
  );
}

/**
 * How many records a walk holds at a time: the serving bound when it is one that can be counted, and
 * the whole matched window otherwise. Nothing here is told what a batch costs, so a bound that is not
 * a positive whole number of records is read as no bound rather than as an instruction to hold
 * nothing, which would be a way for a configuration to stop a query serving receipts at all.
 */
function batchLimit(maxServedReceipts: number | undefined): number {
  return maxServedReceipts !== undefined && Number.isInteger(maxServedReceipts) && maxServedReceipts > 0
    ? maxServedReceipts
    : Number.POSITIVE_INFINITY;
}

/**
 * The records a range walk serves, in the order they were chained, in batches no larger than the
 * serving bound.
 *
 * The interval is the policy's, because a window is a statement about time. The order is the
 * chain's, because a reader recomputing a digest per receipt has to visit them the way the store
 * did, and two stamps taken out of order are still one record after the other.
 *
 * `snapshot` is the index as it stood when the walk was asked for and `through` is the position the
 * next record would have taken at that moment. Those two fix membership the way a copied list of the
 * matched records did, which is what a walk over a store that is still issuing receipts owes, because
 * a receipt issued halfway through belongs to the next window: one written after the call sits at or
 * past `through`, and one retired while the walk runs is answered by the live index and not by this
 * snapshot. What they leave out is the copy, so the walk holds a batch of positions at a time instead
 * of the whole retained window, and hands over the same receipts either way.
 *
 * Exported for the same reason `receiptsNeededForWindow` is: the rule a walk batches by has to be
 * checkable at the numbers rather than inferred from a result set that is deliberately identical either
 * way, and a second copy of it in a test would drift from the one that decides. It is not part of what
 * the package entry point hands out, which is the store contract and nothing else.
 */
export function* servedBatches<T extends { iat: number; seq: number }>(
  snapshot: Iterable<readonly [string, T]>,
  from: number,
  to: number,
  through: number,
  maxServedReceipts: number | undefined,
): Generator<readonly (readonly [string, T])[]> {
  const limit = batchLimit(maxServedReceipts);
  let batch: (readonly [string, T])[] = [];
  for (const entry of snapshot) {
    // Skipped rather than stopped at, because a batch is ordered before it is handed over: the index
    // runs in chain order except where a log carries one id twice, which keeps that record's old place in
    // the index and gives it a new position in the chain. `put` refuses the second filing while the name is
    // held, so the shape reaches an index from a copy written by an earlier build or from a name that was
    // retired and filed again, and not from a takeover this build performs.
    if (entry[1].seq >= through) continue;
    if (entry[1].iat < from || entry[1].iat >= to) continue;
    batch.push(entry);
    if (batch.length >= limit) {
      yield chained(batch);
      batch = [];
    }
  }
  if (batch.length > 0) {
    yield chained(batch);
  }
}

/** A batch in the order the records were chained, which is the order a reader has to walk them in. */
function chained<T extends { seq: number }>(
  batch: (readonly [string, T])[],
): readonly (readonly [string, T])[] {
  return batch.sort((a, b) => a[1].seq - b[1].seq);
}

/**
 * Records per queued read of a walk. A batch is what a caller may hold at a time and can be the whole
 * retained window when nothing bounds it, so the read is cut finer than the batch: a walk that queued
 * its whole window would be a way to stop issuing receipts by asking about them, and a buffer sized to
 * the whole window is a spike no receipt needs.
 */
const READ_CHUNK_RECORDS = 256;

/**
 * The span one queued read takes, which is what a chunk of records with wide payloads can add up to.
 * The count alone would let one read ask for the bytes of a store whose receipts are large.
 */
const READ_CHUNK_BYTES = 4 * 1024 * 1024;

/**
 * How long the store's read handle stays open once reads stop arriving through it.
 *
 * It is measured against the two costs a handle trades: a close and reopen is about half a
 * millisecond, so a drop a quarter of a second after the last read costs a store that is actually idle
 * one reopen per quiet stretch and nothing at all while receipts are arriving, whereas a handle put
 * down after every read would pay that half millisecond per read, which is the open the held handle
 * exists to avoid. It is short because a handle the process sits on is a handle a restore has to wait
 * out: a Windows volume refuses to move a file over one an open handle reads, so the idle interval is
 * the time an operator of an idle store waits, and a compaction puts every handle down itself before it
 * renames.
 */
const READER_IDLE_MILLISECONDS = 250;

/** How long a compaction waits for a volume to let its move through: four idle intervals of a reader. */
export const COMPACTION_RENAME_WAIT_MILLISECONDS = 4 * READER_IDLE_MILLISECONDS;

/** How often that wait asks the volume again. */
const COMPACTION_RENAME_PAUSE_MILLISECONDS = 25;

/** The two numbers a caller can shorten in a test; the shipped pair is the one a deployment gets. */
export interface RenameBudget {
  readonly waitMilliseconds: number;
  readonly pauseMilliseconds: number;
}

/**
 * Moves the compacted file over the live one, waiting out a reader that has not let go of it yet.
 *
 * A compaction puts down every handle the store itself holds before it moves, so what can still refuse the
 * move is a handle belonging to somebody else: a second store opened over the same directory in this process,
 * or another process auditing the same volume, holds its read handle for `READER_IDLE_MILLISECONDS` after its
 * last read. A Windows volume answers a move over that handle with `EPERM` and a POSIX one completes the move
 * under it, which is why the wait is the whole of the fix on one platform and untestable on the other: the
 * bound and the codes it waits on are stated here rather than left to whatever the volume happens to raise.
 *
 * Only the two codes a held reader produces are waited on. `ENOENT` is the temporary file missing, `ENOSPC`
 * the volume full and `EROFS` a read-only mount, and none of them becomes true by waiting, so a compaction
 * that meets one fails on the spot rather than after a second of silence.
 */
export async function renameWhenVolumeAllows(
  from: string,
  to: string,
  move: (source: string, target: string) => Promise<void> = async (source, target) => {
    await rename(source, target);
  },
  budget: RenameBudget = {
    waitMilliseconds: COMPACTION_RENAME_WAIT_MILLISECONDS,
    pauseMilliseconds: COMPACTION_RENAME_PAUSE_MILLISECONDS,
  },
): Promise<void> {
  const waitsUntil = Date.now() + budget.waitMilliseconds;
  let asks = 0;
  for (;;) {
    asks += 1;
    try {
      await move(from, to);
      return;
    } catch (error) {
      const code = (error as { readonly code?: unknown }).code;
      const held = code === 'EPERM' || code === 'EACCES';
      if (!held) throw error;
      if (Date.now() + budget.pauseMilliseconds > waitsUntil) {
        throw new StoreError(
          'STORE_COMPACTION_HELD_BY_READER',
          `the volume refused the move of ${from} over ${to} with ${code} on ` +
            `${asks === 1 ? 'its only ask' : `all ${asks} asks`} inside the ${budget.waitMilliseconds} ms ` +
            `bound this move is given, which is what a handle this store does not own holding the file ` +
            `open looks like. Every handle this store holds was put down before the move. The live file ` +
            `was not touched, and the compacted bytes are left at ${from}, where the next compaction ` +
            `overwrites them`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, budget.pauseMilliseconds));
    }
  }
}

/** The byte one record's frame ends at, its trailing digest included. */
function frameEnd(where: Location): number {
  return where.offset + where.length + DIGEST_BYTES;
}

/** The buffer the store's reads share, grown to the widest span any of them has asked for. */
interface Scratch {
  bytes: Buffer;
}

/**
 * `need` bytes to read into, reusing the store's buffer until a span needs it wider.
 *
 * One record's frame allocated and zeroed per record is the cost a batch shares out, and growing the
 * buffer only upward is what keeps the next batch from paying for a fresh one. Reads of one store never
 * overlap, because every one of them is a queued operation, so one buffer answers for all of them.
 */
function scratchSpace(scratch: Scratch, need: number): Buffer {
  if (scratch.bytes.length < need) {
    scratch.bytes = Buffer.allocUnsafe(need);
  }
  return scratch.bytes;
}

/**
 * The file's bytes from `start` to `end`, taken into the shared buffer by one read.
 *
 * A span that comes up short is a refusal and never a shorter answer: the buffer holds the bytes of
 * whatever span was read through it last, and a record served out of those would be a receipt the file
 * never had, delivered as though the index and the file still agreed.
 */
async function readWholeSpan(file: FileHandle, scratch: Scratch, start: number, end: number): Promise<Buffer> {
  const span = scratchSpace(scratch, end - start);
  const { bytesRead } = await file.read(span, 0, end - start, start);
  if (bytesRead !== end - start) {
    throw new StoreError(
      'STORE_INDEX_DISAGREES',
      `store file ended ${String(end - start - bytesRead)} bytes short of the span its index claims`,
    );
  }
  return span.subarray(0, end - start);
}

/**
 * The handle a walk's read goes through, on the file the walk's index was read from.
 *
 * Which file this handle is on is one fact about a batch and not one per record, so it is asked once
 * per batch, by a stat, and never again while the batch lasts. Two questions get answered by that one
 * asking, and they are different questions: whether the handle is still the file the index describes,
 * and, if it is not, whether the path names that file now.
 *
 * A disagreement sends the handle down and the path is opened again before anything is refused, because
 * a compaction that moved a new file over the path while a walk was parked is a walk that carries on
 * from the file the index moved to, which is what the same read would answer from if it opened the path
 * for itself. Only a reopened file that still disagrees with the index is a refusal, and it names the
 * batch rather than the record the stat happened to answer for: the index and the path then disagree
 * about which file the receipts are in at all, and no position in this batch is safe to read.
 */
async function handleOn(
  walk: HeldHandle,
  state: StoreState,
  path: string,
  batch: readonly (readonly [string, Location])[],
): Promise<FileHandle> {
  const held = walk.file;
  if (held !== null && serialOf(await held.stat()) === state.identity) {
    return held;
  }
  await putDown(walk);
  walk.file = await open(path, 'r');
  if (serialOf(await walk.file.stat()) !== state.identity) {
    throw new StoreError(
      'STORE_INDEX_DISAGREES',
      `receipt store file ${path} is not the file its index was read from, so none of the ` +
        `${String(batch.length)} receipts of this read has a position that is safe to read`,
    );
  }
  return walk.file;
}

/**
 * What one batch of a walk answered: the receipts it proved, in the order the chain runs through the
 * batch, and the refusal it stopped at.
 *
 * A walk stops at the record it cannot check rather than handing it over, and the receipts proved before
 * that record have already been promised to the caller, so a batch that ends in a refusal still hands
 * back what it proved on the way to it. Reading a batch in one pass is a way of asking the questions
 * fewer times, not a way of withholding answers that were reached.
 */
interface BatchAnswer {
  readonly receipts: Uint8Array[];
  readonly refusal: Error | null;
}

/**
 * Every record of a batch, in the order the chain runs through it, from one read per run of frames.
 *
 * Three things belong to the batch and not to its records, and sharing them is the whole of what this
 * path costs: the stat that says which file the handle is on, the buffer wide enough for the span the
 * batch's frames fill, and the read that fills it. A positioned read is a syscall and a zeroed frame is
 * the pages it touches, and neither answers a question about one receipt. What stays per record is the
 * digest recomputed from its own bytes and the two compares against the digest the index read off this
 * file: the proof a caller is owed for the bytes it is handed, and not a syscall.
 *
 * A run is the longest stretch of the batch the file holds end to end, so one read covers it and
 * nothing covers the dead space a retired prefix or a name the log carries twice leaves between two records
 * that are not neighbours in the file. The receipt each record hands back is copied out of the shared
 * buffer, because the next read writes over the bytes it was cut from.
 */
async function readBatch(
  walk: HeldHandle,
  state: StoreState,
  path: string,
  batch: readonly (readonly [string, Location])[],
  scratch: Scratch,
): Promise<BatchAnswer> {
  const file = await handleOn(walk, state, path, batch);
  const receipts: Uint8Array[] = [];
  let run: (readonly [string, Location])[] = [];
  let runStart = 0;
  let runEnd = 0;

  /** One read for the stretch of the batch the file holds end to end, and each record proved in it. */
  async function takeRun(): Promise<Error | null> {
    try {
      const span = await readWholeSpan(file, scratch, runStart, runEnd);
      for (const [id, where] of run) {
        const frame = span.subarray(where.recordStart - runStart, frameEnd(where) - runStart);
        receipts.push(new Uint8Array(provedReceipt(frame, where, id)));
      }
    } catch (error) {
      return error instanceof Error ? error : new Error(String(error));
    }
    return null;
  }

  let refusal: Error | null = null;
  for (const [id, where] of batch) {
    if (run.length > 0 && where.recordStart !== runEnd) {
      refusal = await takeRun();
      run = [];
      if (refusal !== null) {
        break;
      }
    }
    if (run.length === 0) {
      runStart = where.recordStart;
    }
    run.push([id, where]);
    runEnd = frameEnd(where);
  }
  if (refusal === null && run.length > 0) {
    refusal = await takeRun();
  }
  return { receipts, refusal };
}

/**
 * A batch cut into the spans one queued read takes, so a walk holds the queue for a chunk and not for
 * its whole length. The count bounds the queue and the byte bound bounds the buffer, because a chunk of
 * records whose receipts are wide is not a chunk of bytes; a chunk always holds at least one record,
 * which is the smallest thing a walk can hand over.
 */
function* chunksOf(
  batch: readonly (readonly [string, Location])[],
): Generator<readonly (readonly [string, Location])[]> {
  let chunk: (readonly [string, Location])[] = [];
  let span = 0;
  for (const entry of batch) {
    const width = frameEnd(entry[1]) - entry[1].recordStart;
    if (chunk.length > 0 && (chunk.length >= READ_CHUNK_RECORDS || span + width > READ_CHUNK_BYTES)) {
      yield chunk;
      chunk = [];
      span = 0;
    }
    chunk.push(entry);
    span += width;
  }
  if (chunk.length > 0) {
    yield chunk;
  }
}

/**
 * One record's bytes out of a frame that holds it whole, proved against the index.
 *
 * The frame is read whole rather than just its payload, because the digest a record carries covers
 * its kind, its predecessor, its stamp and its id as well as the payload, and those are exactly the
 * bytes a reader cannot re-derive from a payload that has been swapped. A foreign store built from the
 * same ids at the same stamps self-verifies record by record, so a digest recomputed and thrown away
 * proves nothing: what makes the check bite is that it is compared with the digest this index read off
 * this record, which is a fact about the indexed file rather than about the file that answered now.
 */
function provedReceipt(frame: Buffer, where: Location, id: string): Uint8Array {
  const payloadAt = where.offset - where.recordStart;
  const recomputed = Buffer.from(sha256(frame.subarray(FRAME_LEN_BYTES, frame.length - DIGEST_BYTES)));
  if (!recomputed.equals(where.digest) || !frame.subarray(payloadAt + where.length).equals(where.digest)) {
    throw new StoreError(
      'STORE_INDEX_DISAGREES',
      `receipt ${id} is indexed at byte ${String(where.recordStart)} of the store file, which does not hold the record that index was read from, so its bytes are not safe to serve`,
    );
  }
  return frame.subarray(payloadAt, payloadAt + where.length);
}

/**
 * Reads one record at the position the index claims and checks the bytes against the index before
 * handing them over.
 *
 * A short read is a failure rather than a miss: the index and the file then disagree about what is
 * stored, and serving a truncated receipt would hand a client bytes that cannot verify.
 *
 * This is the shape an opening reads a record in, with no other record beside it to share a read or a
 * buffer with. What a walk goes through is `readBatch`, and what a served single record goes through is
 * `readHeld`: both ask the questions this one asks per record once for the batch or the handle, and both
 * keep this record-by-record proof exactly where it is.
 */
async function readReceipt(file: FileHandle, where: Location, id: string): Promise<Uint8Array> {
  const frame = await readWholeSpan(file, { bytes: Buffer.alloc(0) }, where.recordStart, frameEnd(where));
  return provedReceipt(frame, where, id);
}

/**
 * A handle the store holds open between the operations that go through it, rather than opening one for
 * each: a walk's, the store's own between its single-record reads, or its append handle between windows.
 * It is null when the handle is down, which is the state a store that has gone idle leaves behind.
 */
interface HeldHandle {
  file: FileHandle | null;
}

/** Puts a held handle down, once. Work that arrives afterwards opens the file again. */
async function putDown(handle: HeldHandle): Promise<void> {
  const file = handle.file;
  handle.file = null;
  if (file !== null) {
    await file.close();
  }
}

/**
 * The handle a single served read goes through, opened on demand by the store and put down when reads
 * stop arriving.
 *
 * Which file the held handle is on is one stat, and the answer decides between two ordinary things. A
 * handle on the file the index was read from answers the read directly. A handle that is not is put
 * down and the path is opened again, because a read of one record has no batch premise to keep: the
 * file the path names now is the file an open per read would have read, so the read carries on from the
 * reopened handle and the record's own digest is what refuses it if the path answered with a file the
 * index was never built from.
 */
async function readerOn(read: HeldHandle, state: StoreState, path: string): Promise<FileHandle> {
  const held = read.file;
  if (held !== null && serialOf(await held.stat()) === state.identity) {
    return held;
  }
  await putDown(read);
  read.file = await open(path, 'r');
  return read.file;
}

/**
 * One record read through the handle the store holds between reads, so a caller asking for a receipt
 * pays one stat and one positioned read rather than an open and a close.
 */
async function readHeld(
  read: HeldHandle,
  state: StoreState,
  path: string,
  scratch: Scratch,
  where: Location,
  id: string,
): Promise<Uint8Array> {
  const file = await readerOn(read, state, path);
  const frame = await readWholeSpan(file, scratch, where.recordStart, frameEnd(where));
  return new Uint8Array(provedReceipt(frame, where, id));
}

/**
 * How many syncs a store has been told to refuse, keyed on the store itself. Only the seam below
 * writes here and only an append reads it, so a refused sync is never a state a store reaches by
 * itself, and a store that is garbage has nothing left to refuse.
 */
const syncRefusals = new WeakMap<ReceiptStore, number>();

/**
 * Test seam: this store's next sync over the store file fails, once.
 *
 * A volume does not schedule which of a test's syncs it refuses, so a case about the callers a failed
 * sync answers for is a case about timing without this. It is exported from the store module and not
 * from the package entry point: nothing a deployment can reach refuses a sync it was never asked to.
 *
 * One ask is enough to refuse a whole window, because the appends a turn asks for have all reached the
 * store before its first sync begins: the seam needs no second degree of freedom to say which callers
 * one refused sync covered.
 */
export function failNextSyncForTesting(store: ReceiptStore): void {
  syncRefusals.set(store, 1);
}

/** True once, for each ask: the next sync of this store refuses, and the one after it does not. */
function refusesSync(store: ReceiptStore): boolean {
  const left = syncRefusals.get(store) ?? 0;
  if (left <= 0) {
    return false;
  }
  syncRefusals.set(store, left - 1);
  return true;
}

/** The two positions a store holds about one record it indexes, in bytes of its own file. */
export interface RecordDurability {
  /** One past the last byte of this record's frame. */
  readonly recordEnd: number;
  /** One past the last byte the last sync this store completed reached. */
  readonly syncedThrough: number;
}

/**
 * What each open file store answers about one of its records, keyed on the store. Only the store's own
 * opening writes here, and a store that is garbage has no answer left to give.
 */
const durabilityViews = new WeakMap<ReceiptStore, (id: string) => RecordDurability | null>();

/**
 * Test seam: what this store knows about the durability of one record, and nothing at all for a record
 * it does not index.
 *
 * Whether a caller was answered by a sync that reached its own bytes is a relation between two numbers
 * only the store has: where its record ends, and how far a completed sync got. The file's length is not
 * one of them, because a volume holds written bytes it has never synced, and a window of appends makes
 * the two come apart for a whole window at a time.
 */
export function durabilityForTesting(store: ReceiptStore, id: string): RecordDurability | null {
  return durabilityViews.get(store)?.(id) ?? null;
}

/**
 * How many appends one sync answers for at the most.
 *
 * The cost of a sync does not rise with the number of appends it covers: measured at these frame widths,
 * one sync per record costs about 1.2 milliseconds each and one sync over 32 costs about 2 for the whole
 * window, so the window's good is the appends that arrived while the store was syncing, and the bound is
 * on how many callers one slow sync can delay and on how many bytes sit unwritten to the volume.
 */
const APPEND_WINDOW_RECORDS = 32;

/** One append that has arrived at the store and not been answered yet. */
interface PendingAppend {
  readonly id: string;
  readonly iat: number;
  /** The receipt with whatever period this store's kind states in front of it, as the record carries it. */
  readonly payload: Buffer;
  readonly answer: (error: Error | null) => void;
}

/** One append of a window, with the record the window writes for it. */
interface WindowRecord {
  readonly append: PendingAppend;
  readonly entry: CheckpointEntry;
  readonly frame: Buffer;
  /** The digest this record names, which is the predecessor the index files alongside it. */
  readonly prev: Buffer;
}

/** What a claim states about the process that wrote it. */
interface OwnerClaim {
  readonly pid: number;
  readonly host: string;
  /** The instant the claim was written. A label for whoever reads the file: no decision weighs it. */
  readonly claimedAt: string;
}

/**
 * Whether this process can say anything about the holder a claim names.
 *
 * A process id is a fact about one machine's table, so a claim from another host is a question this
 * process cannot answer and is never guessed at. On this host the answer is the pid table: a name that
 * refuses the probe with `ESRCH` has exited, and one that refuses it with `EPERM` is a process that
 * exists behind a wall this process is not allowed over. No timestamp is weighed, because a volume two
 * hosts share holds two clocks and the gap between them says nothing about a process.
 */
function holderState(claim: OwnerClaim): 'here' | 'running' | 'exited' | 'unknowable' {
  if (claim.host !== hostname()) {
    return 'unknowable';
  }
  if (claim.pid === process.pid) {
    return 'here';
  }
  try {
    process.kill(claim.pid, 0);
    return 'running';
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === 'ESRCH') {
      return 'exited';
    }
    return code === 'EPERM' ? 'running' : 'unknowable';
  }
}

/** A claim's bytes, read as a holder or answered with the one thing about them that is not one. */
function readClaim(text: string): { readonly claim: OwnerClaim } | { readonly reason: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { reason: 'it is not a JSON object' };
  }
  if (typeof parsed !== 'object' || parsed === null) {
    return { reason: 'it is not a JSON object' };
  }
  const holder = parsed as Partial<OwnerClaim>;
  if (typeof holder.pid !== 'number' || !Number.isSafeInteger(holder.pid) || holder.pid <= 0) {
    return { reason: `its pid ${String(holder.pid)} is not a positive process id` };
  }
  if (typeof holder.host !== 'string' || holder.host.length === 0) {
    return { reason: 'it names no host' };
  }
  if (typeof holder.claimedAt !== 'string' || holder.claimedAt.length === 0) {
    return { reason: 'it states no instant its holder claimed at' };
  }
  return { claim: { pid: holder.pid, host: holder.host, claimedAt: holder.claimedAt } };
}

/**
 * The refusal of a directory a live process holds, closing with the act of whoever raised it: an opening
 * has read no record and an inspection has read the claim it refuses on, so two sentences would drift.
 */
function ownedRefusal(dir: string, holder: OwnerClaim, act: string): StoreError {
  return new StoreError(
    'STORE_DIRECTORY_OWNED',
    `${join(dir, RECEIPT_OWNER_FILE)} names process ${String(holder.pid)} on host ${holder.host}, ` +
      `which claimed this directory at ${holder.claimedAt} and is still running. One process may append ` +
      `to ${join(dir, RECEIPT_STORE_FILE)}: a second writer on the same directory forks the chain, so ${act}`,
  );
}

function unclearRefusal(dir: string, reason: string): StoreError {
  const file = join(dir, RECEIPT_OWNER_FILE);
  return new StoreError(
    'STORE_OWNER_UNCLEAR',
    `${file} is here but ${reason}, so this opening cannot say who holds the directory and will not ` +
      `take it. Nothing was read or written. Confirm that no process is serving ${dir}, then remove ` +
      `${file} to claim it`,
  );
}

/**
 * How one opening came by the claim on a directory: the outcome it reached, and the holder a takeover
 * moved out of the way at the rename where the two outcomes part company.
 */
interface DirectoryClaim {
  readonly outcome: 'created' | 'taken-over' | 'already-held';
  /** The claim this opening displaced, read from the bytes it was written in before the rename. */
  readonly displaced: OwnerClaim | null;
}

/**
 * Takes the claim on a store directory, or refuses with the holder it found, and says how this opening
 * came by the claim.
 *
 * Three ordinary answers: nothing holds the directory, so it is claimed here; a holder this process
 * can see running holds it, so this opening refuses; a holder that has exited on this host held it, so
 * the claim is taken over. A takeover moves the displaced claim aside before the new one is created,
 * and exactly one opening can move a file that exists once, which is what makes the takeover exclusive
 * without a second mechanism: the one that finds nothing to move creates nothing either and reads the
 * winner's claim instead. A claim this process already wrote is taken as it stands, because a process
 * that holds a directory does not fork it against itself, and a store that reopens the same directory
 * is this suite's ordinary restart.
 */
async function claimDirectory(dir: string): Promise<DirectoryClaim> {
  const file = join(dir, RECEIPT_OWNER_FILE);
  const displaced = join(dir, RECEIPT_OWNER_STALE_FILE);
  const holder: OwnerClaim = { pid: process.pid, host: hostname(), claimedAt: new Date().toISOString() };
  // Recorded at the rename, because the create that follows one answers a fresh directory exactly as it
  // answers this one, and nothing read back off the volume can tell the two apart afterwards.
  let takenOverFrom: OwnerClaim | null = null;
  for (let attempts = 2; attempts > 0; attempts -= 1) {
    try {
      const claim = await open(file, 'wx');
      try {
        await claim.writeFile(`${JSON.stringify(holder)}\n`);
      } finally {
        await claim.close();
      }
      return { outcome: takenOverFrom === null ? 'created' : 'taken-over', displaced: takenOverFrom };
    } catch (error) {
      // Anything but "someone is already here" is the volume's own answer to this opening, unchanged
      // from the store file's create: a directory that is not mounted has never been a claim refusal.
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') {
        throw error;
      }
    }
    const found = await readFile(file, 'utf8').catch(() => null);
    if (found === null) {
      throw unclearRefusal(dir, 'it could not be read');
    }
    const reading = readClaim(found);
    if ('reason' in reading) {
      throw unclearRefusal(dir, reading.reason);
    }
    const state = holderState(reading.claim);
    if (state === 'here') {
      return { outcome: 'already-held', displaced: null };
    }
    if (state === 'running') {
      throw ownedRefusal(dir, reading.claim, 'this opening read nothing and wrote nothing');
    }
    if (state === 'unknowable') {
      throw unclearRefusal(
        dir,
        `it names process ${String(reading.claim.pid)} on host ${reading.claim.host}, which this process cannot probe`,
      );
    }
    try {
      await rename(file, displaced);
      takenOverFrom = reading.claim;
    } catch (error) {
      // The other claimer won the move; the create that follows reads its claim instead.
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw error;
      }
    }
  }
  throw unclearRefusal(dir, 'the claim changed under this opening twice');
}

/**
 * Removes this process's claim on a directory, and no other holder's.
 *
 * An opening that claimed and then refused for a reason in its own configuration or in the log's bytes
 * never became a store, and a claim naming a process that serves nothing is the one thing that can stop
 * a deployment starting beside it. Whether the claim was this process's to drop is the whole question
 * this asks, and a claim it cannot name itself in is left where it is.
 */
async function releaseDirectoryClaim(dir: string): Promise<void> {
  const file = join(dir, RECEIPT_OWNER_FILE);
  const found = await readFile(file, 'utf8').catch(() => null);
  if (found === null) {
    return;
  }
  const reading = readClaim(found);
  if ('reason' in reading || reading.claim.pid !== process.pid || reading.claim.host !== hostname()) {
    return;
  }
  await rm(file, { force: true });
}

export async function openFileReceiptStore(options: FileReceiptStoreOptions): Promise<ReceiptStore> {
  const path = join(options.dir, RECEIPT_STORE_FILE);
  const retention = options.retention;
  const hold = options.hold;
  const serving = options.serving;
  const source = retention?.time ?? HOST_CLOCK_SOURCE;
  // Floored here as well as at the issuance seam: a stamp is a whole second, and a record layout with an
  // 8-byte unsigned field has no spelling for anything else.
  const now = (): number => Math.floor(source.nowSeconds());
  // The configuration is refused before a byte of the file is read: a store that cannot say which kind
  // of receipt record it writes has no reading of the file to offer, and an opening that walked the log
  // first would prune and truncate through a configuration it was about to refuse.
  const receiptKind = options.receiptKind ?? DEFAULT_RECEIPT_RECORD_KIND;
  assertBoundsStatable(retention);
  assertReceiptKind(receiptKind, retention);
  const recordKind = receiptKindByte(receiptKind);
  const boundBytes = boundBytesOf(recordKind);
  // Nothing else is read from this object but its path, so the index is neither read nor written when
  // the option declines it. That is the whole of the decline: the opening still claims the directory in
  // `receipts.log.owner`, and still cuts a partial trailing record off the end of the log, so a store that
  // declines its index leaves its log and that claim beside it, and a takeover files the previous claim
  // behind as `receipts.log.owner.stale`. What goes is the saved answer, never a reading, and no answer
  // comes back that the walk could not have given.
  const sidecar: SidecarState | null =
    options.sidecarIndex === false
      ? null
      : { path: join(options.dir, RECEIPT_SIDECAR_FILE), recordKind, sealed: null, previous: null, pending: [] };
  // Claimed before the log is opened, and before any of it is pruned, truncated or re-indexed: a second
  // writer that got that far has already forked the chain the claim exists to keep whole. The
  // configuration above is refused first because it costs the volume nothing to answer, and a refusal
  // from the bytes below hands the claim back so that the process that raised it leaves nothing behind.
  const claim = await claimDirectory(options.dir);
  let state: StoreState;
  /** Taken while the log is still where this opening left it, because every later append moves `size`. */
  let opening: StoreOpenReport;
  try {
    state = await scan(path, sidecar, receiptKind);
    opening = Object.freeze({
      bytesBefore: state.logBytesBefore,
      bytesAfter: state.size,
      partialTailBytes: state.logPartialTailBytes,
      claim: claim.outcome,
      // Named field by field, because the claim this opening moved aside is a module-private shape and an
      // exported value copied from it carries whatever that one gains.
      ...(claim.displaced === null
        ? {}
        : {
            tookOverFrom: Object.freeze({
              pid: claim.displaced.pid,
              host: claim.displaced.host,
              claimedAt: claim.displaced.claimedAt,
            }),
          }),
    });
    // A deployment that was down over a weekend has aged receipts on disk it must not serve.
    prune(state, retention, now(), hold);
    // What a file can serve is known once it has been read and pruned, and this is the last moment a
    // refusal is cheap: no receipt has been served from it and no caller is holding an id. The in-process
    // engine has no equivalent call because it is empty when it is constructed, and a store that has never
    // issued a receipt has measured nothing of its own traffic.
    assertWindowHeldable(retention, serving, windowOf(state.records.values()));
  } catch (error) {
    if (claim.outcome !== 'already-held') {
      await releaseDirectoryClaim(options.dir).catch(() => undefined);
    }
    throw error;
  }

  /**
   * One operation touches the file at a time, which is the whole of the concurrency control.
   *
   * A window of appends is one of these operations, so the queue orders a window against the reads and
   * against the compaction that follows it, and the appends inside it are ordered by the turn they
   * arrived in rather than by waiting behind one another's sync. Reads queue for the same reason from the
   * other side: a compaction renames a file whose records sit at different offsets than the index a read
   * resolved a moment ago.
   */
  let queue: Promise<unknown> = Promise.resolve();
  function serialized<T>(work: () => Promise<T>): Promise<T> {
    const result = queue.then(work, work);
    // A refusal belongs to the caller that got it, never to the queue behind it.
    queue = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  /**
   * Every handle the store is holding a read through: one per walk in flight, and the store's own
   * between the single reads it serves. They are registered here rather than sharing one handle between
   * readers because a walk that has been asked for and abandoned must not be the reason another walk
   * keeps a file open, and because a compaction needs all of them: it replaces the file, and a handle
   * that outlives that is a reader on a file nothing points at. The store's own handle is in the set
   * for the same reason, and because the way down it has when the store goes idle is what keeps a
   * rename over the path possible for anything outside this process.
   */
  const reads = new Set<HeldHandle>();

  /** The handle a single served read goes through while reads keep arriving at the store. */
  const reader: HeldHandle = { file: null };
  reads.add(reader);

  /** The buffer every read of this store fills, so a batch costs one growth and not one per record. */
  const scratch: Scratch = { bytes: Buffer.alloc(0) };

  /**
   * Appends that have arrived and not been answered, in the order they arrived. The order is the chain's
   * order, and a turn of the event loop admits the appends that arrived in it in the order the callers
   * asked, so the queue decides which record precedes which without any of them waiting on the file.
   */
  const pendingAppends: PendingAppend[] = [];

  /** True from the turn a pump is promised for until nothing is left to sync. */
  let pumping = false;

  /**
   * One past the last byte of the file the last sync this store completed reached. A write the volume has
   * taken and a sync the volume has finished are two different positions, and a window of appends is
   * exactly the shape in which they part: everything written since this number is bytes no caller has
   * been answered for yet.
   */
  let syncedThrough = state.size;

  /** The handle appends go through, opened when a window has bytes to write and put down when appends stop arriving. */
  const appender: HeldHandle = { file: null };

  let idleDrop: ReturnType<typeof setTimeout> | null = null;
  let appenderIdleDrop: ReturnType<typeof setTimeout> | null = null;

  /**
   * Arms the idle drop of the store's read handle, after each read that went through it.
   *
   * The drop runs as a queued operation rather than straight from the timer, because a handle taken
   * down while a read is still using it is a refusal this store caused itself, and the queue is the one
   * place that can say no read is in flight. It reports nothing: a handle the drop could not close is a
   * handle the next read puts down before it opens the path again.
   */
  function readerGoesDownWhenIdle(): void {
    if (idleDrop !== null) {
      clearTimeout(idleDrop);
    }
    if (reader.file === null) {
      idleDrop = null;
      return;
    }
    idleDrop = setTimeout(() => {
      idleDrop = null;
      void serialized(async () => {
        await putDown(reader);
      }).catch(() => undefined);
    }, READER_IDLE_MILLISECONDS);
    // A handle an idle store holds must not be the reason a process outlives the work it was doing.
    idleDrop.unref();
  }

  /**
   * Arms the idle drop of the append handle, after each window that went through it.
   *
   * The same interval the read handle waits on, because it is the same trade asked at the same file: a
   * close and a reopen costs about half a millisecond, which at one record to a window is more than the
   * sync a handle was held to save, and a handle a process sits on is a handle an operator restoring a
   * file has to wait out. One number for both is deliberate: a rename over the path is refused while
   * either is open, so the longer of two intervals would be the one that decides when a restore is
   * possible, and the shorter would buy nothing that the queue does not already give.
   */
  function appenderGoesDownWhenIdle(): void {
    if (appenderIdleDrop !== null) {
      clearTimeout(appenderIdleDrop);
    }
    if (appender.file === null) {
      appenderIdleDrop = null;
      return;
    }
    appenderIdleDrop = setTimeout(() => {
      appenderIdleDrop = null;
      void serialized(async () => {
        // A pump in flight is the window this handle is being written through, and a close that landed
        // between its write and its sync would cost that window its bytes; the queue is where a pump says
        // whether one is.
        if (!pumping) {
          await putDown(appender);
        }
      }).catch(() => undefined);
    }, READER_IDLE_MILLISECONDS);
    appenderIdleDrop.unref();
  }

  /**
   * The handle appends go through, opened on demand and kept while appends keep arriving.
   *
   * No identity question is asked of it, the way one is asked of a read handle: a volume refuses to move
   * a file over a path this process holds open, so the file this handle writes through is the file the
   * path names for as long as the handle lasts, and a compaction puts it down before it renames.
   */
  async function appenderOn(): Promise<FileHandle> {
    const held = appender.file;
    if (held !== null) {
      return held;
    }
    const opened = await open(path, 'a');
    appender.file = opened;
    return opened;
  }

  /**
   * Every append that has arrived, answered a window at a time.
   *
   * The pump takes at most a window's worth and goes back for more, so an append that arrived while a
   * sync was in the air is answered by the next one rather than by waiting for the store to fall quiet:
   * a window that only closed once it filled would leave the last few receipts of a burst held until a
   * timer came for them, and there is no timer here.
   */
  async function runPump(): Promise<void> {
    while (pendingAppends.length > 0) {
      const batch = pendingAppends.splice(0, APPEND_WINDOW_RECORDS);
      try {
        await answerWindow(batch);
      } catch (error) {
        // Nothing a window reached may leave its callers without an answer, not even a failure of the
        // store's own bookkeeping after the bytes were synced.
        for (const append of batch) {
          append.answer(error instanceof Error ? error : new Error(String(error)));
        }
      }
    }
    pumping = false;
  }

  /**
   * One window's records, written as one run and synced once, filed, and then answered.
   *
   * The records are built here rather than when their appends arrived, because each names the record in
   * front of it and sits where the file has reached, and both are facts about every earlier window: an
   * append that encoded its own predecessor at the turn it arrived would chain onto bytes a refused sync
   * had taken back out of the file, and one that measured its position then would measure the file an
   * earlier window's compaction had already rewritten.
   */
  async function answerWindow(batch: readonly PendingAppend[]): Promise<void> {
    const from = state.size;
    const records: WindowRecord[] = [];
    let previous = state.head;
    let through = from;
    for (const append of batch) {
      const record = encode(recordKind, previous, append.iat, append.id, append.payload);
      const entry: CheckpointEntry = {
        recordStart: through,
        seq: state.nextSeq + records.length,
        iat: append.iat,
        id: append.id,
        idLength: Buffer.byteLength(append.id, 'utf8'),
        length: append.payload.length,
        // The writer records what it wrote, so a served read has something other than the volume's
        // number to compare the bytes it is about to hand over against.
        digest: record.digest,
      };
      records.push({ append, entry, frame: record.frame, prev: previous });
      previous = record.digest;
      through = endOfEntry(entry);
    }
    await serialized(async () => {
      const refusal = await writeWindow(records, through);
      if (refusal !== null) {
        // The window's callers are the only ones a refused sync answers for. Its records are out of the
        // file and were never in the index, so the chain the next window extends is the one this store
        // has synced, from the byte it ended at and the digest it ended on.
        for (const each of records) {
          each.append.answer(refusal);
        }
        return;
      }
      // Nothing was retained, so this record is the oldest one and its predecessor is the anchor a
      // reader starts from. Once a set exists it only ever grows at the back.
      if (state.records.size === 0) {
        state.anchor = state.head;
      }
      for (const each of records) {
        state.records.set(each.append.id, locationOf(each.entry, boundBytes, each.prev));
        state.head = each.entry.digest;
      }
      state.nextSeq += records.length;
      state.size = through;
      // Told to the index before retention is applied, because the index speaks for the records the
      // file holds: a receipt that retirement drops out of the served set is still bytes in the file
      // until a compaction says otherwise, and an opening that re-derives the file would index it.
      // The disclosure is read off the bytes this append already holds, since a header may only state the
      // pair every record beneath it states: the append that discloses another takes the index out of
      // maintenance and takes the served walk back to reading each claim off its own record.
      for (const each of records) {
        await noteEntry(sidecar, each.entry, sidecar !== null && sidecar.previous !== null ? disclosedSourceOf(each.append.payload.subarray(boundBytes)) : null);
      }
      if (sidecar !== null && sidecar.previous === null) {
        state.stamped = null;
      }
      prune(state, retention, now(), hold);
      await compact(path, state, now(), retention, putDownHandles, sidecar, receiptKind);
      // A compaction leaves a file shorter than the position an append synced to, so nothing past the
      // rewrite is something this store has ever had reach the volume.
      syncedThrough = Math.min(syncedThrough, state.size);
      for (const each of records) {
        each.append.answer(null);
      }
    });
  }

  /**
   * The bytes of one window on the volume: the handle, one write for the whole run, one sync for it.
   *
   * The sync is the promise this store exists to make, and a window makes it once for all the records
   * whose bytes it reached. A sync that refuses, or a write that does not land, takes the window's bytes
   * back out of the file first: a record no caller was answered for is not something a later window
   * should find itself written behind, and an opening that walked the file would otherwise read a chain
   * of receipts the store had refused as if they had been accepted.
   *
   * The refusal raised below the write is the volume's, not this file's, and it is left exactly as the
   * volume answered it. `refusal` holds whatever the write, the sync or the rollback raised and hands it
   * to every caller of the window, so the answer a deployment meets for a disk that will not flush is the
   * errno the syscall returned and the `code` the platform set beside it, which is what an operator on the
   * machine with the failing volume acts on. The sentence below is the one arm that is this file's own, and
   * it is reached only when `refusesSync` has been told to answer true, which only `failNextSyncForTesting`
   * can do. `gateway/test/index-exports.test.ts` refuses that seam to a deployment: the entry point carries
   * nothing named for the asking. So a published code here would be a row naming the seam and not the
   * surface, since the reader it described would be a caller who cannot exist while the caller who does meet
   * a refused sync meets an errno no row here claims. The class answer for a durability failure is therefore
   * the volume's own code, stated the way `STORE_COMPACTION_HELD_BY_READER` states the one beside it.
   */
  async function writeWindow(records: readonly WindowRecord[], through: number): Promise<Error | null> {
    const file = await appenderOn();
    let refusal: Error | null = null;
    try {
      await file.writeFile(Buffer.concat(records.map((each) => each.frame)));
      // The claim this store exists for is that a receipt outlives the process that wrote
      // it, and a write still sitting in the page cache does not survive the machine too.
      if (refusesSync(store)) {
        throw new Error('the sync of the bytes appended to the receipt store was refused');
      }
      await file.sync();
      syncedThrough = through;
    } catch (error) {
      refusal = error instanceof Error ? error : new Error(String(error));
    }
    if (refusal !== null) {
      try {
        // The file goes back to the length its index speaks for, which is where this window began. The
        // cut is made by name rather than through the handle, because a handle opened for appending
        // cannot shorten the file it is on, and it is synced so the removal reaches the volume too:
        // bytes the store refused to answer for are not something a later opening should walk back in.
        await truncate(path, state.size);
        await file.sync();
        syncedThrough = Math.min(syncedThrough, state.size);
      } catch {
        // A rollback the volume itself refuses leaves bytes past the index, and no read answers from
        // them: a record's own digest is compared against the index, so a receipt that was never filed
        // is refused rather than served. The handle goes down so the next window opens the file afresh.
        await putDown(appender);
      }
    }
    appenderGoesDownWhenIdle();
    return refusal;
  }

  /** Puts down every handle the store holds over the store file, which is what makes a rename over the path possible. */
  async function putDownHandles(): Promise<void> {
    for (const read of reads) {
      await putDown(read);
    }
    // The append handle goes down with the readers because a rename over this path is refused while any
    // handle of this process is on it, however that handle was opened, and a compaction is about to do
    // exactly that.
    await putDown(appender);
  }

  const store: ReceiptStore = {
    put(id: string, receipt: Uint8Array, iat: number): Promise<void> {
      return new Promise<void>((resolve, reject) => {
        // A record the layout cannot state is refused here, at the turn its caller asked, rather than in
        // the window it would have joined: an append that stops a window from being encodable is a
        // refusal that reaches every caller whose bytes were behind it.
        assertRecordable(Buffer.byteLength(id, 'utf8'), iat);
        // The payload is the receipt, with the period in front of it when this store's kind states one,
        // and the record's digest covers both: the bound is part of what the chain attests, so a reader
        // recomputing a record's digest is recomputing the retention statement with it.
        const payload = receiptPayload(receipt, receiptKind);
        // What one name already denotes, asked before this append joins a window. The chain's own digest
        // answers it: the record this call hands over is folded at the predecessor the filed record stated,
        // and where the fold lands on the digest the index holds for that name the bytes the caller asks to
        // file are the bytes the volume already holds, so the call is answered without a window, without a
        // record and without the index moving. Any other fold is a second record for one name, which this
        // build refuses rather than writes.
        const held = state.records.get(id);
        if (held !== undefined) {
          if (encode(recordKind, held.prev, iat, id, payload).digest.equals(held.digest)) {
            resolve();
            return;
          }
          throw new StoreError(
            'STORE_ID_TAKEN',
            `receipt id ${id} is already filed at byte ${String(held.recordStart)} of ${RECEIPT_STORE_FILE}, ` +
              `and this call hands other bytes under that name: the store's index states this name, so the ` +
              `earlier record keeps its bytes, its place in the chain and its answer to a read. A name is ` +
              `taken at the turn the append that first spoke it was settled`,
          );
        }
        pendingAppends.push({
          id,
          iat,
          payload,
          answer: (error) => {
            if (error === null) {
              resolve();
              return;
            }
            reject(error);
          },
        });
        if (!pumping) {
          pumping = true;
          // A promise's own turn: the appends a burst asks for at once are answered by one sync, and an
          // append that has no company starts its sync as soon as this turn is done.
          void Promise.resolve().then(runPump);
        }
      });
    },

    get(id: string): Promise<Uint8Array | null> {
      return serialized(async () => {
        try {
          const found = state.records.get(id);
          // Asked at the read, because the index only moves on a write and a receipt past its period
          // is not served while it waits there. Serving it is the reading's whole duty: the record
          // keeps its bytes, its place in the index and its absence from the retirement tally.
          if (found === undefined || unservedIds(state.records, retention, now(), hold).has(id)) {
            return null;
          }
          // The handle this read goes through is the store's own and outlives the read, so a caller
          // asking for one receipt pays a stat and a positioned read rather than an open and a close.
          return await readHeld(reader, state, path, scratch, found, id);
        } finally {
          // Armed whether or not the record answered, because a refusal still leaves the handle open.
          readerGoesDownWhenIdle();
        }
      });
    },

    range(from: number, to: number): ReceiptRange {
      // Membership is fixed at the call by the index that exists now and the position the next record
      // would take, which is the promise a walk over a store that is still issuing receipts owes. See
      // `servedBatches` for what the two leave out, which is the copy of the matched list: a store
      // keeping more receipts than one query may hold answers a walk over all of them regardless.
      const snapshot = state.records;
      const through = state.nextSeq;
      // Where the walk reads a record's stamp source from, settled at the same instant as the snapshot so
      // one walk states one account. The index's header when it states a pair the sealing read off every
      // record beneath it, the record's own payload every other time.
      // Fixed at the same instant as the snapshot, so a walk over an idle store serves the set its
      // own clock states and a receipt that ages partway through the walk is not cut out from under a
      // caller that was admitted the set before it left.
      const unserved = unservedIds(snapshot, retention, now(), hold);
      // Where this walk reads a record's stamp source from, settled at the same instant as the snapshot so
      // one walk states one account: the index's header where it states a pair the sealing read off every
      // record beneath it, and each record's own payload every other time.
      const sourceOf = state.stamped === null ? servedSourceOf : sealedSourceOf(state.stamped);
      const declined = newWalkRefusals('store');
      const range: ReceiptRange = Object.freeze({
        refusal: declined.refusal,
        async *[Symbol.asyncIterator](): AsyncIterator<StoredReceipt> {
          // One handle for the walk and nothing longer: opened by the first record this walk reads and
          // put down when the walk ends, whether it ended by running out of receipts or by being
          // abandoned. A caller sweeping a wide window pays the open once instead of once per record,
          // which is the cost this path was measured at, and the window in which a rewrite finds
          // itself waiting on a reader is the walk's own length rather than the life of the store.
          const walk: HeldHandle = { file: null };
          reads.add(walk);
          try {
            for (const batch of servedBatches(snapshot, from, to, through, serving?.maxServedReceipts)) {
              // Only the bytes are read late, one queued operation at a time. A walk that held the
              // queue for its whole length would be a way to stop serving receipts by generating a pack
              // about them, so the batch the caller may hold is cut into the spans one read can take.
              for (const chunk of chunksOf(batch)) {
                const read = await serialized(async () => {
                  // The positions come from the live index, and the handle from `readBatch`, which only
                  // answers from the file that index was read from: a compaction that ran while this
                  // walk was parked moved both, and it moves them between two chunks rather than partway
                  // through one.
                  const live: (readonly [string, Location])[] = [];
                  const slots: number[] = [];
                  for (const [at, [id]] of chunk.entries()) {
                    // Given up by the policy at the instant this walk fixed its membership, so it is
                    // skipped the way a record missing from the index is: no read, no yield, no byte.
                    if (unserved.has(id)) continue;
                    const still = state.records.get(id);
                    if (still !== undefined) {
                      live.push([id, still]);
                      slots.push(at);
                    }
                  }
                  const bytes = new Array<Uint8Array | null>(chunk.length).fill(null);
                  if (live.length === 0) {
                    return { bytes, refusal: null as Error | null };
                  }
                  const answered = await readBatch(walk, state, path, live, scratch);
                  let taken = 0;
                  for (const slot of slots) {
                    const receipt = answered.receipts[taken];
                    if (receipt === undefined) {
                      break;
                    }
                    bytes[slot] = receipt;
                    taken += 1;
                  }
                  return { bytes, refusal: answered.refusal };
                });
                for (const [at, [id, where]] of chunk.entries()) {
                  const receipt = read.bytes[at];
                  // Either retired by retention while this walk ran or given up by the reading that
                  // fixed its membership, and in both cases answered as the set the walk never held.
                  if (receipt !== null && receipt !== undefined) {
                    // The window is this store's, and the stamp inside it is the issuance's: the claim is
                    // built from what the record states, so a rotated time source renames no stamp that
                    // came before it. Membership above was decided by this opening's own clock reading and
                    // its age and count bounds, which read no disclosure. A payload this walk declines
                    // states itself in `refusal` and holds no claim, so the chain after it is still walked.
                    const claim = claimOf(sourceOf, declined, receipt, id, where.iat, from, to);
                    if (claim !== null) {
                      yield { id, iat: where.iat, receipt, claim };
                    }
                  }
                }
                // The walk stops at the record it could not check, after the records it proved on the way
                // there have been handed over.
                if (read.refusal !== null) {
                  throw read.refusal;
                }
              }
            }
          } finally {
            declined.settle();
            reads.delete(walk);
            await putDown(walk);
          }
        },
      });
      return range;
    },

    async window(): Promise<RetainedWindow> {
      // The set as this instant states it rather than as the last write left it. Two callers weigh
      // this figure and neither of them writes: a retention manifest states what it reports as held,
      // and the intake guard decides a completion on it, so an idle store has to answer for its clock
      // or both of them report a duty that is no longer being honoured.
      return windowOf(kept(state.records, unservedIds(state.records, retention, now(), hold)));
    },

    async retainedBySuspension(): Promise<number> {
      return keptBySuspension(state.records, retention, now(), hold);
    },

    async head(): Promise<Uint8Array> {
      return new Uint8Array(state.head);
    },

    timeSource(): StampDeclaration {
      return { name: source.name, uncertaintySeconds: source.uncertaintySeconds };
    },

    async chainState(): Promise<ChainState> {
      return chainStateOf(state);
    },

    async openReport(): Promise<StoreOpenReport> {
      return opening;
    },
  };

  // Where a record ends is the index's own fact about the file, and how far a sync reached is the write
  // path's, so the seam that weighs one against the other reads both from here and remembers neither.
  durabilityViews.set(store, (id: string) => {
    const where = state.records.get(id);
    return where === undefined ? null : { recordEnd: frameEnd(where), syncedThrough };
  });

  return store;
}

/**
 * The disclosure one record carries about the clock its stamp came from, or the refusal that names the
 * record these bytes are filed under.
 *
 * `answerer` is the half of the sentence that says who is declining, because two readers take a stamp's
 * source out of the same bytes for two different callers: a handle over a carried copy reports a log it
 * cannot complete, and a store answers a query it was asked to serve. What both refuse is one act, stating
 * a claim for a record whose own statement of its source they could not read.
 *
 * A refusal this build's decoder answers with a published code leaves this site in a `ReceiptError` carrying
 * that code, and the walk that declines the payload states the code, the record's name and its own reader in
 * its `refusal` answer rather than a sentence, because a caller branches on those three and not on prose. A
 * cause that states no code is quoted as it arrived, sentence and reader both, since the text is then all
 * this site was given and the raise is where a reader's own voice is still heard.
 */
function stampDisclosureOf(receipt: Uint8Array, id: string, answerer: string): StampDeclaration {
  try {
    return decodeReceipt(receipt).payload.sd;
  } catch (cause) {
    const sentence =
      `record ${id} carries bytes this build cannot read a stamp source from, so ${answerer} can state no ` +
      'claim rather than borrow one';
    if (cause instanceof ReceiptError) {
      throw new ReceiptError(cause.code, sentence);
    }
    throw new Error(`${sentence}: ${cause instanceof Error ? cause.message : String(cause)}`);
  }
}

/**
 * The disclosure one record's bytes state about the clock its stamp came from, or nothing when they state no
 * readable one.
 *
 * This is `stampDisclosureOf` asked a different question. That function is a served walk's: it names the
 * record it could not open and raises, because the walk owes a caller a reason its answer is shorter than
 * the window it asked for. A sealing asks instead, because a record whose payload no decoder of this build
 * opens is a record the store still files and still serves under a claim written from that payload when it
 * can be written, and all the sealing loses is the right to state one pair for the whole run in its header.
 *
 * Nothing here refuses a byte of the store file, and nothing here reads a clock: the answer is what the
 * record says about itself, read through the published decoder and no other parser.
 */
function disclosedSourceOf(receipt: Uint8Array): StampDeclaration | null {
  try {
    const stated = decodeReceipt(receipt).payload.sd;
    return statableInHeader(stated) ? stated : null;
  } catch {
    return null;
  }
}

/**
 * The answer a run states when it cannot state one: a source of no name, which is the spelling the header
 * uses for "no pair is claimed below me" and the state the served walk reads as its fallback.
 *
 * An empty name is not a narrowed version of a real one. `gateway/src/time-source-state.ts` refuses to
 * publish a document whose source text is empty for the same reason this run adopts it as a poison: an
 * unnamed source names nothing, so no claim can be built from it, and a header carrying it states nothing.
 */
const NO_SEALED_SOURCE: StampDeclaration = Object.freeze({ name: '', uncertaintySeconds: null });

/**
 * Folds one record's disclosure into what the whole run has said so far.
 *
 * The run's answer is the pair every record beneath it states, which is the only statement a header may
 * carry for all of them, so the first record disclosing anything else ends the claim rather than widening
 * it. A record disclosing nothing ends it too, since a header naming a source for a record that names none
 * would be a claim about a stamp no reader can check.
 */
function noteDisclosure(scan: Scan, stated: StampDeclaration | null): void {
  if (scan.sealed === null) {
    scan.sealed = stated ?? NO_SEALED_SOURCE;
    return;
  }
  if (stated === null || !sameDeclaration(scan.sealed, stated)) {
    scan.sealed = NO_SEALED_SOURCE;
  }
}

/**
 * The pair a run states for its header, or null when it states none.
 *
 * A scan that read no receipt record states none, because there is nothing beneath such a header for a
 * statement to cover, and a run that mixed two disclosures states none for the same reason it is refused
 * rather than averaged: a blended answer describes every record in the run and discloses none of them.
 */
function sealedOf(scan: Scan): StampDeclaration | null {
  const sealed = scan.sealed;
  return sealed === null || sealed.name === NO_SEALED_SOURCE.name ? null : sealed;
}

/**
 * The source one record states it was stamped from, read off the bytes the caller is about to hold.
 *
 * `sd` is the issuance's own disclosure of where its `iat` came from, and a carried copy keeps that
 * answer inside each record while it keeps none of the reading deployment's configuration, so the
 * source beside a stamp on this path is the stamp's own. The view reaches `windowClaim` with a null
 * bound: the disclosure states what the source said of itself where it was read, which is not a bound
 * this inspection can weigh a window edge against, so the walk answers `bound-unknown`. That function
 * takes a name and a bound and reads no clock, so the reading member here is reached by nothing this
 * build does: it refuses as a guard against a later caller that weighed an edge off a copy, and not as a
 * branch of this walk. A payload this build's decoder refuses is named in the walk's `refusal` answer
 * rather than answered for with a clock the record never saw, and the walk goes on to the records behind
 * it: `get` still hands a caller those bytes, and the scan that settled the held set reads frames rather
 * than payloads.
 */
function stampedSourceOf(receipt: Uint8Array, id: string): TimeSource {
  return {
    name: stampDisclosureOf(receipt, id, 'an inspection of this copy').name,
    uncertaintySeconds: null,
    nowSeconds: () => {
      throw new Error(`record ${id} states the source it was stamped from: an inspection reads no clock beside it`);
    },
  };
}

/**
 * The source one served record states it was stamped from, in both of the two fields a claim needs.
 *
 * A window claim names a source and weighs the nearer edge against that source's declared width, so both
 * halves come from the record the claim travels beside. Read from this opening's configuration instead,
 * a store whose time source was rotated after a stamp was taken states a clock that never made it and
 * weighs the edge against a width that record never declared. What the configuration does decide is
 * untouched here: this opening's own clock reading, together with its age and count bounds, chooses the
 * served set, and `timeSource()` still answers what this deployment reads. A claim whose `stamped` names
 * a source apart from that is the expected shape of a store that outlived a rotation rather than a
 * disagreement to reconcile.
 *
 * The width is the issuance's statement of how far its source can stand from the instants it names, which
 * is what an edge verdict here is weighed against: a record disclosing no measurement gives
 * `bound-unknown`, and one disclosing a bound gives the same arithmetic a live reading of that source
 * would. Nothing on this path reads a clock beside a record, so the reading member of the view is a guard
 * against a later caller rather than a branch this build answers. A payload this build's decoder refuses
 * is stated in the walk's `refusal` answer, after the records proved on the way there have been handed
 * over and before the ones standing behind it, because the alternative is a claim resting on a clock this
 * record was never read from.
 */
function servedSourceOf(receipt: Uint8Array, id: string): TimeSource {
  const stated = stampDisclosureOf(receipt, id, 'this store');
  return {
    name: stated.name,
    uncertaintySeconds: stated.uncertaintySeconds,
    nowSeconds: () => {
      throw new Error(`record ${id} states the source it was stamped from: a served claim reads no clock beside it`);
    },
  };
}

/**
 * The source every record under one index header states it was stamped from, without opening any of them.
 *
 * The pair is the header's, and the header is only entitled to state one because the sealing that wrote it
 * read that pair off every record beneath it: `writeSidecar` is handed what the walk of the file found, and
 * an append disclosing anything else takes the index out of maintenance rather than quietly widening the
 * claim. So a walk through this view states what the records themselves disclose, and what it saves is the
 * decode of a signed document whose stamp source it was only going to read out of the payload.
 *
 * The name and the bound are both the record's own, so a store that rotated its time source serves the
 * earlier records under the clock they were stamped from exactly as it did reading them off the payload:
 * the rotation is what costs the pair, since the run beneath a header then holds two disclosures and the
 * header ends up naming neither.
 *
 * The reading member is a guard on the same shape as the other two views state of theirs, and it is the
 * reason this refusal carries no published code. All three views are built inside `claimOf`, which hands
 * one to `windowClaim` and keeps nothing: `windowClaim` reads `name` and `uncertaintySeconds` and the view
 * goes out of reach when it returns. No member of `ReceiptStore` or `ReceiptStoreInspector` answers a
 * `TimeSource`, so no caller of this build can ask a disclosure view for an instant and no reader outside
 * this repository can meet this line. A code here would be a row about a caller that cannot exist, which
 * is the shape the row of `RECORD_ID_OUT_OF_RANGE` is not: that one is answered at a call an outside
 * caller makes. `gateway/test/store.test.ts` keeps the reach claim testable rather than merely stated, and it
 * walks this arm rather than only the two that read a payload: a second opening over a directory whose sealing
 * stated a pair folds that header, so the view its walk builds is this one and a walk that read a clock off it
 * would be refused at this line. What keeps the reading member beside the pair is the declared `TimeSource`
 * return type, which a deletion trips before any case runs.
 */
function sealedSourceOf(sealed: StampDeclaration): (receipt: Uint8Array, id: string) => TimeSource {
  return () => ({
    name: sealed.name,
    uncertaintySeconds: sealed.uncertaintySeconds,
    nowSeconds: () => {
      throw new Error('the index states the source its records were stamped from: a served claim reads no clock beside it');
    },
  });
}

/**
 * What one walk collects while it hands records over, and the answer it states when it stops.
 *
 * The three range arms share this so that one walk's account cannot read differently from another's: a
 * refusal met once is recorded under the code its decoder stated, in the order the chain reached the
 * records, and settled into frozen entries the moment the walk ends. `settle` is called from the walk's own
 * `finally`, so an abandoned iterator answers for the records it reached and nothing else. `reader` is the
 * voice the walk declines in, named once for the whole answer because one walk reads through one handle.
 */
function newWalkRefusals(reader: ReceiptRangeRefusal['reader']): {
  readonly refusal: Promise<readonly ReceiptRangeRefusal[]>;
  decline(code: ReceiptErrorCode, id: string): void;
  settle(): void;
} {
  const met = new Map<ReceiptErrorCode, string[]>();
  let answer: (entries: readonly ReceiptRangeRefusal[]) => void = () => {};
  const refusal = new Promise<readonly ReceiptRangeRefusal[]>((resolve) => {
    answer = resolve;
  });
  return {
    refusal,
    decline(code: ReceiptErrorCode, id: string): void {
      const ids = met.get(code);
      if (ids === undefined) {
        met.set(code, [id]);
      } else {
        ids.push(id);
      }
    },
    settle(): void {
      answer(
        Object.freeze(
          [...met].map(([code, ids]) =>
            Object.freeze({ code, count: ids.length, ids: Object.freeze([...ids]), reader }),
          ),
        ),
      );
    },
  };
}

/** One record's claim, or the refusal this walk states beside its records when its payload is read no further. */
function claimOf(
  source: (receipt: Uint8Array, id: string) => TimeSource,
  declined: ReturnType<typeof newWalkRefusals>,
  receipt: Uint8Array,
  id: string,
  iat: number,
  from: number,
  to: number,
): WindowClaim | null {
  let stampSource: TimeSource;
  try {
    stampSource = source(receipt, id);
  } catch (cause) {
    if (cause instanceof ReceiptError) {
      declined.decline(cause.code, id);
      return null;
    }
    throw cause;
  }
  return windowClaim(stampSource, iat, from, to);
}

/**
 * Reads a copy's log, or says that the directory holds none, and refuses every other answer the volume gives.
 *
 * The one fact this answers apart from the bytes is `log: 'absent'`, and it has exactly one witness: the
 * directory answered a listing of itself and held no entry named `receipts.log`. A path an operator mistyped,
 * a file named where a store directory was meant, a directory this process cannot list and an entry that is a
 * directory rather than a log all leave this reading holding no bytes, and a reader that answered any of them
 * with the figures of a copy that held nothing sends an operator to re-transfer a file that was never the
 * problem. So each of those raises, naming the entry inside the copy and the errno the volume answered.
 *
 * Two calls are asked rather than one because a platform lets `open` answer a directory as readily as a file,
 * which moves the refusal to the read: whichever of the two met an errno is the one named, and the listing is
 * what tells a missing entry apart from a path that never named a directory.
 *
 * The directory's own name is carried nowhere in the sentence. Whoever handed in an absolute path would see it
 * back in a red run, and the half an operator acts on is the entry inside the copy, so the file is named by
 * what it is called there.
 *
 * `entries` carries the listing back where one was made and asked for: the same answer that says no log
 * stands here is the whole witness an index absence rests on, and `readCopyIndex` reads it instead of asking
 * the directory a second time. Where this reading opened a log, it named none, and `entries` is null.
 */
async function readCopyLog(
  dir: string,
  path: string,
): Promise<{ log: Buffer | null; identity: string; entries: string[] | null }> {
  let handle: FileHandle;
  try {
    handle = await open(path, 'r');
  } catch (cause) {
    const openCode = errnoName(cause);
    const listing = await readdir(dir).then(
      (entries): { refused: null; entries: string[] } => ({ refused: null, entries }),
      (cause: unknown): { refused: string; entries: null } => ({ refused: errnoName(cause), entries: null }),
    );
    if (openCode === 'ENOENT' && listing.refused === null) {
      return { log: null, identity: '', entries: listing.entries };
    }
    throw unreadableLog(
      `refused to open with ${openCode}`,
      listing.refused === null
        ? 'the directory it sits in answered a listing of itself'
        : `the directory it sits in refused a listing of itself with ${listing.refused}`,
    );
  }
  try {
    const identity = serialOf(await handle.stat());
    return { log: await handle.readFile(), identity, entries: null };
  } catch (cause) {
    throw unreadableLog(`opened and then refused to be read with ${errnoName(cause)}`, null);
  } finally {
    await handle.close();
  }
}

/** The errno name a volume call left behind, which is the only part of its answer a refusal quotes. */
function errnoName(cause: unknown): string {
  const code = cause instanceof Error ? (cause as NodeJS.ErrnoException).code : undefined;
  return code === undefined ? 'no errno name' : code;
}

/**
 * The refusal for a log this reading could not reach, in the shape every arm of one shares: what was asked
 * for, what the volume answered, and the statement that no figure follows from that.
 */
function unreadableLog(opening: string, listing: string | null): Error {
  return new Error(
    `an inspection states only the bytes it read: the log ${RECEIPT_STORE_FILE} ${opening}` +
      (listing === null ? '' : `, and ${listing}`) +
      ", so this copy leaves nothing to weigh against a volume and 'absent' is reserved for a directory that" +
      ' answered a listing of itself',
  );
}

/**
 * Whether an index file sits beside a copy's log, and which file its own header speaks for.
 *
 * Neither call writes anything: the listing decides the absence, and the header decides the
 * naming. Where the reading of the log already listed the directory to answer that the log is not here, that
 * same listing is handed in and asked no second time, because the two absences are one account of one
 * directory. An entry the listing named and this reading could not reach is refused rather than answered,
 * which is the rule `readCopyLog` states for the log itself, because `'absent'` is a fact about a
 * directory's listing and a reading that met no bytes has no such fact to state.
 *
 * The read stops at the header, which is the whole of what this member weighs. The header carries a
 * version, the record kind the entries under it are, the disclosure pair every record beneath them states,
 * the number the volume had for the log the index was written beside, and the chain head the sealed run
 * chains from. The last of those is the term an ordinary transfer survives: a copy carried byte for byte
 * beside its log holds the same chain and a different number, so this reading weighs the binding against
 * the head it recomputed from the copy's own bytes and states which file the index names as a separate
 * fact. An index whose binding matches no head this reading reached was sealed against a chain this copy
 * does not hold, and that is refused by name rather than folded into the word for another file, because an
 * operator told to look at the wrong volume goes looking at the wrong thing. Where the directory holds no
 * log at all, there is no head to weigh the header against and no number either, and the answer says that
 * instead of claiming the header names another file.
 */
async function readCopyIndex(
  dir: string,
  identity: string,
  receiptKind: ReceiptRecordKind,
  entries: string[] | null,
  sealHead: Uint8Array,
): Promise<StoreInspection['index']> {
  const path = join(dir, RECEIPT_SIDECAR_FILE);
  let listing: string[];
  if (entries === null) {
    try {
      listing = await readdir(dir);
    } catch (cause) {
      throw unreadableIndex(`sits in a directory that refused a listing of itself with ${errnoName(cause)}`);
    }
  } else {
    listing = entries;
  }
  if (!listing.includes(RECEIPT_SIDECAR_FILE)) {
    return 'absent';
  }
  let handle: FileHandle;
  try {
    handle = await open(path, 'r');
  } catch (cause) {
    throw unreadableIndex(`was named by a listing of its directory and refused to open with ${errnoName(cause)}`);
  }
  try {
    const head = Buffer.alloc(SIDECAR_HEADER_BYTES);
    if ((await handle.read(head, 0, SIDECAR_HEADER_BYTES, 0)).bytesRead < SIDECAR_HEADER_BYTES) {
      return 'for-another-file';
    }
    const identityLength = head.readUInt16BE(7);
    const sourceLength = head.readUInt16BE(SIDECAR_SOURCE_LEN_OFFSET);
    const named = Buffer.alloc(identityLength + sourceLength);
    if (
      head.subarray(0, 4).toString('utf8') !== SIDECAR_MAGIC ||
      head.readUInt16BE(4) !== SIDECAR_VERSION ||
      head.readUInt8(6) !== receiptKindByte(receiptKind) ||
      identityLength === 0 ||
      (await handle.read(named, 0, named.length, SIDECAR_HEADER_BYTES)).bytesRead < named.length
    ) {
      return 'for-another-file';
    }
    // Read through the one header parser an opening uses, so a copy and a live volume are told the same
    // facts about one header. The log this reading met decides the rest.
    const stated = readSidecarHeader(Buffer.concat([head, named]), receiptKind);
    if (stated === null) {
      return 'for-another-file';
    }
    if (identity === '') {
      return 'beside-no-log';
    }
    if (!stated.sealHead.equals(Buffer.from(sealHead))) {
      throw unsealedIndex(stated.sealHead, sealHead);
    }
    return stated.identity === identity ? 'for-this-log' : 'for-another-file';
  } catch (cause) {
    if (cause instanceof StoreError) throw cause;
    throw unreadableIndex(`opened and then refused to be read with ${errnoName(cause)}`);
  } finally {
    await handle.close();
  }
}

/**
 * The refusal for an index whose header binds it to a chain this reading never met, naming the voice that
 * declined, the head the copy's own bytes recomputed and the head the header claims was sealed.
 *
 * The two are stated as hex because the caller that has to say which of the two chains this directory
 * holds reads them off a manifest, not off a sentence. Nothing here says which file either belongs to:
 * the binding is a statement about content, which is the whole point of weighing it.
 */
function unsealedIndex(claimed: Uint8Array, reached: Uint8Array): StoreError {
  return new StoreError(
    'STORE_SIDECAR_SEAL_UNMATCHED',
    `an inspection of this copy states only the bytes it read: the index ${RECEIPT_SIDECAR_FILE} binds` +
      ` itself to the chain head ${Buffer.from(claimed).toString('hex')}, which is no head this reading` +
      ` recomputed walking ${RECEIPT_STORE_FILE}, whose chain runs through ${Buffer.from(reached).toString('hex')}` +
      ' at the record an index would have to speak for. The witness beside this copy was sealed against' +
      ' bytes this copy does not hold, so no figure here is weighed against it and no figure it witnesses' +
      ' was discarded',
  );
}

/**
 * The refusal for an index a listing named and this reading could not meet, in the shape every arm of one
 * shares: what was asked for, what the volume answered, and the statement that no word follows from that.
 */
function unreadableIndex(opening: string): Error {
  return new Error(
    `an inspection states only the bytes it read: the index ${RECEIPT_SIDECAR_FILE} ${opening}, so this` +
      " copy holds a witness this reading never met, and 'absent' is reserved for a directory that answered" +
      ' a listing of itself and named no such entry',
  );
}

/**
 * The bound one compaction states, carrying only the members its own record states.
 *
 * `trimEvent` folds the two zeros a trim record's bytes carry into absent bounds, which is the reading
 * section 5.2 of `docs/receipt-spec.md` publishes, and a spread of its answer carries both names with
 * nothing behind them. An entry whose `under` then holds two members in the count of its own keys is not
 * the entry the `served` list is for: the list separates a file that compacted under no bound from a file
 * that never compacted, and only the key list can be asked that question. So a name appears here exactly
 * when the record states a bound under it.
 */
function statedUnder(bound: RetentionBound): RetentionBound {
  const stated: { maxAgeSeconds?: number; maxCount?: number } = {};
  if (bound.maxAgeSeconds !== undefined) {
    stated.maxAgeSeconds = bound.maxAgeSeconds;
  }
  if (bound.maxCount !== undefined) {
    stated.maxCount = bound.maxCount;
  }
  return Object.freeze(stated);
}

/**
 * Reads a receipt store directory as one, without becoming a store over it.
 *
 * An opening answers what a directory holds by writing to it: it takes the claim in
 * `receipts.log.owner`, creates the log when absent, and cuts an unfinished tail off the end. Each of
 * those is right for the process that is going to append and wrong for a question about a copy, so this
 * answers the same questions from handles opened `'r'`: it reads the claim, the log and the header of the
 * index beside the log, and writes nothing to any of them.
 *
 * The whole log is walked and its index is declined: an index is saved state written by some process
 * that held the directory, and the point of an inspection is what the bytes say now. Declining it is not
 * pretending it is absent, so `index` states which file sits beside the log and what that file's header
 * claims it speaks for, and no figure this answer reports is weighed against it. A leading
 * `KIND_TRIM` run is read from the same bytes, so the anchor and the retirement history are recomputed
 * rather than remembered. A log that is absent answers an empty store in the report, because a report is
 * what one handle did and a handle that met no file did the same nothing as one that met an empty one;
 * that same directory is answered apart in the inspection, because which of the two it was, and how many
 * bytes past its last whole record it holds, are facts about the bytes rather than about this reading.
 * Reaching the bytes is a precondition of that answer rather than one of its values: a path naming no
 * directory, a file named where a directory was meant and an entry this reading could not read refuse
 * rather than being reported under either word, because none of them is a copy that lost a log. A
 * claim naming a process this one can see running is a refusal rather than a directory to read: those
 * bytes are a store being appended to, and an answer about them is not an answer about a copy.
 */
export async function inspectFileReceiptStore(options: {
  readonly dir: string;
  readonly receiptKind?: ReceiptRecordKind;
}): Promise<ReceiptStoreInspector> {
  const path = join(options.dir, RECEIPT_STORE_FILE);
  const receiptKind = options.receiptKind ?? DEFAULT_RECEIPT_RECORD_KIND;
  // Refused before the directory is read, as an opening refuses it: a kind no record can state is not a
  // kind an inspection can be believed for either.
  assertReceiptKind(receiptKind, undefined);
  // Read, compared and reported: taking the claim is what an opening does, and a reader that reached it
  // would create a file, rewrite a holder's name, or move a claim aside.
  const stated = await readFile(join(options.dir, RECEIPT_OWNER_FILE), 'utf8').catch(() => null);
  if (stated !== null) {
    const reading = readClaim(stated);
    if ('claim' in reading && holderState(reading.claim) === 'running') {
      throw ownedRefusal(
        options.dir,
        reading.claim,
        'this inspection read that claim, no record, and wrote nothing',
      );
    }
  }
  // `'r'` and nothing wider, and an absent log is this reader's answer rather than a file to create:
  // `scan` opens the log `'a+'` and `walk` truncates what will not chain, and this reading reaches neither.
  // A log this reading could not reach at all is not answered here: `readCopyLog` raises, because a figure
  // read out of nothing is the one answer this seam has no business giving.
  const reading = await readCopyLog(options.dir, path);
  const log = reading.log ?? Buffer.alloc(0);
  const identity = reading.identity;
  const scan = emptyScan(receiptKind);
  parseRecords(log, 0, scan, null);
  // Stated here rather than left for `stateOf` to infer: an unset length would report the scanned end as
  // the length this inspection met, which is the length a reader that could cut would have produced.
  const account: LogAccount = { bytesBefore: log.length, partialTailBytes: 0 };
  const state = stateOf(scan, identity, account);
  // Asked after the log is walked, because the term the header is weighed against is the chain head this
  // reading recomputed out of these bytes: where the index binds to that head it speaks for this content
  // whichever file it sits in, and the number this reading met the log under only decides which word the
  // answer uses. The listing that decided a missing log decides a missing index from the same account
  // where it was the one that answered. No figure below is read from either.
  const index = await readCopyIndex(options.dir, identity, receiptKind, reading.entries, chainStateOf(state).anchor);
  const report: StoreOpenReport = Object.freeze({
    bytesBefore: log.length,
    bytesAfter: log.length,
    partialTailBytes: 0,
    claim: 'not-taken',
  });
  // What the held set says about its own span, stated as an absence when nothing is held rather than as
  // the two zeros `windowOf` answers with, which are a manifest's figures read beside a count that decides
  // what they mean. This answer carries no such count beside them.
  let heldFrom: number | null = null;
  let heldTo: number | null = null;
  for (const where of state.records.values()) {
    heldFrom = heldFrom === null ? where.iat : Math.min(heldFrom, where.iat);
    heldTo = heldTo === null ? where.iat : Math.max(heldTo, where.iat);
  }
  // Built once, from the reading above, and handed back by every call: an inspection is an account of the
  // bytes this walk met, and an account a later call could rewrite is a figure nobody can quote.
  const inspection: StoreInspection = Object.freeze({
    // The count of what the chain carries, read off the sequence the walk reached rather than off the index
    // it filled: an id filed twice sits at two places in the chain and one place in the index, and `bytes`
    // beside it is the length of both records. The set of names the copy answers under is what `window()`
    // states, and the two figures are kept apart rather than folded into one.
    held: Object.freeze({ records: state.nextSeq, bytes: log.length, from: heldFrom, to: heldTo }),
    // One entry per trim, in the order the file chains them, read off the same list `chainState()` reports.
    // Nothing is summed across the entries, and nothing is summed with `held`: the totals a deployment
    // wants are `retired.byAge` and `retired.byCount`, which that member states and this one does not.
    served: Object.freeze(
      state.trims.map((trim) =>
        Object.freeze({
          at: trim.at,
          records: trim.byAge + trim.byCount,
          under: statedUnder(trim.under),
        }),
      ),
    ),
    // `scan.end` is the byte past the last record this walk chained, so everything the log holds beyond it
    // is a residue this reading counted and had no way to move: an opening cuts a tail, and this one cannot.
    residueBytes: log.length - scan.end,
    log: reading.log === null ? 'absent' : 'present',
    // The one member read off saved state, and read for the file's presence and its header's own claim
    // rather than for anything the entries beneath that header would have said.
    index,
    undeterminable: UNDETERMINABLE,
    head: Buffer.from(state.head).toString('hex'),
  });

  /**
   * One handle per read, put down by the read that opened it. The interface hands a caller no way to
   * close a handle, and a handle this process sits on is a handle an operator restoring the file has to
   * wait out, so nothing here is held between calls.
   */
  async function throughLog<T>(what: string, work: (file: FileHandle) => Promise<T>): Promise<T> {
    const file = await open(path, 'r').catch(() => null);
    if (file === null) {
      throw new StoreError('STORE_LOG_UNREACHED', `the log this inspection read is not at ${path} to ${what}`);
    }
    try {
      return await work(file);
    } finally {
      await file.close();
    }
  }

  return {
    async get(id: string): Promise<Uint8Array | null> {
      const where = state.records.get(id);
      return where === undefined ? null : throughLog(`read record ${id}`, (file) => readReceipt(file, where, id));
    },

    async window(): Promise<RetainedWindow> {
      return windowOf(state.records.values());
    },

    async head(): Promise<Uint8Array> {
      return new Uint8Array(state.head);
    },

    async chainState(): Promise<ChainState> {
      return chainStateOf(state);
    },

    range(from: number, to: number): ReceiptRange {
      // The inspection's own index, fixed here: nothing retires a record from a directory this reader
      // holds no claim on, and no serving bound is stated because no deployment's bound is in the bytes.
      const snapshot = state.records;
      const through = state.nextSeq;
      const declined = newWalkRefusals('inspection');
      const range: ReceiptRange = Object.freeze({
        refusal: declined.refusal,
        async *[Symbol.asyncIterator](): AsyncIterator<StoredReceipt> {
          let walk: FileHandle | null = null;
          try {
            for (const batch of servedBatches(snapshot, from, to, through, undefined)) {
              for (const [id, where] of batch) {
                walk ??= await open(path, 'r');
                const receipt = await readReceipt(walk, where, id);
                // The disclosure inside these bytes names the source that stamped them; this machine's
                // clock qualifies nothing about a record that travelled here from another deployment. A
                // payload this copy states no source in is named in `refusal` and costs the walk nothing
                // after it, because the copy's own bytes stay reachable one record at a time through `get`.
                const claim = claimOf(stampedSourceOf, declined, receipt, id, where.iat, from, to);
                if (claim !== null) {
                  yield { id, iat: where.iat, receipt, claim };
                }
              }
            }
          } finally {
            declined.settle();
            if (walk !== null) {
              await walk.close();
            }
          }
        },
      });
      return range;
    },

    async openReport(): Promise<StoreOpenReport> {
      return report;
    },

    async inspect(): Promise<StoreInspection> {
      return inspection;
    },
  };
}

/**
 * The same interface with nothing behind it but the process, which is what `--mock` and every
 * test that is not about durability asks for. It chains exactly as the file engine does, so
 * `head()` means one thing across both, and a restart takes it back to the empty digest because
 * there is nowhere else for it to live.
 *
 * It takes the same kind choice for the same reason: a store that writes the bounded kind has to seal the
 * period into the record it chains, or the two engines would report two heads for one set of receipts and
 * a mock run would stop being a reading of the durable one. What it has no equivalent of is the mixture
 * refusal, which is a claim about a file: nothing is being read back here, and a store that cannot hold
 * records of a kind it never wrote has no disagreement to notice.
 *
 * It takes the same suspension for the same reason: a mock run rehearses the durable store, and one that
 * retired a prefix the file would have held rehearses a deployment nobody is running.
 */
export function openMemoryReceiptStore(options: {
  readonly retention?: ReceiptRetention;
  readonly hold?: HoldSuspension;
  readonly serving?: ReceiptServing;
  readonly receiptKind?: ReceiptRecordKind;
} = {}): ReceiptStore {
  const retention = options.retention;
  const hold = options.hold;
  const serving = options.serving;
  const source = retention?.time ?? HOST_CLOCK_SOURCE;
  // The same whole-second floor the file store reads a source through, so the two stores age a record
  // at the same instant when handed the same source and the same period.
  const now = (): number => Math.floor(source.nowSeconds());
  const receiptKind = options.receiptKind ?? DEFAULT_RECEIPT_RECORD_KIND;
  assertBoundsStatable(retention);
  assertReceiptKind(receiptKind, retention);
  const recordKind = receiptKindByte(receiptKind);
  const entries = new Map<string, { iat: number; seq: number; prev: Uint8Array; receipt: Uint8Array; digest: Buffer }>();
  let chainHead: Uint8Array = new Uint8Array(PREV_BYTES);
  let chainSeq = 0;
  let retiredByAge = 0;
  let retiredByCount = 0;

  return {
    async put(id, receipt, iat) {
      const payload = receiptPayload(receipt, receiptKind);
      // The same three answers the durable engine gives, read off the same thing: what this name already
      // denotes. The record filed under a held name is folded again at the predecessor that record stated,
      // because a record is its stamp, its name, its bytes and its place in the chain together, and a fold
      // landing on the digest the index holds says the caller is asking for bytes this store already has.
      // Any other fold would leave two records behind one name, and is refused rather than written.
      const held = entries.get(id);
      if (held !== undefined) {
        if (encode(recordKind, held.prev, iat, id, payload).digest.equals(held.digest)) {
          return;
        }
        throw new StoreError(
          'STORE_ID_TAKEN',
          `receipt id ${id} is already filed at chain position ${String(held.seq)} of this store, and this ` +
            `call hands other bytes under that name: this store's index states the name, so the earlier ` +
            `record keeps its bytes, its place in the chain and its answer to a read`,
        );
      }
      const prev = chainHead;
      const record = encode(recordKind, prev, iat, id, payload);
      chainHead = record.digest;
      entries.set(id, { iat, seq: chainSeq++, prev, receipt, digest: record.digest });
      const retired = retire(entries, retention, now(), hold);
      for (const doomed of [...retired.byAge, ...retired.byCount]) {
        entries.delete(doomed);
      }
      retiredByAge += retired.byAge.length;
      retiredByCount += retired.byCount.length;
    },

    async get(id) {
      // The same reading the file engine gives: a record past its period is not served while it is
      // still held, and holding it is this engine's whole form of keeping.
      const where = entries.get(id);
      if (where === undefined || unservedIds(entries, retention, now(), hold).has(id)) return null;
      return where.receipt;
    },

    range(from, to): ReceiptRange {
      // The same promise the file engine makes: the set is fixed when the walk is asked for, and the
      // serving bound sizes what the walk holds rather than what it serves.
      const snapshot = entries;
      const through = chainSeq;
      const unserved = unservedIds(snapshot, retention, now(), hold);
      const declined = newWalkRefusals('store');
      const range: ReceiptRange = Object.freeze({
        refusal: declined.refusal,
        async *[Symbol.asyncIterator](): AsyncIterator<StoredReceipt> {
          try {
            for (const batch of servedBatches(snapshot.entries(), from, to, through, serving?.maxServedReceipts)) {
              for (const [id, where] of batch) {
                if (unserved.has(id)) continue;
                // The same rule the durable engine serves under: the interval was matched against this
                // opening's own clock reading and its age and count bounds, and the claim beside the
                // record is written from the record.
                const claim = claimOf(servedSourceOf, declined, where.receipt, id, where.iat, from, to);
                if (claim !== null) {
                  yield { id, iat: where.iat, receipt: where.receipt, claim };
                }
              }
            }
          } finally {
            declined.settle();
          }
        },
      });
      return range;
    },

    async window() {
      // The same reading the file engine gives, so a mock run rehearses the durable one instead of
      // ageing on a different rule.
      return windowOf(kept(entries, unservedIds(entries, retention, now(), hold)));
    },

    async retainedBySuspension() {
      return keptBySuspension(entries, retention, now(), hold);
    },

    async head() {
      return new Uint8Array(chainHead);
    },

    timeSource(): StampDeclaration {
      return { name: source.name, uncertaintySeconds: source.uncertaintySeconds };
    },

    async chainState(): Promise<ChainState> {
      // The first item a reader would walk, in the order it would walk it: starting anywhere else
      // means the digests recompute to a head this store never had. The lowest chain position still
      // retained is that item, and it is the position rather than the stamp that decides, because two
      // stamps taken out of order are still one record after the other.
      let oldestPrev: Uint8Array | undefined;
      let oldestSeq = Number.POSITIVE_INFINITY;
      for (const where of entries.values()) {
        if (where.seq < oldestSeq) {
          oldestSeq = where.seq;
          oldestPrev = where.prev;
        }
      }
      return {
        anchor: new Uint8Array(oldestPrev ?? chainHead),
        retired: { byAge: retiredByAge, byCount: retiredByCount, trims: [] },
      };
    },

    async openReport(): Promise<StoreOpenReport> {
      // Nothing behind this store is a file or a directory, so the figures are the ones an empty log
      // answers with and the claim is the one an opening that wrote none reports.
      return { bytesBefore: 0, bytesAfter: 0, partialTailBytes: 0, claim: 'not-taken' };
    },
  };
}
