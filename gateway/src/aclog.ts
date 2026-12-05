import { mkdir, readdir, readFile, unlink, appendFile, writeFile } from 'node:fs/promises';
import type { Dirent } from 'node:fs';
import { join } from 'node:path';
import type { AccessEnd, AccessRecord } from './access-record.js';
import { HOST_CLOCK_SOURCE, type TimeSource } from './store.js';
import {
  journalPartsNamed,
  openAccessJournal,
  scanJournalPartNames,
  splitCompleteLines,
  type AccessJournal,
  type JournalPartRef,
} from './journal.js';

export type { AccessRecord } from './access-record.js';
export type { AccessEnd } from './access-record.js';
export const ACCESS_RECORD_FIELDS: readonly (keyof AccessRecord)[] = [
  't',
  'rid',
  'cred',
  'auth',
  'scope',
  'm',
  'p',
  'rcp',
  'nce',
  'st',
  'dur',
  'deny',
  'end',
];
const ACCESS_ENDS: ReadonlySet<string> = new Set(['served', 'abandoned', 'destroyed']);

/**
 * The same floor as `MINIMUM_RETENTION_SECONDS` in store.ts, stated in days. They are two literals
 * in two files, tied by an assertion in `test/aclog.test.ts`: drift is caught by a red test, not
 * prevented by the type system, and an import of the store from here is the coupling this file
 * does not have.
 */
export const MINIMUM_RETENTION_DAYS = 184;
export const MAX_ACCESS_FILE_BYTES = 32 * 1024 * 1024;
const FILE_PREFIX = 'access-';
const FILE_SUFFIX = '.jsonl';
/**
 * The name this writer makes and the name the sweep collects. Exported for the same reason as the
 * pattern below: the published CLI opens these files and cannot import this module at run time, so it
 * carries its own copy of this shape, and `packages/cli/test/accesslog.test.ts` holds the two copies
 * to the same set of names. Without that gate a widened part name here would leave the scrub skipping
 * real parts while reporting a count and a marker, which reads as an erasure that did not happen.
 */
export const ACCESS_PART_NAME = /^access-(\d{4}-\d{2}-\d{2})-(\d{3})\.jsonl$/u;
/**
 * The two families retention owns. A scrub marker is personal data at the level of a credential id,
 * so it cannot outlive the window that erased its subject, and it carries a date in its name for
 * exactly that reason. Only the sweep matches it: a marker is not a part this log writes to, counts
 * in its window, or shows in the start-up file list, and all three read names through
 * `ACCESS_PART_NAME`.
 *
 * Exported because the published CLI writes these names and cannot import this module at run time, so
 * the rule that a marker must be collectable lives in both packages. Its naming function is checked
 * against this pattern, and the CLI's copy of the part pattern above is checked against both, in
 * `packages/cli/test/accesslog.test.ts`.
 */
export const RETENTION_SWEEP_NAME = /^(?:access|scrub)-(\d{4}-\d{2}-\d{2})-(\d{3})\.jsonl$/u;
const DAY_MS = 86_400_000;
const ACCESS_FIELD_NAMES: ReadonlySet<string> = new Set<string>(ACCESS_RECORD_FIELDS);

export interface AccessWindow {
  from: number | null;
  to: number | null;
  count: number;
  /**
   * How many of the parts this answer was listed out of the volume did not answer the read.
   *
   * The figure rides beside `count` because a part that left takes its lines with it, and a shorter window
   * read alone is a subtraction with nothing marking it. Every window this file answers states it under one
   * name: the log that made the directory, the reader of a copy, and the in-memory log, which lists no part,
   * loses none, and answers the zero. Each of those figures reaches a caller as the `partsGone` member of
   * that arm's `window()` answer, so an operator weighing two of them is weighing one thing. Zero is
   * stated, not left off, because a window that lost nothing is an answer too and an absent figure cannot
   * tell it from a reader that never looked. What this member is not: a counted part is a name the listing
   * gave and the read could not open, which says nothing about whether a retention duty was met, and no
   * clause of it is a claim that anything was erased, on schedule or at all.
   */
  partsGone: number;
}

/**
 * What a log directory says about itself to something that cannot change it.
 *
 * An opening answers these questions by writing: it creates the directory, replays the journal a previous run
 * left into the day parts, unlinks those parts behind itself, and drains the live journal before its window and
 * before its part list, though not before the answer about what a crash left.
 * Each of those is right for the process going to append and wrong for a question about a directory somebody
 * copied, so this is the part of the contract a reader can hold without reaching for a byte to move. A live
 * log is a reader plus the members that append, settle and close, so one count of one union is written once
 * and both entry points read it, rather than a copy kept beside each of them to drift.
 *
 * `window()` is the day parts as they stand at the call. A start settles its journal into them before it counts,
 * and an inspection reads the parts and leaves the journal where it lies, so a record that has reached no part is
 * missing from an inspection's figure by design, and `pendingParts()` names the parts holding the records the
 * first does not: the two are one answer read apart rather than two counts of one record. That pairing is the
 * point: a window with a hidden gap is a number an operator would weigh against a retention period without
 * knowing which half of the run it counted.
 *
 * A part a sweep collected between the listing and the read is a part that is gone, and either entry
 * point answers its absence with the parts that remain and states how many were gone: a routine crossing of a
 * question is no reason to refuse it, and no reason either to leave the subtraction off the answer. How far a
 * member reaches into a volume it did not make is where this contract stops, and the two arms part
 * there. Of the states an inspection refuses, a start either meets none of them, because the opening made the
 * directory it is asked about, or answers the volume's own error: a writer may conclude its own log is empty, and
 * a reader of a carried copy, which made nothing, may not.
 */
export interface AccessLogReader {
  /** The span and count of the records the day parts hold at the call. An inspection reads those parts
   * and no other file; a start settles its journal into them first, which is the difference the two
   * entry points exist to draw. */
  window(): Promise<AccessWindow>;

  /** Every part of this log's own name family on the volume, oldest first, by full path. A scrub marker is
   * not one of them: it belongs to the sweep, and counting its lines would widen this window by records no
   * request wrote. */
  files(): Promise<string[]>;

  /**
   * What a crash left: the journal parts holding a record id that no day part holds, in the order a replay would
   * take them, and no promise that a start would accept the parts it names.
   *
   * Reading both families is the whole of what this member does, and writing neither: a settle moves a line into a
   * day part and leaves the part standing, so every day part is opened for the ids it holds, not only the journal
   * parts this answer names. Names from a listing alone would report a settled record as still to recover, and a
   * caller adding the two figures together would charge it twice. The lines stay where they are: a replay collects
   * the receipts of a crash to answer a window, and a carried copy needs those receipts left to be read again.
   */
  pendingParts(): Promise<JournalPartRef[]>;
}

export interface AccessLog extends AccessLogReader {
  record(entry: AccessRecord): Promise<void>;
  drain(): Promise<void>;
  close(): Promise<void>;
}

/**
 * The question this log asks about one day before its sweep collects a part: does something other than
 * this window keep it.
 *
 * It is an injected predicate and not a record type, for the reason `store.ts` gives its own suspension:
 * which instruction names a day, what span it covers and whether it still stands belong to the
 * deployment, and weighing them where the ages are read keeps one rule rather than two. A day is handed
 * as the `YYYY-MM-DD` string read off the file name, because that is the only fact about age this sweep
 * owns: `store.ts` asks about a record's stamp, and this arm asks about the day a part is named for,
 * since a part carries many stamps and none of them may be re-read to decide an age.
 */
export interface AccessLogHold {
  /**
   * Whether the day named in a part's own name is kept at the instant `nowMillis` the sweep reads.
   * A day the caller answers false for is aged exactly as it was before this option existed.
   */
  coversDay(day: string, nowMillis: number): boolean;
}

export interface AccessLogOptions {
  /**
   * A request, not a clamp: `MINIMUM_RETENTION_DAYS` is the default when no value is named, and it
   * binds as a floor only where a caller agrees to one. Enforcing it against a caller is the job of
   * the surface that reads the operator's configuration. That surface is `gateway/src/cli.ts`, and what
   * a deployment's agreement is made with is its instruction record, `gateway/src/instruction-record.ts`:
   * the period that deployment states it owes, and whether it takes this floor as its own. The record
   * reaches this writer only as the number the run opened with, so a window a deployment wrote down and
   * a window it was offered are the same bytes here, and nothing in this file weighs one against the
   * other.
   */
  days?: number;
  /**
   * Suspends the sweep for the days it covers, which are then kept whatever this window says. Absent
   * means nothing is suspended: every part whose name-day is past the window is collected, which is the
   * answer every log this repository has published was aged under. It is an argument of one opening,
   * like the store's, so an opening without one reaches no instruction and ages what it always aged.
   */
  hold?: AccessLogHold;
  maxBytesPerFile?: number;
  /**
   * The clock this log ages by, in milliseconds, for a caller that has one to hand. It draws the
   * retention cutoff and nothing else: which day a line is written under comes from the record's own
   * stamp, so this stays a millisecond read whatever the source below declares.
   */
  nowMillis?: () => number;
  /**
   * Where `nowMillis` comes from when it names nothing: the same named source the rest of this process
   * stamps with, read at whole-second resolution. Absent means `HOST_CLOCK_SOURCE`, so how long a line
   * is kept, and when a day's files are collected, answer to a source the deployment named rather than
   * to one it was never told about. A source reads seconds and this log compares milliseconds, so one
   * multiply at the fallback below is the whole of the reconciliation; a caller needing sub-second
   * resolution passes `nowMillis` and stays in milliseconds. The `t` on the records this bound ages is
   * read through that same source where the line is written, in `server.ts`, so a cutoff and the stamp
   * it ages never come from two clocks that have not met.
   */
  time?: TimeSource;
  /**
   * Schedules the journal consumer's background ticks, for a caller that must hold the drain back and
   * pump it by hand. Absent means `setImmediate`, and no production caller passes this.
   */
  schedule?: (task: () => void) => void;
}

function dayOf(millis: number): string {
  return new Date(millis).toISOString().slice(0, 10);
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The allowlist is applied here rather than trusted from the caller: an object
 * written by a future hook cannot add a field to the line, because only these names
 * are read out of it. That is the whole control, so it does not live in the code
 * that assembles the record.
 */
export function renderAccessLine(entry: AccessRecord): string {
  requireStatedEnd(entry);
  const out: Record<string, unknown> = {};
  for (const field of ACCESS_RECORD_FIELDS) out[field] = entry[field];
  return `${JSON.stringify(out)}\n`;
}

/**
 * A record handed to a writer has to state how the exchange ended. Only a line read back from before the member
 * existed may lack it, and a writer that accepted the absence would make the two readings of a missing `end`
 * indistinguishable in files a deployment keeps for the retention floor.
 */
function requireStatedEnd(entry: AccessRecord): void {
  // Read through an optional shape rather than off the declaration, because the refusal is for a caller that
  // bypassed it: a record with no member at all is dropped by `JSON.stringify` and reads back as one written
  // before the member existed, which is the confusion this function exists to prevent.
  const stated: AccessEnd | null | undefined = (entry as { readonly end?: AccessEnd | null }).end;
  if (stated === null || stated === undefined) {
    throw new Error('access record states no end cause: end');
  }
}

function textField(raw: Record<string, unknown>, field: string): string {
  const value = raw[field];
  if (typeof value !== 'string') throw new Error(`access field ${field} is not a string`);
  return value;
}

function numberField(raw: Record<string, unknown>, field: string): number {
  const value = raw[field];
  if (typeof value !== 'number') throw new Error(`access field ${field} is not a number`);
  return value;
}

function nullableTextField(raw: Record<string, unknown>, field: string): string | null {
  const value = raw[field];
  if (value === null) return null;
  if (typeof value !== 'string') throw new Error(`access field ${field} is neither a string nor null`);
  return value;
}

export function parseAccessLine(line: string): AccessRecord {
  const value: unknown = JSON.parse(line);
  if (!isJsonObject(value)) {
    throw new Error('access line is not an object');
  }
  for (const key of Object.keys(value)) {
    if (!ACCESS_FIELD_NAMES.has(key)) {
      throw new Error(`unknown field in access line: ${key}`);
    }
  }
  for (const field of ACCESS_RECORD_FIELDS) {
    // The one absence a reader must not read as corruption: every line written before `end` existed lacks it, and a
    // deployment keeps those lines for at least the retention floor past the release that added the member.
    if (!(field in value) && field !== 'end') throw new Error(`missing field in access line: ${field}`);
  }
  const auth = nullableTextField(value, 'auth');
  if (auth !== null && auth !== 'pop' && auth !== 'bearer') {
    throw new Error('access field auth is neither pop, bearer, nor null');
  }
  const statedEnd = value['end'];
  if (statedEnd !== undefined && statedEnd !== null
    && (typeof statedEnd !== 'string' || !ACCESS_ENDS.has(statedEnd))) {
    throw new Error('access field end is neither served, abandoned, destroyed, nor null');
  }
  const end: AccessEnd | null = statedEnd === undefined || statedEnd === null
    ? null
    : statedEnd as AccessEnd;
  return {
    t: numberField(value, 't'),
    rid: textField(value, 'rid'),
    cred: nullableTextField(value, 'cred'),
    auth,
    scope: nullableTextField(value, 'scope'),
    m: textField(value, 'm'),
    p: textField(value, 'p'),
    rcp: nullableTextField(value, 'rcp'),
    nce: nullableTextField(value, 'nce'),
    st: numberField(value, 'st'),
    dur: numberField(value, 'dur'),
    deny: nullableTextField(value, 'deny'),
    end,
  };
}

export interface MemoryAccessLog extends AccessLog {
  /** Test and inspection only; nothing on a request path reads this. */
  entries(): AccessRecord[];
  prune(atMillis: number): Promise<void>;
}

export function openMemoryAccessLog(options: AccessLogOptions = {}): MemoryAccessLog {
  const days = options.days ?? MINIMUM_RETENTION_DAYS;
  const hold = options.hold;
  const time = options.time ?? HOST_CLOCK_SOURCE;
  const nowMillis = options.nowMillis ?? ((): number => Math.floor(time.nowSeconds()) * 1000);
  let kept: AccessRecord[] = [];
  let closed = false;
  /**
   * A record is dropped when its age passes the window and no hold covers the day its own stamp falls
   * on. The day is taken the way the file arm takes it, from the stamp rather than from a name, so a
   * held day survives whole here as it does there: dropping the records a hold names would be the loss
   * the suspension exists to prevent.
   */
  async function pruneLocked(at: number): Promise<void> {
    kept = kept.filter(
      (entry) => entry.t > at - days * DAY_MS || (hold !== undefined && hold.coversDay(dayOf(entry.t), at)),
    );
  }
  return {
    async record(entry) {
      if (closed) throw new Error('the access log is closed');
      // The file arm refuses through the renderer it has to run anyway. This arm keeps the record as an
      // object, so the same rule is stated here: a caller cannot tell the two arms apart by handing
      // either one a record that names no cause.
      requireStatedEnd(entry);
      kept.push(entry);
      await pruneLocked(nowMillis());
    },
    async drain() {},
    async prune(at) {
      await pruneLocked(at);
    },
    async window() {
      // No listing and no part behind either: this arm holds its records in a list, so the figure it owes for
      // a part it lost is the zero that says none was ever there to lose.
      if (kept.length === 0) return { from: null, to: null, count: 0, partsGone: 0 };
      const times = kept.map((entry) => entry.t);
      return { from: Math.min(...times), to: Math.max(...times), count: kept.length, partsGone: 0 };
    },
    async files() {
      return [];
    },
    /**
     * Nothing is settled anywhere: this log holds its records in a list and writes no journal, so the one
     * answer it can give about what a crash left is that there was no crash to leave it in.
     */
    async pendingParts() {
      return [];
    },
    entries() {
      return [...kept];
    },
    async close() {
      closed = true;
      kept = [];
    },
  };
}

interface DayPart {
  day: string;
  part: number;
}

/** A `DayPart` plus the name it was listed under, which is the only thing two families share. */
interface ListedFile extends DayPart {
  name: string;
}

function ordered<T extends DayPart>(parts: T[]): T[] {
  return [...parts].sort((left, right) =>
    left.day === right.day ? left.part - right.part : left.day < right.day ? -1 : 1,
  );
}

function baseName(entry: DayPart): string {
  return `${FILE_PREFIX}${entry.day}-${String(entry.part).padStart(3, '0')}${FILE_SUFFIX}`;
}

function fileOf(dir: string, entry: DayPart): string {
  return join(dir, baseName(entry));
}

/** A missing `code` is not a missing file, so the `in` check carries the narrowing. */
function isNotFound(err: unknown): boolean {
  return err instanceof Error && 'code' in err && err.code === 'ENOENT';
}

/**
 * Turns a missing file into the empty answer it deserves and lets every other error through. A
 * file deleted between listing and reading shortens nothing by lying; a file that cannot be read
 * has to surface, because "nothing was retained" and "the retention is unreadable" are different
 * answers to a compliance question.
 */
function whenNotFound<T>(fallback: T): (err: unknown) => T {
  return (err: unknown): T => {
    if (!isNotFound(err)) throw err;
    return fallback;
  };
}

/** The errno name a volume call left behind, which is the only part of its answer a refusal quotes. */
function volumeErrno(cause: unknown): string {
  const code = cause instanceof Error ? (cause as NodeJS.ErrnoException).code : undefined;
  return code ?? 'no errno name';
}

/**
 * The refusal for a volume this reading never met.
 *
 * A plain `Error` carries it, because a directory that will not list itself says nothing about what an access
 * log is formatted to hold and earns no name in this file's own taxonomy. The sentence quotes the errno and
 * names no path: whoever handed in an absolute one would see it back in a red run, and the half an operator
 * acts on is which volume was unreachable.
 */
function unreadableVolume(errno: string): Error {
  return new Error(
    'an access log inspection states only the parts it listed: the volume refused a listing of itself with ' +
      `${errno}, so neither an empty window nor an empty part list is an answer this reader may give`,
  );
}

/**
 * The refusal for a part this reading was told about and could not take.
 *
 * The same shape as the volume's, one name wider: the part as the volume lists it, the errno, and nothing else,
 * because whoever handed in an absolute path would see it back in a red run and the half an operator acts on is
 * which name inside the copy the volume will not hand over.
 */
function unreadablePart(name: string, errno: string): Error {
  return new Error(
    'an access log inspection states only the parts it listed: the part ' +
      `${name} answered ${errno}, so neither a shorter window nor a list that named it is an answer this reader ` +
      'may give',
  );
}

/**
 * The parts one listing names, matched and ordered.
 *
 * One name parse behind both patterns, and the listed name travels beside the rebuilt path: a refusal quotes
 * the name the volume gave rather than the path this reader rebuilt from it, because the path whoever handed
 * the directory in chose is not information the volume asked to be given back.
 */
function namedParts(names: string[], pattern: RegExp): ListedFile[] {
  return ordered(
    names.flatMap((name) => {
      const match = pattern.exec(name);
      if (match === null) return [];
      const day = match[1];
      const part = match[2];
      if (day === undefined || part === undefined) return [];
      return [{ day, part: Number(part), name }];
    }),
  );
}

/**
 * One listing of a volume, then the parts of one family it names. A volume that is not there answers none,
 * which is what a writer of this directory may conclude about it and what a reader of one may not: a reader
 * asks the volume at every call and refuses the answer it gives, because it never made the directory whose
 * emptiness it would be reporting.
 */
async function listParts(dir: string, pattern: RegExp): Promise<ListedFile[]> {
  return namedParts(await readdir(dir).catch(whenNotFound<string[]>([])), pattern);
}

/**
 * What the volume itself answered this time, entry by entry.
 *
 * A refusal of any errno, the missing volume among them, is the reading's own: reachability is a fact about the
 * call that asks, so a directory taken away since the reader was handed out is the state a mistyped path was
 * always, and both are refused in the sentence the construction used. The entries come back with their kinds
 * because a name the volume lists as a directory is one no read of this reader will count.
 */
async function listedVolume(dir: string): Promise<Dirent[]> {
  try {
    return await readdir(dir, { withFileTypes: true });
  } catch (cause) {
    throw unreadableVolume(volumeErrno(cause));
  }
}

/** The names one listing gave up, which is what both name families are matched out of. */
function listedNames(entries: Dirent[]): string[] {
  return entries.map((each) => each.name);
}

/**
 * The parts of one family a volume's own listing named, with any of them that is a directory refused by name.
 *
 * The kind comes off the listing rather than out of a read, because naming the parts is what the member that
 * reads nothing does, and a name it vouched for is a name a caller then sizes, opens or transfers. The answer the
 * sentence quotes is the one the volume gives for that entry: the count meets the same directory at the read, and
 * the counting member and the listing member refuse it in the same words rather than one answering where the
 * other refused.
 */
function partsNamed(entries: Dirent[], pattern: RegExp): ListedFile[] {
  for (const each of entries) {
    if (each.isDirectory() && pattern.test(each.name)) throw unreadablePart(each.name, 'EISDIR');
  }
  return namedParts(listedNames(entries), pattern);
}

/**
 * How one part's bytes become text, and what a refusal costs the caller.
 *
 * The live log answers a volume's own error, because the run that made the directory is the one the operator is
 * asking about. A reader hands back its own sentence, because the caller of an inspection may have named the
 * volume by an absolute path it would rather not see quoted back.
 */
type ReadPartText = (path: string, name: string) => Promise<PartReading>;

/**
 * One part as its own read answered it: the text, and whether the volume still had the part at all.
 *
 * The absence travels beside the bytes rather than being read off them, because a part standing there holding
 * nothing is a part that was read, and a window that called it gone would be a figure with a silent error in
 * the wrong direction.
 */
interface PartReading {
  text: string;
  gone: boolean;
}

/**
 * The read the writer's own counts use: only a part that vanished between the listing and this call is forgiven,
 * and any other answer the volume gives surfaces as it was given. A forgiven one is reported as gone so the
 * count it cost has a figure beside it.
 */
const readForgivingGone: ReadPartText = async (path) =>
  await readFile(path, 'utf8').then(
    (text): PartReading => ({ text, gone: false }),
    (cause: unknown): PartReading => {
      if (!isNotFound(cause)) throw cause;
      return { text: '', gone: true };
    },
  );

/**
 * The reader's read: the same forgiveness for a part a sweep collected between two of its calls, and this
 * reader's own sentence for every other answer, because a volume's error names the path its caller wrote.
 * The forgiven part is counted rather than passed over, which is the whole of what the reader now says about it.
 */
const readRefusingUnreadable: ReadPartText = async (path, name) => {
  try {
    return { text: await readFile(path, 'utf8'), gone: false };
  } catch (cause) {
    if (isNotFound(cause)) return { text: '', gone: true };
    throw unreadablePart(name, volumeErrno(cause));
  }
};

/**
 * The records one part's text holds, in the order they were written.
 *
 * One parse rule behind every figure this file reads off a part: a line its own parser refuses is no record,
 * which is the rule the writer's count has always applied, and the stamps the window weighs and the ids the
 * pending answer weighs both come out of this loop rather than out of two copies of it.
 */
function* recordsIn(text: string): Generator<AccessRecord> {
  for (const line of text.split('\n')) {
    if (line.length === 0) continue;
    let parsed: AccessRecord;
    try {
      parsed = parseAccessLine(line);
    } catch {
      continue;
    }
    yield parsed;
  }
}

/**
 * The one counting walk.
 *
 * It reads each part with `readFile` and nothing wider, so both entry points over a log directory add up the
 * same bytes the same way: a line this file's own parser refuses is left out, because that is the rule the
 * writer's count has always applied and a reader with a stricter one would answer a different question than
 * the live log about the same file. A part the read refuses is raised, not skipped: a count that walked past
 * a part it could not open would report fewer records retained than the volume holds, and "nothing was
 * retained" and "the retention is unreadable" are different answers to a compliance question. A part the read
 * forgives is counted instead, so the shorter `count` arrives with the `partsGone` this walk states beside it
 * and an operator reading the `window()` answer can tell a sweep that ran from a day that held nothing.
 */
async function windowOverParts(
  dir: string,
  parts: ListedFile[],
  read: ReadPartText,
): Promise<AccessWindow> {
  let count = 0;
  let partsGone = 0;
  let from: number | null = null;
  let to: number | null = null;
  for (const each of parts) {
    const reading = await read(fileOf(dir, each), each.name);
    if (reading.gone) partsGone += 1;
    for (const record of recordsIn(reading.text)) {
      count += 1;
      from = from === null ? record.t : Math.min(from, record.t);
      to = to === null ? record.t : Math.max(to, record.t);
    }
  }
  return { from, to, count, partsGone };
}

/** The record ids the day parts hold, read through the same walk that counts them. */
async function settledRecordIds(
  dir: string,
  parts: ListedFile[],
  read: ReadPartText,
): Promise<Set<string>> {
  const ids = new Set<string>();
  for (const each of parts) {
    for (const record of recordsIn((await read(fileOf(dir, each), each.name)).text)) ids.add(record.rid);
  }
  return ids;
}

/**
 * The journal parts that still hold a record no day part holds.
 *
 * A settle moves a line into a day part and leaves the journal part standing: only a close, or a start replaying
 * what a crash left, unlinks it. So the names a listing gives up are not the answer this member owes, because a
 * part whose every line reached a day part holds nothing a recovery would take, and a caller adding the two
 * figures together would charge a settled record twice. Reading the ids out of the same parse the window counts
 * with is what makes the pair one count of one union rather than two counts of two halves.
 */
async function partsStillPending(
  dir: string,
  dayParts: ListedFile[],
  journalParts: JournalPartRef[],
  read: ReadPartText,
): Promise<JournalPartRef[]> {
  const settled = await settledRecordIds(dir, dayParts, read);
  const pending: JournalPartRef[] = [];
  for (const each of journalParts) {
    for (const record of recordsIn((await read(join(dir, each.name), each.name)).text)) {
      if (settled.has(record.rid)) continue;
      pending.push(each);
      break;
    }
  }
  return pending;
}

/**
 * Reads the journal parts a previous run left behind and hands their lines to the part writer
 * again, minus the lines the part files already hold, then unlinks every journal part. A start
 * that finds no journal parts pays one directory read and nothing else.
 *
 * The deduplication is by record id over the stamps the journal lines carry, because the crash
 * this recovery answers can sit anywhere between the journal append and the journal unlink: a
 * line may be in both places, in neither, or torn. A record id is unique per request across
 * restarts, so a line that survived into a part is recognized by its id and skipped exactly once,
 * and one that did not reach a part is appended exactly once. Reading only the parts whose
 * name-days overlap the journal's stamp span keeps the deduplication pass proportional to what
 * the journal held rather than to the whole log.
 *
 * A torn tail is answered only on the last part, where it is the mark of a write the previous
 * process died inside, and the record it was carrying had not resolved to any caller, so dropping
 * the fragment keeps the promise the resolution makes. The same fragment on an earlier part is
 * corruption, because rotation happens in a task that follows the append that filled the part.
 */
async function replayJournalIntoParts(
  dir: string,
  appendPart: (line: string) => Promise<void>,
  listAccessParts: () => Promise<ListedFile[]>,
): Promise<void> {
  const parts = await scanJournalPartNames(dir);
  if (parts.length === 0) return;
  const lines: string[] = [];
  const rids: string[] = [];
  let from = Number.POSITIVE_INFINITY;
  let to = Number.NEGATIVE_INFINITY;
  for (const [index, part] of parts.entries()) {
    const bytes = await readFile(join(dir, part.name)).catch(whenNotFound(Buffer.alloc(0)));
    const { complete, tornTail } = splitCompleteLines(bytes.toString('utf8'));
    if (tornTail !== null && index !== parts.length - 1) {
      throw new Error(`access journal part ${part.name} ends in a partial line while a later part exists`);
    }
    for (const line of complete) {
      let parsed: AccessRecord;
      try {
        parsed = parseAccessLine(line);
      } catch (err) {
        throw new Error(`access journal part ${part.name} holds a line that is not an access record`, {
          cause: err,
        });
      }
      lines.push(line);
      rids.push(parsed.rid);
      if (parsed.t < from) from = parsed.t;
      if (parsed.t > to) to = parsed.t;
    }
  }
  const seen = new Set<string>();
  if (lines.length > 0) {
    const fromDay = dayOf(from);
    const toDay = dayOf(to);
    for (const each of await listAccessParts()) {
      if (each.day < fromDay || each.day > toDay) continue;
      const text = await readFile(fileOf(dir, each), 'utf8').catch(whenNotFound(''));
      for (const line of text.split('\n')) {
        if (line.length === 0) continue;
        let parsed: AccessRecord;
        try {
          parsed = parseAccessLine(line);
        } catch {
          continue;
        }
        seen.add(parsed.rid);
      }
    }
    for (const [index, line] of lines.entries()) {
      const rid = rids[index];
      if (rid !== undefined && seen.has(rid)) continue;
      await appendPart(line);
    }
  }
  for (const part of parts) {
    await unlink(join(dir, part.name)).catch(whenNotFound(undefined));
  }
}

export async function openFileAccessLog(options: AccessLogOptions & { dir: string }): Promise<AccessLog> {
  const days = options.days ?? MINIMUM_RETENTION_DAYS;
  const hold = options.hold;
  const maxBytes = options.maxBytesPerFile ?? MAX_ACCESS_FILE_BYTES;
  const time = options.time ?? HOST_CLOCK_SOURCE;
  const nowMillis = options.nowMillis ?? ((): number => Math.floor(time.nowSeconds()) * 1000);
  const schedule = options.schedule;
  const dir = options.dir;
  await mkdir(dir, { recursive: true });

  let queue: Promise<void> = Promise.resolve();
  let sizeOfCurrent = 0;
  let currentDay: string | null = null;
  let currentPart = 0;
  let sweptDay: string | null = null;
  let closed = false;

  /**
   * This directory's own parts, by the name they were listed under. The `mkdir` above is why a listing that
   * answers nothing may be read as a volume holding no part: this writer made the directory it is reading.
   */
  function listOwnFiles(): Promise<ListedFile[]> {
    return listParts(dir, ACCESS_PART_NAME);
  }

  /**
   * Settles which file the next line belongs to and returns it, so no caller has to
   * reach for the mutable state or promise that a day has been chosen.
   */
  async function rotateIfNeeded(day: string, bytesAboutToAdd: number): Promise<ListedFile> {
    if (currentDay === null) {
      const newest = (await listOwnFiles()).at(-1);
      if (newest !== undefined) {
        currentDay = newest.day;
        currentPart = newest.part;
        sizeOfCurrent = await readFile(fileOf(dir, newest))
          .then((buffer) => buffer.byteLength)
          .catch(whenNotFound(0));
      }
    }
    if (currentDay !== day || sizeOfCurrent + bytesAboutToAdd > maxBytes) {
      if (currentDay !== day) {
        currentDay = day;
        currentPart = 0;
        const names = await readdir(dir).catch(whenNotFound<string[]>([]));
        while (names.includes(baseName({ day, part: currentPart }))) {
          currentPart += 1;
        }
      } else {
        currentPart += 1;
      }
      sizeOfCurrent = 0;
    }
    return { day: currentDay, part: currentPart, name: baseName({ day: currentDay, part: currentPart }) };
  }

  /**
   * Age is read from the file name, not from a stat time. A volume can be mounted
   * with whatever timestamps a copy gave it, and a rotation that trusted those would
   * delete the newest data on an operator's bad `cp -a`.
   *
   * A held day is kept whole. The sweep is already conservative in one direction, since a part is kept
   * while its name-day is inside the window and a day is the widest age it can read, so a part whose day
   * overlaps an active hold leaves with the whole of a day rather than with the records inside the hold:
   * keeping the part is the only answer this posture can give without opening the file. One reading of the
   * clock decides both halves of that, so the cut the name is weighed against and the instant the
   * suspension is asked about are the same instant, as they are in the store's retirement.
   */
  async function pruneLocked(): Promise<void> {
    const now = nowMillis();
    const cutoff = dayOf(now - days * DAY_MS);
    for (const candidate of await listParts(dir, RETENTION_SWEEP_NAME)) {
      if (candidate.day >= cutoff) continue;
      if (hold !== undefined && hold.coversDay(candidate.day, now)) continue;
      // Only a file that vanished between the listing and this call is forgiven. Swallowing every
      // failure would let a directory the process cannot delete age out of the retention in the
      // operator's head while its bytes stayed on the volume.
      await unlink(join(dir, candidate.name)).catch(whenNotFound(undefined));
    }
  }

  /**
   * Age is read from whole days in file names, so a second sweep inside the same incoming day can
   * only re-see what the first deleted. Without this gate every request paid a `readdir` of the log
   * directory; a rolled day always sweeps again, even if the clock only moved by a millisecond.
   *
   * `sweptDay` moves only after a sweep has finished without throwing, so a sweep that failed on an
   * unreadable or undeletable file is attempted again by the next request rather than waiting for
   * the day to roll. That makes `record()` reject for a reason the caller did not cause, which is
   * deliberate and safe in this order: the line is settled before the sweep runs, and `server.ts`
   * turns the rejection into a warning line rather than a failed response.
   */
  async function pruneOnNewDay(day: string): Promise<void> {
    if (sweptDay === day) return;
    await pruneLocked();
    sweptDay = day;
  }

  /**
   * The chain itself only ever settles resolved, so a failed link cannot skip the links queued
   * behind it: the rejection travels on the promise returned here, to the caller whose write it
   * was, and nowhere else. Chaining the task onto a link that could reject would otherwise turn
   * one bad write into a log that is silently and permanently off.
   */
  function enqueue(task: () => Promise<void>): Promise<void> {
    const settled = queue.then(task);
    queue = settled.then(
      () => undefined,
      () => undefined,
    );
    return settled;
  }

  /**
   * The one writer of access parts. Every line reaches its part through this function, from a
   * request's journal append and from a start's replay alike, so the rotation, the per-part size
   * bound and the day sweep weigh exactly one queue and no line can pass another.
   */
  async function appendPartLine(line: string): Promise<void> {
    const bytes = Buffer.byteLength(line);
    const parsed = parseAccessLine(line);
    const day = dayOf(parsed.t);
    await enqueue(async () => {
      const path = fileOf(dir, await rotateIfNeeded(day, bytes));
      await appendFile(path, line, 'utf8').catch(async (err: unknown) => {
        if (!isNotFound(err)) throw err;
        await mkdir(dir, { recursive: true });
        await writeFile(path, line, 'utf8');
      });
      sizeOfCurrent += bytes;
      try {
        await pruneOnNewDay(day);
      } catch (err) {
        // The line is settled: its bytes are in the part. A sweep the volume refuses outlives
        // this line, so it travels as a warning and the day retries, never as a failure of a
        // write that already landed: a sink rejection here would re-sink the landed line.
        process.emitWarning(
          `the access log sweep stopped: ${err instanceof Error ? err.message : String(err)}`,
          { code: 'ASHAVERI_ACCESS_SWEEP_FAILED' },
        );
      }
    });
  }

  /**
   * Replay runs before the journal opens, so a corrupt part left by a previous run refuses this
   * start with the file named, before any request is served into the state it contradicts.
   */
  await replayJournalIntoParts(dir, appendPartLine, listOwnFiles);
  const journal: AccessJournal = await openAccessJournal({
    dir,
    maxBytesPerFile: maxBytes,
    schedule,
    sink: appendPartLine,
  });

  return {
    async record(entry) {
      if (closed) throw new Error('the access log is closed');
      const line = renderAccessLine(entry);
      // An out-of-band stamp is refused at the caller: a line the sink could never render into a
      // part would otherwise sit in the journal, warning on every drain and refusing every start.
      dayOf(entry.t);
      await journal.append(line);
    },
    async drain() {
      await journal.drain();
      await queue;
    },
    async window() {
      await journal.drain();
      await queue;
      // The same figure the inspection states, reached on the arm that made the directory: a sweep running
      // behind this process can collect a part between the listing below and the read of it, and the count
      // says how many parts that cost.
      return await windowOverParts(dir, await listOwnFiles(), readForgivingGone);
    },
    /**
     * What the journal holds right now, without draining it first: this member answers which records have
     * reached no part, and settling them would remove the fact it is asked to report. The day parts are read to
     * find out, because a settle leaves the part it drained standing and its lines are in the count already.
     */
    async pendingParts() {
      return await partsStillPending(
        dir,
        await listOwnFiles(),
        await scanJournalPartNames(dir),
        readForgivingGone,
      );
    },
    async files() {
      await journal.drain();
      await queue;
      return (await listOwnFiles()).map((each) => fileOf(dir, each));
    },
    async close() {
      await journal.close();
      await queue;
      closed = true;
    },
  };
}

/**
 * Reads an access log directory as one, without becoming a log over it.
 *
 * An opening answers what a directory holds by writing to it: it creates the directory when absent, replays
 * the journal parts a previous run left into the day parts and unlinks them behind the replay, and drains the
 * journal before it counts. Each of those is right for the process going to append and wrong for a question
 * about a copy, so this hands back the reader's three members over the same bytes, reached through the same
 * walk the live log counts with, and moves nothing.
 *
 * A listing is asked before any reader is handed back, and asked again by every member afterwards. A mistyped
 * path, a file named where a directory was meant, a directory this process may walk through but not enumerate
 * and a volume that stopped existing since the reader was made all answer no part names, and a reader reporting
 * zero records for any of them would be sending an operator to a retention period with no volume behind it. So
 * each raises, naming the errno the listing gave and nothing else. A part the volume names but will not hand over
 * is refused in the same words with the part's own name inside the volume added, and a name the volume calls a
 * directory is refused out of the listing before any read reaches it rather than handed back by `files()`, because
 * whoever takes that list acts on the names inside it. No refusal this reader hands out carries the path it was
 * handed, because the caller wrote that path and the half an operator acts on is which name the copy will not give
 * up. The access log has no ownership file to read, so a reader here says nothing about who, if anyone, is writing
 * to the directory it was handed.
 *
 * The two answers a caller reads together are `window()` and `pendingParts()`. The first is what the day parts
 * hold, the second names the journal parts holding a record the first does not, so the pair composes into one
 * count of one log instead of two figures an operator reconciles by guessing which settle ran: a drain moves a
 * line into a day part and leaves the part standing, and a member that listed names alone would count that line
 * twice. The first answer carries `partsGone` beside `count`, which is how many of the names this reader listed
 * the copy refused at the read: a shorter window is what a collected part costs, and the figure is the reader
 * saying so rather than leaving the subtraction for an operator to guess at. It counts names, and reaches no
 * further than the read does: not why a part left, and not whether anything was erased.
 */
export async function inspectFileAccessLog(options: { dir: string }): Promise<AccessLogReader> {
  const dir = options.dir;
  await listedVolume(dir);
  return {
    async window() {
      const parts = partsNamed(await listedVolume(dir), ACCESS_PART_NAME);
      return await windowOverParts(dir, parts, readRefusingUnreadable);
    },
    async files() {
      return partsNamed(await listedVolume(dir), ACCESS_PART_NAME).map((each) => fileOf(dir, each));
    },
    async pendingParts() {
      const entries = await listedVolume(dir);
      return await partsStillPending(
        dir,
        partsNamed(entries, ACCESS_PART_NAME),
        journalPartsNamed(listedNames(entries)),
        readRefusingUnreadable,
      );
    },
  };
}
