import Fastify, { type FastifyError, type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { createHash, randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Transform } from 'node:stream';
import { evidenceReportData } from '@ashaveri/attest-core';
import {
  hashRequest,
  isEventStream,
  issueReceipt,
  manifestPrevDigest,
  randomNonce,
  sealDeploymentManifest,
  type CollateralValidityAnchor,
  type ManifestChainRow,
  type Marking,
  type MarkingScheme,
  type ReceiptPayload,
  type ReceiptPayloadV1,
  type ReceiptPayloadV2,
  type SigningKey,
  type TeeKind,
  type TokenMetering,
} from '@ashaveri/receipt';
import type { AccessEnd, AccessLog, AccessRecord } from './aclog.js';
import {
  AccessError,
  ReceiptNamespace,
  TokenBucket,
  requireRouteScope,
  type CredentialRate,
  type CredentialStore,
} from './access.js';
import { anchorFrom, readFailedAnchor, type AppraisalReader } from './appraisal-cache.js';
import { fromBase64Url, toBase64Url } from './b64.js';
import { mockBackend, type BackendResponse, type CompletionBackend, type CompletionUsage } from './backend.js';
import { mockDeployment, type AttestationBundle, type Deployment } from './deployment.js';
import { fromHex, sha256, toHex } from './digest.js';
import { EpochJournalError, unsealedHistoryRefusal, type EpochJournal, type EpochJournalEntry } from './epoch-journal.js';
import { stampDisclosureOf } from './issuance-disclosure.js';
import { StreamedItemStamps, boundStampsAt, stampedBufferedItem, type FramedItemStamps } from './item-stamps.js';
import { markBufferedBody, markingFrame, unmarked } from './marking.js';
import {
  parseChatCompletionRequest,
  readChatCompletionHead,
  RequestError,
  type ChatCompletionHead,
  type ChatCompletionRequest,
  type ChatMessage,
} from './mock.js';
import { ResidentBodyBudget, type ResidentBodyReservation } from './resident-body.js';
import { AsyncMarkedStreamTail, StreamCompletionGate } from './stream-completion.js';
import {
  HOST_CLOCK_SOURCE,
  measurableSpanSeconds,
  openMemoryReceiptStore,
  receiptsNeededForWindow,
  sourceSentence,
  type ReceiptRetention,
  type ReceiptStore,
  type RetainedWindow,
  type TimeSource,
} from './store.js';

const NONCE_BYTES = 16;
/** The shipped upstream bounds, in milliseconds, for a run that stated none. */
export const DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS = 120_000;
export const DEFAULT_UPSTREAM_FIRST_BYTE_TIMEOUT_MS = 120_000;
export const DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS = 120_000;

function timeoutFromEnvironment(stated: string | undefined, name: string): number | undefined {
  if (stated === undefined || stated.length === 0) return undefined;
  const parsed = Number(stated);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 2_147_483_647) {
    throw new RangeError(`${name} states '${stated}', and an upstream timeout is a positive whole number of milliseconds at most 2147483647`);
  }
  return parsed;
}

function upstreamConnectTimeoutFromEnvironment(): number | undefined {
  return timeoutFromEnvironment(process.env['ASHAVERI_UPSTREAM_CONNECT_TIMEOUT_MS'], 'ASHAVERI_UPSTREAM_CONNECT_TIMEOUT_MS');
}

function upstreamFirstByteTimeoutFromEnvironment(): number | undefined {
  return timeoutFromEnvironment(process.env['ASHAVERI_UPSTREAM_FIRST_BYTE_TIMEOUT_MS'], 'ASHAVERI_UPSTREAM_FIRST_BYTE_TIMEOUT_MS');
}

function upstreamIdleTimeoutFromEnvironment(): number | undefined {
  return timeoutFromEnvironment(process.env['ASHAVERI_UPSTREAM_IDLE_TIMEOUT_MS'], 'ASHAVERI_UPSTREAM_IDLE_TIMEOUT_MS');
}

/**
 * The largest response body this process collects at once.
 *
 * A buffered completion is read whole before a byte of it reaches the client, because the digest the receipt
 * signs and the item it stamps are cut out of those bytes. Past this bound the answer is refused rather than
 * held, with `RESPONSE_TOO_LARGE`, which is the refusal a caller can name: what is short is a bound this build
 * ships, not a fault of the inference server, and the two answers are not the same thing to whoever reads one.
 * A streamed completion is never collected, so this bound reaches no part of it: its frames are forwarded and
 * hashed as they arrive. An answer this route will not sign is read whole whatever the request asked for,
 * because there is nothing to attest from its bytes and no stream arm to hand them to, which is why the
 * refusal states two shapes of advice rather than one. `collect` below writes the answer, and
 * `docs/configured-values.md` states the number. Exported for the same reason
 * `STREAM_USAGE_INJECTION_MAX_BYTES` is: the two cells that hold the bound are written against it rather than
 * against a literal copied out of this file.
 */
export const MAX_BUFFERED_BODY = 32 * 1024 * 1024;
/**
 * What a run that named no request body bound reads: 128 MiB, and exported for the reason
 * `MAX_BUFFERED_BODY` is, so the cell that proves the shipped figure reads it off this line rather than
 * repeating a literal that can drift from it.
 *
 * The number was 16 MiB, and that default was the reason a customer's own payload could be refused by this
 * gateway rather than by the inference server they chose: the bound is a ceiling on what this process takes
 * in, so a body past it never reaches that server, and the answer it gets is a 413 about a number nobody
 * serving them picked. The standing condition for this area is that a gateway must not be the tightest
 * constraint on a request it serves, and 128 MiB is what the project reads as clearing the asks its customers
 * send today with room to spare.
 *
 * What makes the raised figure affordable is a different number, and it is not this one: this bound says how
 * large one body may be, and the resident request-body budget beside it says how many such bodies one process
 * will hold at once. A deployment that raised this bound and ran no budget would be holding a customer's
 * whole payload in memory for the life of the request and shedding on the first out-of-memory kill rather
 * than on a refusal an operator chose.
 */
export const DEFAULT_REQUEST_BODY_LIMIT_BYTES = 128 * 1024 * 1024;
/**
 * The bound this deployment's own environment states, or nothing where it states none. Read where the bound
 * is read rather than at the command line, because it bounds the reader this process builds and a library
 * caller that passed the option never has to know the variable exists. A value that is not a positive whole
 * number of bytes stops the build: a bound the process could not state is not a bound it may serve on, and
 * falling back to the shipped one here would run a deployment that believes it set another.
 */
function requestBodyLimitFromEnvironment(): number | undefined {
  const stated = process.env['ASHAVERI_REQUEST_BODY_LIMIT_BYTES'];
  if (stated === undefined || stated.length === 0) return undefined;
  const parsed = Number(stated);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > Number.MAX_SAFE_INTEGER) {
    throw new RangeError(
      `ASHAVERI_REQUEST_BODY_LIMIT_BYTES states '${stated}', and a request body bound is a positive whole number ` +
      'of bytes a number can count exactly, at most 9007199254740991.',
    );
  }
  return parsed;
}
/**
 * What a run that named no resident request-body budget reads: 384 MiB of request bodies held at once, which is
 * three of the largest bodies this gateway will read.
 *
 * The figure is arithmetic on a measured multiple and on the memory a deployment is given, and both of those are
 * stated here so that anyone who wants a different number can re-derive it. The rule is that a process holding
 * this budget peaks at the factor times the budget plus the cost of the process before a byte arrives, so a
 * container limit that reads the resident set clears the budget exactly when the product and the sum fit inside
 * it: the budget is at most `(L - 98) / 2.05` for a container of `L` MiB. At the 1 GiB this default is derived
 * for that is 451.7 MiB, and three whole bodies of `DEFAULT_REQUEST_BODY_LIMIT_BYTES` is 384 MiB, which is the
 * figure shipped. Rounding down to whole bodies is deliberate: a budget is only worth holding if the widest body
 * this gateway admits fits inside it on its own, and the same arithmetic against the worst factor measured, 2.12
 * rather than 2.05, gives 436.8 MiB and still lands on three bodies, so the shipped number does not turn on which
 * reading of the factor is taken. A deployment given 1.5 GiB is 701.5 MiB and five bodies, 640 MiB; at 2 GiB it is
 * 951.2 MiB and seven bodies, 896 MiB.
 *
 * The factor is the resident bytes a budget byte costs at the plateau of an arrival-bounded reader, measured
 * inside `node:26-slim` at `v26.13.1`, which is the platform deployments run on and not the host this file is
 * written on. It is 2.05 as the centre of the cells that decide it, 2.07 at a 512 MiB budget and 2.03 at a 1 GiB
 * one, from a spread of 2.02 to 2.12 across the measurements it was taken from; the 98 MiB beside it is the
 * baseline of every one of those cells, 97.3 to 99.1 MiB. It is a property of how a body is read rather than of
 * who is asking: the bytes exist twice while they arrive, once in the chunk-shaped copy the reader accumulates
 * and once in the buffer those chunks are concatenated into, and the ceiling that puts on the process is the same
 * at every body width and every concurrency of the 512 MiB grid, which was run twice independently; the 1 GiB
 * grid was run once and reads 2.03. The load it is read from is
 * 128 MiB bodies and sixteen callers in flight, which arrives at 1035.3 MiB over that baseline where the same
 * load on a build that bounds nothing at the reader reached 4094.8 MiB, and where the same load charged only
 * after each body had all arrived reached 3028.0 MiB.
 *
 * What the number is not has to be read with it, because the two are easy to confuse. It is not a measurement of
 * the traffic a deployment will see and it does not say how many requests this process can serve: it bounds the
 * bytes one process holds, derived from the memory a deployment is given, and no run recorded in this repository
 * measured the load that would fill it. Nor does it reach the copies the serving path makes while it digests and
 * forwards the bytes or the answer coming back from the upstream, which `MAX_BUFFERED_BODY` bounds rather than
 * this constant. A deployment given less memory than this one states a smaller budget from the same arithmetic,
 * and the refusals move from the caller's wait to the operator's number, which is the point of the number
 * existing at all.
 */
export const DEFAULT_REQUEST_BODY_BUDGET_BYTES = 384 * 1024 * 1024;
/**
 * The budget this deployment's own environment states, or nothing where it states none. Read the same three
 * ways as the bound above it, for the same reasons: the option belongs to a library caller who knows what it
 * wants, the variable belongs to a container that says nothing about itself at the command line, and a value
 * that is not a positive whole number of bytes stops the build rather than falling back, because a deployment
 * that believes it bounded its memory and is running on another bound is the configuration nobody wrote.
 */
function requestBodyBudgetFromEnvironment(): number | undefined {
  const stated = process.env['ASHAVERI_REQUEST_BODY_BUDGET_BYTES'];
  if (stated === undefined || stated.length === 0) return undefined;
  const parsed = Number(stated);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > Number.MAX_SAFE_INTEGER) {
    throw new RangeError(
      `ASHAVERI_REQUEST_BODY_BUDGET_BYTES states '${stated}', and a resident request-body budget is a positive ` +
      'whole number of bytes a number can count exactly, at most 9007199254740991.',
    );
  }
  return parsed;
}
/**
 * How long this process keeps reading a body it has already refused, and the three figures the shipped
 * number is taken from rather than one of them.
 *
 * A refusal decided partway through an upload leaves the rest of that upload still to come, and what this
 * process does with those bytes decides what the caller is told. Answering at the crossing datum is the fast
 * answer and the one this gateway must not give: measured on Windows, 28 of 32 refused callers got no status
 * at all from it, only a reset, because the client was still writing when the socket went, while the same
 * build with the same bodies answered 56 of 56 on Linux because the kernel there had already taken the whole
 * upload. An answer that depends on which platform a pod landed on is not an answer a client can branch on,
 * so the refusal is written after the body is drained to its end, each further datum read and dropped rather
 * than held.
 *
 * A caller can also stop sending, and then the drain needs a bound of its own or the answer never goes out
 * and one socket is held for nothing. The shipped bound is 60,000 ms, from three numbers:
 *
 * - the whole of the widest body this gateway admits, 128 MiB, arriving over loopback on this host took
 *   155.6 ms, 163.0 ms and 182.8 ms in three runs, which is what a drain costs when nothing about the link is
 *   slow (`v26.13.0` on `win32 x64`, a read-and-discard socket and no gateway in the measurement);
 * - the same 128 MiB over a 20 Mbit/s uplink is 53.7 s of arithmetic, 1,073,741,824 bits at 20,000,000 a
 *   second, and a bound shorter than the remainder of an upload that is still progressing is the thing that
 *   truncates the drain and brings the reset back;
 * - what this process already tolerates, read off an instance built the way this file builds one:
 *   `server.timeout` 0, `server.requestTimeout` 0, `server.headersTimeout` 60,000 ms and
 *   `server.keepAliveTimeout` 72,000 ms, so nothing in the socket layer bounds how long a body may take to
 *   arrive today at all, and 60,000 ms is a bound where there was none rather than a tightening of one a
 *   deployment was already running under.
 *
 * What this bound is paid for is carried as a case rather than as a figure: a 64 MiB chunked upload against a
 * 1 MiB budget, so 63 MiB of body is still behind the crossing datum and no socket pair here holds it. With
 * the answer moved back to the crossing datum that caller is read nothing at all, not a status and not an
 * envelope, and with the drain it is read the `429` in full.
 *
 * What the figure can afford to be generous is what it costs: one file descriptor and no budget bytes,
 * because the drain charges nothing, so a caller that stalls holds a connection for at most this long and
 * holds no part of the resident sum while it does. The refusal is decided ahead of every bucket, so no rate
 * this process holds bounds how many waiting callers are open at once, and the quantity it does bound is the
 * process's own limit on descriptors. When the bound expires the answer is still written before the socket
 * goes, which is the whole of the point of writing it at all. `ASHAVERI_REQUEST_BODY_DRAIN_TIMEOUT_MS` or the
 * `requestBodyDrainTimeoutMs` option of `buildGateway` states another for a deployment whose callers arrive
 * more slowly or whose operator wants the sockets gone sooner, and a bound low enough to cut a progressing
 * upload short replaces the named refusal with the socket failure this bound exists to prevent.
 */
export const DEFAULT_REQUEST_BODY_DRAIN_TIMEOUT_MS = 60_000;
/**
 * The drain bound this deployment's own environment states, or nothing where it states none. Read the same
 * three ways as the budget above it and validated the same way, for the same reason: a deployment that
 * believes it set a bound and is served another is running a configuration nobody wrote.
 */
function requestBodyDrainTimeoutFromEnvironment(): number | undefined {
  const stated = process.env['ASHAVERI_REQUEST_BODY_DRAIN_TIMEOUT_MS'];
  if (stated === undefined || stated.length === 0) return undefined;
  const parsed = Number(stated);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new RangeError(
      `ASHAVERI_REQUEST_BODY_DRAIN_TIMEOUT_MS states '${stated}', and a request-body drain bound is a positive whole number of milliseconds`,
    );
  }
  return parsed;
}
/** Evidence is addressed by the digest it binds to, which is what its URL says. */
const REPORT_DATA_HEX = /^[0-9a-fA-F]{64}$/;
/** A weights manifest is addressed by the digest a receipt's `wts` carries: 32 bytes, 64 hex characters. */
const WEIGHTS_DIGEST_HEX = /^[0-9a-f]{64}$/;

/** The scheme this gateway marks with when its operator asked for none, which is the shipped state. */
const DEFAULT_MARKING: MarkingScheme = 'none';

export interface GatewayOptions {
  readonly issuer?: string;
  readonly instance?: string;
  readonly key?: SigningKey;
  readonly deployment?: Deployment;
  readonly backend?: CompletionBackend;
  /**
   * Where issued receipts are kept, and for how long they stay fetchable. The default holds them
   * in this process, so they are gone when it stops; a deployment with a volume passes the file engine.
   */
  readonly store?: ReceiptStore;
  /**
   * The durability guard read at admission. Absent means nothing is refused on it, which is what a
   * deployment that configures nothing runs: `gateway/src/cli.ts` hands this option the same
   * retention object it opened the store with, so a process serving traffic compares a period and a
   * count it did not have to state twice.
   */
  readonly receiptIntakeGuard?: ReceiptIntakeGuard;
  /**
   * The deployment-wide bound on the completions this process admits, read at admission ahead of the
   * upstream call and refused with `DEPLOYMENT_RATE_LIMITED`. Absent means `DEFAULT_COMPLETION_RATE`, the
   * ceiling this build measures on its own completion path, so a deployment that configures nothing
   * is held to what it can actually serve rather than to a number nobody chose. `gateway/src/cli.ts` hands
   * this the rate its `--completion-rate` flag names.
   */
  readonly completionBound?: DeploymentCompletionBound;
  /**
   * The largest request body this process reads, in bytes. It bounds the reader every route shares, so a body
   * past it is answered before a route runs, with `BODY_TOO_LARGE` and the shape the route gives its own
   * refusals, and it is a refusal rather than a truncation: nothing is forwarded and no receipt is issued for
   * bytes this process would not read. Absent means the bound this deployment's environment states, and absent
   * there too means `DEFAULT_REQUEST_BODY_LIMIT_BYTES`, so a run that set neither reads what it has always
   * read.
   */
  readonly requestBodyLimitBytes?: number;
  /**
   * The request-body bytes this process will hold at once, summed across the requests in flight. Where
   * `requestBodyLimitBytes` bounds one body, this bounds how many of them are resident together, and it exists
   * because the bound above it says nothing about that sum: a body stays held for the whole life of its
   * completion, since the receipt signs those bytes and the upstream is forwarded them, so a deployment that
   * raised the one without stating the other would be sizing its memory against its busiest minute rather than
   * against a number it chose.
   *
   * A caller is admitted while the bytes already resident plus the bytes of this request that have arrived
   * stay within the budget, which is the same question asked of a smaller number at a moment that is earlier:
   * the charge is taken datum by datum as the upload arrives, so a caller the budget turns away is turned away
   * partway through its upload rather than after the whole of it has been paid for. The refusal is
   * `RESIDENT_BODY_BUDGET_EXCEEDED`, retryable, at the reader and ahead of every credential check for the
   * reason `docs/access-control.md` section 1 states, and the rest of the refused upload is drained and
   * dropped before the answer is written, which is what `requestBodyDrainTimeoutMs` bounds. Absent means the
   * budget this deployment's environment states, and absent there too means
   * `DEFAULT_REQUEST_BODY_BUDGET_BYTES`. There is no spelling that takes the budget off, and a large number is
   * how a deployment says it does not want it: the bound is what makes a raised body limit safe, so the option
   * that removes it would remove the reason for the raise.
   */
  readonly requestBodyBudgetBytes?: number;
  /**
   * How long this process keeps reading the part of a request body it has already refused, in milliseconds,
   * before it writes the refusal anyway and ends the connection. It exists because the arrival bound means a
   * refusal is decided while the caller is still writing, and a caller that is refused mid-upload and then
   * handed a dead socket has been told nothing it can name: the answer is written after the body is drained
   * instead, and this number is the bound on a drain that a caller which stopped sending would otherwise run
   * forever. Absent means the bound this deployment's environment states, and absent there too means
   * `DEFAULT_REQUEST_BODY_DRAIN_TIMEOUT_MS`, whose row states the three figures it is taken from. There is no
   * spelling that turns the bound off, because the state it bounds is a socket left open by a caller that is
   * not going to finish.
   */
  readonly requestBodyDrainTimeoutMs?: number;
  /** How long the upstream has to answer with response headers, in milliseconds. */
  readonly upstreamConnectTimeoutMs?: number;
  /** How long the upstream has to deliver its first body byte, in milliseconds. */
  readonly upstreamFirstByteTimeoutMs?: number;
  /** How long the upstream may go between body bytes after the first, in milliseconds. */
  readonly upstreamIdleTimeoutMs?: number;
  /**
   * The pipeline every route runs through. Required: there is no gateway without it,
   * and a default that admits everything would be a floor that opts out.
   */
  readonly access: CredentialStore;
  readonly accessLog: AccessLog;
  /**
   * Which marking scheme this gateway writes into a completion, from the registry published in
   * section 3.3 of `docs/receipt-spec.md`. `none`, the shipped default, adds no bytes to a customer's
   * response and signs a receipt that says so; `provenance-v1` writes the marking member into both
   * response shapes and signs its digest. Which of the two a deployment runs is the operator's
   * decision, and so is any duty a marking is meant to discharge.
   *
   * There is no spelling of this option that leaves the marking field out of a receipt. Every payload
   * this format writes carries one, because an absent `mk` would read to a verifier as "unmarked" and as
   * "this build predates marking" at once, which is the silence the member exists to refuse.
   */
  readonly marking?: MarkingScheme;
  /**
   * This process's one time source: a name, the bound that source can be wrong by, and the reading
   * every whole-second stamp in this file is taken from. The issuance instant a receipt claims, the
   * stamp the store files the record under, the instant a marking frame carries, and the arrival stamp
   * on every access log line all come from here, so the moment a receipt claims cannot be moved apart
   * from the moment the filing cabinet says it arrived by taking them at two moments, and neither is
   * decided by a call the deployment cannot reach.
   *
   * Absent means `HOST_CLOCK_SOURCE`: this host's own clock, at the uncertainty nobody measured. That is
   * a stated default rather than an implied one, because a deployment that wires nothing should be read
   * as claiming a host claim rather than a measured one.
   *
   * Handing over a source is not the same as making a stamp unmovable. A process can only read the clock
   * it was given, so on a deployment where whoever owns the host also chose the clock, this option moves
   * the move rather than preventing it: what it buys is that the choice is written down once at
   * construction, that a deployment able to read an attestable or ratcheted time can name it and state
   * its bound here, and that the stamp of a record is a thing a test can fix without waiting. Section 3
   * of `docs/receipt-spec.md` states what an `iat` therefore proves and what it cannot.
   */
  readonly time?: TimeSource;
  /**
   * The reader of a cached appraisal, wired by a deployment whose appraiser runs on a schedule outside
   * this process. Absent means no cache, and an issuance then signs the anchor of a gateway that took
   * nothing in: `notTakenInAnchor`, byte for byte the anchor a deployment that configures nothing signs.
   *
   * Wiring one does not put a vendor on any request path, because the reader answers out of a cache
   * something else filled and `issue` only converts what it answered. The two things a reading is weighed
   * against are the two instants it carries: an entry whose own window had closed is answered as the
   * absence its numbers state rather than signed as a digest of bytes nobody can weigh, and a reader that
   * throws is logged at the site and answered the same way, so an issuance neither fails on a cache nor
   * borrows a word from one. What the anchor states about the instants it quotes is whose clock they came
   * from, and none of them is this process's: `iat` and `sd` stay the readings of `time` and are the only
   * instants of an issuance this gateway takes itself.
   */
  readonly appraisal?: AppraisalReader;
  /**
   * The epochs this deployment has signed under, read from the journal it keeps beside its receipts.
   *
   * Present means `keys[]` is published from that history: every entry the journal holds becomes a row, and
   * each row states the epoch it signed under and the first instant this deployment accepted a signature from
   * it, which is what lets a reader weigh a receipt from before a rotation against the window its own epoch
   * was served in. Absent is today's document: the one key this process holds, no epoch member and no window,
   * which a client reads as a deployment that has published no history rather than as one whose key has
   * always been the key.
   *
   * A journal is written by the process it describes, so handing this option a history that does not name the
   * running key and epoch is not a state a deployment can reach through `gateway/src/cli.ts`, and it is not a
   * state this build checks for: what the served document would then mean for a reader is decided by
   * `parseManifest` at that reader, which is where the rules about the shape of a history live.
   */
  readonly epochJournal?: EpochJournal;
}

export interface ManifestJson {
  readonly v: 1;
  readonly iss: string;
  readonly ins: string;
  readonly epk: number;
  /**
   * The keys this deployment signs receipts with, and for a deployment that keeps an epoch journal the whole
   * history of them. The three optional members travel together, as section 4.4 of `docs/receipt-spec.md`
   * states, and a row that carries one without the others is a manifest that began declaring windows and
   * stopped halfway: `parseManifest` refuses that document, and this build never writes one.
   *
   * `prev` is the digest of the rows above this one, over the four members a reader is handed. It is not the
   * journal's own `prev`, which covers each entry's `stamped` declaration and so digests bytes this document
   * does not serve.
   */
  readonly keys: readonly {
    kid: string;
    alg: 'Ed25519';
    publicKey: string;
    epk?: number;
    validFrom?: number;
    prev?: string;
  }[];
  readonly models: readonly { id: string; wts: string }[];
  readonly meas: { tee: TeeKind; m: string };
}

/**
 * The `keys[]` a journal publishes: every epoch this deployment served under, in the order it recorded them,
 * each row stating the digest of the rows above it.
 *
 * The digest is taken over the four members a client is handed and nothing else, so a reader holding this
 * document alone can walk it entry by entry: the first row states `manifestPrevDigest([])`, the constant
 * section 4.4 writes out, and every later row states the rendering of the rows before it. A deployment that
 * published a head instead would publish a number no reader could extend from what it already holds.
 */
function journaledKeys(entries: readonly EpochJournalEntry[]): ManifestJson['keys'] {
  const above: ManifestChainRow[] = [];
  return entries.map((entry) => {
    const prev = manifestPrevDigest(above);
    above.push({ kid: entry.kid, publicKey: entry.publicKey, epk: entry.epk, validFrom: entry.validFrom });
    return {
      kid: entry.kid,
      alg: 'Ed25519',
      publicKey: entry.publicKey,
      epk: entry.epk,
      validFrom: entry.validFrom,
      prev,
    };
  });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** A gateway this module built, which is the only instance that carries the registration tally. */
export type GatewayInstance = FastifyInstance & {
  /**
   * The route paths whose registration was checked against the scope table, sorted. A path this
   * list omits is a route that booted ungated, which is the one way to see that the hook was
   * registered after the routes it should have inspected.
   */
  scopeCheckedRoutes(): string[];
  /**
   * What this process holds of the resident request-body budget right now, in bytes. The figure is the sum the
   * refusals above are decided from, so this is the one way to ask a running gateway what it is holding rather
   * than what it thinks it should be holding.
   *
   * It is on the instance for the same reason `scopeCheckedRoutes` is: the fact it reports is process state no
   * response carries, and the cells that prove a charge was given back have to read the integer itself rather
   * than infer it from whether some later request happened to be refused, which is an inference that goes green
   * whenever a test's timing happens to work. Its only consumer today is `test/resident-body-budget.test.ts`:
   * nothing this gateway ships reads the figure and no route answers with it, so this is a window onto the
   * process opened for the suite that has to see inside it, not an observability surface a deployment is asked
   * to rely on.
   */
  residentBodyBytes(): number;
  /**
   * How many completions this process has admitted and not yet answered, counted as the receipts its
   * durability bound has to hold. This is the integer the intake guard weighs beside the store's
   * retained set, so it is the one way to ask a running gateway what it is holding in flight rather
   * than what its traffic looks like.
   *
   * It sits on the instance for the same reason `residentBodyBytes` does: the fact is process state no
   * response carries, and the cells that prove a claim was handed back have to read the integer rather
   * than infer it from whether some later request happened to be served, which goes green whenever a
   * test's timing happens to work. Nothing this gateway ships reads the figure and no route answers
   * with it.
   */
  intakeReservations(): number;
};

/**
 * A reply body is one line of whatever log the client keeps, and `JSON.stringify` is silent on U+2028 and
 * U+2029, so text that arrives standing as it was goes into a message as a second line. One site needs
 * this: a model name read out of a JSON body, which `JSON.parse` hands over unchanged. The request-chosen
 * text elsewhere is already held by something measured, not assumed. A socket carrying either separator in
 * a request line or a header name is refused 400 before a route runs, and a target quoted back by
 * admission therefore only ever holds the percent-encoded spelling; a credential id passes a character rule
 * on the way in and on the way out; and the parser packages escape these two where they build a message.
 *
 * This is a fourth copy of the printed-line ranges rather than the same rule as the others. The owner of the
 * class inside the receipt package is `packages/receipt/src/line-text.ts`, the CLI and `attest-core` state
 * their own copies beside their own boundaries, and this one differs from all three in two ways, both
 * deliberate here. It is narrower: the tag block `U+E0000..U+E007F` is not spelled out, so those code points
 * are caught only for as long as the runtime's tables classify them as format characters, which is the
 * reliance the owner refuses about its own class. And it rewrites instead of refusing or escaping: a
 * character it removes leaves a space behind, so a value carrying a line separator and a value carrying a
 * space leave this gateway as one visible string.
 *
 * The question that copy answers is whether a gateway input owes this repository's printed-line rule, and the answer
 * is that this one does not. A reply body naming a model the caller typed is not evidence: it is not signed, not
 * inventoried, and not printed beside an attestation, and the request-chosen spelling is answered by a rule of
 * its own before this line is reached, because admission compares it whole against the ids the deployment
 * declares and answers 400 when nothing matches, which a name carrying an invisible member of the class does
 * not. What travels into a receipt is the declared id rather than the requested spelling, so the unprintable
 * request stays a line of the error that refused it and becomes no row of any signed document. Where the class
 * does reach this path is the deployment's own list: a declared model id is what `mdl` carries, and
 * `assertLineSafeText` (`packages/receipt/src/receipt.ts`) refuses a payload whose `mdl` carries one of those
 * characters at the step that signs, so an unprintable id is a boot-time or issuance refusal on this side of
 * the wire and not a silence.
 *
 * What the narrower copy leaves, and what a reader of this note should weigh rather than fix in passing, is the
 * rewrite's own lossiness. A removed character leaves a space behind, so two request names differing by one
 * member of the class print as one sentence, and anything a deployment copies out of that sentence carries a
 * string whose extent nobody can recover from it. Two changes would close that: building this copy from
 * `FORGES_A_LINE_RANGES`, which the class owner publishes,
 * or escaping what is removed the way `packages/receipt/src/errors.ts` escapes it, so a message states the
 * character it cut instead of hiding it. Neither is taken here, because this site answers for one line of a
 * client's log and not for a document a reviewer cites, and the exposure is the copying, not the rewriting.
 */
function asOneLine(text: string): string {
  return text.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, ' ');
}

async function upstreamError(reply: FastifyReply, message: string): Promise<void> {
  await reply.code(502).send({ error: { message, type: 'upstream_error' } });
}

function upstreamTimeoutBody(error: UpstreamTimeoutError): {
  error: { message: string; type: 'upstream_error'; code: 'UPSTREAM_TIMEOUT'; bound: UpstreamTimeoutBound };
} {
  return {
    error: {
      message: error.message,
      type: 'upstream_error',
      code: 'UPSTREAM_TIMEOUT',
      bound: error.bound,
    },
  };
}

async function sendUpstreamTimeout(reply: FastifyReply, error: UpstreamTimeoutError): Promise<void> {
  await reply.code(new AccessError('UPSTREAM_TIMEOUT').status).send(upstreamTimeoutBody(error));
}

function upstreamTimeoutEvent(error: UpstreamTimeoutError): string {
  return `data: ${JSON.stringify(upstreamTimeoutBody(error))}\n\n`;
}

/**
 * The members of a payload that decide the value its evidence is bound to: which document this issuance
 * signs, the request nonce, the digest of the exact request bytes, and the session key a document naming an
 * arm carries. Typed out of the two payload versions themselves, so the pair the fold reads and the pair the
 * signature covers cannot be spelled apart: a version 1 holding a key, or a version 2 naming none, is not a
 * state this type can write, which is why nothing below refuses one.
 *
 * Minted while the request is the only fact this process holds, because the evidence is gathered while the
 * model generates and signing must not cost a round trip, and spread into the document by the issuance that
 * files it. So the value a platform quote is asked to seal is read out of the same fields the receipt states
 * rather than restated beside them: a served receipt cannot name a nonce, a request digest or an arm that was
 * not the one its own quote was bound to.
 */
type PayloadIdentity =
  | Pick<ReceiptPayloadV1, 'v' | 'nce' | 'req'>
  | Pick<ReceiptPayloadV2, 'v' | 'nce' | 'req' | 'enc'>;

/**
 * This gateway signs the document that names no arm, because it holds no session key to write into one, so
 * the challenge is the two-part reading and every part of it is this request's own. A deployment that begins
 * to seal a prompt moves this line and the fold follows it; that is the whole of what the mint is asked to
 * hold, and it is why the fold sits on these members rather than beside them.
 */
function mintIdentity(nonce: Uint8Array, requestBody: Uint8Array): PayloadIdentity {
  return { v: 1, nce: nonce, req: hashRequest(requestBody) };
}

/**
 * The value this issuance's evidence has to carry, reached through the one derivation the shipped reader
 * runs as well. The arm comes out of the payload identity above and not from a caller's argument, so the
 * reading a stranger recomputes from a receipt and the reading made here are the same call over the same
 * fields.
 */
function reportDataFor(identity: PayloadIdentity): Uint8Array {
  return evidenceReportData(identity.nce, identity.req, identity.v === 2 ? identity.enc : undefined);
}

type UpstreamTimeoutBound = 'connect' | 'first-byte' | 'idle';

class UpstreamTimeoutError extends Error {
  readonly bound: UpstreamTimeoutBound;
  readonly timeoutMs: number;

  constructor(bound: UpstreamTimeoutBound, timeoutMs: number) {
    super(`inference upstream exceeded its ${bound} bound of ${String(timeoutMs)} milliseconds`);
    this.name = 'UpstreamTimeoutError';
    this.bound = bound;
    this.timeoutMs = timeoutMs;
  }
}

function beforeUpstreamTimeout<T>(
  operation: () => Promise<T>,
  timeoutMs: number,
  bound: UpstreamTimeoutBound,
  abort: () => void,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new UpstreamTimeoutError(bound, timeoutMs));
      abort();
    }, timeoutMs);
    let pending: Promise<T>;
    try {
      pending = operation();
    } catch (error) {
      settled = true;
      clearTimeout(timer);
      reject(error instanceof Error ? error : new Error(String(error)));
      return;
    }
    pending.then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (error: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
  });
}

async function* boundedUpstreamChunks(
  chunks: AsyncIterable<Uint8Array>,
  firstByteTimeoutMs: number,
  idleTimeoutMs: number,
  abort: () => void,
): AsyncGenerator<Uint8Array> {
  const iterator = chunks[Symbol.asyncIterator]();
  let bound: UpstreamTimeoutBound = 'first-byte';
  let timeoutMs = firstByteTimeoutMs;
  let deadline = performance.now() + timeoutMs;
  let completed = false;
  try {
    for (;;) {
      if (performance.now() >= deadline) {
        abort();
        throw new UpstreamTimeoutError(bound, timeoutMs);
      }
      const remaining = Math.max(1, Math.ceil(deadline - performance.now()));
      const next = await beforeUpstreamTimeout(() => iterator.next(), remaining, bound, abort);
      if (next.done) {
        completed = true;
        return;
      }
      if (next.value.byteLength === 0) continue;
      bound = 'idle';
      timeoutMs = idleTimeoutMs;
      deadline = performance.now() + timeoutMs;
      yield next.value;
    }
  } finally {
    // A backend that ignores its abort signal must not hold the refusal open while its iterator returns.
    if (!completed && iterator.return !== undefined) iterator.return().catch(() => undefined);
  }
}

/**
 * The `tok` pair of a receipt, taken from the one value a backend settled.
 *
 * Both figures move together because the usage event that carries them does, which is the rule the format
 * states and the writer enforces: a count beside an absence is refused rather than signed. `CompletionUsage`
 * offers the same two arms and nothing between them, so a half-reported pair is not a value this reads. What
 * remains is a projection: the guard settles which arm the checker is reading, and each arm hands over the
 * pair as it was settled, so the answer to a pair this build cannot name is the pair that arrived rather than
 * an absence decided here. Nothing about either reachable state moves: a completion whose upstream reported
 * nothing signs two nulls, and one that reported zero tokens signs two zeros.
 */
function meteringOf(usage: CompletionUsage): TokenMetering {
  if (usage.completionTokens === null) {
    // The absence arm, and by the type the arm both figures are in.
    return { p: usage.promptTokens, c: null };
  }
  return { p: usage.promptTokens, c: usage.completionTokens };
}

/**
 * Which answer `collect` is holding.
 *
 * The route collects both: a completion it is about to sign, and the inference server's own failure, whose
 * body is handed back as it arrived. The bound is one number and the advice is not, because the shape of a
 * request decides what a completion is answered with while nothing about a request decides what a failure is
 * answered with.
 */
type CollectedAnswer = 'completion' | 'upstream-failure';

async function collect(chunks: AsyncIterable<Uint8Array>, answer: CollectedAnswer): Promise<Buffer> {
  const held: Buffer[] = [];
  let size = 0;
  for await (const chunk of chunks) {
    size += chunk.byteLength;
    if (size > MAX_BUFFERED_BODY) {
      throw bufferedResponseTooLarge(size, answer);
    }
    held.push(Buffer.from(chunk));
  }
  return Buffer.concat(held, size);
}

/** The mebibyte spelling of a bound, so a sentence states the number the constant holds. */
function mebibytes(bytes: number): string {
  return String(bytes / (1024 * 1024));
}

/**
 * The refusal `collect` answers with: the bound this process ships, the size this answer reached, and what a
 * caller can do about it. An untyped error here was read by the generic handler as a fault of the inference
 * server, which told a caller nothing it could act on and told an operator their installation was broken over
 * a number this build chose.
 *
 * The two answers get two sentences because the one change of shape that gets a completion past the bound is
 * no change at all for a failure. A completion asked for streamed is forwarded as it arrives and never
 * collected, so the bound reaches no part of it; the inference server's own refusal is read whole whatever the
 * request asked for, because nothing is being attested from its bytes and the route has no stream arm to hand
 * it to. Telling a caller to stream an error body would send it back with the same request and the same
 * answer, which is the failure mode the sentence exists to avoid.
 */
function bufferedResponseTooLarge(reachedBytes: number, answer: CollectedAnswer): AccessError {
  const bound =
    `The bound is MAX_BUFFERED_BODY, stated in docs/configured-values.md, shipped at ` +
    `${mebibytes(MAX_BUFFERED_BODY)} MiB and reached by no flag. `;
  if (answer === 'upstream-failure') {
    return new AccessError('RESPONSE_TOO_LARGE', {
      detail:
        `this gateway collects no answer past ${String(MAX_BUFFERED_BODY)} bytes, and the inference server's ` +
        `own failure had reached ${String(reachedBytes)} while it was being read, so none of it was handed on ` +
        `and nothing was signed: this is not a completion and never was one. ${bound}Asking for the completion ` +
        `streamed reaches nothing here, because the bytes past the bound are the upstream's failure rather ` +
        `than an answer a stream would carry, so what moves is this process's bound or the size of the ` +
        `failure the inference server returned`,
    });
  }
  return new AccessError('RESPONSE_TOO_LARGE', {
    detail:
      `this gateway collects no buffered completion past ${String(MAX_BUFFERED_BODY)} bytes, and this one had ` +
      `reached ${String(reachedBytes)} while it was being read, so the answer was refused before any of it was ` +
      `signed: no receipt was issued, and none of the upstream's bytes were handed on. ${bound}A caller asks ` +
      `for less of this deployment's answer, or asks for it streamed: a streamed response is forwarded as it ` +
      `arrives and never collected, so this bound reaches no part of it`,
  });
}

/**
 * The request as a backend reads it.
 *
 * The scan above already settled the grammar and took the two fields this route weighs, so the message
 * graph is built here only if the backend reaches for it: the one that forwards these bytes to an inference
 * server asks the same two questions the scan answered and nothing else, and holding the graph of a body
 * whose bulk is one inline file for the life of a completion is the cost the scan exists to remove. The
 * backend that reads messages is the mock, whose answer is about them, and for it this costs exactly what
 * the route paid before the scan existed.
 */
function requestForBackend(raw: Buffer, head: ChatCompletionHead): ChatCompletionRequest {
  let messages: readonly ChatMessage[] | undefined;
  return {
    model: head.model,
    stream: head.stream,
    get messages(): readonly ChatMessage[] {
      messages ??= parseChatCompletionRequest(JSON.parse(raw.toString('utf8'))).messages;
      return messages;
    },
  };
}

/**
 * The intake guard: the durability bound read while serving rather than only at an opening.
 *
 * The two numbers are the pair `gateway/src/store.ts` already compares when a file store opens, and
 * this is that arithmetic seen from outside the store: the retained set, the span its own stamps
 * cover, and the count the configured period takes at the rate those stamps measure. What it was for
 * is the difference between the two moments. An opening refuses a pairing it can no longer honour,
 * which is correct and too late for the window in force, because a store that reached the pairing
 * while serving keeps answering completions throughout it and the window a client was told about is
 * the shorter one the bound leaves. So the same fact, met at admission, is acted on there: a
 * completion is refused before the upstream is called, and reads, verification and handover keep
 * serving off the receipts already filed.
 */
export interface ReceiptIntakeGuard {
  /**
   * The durability policy this deployment configured, as the same object the receipt store was opened
   * with. A store reports its retained set and not its own configuration, so the two numbers the
   * guard compares have to be handed over; passing the very object a store was built from is what
   * keeps a refusal from being raised against a bound nothing was retired by.
   *
   * Both halves are needed. A policy bounded only by count, or only by a period, has no pairing to
   * contradict and is never refused here, exactly as the opening never asks. The `time` the same
   * interface carries is read for the bound its source declares and never for its instant: this compares
   * stamps a store has already written, and inventing a second clock to age them by would be a second
   * answer to a question the file has settled.
   */
  readonly retention?: ReceiptRetention;
  /**
   * The fraction of the durability bound at which the guard starts reading, in the half-open interval
   * (0, 1]. Default: 1, which is the bound itself.
   *
   * Because a retained set never exceeds its bound, a threshold at the bound is reached on exactly
   * one state, `count === maxCount`, which is the state the opening refusal already compares. The
   * default is therefore not a claim that the two agree in prose but a consequence of one arithmetic,
   * and `test/intake-guard.test.ts` holds it against a real store that refuses, or does not refuse,
   * to open on the same file. A deployment that sets nothing sees no change; a deployment that sets
   * half of it starts refusing when half its volume is retained, which is the point of the number
   * being a fraction rather than a constant.
   */
  readonly refusesAtFraction?: number;
  /**
   * The explicit opt-in to grow past the guard, off unless a deployment says so. With it set nothing
   * is refused at admission and issuance keeps filling the store while the bound retires the oldest
   * prefix, which is the behaviour this guard exists to stop, and its cost arrives inside a write:
   * the window served is the shorter one the bound reaches, and the next restart of that same volume
   * refuses to open rather than serve it. It is offered because a deployment that would rather pay
   * that than refuse a completion is making a capacity decision nobody here can make for it.
   */
  readonly growPastGuard?: boolean;
}

/** The numbers a refusal is made of, so the sentence names them and no reader re-derives them. */
export interface IntakeGuardFigures {
  /** Receipts retained now. */
  readonly retained: number;
  /** The count at which this guard starts reading, which is the threshold applied to the bound. */
  readonly refusesAt: number;
  /** The durability bound configured beside the period. */
  readonly bound: number;
  /** Seconds between the oldest and newest stamp in the retained set, as those two stamps read. */
  readonly spanSeconds: number;
  /** The seconds of that span the source supports a rate over, which is the denominator `needed` uses. */
  readonly spanSupportSeconds: number;
  /** The source those stamps came from, named as the store was told to name it. */
  readonly source: string;
  /** Seconds a reading of that source can be away by, or null when nobody measured it. */
  readonly uncertaintySeconds: number | null;
  /** The configured period. */
  readonly periodSeconds: number;
  /** What that period takes at the rate the span the source supports measures. */
  readonly needed: number;
  /**
   * Entries of the retained set that a retirement suspension keeps, which the configured bounds alone
   * would have given up. Zero says the set is what its own bounds reach: traffic, and not an instruction
   * handed to the store, is what grew it to the point this guard is reading.
   */
  readonly retainedBySuspension: number;
  /**
   * Completions this process admitted ahead of the one being decided and has not yet answered. Each
   * is a receipt the bound has to hold, so the threshold is weighed against the retained set beside
   * them and so is the count the period takes; the span both are measured over stays the stamps the
   * store has filed, because a claim is a promise about one completion and not a measurement of the
   * traffic, and a refusal quoting a rate nobody had carried would tell an operator to raise a bound
   * to a number the file never earned.
   */
  readonly reserved: number;
}

/**
 * The threshold a deployment that configures nothing runs at: the durability bound itself, which is
 * the only point at which the guard's answer and the store opening's answer are the same sentence.
 */
export const DEFAULT_INTAKE_GUARD_FRACTION = 1;

/**
 * Whether this retained set, beside the completions already admitted ahead of the one asking, has
 * reached the point where honouring the period would retire a receipt the period still covers, and the
 * figures that say so. Null means serve.
 *
 * Four early returns, and each is one of the states that would otherwise refuse a quiet deployment.
 * Growing past the guard is an opt-in read first, because a deployment that took it has refused this
 * decision rather than asked for it later. One bound alone is not a pairing. A retained set that has
 * not reached the configured point of the bound, counting what is already in flight toward it, is
 * shedding nothing however slow it is, and a store that has filed fewer than two receipts, or was
 * given no period, has measured no rate for the count to be derived from. And a retained set at its
 * bound whose stamps already span the period is holding what it asked for at the traffic it carries,
 * which is the case the opening lets through and this must too.
 *
 * What survives those four is the pairing itself, and the answer is the store's own arithmetic:
 * `receiptsNeededForWindow` is the function `assertWindowHeldable` refuses by, imported rather than
 * copied so the two moments cannot drift apart and an operator cannot be told one count by a banner
 * and another by a refusal.
 *
 * The threshold is the one figure in here that a claim moves, and the count `needed` is derived from
 * moves with it. A retained set of three under a bound of four has room for exactly one more receipt,
 * and two completions admitted in the same breath each arrive while that room is still whole: judged
 * on the store's answer alone, both pass, and the second one's receipt retires the oldest the period
 * still covers. So both arms weigh the retained set beside the completions already admitted, and a
 * claim covers a completion from the moment this answers until its receipt is visible in the set the
 * next answer reads. What stays the store's own is the span: the rate is measured over the stamps a
 * file holds, never over an instant a promise names.
 *
 * How much of the retained set a suspension keeps is not arithmetic this function can do: it reads a
 * window of bounds and a count, and the index the question is about belongs to the store that handed
 * them, so the count arrives as an argument. A caller that has no store reading hands nothing, and the
 * figures then say that the set is exactly what the configured bounds reach.
 */
export function intakeGuardRefusal(
  guard: ReceiptIntakeGuard,
  held: RetainedWindow,
  retainedBySuspension = 0,
  reserved = 0,
): IntakeGuardFigures | null {
  if (guard.growPastGuard === true) return null;
  const periodSeconds = guard.retention?.maxAgeSeconds;
  const bound = guard.retention?.maxCount;
  if (periodSeconds === undefined || bound === undefined) return null;
  const fraction = guard.refusesAtFraction ?? DEFAULT_INTAKE_GUARD_FRACTION;
  // A threshold is read as a fraction of the bound, so it is never above the bound: a value over 1
  // would ask the guard to start reading after the store has run past the count that retires it,
  // which no state reaches, and a value that is not a positive finite number reads as the shipped
  // default rather than as a way to switch the guard off by typo. Turning it off is what
  // `growPastGuard` is for, and it is named and banners.
  const refusesAt =
    Number.isFinite(fraction) && fraction > 0 ? Math.min(bound, Math.ceil(fraction * bound)) : bound;
  // The threshold and the count the period is weighed against both take the claims, because a receipt
  // a completion has been admitted to file is a receipt this bound has to hold; the span those counts
  // are measured over stays the store's own, since nobody has measured the rate of a burst that has
  // not landed. Weighed without them, two completions admitted in the same breath each see a set that
  // neither has grown, and the second one's put retires the oldest the period still covers.
  const effective = held.count + reserved;
  if (effective < refusesAt) return null;
  const source = guard.retention?.time ?? HOST_CLOCK_SOURCE;
  const needed = receiptsNeededForWindow(periodSeconds, { ...held, count: effective }, source);
  if (needed === null || needed <= bound) return null;
  return {
    retained: held.count,
    reserved,
    refusesAt,
    bound,
    spanSeconds: held.to - held.from,
    spanSupportSeconds: measurableSpanSeconds(held, source),
    source: source.name,
    uncertaintySeconds: source.uncertaintySeconds,
    periodSeconds,
    needed,
    retainedBySuspension,
  };
}

/**
 * The detail carried by `RECEIPT_WINDOW_UNHOLDABLE`. It states the two configured quantities, how much
 * of the retained set a suspension rather than those quantities keeps, the measured span, the span the
 * source of those stamps supports, the count that span takes and the shortfall, in the order an operator
 * needs to raise a number from: the same discipline the opening refusal follows in `store.ts`, so a
 * refusal read off either moment tells the reader which bound is short, by how much, under which source
 * the answer was derived, and whether traffic or an instruction grew the set.
 */
function intakeGuardDetail(figures: IntakeGuardFigures): string {
  return (
    `the store holds ${figures.retained} of the ${figures.bound} receipts its durability bound allows, ` +
    // The two keepings are told apart because the fixes differ: a bound an operator set too low is
    // raised, and a set an instruction grew is answered by that instruction or by a wider bound, never
    // by a wait. Zero says the sentence belongs to the first of those.
    `${figures.retainedBySuspension} of them kept by a suspension the store was handed rather than by ` +
    `the bounds it was configured with, refusing from ${figures.refusesAt} of them, ` +
    // The claims go in beside the threshold they were counted against, because an operator told to
    // raise a bound has to be able to see whether a short set was the traffic or the moment: a refusal
    // naming three completions in flight reads as a burst to spread, and one naming none reads as a
    // steady rate the deployment is simply under.
    `${figures.reserved} ${figures.reserved === 1 ? 'completion is' : 'completions are'} admitted ahead ` +
    `of this one and counted beside them, those stamps span ` +
    `${figures.spanSeconds} seconds as read from ${sourcePhrase(figures)}, which is ` +
    `${figures.spanSupportSeconds} seconds a rate can be ` +
    `derived from, while ` +
    `the configured period is ${figures.periodSeconds} seconds, and that period takes ${figures.needed} ` +
    `receipts at the rate this store has been carrying, which is ${figures.needed - figures.bound} more ` +
    `than the bound holds. Issuing this completion would retire a receipt the period still covers, so it ` +
    `is refused before any inference is run. Raise the durability bound to at least ${figures.needed}, ` +
    `shorten the period beside it, or let the traffic this store carries fall; reads, verification and ` +
    `handover are served from the receipts already filed and are unaffected`
  );
}

/** The source and its bound, spelled the way a refusal has to spell it: measured, or not. */
function sourcePhrase(figures: IntakeGuardFigures): string {
  return sourceSentence({ name: figures.source, uncertaintySeconds: figures.uncertaintySeconds });
}

/**
 * The completion bound, stated in the two fields a credential's own `rate` and `--peer-rate` carry, so an
 * operator can set it against the per-address bound it has to sit under. It is worked from one measured
 * number rather than from two costs added together: this gateway, driven over HTTP with a file store behind
 * it and both other buckets lifted, turned over 837 completions a second with 32 callers in flight, sixteen
 * callers hold the same rate, and past them the throughput is flat and only the wait grows. The fastest of
 * those runs is the ceiling, so 837 a second becomes 50,220 a minute and the burst is one second of the same
 * figure. Against the 6,000 a minute one connection address is held to, that is 8.4 busy addresses filling
 * one process, which is why the bound is refused rather than documented. No value here removes the bound: a
 * number no deployment reaches is
 * the off switch, and the start-up report prints whichever number the process is holding. A bound an operator
 * declares above what every credential in front of this process could spend is refused at start, because a
 * number that can never fire is not a bound; the rule sits in `cli.ts` beside the flag.
 *
 * The harness is part of the number: one Windows host, one Node 26 process, a mock upstream that answers at
 * once so the figure is this software's own cost rather than a model's, 2,000 buffered completions at each of
 * one, four, sixteen and thirty-two callers, the store's shipped durability bound, and the per-address and
 * credential rates widened so neither is what the run measures. It is a completion path measured end to end,
 * which is why it sits under the store's own append rate: an append is only one of the costs a request pays.
 *
 * That check answers from the runtime's own primitive under the refusals `strict-ed25519.ts` states, and the
 * bound moved with it once: the same harness on the same host, run back to back on Node 24 against the build
 * where the JavaScript reader answered, measured 432 completions a second at 32 callers at 2.62 ms of process
 * CPU per completion, where the primitive build measured 1,168 at 1.45 ms. Four callers used to be the plateau
 * because a synchronous 1.5 ms check serialises the event loop, and 105 microseconds does not. Until that run
 * the default carried 322 a second, so a deployment sized against 19,320 a minute was refusing traffic the
 * primitive build could in fact carry.
 *
 * The awaited write the answer settles on moved again, and the bound follows it: the completion path now ends
 * at an access journal commit rather than at the dated part's own append, and the same harness on the same
 * host and day measures 837 a second at 32 callers at 2.3 ms of process CPU per completion, against 883 for
 * the build that awaited the dated part's append and 1,023 for the build that awaited nothing. The bound
 * names what one process serves end to end, and `--completion-rate` is still how an operator sizes the bound
 * against the box the deployment runs on rather than against a build that is not theirs.
 */
export const DEFAULT_COMPLETION_RATE: CredentialRate = { perMinute: 50_220, burst: 837 };

/**
 * The one key the deployment's bucket is held under. A counter with no key would be a counter per caller,
 * and the whole of this bound is that everyone shares one.
 */
const COMPLETION_BOUND_KEY = 'deployment';

/**
 * The deployment-wide bound on the completions one process admits.
 */
export interface DeploymentCompletionBound {
  /**
   * What this process admits, per minute and at once, in `DEFAULT_COMPLETION_RATE`'s two fields. Absent
   * means that constant, the ceiling this build measures on its own completion path rather than a round
   * number chosen for a banner, and there is no spelling here that turns the bound off.
   */
  readonly rate?: CredentialRate;
  /**
   * Milliseconds since the epoch, the one clock this bucket refills against. Absent means the host's own,
   * because a source reading whole seconds would price every request inside one second at no elapsed time
   * and refuse a burst the bound does not state. Injectable for the same reason the store's is: a case about
   * a refill cannot wait for real seconds to pass.
   */
  readonly nowMillis?: () => number;
}

/**
 * The detail carried by `DEPLOYMENT_RATE_LIMITED`: the quantity, the value it is configured at, and the
 * wait to the next token, because a refusal that named none of the three would read as a wall rather than
 * as a number an operator moves.
 */
function completionBoundDetail(rate: CredentialRate, retryAfterSeconds: number): string {
  return (
    `this gateway admits ${String(rate.perMinute)} completions a minute across the whole deployment and ` +
    `${String(rate.burst)} of them at once, and this completion is the one past that bound, so it is refused ` +
    `before any inference is run and no receipt is issued for it. The bound is a fact about this process and ` +
    `not about a credential, so no other credential and no different address clears it, a token appears in ` +
    `${String(retryAfterSeconds)} seconds, and an operator raises it with --completion-rate. Reads, ` +
    `verification and handover keep serving, because none of them issues a receipt`
  );
}

/**
 * The detail carried by `BODY_TOO_LARGE`: the bound this process reads, where a deployment states it, the
 * number a run that stated nothing reads, and what the refusal left undone. A 413 that named no figure would
 * send a caller back with slightly fewer bytes and no way to tell which number moved, which is the reading
 * this code exists to make impossible.
 */
function requestBodyLimitDetail(limitBytes: number): string {
  return (
    `this gateway holds no request body past ${String(limitBytes)} bytes, and this one was refused where that ` +
    `bound is applied, before the route ran: nothing was sent to the upstream, no inference was paid ` +
    `for and no receipt was issued. The bound is a setting of this process, stated by ` +
    `ASHAVERI_REQUEST_BODY_LIMIT_BYTES or by the requestBodyLimitBytes option of buildGateway, and ` +
    `${String(DEFAULT_REQUEST_BODY_LIMIT_BYTES)} bytes is what a run that stated neither reads. A caller ` +
    `sends fewer bytes than the bound states, or asks whoever holds this deployment to state a larger one`
  );
}

/**
 * Whether a declared length, kept in the digits the caller wrote it in, is past a bound stated here as a
 * number. Compared by width and then digit by digit rather than through `Number()`, for the reason the
 * message above gives: a promise past 2^53 is exact as digits and is not exact as a float, and a refusal
 * that decided by rounding the caller's own figure would be refusing a length nobody declared.
 */
function declaredLengthIsPast(declared: string, limitBytes: number): boolean {
  const bound = String(limitBytes);
  return declared.length > bound.length || (declared.length === bound.length && declared > bound);
}

/**
 * What this process knows of the size of the request it is refusing, which is two numbers and not one, because
 * the charge is taken as the bytes arrive and the caller's word about them is read ahead of them.
 *
 * `declaredLength` is the `Content-Length` the caller sent, as a figure, or nothing where no length was declared.
 * `arrivedBytes` is what this process has actually read for this request at the instant the refusal was decided,
 * the datum that crossed the budget included in it because reading it is what decided the crossing. The two are
 * not the same figure and neither is the whole of the request: a declared length is a promise this gateway charges
 * itself nothing against, and an upload that declared nothing has no end this process can see from where it
 * stands.
 *
 * `declaredLength` is decimal digits and nothing else, which is what lets it be printed as a figure without
 * qualification. The HTTP parser ahead of this hook admits only that shape and refuses every other one before a
 * byte of the body reaches it: a second `Content-Length`, whether it agrees with the first or not, is answered
 * `HPE_UNEXPECTED_CONTENT_LENGTH`; a value that is empty, signed, decimal, exponential, hexadecimal, suffixed, or
 * wide enough to overflow 64 bits is answered `HPE_INVALID_CONTENT_LENGTH`; a `Content-Length` beside any
 * `Transfer-Encoding`, in either order and including the spellings whose coding token is not `chunked`, is
 * answered `HPE_INVALID_TRANSFER_ENCODING` or `HPE_INVALID_CONTENT_LENGTH`, which is the parser refusing the
 * pair rather than applying the rule that says which of the two would win; and any surrounding whitespace the
 * parser trims is gone from the value before this hook sees it. What survives is a run of digits, so the parse
 * below has no third outcome to speak of, and `undefined` here means no length was declared at all.
 *
 * The digits are echoed with their leading zeros dropped and are never passed through a floating-point number,
 * because a length above 2^53 is a figure a JavaScript number cannot hold: a caller that declared
 * `9007199254740993` bytes would be told back `9007199254740992` by a message that converted first, and the
 * point of naming a declaration is to name the one the caller actually made. Dropping leading zeros is not such a
 * loss, since the parser itself reads `00131072` as the same width it reads `131072`, and it is what keeps the
 * sentence short for a caller that padded its declaration.
 */
interface RefusedArrival {
  readonly declaredLength: string | undefined;
  readonly arrivedBytes: number;
}

/**
 * The detail carried by `RESIDENT_BODY_BUDGET_EXCEEDED`: the budget, how much of it is resident at the instant
 * the refusal was decided, how big the request is as far as this process knows it, where the number comes from,
 * and what a run that stated nothing reads. Those four are the whole of what an operator needs to move a figure,
 * and the two arms a refusal is in have to be told apart in the sentence rather than left to the status, because
 * one of them clears on a wait and the other never does, and a caller that retried the second one forever would
 * be doing exactly what this answer exists to stop.
 *
 * The size is stated as the two numbers above and not as one of them. A sentence naming only the declared length
 * would be a promise repeated back to the process that made it, which is the thing the charge was moved off
 * precisely so that no answer would depend on; a sentence naming only the datum that crossed would tell a caller
 * on a chunked upload that its request was 65,536 bytes when it was sending 128 MiB of it, which is what the
 * first measurement of this arm found the message had become. Neither number alone is what the request asked
 * for, so the message gives both and says which of them this process read.
 *
 * The two arms the type declares are the only two there are, for the reason its docstring gives: this hook is
 * handed either a run of decimal digits or nothing at all, so the sentence never has to describe a declaration it
 * could not read, and it never has to guess whether an absent figure means a caller that said nothing or a caller
 * that said something this file could not parse.
 *
 * The wait is a floor and the message says so. Nothing here can know when the bytes in flight are given back:
 * that is other requests finishing, not a refill, and the honest alternative to a stated floor is the
 * durability guard's silence, which this is not, because an empty process does hold these bytes.
 */
function requestBodyBudgetDetail(
  budget: ResidentBodyBudget,
  reservation: ResidentBodyReservation,
  arrival: RefusedArrival,
): string {
  const held = budget.residentBytes;
  const size =
    arrival.declaredLength === undefined
      ? `it declared no length, and this process had read ${String(arrival.arrivedBytes)} bytes of it when the ` +
        `answer was decided`
      : `it declared ${arrival.declaredLength} bytes, and this process had read ` +
        `${String(arrival.arrivedBytes)} bytes of it when the answer was decided`;
  const shared =
    `this gateway holds no more than ${String(budget.limitBytes)} bytes of request bodies at once, ` +
    `${String(held)} of them are resident now, and this request cannot be held beside them: ${size}. It is ` +
    `refused at the reader before the route ran: nothing was sent to the upstream, no inference was paid for ` +
    `and no receipt was issued. The budget is a setting of this process, stated by ` +
    `ASHAVERI_REQUEST_BODY_BUDGET_BYTES or by the requestBodyBudgetBytes option of buildGateway, and ` +
    `${String(DEFAULT_REQUEST_BODY_BUDGET_BYTES)} bytes is what a run that stated neither reads. `;
  if (reservation.retryAfterSeconds === undefined) {
    return (
      shared +
      `${String(reservation.bytes)} bytes of it arrived in one datum, which is past the whole budget on its own, ` +
      `so an empty process could not hold this request either and no wait clears this refusal: a caller sends ` +
      `fewer bytes, and an operator states a budget that covers the body bound this gateway reads, since a bound ` +
      `above the budget is a size this process refuses at any traffic. Nothing that had arrived was past the size ` +
      `bound either: it is this datum beside the whole budget that decided this answer`
    );
  }
  return (
    shared +
    `What had arrived of this request was inside the size bound this gateway reads, so no bound on the width of a ` +
    `body is what this request met, and the answer is a wait of ${String(reservation.retryAfterSeconds)} ` +
    `seconds, which is a floor rather than a measurement: the budget frees bytes when the requests holding them ` +
    `finish, and this process cannot see when that is. A caller waits and sends a new request; an operator moves ` +
    `the budget beside the memory this deployment has, and reads which of the two numbers it should be from the ` +
    `size bound above it`
  );
}

export function buildGateway(options: GatewayOptions): GatewayInstance {
  const { access, accessLog } = options;
  // The record stamp of this process: whole Unix seconds off the one source it was given, or off the
  // host clock when it was given none. `issue` below stamps the signed payload and the store's chain key
  // from the same reading, and the store retirement clock reads the very same source object, so a span
  // this file derives from its own stamps and a span an operator is quoted are the one number.
  //
  // Read ahead of the two lines below that build a guest and a backend, because a deployment this
  // function builds has to be built with it: evidence collected off one clock and filed against another
  // puts two instants that never met inside one signed payload, as `att.ts` beside `iat`.
  //
  // That is a promise about this wiring rather than about the option shapes. A caller can build
  // `dstackDeployment({ time: A })` outside this repository and hand the result to
  // `buildGateway({ deployment, time: B })`, and the two stamps are read off two clocks again with
  // nothing in the types refusing it; what closes that gap is whoever starts the process naming one
  // source once, which is what `gateway/src/cli.ts` does for every builder it calls.
  const time = options.time ?? HOST_CLOCK_SOURCE;
  const stamp = (): number => Math.floor(time.nowSeconds());
  // The access record's `t` is epoch milliseconds and a source reads whole seconds, so the line's stamp
  // is the same reading scaled once, which is the one reconciliation `aclog.ts` applies to the clock its
  // retention cutoff is drawn from. A line and the bound that ages it therefore answer to one source at
  // one resolution, and `t` resolves nothing finer than a second: two requests inside one second carry
  // the same `t` and are told apart by their `rid`, exactly as the day name drawn from it cannot split
  // them across two days. The duration beside it is an elapsed time inside this process and stays a
  // pair of host millisecond readings, because a one-second clock would price every fast request at zero.
  const stampMillis = (): number => stamp() * 1000;
  const deployment =
    options.deployment ??
    mockDeployment({ issuer: options.issuer, instance: options.instance, key: options.key, time });
  const backend = options.backend ?? mockBackend({ time });
  // Read once, where every other operator switch on this process is read: a completion is marked the
  // same way whichever route served it, and the value is reported on the start-up banner.
  const markingScheme = options.marking ?? DEFAULT_MARKING;
  // A store handed over by a deployment brings its own source, because the retention it was configured
  // with is that deployment's decision. The in-process default has no bounds at all, so the only thing its
  // clock can be asked is which instant a retirement is written under, and that reads the same source as
  // the receipts it would be timing.
  const receipts = options.store ?? openMemoryReceiptStore({ retention: { time } });
  // The durability policy this deployment configured, read once like every other switch on this
  // process. An absent guard is no guard: see `ReceiptIntakeGuard`.
  const intakeGuard = options.receiptIntakeGuard ?? {};
  // The deployment's own admission bound, read once the same way, and one counter behind it for the whole
  // process: the bound is what one gateway can write, so it is held on nothing narrower than the process
  // that writes it and on nothing wider than the counter a process can keep.
  const completionBound = options.completionBound ?? {};
  const completionRate = completionBound.rate ?? DEFAULT_COMPLETION_RATE;
  const completionTokens = new TokenBucket();
  const completionMillis = completionBound.nowMillis ?? (() => Date.now());
  // The cache an issuance reads its anchor from, read once like every other switch on this process.
  // Absent is a state with its own answer rather than a default to fill in: an unwired gateway signs the
  // anchor of a collector that took nothing in, and says so in the words that name the collector.
  const appraisal = options.appraisal;
  // One HKDF over the deployment's own signing seed, for the whole process. The id a receipt is
  // fetched by is minted here rather than taken from the upstream, and nothing is written down to
  // make the fetch work: the id carries the tag of the credential that minted it.
  const receiptIds = new ReceiptNamespace(deployment.key);

  // The request body bound, read once like every other switch on this process, and read before the
  // instance is built because it is the first thing the process does with a caller's bytes.
  const requestBodyLimitBytes =
    options.requestBodyLimitBytes ?? requestBodyLimitFromEnvironment() ?? DEFAULT_REQUEST_BODY_LIMIT_BYTES;
  if (!Number.isInteger(requestBodyLimitBytes) || requestBodyLimitBytes < 1 ||
      requestBodyLimitBytes > Number.MAX_SAFE_INTEGER) {
    throw new RangeError(
      `requestBodyLimitBytes is ${String(requestBodyLimitBytes)}, and a request body bound is a positive whole ` +
      'number of bytes a number can count exactly, at most 9007199254740991: past that the bound reaches a ' +
      'caller printed as an exponent, which is not the figure the caller is being asked to stay under.',
    );
  }

  // The resident request-body budget, read the same three ways and validated the same way, and held on this
  // process for the same reason the completion counter is: what is resident is a fact about one process's
  // memory, so the bound on it is kept on nothing narrower than the process that holds it and on nothing wider
  // than the counter one process can keep. It is read here, beside the bound above it and not behind the routes,
  // because a budget that is consulted after the bytes arrived cannot bound their arrival, which is what it is
  // for. See section 1 of `docs/access-control.md` for the placement and the reason it is lawful.
  const requestBodyBudgetBytes =
    options.requestBodyBudgetBytes ?? requestBodyBudgetFromEnvironment() ?? DEFAULT_REQUEST_BODY_BUDGET_BYTES;
  const residentBodies = new ResidentBodyBudget(requestBodyBudgetBytes);

  /**
   * Completions this process has admitted and not yet answered, counted as receipts its durability
   * bound has to hold.
   *
   * The intake guard weighs a count the store reports, and the store cannot report a receipt that has
   * not been filed yet, so the gap between admitting a completion and filing its receipt is bounded by
   * nothing on the store's side. This is that gap, held on the process for the same reason the
   * resident-body budget is: it is a fact about one process's in-flight work, memory only, never
   * written down, and it states no obligation that survives a restart.
   *
   * It is one integer rather than a second bucket beside the budget's bytes because the two answer
   * different questions at the same moments, and a deployment reading a refusal has to be able to tell
   * which of them it ran out of. What they share, and what makes them one story rather than two that
   * can disagree, is the life of the request they are both charged on: the same two events that end a
   * response give back both, and a completion that files hands its claim back at the filing, when the
   * retained set starts carrying it.
   */
  let intakeReservations = 0;

  // The bound on how long this process waits out an upload it has already refused, read the same three ways.
  // It belongs beside the budget rather than behind either of them because it is what makes the arrival bound
  // safe to hold a caller at all: the drain is the answer's cost, and an unbounded one is a socket this
  // process keeps for a client that has stopped talking. Validated here rather than at first use for the
  // reason the two bounds above are: a bound the process could not state is not a bound it may serve on.
  const requestBodyDrainTimeoutMs =
    options.requestBodyDrainTimeoutMs ??
    requestBodyDrainTimeoutFromEnvironment() ??
    DEFAULT_REQUEST_BODY_DRAIN_TIMEOUT_MS;
  if (!Number.isInteger(requestBodyDrainTimeoutMs) || requestBodyDrainTimeoutMs < 1) {
    throw new RangeError(
      `requestBodyDrainTimeoutMs is ${String(requestBodyDrainTimeoutMs)}, and a request-body drain bound is a positive whole number of milliseconds`,
    );
  }

  const upstreamConnectTimeoutMs =
    options.upstreamConnectTimeoutMs ?? upstreamConnectTimeoutFromEnvironment() ?? DEFAULT_UPSTREAM_CONNECT_TIMEOUT_MS;
  const upstreamFirstByteTimeoutMs =
    options.upstreamFirstByteTimeoutMs ?? upstreamFirstByteTimeoutFromEnvironment() ?? DEFAULT_UPSTREAM_FIRST_BYTE_TIMEOUT_MS;
  const upstreamIdleTimeoutMs =
    options.upstreamIdleTimeoutMs ?? upstreamIdleTimeoutFromEnvironment() ?? DEFAULT_UPSTREAM_IDLE_TIMEOUT_MS;
  for (const [name, value] of [
    ['upstreamConnectTimeoutMs', upstreamConnectTimeoutMs],
    ['upstreamFirstByteTimeoutMs', upstreamFirstByteTimeoutMs],
    ['upstreamIdleTimeoutMs', upstreamIdleTimeoutMs],
  ] as const) {
    if (!Number.isInteger(value) || value < 1 || value > 2_147_483_647) {
      throw new RangeError(`${name} is ${String(value)}, and an upstream timeout is a positive whole number of milliseconds at most 2147483647`);
    }
  }

  // The reader below is what bounds an arriving body, so the framework's own limit is set above any length a
  // caller can declare rather than to the number the deployment states. The reason is measured and not
  // inferred: with the two at the same figure the framework answers a declared length at the head, and its
  // answer ends the connection while the caller is still writing. Twenty runs against a 2 MiB bound, on
  // `v26.13.0` on `win32 x64`, gave the caller no status, no envelope and no bytes at all on both of the shapes
  // a body arrives in; the Linux half of that reading was never taken, so the figure is stated for the one
  // platform it was read on. What this gateway owes a refused caller is an answer it can branch on, so the
  // bound the deployment states is enforced where the bytes are read: every datum past it is dropped there,
  // which means no parser downstream is ever handed more than the bound, and the framework's check stays wide
  // enough that no declaration reaches it. A limit that answers by destroying the socket cannot be the
  // enforcement point of a published number.
  const app = Fastify({ bodyLimit: Number.MAX_VALUE, logger: false });
  // The receipt binds the exact bytes the client sent, so the body is kept raw
  // instead of being parsed into a JS object first.
  //
  // This is also where those bytes are charged to the budget, and the charging is done as they arrive
  // rather than once they have all arrived. Two reasons, one about the number and one about what a
  // number bounds:
  //
  // - What the charge is, is what this process actually took in, not what the caller declared. A
  //   declared `Content-Length` is a caller's claim, and three of them are false in ways this process
  //   would pay for: a body that arrives with no length at all, under `Transfer-Encoding: chunked`, is
  //   as large as whoever sent it decides while it is sent; a length that disagrees with the bytes is
  //   refused by the HTTP parser before any chunk reaches this line, so nothing here can be charged by
  //   it; and the reader's own bound is applied to the bytes it accumulated rather than to the header.
  //   Charging the header would let a caller reserve one byte and hold a hundred and twenty-eight
  //   megabytes, which is a budget that bounds nothing.
  // - A charge taken after the body is complete bounds how long the bytes are held and never whether
  //   they may arrive, and the second of those is the whole point of the number. Measured on the
  //   platform deployments run on, at 128 MiB bodies and sixteen callers in flight with a 512 MiB
  //   budget, the process that charged the completed body peaked at 3,028.0 MiB where the same tree
  //   with no budget at all peaked at 4,094.8 MiB: the refusals were decided, the arithmetic held, and
  //   the memory was still paid for by the callers that were turned away, because their bytes had all
  //   arrived before any of them was refused. The same load with the charge taken chunk by chunk peaked
  //   at 1,035.3 MiB, and that ceiling sat at 2.05 times the budget at every body width and every
  //   concurrency of the 512 MiB grid, which was run twice independently. Runtime for all three figures:
  //   `v26.13.1` inside
  //   `node:26-slim`, which is the deployment platform and not this host's `v26.13.0`.
  //
  // So the question is asked at the chunk that carries the sum past the budget, which is the earliest
  // moment this process can honestly ask it: nothing is reserved against a caller's word, and no byte
  // is charged twice. What the overshoot therefore is, is one chunk of the refused request rather than
  // one whole body of it, and it is bounded by the width a chunk arrives at, not by
  // `requestBodyLimitBytes` beside it.
  app.addHook('preParsing', (request, _reply, payload, done) => {
    // A bodyless method has no arrival to bound, and wrapping its payload would put a reader between a
    // stream nothing downstream consumes and the socket: `fastify` treats GET, HEAD and TRACE as the bodyless
    // set and goes straight to the route for each of them, so the wrapper's readable side would never be
    // drained and the request would stall on that backpressure rather than on any decision this process made.
    if (request.method === 'GET' || request.method === 'HEAD' || request.method === 'TRACE') {
      done(null, payload);
      return;
    }
    const state = stateOf(request);
    // The caller's own word about the size of this body, read only so that the refusal can say which kind of
    // number it is quoting. Nothing here is charged against it: a declaration is what the caller said, and the
    // sum is what this process read, which is the difference the charge was moved to the arrival to keep.
    //
    // The two arms this covers are exhaustive because of what the parser ahead of this line refuses, which is
    // spelled out on `RefusedArrival` and held by the cells in `resident-body-budget.test.ts` that send the
    // refused spellings down a real socket: a duplicated `Content-Length` is answered `Duplicate
    // Content-Length`, a `Content-Length` beside a `Transfer-Encoding` is answered `Transfer-Encoding can't be
    // present with Content-Length` whichever order the two lines are sent in, and a length that is not a run of
    // digits is answered `Invalid character in Content-Length` or `Empty Content-Length`. Each of those is a 400
    // that never reaches a budget question, so `undefined` below means that no length was declared rather than
    // that one was declared in a form this file did not think of.
    //
    // The digits are kept as the caller wrote them, minus any leading zeros, and are not run through `Number()`:
    // a declaration above 2^53 is a figure a floating-point number would round, and a message that rounded the
    // caller's own promise before quoting it back would be naming a length no one sent.
    const declaredHeader = request.headers['content-length'];
    const declaredLength =
      typeof declaredHeader === 'string' && /^\d+$/u.test(declaredHeader)
        ? declaredHeader.replace(/^0+(?=\d)/u, '')
        : undefined;
    let charged = 0;
    // The refusal this stream is waiting to answer, and the bound on how long it waits for the rest of the
    // body before answering anyway. Both sit outside the transform because the drain has to outlive the datum
    // that decided it, and because the answer is owed exactly once on either of the two ways the wait ends:
    // the body reaching its own end, or the bound expiring.
    //
    // The size bound is asked of the caller's own word here, before a byte of it is held, and of each datum
    // below, and it is asked ahead of the budget question in both places. The order is what a caller can do
    // next rather than a preference between two refusals: these bytes are past what this process will read at
    // any traffic, so a wait names a fix that does not exist and the length names the one that does. The
    // crossing datum is dropped where it is read instead of being forwarded, which is what puts this
    // gateway's sentence on the answer rather than the framework's, whose own limit is set to the same number
    // and stays there as the backstop for a body that never reached this line.
    const sizeRefusal = (): AccessError =>
      new AccessError('BODY_TOO_LARGE', { detail: requestBodyLimitDetail(requestBodyLimitBytes) });
    let refusal: AccessError | undefined =
      declaredLength !== undefined && declaredLengthIsPast(declaredLength, requestBodyLimitBytes)
        ? sizeRefusal()
        : undefined;
    let drainBound: ReturnType<typeof setTimeout> | undefined;
    function armDrain(): void {
      // Armed once, by whichever decision needs it: the timer belongs to the wait for the rest of the body
      // rather than to the datum that ended it, so a second decision on this stream cannot ask for a longer
      // wait than the first one already set.
      drainBound ??= setTimeout(() => {
        // The caller stopped sending. The answer goes out anyway, which is the only reason the bound
        // exists, and it goes out over a stream this process is holding rather than one it has already
        // dropped: what the bound ends is the waiting, not the obligation to answer.
        arrival.destroy(refusal);
      }, requestBodyDrainTimeoutMs).unref();
    }
    if (refusal !== undefined) armDrain();
    const arrival = new Transform({
      transform(chunk: Buffer, _encoding, callback) {
        if (refusal !== undefined) {
          // Read and drop. Nothing is forwarded downstream, so the rest of an upload this process has already
          // refused becomes neither a held buffer nor a charged byte, and all it costs is the read that lets
          // the caller finish writing into a socket that is still being listened to. That is the whole of the
          // difference between answering a refused caller and cutting it off.
          callback(null);
          return;
        }
        if (charged + chunk.length > requestBodyLimitBytes) {
          // The bound is met by this datum, so it is refused here rather than handed on to be met by the
          // framework two steps downstream: what arrives there is a length already refused, and the answer
          // the framework gives is a socket ended while the caller is still writing, which a client cannot
          // tell from a network fault. The bytes behind this one are dropped by the branch above.
          refusal = sizeRefusal();
          armDrain();
          callback(null);
          return;
        }
        const reservation = residentBodies.reserve(chunk.length);
        if (!reservation.admitted) {
          // The bytes of this request that did get through are this request's to give back, and the release
          // site already reads the figure off the request's own state, so a refusal partway through an upload
          // unwinds exactly the part it charged: the last admitted datum wrote that figure, and the crossing
          // datum is refused before it joins a sum. Writing it here states that the two numbers are one
          // quantity; the release would give back the same bytes had this line never been written.
          if (state !== undefined) state.residentBytes = charged;
          refusal = new AccessError('RESIDENT_BODY_BUDGET_EXCEEDED', {
            detail: requestBodyBudgetDetail(residentBodies, reservation, {
              // What the caller declared, if it declared anything, and what this process has read including the
              // datum that crossed: the second number is the only size of this request that is not a promise.
              declaredLength,
              arrivedBytes: charged + chunk.length,
            }),
            retryAfterSeconds: reservation.retryAfterSeconds,
          });
          armDrain();
          callback(null);
          return;
        }
        charged += chunk.length;
        if (state !== undefined) {
          // Cumulative rather than per chunk, so the release has exactly one number to give back and can be
          // asked for twice without moving it twice. That is the same rule the charge ran on when it sat in
          // the parser below, and it is what keeps a refusal partway through an upload and a served
          // completion releasing through the one site.
          state.residentBytes = charged;
        }
        callback(null, chunk);
      },
      flush(callback) {
        // The body reached its end, so the drain did what it was for: every byte the caller sent has been
        // read, and the answer goes out to a connection the caller has finished writing to. The bound is
        // cleared here and on the stream's own close, because a timer that outlived the request it was armed
        // for would destroy a stream that belongs to nothing.
        if (drainBound !== undefined) clearTimeout(drainBound);
        callback(refusal ?? null);
      },
    });
    arrival.once('close', () => {
      if (drainBound !== undefined) clearTimeout(drainBound);
    });
    payload.pipe(arrival);
    done(null, arrival);
  });

  app.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_request, body, done) => {
    // The bytes still travel raw, which is what the receipt signs. What moved out of here is the
    // charge, and it moved to the arrival counter above: this callback is handed the whole body after
    // the reader finished accumulating it, so a sum taken here can only be a statement about what is
    // already held. A charge left here as well would bill every body twice.
    done(null, body);
  });

  // Three refusals of the caller's bytes are decided at the reader rather than by a route, and each is answered
  // here because none can be answered anywhere else: by the time a route runs, the bytes are held and the sum is
  // spent. The two size answers arrive as this file's own `AccessError`, one from a declared length this process
  // will not read and one from the datum that passes the bound while arriving, and the budget answer arrives
  // from the charge; all three carry a code of their own and the number they passed in their sentence. Both of
  // the shapes a body arrives in reach the one size answer, and neither reaches it by having the connection
  // ended while the caller is still writing, which is what the cells written over a real socket hold this line
  // to: an answer that never arrives is not a contract, however correct its code, and the framework's own
  // refusal is that outcome on the platform the twenty runs of both shapes were measured on, `win32 x64`.
  //
  // The budget keeps the shape the admission refusals give rather than the shape the size refusals give, which
  // is the difference a caller acts on: `BODY_TOO_LARGE` says these bytes are wrong, and
  // `RESIDENT_BODY_BUDGET_EXCEEDED` says these bytes are right and this moment is full. `authentication_error`
  // is the type every refusal on this route that carries a
  // `retry-after` already answers with, from the credential bucket and the connection's bound through the
  // durability guard and the completion counter, and the code is what names which of them this is. It is not
  // `invalid_request_error`, which would tell a caller to change a request that needed no changing, and no new
  // type word is coined for one more refusal, because a caller that branches on `type` today would meet a literal
  // it has never seen. `error.code` and the status are where this answer is distinguishable, and both are pinned.
  //
  // Anything else is handed back to the handler this one replaced, because this file writes no answer for a
  // refusal it did not decide: a media type it does not parse, a body that disagrees with its own length, a
  // credential file that failed to reload, and a fault from inside a route keep the answer the reader gives
  // them. That last set is why this branch is keyed on the code rather than on `AccessError` at large, which is
  // what a reload failure is, and why the arms below build their envelopes separately.
  app.setErrorHandler((error: FastifyError, _request, reply) => {
    if (error.code === 'RESIDENT_BODY_BUDGET_EXCEEDED' && error instanceof AccessError) {
      const wait = error.retryAfterSeconds === undefined ? reply : reply.header('retry-after', String(error.retryAfterSeconds));
      return wait
        .code(error.status)
        .send({ error: { message: error.message, type: 'authentication_error', code: error.code } });
    }
    if (error.code === 'BODY_TOO_LARGE' && error instanceof AccessError) {
      return reply
        .code(error.status)
        .send({ error: { message: error.message, type: 'invalid_request_error', code: error.code } });
    }
    // Everything else keeps the answer the reader gives it. The framework's own word for a body past the limit
    // it was handed is deliberately not rewritten here, because it is not an answer any request this process
    // accepts reaches: the limit above is wider than any length a caller can declare, and the reader drops the
    // datum that passes the bound this file states, so no body arrives at that error with the bytes it names
    // ever forwarded. A rewrite of a refusal that cannot be raised is a contract with nothing behind it, and
    // the cells written over a real socket are what hold the line it replaced: the framework's answer ends the
    // connection while the caller is still writing, which is the outcome this file exists to avoid.
    return reply.send(error);
  });

  // requireRouteScope is where the refusal lives, so no try/catch belongs here: an undeclared route
  // has to propagate out of register and stop the process, and re-throwing a caught error to achieve
  // that only hides which line stopped it.
  const checkedPaths = new Set<string>();
  app.addHook('onRoute', (routeOptions) => {
    const methods = Array.isArray(routeOptions.method) ? routeOptions.method : [routeOptions.method];
    for (const each of methods) {
      requireRouteScope(String(each), routeOptions.url);
    }
    // Counted after the lookups, so a route that stopped the boot is not also tallied as checked.
    // Fastify clones each GET into a HEAD of its own, so the tally is of paths and not of the
    // method-and-path pairs the loop above answers.
    checkedPaths.add(routeOptions.url);
  });

  interface RequestState {
    /** The request's arrival as this process's named source reads it, in epoch milliseconds: `t`. */
    arrivedAt: number;
    /** The host millisecond the request began, which the duration alone is measured from. */
    startedAt: number;
    rid: string;
    credential: string | null;
    /** The minting tag of the admitted credential, held so a route pays no derivation. */
    tag: string | null;
    auth: 'pop' | 'bearer' | null;
    scope: string | null;
    nonce: string | null;
    receiptId: string | null;
    deny: string | null;
    logging?: Promise<void>;
    /**
     * The request-body bytes this request holds on the process's budget, and zero once they have been given
     * back. The charge is written by the reader and cleared by the release below, and holding the figure here
     * rather than only in the budget is what makes the release exactly-once by construction: a second call sees
     * zero and gives nothing back, so the arithmetic cannot be moved twice by the two events a response's death
     * is announced with.
     */
    residentBytes: number;
    /**
     * True while this completion holds its claim on the intake capacity, and false from the moment that
     * claim is given back. The capacity is a count of requests rather than a sum of bytes, and it is
     * exactly-once the same way the byte charge is: held on the request that took it, which is what lets
     * every release site be reached twice without moving the figure twice.
     */
    reservesReceipt: boolean;
    /**
     * How this exchange ended, as the route last knew it. `served` is what a request starts with, because delivery
     * is the ordinary ending; a route whose caller stops consuming before the answer ends says `abandoned`, and one
     * that ends the response itself says `destroyed`. The access line carries this figure rather than a reading
     * taken when the line is written, so the line cannot disagree with the branch that produced it.
     */
    end: AccessEnd;
  }

  const states = new WeakMap<FastifyRequest, RequestState>();

  function stateOf(request: FastifyRequest): RequestState | undefined {
    return states.get(request);
  }

  /**
   * Take this completion's claim on the intake capacity, and hold it on the request that took it.
   *
   * The claim is taken before the store is read rather than after the guard answers, and the reading
   * the guard weighs subtracts this request's own claim. That order is the whole of the concurrency
   * fix: a completion that claimed after it read could be missed by a second one that read first and
   * claimed second, which is exactly the pair this refuses, while a claim taken first is visible to
   * every reading that follows it. A claim taken and then refused by any of the checks behind it is
   * given back on the same site as every other ending, so declining to file costs the process nothing.
   */
  function claimIntakeReservation(request: FastifyRequest): void {
    const state = stateOf(request);
    if (state === undefined || state.reservesReceipt) return;
    state.reservesReceipt = true;
    intakeReservations += 1;
  }

  /** Claims held by completions admitted ahead of this one, which is the figure the guard weighs. */
  function reservationsAheadOf(request: FastifyRequest): number {
    const state = stateOf(request);
    return state !== undefined && state.reservesReceipt ? intakeReservations - 1 : intakeReservations;
  }

  /**
   * Give back this completion's claim on the intake capacity, once, at the moment its receipt enters
   * the retained set the next reading will report.
   *
   * From the filing onward the store carries the receipt the claim stood for, so holding both would
   * bill one receipt to one bound twice and refuse a completion the durability policy has room for.
   * Reaching this twice, or never, is safe: the figure is cleared on the request as it is handed back,
   * and a completion whose write refused leaves its claim to the response's own ending below, which is
   * the other arm of the same exactly-once rule.
   */
  function releaseIntakeReservation(request: FastifyRequest): void {
    const state = stateOf(request);
    if (state === undefined || !state.reservesReceipt) return;
    state.reservesReceipt = false;
    intakeReservations -= 1;
  }

  /**
   * Give back whatever this request still holds: its bytes of the resident-body budget, and its claim
   * on the intake capacity if the completion it was admitted for never filed.
   *
   * One site for both, because the defect class each is written against is a leak: a charge released on the paths
   * a reviewer thought of and not on the others leaves the resident figure higher than the process is holding,
   * every request adds to it, and the deployment reaches a state where a budget refuses everything while the
   * traffic looks merely heavy. So the release is attached to the two events a response's death is announced
   * with, the same pair the access line is flushed on for the same reason, and the request's own charge is
   * cleared as it is handed back, which makes the second call give nothing.
   *
   * `close` is the event that has to be there, and `finish` is the one that runs first: on the runtime these
   * cells were written against, a response that completes emits `finish` and then `close` on the same object
   * within the same tick, so `close` covers every case `finish` announces and more, and no assertion this suite
   * can write tells the two moments apart for a completed answer. `finish` is kept because it frees the bytes as
   * soon as the answer is flushed rather than after the response object is released, and because a runtime that
   * ordered them differently, or that ended a response without one of them, is a runtime where the earlier site
   * is the only thing between a served completion and a budget that stayed spent. A request that was never
   * charged reaches either site and gives back zero.
   */
  function releaseRequestHolds(request: FastifyRequest): void {
    const state = stateOf(request);
    if (state === undefined) return;
    if (state.residentBytes !== 0) {
      const bytes = state.residentBytes;
      state.residentBytes = 0;
      residentBodies.release(bytes);
    }
    if (state.reservesReceipt) {
      state.reservesReceipt = false;
      intakeReservations -= 1;
    }
  }

  /**
   * Says, at the moment this gateway ends a response itself, that the ending was this gateway's rather than the
   * caller's. The mark has to precede the destroy, because the close handler below is the other writer of a cause,
   * and whichever of the two runs first is the one the line carries.
   */
  function markDestroyed(request: FastifyRequest): void {
    const state = stateOf(request);
    if (state !== undefined) state.end = 'destroyed';
  }

  function markUpstreamTimeout(request: FastifyRequest): void {
    const state = stateOf(request);
    if (state !== undefined) state.deny = 'UPSTREAM_TIMEOUT';
  }

  async function flush(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const state = stateOf(request);
    if (state === undefined) return;
    if (state.logging !== undefined) return state.logging;
    const record: AccessRecord = {
      t: state.arrivedAt,
      rid: state.rid,
      cred: state.credential,
      auth: state.auth,
      scope: state.scope,
      m: request.method,
      p: request.url.split('?', 1)[0] ?? request.url,
      rcp: state.receiptId,
      nce: state.nonce,
      st: reply.statusCode,
      end: state.end,
      dur: Date.now() - state.startedAt,
      deny: state.deny,
    };
    // Retain one shared attempt even if the writer throws or rejects.
    state.logging = Promise.resolve().then(() => accessLog.record(record)).catch(() => {
      // The disabled HTTP logger cannot report this; keep the process warning payload-free.
      process.emitWarning('The access log refused a record; the response will continue without retry.', {
        code: 'ASHAVERI_ACCESS_LOG_WRITE_FAILED',
      });
    });
    return state.logging;
  }

  app.addHook('onRequest', async (request, reply) => {
    states.set(request, {
      // Two readings, on purpose: the arrival the line reports and the base the duration is measured
      // from. The first is this process's named source, so the stamp a retention bound ages is the same
      // clock that bound is drawn from; the second is the host's, and reaches nothing but `dur`.
      arrivedAt: stampMillis(),
      startedAt: Date.now(),
      rid: randomUUID(),
      credential: null,
      tag: null,
      auth: null,
      scope: null,
      nonce: null,
      receiptId: null,
      deny: null,
      end: 'served',
      residentBytes: 0,
      reservesReceipt: false,
    });
    // Hijacked replies bypass onSend, so close and finish join the shared append. The same two events end a
    // request's hold on this process, on both figures it was charged to, and the release goes first: a writer
    // that throws or rejects has to leave this process's arithmetic settled, and the line it failed to write is
    // reported by the warning below.
    reply.raw.once('finish', () => {
      releaseRequestHolds(request);
      flush(request, reply).catch(() => undefined);
    });
    reply.raw.once('close', () => {
      // A response whose bytes never finished reached the caller no further than this line says. The reading is
      // taken here rather than in the route, because this listener was attached first and a cause set after it
      // would land on a line that has already been written. A route that ended the response itself says so where
      // it does it, and that mark is the one that survives.
      const state = stateOf(request);
      if (state !== undefined && state.end === 'served' && !reply.raw.writableEnded) {
        state.end = 'abandoned';
      }
      releaseRequestHolds(request);
      flush(request, reply).catch(() => undefined);
    });
  });

  // Await sends so handler resolution cannot restart the lifecycle while onSend awaits the append.
  app.addHook('onSend', async (request, reply) => {
    await flush(request, reply);
  });

  app.addHook('preHandler', async (request, reply) => {
    const state = stateOf(request);
    if (state === undefined) return;
    // Before any admission: a store opened on a path serves decisions from the file it
    // loaded at boot until this reloads it, and a bearer request must see a fresh file too.
    await access.reloadIfNeeded();
    try {
      const admitted = access.admit({
        method: request.method,
        url: request.url,
        headers: request.headers,
        body: request.body instanceof Buffer ? new Uint8Array(request.body.buffer, request.body.byteOffset, request.body.byteLength) : null,
        // The socket's own peer, and not `request.ip`: Fastify documents that value as derived from the
        // forwarding headers once an operator turns `trustProxy` on for some other reason, and a throttle
        // keyed on a header the caller writes is one the caller can point at somebody else's address or
        // reset on every request. So no header supplies an address here, in either spelling. The cost is
        // honest and stated in `docs/access-control.md`: behind a reverse proxy every peer address is the
        // proxy's, and this is not a per-client limit unless an operator puts a trusted proxy in front
        // and has it pass the real address on. Doing that takes a deliberate trust decision at this line,
        // which is where anyone reaching for `X-Forwarded-For` will find this paragraph.
        peerAddress: request.socket.remoteAddress,
      });
      // The durability guard, and the sixth check this pipeline makes. It sits behind all five of
      // `CredentialStore.admit` for the reason section 1 of `docs/access-control.md` states as a rule:
      // a check that reads the credential file answers only to a caller that proved a key, and a check
      // that reads nothing a caller wrote answers alike to everyone who got that far. This one reads the
      // retained set and the two configured numbers, so it names no credential, distinguishes no
      // credential id, and varies with nothing in the file. It sits ahead of every route body, and so
      // ahead of `backend.respond`, because what it declines is the issuance of a receipt rather than
      // the computation behind one: an inference already run is an inference paid for, and a completion
      // answered without a receipt is the recording obligation dropped rather than a capacity
      // preference. Only a route that issues one is read at all, which is what keeps verification,
      // receipts already filed, and handover serving while intake refuses.
      //
      // The store reports its retained set asynchronously, so the wait is here, and the claim above is
      // what makes the wait safe to take: a refusal below still leaves `cred` to the error's own field,
      // and `auth` and `scope` null, because what the refusal says did not happen is the issuing of a
      // receipt and not the verifying of a key.
      if (admitted.scope === 'complete') {
        // The claim goes in before the store is read, so every reading that starts after this line
        // sees this completion as a receipt the bound has to hold, including the two below. Reading
        // first and claiming after would let two completions both decide against a retained set that
        // neither had grown, which is the pair that leaves the store shedding a receipt its period
        // still covers; claiming first can only ever over-count, and only for as long as a completion
        // that filed is waiting to be told it need not be counted twice.
        claimIntakeReservation(request);
        // The suspension count travels with the window, because one sentence answers two different
        // deployments and an operator reading a shortfall needs to know whether the bound or an
        // instruction handed to the store is what grew the set beside it. A store handed no suspension
        // answers it without a walk, so the read costs nothing where there is nothing to report.
        let figures: IntakeGuardFigures | null;
        try {
          figures = intakeGuardRefusal(
            intakeGuard,
            await receipts.window(),
            await receipts.retainedBySuspension(),
            reservationsAheadOf(request),
          );
        } catch (err) {
          // A store that could not answer is a completion that files nothing, so its claim goes back
          // here rather than waiting for a response this hook never builds.
          releaseIntakeReservation(request);
          throw err;
        }
        if (figures !== null) {
          // Refused on capacity, so no receipt follows and the claim is spent on nothing: given back
          // before the answer goes out, which is the moment the next completion reads the figures.
          releaseIntakeReservation(request);
          throw new AccessError('RECEIPT_WINDOW_UNHOLDABLE', {
            detail: intakeGuardDetail(figures),
            credentialId: admitted.credentialId ?? undefined,
          });
        }
        // The deployment-wide bound, and the seventh check on a completion. It sits behind the guard for
        // the same arithmetic's reason: a token spent on a completion the store could not have kept is a
        // token spent on a receipt nothing was filed for, and this bound states what this process issues,
        // so it counts only what reaches it. One counter, keyed on the process rather than on a caller, so
        // it names no credential and varies with nothing in the file, which is what makes a place behind
        // the five lawful for it on the rule section 1 of `docs/access-control.md` states. It is ahead of
        // every route body, and so of `backend.respond`, because what it declines is the writing of a
        // receipt: past this line an inference is paid for and no bytes arrive for it.
        const taken = completionTokens.take(COMPLETION_BOUND_KEY, completionRate, completionMillis());
        if (!taken.allowed) {
          throw new AccessError('DEPLOYMENT_RATE_LIMITED', {
            detail: completionBoundDetail(completionRate, taken.retryAfterSeconds),
            retryAfterSeconds: taken.retryAfterSeconds,
            credentialId: admitted.credentialId ?? undefined,
          });
        }
      }
      state.credential = admitted.credentialId;
      // Held on the request the moment admission names the credential, so a mint and a read compare
      // the same value they were admitted with rather than looking one up again per request. A public
      // route names no credential, and no route that mints or reads a receipt is public, so null here
      // reaches only a body that asks for no tag.
      state.tag = admitted.credentialId === null ? null : receiptIds.tagFor(admitted.credentialId);
      state.auth = admitted.auth;
      state.scope = admitted.scope;
      state.nonce = admitted.nonce === null ? null : toBase64Url(admitted.nonce);
      state.receiptId = admitted.receiptId;
    } catch (err) {
      if (!(err instanceof AccessError)) throw err;
      // What this gateway decided, not what the caller was told. The two differ where a refusal is
      // collapsed and where one answer covers two limits: the reason belongs to the deployer, and the
      // answer stays uniform on purpose. This is the only place a refusal's code reaches a caller, and
      // nothing in the types stops `logCode` being sent instead, so this line's `err.code` is held by
      // `test/peer-throttle.test.ts` and the route matrix rather than by the compiler.
      state.deny = err.logCode;
      if (state.credential === null) state.credential = err.credentialId ?? null;
      const refusal = err.retryAfterSeconds === undefined ? reply : reply.header('retry-after', String(err.retryAfterSeconds));
      await refusal.code(err.status).send({ error: { message: err.message, type: 'authentication_error', code: err.code } });
      return;
    }
  });

  // The document this deployment publishes about its own keys, in one of the two shapes a deployment can be
  // in. With a journal beside its store, the history in that journal is the document's `keys[]`: every epoch
  // this deployment has signed under, the key it held then, and the instant it began accepting signatures
  // from that key, each row digesting the rows above it so a reader can check the history entry by entry.
  // Without one, the manifest carries the single key this process stands on and states no
  // window at all, which is what every deployment before the journal served and what a reader answers as
  // "this document declares no epochs" rather than as a key that has always been the key.
  //
  // A history is published only where a reader can weigh it. Two entries say something about a key that is
  // no longer in use, and an unsigned document saying that is a claim any observer between this process and
  // its clients could have written, so a journal naming more than one epoch behind an unsigned manifest stops
  // the run. One entry claims nothing beyond the key the document already carries and stays plain JSON.
  const journal = options.epochJournal;
  if (journal !== undefined) {
    const unsealed = unsealedHistoryRefusal(journal, deployment.manifestKey !== undefined);
    if (unsealed !== null) throw new EpochJournalError(unsealed);
  }
  const manifest: ManifestJson = {
    v: 1,
    iss: deployment.issuer,
    ins: deployment.instance,
    epk: deployment.epk,
    keys:
      journal === undefined
        ? [{ kid: toHex(deployment.key.kid), alg: 'Ed25519', publicKey: toBase64Url(deployment.key.publicKey) }]
        : journaledKeys(journal.entries),
    models: deployment.models.map((model) => ({ id: model.id, wts: toHex(model.wts) })),
    meas: { tee: deployment.tee, m: toHex(deployment.measurement) },
  };

  /**
   * The anchor of one issuance, read out of the cache its deployment wired.
   *
   * A gateway wired with no reader answers the `no-cache` arm, which is `notTakenInAnchor` and nothing
   * else, so an unwired deployment signs the anchor of a collector that took nothing in and consults no
   * cache. A reader is awaited because a cache a deployment wires sits on disk, and it is caught because a
   * cache that fails is a fact about the cache and not about the response: the completion is served, the
   * receipt is signed, and both slots state the failed read rather than carrying a word of it into a
   * document a reviewer cites. The message goes to the log beside the request that met it, which is where
   * a stack belongs.
   */
  async function anchorForEvidence(evidence: AttestationBundle): Promise<CollateralValidityAnchor> {
    if (appraisal === undefined) return anchorFrom({ state: 'no-cache' });
    try {
      return anchorFrom(await appraisal(evidence));
    } catch (err) {
      app.log.error({ err }, 'the wired appraisal reader failed, and the anchor states the failed read');
      return readFailedAnchor();
    }
  }

  async function issue(args: {
    id: string;
    /** The completion this receipt is filed for, so the filing can hand back the claim that stood for it. */
    request: FastifyRequest;
    identity: PayloadIdentity;
    responseHash: Uint8Array;
    framing: FramedItemStamps;
    modelId: string;
    weights: Uint8Array;
    evidence: AttestationBundle;
    usage: CompletionUsage;
    marking: Marking;
  }): Promise<void> {
    const iat = stamp();
    // The instant this payload states bounds every item stamp it carries. Each frame passed before this
    // reading was taken, so under a source that does not step back the bound holds of itself; a source
    // that does can read this instant below the stamps the list already carries, because the clamp keeping
    // the list in its own order is a floor and not a ceiling. `boundStampsAt` reconciles the two at the
    // one place the payload's instant exists.
    const framing = boundStampsAt(args.framing, iat);
    // One version, and every member it names is filled from what this issuance actually holds. `mk` is
    // required, so the answer to "was this response marked?" is a value in a signed document rather than
    // the absence of one. `sd` is the source `iat` was read from, which every process has, and `cva` is
    // what became of the appraisal context of the evidence this payload digests: on a deployment that
    // wired no reader it is the two absences of a collector that took nothing in, and on one that wired a
    // cache it is the digests a scheduled appraisal observed, or the absence that appraisal's own instants
    // state. Both members are answered beside the payload rather than by a policy field beside this
    // gateway, because what a receipt states is not the same as what a reader agrees to accept. A verifier
    // weighing the anchor is the one that refuses `not-taken-in`, and that refusal is not this document's
    // to write.
    //
    // `itm` is the member with a demand this gateway cannot always meet: it is required and it is never
    // empty, because a run of nothing states nothing and `readItemStamps` refuses one on bytes that are
    // otherwise well-formed. `ResponseItemFramer` answers `framed: false` for a response that said nothing
    // in any `data:` frame, and there is no shorter document left to fall back to: a receipt over those
    // bytes would have to be a document this package's own reader rejects. So the issuance stops there,
    // which is the second ending `gateway/src/item-stamps.ts` states for a response whose items this
    // gateway cannot state, and it says it by destroying the body rather than terminating it. The destroy
    // takes the response head with it: measured on a loopback socket, the client's read returns nothing at
    // all, so no id reaches anyone and the completion is simply not served. Minting one records nothing,
    // because only issuance writes a document. One version says everything, so it says nothing about a
    // response that has nothing to be said, and the whole cost of that is one completion per stream that
    // framed no item.
    if (!framing.framed) {
      throw new Error(`no item list to attest: ${framing.why}`);
    }
    // Read after that refusal rather than before it: a response this gateway can state nothing about earns
    // no read of anything else, so an unframed stream never touches a deployment's cache.
    const cva = await anchorForEvidence(args.evidence);
    const payload: ReceiptPayload = {
      ...args.identity,
      iss: deployment.issuer,
      ins: deployment.instance,
      iat,
      res: args.responseHash,
      mdl: args.modelId,
      wts: args.weights,
      meas: { tee: deployment.tee, m: deployment.measurement },
      att: { d: sha256(args.evidence.document), ts: args.evidence.timestamp, url: args.evidence.url },
      epk: deployment.epk,
      tok: meteringOf(args.usage),
      mk: args.marking,
      sd: stampDisclosureOf(time),
      cva,
      itm: framing.stamps,
    };
    // How long this stays fetchable is the store's decision, so the gateway hands over the
    // timestamp the decision is made from rather than making it here.
    await receipts.put(args.id, issueReceipt(payload, deployment.key), iat);
    // The receipt is in the set the guard reads from here, so the claim that stood for it is spent:
    // held any longer it would bill this one completion to the bound twice.
    releaseIntakeReservation(args.request);
  }

  // The document, in whichever of the two shapes this deployment is able to produce.
  //
  // Sealing is not a mode a process can guess its way into: it happens when an operator handed this
  // deployment a key for the purpose, and the bytes served are then a COSE_Sign1 around exactly the
  // JSON written below, so what a client verifies is what it reads rather than a rendering of it. With
  // no such key the route serves the plain document, which is not a failure and is not
  // secret: an unsigned manifest is the state a real deployment can be in, and a client that cannot
  // authenticate one says so out loud instead of quietly believing it.
  //
  // Turning this on is a compatibility event and the operator's decision: a client that predates sealed
  // manifests reads the CBOR as a manifest that will not parse and refuses the deployment rather than
  // misreading it, which is the same contract a receipt version the reader does not know already holds.
  const manifestBytes = new TextEncoder().encode(JSON.stringify(manifest));
  const sealedManifest =
    deployment.manifestKey === undefined ? null : sealDeploymentManifest(manifestBytes, deployment.manifestKey);

  app.get('/v1/deployment-manifest', async (_request, reply) => {
    if (sealedManifest === null) return manifest;
    await reply.header('content-type', 'application/cose').send(Buffer.from(sealedManifest));
  });

  // The bytes a receipt's `wts` names, addressable by that digest. The manifest is read once at start-up
  // and the one reading is held on the deployment, so a request never touches the file: what this route
  // serves is what every receipt of the run states, even after the file on disk changes. The body is the
  // file's own bytes rather than a rendering of the parsed document, because the client's check is that
  // sha256(body) equals the path digest its receipt carries. A digest this deployment does not hold and a
  // deployment that holds none answer alike, so a caller learns only that these bytes are not here.
  app.get('/v1/weights/:digest', async (request, reply) => {
    const digest = (request.params as { digest: string }).digest;
    if (!WEIGHTS_DIGEST_HEX.test(digest)) {
      await reply.code(400).send({
        error: { message: 'digest must be 64 lowercase hex characters', type: 'invalid_request_error' },
      });
      return;
    }
    const weightsManifest = deployment.weightsManifest;
    if (weightsManifest === undefined || toHex(weightsManifest.digest) !== digest) {
      await reply.code(404).send({ error: { message: `no weights manifest for digest ${digest}`, type: 'not_found' } });
      return;
    }
    await reply.header('content-type', 'application/json').send(Buffer.from(weightsManifest.bytes));
  });

  app.get('/v1/attestation', async (request, reply) => {
    const query = request.query as { report_data?: string };
    let reportData: Uint8Array | null = null;
    if (query.report_data !== undefined) {
      if (!REPORT_DATA_HEX.test(query.report_data)) {
        await reply
          .code(400)
          .send({ error: { message: 'report_data must be 64 hex characters', type: 'invalid_request_error' } });
        return;
      }
      reportData = fromHex(query.report_data);
    }
    const bundle = await deployment.attestation(reportData);
    await reply.header('content-type', 'application/octet-stream').send(Buffer.from(bundle.document));
  });

  // The device leg has no standing answer to fall back on: an accelerator document is
  // only worth fetching if it names the challenge of the receipt being checked.
  app.get('/v1/attestation/gpu', async (request, reply) => {
    if (deployment.deviceAttestation === undefined) {
      await reply.code(404).send({ error: { message: 'this deployment makes no device claim', type: 'not_found' } });
      return;
    }
    const query = request.query as { report_data?: string };
    if (query.report_data === undefined || !REPORT_DATA_HEX.test(query.report_data)) {
      await reply.code(400).send({
        error: { message: 'report_data must be 64 hex characters', type: 'invalid_request_error' },
      });
      return;
    }
    const device = await deployment.deviceAttestation(fromHex(query.report_data));
    await reply.header('content-type', 'application/octet-stream').send(Buffer.from(device.document));
  });

  app.get('/v1/receipts/:id', async (request, reply) => {
    const id = (request.params as { id: string }).id;
    // The tag is checked before the store is asked, and a mismatch is answered exactly as an absent
    // record is: this route discloses nothing about whether the bytes exist for another tenant. The
    // id this caller presented still goes into the message, unchanged, because a refusal that quotes
    // a different text would itself be a signal.
    const tag = stateOf(request)?.tag;
    const bytes = typeof tag !== 'string' || !receiptIds.carries(id, tag) ? null : await receipts.get(id);
    if (bytes === null) {
      await reply.code(404).send({ error: { message: `no receipt for id ${id}`, type: 'not_found' } });
      return;
    }
    await reply.header('content-type', 'application/cbor').send(Buffer.from(bytes));
  });

  app.post('/v1/chat/completions', async (request, reply) => {
    if (!(request.body instanceof Buffer)) {
      await reply.code(400).send({ error: { message: 'request body must be application/json', type: 'invalid_request_error' } });
      return;
    }
    const raw = request.body;
    // Read off the bytes the client sent, and read shallowly: which model this request is for and whether
    // it asks for a stream are the only two things this route weighs, and a body whose bulk is one inline
    // file is not worth a string of itself and a graph of it held until the completion is over. The
    // grammar is still settled here, in full, so a shape this gateway has always refused is refused before
    // an inference is paid for, whichever backend the deployment runs.
    let head;
    try {
      head = readChatCompletionHead(raw);
    } catch (err) {
      const message = err instanceof RequestError ? err.message : 'request body is not valid JSON';
      await reply.code(400).send({ error: { message, type: 'invalid_request_error' } });
      return;
    }
    const declared = deployment.models.find((model) => model.id === head.model);
    if (declared === undefined) {
      await reply.code(400).send({
        error: { message: asOneLine(`model '${head.model}' is not served by this deployment`), type: 'invalid_request_error' },
      });
      return;
    }
    let nonce: Uint8Array;
    const rawNonceHeader = request.headers['x-ashaveri-nonce'];
    const nonceHeader = Array.isArray(rawNonceHeader) ? rawNonceHeader[0] : rawNonceHeader;
    if (nonceHeader !== undefined) {
      try {
        nonce = fromBase64Url(nonceHeader);
      } catch {
        await reply.code(400).send({ error: { message: 'x-ashaveri-nonce is not valid base64url', type: 'invalid_request_error' } });
        return;
      }
      if (nonce.length !== NONCE_BYTES) {
        await reply.code(400).send({ error: { message: `x-ashaveri-nonce must be ${NONCE_BYTES} bytes`, type: 'invalid_request_error' } });
        return;
      }
    } else {
      nonce = randomNonce();
    }

    // The id each arm below mints is this credential's tag plus fresh randomness. Read once, before
    // the upstream is called: a completion whose receipt cannot be addressed is not worth an
    // inference call, and a mint without a tag would be addressed by a prefix no credential computes,
    // so its receipt would be unreadable by everyone including its owner.
    const receiptTag = stateOf(request)?.tag;
    if (typeof receiptTag !== 'string') {
      await reply.code(500).send({
        error: {
          message: 'this request was admitted without a credential, so its receipt could not be addressed',
          type: 'server_error',
        },
      });
      return;
    }

    // One handle for the upstream leg, closed by the same event the access line reads its cause from: an
    // inference nobody is reading is still being paid for until this fires.
    const upstreamLeg = new AbortController();
    reply.raw.once('close', () => {
      upstreamLeg.abort();
    });

    let response: BackendResponse;
    try {
      response = await beforeUpstreamTimeout(
        () => backend.respond(raw, requestForBackend(raw, head), upstreamLeg.signal),
        upstreamConnectTimeoutMs,
        'connect',
        () => {
          upstreamLeg.abort();
        },
      );
    } catch (err) {
      if (err instanceof UpstreamTimeoutError) {
        markUpstreamTimeout(request);
        await sendUpstreamTimeout(reply, err);
        return;
      }
      await upstreamError(reply, `inference upstream failed: ${errorMessage(err)}`);
      return;
    }

    // A timeout or caller abort can end the route before it awaits usage, and the backend contract lets
    // that promise reject when the upstream body fails. Mark it handled without taking the later await away.
    response.usage.catch(() => undefined);

    // The payload's own members are minted here, before the upstream is called, so the value the platform is
    // asked to seal is read out of the document this issuance signs instead of agreeing with it by accident,
    // and the evidence arrives while the model generates rather than after it.
    const identity = mintIdentity(nonce, raw);
    const evidencePromise = deployment.attestation(reportDataFor(identity));
    evidencePromise.catch(() => undefined);
    const failed = response.status >= 400;

    // The one question that decides which of the two arms below runs is `isEventStream`'s, and this route
    // asks it of the shipped reader rather than of a literal, because the same predicate is what tells
    // the item framing whether it is walking frames or holding one whole body. Two spellings of the test
    // would let a body be forwarded as a stream and attested as a single item, or the other way round,
    // and both readings would be internally consistent.
    if (failed || !isEventStream(response.contentType)) {
      // A buffered body can be hashed and signed before a single byte reaches
      // the client, so an unreceipted response is never observable.
      let body: Buffer;
      try {
        body = await collect(
          boundedUpstreamChunks(
            response.chunks,
            upstreamFirstByteTimeoutMs,
            upstreamIdleTimeoutMs,
            () => {
            upstreamLeg.abort();
          },
          ),
          failed ? 'upstream-failure' : 'completion',
        );
      } catch (err) {
        if (err instanceof UpstreamTimeoutError) {
          markUpstreamTimeout(request);
          await sendUpstreamTimeout(reply, err);
          return;
        }
        // The one answer this route refuses without signing it, and it is refused by this process rather than
        // by the inference server: the bound is `MAX_BUFFERED_BODY`, so what comes back carries the code a
        // caller can branch on and the number that moved. The match is on that code and not on the class it
        // belongs to, because every refusal this gateway raises belongs to that class, the credential checks'
        // own among them: an error raised while collecting that was not this bound would answer the caller
        // with the status of a check that never ran on this request. The credential-file refusals are the
        // 500s no request receives; `UPSTREAM_TIMEOUT` is a request-answered 504 handled above. Anything else
        // this loop raised is still the upstream's own failure and keeps the untyped fault it has always been
        // answered with.
        if (err instanceof AccessError && err.code === 'RESPONSE_TOO_LARGE') {
          await reply
            .code(err.status)
            .send({ error: { message: err.message, type: 'upstream_error', code: err.code } });
          return;
        }
        await upstreamError(reply, errorMessage(err));
        return;
      }
      const buffered = reply.header('content-type', response.contentType);
      if (failed) {
        await buffered.status(response.status).send(body);
        return;
      }
      let usage: CompletionUsage;
      try {
        usage = await response.usage;
      } catch (err) {
        await upstreamError(reply, errorMessage(err));
        return;
      }
      if (usage.model.length > 0 && usage.model !== declared.id) {
        await upstreamError(reply, `inference upstream served '${usage.model}' instead of '${declared.id}'`);
        return;
      }
      const receiptId = receiptIds.mint(receiptTag);
      // One body, one hash, one write: the marking member is inside the bytes before they are
      // digested, so there is no route by which a receipt is issued over a response that was never
      // marked, and none by which a client is sent bytes other than the ones it is vouched for.
      const marked =
        markingScheme === 'none'
          ? null
          : markBufferedBody(body, stamp());
      if (marked !== null && !marked.marked) {
        // The flag asked for a mark and this response's shape cannot carry one, which is a fact a
        // caller has to be told. Serving the body unmarked and signing `sch: none` would be true of
        // the bytes and false to the deployment's own configuration, and the reader who could act on
        // the difference is this one.
        await upstreamError(reply, marked.why);
        return;
      }
      const sent = marked === null ? body : Buffer.from(marked.body);
      // Framed out of the bytes about to be handed over, after the mark went in and before anything is
      // signed, which is the same span `res` digests and the same span `mk.d` cuts a region out of.
      const framing = stampedBufferedItem(stamp, response.contentType, sent);
      await issue({
        id: receiptId,
        request,
        identity,
        responseHash: sha256(sent),
        framing,
        modelId: declared.id,
        weights: declared.wts,
        evidence: await evidencePromise,
        usage,
        marking: marked === null ? unmarked() : marked.marking,
      });
      await buffered.header('x-ashaveri-receipt-id', receiptId).send(sent);
      return;
    }

    const iterator = boundedUpstreamChunks(
      response.chunks,
      upstreamFirstByteTimeoutMs,
      upstreamIdleTimeoutMs,
      () => {
            upstreamLeg.abort();
          },
    )[Symbol.asyncIterator]();
    const early: Buffer[] = [];
    // Delay headers so a silent upstream gets a named refusal rather than an empty receipted 200.
    try {
      while (early.length === 0) {
        const next = await iterator.next();
        if (next.done) {
          break;
        }
        early.push(Buffer.from(next.value));
      }
    } catch (err) {
      if (err instanceof UpstreamTimeoutError) {
        markUpstreamTimeout(request);
        await sendUpstreamTimeout(reply, err);
        return;
      }
      await upstreamError(reply, errorMessage(err));
      return;
    }
    if (early.length === 0) {
      await upstreamError(reply, 'inference upstream produced an empty response body');
      return;
    }
    const id = receiptIds.mint(receiptTag);
    const hasher = createHash('sha256');
    // Receipt hashes and item stamps must cover the marked outgoing sequence.
    const items = new StreamedItemStamps(stamp);
    // Mark placement and completion gating have different boundaries.
    const tail = markingScheme === 'none' ? null : new AsyncMarkedStreamTail();
    const completion = new StreamCompletionGate();

    // Raw SSE avoids unreliable delivery through Fastify's generator-backed streams.
    const res = reply.hijack().raw;
    res.writeHead(response.status, {
      'content-type': response.contentType,
      'x-ashaveri-receipt-id': id,
      'cache-control': 'no-cache',
      // A stream this gateway declined to copy is a stream whose token figures were never asked for, and its
      // receipt says so itself: the pair it signs is two nulls, not two numbers nobody measured. This header is
      // the same statement made where a signed document cannot make it, before the body ends and while the
      // caller still has nothing to verify. What it cannot say is whether figures arrived, because the headers
      // are written before the body does.
      ...(response.meteringDeclined === true ? { 'x-ashaveri-metering': 'declined' } : {}),
    });
    // A property keeps callback state visible to the write loop's narrowing.
    const client = { aborted: false };
    const disposeCompletion = async (): Promise<void> => {
      const results = await Promise.allSettled([tail?.dispose(), completion.dispose()]);
      if (results.some((result) => result.status === 'rejected')) {
        markDestroyed(request);
        res.destroy(new Error('Temporary response storage cleanup failed'));
      }
    };
    res.once('close', () => {
      client.aborted = true;
      disposeCompletion().catch(() => undefined);
    });

    // Both ordinary writes and the released terminal tail keep the socket's backpressure.
    const send = async (chunk: Uint8Array): Promise<void> => {
      if (chunk.length === 0 || client.aborted) return;
      if (res.write(chunk)) {
        return;
      }
      await new Promise<void>((resolve) => {
        const done = (): void => {
          res.off('drain', done);
          res.off('close', done);
          resolve();
        };
        res.once('drain', done);
        res.once('close', done);
      });
    };

    // Account for gated bytes before issuance without releasing their completion signal.
    const write = async (chunk: Uint8Array): Promise<void> => {
      hasher.update(chunk);
      items.written(chunk);
      await completion.write(chunk, send);
    };

    // Mark placement must precede hashing and completion gating.
    const forward = async (chunk: Uint8Array): Promise<void> => {
      if (tail === null) {
        await write(chunk);
        return;
      }
      await tail.write(chunk, write);
    };

    let upstreamDone = false;
    try {
      for (const chunk of early) {
        await forward(chunk);
      }
      while (!client.aborted) {
        const next = await iterator.next();
        if (next.done === true) {
          upstreamDone = true;
          break;
        }
        await forward(next.value);
      }
      if (client.aborted) {
        return;
      }
      const usage = await response.usage;
      if (usage.model.length > 0 && usage.model !== declared.id) {
        markDestroyed(request);
        res.destroy(new Error(`inference upstream served '${usage.model}' instead of '${declared.id}'`));
        return;
      }
      // The mark must pass through the same hash and framing path.
      let marking = unmarked();
      if (tail !== null) {
        const mark = markingFrame(declared.id, stamp());
        await tail.finishing(mark.frame, write);
        marking = mark.marking;
      }
      if (res.destroyed) return;
      // Sign the whole prepared sequence before its completion signal is observable.
      await issue({
        id,
        request,
        identity,
        responseHash: new Uint8Array(hasher.digest()),
        // Read after every outgoing frame is prepared, including the mark and terminal tail.
        framing: items.answer(),
        modelId: declared.id,
        weights: declared.wts,
        evidence: await evidencePromise,
        usage,
        marking,
      });
      await flush(request, reply);
      await completion.finishing(send);
    } catch (error) {
      if (error instanceof UpstreamTimeoutError) {
        markUpstreamTimeout(request);
        markDestroyed(request);
        if (!res.writableEnded && !res.destroyed) {
          res.write(upstreamTimeoutEvent(error));
          res.end();
        }
        return;
      }
      markDestroyed(request);
      res.destroy(error instanceof Error ? error : new Error(errorMessage(error)));
    } finally {
      await disposeCompletion();
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
      if (!upstreamDone) {
        try {
          await iterator.return(undefined);
        } catch {
          // Upstream cleanup must not replace the response failure.
        }
      }
    }
  });

  // Assigned rather than decorated, so the method's type lives on GatewayInstance and nowhere in
  // Fastify's own interface.
  return Object.assign(app, {
    scopeCheckedRoutes: (): string[] => [...checkedPaths].sort(),
    residentBodyBytes: (): number => residentBodies.residentBytes,
    intakeReservations: (): number => intakeReservations,
  });
}
