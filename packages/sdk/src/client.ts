import {
  ResponseItemWalk,
  hashRequest,
  randomNonce,
  stripTrailingSlashes,
  type VerifiedReceipt,
} from '@ashaveri/receipt';
import { authorizedFetch, type AshaveriCredential } from './auth.js';
import { toBase64Url } from './b64.js';
import { GatewaySession, type VerifiedCompletion } from './gateway.js';
import type { ManifestAuthentication } from './manifest-auth.js';
import { SdkError } from './errors.js';
import type { VerifiedEvidence } from './evidence.js';
import type { AshaveriPolicy } from './policy.js';

export type VerifyMode = 'off' | 'receipt' | 'strict';

/** What one completion check yields; both fields are null when verification is off. */
export interface VerificationOutcome {
  readonly receipt: VerifiedReceipt | null;
  readonly attestation: VerifiedEvidence | null;
}

/**
 * What one streamed response may carry before this client refuses it.
 *
 * Both halves are required, because a streamed body arrives with no length the client is told in advance
 * and a bound nobody stated is no bound at all. The client that states the number is the one that refuses
 * on it, so the pair is declared when the client is built rather than per call, where one forgotten argument
 * would put an uncapped response back on the table.
 */
export interface StreamLimits {
  /** The most bytes of body one streamed completion may carry, counted as each read arrives. */
  readonly maxBytes: number;
  /** The most `data:` frames, and so the most chunks, one streamed completion may yield. */
  readonly maxEvents: number;
}

export interface AshaveriClientOptions {
  /** Gateway base URL without a trailing slash, e.g. http://127.0.0.1:7173/v1 */
  readonly baseUrl: string;
  /** Verification level. Default: 'receipt'. 'strict' requires a policy. */
  readonly verify?: VerifyMode;
  readonly policy?: AshaveriPolicy;
  readonly fetch?: typeof fetch;
  /**
   * The bound every streamed completion from this client is read under. Required, with no default: an SDK
   * that streamed uncapped by accident is the defect this closes. A value that is not a positive whole
   * number is refused here rather than reaching a stream.
   */
  readonly streamLimits: StreamLimits;
  /**
   * Proof-of-possession or bearer credential. Every route a signerd gateway serves refuses a request
   * that names no credential, so omitting this only works against a server that asks for nothing.
   */
  readonly credential?: AshaveriCredential;
  /** Wall clock in milliseconds since the epoch; defaults to Date.now. */
  readonly nowMillis?: () => number;
}

export interface ChatCompletionMessageParam {
  readonly role: string;
  readonly content: string;
}

export interface ChatCompletionParams {
  readonly model?: string;
  readonly messages: readonly ChatCompletionMessageParam[];
  readonly stream?: boolean;
  readonly [key: string]: unknown;
}

export interface ChatCompletionChoice {
  readonly index: number;
  readonly message: { readonly role: string; readonly content: string };
  readonly finish_reason: string | null;
}

export interface ChatCompletionUsage {
  readonly prompt_tokens: number;
  readonly completion_tokens: number;
  readonly total_tokens: number;
}

export interface ChatCompletion {
  readonly id: string;
  readonly object: string;
  readonly created: number;
  readonly model: string;
  readonly choices: readonly ChatCompletionChoice[];
  readonly usage?: ChatCompletionUsage;
}

export interface ChatCompletionChunkChoice {
  readonly index: number;
  readonly delta: Readonly<Record<string, unknown>>;
  readonly finish_reason: string | null;
}

export interface ChatCompletionChunk {
  readonly id: string;
  readonly object: string;
  readonly created: number;
  readonly model: string;
  readonly choices: readonly ChatCompletionChunkChoice[];
}

export interface CompletionResult extends VerificationOutcome {
  readonly completion: ChatCompletion;
}

/**
 * One streamed completion, read under the bounds the client was built with.
 *
 * `receipt` and `attestation` settle to what the bytes support once the body ends, and to null when the
 * caller ends it first. A refusal of the framing, of the bounds or of the verification rejects the iterator
 * and both promises with the same error, so no caller is left holding an unsettled promise over a response
 * this client already refused.
 */
export interface ChunkStream extends AsyncIterable<ChatCompletionChunk> {
  readonly receipt: Promise<VerifiedReceipt | null>;
  /** The verified evidence in strict mode and nothing otherwise, or the verification failure. */
  readonly attestation: Promise<VerifiedEvidence | null>;
  /** Cancels unfinished input; verification settles to null unless it already completed or failed. */
  readonly cancel: () => Promise<void>;
}

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

async function readAll(body: ReadableStream<Uint8Array> | null): Promise<Uint8Array> {
  if (body === null) {
    return new Uint8Array(0);
  }
  const reader = body.getReader();
  const parts: Uint8Array[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    parts.push(value);
  }
  return concatBytes(parts);
}

function parseCompletion(bytes: Uint8Array): ChatCompletion {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new SdkError('GATEWAY_ERROR', 'response body is not valid JSON');
  }
  if (
    typeof value !== 'object' ||
    value === null ||
    typeof (value as Record<string, unknown>)['id'] !== 'string' ||
    !Array.isArray((value as Record<string, unknown>)['choices'])
  ) {
    throw new SdkError('GATEWAY_ERROR', 'response body is not a chat completion');
  }
  return value as ChatCompletion;
}

function parseChunk(value: unknown): ChatCompletionChunk {
  if (
    typeof value !== 'object' ||
    value === null ||
    typeof (value as Record<string, unknown>)['id'] !== 'string' ||
    !Array.isArray((value as Record<string, unknown>)['choices'])
  ) {
    throw new SdkError('GATEWAY_ERROR', 'stream chunk is not a chat completion chunk');
  }
  return value as ChatCompletionChunk;
}

/**
 * The one `data:` frame of a stream, read into a chunk.
 *
 * The framing space and the sentinel are already gone by the time this is called: the text handed over is
 * what `@ashaveri/receipt`'s walk framed as an item of the response, which is the same thing the receipt's
 * `itm` digests, so what a caller prints here is what their receipt will attest.
 */
function parseFrame(data: string): ChatCompletionChunk {
  let value: unknown;
  try {
    value = JSON.parse(data);
  } catch {
    throw new SdkError('GATEWAY_ERROR', 'stream data line is not valid JSON');
  }
  if (typeof value === 'object' && value !== null && 'error' in value) {
    const error = (value as { error?: unknown }).error;
    if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'UPSTREAM_TIMEOUT') {
      const message = 'message' in error && typeof error.message === 'string' ? error.message : 'upstream timeout';
      throw new SdkError('UPSTREAM_TIMEOUT', message);
    }
  }
  return parseChunk(value);
}

/**
 * One bound of `StreamLimits`, refused at the client that was handed it rather than at a stream.
 *
 * A bound that is not a positive whole number states nothing: `bytes > NaN` is false forever, so a client
 * that accepted one would stream uncapped while reading as capped. Refusing it where it is named is what
 * keeps the type's promise in the running program.
 */
function statedLimit(name: 'maxBytes' | 'maxEvents', value: number): number {
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(
      `streamLimits.${name} must be a positive whole number, and ${String(value)} is not one: this client ` +
        'is the component that refuses a stream past its bound, so the bound has to be stated here',
    );
  }
  return value;
}

function checkedStreamLimits(limits: StreamLimits | undefined): StreamLimits {
  if (limits === undefined) {
    throw new TypeError(
      "AshaveriClient requires streamLimits: { maxBytes, maxEvents }, because a streamed response arrives " +
        'with no length this client is told in advance and a bound nobody stated is no bound at all',
    );
  }
  return { maxBytes: statedLimit('maxBytes', limits.maxBytes), maxEvents: statedLimit('maxEvents', limits.maxEvents) };
}

/** The refusal of a response that carried more than this client's stated bound allows. */
function limitRefusal(name: 'maxBytes' | 'maxEvents', bound: number, seen: number, unit: string): SdkError {
  return new SdkError(
    'STREAM_LIMIT_EXCEEDED',
    `a streamed response carried ${seen} ${unit} past this client's streamLimits.${name} bound of ${bound}`,
  );
}

export class AshaveriClient {
  private readonly mode: VerifyMode;
  private readonly maxBytes: number;
  private readonly maxEvents: number;
  private readonly session: GatewaySession;
  private readonly fetchImpl: typeof fetch;
  private readonly nowMillis?: () => number;
  readonly chat: {
    readonly completions: {
      readonly create: (params: ChatCompletionParams) => Promise<CompletionResult>;
      readonly stream: (params: ChatCompletionParams) => Promise<ChunkStream>;
    };
  };

  constructor(options: AshaveriClientOptions) {
    const baseUrl = stripTrailingSlashes(options.baseUrl);
    const limits = checkedStreamLimits(options.streamLimits);
    this.maxBytes = limits.maxBytes;
    this.maxEvents = limits.maxEvents;
    this.mode = options.verify ?? 'receipt';
    if (this.mode === 'strict' && options.policy === undefined) {
      throw new SdkError('NO_POLICY', "verify: 'strict' requires a policy pinning keys and measurements");
    }
    this.nowMillis = options.nowMillis;
    const transport = options.fetch ?? globalThis.fetch;
    this.fetchImpl = authorizedFetch(options.credential, transport, { nowMillis: this.nowMillis });
    this.session = new GatewaySession(baseUrl, { fetchImpl: this.fetchImpl, policy: options.policy });
    this.chat = {
      completions: {
        create: (params) => this.create(params),
        stream: (params) => this.stream(params),
      },
    };
  }

  private async post(body: string, nonce: Uint8Array | null, signal: AbortSignal | null): Promise<Response> {
    // In off mode this client asks for no verification and adds no nonce header of its own here.
    // That is not a claim about the wire. A proof-of-possession request is signed by
    // authorizedFetch (see auth.ts) and the signature covers a nonce, so that wrapper takes the
    // nonce from this method when it sent one and mints a fresh one when it did not. What off
    // declines is the client's own nonce and the receipt check, not the header a signed request
    // has to carry.
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (nonce !== null) {
      headers['x-ashaveri-nonce'] = toBase64Url(nonce);
    }
    let response: Response;
    try {
      response = await this.fetchImpl(`${this.session.baseUrl}/chat/completions`, {
        method: 'POST',
        headers,
        body,
        ...(signal === null ? {} : { signal }),
      });
    } catch (err) {
      throw new SdkError('GATEWAY_ERROR', `request to the gateway failed: ${(err as Error).message}`);
    }
    if (!response.ok) {
      const text = await response.text();
      let refused: unknown;
      try {
        refused = JSON.parse(text) as unknown;
      } catch {
        refused = undefined;
      }
      if (typeof refused === 'object' && refused !== null && 'error' in refused) {
        const error = (refused as { error?: unknown }).error;
        if (typeof error === 'object' && error !== null && 'code' in error && error.code === 'UPSTREAM_TIMEOUT') {
          const message = 'message' in error && typeof error.message === 'string' ? error.message : text;
          throw new SdkError('UPSTREAM_TIMEOUT', message);
        }
      }
      throw new SdkError('GATEWAY_ERROR', `gateway returned status ${response.status}: ${text}`);
    }
    return response;
  }

  private async verify(
    receiptId: string,
    nonce: Uint8Array,
    requestHash: Uint8Array,
    responseHash: Uint8Array,
    responseBytes: Uint8Array,
  ): Promise<VerifiedCompletion> {
    const receiptBytes = await this.session.receiptBytes(receiptId);
    return this.session.verifyCompletion({
      receiptBytes,
      nonce,
      requestHash,
      responseHash,
      responseBytes,
      verifyEvidence: this.mode === 'strict',
      nowMillis: this.nowMillis?.(),
    });
  }

  /**
   * What this client's gateway session concluded about the deployment manifest: whether a seal was
   * served, whether it authenticated, and the sentence naming the reason when it did not.
   *
   * Reachable on purpose. A completion result says which receipt verified and, in strict mode, which
   * evidence held, and none of that is a claim that the manifest supplying the declared keys was
   * itself the deployment's. A caller that never asks gets the same numbers it always got, which is
   * what a policy that designates no manifest key deserves; a caller that wants to know what its verdict
   * rests on has one question to ask.
   */
  manifestAuthentication(): Promise<ManifestAuthentication> {
    return this.session.manifestAuthentication();
  }

  async create(params: ChatCompletionParams): Promise<CompletionResult> {
    if (params.stream === true) {
      throw new TypeError('use chat.completions.stream() for streaming requests');
    }
    const body = JSON.stringify(params);
    const nonce = this.mode === 'off' ? null : randomNonce();
    const response = await this.post(body, nonce, null);
    const receiptId = response.headers.get('x-ashaveri-receipt-id');
    const bytes = await readAll(response.body);
    const completion = parseCompletion(bytes);
    // Asking for no nonce is the same request as asking for no verification, so the
    // absence of one is what mode off means here.
    if (nonce === null) {
      return { completion, receipt: null, attestation: null };
    }
    if (receiptId === null) {
      if (this.mode === 'strict') {
        throw new SdkError('NOT_RECEIPTED', 'the gateway did not provide a receipt for the response');
      }
      return { completion, receipt: null, attestation: null };
    }
    const { receipt, attestation } = await this.verify(
      receiptId,
      nonce,
      hashRequest(utf8(body)),
      hashRequest(bytes),
      bytes,
    );
    return { completion, receipt, attestation };
  }

  async stream(params: ChatCompletionParams): Promise<ChunkStream> {
    const body = JSON.stringify({ ...params, stream: true });
    const nonce = this.mode === 'off' ? null : randomNonce();
    const controller = new AbortController();
    const response = await this.post(body, nonce, controller.signal);
    if (response.body === null) {
      throw new SdkError('GATEWAY_ERROR', 'streaming response has no body');
    }
    const stream: ReadableStream<Uint8Array> = response.body;
    const receiptId = response.headers.get('x-ashaveri-receipt-id');
    const requestHash = hashRequest(utf8(body));
    const parts: Uint8Array[] = [];
    const decoder = new TextDecoder();
    /** The text of the frames one `feed` closed, read into chunks by the iterator and then dropped. */
    const frames: string[] = [];
    let bytesRead = 0;
    let framesRead = 0;
    const maxBytes = this.maxBytes;
    const maxEvents = this.maxEvents;
    /** Set once a bound is passed, and thrown by the iterator after the frames within the bound went out. */
    let breach: SdkError | null = null;
    // One framing rule for both sides of a receipt. The walk this client feeds is the walk
    // `@ashaveri/receipt` frames a response's items with, ending a line at a carriage return, a line feed or
    // that pair together and reading the sentinel as a terminator, so a body a gateway wrote in carriage
    // returns yields here the chunks its receipt attests instead of a refusal. Restating a narrower split
    // here is what let the reader and the attestation drift apart.
    //
    // The frame is kept as text and read into a chunk by the iterator rather than here, so that a frame the
    // parser refuses lands after the frames before it were handed out and not during the read that carried
    // them. The event bound is taken here rather than at the yield for the same reason in the other
    // direction: the response is refused the moment it states one frame more than the bound, and the frames
    // inside the bound are still handed out.
    const walk = new ResponseItemWalk(true, 'AshaveriClient.stream', (bytes) => {
      if (breach !== null) return;
      framesRead += 1;
      if (framesRead > maxEvents) {
        breach = limitRefusal('maxEvents', maxEvents, framesRead, 'data frames');
        return;
      }
      frames.push(decoder.decode(bytes));
    });
    let settleVerification: (outcome: VerificationOutcome) => void = () => {};
    let failVerification: (err: unknown) => void = () => {};
    const verification = new Promise<VerificationOutcome>((resolve, reject) => {
      settleVerification = resolve;
      failVerification = reject;
    });
    let verificationSettled = false;
    const settleOnce = (outcome: VerificationOutcome): void => {
      if (verificationSettled) return;
      verificationSettled = true;
      settleVerification(outcome);
    };
    const failOnce = (err: unknown): void => {
      if (verificationSettled) return;
      verificationSettled = true;
      failVerification(err);
    };
    let inputEnded = false;
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    const lifecycle: { cancelled: boolean; cancellation?: Promise<void> } = { cancelled: false };
    const cancelInput = (): Promise<void> => {
      lifecycle.cancelled = true;
      lifecycle.cancellation ??= (async () => {
        if (!inputEnded) controller.abort();
        settleOnce({ receipt: null, attestation: null });
        if (!inputEnded) {
          // An errored body is already finished, and its cancel rejects with the same error the read gave.
          const stopped = reader === undefined ? stream.cancel() : reader.cancel();
          await stopped.catch(() => undefined);
        }
      })();
      return lifecycle.cancellation;
    };
    const wasCancelled = (): boolean => lifecycle.cancelled;

    const strictMode = this.mode === 'strict';
    // The bytes go to the verifier alongside the digest of those same bytes, so the marking claim is
    // checked against what arrived rather than against a number computed from it. Nothing new is
    // retained to make that true: `parts` already holds every chunk, because the digest cannot be
    // taken until the stream ends, and this joins them once instead of twice.
    const verifyEvidence = (id: string, challenge: Uint8Array, responseBytes: Uint8Array) =>
      this.verify(id, challenge, requestHash, hashRequest(responseBytes), responseBytes);
    const iterator = async function* (): AsyncGenerator<ChatCompletionChunk> {
      try {
        reader = stream.getReader();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) {
            inputEnded = true;
            if (wasCancelled()) return;
            break;
          }
          if (wasCancelled()) return;
          bytesRead += value.length;
          // The read that passes the byte bound is refused before it is framed: what a caller is owed of
          // this response is what arrived inside the bound, and the bytes past it are never buffered,
          // never framed and never part of the digest a verification would be asked to agree with.
          if (bytesRead > maxBytes) {
            breach = limitRefusal('maxBytes', maxBytes, bytesRead, 'bytes');
          } else {
            parts.push(value);
            frames.length = 0;
            walk.feed(value);
            for (const frame of frames) {
              if (wasCancelled()) return;
              yield parseFrame(frame);
            }
            frames.length = 0;
          }
          if (breach !== null) throw breach;
        }
        // Whatever the walk still holds is the last line the response sent, read by the same rule that read
        // every closed one, which is what `res` covers and what a verifier of these bytes frames too.
        frames.length = 0;
        walk.read();
        for (const frame of frames) {
          if (wasCancelled()) return;
          yield parseFrame(frame);
        }
        frames.length = 0;
        if (breach !== null) throw breach;
        if (wasCancelled()) return;
        if (nonce === null) {
          settleOnce({ receipt: null, attestation: null });
          return;
        }
        if (receiptId === null) {
          if (strictMode) {
            const err = new SdkError('NOT_RECEIPTED', 'the gateway did not provide a receipt for the response');
            failOnce(err);
            throw err;
          }
          settleOnce({ receipt: null, attestation: null });
          return;
        }
        const outcome = await verifyEvidence(receiptId, nonce, concatBytes(parts));
        settleOnce(outcome);
      } catch (err) {
        // Aborting the request can reject the body read after cancellation has already become the
        // terminal outcome, so that race ends the iterator rather than throwing into a caller that left.
        if (wasCancelled()) return;
        failOnce(err);
        throw err;
      } finally {
        if (!inputEnded || !verificationSettled) await cancelInput();
        reader?.releaseLock();
      }
    };

    const receipt = verification.then((outcome) => outcome.receipt);
    const attestation = verification.then((outcome) => outcome.attestation);
    // Keep a handler on both so a stream abandoned before verification settles
    // never surfaces as an unhandled rejection.
    receipt.catch(() => undefined);
    attestation.catch(() => undefined);

    return {
      [Symbol.asyncIterator]: iterator,
      receipt,
      attestation,
      cancel: cancelInput,
    };
  }
}
