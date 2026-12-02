import { describe, expect, it } from 'vitest';
import { AshaveriClient, type ChunkStream } from '../src/client.js';
import { eventStreamTransport, FAKE_BASE_URL, TEST_STREAM_LIMITS } from './mock-gateway.js';

/**
 * What a finished stream still owns of the bytes it read.
 *
 * The client's promise about retention is a promise about reachability: a chunk is held if something the
 * stream holds points at it, and not otherwise. So this walks what the stream instance carries and counts
 * every byte run it reaches, which is the account `packages/receipt/test/response-items.test.ts` keeps for
 * its two framers, applied here to the reader a customer holds. A stream that was never going to hash the
 * response has no reason to own it: `verify: 'off'` mints no nonce, and a response with no receipt header
 * names nothing to verify against, so in both the chunks are framed, handed out and dropped.
 *
 * A count of zero is not evidence on its own, since a walk that could not see the buffer would also report
 * zero. So the rows come in a pair around each of them: the same walk is demanded to see the whole body
 * where a digest is going to be taken over it, and to see exactly one unclosed frame where the response
 * left one open. What is not held is measured by the same instrument that proves it can measure.
 *
 * The two reasons a response goes unhashed are measured one at a time, each with the other held fixed: a
 * stream that verifies nothing but was handed a receipt header, and a stream that verifies something and
 * was handed none. A row that satisfied both arms at once would pass under either one of them.
 */

const MESSAGES = [{ role: 'user', content: 'hi' }];
const CREATED = 1_700_000_000;
const MODEL = 'fake-model';
const RECEIPT_ID = 'chatcmpl-hold01';

function chunkText(marker: string): string {
  return JSON.stringify({
    id: RECEIPT_ID,
    object: 'chat.completion.chunk',
    created: CREATED,
    model: MODEL,
    choices: [{ index: 0, delta: { content: marker }, finish_reason: null }],
  });
}

/** Six frames and the sentinel, each event closed by a blank line, in slices of thirteen bytes. */
function streamOf(items: number): string {
  const frames = Array.from({ length: items }, (_unused, at) => `data: ${chunkText(`f${at}`)}\n\n`).join('');
  return `${frames}data: [DONE]\n\n`;
}

/**
 * The same body with its last event left open, which is the one case where a stream is allowed to hold
 * anything at all in a mode that verifies nothing: the shared walk keeps the line no ending has closed,
 * because it cannot yet say whether the response is over.
 */
function streamWithOpenTail(items: number): { readonly body: string; readonly tail: string } {
  const frames = Array.from({ length: items }, (_unused, at) => `data: ${chunkText(`f${at}`)}\n\n`).join('');
  const tail = `data: ${chunkText('open')}`;
  return { body: `${frames}${tail}`, tail };
}

function bytesHeld(stream: ChunkStream): number {
  const seen = new Set<unknown>();
  const stack: unknown[] = [stream];
  let held = 0;
  while (stack.length > 0) {
    const node = stack.pop();
    if (node === null || (typeof node !== 'object' && typeof node !== 'function') || seen.has(node)) continue;
    seen.add(node);
    if (ArrayBuffer.isView(node)) {
      held += node.byteLength;
      continue;
    }
    for (const key of Object.keys(node)) stack.push((node as Record<string, unknown>)[key]);
  }
  return held;
}

async function drained(stream: ChunkStream): Promise<string[]> {
  const markers: string[] = [];
  try {
    for await (const chunk of stream) {
      const content = chunk.choices[0]?.delta.content;
      markers.push(typeof content === 'string' ? content : '');
    }
  } catch {
    // A verification failure after the last chunk is the subject of another test; what matters here is
    // what the stream owns once the response has been read.
  }
  return markers;
}

/** The completion route served from these bytes with a receipt header, and the receipt route served junk. */
function receiptedTransport(body: string): typeof fetch {
  const bytes = new TextEncoder().encode(body);
  return async (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!url.endsWith('/chat/completions')) {
      return new Response('this is not a COSE_Sign1', { status: 200, headers: { 'content-type': 'application/cbor' } });
    }
    let at = 0;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        while (at < bytes.length) {
          const width = Math.min(13, bytes.length - at);
          controller.enqueue(bytes.subarray(at, at + width));
          at += width;
        }
        controller.close();
      },
    });
    return new Response(stream, {
      status: 200,
      headers: { 'content-type': 'text/event-stream', 'x-ashaveri-receipt-id': RECEIPT_ID },
    });
  };
}

function clientReading(body: string, fetchImpl: typeof fetch, verify: 'off' | 'receipt'): AshaveriClient {
  return new AshaveriClient({ baseUrl: FAKE_BASE_URL, fetch: fetchImpl, verify, streamLimits: TEST_STREAM_LIMITS });
}

describe('what a stream holds of the response it read', () => {
  it('hands out every chunk and keeps no byte of a stream it was never asked to digest', async () => {
    const body = streamOf(6);
    const stream = await clientReading(body, eventStreamTransport(body, [13]), 'off').chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    expect(await drained(stream)).toEqual(['f0', 'f1', 'f2', 'f3', 'f4', 'f5']);
    expect(bytesHeld(stream), 'the response a verifying mode would hash is not held by one that does not').toBe(0);
  });

  it('keeps no byte of a receipted stream it was never asked to prove', async () => {
    const body = streamOf(6);
    const stream = await clientReading(body, receiptedTransport(body), 'off').chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    expect(await drained(stream)).toEqual(['f0', 'f1', 'f2', 'f3', 'f4', 'f5']);
    // The receipt header is the gateway offering to be proven; only a nonce the client minted makes the
    // bytes the thing proven, and this client minted none, so the header alone is not a reason to hold.
    expect(bytesHeld(stream), 'a receipt header is not the reason bytes are held; a nonce is').toBe(0);
    await expect(stream.receipt).resolves.toBeNull();
  });

  it('holds the whole body for the mode that hashes it', async () => {
    const body = streamOf(6);
    const stream = await clientReading(body, receiptedTransport(body), 'receipt').chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    expect(await drained(stream)).toEqual(['f0', 'f1', 'f2', 'f3', 'f4', 'f5']);
    expect(bytesHeld(stream), 'every byte of the response is reachable for the digest').toBe(
      new TextEncoder().encode(body).length,
    );
    // The held bytes were read: the refusal below is of the junk this double serves as the receipt, reached
    // by hashing the response, so the buffer above is what a verification runs over and not a copy nobody
    // asked for.
    await expect(stream.receipt).rejects.toThrow(/CBOR/u);
  });

  it('drops the buffer for a response the gateway never receipted, in a verifying mode', async () => {
    const body = streamOf(4);
    const stream = await clientReading(body, eventStreamTransport(body, [13]), 'receipt').chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    expect(await drained(stream)).toEqual(['f0', 'f1', 'f2', 'f3']);
    expect(bytesHeld(stream), 'no receipt header means no digest, and no digest means no buffer').toBe(0);
    await expect(stream.receipt).resolves.toBeNull();
  });

  it('holds one open frame and not the body it was read after', async () => {
    const { body, tail } = streamWithOpenTail(6);
    const stream = await clientReading(body, eventStreamTransport(body, [13]), 'off').chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    expect(await drained(stream)).toEqual(['f0', 'f1', 'f2', 'f3', 'f4', 'f5', 'open']);
    // The retention of a stream that verifies nothing is bounded by the frame the walk is still holding,
    // not by the length of the response, so this row is what separates a bounded tail from a count that
    // reads zero only because the walk saw nothing.
    expect(bytesHeld(stream), 'what survives is the unclosed frame, which the framer owns by rule').toBe(
      new TextEncoder().encode(tail).length,
    );
  });
});
