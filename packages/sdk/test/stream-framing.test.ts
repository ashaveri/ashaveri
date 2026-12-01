import { describe, expect, it } from 'vitest';
import { frameResponse } from '@ashaveri/receipt';
import { AshaveriClient } from '../src/client.js';
import { SdkError } from '../src/errors.js';
import { createFakeGateway, FAKE_BASE_URL, FAKE_CONTENT } from './mock-gateway.js';

/**
 * The SDK and the published framing read one rule off one byte string.
 *
 * The receipts a streamed completion is verified against are issued over the item framing in
 * `packages/receipt/src/response-items.ts`, which ends a line at a carriage return, a line feed, or that
 * pair together. A client that frames the same bytes by a narrower rule either yields chunks the receipt
 * says nothing about or refuses a response the gateway served honestly, and the second is what a
 * `/\r?\n\r?\n/` does to a stream framed in bare carriage returns. So every body below is fed twice: once
 * to the SDK's iterator and once to `frameResponse`, and the two answers are demanded item for item. A
 * test that only fed the SDK would pass while the two readers disagreed, which is the defect.
 *
 * The deliveries vary for the same reason: a frame is decided by the bytes, not by where a write ended, so
 * one body must read the same whole, in fixed slices, one byte at a time, and at every single split.
 */

const MESSAGES = [{ role: 'user', content: 'hi' }];
const CREATED = 1_700_000_000;
const MODEL = 'fake-model';
const ID = 'chatcmpl-frame01';

function payload(marker: string): string {
  return JSON.stringify({
    id: ID,
    object: 'chat.completion.chunk',
    created: CREATED,
    model: MODEL,
    choices: [{ index: 0, delta: { content: marker }, finish_reason: null }],
  });
}

const ALPHA = payload('alpha');
const BETA = payload('beta');
const GAMMA = payload('gamma');

interface FramingCase {
  readonly name: string;
  readonly body: string;
}

const FRAMING_CASES: readonly FramingCase[] = [
  { name: 'line feeds', body: `data: ${ALPHA}\n\ndata: ${BETA}\n\ndata: [DONE]\n\n` },
  {
    name: 'carriage return and line feed pairs',
    body: `data: ${ALPHA}\r\n\r\ndata: ${BETA}\r\n\r\ndata: [DONE]\r\n\r\n`,
  },
  { name: 'bare carriage returns', body: `data: ${ALPHA}\rdata: ${BETA}\r\rdata: [DONE]\r` },
  {
    name: 'three endings in one body',
    body: `data: ${ALPHA}\r\ndata: ${BETA}\r\rdata: ${GAMMA}\n\ndata: [DONE]\n`,
  },
  {
    name: 'fields that carry no item',
    body: `event: message\nid: 7\n: a comment line\ndata: ${ALPHA}\n\ndata: ${BETA}\n\ndata: [DONE]\n\n`,
  },
  { name: 'a final frame no write terminated', body: `data: ${ALPHA}\n\ndata: ${BETA}` },
];

/**
 * A body whose payload is not a chunk: the same bytes framed by bare carriage returns put a split sentinel
 * in the stream, and both readers have to agree that `[DON` and `E]` are two items rather than one
 * terminator. The published framing frames them, so the client's own parser is what refuses them, and it
 * refuses at the frame that is not JSON with the frames before it already handed out.
 */
const SPLIT_SENTINEL = `data: ${ALPHA}\rdata: [DON\rdata: E]\rdata: ${BETA}\r`;
const SPLIT_SENTINEL_ITEMS = ['[DON', 'E]'];

function utf8(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

/** The items the published rule reads out of these bytes, as the objects a caller can compare against. */
function framedItems(body: string): unknown[] {
  const outcome = frameResponse('text/event-stream', utf8(body));
  if (!outcome.framed) throw new Error(`the published framing refused ${body}`);
  return outcome.items.map((item) => JSON.parse(new TextDecoder().decode(item.bytes)) as unknown);
}

/** A transport that answers the completion route with `body`, handed out in slices of `width` bytes. */
function delivering(body: string, slices: readonly number[]): typeof fetch {
  return async (input, _init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (!url.endsWith('/chat/completions')) {
      return new Response('not found', { status: 404 });
    }
    const bytes = utf8(body);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        let at = 0;
        for (const width of slices) {
          if (at >= bytes.length) break;
          controller.enqueue(bytes.subarray(at, at + width));
          at += width;
        }
        if (at < bytes.length) controller.enqueue(bytes.subarray(at));
        controller.close();
      },
    });
    return new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } });
  };
}

function streamingClient(body: string, slices: readonly number[]): AshaveriClient {
  return new AshaveriClient({
    baseUrl: FAKE_BASE_URL,
    verify: 'off',
    fetch: delivering(body, slices),
  });
}

async function yielded(body: string, slices: readonly number[]): Promise<unknown[]> {
  const stream = await streamingClient(body, slices).chat.completions.stream({ model: MODEL, messages: MESSAGES });
  const chunks = [];
  for await (const chunk of stream) {
    chunks.push(chunk);
  }
  return chunks;
}

/** The slice widths one body is delivered at: whole, uneven, and one byte at a time. */
const WIDTHS = [Number.POSITIVE_INFINITY, 7, 1];

function slicesOf(length: number, width: number): number[] {
  return width === Number.POSITIVE_INFINITY ? [length] : new Array(Math.ceil(length / width)).fill(width);
}

describe('the framing one streamed completion is read with', () => {
  it('yields what frameResponse frames, for every ending rule and every delivery', async () => {
    for (const testCase of FRAMING_CASES) {
      const expected = framedItems(testCase.body);
      expect(expected.length, `${testCase.name} frames at least one item`).toBeGreaterThan(0);
      for (const width of WIDTHS) {
        const slices = slicesOf(testCase.body.length, width);
        const chunks = await yielded(testCase.body, slices);
        expect(chunks, `${testCase.name} delivered in slices of ${width}`).toEqual(expected);
      }
    }
  });

  it('yields the same items at every split of the body, so no answer is a delivery accident', async () => {
    for (const testCase of [FRAMING_CASES[1]!, FRAMING_CASES[2]!, FRAMING_CASES[3]!]) {
      const expected = framedItems(testCase.body);
      for (let at = 1; at < testCase.body.length; at += 1) {
        const chunks = await yielded(testCase.body, [at, testCase.body.length - at]);
        expect(chunks, `${testCase.name} split at byte ${at}`).toEqual(expected);
      }
    }
  });

  it('frames a split sentinel as the two items the published rule frames, and refuses what is no chunk', async () => {
    const items = frameResponse('text/event-stream', utf8(SPLIT_SENTINEL));
    if (!items.framed) throw new Error('the published framing refused a framed stream');
    expect(items.items.map((item) => new TextDecoder().decode(item.bytes))).toEqual([
      ALPHA,
      ...SPLIT_SENTINEL_ITEMS,
      BETA,
    ]);

    const stream = await streamingClient(SPLIT_SENTINEL, [SPLIT_SENTINEL.length]).chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    const yieldedBeforeRefusal = [];
    let refusal: unknown = null;
    try {
      for await (const chunk of stream) {
        yieldedBeforeRefusal.push(chunk);
      }
    } catch (error) {
      refusal = error;
    }
    // One chunk, because the client reads the item that is a chunk and stops at the item that is not: the
    // framing put the break where the published rule puts it, and the refusal is the parser's own.
    expect(yieldedBeforeRefusal).toEqual([JSON.parse(ALPHA)]);
    expect(refusal).toBeInstanceOf(SdkError);
    expect((refusal as SdkError).code).toBe('GATEWAY_ERROR');
  });

  it('verifies a stream the gateway framed in bare carriage returns', async () => {
    const gateway = createFakeGateway({ streamFraming: 'cr' });
    const client = new AshaveriClient({
      baseUrl: FAKE_BASE_URL,
      fetch: gateway.fetch,
      nowMillis: () => (CREATED + 5) * 1000,
    });
    const stream = await client.chat.completions.stream({ model: MODEL, messages: MESSAGES });
    const chunks = [];
    for await (const chunk of stream) {
      chunks.push(chunk);
    }
    const content = chunks
      .map((chunk) => (typeof chunk.choices[0]?.delta.content === 'string' ? chunk.choices[0].delta.content : ''))
      .join('');
    expect(content).toBe(FAKE_CONTENT);
    await expect(stream.receipt).resolves.not.toBeNull();
  });
});
