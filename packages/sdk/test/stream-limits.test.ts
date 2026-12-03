import { describe, expect, it } from 'vitest';
import { AshaveriClient, type AshaveriClientOptions } from '../src/client.js';
import { SdkError } from '../src/errors.js';
import { createFakeGateway, eventStreamTransport, FAKE_BASE_URL } from './mock-gateway.js';

/**
 * The bound one streamed response carries, and the refusal it produces.
 *
 * A completion read from a socket has no length the client is told in advance, and the bytes of a stream
 * are the bytes its receipt will be asked to hash, so an uncapped stream makes a caller's memory and the
 * work of parsing a response somebody else chose both unbounded. The bound is stated where the client is
 * built and refused where it is exceeded, so the component that names the number is the component that
 * answers with it, and no call site inherits a number nobody picked.
 *
 * The settlement half matters as much as the refusal: `receipt` and `attestation` are already in the
 * caller's hands when the bound fires, so a breach has to land on all three and not only on the iterator.
 */

const MESSAGES = [{ role: 'user', content: 'hi' }];
const CREATED = 1_700_000_000;
const MODEL = 'fake-model';
const LIMITS = { maxBytes: 1_048_576, maxEvents: 4_096 };

function chunkText(marker: string): string {
  return JSON.stringify({
    id: 'chatcmpl-bound01',
    object: 'chat.completion.chunk',
    created: CREATED,
    model: MODEL,
    choices: [{ index: 0, delta: { content: marker }, finish_reason: null }],
  });
}

/** A stream of `items` data frames plus the sentinel, each event closed by a blank line. */
function streamOf(items: number): string {
  const frames = Array.from({ length: items }, (_unused, at) => `data: ${chunkText(`f${at}`)}\n\n`).join('');
  return `${frames}data: [DONE]\n\n`;
}

function clientServing(body: string, streamLimits: AshaveriClientOptions['streamLimits']): AshaveriClient {
  return new AshaveriClient({
    baseUrl: FAKE_BASE_URL,
    verify: 'off',
    streamLimits,
    fetch: eventStreamTransport(body, [13]),
  });
}

async function drained(stream: Awaited<ReturnType<AshaveriClient['chat']['completions']['stream']>>) {
  const chunks = [];
  let refusal: unknown = null;
  try {
    for await (const chunk of stream) {
      chunks.push(chunk);
    }
  } catch (error) {
    refusal = error;
  }
  return { chunks, refusal };
}

describe('the bound one streamed response carries', () => {
  it('refuses a client built without stating it, so no call site inherits a number', () => {
    const forgotten = { baseUrl: FAKE_BASE_URL, fetch: eventStreamTransport(streamOf(2), [64]) };
    expect(() => new AshaveriClient(forgotten as AshaveriClientOptions)).toThrow(/streamLimits/u);
    const halfStated = { ...LIMITS, maxEvents: undefined };
    expect(() =>
      new AshaveriClient({
        baseUrl: FAKE_BASE_URL,
        fetch: eventStreamTransport(streamOf(2), [64]),
        streamLimits: halfStated as unknown as AshaveriClientOptions['streamLimits'],
      }),
    ).toThrow(/maxEvents/u);
  });

  it.each([
    ['zero', 0],
    ['negative', -1],
    ['a fraction', 1.5],
    ['not a number', Number.NaN],
    ['wider than a safe integer', Number.MAX_SAFE_INTEGER + 8],
    ['nothing', undefined],
  ] as const)('refuses a bound stated as %s rather than streaming uncapped', (_name, value) => {
    expect(() =>
      new AshaveriClient({
        baseUrl: FAKE_BASE_URL,
        fetch: eventStreamTransport(streamOf(2), [64]),
        streamLimits: { maxBytes: value as number, maxEvents: LIMITS.maxEvents },
      }),
    ).toThrow(/maxBytes/u);
  });

  it('refuses the read that carries the body past the byte bound, and settles both promises with it', async () => {
    const body = streamOf(12);
    const stream = await clientServing(body, { maxBytes: 200, maxEvents: LIMITS.maxEvents }).chat.completions.stream(
      { model: MODEL, messages: MESSAGES },
    );
    const { chunks, refusal } = await drained(stream);
    expect(refusal, 'the oversized response is refused, not stopped quietly').toBeInstanceOf(SdkError);
    expect((refusal as SdkError).code).toBe('STREAM_LIMIT_EXCEEDED');
    expect((refusal as SdkError).message).toContain('maxBytes');
    expect((refusal as SdkError).message).toContain('200');
    expect(chunks.length, 'what arrived inside the bound was yielded before the refusal').toBeLessThan(12);
    await expect(stream.receipt).rejects.toMatchObject({ code: 'STREAM_LIMIT_EXCEEDED' });
    await expect(stream.attestation).rejects.toMatchObject({ code: 'STREAM_LIMIT_EXCEEDED' });
  });

  it('yields the frames inside the event bound and refuses at the one past it', async () => {
    const stream = await clientServing(streamOf(6), { maxBytes: LIMITS.maxBytes, maxEvents: 3 }).chat.completions.stream(
      { model: MODEL, messages: MESSAGES },
    );
    const { chunks, refusal } = await drained(stream);
    expect(chunks.map((chunk) => chunk.choices[0]?.delta.content), 'the frames within the bound').toEqual([
      'f0',
      'f1',
      'f2',
    ]);
    expect((refusal as SdkError).code).toBe('STREAM_LIMIT_EXCEEDED');
    expect((refusal as SdkError).message).toContain('maxEvents');
    expect((refusal as SdkError).message).toContain('3');
    await expect(stream.receipt).rejects.toMatchObject({ code: 'STREAM_LIMIT_EXCEEDED' });
    await expect(stream.attestation).rejects.toMatchObject({ code: 'STREAM_LIMIT_EXCEEDED' });
  });

  it('answers a response that sits exactly on either bound', async () => {
    const body = streamOf(3);
    const exact = await clientServing(body, { maxBytes: body.length, maxEvents: 3 }).chat.completions.stream({
      model: MODEL,
      messages: MESSAGES,
    });
    expect((await drained(exact)).refusal).toBeNull();
    const oneByteMore = await clientServing(body, { maxBytes: body.length - 1, maxEvents: 3 }).chat.completions.stream(
      { model: MODEL,
        messages: MESSAGES },
    );
    expect((await drained(oneByteMore).catch(() => ({ refusal: null }))).refusal).not.toBeNull();
  });

  it('refuses a verification-bound stream while the caller holds an unsettled receipt', async () => {
    const gateway = createFakeGateway();
    const client = new AshaveriClient({
      baseUrl: FAKE_BASE_URL,
      fetch: gateway.fetch,
      nowMillis: () => (CREATED + 5) * 1000,
      streamLimits: { maxBytes: LIMITS.maxBytes, maxEvents: 2 },
    });
    const stream = await client.chat.completions.stream({ model: MODEL, messages: MESSAGES });
    const receipt = stream.receipt;
    const attestation = stream.attestation;
    const { refusal } = await drained(stream);
    expect((refusal as SdkError).code).toBe('STREAM_LIMIT_EXCEEDED');
    await expect(receipt).rejects.toMatchObject({ code: 'STREAM_LIMIT_EXCEEDED' });
    await expect(attestation).rejects.toMatchObject({ code: 'STREAM_LIMIT_EXCEEDED' });
  });
});
